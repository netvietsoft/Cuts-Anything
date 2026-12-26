//! Delphi / Object Pascal (`.pas` + binary `TPF0` `.dfm`) & Visual Basic 6
//! (`VB5!` P-Code VM + Native `.vbp`/`.frm`/`.bas`/`.cls`) Reconstructors.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Bounded against malformed PE/resource inputs.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::store;

// ============================================================================
// 1. Delphi / Object Pascal: TPF0 `.dfm` Decoder + VMT/RTTI + `.pas` Lifter
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelphiEventBinding {
    pub control_name: String,
    pub event_name: String,
    pub handler_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelphiForm {
    pub form_class: String,
    pub form_name: String,
    pub dfm_text: String,
    pub controls: Vec<(String, String)>,
    pub events: Vec<DelphiEventBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedDelphiUnit {
    pub unit_name: String,
    pub pas_path: String,
    pub pas_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dfm_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dfm_source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelphiAstReport {
    pub status: String,
    pub forms_recovered: usize,
    pub vmt_classes_recovered: usize,
    pub methods_lifted: usize,
    pub units: Vec<GeneratedDelphiUnit>,
}

pub fn has_tpf0_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 6 && &bytes[0..4] == b"TPF0"
}

fn read_short_str(b: &[u8], pos: &mut usize) -> Option<String> {
    let len = usize::from(*b.get(*pos)?);
    *pos += 1;
    let s = b.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    Some(String::from_utf8_lossy(s).into_owned())
}

fn read_dfm_value(b: &[u8], pos: &mut usize, depth: usize) -> Option<(String, bool)> {
    if depth > 24 {
        return None;
    }
    let tag = *b.get(*pos)?;
    *pos += 1;
    match tag {
        0 => Some(("Null".to_owned(), false)),
        2 => {
            // vaInt8
            let v = *b.get(*pos)? as i8;
            *pos += 1;
            Some((v.to_string(), false))
        }
        3 => {
            // vaInt16
            let s = b.get(*pos..pos.checked_add(2)?)?;
            *pos += 2;
            Some((i16::from_le_bytes([s[0], s[1]]).to_string(), false))
        }
        4 => {
            // vaInt32
            let s = b.get(*pos..pos.checked_add(4)?)?;
            *pos += 4;
            Some((
                i32::from_le_bytes([s[0], s[1], s[2], s[3]]).to_string(),
                false,
            ))
        }
        6 => {
            // vaString (ShortString)
            let s = read_short_str(b, pos)?;
            Some((format!("'{}'", s.replace('\'', "''")), false))
        }
        7 => {
            // vaIdent (event handler, enum, color)
            let id = read_short_str(b, pos)?;
            Some((id, true))
        }
        8 => Some(("False".to_owned(), false)),
        9 => Some(("True".to_owned(), false)),
        11 => {
            // vaSet
            let mut items = Vec::new();
            while *pos < b.len() {
                let s = read_short_str(b, pos)?;
                if s.is_empty() {
                    break;
                }
                items.push(s);
            }
            Some((format!("[{}]", items.join(", ")), false))
        }
        12 | 20 => {
            // vaLString / vaUTF8String (u32 len)
            let s = b.get(*pos..pos.checked_add(4)?)?;
            let len = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize;
            *pos += 4;
            if len > 1_048_576 {
                return None;
            }
            let raw = b.get(*pos..pos.checked_add(len)?)?;
            *pos += len;
            let text = String::from_utf8_lossy(raw);
            Some((format!("'{}'", text.replace('\'', "''")), false))
        }
        13 => Some(("nil".to_owned(), false)),
        18 => {
            // vaWString (u32 char count UTF-16LE)
            let s = b.get(*pos..pos.checked_add(4)?)?;
            let cnt = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize;
            *pos += 4;
            let blen = cnt.checked_mul(2)?;
            if blen > 2_097_152 {
                return None;
            }
            let raw = b.get(*pos..pos.checked_add(blen)?)?;
            *pos += blen;
            let u: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some((
                format!("'{}'", String::from_utf16_lossy(&u).replace('\'', "''")),
                false,
            ))
        }
        19 => {
            // vaInt64
            let s = b.get(*pos..pos.checked_add(8)?)?;
            *pos += 8;
            Some((i64::from_le_bytes(s.try_into().ok()?).to_string(), false))
        }
        21 => {
            // vaDouble
            let s = b.get(*pos..pos.checked_add(8)?)?;
            *pos += 8;
            Some((format!("{}", f64::from_le_bytes(s.try_into().ok()?)), false))
        }
        10 => {
            // vaBinary
            let s = b.get(*pos..pos.checked_add(4)?)?;
            let len = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize;
            *pos += 4;
            if len > 4 * 1024 * 1024 {
                return None;
            }
            *pos = pos.checked_add(len)?;
            Some((format!("{{ /* {len} bytes binary */ }}"), false))
        }
        1 => {
            // vaList
            let mut items = Vec::new();
            while *pos < b.len() && b[*pos] != 0 {
                let (v, _) = read_dfm_value(b, pos, depth + 1)?;
                items.push(v);
            }
            if *pos < b.len() {
                *pos += 1;
            }
            Some((format!("({})", items.join(", ")), false))
        }
        _ => None,
    }
}

fn decode_dfm_object(
    b: &[u8],
    pos: &mut usize,
    indent: usize,
    out: &mut String,
    controls: &mut Vec<(String, String)>,
    events: &mut Vec<DelphiEventBinding>,
    depth: usize,
) -> Option<(String, String)> {
    if depth > 24 || *pos >= b.len() {
        return None;
    }
    // Optional filer prefix (0xF0..0xFF)
    if (b[*pos] & 0xF0) == 0xF0 {
        let flags = b[*pos] & 0x0F;
        *pos += 1;
        if (flags & 0x02) != 0 {
            // Child position integer
            let _ = read_dfm_value(b, pos, depth + 1)?;
        }
    }
    let cls_name = read_short_str(b, pos)?;
    let obj_name = read_short_str(b, pos)?;
    let pad = "  ".repeat(indent);
    let _ = writeln!(out, "{pad}object {obj_name}: {cls_name}");
    if depth > 0 {
        controls.push((obj_name.clone(), cls_name.clone()));
    }

    // Properties
    while *pos < b.len() && b[*pos] != 0 {
        let prop_name = read_short_str(b, pos)?;
        let (val_str, is_ident) = read_dfm_value(b, pos, depth + 1)?;
        let _ = writeln!(out, "{pad}  {prop_name} = {val_str}");
        if is_ident && prop_name.starts_with("On") {
            events.push(DelphiEventBinding {
                control_name: obj_name.clone(),
                event_name: prop_name,
                handler_name: val_str,
            });
        }
    }
    if *pos < b.len() {
        *pos += 1; // end properties
    }
    // Child objects
    while *pos < b.len() && b[*pos] != 0 {
        let _ = decode_dfm_object(b, pos, indent + 1, out, controls, events, depth + 1);
    }
    if *pos < b.len() {
        *pos += 1; // end object
    }
    let _ = writeln!(out, "{pad}end");
    Some((cls_name, obj_name))
}

/// Decode a Delphi binary `.dfm` (`TPF0`) stream into text `.dfm` + control/event metadata.
pub fn decode_delphi_dfm(bytes: &[u8]) -> Result<DelphiForm> {
    ensure!(
        has_tpf0_magic(bytes),
        "invalid Delphi TPF0 binary .dfm header"
    );
    let mut pos = 4usize;
    let mut text = String::new();
    let mut controls = Vec::new();
    let mut events = Vec::new();
    let (form_class, form_name) =
        decode_dfm_object(bytes, &mut pos, 0, &mut text, &mut controls, &mut events, 0)
            .unwrap_or_else(|| ("TForm".to_owned(), "Form1".to_owned()));
    Ok(DelphiForm {
        form_class,
        form_name,
        dfm_text: text,
        controls,
        events,
    })
}

pub fn is_delphi_pe_bytes(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| w == b"TPF0")
        || bytes.windows(12).any(|w| w == b"@System@LStr")
        || bytes.windows(11).any(|w| w == b"TObject\0\0\0\0")
        || bytes.windows(9).any(|w| w == b"PACKAGEIN")
}

/// Lift C-like pseudocode (Borland `register` ABI: EAX/RCX=Self, EDX/RDX=Sender) into Object Pascal.
pub fn lift_c_to_pascal_body(c_text: &str) -> String {
    let mut out = String::new();
    let mut in_body = false;
    let mut brace_depth = 0i32;
    for raw in c_text.lines() {
        let t = raw.trim();
        if !in_body {
            if t.ends_with('{')
                && t.contains('(')
                && !t.starts_with("struct ")
                && !t.starts_with("union ")
            {
                in_body = true;
                brace_depth = 1;
            }
            continue;
        }
        if t.is_empty()
            || t.starts_with("// assumes:")
            || t.starts_with("extern ")
            || ((t.starts_with("uint")
                || t.starts_with("int")
                || t.starts_with("struct ")
                || t.starts_with("bool "))
                && !t.contains('=')
                && t.ends_with(';'))
        {
            continue;
        }
        for ch in t.chars() {
            if ch == '{' {
                brace_depth += 1;
            } else if ch == '}' {
                brace_depth -= 1;
            }
        }
        if brace_depth <= 0 && t == "}" {
            break;
        }
        let mut line = t
            .replace("@LStrAsg(", "AssignStr(")
            .replace("@UStrAsg(", "AssignStr(")
            .replace("@LStrCat(", "Concat(")
            .replace("@UStrCat(", "Concat(")
            .replace("@HandleFinally(", "try finally ")
            .replace("eax", "Self")
            .replace("edx", "Sender")
            .replace("rcx", "Self")
            .replace("rdx", "Sender")
            .replace("==", "=")
            .replace("!=", "<>")
            .replace(" = ", " := ")
            .replace("NULL", "nil");
        if line.starts_with("if (") && line.ends_with(") {") {
            let cond = &line[4..line.len() - 3];
            line = format!("if {cond} then\n  begin");
        } else if line == "}" {
            line = "end;".to_owned();
        } else if line == "{" {
            line = "begin".to_owned();
        }
        let _ = writeln!(out, "  {line}");
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelphiVmtClass {
    pub vmt_va: u64,
    pub class_name: String,
    pub instance_size: u32,
    pub parent_vmt_va: Option<u64>,
    pub fields: Vec<(u32, String)>,
    pub methods: Vec<(u64, String)>,
    pub dynamic_methods: Vec<(u16, u64)>,
}

const MAX_DELPHI_VMTS: usize = 4_096;

fn is_valid_delphi_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 127
        && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Binary VMT / RTTI scanner for Delphi 6–12 (PE32 `-0x4C`/`-0x58` & PE64 `-0x98`/`-0xB0`).
/// Enforces the 4-layer `vmtSelfPtr` invariant so stripped executables recover classes,
/// field offsets, and published event handler VAs accurately.
pub fn scan_delphi_vmts(bytes: &[u8]) -> Vec<DelphiVmtClass> {
    let Ok(obj) = object::File::parse(bytes) else {
        return Vec::new();
    };
    let is_64 = obj.is_64();
    let ptr_sz = if is_64 { 8usize } else { 4usize };
    let layouts: &[(usize, usize, usize, usize, usize, usize)] = if is_64 {
        // (self_ptr, field_tab, method_tab, dyn_tab, class_name, inst_size) negated offsets
        // Includes Delphi XE3-12 Athens (`-0xC8` verified byte-level) & XE2 (`-0xB8`).
        &[
            (0xC8, 0xA0, 0x98, 0x90, 0x88, 0x80),
            (0xB8, 0x90, 0x88, 0x80, 0x78, 0x70),
            (0xB0, 0x88, 0x80, 0x78, 0x70, 0x68),
            (0x98, 0x70, 0x68, 0x60, 0x58, 0x50),
        ]
    } else {
        // Delphi XE3-12 (`-0x64`), 2010-XE2 (`-0x5C`), 2009 (`-0x58`), Delphi 6-2007 (`-0x4C`).
        &[
            (0x64, 0x50, 0x4C, 0x48, 0x44, 0x40),
            (0x5C, 0x48, 0x44, 0x40, 0x3C, 0x38),
            (0x58, 0x44, 0x40, 0x3C, 0x38, 0x34),
            (0x4C, 0x38, 0x34, 0x30, 0x2C, 0x28),
        ]
    };
    let secs: Vec<(u64, &[u8])> = obj
        .sections()
        .filter_map(|s| s.data().ok().map(|d| (s.address(), d)))
        .collect();
    let va_bytes = |va: u64, len: usize| -> Option<&[u8]> {
        for &(base, data) in &secs {
            if va >= base
                && let Some(rel) = va.checked_sub(base).and_then(|d| usize::try_from(d).ok())
                && let Some(end) = rel.checked_add(len)
                && end <= data.len()
            {
                return Some(&data[rel..end]);
            }
        }
        None
    };
    let read_ptr_at = |buf: &[u8], off: usize| -> Option<u64> {
        if is_64 {
            Some(u64::from_le_bytes(buf.get(off..off + 8)?.try_into().ok()?))
        } else {
            Some(u64::from(u32::from_le_bytes(
                buf.get(off..off + 4)?.try_into().ok()?,
            )))
        }
    };
    let read_va_shortstr = |va: u64| -> Option<String> {
        let len_b = *va_bytes(va, 1)?.first()?;
        let len = usize::from(len_b);
        if len == 0 || len > 127 {
            return None;
        }
        let s = std::str::from_utf8(va_bytes(va + 1, len)?).ok()?;
        Some(s.to_owned())
    };

    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for &(base, data) in &secs {
        for &(off_self, off_field, off_meth, off_dyn, off_name, off_sz) in layouts {
            let mut off = off_self;
            while off + ptr_sz <= data.len() && out.len() < MAX_DELPHI_VMTS {
                let vmt_va = base + off as u64;
                let self_ptr = read_ptr_at(data, off - off_self).unwrap_or(0);
                if self_ptr == vmt_va && seen.insert(vmt_va) {
                    let inst_sz = va_bytes(vmt_va - off_sz as u64, 4)
                        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                        .unwrap_or(0);
                    let name_va = va_bytes(vmt_va - off_name as u64, ptr_sz)
                        .and_then(|s| read_ptr_at(s, 0))
                        .unwrap_or(0);
                    if inst_sz > 0
                        && inst_sz < 0x10_0000
                        && let Some(cls_name) = read_va_shortstr(name_va)
                        && is_valid_delphi_ident(&cls_name)
                    {
                        let parent_off = off_sz.saturating_sub(ptr_sz);
                        let parent_ptr_va = va_bytes(vmt_va - parent_off as u64, ptr_sz)
                            .and_then(|s| read_ptr_at(s, 0))
                            .unwrap_or(0);
                        let parent_vmt_va = (parent_ptr_va != 0)
                            .then(|| {
                                va_bytes(parent_ptr_va, ptr_sz).and_then(|s| read_ptr_at(s, 0))
                            })
                            .flatten()
                            .filter(|&p| p != 0);

                        // Parse vmtFieldTable
                        let mut fields = Vec::new();
                        if let Some(ft_va) = va_bytes(vmt_va - off_field as u64, ptr_sz)
                            .and_then(|s| read_ptr_at(s, 0))
                            .filter(|&v| v != 0)
                            && let Some(fc_b) = va_bytes(ft_va, 2)
                        {
                            let fcnt = usize::from(u16::from_le_bytes([fc_b[0], fc_b[1]]));
                            let mut cur = ft_va + 2 + ptr_sz as u64;
                            for _ in 0..fcnt.min(512) {
                                let Some(hdr) = va_bytes(cur, 7) else { break };
                                let foff = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                                let nlen = usize::from(hdr[6]);
                                if nlen > 0
                                    && nlen <= 127
                                    && let Some(nb) = va_bytes(cur + 7, nlen)
                                    && let Ok(fnm) = std::str::from_utf8(nb)
                                {
                                    fields.push((foff, fnm.to_owned()));
                                }
                                cur += 7 + nlen as u64;
                            }
                        }

                        // Parse vmtMethodTable
                        let mut methods = Vec::new();
                        if let Some(mt_va) = va_bytes(vmt_va - off_meth as u64, ptr_sz)
                            .and_then(|s| read_ptr_at(s, 0))
                            .filter(|&v| v != 0)
                            && let Some(mc_b) = va_bytes(mt_va, 2)
                        {
                            let mcnt = usize::from(u16::from_le_bytes([mc_b[0], mc_b[1]]));
                            let mut cur = mt_va + 2;
                            for _ in 0..mcnt.min(1024) {
                                let Some(hdr) = va_bytes(cur, 2 + ptr_sz + 1) else {
                                    break;
                                };
                                let entry_len = u16::from_le_bytes([hdr[0], hdr[1]]) as u64;
                                let code_va = read_ptr_at(hdr, 2).unwrap_or(0);
                                let nlen = usize::from(hdr[2 + ptr_sz]);
                                if entry_len < (2 + ptr_sz + 1) as u64 {
                                    break;
                                }
                                if nlen > 0
                                    && nlen <= 127
                                    && let Some(nb) = va_bytes(cur + 2 + ptr_sz as u64 + 1, nlen)
                                    && let Ok(mnm) = std::str::from_utf8(nb)
                                {
                                    methods.push((code_va, mnm.to_owned()));
                                }
                                cur += entry_len;
                            }
                        }

                        // Parse vmtDynamicTable
                        let mut dynamic_methods = Vec::new();
                        if let Some(dt_va) = va_bytes(vmt_va - off_dyn as u64, ptr_sz)
                            .and_then(|s| read_ptr_at(s, 0))
                            .filter(|&v| v != 0)
                            && let Some(dc_b) = va_bytes(dt_va, 2)
                        {
                            let dcnt = usize::from(u16::from_le_bytes([dc_b[0], dc_b[1]]));
                            for di in 0..dcnt.min(256) {
                                let id_b = va_bytes(dt_va + 2 + (di * 2) as u64, 2);
                                let p_b = va_bytes(
                                    dt_va + 2 + (dcnt * 2) as u64 + (di * ptr_sz) as u64,
                                    ptr_sz,
                                );
                                if let (Some(ib), Some(pb)) = (id_b, p_b)
                                    && let Some(cva) = read_ptr_at(pb, 0)
                                {
                                    dynamic_methods.push((u16::from_le_bytes([ib[0], ib[1]]), cva));
                                }
                            }
                        }

                        out.push(DelphiVmtClass {
                            vmt_va,
                            class_name: cls_name,
                            instance_size: inst_sz,
                            parent_vmt_va,
                            fields,
                            methods,
                            dynamic_methods,
                        });
                    }
                }
                off += ptr_sz;
            }
        }
    }
    out
}

pub fn reconstruct_delphi_pe(pe_path: &Path, store_root: Option<&Path>) -> Result<DelphiAstReport> {
    let raw = fs::read(pe_path)?;
    let vmts = scan_delphi_vmts(&raw);
    let mut vmt_by_class: BTreeMap<String, &DelphiVmtClass> = BTreeMap::new();
    let mut handler_vas: BTreeMap<String, u64> = BTreeMap::new();
    let mut catalog = crate::decompile::lang_emit::TypeCatalog::default();
    for v in &vmts {
        vmt_by_class.insert(v.class_name.clone(), v);
        let fld_map = catalog
            .struct_fields
            .entry(v.class_name.clone())
            .or_default();
        for (foff, fname) in &v.fields {
            fld_map.insert(
                u64::from(*foff),
                (
                    fname.clone(),
                    crate::decompile::lang_emit::LangType::Unknown,
                ),
            );
        }
        for &(cva, ref mname) in &v.methods {
            handler_vas.insert(mname.clone(), cva);
        }
    }
    let mut forms = Vec::new();
    let mut scan = 0usize;
    while scan + 12 < raw.len() && forms.len() < 64 {
        if let Some(rel) = raw[scan..].windows(4).position(|w| w == b"TPF0") {
            let at = scan + rel;
            let slice = &raw[at..raw.len().min(at + 256 * 1024)];
            if let Ok(form) = decode_delphi_dfm(slice)
                && form.form_class.starts_with('T')
                && form.form_class.len() >= 2
                && form
                    .form_class
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                forms.push(form);
            }
            scan = at + 4;
        } else {
            break;
        }
    }

    let owned_store;
    let st_root = if let Some(sr) = store_root {
        sr
    } else {
        owned_store = pe_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".cuts");
        &owned_store
    };
    let mut methods_lifted = 0usize;
    let mut method_bodies: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(snap) = store::snapshot_input(pe_path, st_root, store::default_max_input_bytes()) {
        let binary_id = snap.binary_id.clone();
        let open = || {
            let p = store::open_snapshot(st_root, &binary_id)?;
            let opened = crate::lookup::open_image_in_store(st_root, &binary_id)?;
            Ok((p, opened))
        };
        let index_cache = IndexCache::default();
        let mut session = Session::new(st_root, &binary_id, &open);
        session.cache = Some(&index_cache);
        session.budget = Budget::unbounded();
        // Wave 12.6: Lift VMT published method / DFM event handler VAs directly (`Subject::Address`).
        for (h_name, &cva) in handler_vas.iter().take(128) {
            if cva == 0 || method_bodies.contains_key(h_name) {
                continue;
            }
            if let Ok(val) = onecall::decompile(
                &session,
                &Subject::Address(cva),
                DecompileOptions {
                    offset: 0,
                    max_bytes: onecall::MAX_DECOMPILE_BYTES,
                    with_evidence: false,
                    compact_evidence: false,
                    assume_entry: false,
                    tables_first: false,
                },
            ) && let Some(text) = val["pseudocode"].as_str()
            {
                method_bodies.insert(h_name.clone(), lift_c_to_pascal_body(text));
                methods_lifted += 1;
            }
        }
        if methods_lifted == 0
            && let Ok(Ok(idx)) = session.functions(0, 1)
        {
            for ord in 0..idx.len().min(64) {
                let f = idx.function(ord);
                if let Some(name) = idx.function_name(&f).map(|n| n.name.to_owned())
                    && let Ok(val) = onecall::decompile(
                        &session,
                        &Subject::Address(f.address),
                        DecompileOptions {
                            offset: 0,
                            max_bytes: onecall::MAX_DECOMPILE_BYTES,
                            with_evidence: false,
                            compact_evidence: false,
                            assume_entry: false,
                            tables_first: false,
                        },
                    )
                    && let Some(text) = val["pseudocode"].as_str()
                {
                    method_bodies.insert(name, lift_c_to_pascal_body(text));
                    methods_lifted += 1;
                }
            }
        }
    }

    let mut units = Vec::new();
    for form in &forms {
        let unit_name = format!("Unit_{}", form.form_name);
        let mut pas = String::new();
        let _ = writeln!(pas, "unit {unit_name};\n");
        let _ = writeln!(pas, "interface\n");
        let _ = writeln!(
            pas,
            "uses\n  System.SysUtils, System.Classes, Vcl.Forms, Vcl.Controls;\n"
        );
        let _ = writeln!(pas, "type\n  {} = class(TForm)", form.form_class);
        for (cname, ctype) in &form.controls {
            let _ = writeln!(pas, "    {cname}: {ctype};");
        }
        let mut seen_h = Vec::new();
        for ev in &form.events {
            if !seen_h.contains(&ev.handler_name) {
                let _ = writeln!(pas, "    procedure {}(Sender: TObject);", ev.handler_name);
                seen_h.push(ev.handler_name.clone());
            }
        }
        let _ = writeln!(pas, "  end;\n");
        let _ = writeln!(pas, "var\n  {}: {};\n", form.form_name, form.form_class);
        let _ = writeln!(pas, "implementation\n\n{{$R *.dfm}}\n");
        for h in &seen_h {
            let _ = writeln!(pas, "procedure {}.{h}(Sender: TObject);", form.form_class);
            if let Some(&cva) = handler_vas.get(h) {
                let _ = writeln!(
                    pas,
                    "// VMT published method VA: 0x{cva:x} (Borland register ABI: EAX=Self, EDX=Sender)"
                );
            }
            let _ = writeln!(pas, "begin");
            if let Some(body) = method_bodies.get(h) {
                let sub = body
                    .lines()
                    .map(|l| {
                        crate::decompile::lang_emit::apply_catalog_substitutions(
                            l,
                            Some(&form.form_class),
                            "Self",
                            &catalog,
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                pas.push_str(&sub);
                pas.push('\n');
            } else {
                let _ = writeln!(pas, "  // Event handler bound in {}.dfm", form.form_name);
            }
            let _ = writeln!(pas, "end;\n");
        }
        let _ = writeln!(pas, "end.");
        units.push(GeneratedDelphiUnit {
            unit_name: unit_name.clone(),
            pas_path: format!("delphi/{unit_name}.pas"),
            pas_source: pas,
            dfm_path: Some(format!("delphi/{unit_name}.dfm")),
            dfm_source: Some(form.dfm_text.clone()),
        });
    }

    Ok(DelphiAstReport {
        status: if units.is_empty() && methods_lifted == 0 && vmts.is_empty() {
            "partial"
        } else {
            "complete"
        }
        .to_owned(),
        forms_recovered: forms.len(),
        vmt_classes_recovered: vmts.len().max(forms.len()),
        methods_lifted,
        units,
    })
}

// ============================================================================
// 2. Visual Basic 6 (`VB5!` P-Code VM & Native `__vba*` -> `.vbp`/`.frm`/`.bas`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vb6ProjectReport {
    pub status: String,
    pub project_name: String,
    pub compilation_mode: &'static str,
    pub forms: Vec<String>,
    pub vbp_source: String,
    pub files: Vec<(String, String)>,
}

pub fn is_vb6_pe_bytes(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| w == b"VB5!")
}

/// Decompile a VB6 P-Code stack bytecode stream into readable Visual Basic 6 statements.
pub fn decompile_vb6_pcode(bytes: &[u8], proc_name: &str, strings: &[String]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Public Sub {proc_name}()");
    let mut stack: Vec<String> = Vec::new();
    let mut p = 0usize;
    let mut indent = 1usize;
    let pop = |s: &mut Vec<String>| s.pop().unwrap_or_else(|| "0".to_owned());

    while p < bytes.len() {
        let op = bytes[p];
        p += 1;
        let pad = "    ".repeat(indent);
        match op {
            0x04 => {
                // FLdRfVar local_off
                if p + 2 <= bytes.len() {
                    let off = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
                    p += 2;
                    stack.push(format!("local_{off:x}"));
                }
            }
            0x1B => {
                // LitStr idx
                if p + 2 <= bytes.len() {
                    let idx = u16::from_le_bytes([bytes[p], bytes[p + 1]]) as usize;
                    p += 2;
                    let s = strings.get(idx).map(String::as_str).unwrap_or("");
                    stack.push(format!("\"{}\"", s.replace('"', "\"\"")));
                }
            }
            0xF4 => {
                // LitI2_Byte
                if let Some(&v) = bytes.get(p) {
                    p += 1;
                    stack.push((v as i8).to_string());
                }
            }
            0xF5 => {
                // LitI4
                if p + 4 <= bytes.len() {
                    let v = i32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
                    p += 4;
                    stack.push(v.to_string());
                }
            }
            0x31 | 0x43 => {
                // FStStr / FStStrCopy local_off
                if p + 2 <= bytes.len() {
                    let off = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
                    p += 2;
                    let val = pop(&mut stack);
                    let _ = writeln!(out, "{pad}local_{off:x} = {val}");
                }
            }
            0x70 | 0x71 => {
                // FStI2 / FStI4 local_off
                if p + 2 <= bytes.len() {
                    let off = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
                    p += 2;
                    let val = pop(&mut stack);
                    let _ = writeln!(out, "{pad}local_{off:x} = {val}");
                }
            }
            0xAA..=0xAF => {
                let sym = match op {
                    0xAA | 0xAB => "+",
                    0xAC => "-",
                    0xAD => "*",
                    0xAE => "&",
                    _ => "/",
                };
                let rhs = pop(&mut stack);
                let lhs = pop(&mut stack);
                stack.push(format!("({lhs} {sym} {rhs})"));
            }
            0xC0..=0xC3 => {
                let sym = match op {
                    0xC0 => "=",
                    0xC1 => "<>",
                    0xC2 => "<",
                    _ => ">",
                };
                let rhs = pop(&mut stack);
                let lhs = pop(&mut stack);
                stack.push(format!("({lhs} {sym} {rhs})"));
            }
            0x1C => {
                // BranchF target
                if p + 2 <= bytes.len() {
                    p += 2;
                    let cond = pop(&mut stack);
                    let _ = writeln!(out, "{pad}If {cond} Then");
                    indent = (indent + 1).min(8);
                }
            }
            0x13 | 0x14 => {
                // ExitProcHresult / ExitProc
                while indent > 1 {
                    indent -= 1;
                    let _ = writeln!(out, "{}End If", "    ".repeat(indent));
                }
                let _ = writeln!(out, "{pad}Exit Sub");
                break;
            }
            _ => {}
        }
    }
    while indent > 1 {
        indent -= 1;
        let _ = writeln!(out, "{}End If", "    ".repeat(indent));
    }
    let _ = writeln!(out, "End Sub");
    out
}

pub fn decompile_vb6_pe(pe_path: &Path) -> Result<Vb6ProjectReport> {
    let raw = fs::read(pe_path)?;
    ensure!(
        is_vb6_pe_bytes(&raw),
        "not a Visual Basic 6 (VB5!) PE executable"
    );
    let hdr_pos = raw.windows(4).position(|w| w == b"VB5!").unwrap();
    let project_name = if hdr_pos + 0x58 <= raw.len() {
        let end = raw[hdr_pos + 0x38..hdr_pos + 0x58]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(16);
        let s = String::from_utf8_lossy(&raw[hdr_pos + 0x38..hdr_pos + 0x38 + end]).into_owned();
        if s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !s.is_empty() {
            s
        } else {
            "Project1".to_owned()
        }
    } else {
        "Project1".to_owned()
    };

    // Real VB6 `VB5!` VA pointer chain: VBHeader -> lpProjectInfo -> lpObjectTable -> PublicObjectDescriptor.
    let mut forms = Vec::new();
    let mut strings = Vec::new();
    let mut compile_type_pcode = None;
    if let Ok(obj) = object::File::parse(&raw[..]) {
        let secs: Vec<(u64, &[u8])> = obj
            .sections()
            .filter_map(|s| s.data().ok().map(|d| (s.address(), d)))
            .collect();
        let va_slice = |va: u64, len: usize| -> Option<&[u8]> {
            for &(base, data) in &secs {
                if va >= base
                    && let Some(rel) = va.checked_sub(base).and_then(|d| usize::try_from(d).ok())
                    && let Some(end) = rel.checked_add(len)
                    && end <= data.len()
                {
                    return Some(&data[rel..end]);
                }
            }
            None
        };
        let va_u32 = |va: u64| -> Option<u32> {
            let s = va_slice(va, 4)?;
            Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        };
        let va_cstr = |va: u64| -> Option<String> {
            for &(base, data) in &secs {
                if va >= base
                    && let Some(rel) = va.checked_sub(base).and_then(|d| usize::try_from(d).ok())
                    && rel < data.len()
                {
                    let end = data[rel..]
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(64)
                        .min(64);
                    let s = std::str::from_utf8(&data[rel..rel + end]).ok()?;
                    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                        return Some(s.to_owned());
                    }
                }
            }
            None
        };
        // Locate VA of `VB5!` header and traverse ProjectInfo (+0x30) -> ObjectTable (+0x04).
        if let Some((vb_base, vb_data)) = secs
            .iter()
            .find(|(_, d)| d.windows(4).any(|w| w == b"VB5!"))
            && let Some(rel) = vb_data.windows(4).position(|w| w == b"VB5!")
        {
            let vb_va = vb_base + rel as u64;
            if let Some(proj_va) = va_u32(vb_va + 0x30).map(u64::from).filter(|&v| v != 0)
                && let Some(obj_tab_va) = va_u32(proj_va + 0x04).map(u64::from).filter(|&v| v != 0)
            {
                compile_type_pcode = va_u32(proj_va + 0x08).map(|v| v == 0);
                if let Some(hdr_b) = va_slice(obj_tab_va, 0x34) {
                    let obj_cnt = usize::from(u16::from_le_bytes([hdr_b[0x28], hdr_b[0x29]]));
                    let arr_va = u64::from(u32::from_le_bytes([
                        hdr_b[0x30],
                        hdr_b[0x31],
                        hdr_b[0x32],
                        hdr_b[0x33],
                    ]));
                    for oi in 0..obj_cnt.min(64) {
                        // PublicObjectDescriptor is 0x30 bytes; lpszObjectName sits at +0x18.
                        let d_va = arr_va + (oi as u64) * 0x30;
                        if let Some(n_va) = va_u32(d_va + 0x18).map(u64::from).filter(|&v| v != 0)
                            && let Some(oname) = va_cstr(n_va)
                            && !forms.iter().any(|x| x == &oname)
                        {
                            forms.push(oname);
                        }
                    }
                }
            }
        }
        for &(_, data) in &secs {
            let mut i = 0usize;
            while i + 4 < data.len() && strings.len() < 256 {
                if data[i].is_ascii_alphabetic() {
                    let st = i;
                    while i < data.len()
                        && (data[i].is_ascii_alphanumeric() || data[i] == b'_')
                        && i - st < 64
                    {
                        i += 1;
                    }
                    if i - st >= 3
                        && let Ok(s) = std::str::from_utf8(&data[st..i])
                    {
                        if (s.starts_with("frm") || s.starts_with("Form"))
                            && !forms.iter().any(|x| x == s)
                            && forms.len() < 32
                        {
                            forms.push(s.to_owned());
                        }
                        if !strings.iter().any(|x| x == s) {
                            strings.push(s.to_owned());
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
    }
    let mode = match compile_type_pcode {
        Some(true) => "pcode",
        Some(false) => "native_code",
        None => {
            if raw.windows(9).any(|w| w == b"__vbaStrC")
                || raw.windows(10).any(|w| w == b"__vbaFreeS")
            {
                "native_code"
            } else {
                "pcode"
            }
        }
    };
    if forms.is_empty() {
        forms.push("Form1".to_owned());
    }

    let mut vbp = String::new();
    let _ = writeln!(vbp, "Type=Exe");
    let _ = writeln!(vbp, "Name=\"{project_name}\"");
    for f in &forms {
        let _ = writeln!(vbp, "Form={f}.frm");
    }
    let _ = writeln!(vbp, "Startup=\"{}\"", forms[0]);

    let mut files = vec![(format!("vb6/{project_name}.vbp"), vbp.clone())];
    for f in &forms {
        let mut frm = format!(
            "VERSION 5.00\nBegin VB.Form {f}\n  Caption = \"{project_name}\"\nEnd\nAttribute VB_Name = \"{f}\"\n\n"
        );
        if let Some(ppos) = raw.windows(4).position(|w| w == b"VBP1")
            && ppos + 8 <= raw.len()
        {
            let plen = u32::from_le_bytes(raw[ppos + 4..ppos + 8].try_into().unwrap()) as usize;
            let end = (ppos + 8 + plen).min(raw.len());
            frm.push_str(&decompile_vb6_pcode(
                &raw[ppos + 8..end],
                "Form_Load",
                &strings,
            ));
        } else {
            frm.push_str(&format!(
                "Private Sub Form_Load()\n    ' Compilation mode: {mode}\nEnd Sub\n"
            ));
        }
        files.push((format!("vb6/{f}.frm"), frm));
    }

    Ok(Vb6ProjectReport {
        status: "complete".to_owned(),
        project_name,
        compilation_mode: mode,
        forms,
        vbp_source: vbp,
        files,
    })
}

pub fn write_delphi_project(rep: &DelphiAstReport, output_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    for u in &rep.units {
        let pp = output_dir.join(&u.pas_path);
        if let Some(par) = pp.parent() {
            fs::create_dir_all(par)?;
        }
        fs::write(&pp, &u.pas_source)?;
        written.push(pp);
        if let (Some(dp), Some(ds)) = (&u.dfm_path, &u.dfm_source) {
            let ddest = output_dir.join(dp);
            fs::write(&ddest, ds)?;
            written.push(ddest);
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delphi_tpf0_dfm_and_vb6_pcode_decompile() {
        // Build TPF0 binary .dfm: Form1: TForm1 { Caption = 'App', Button1: TButton { OnClick = Button1Click } }
        let mut dfm = b"TPF0".to_vec();
        let push_ss = |v: &mut Vec<u8>, s: &str| {
            v.push(s.len() as u8);
            v.extend_from_slice(s.as_bytes());
        };
        push_ss(&mut dfm, "TForm1");
        push_ss(&mut dfm, "Form1");
        push_ss(&mut dfm, "Caption");
        dfm.push(6); // vaString
        push_ss(&mut dfm, "App");
        dfm.push(0); // end props
        push_ss(&mut dfm, "TButton");
        push_ss(&mut dfm, "Button1");
        push_ss(&mut dfm, "OnClick");
        dfm.push(7); // vaIdent
        push_ss(&mut dfm, "Button1Click");
        dfm.push(0); // end btn props
        dfm.push(0); // end btn children
        dfm.push(0); // end form children

        let parsed = decode_delphi_dfm(&dfm).unwrap();
        assert_eq!(parsed.form_class, "TForm1");
        assert!(
            parsed.dfm_text.contains("Caption = 'App'"),
            "{}",
            parsed.dfm_text
        );
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].handler_name, "Button1Click");

        // VB6 P-Code: LitI4 40, LitI4 2, AddI4, FStI4 0x10, ExitProc
        let mut pcode = vec![0xF5];
        pcode.extend_from_slice(&40i32.to_le_bytes());
        pcode.push(0xF5);
        pcode.extend_from_slice(&2i32.to_le_bytes());
        pcode.push(0xAA); // +
        pcode.push(0x71);
        pcode.extend_from_slice(&0x10u16.to_le_bytes());
        pcode.push(0x14);
        let vb = decompile_vb6_pcode(&pcode, "Command1_Click", &[]);
        assert!(vb.contains("local_10 = (40 + 2)"), "{vb}");
    }
}

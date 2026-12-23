//! Apple Platform Bundle (`.ipa` / `.app`), `bplist00` Plist, Entitlements, FairPlay DRM Detector,
//! Swift / Objective-C High-Level AST Reconstructor & 2-Way Ad-Hoc `.ipa` Repacker.
//!
//! 100% Pure Safe Rust (0 new crates, zero `unsafe`). Strictly respects FairPlay DRM:
//! encrypted `LC_ENCRYPTION_INFO[_64]` (`cryptid != 0`) payloads are detected and flagged
//! (`fairplay_encrypted: true`), never decrypted or bypassed.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::image::Image;
use crate::macho_fixups;
use crate::macho_meta::{self, MachoMeta};
use crate::objc::{self, ObjcMetadata};
use crate::oss_resolver::OssPolicy;
use crate::reconstruct;
use crate::store;
use crate::swift::{self, SwiftMetadata};

const MAX_BPLIST_BYTES: usize = 32 * 1024 * 1024;
const MAX_BPLIST_OBJECTS: usize = 262_144;
const MAX_BPLIST_DEPTH: usize = 48;
const MAX_ZIP_ENTRIES: usize = 4_096;
const MAX_APPLE_FILE_BYTES: u64 = 128 * 1024 * 1024;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC_BE: u32 = 0xcafe_babe;
const FAT_MAGIC_64_BE: u32 = 0xcafe_babf;

const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_DYLIB: u32 = 0x0c;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;

const CS_SUPERBLOB_MAGIC: u32 = 0xfade_0cc0;
const CS_ENTITLEMENTS_MAGIC: u32 = 0xfade_7171;
const CS_DER_ENTITLEMENTS_MAGIC: u32 = 0xfade_7172;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ApplePlistValue {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    String(String),
    DataBase64(String),
    DateSeconds(f64),
    Uid(u64),
    Array(Vec<ApplePlistValue>),
    Dict(Vec<(String, ApplePlistValue)>),
}

impl ApplePlistValue {
    pub fn as_dict(&self) -> Option<&[(String, ApplePlistValue)]> {
        match self {
            Self::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&ApplePlistValue> {
        self.as_dict()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn collect_strings(&self, out: &mut Vec<String>, limit: usize) {
        if out.len() >= limit {
            return;
        }
        match self {
            Self::String(s) => {
                if !s.is_empty() && out.len() < limit {
                    out.push(s.clone());
                }
            }
            Self::Array(items) => {
                for it in items {
                    it.collect_strings(out, limit);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            Self::Dict(pairs) => {
                for (_, v) in pairs {
                    v.collect_strings(out, limit);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn is_bplist(bytes: &[u8]) -> bool {
    bytes.len() >= 40 && bytes.starts_with(b"bplist00")
}

fn read_be_uint(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
    }
    Some(acc)
}

fn parse_bplist_int_at(bytes: &[u8], pos: usize) -> Option<(u64, usize)> {
    let marker = *bytes.get(pos)?;
    if (marker & 0xf0) != 0x10 {
        return None;
    }
    let byte_len = 1usize << (marker & 0x0f);
    let end = pos.checked_add(1 + byte_len)?;
    let slice = bytes.get(pos + 1..end)?;
    if byte_len <= 8 {
        Some((read_be_uint(slice)?, 1 + byte_len))
    } else if byte_len == 16 {
        let lo = read_be_uint(&slice[8..16])?;
        Some((lo, 17))
    } else {
        None
    }
}

fn parse_bplist_count(bytes: &[u8], pos: usize, low_nibble: u8) -> Option<(usize, usize)> {
    if low_nibble != 0x0f {
        return Some((usize::from(low_nibble), 1));
    }
    let (v, consumed) = parse_bplist_int_at(bytes, pos + 1)?;
    let cnt = usize::try_from(v).ok()?;
    Some((cnt, 1 + consumed))
}

fn decode_bplist_object(
    bytes: &[u8],
    offsets: &[usize],
    ref_size: usize,
    data_end: usize,
    obj_idx: usize,
    depth: usize,
    visiting: &mut BTreeSet<usize>,
) -> Result<ApplePlistValue> {
    ensure!(depth < MAX_BPLIST_DEPTH, "bplist recursion depth exceeded");
    ensure!(
        visiting.insert(obj_idx),
        "cyclic bplist object reference {obj_idx}"
    );
    let off = *offsets
        .get(obj_idx)
        .with_context(|| format!("bplist object index {obj_idx} out of bounds"))?;
    ensure!(
        off >= 8 && off < data_end,
        "bplist object offset 0x{off:x} out of bounds"
    );
    let marker = *bytes.get(off).context("truncated bplist marker")?;
    let high = marker & 0xf0;
    let low = marker & 0x0f;

    let res = match high {
        0x00 => match low {
            0x00 | 0x0f => ApplePlistValue::Null,
            0x08 => ApplePlistValue::Bool(false),
            0x09 => ApplePlistValue::Bool(true),
            other => bail!("unsupported bplist simple marker 0x{other:02x}"),
        },
        0x10 => {
            let byte_len = 1usize << low;
            ensure!(byte_len <= 16, "oversized bplist integer {byte_len}");
            let raw = bytes
                .get(off + 1..off + 1 + byte_len)
                .context("truncated bplist int")?;
            let val = if byte_len <= 8 {
                let mut padded = [0u8; 8];
                padded[8 - byte_len..].copy_from_slice(raw);
                if byte_len == 8 && (raw[0] & 0x80) != 0 {
                    i64::from_be_bytes(padded)
                } else {
                    i64::try_from(read_be_uint(raw).unwrap_or(0)).unwrap_or(i64::MAX)
                }
            } else {
                i128::from_be_bytes(raw.try_into().unwrap()) as i64
            };
            ApplePlistValue::Int(val)
        }
        0x20 => {
            let byte_len = 1usize << low;
            let raw = bytes
                .get(off + 1..off + 1 + byte_len)
                .context("truncated bplist real")?;
            let v = match byte_len {
                4 => f64::from(f32::from_be_bytes(raw.try_into().unwrap())),
                8 => f64::from_be_bytes(raw.try_into().unwrap()),
                _ => bail!("invalid bplist real size {byte_len}"),
            };
            ApplePlistValue::Real(v)
        }
        0x30 => {
            ensure!(low == 0x03, "unsupported bplist date tag 0x{marker:02x}");
            let raw = bytes
                .get(off + 1..off + 9)
                .context("truncated bplist date")?;
            ApplePlistValue::DateSeconds(f64::from_be_bytes(raw.try_into().unwrap()))
        }
        0x40 => {
            let (cnt, hdr) =
                parse_bplist_count(bytes, off, low).context("invalid bplist data len")?;
            let raw = bytes
                .get(off + hdr..off + hdr + cnt)
                .context("truncated bplist data")?;
            ApplePlistValue::DataBase64(base64::engine::general_purpose::STANDARD.encode(raw))
        }
        0x50 => {
            let (cnt, hdr) =
                parse_bplist_count(bytes, off, low).context("invalid bplist ascii len")?;
            let raw = bytes
                .get(off + hdr..off + hdr + cnt)
                .context("truncated bplist ascii")?;
            ApplePlistValue::String(String::from_utf8_lossy(raw).into_owned())
        }
        0x60 => {
            let (cnt, hdr) =
                parse_bplist_count(bytes, off, low).context("invalid bplist utf16 len")?;
            let byte_cnt = cnt.checked_mul(2).context("utf16 length overflow")?;
            let raw = bytes
                .get(off + hdr..off + hdr + byte_cnt)
                .context("truncated bplist utf16")?;
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            ApplePlistValue::String(String::from_utf16_lossy(&units))
        }
        0x80 => {
            let byte_len = usize::from(low) + 1;
            let raw = bytes
                .get(off + 1..off + 1 + byte_len)
                .context("truncated uid")?;
            ApplePlistValue::Uid(read_be_uint(raw).unwrap_or(0))
        }
        0xa0 | 0xc0 => {
            let (cnt, hdr) =
                parse_bplist_count(bytes, off, low).context("invalid bplist array len")?;
            ensure!(cnt <= MAX_BPLIST_OBJECTS, "bplist array too large");
            let refs_start = off + hdr;
            let refs_bytes = cnt.checked_mul(ref_size).context("bplist array overflow")?;
            let refs_slice = bytes
                .get(refs_start..refs_start + refs_bytes)
                .context("truncated bplist array refs")?;
            let mut items = Vec::with_capacity(cnt.min(1024));
            for i in 0..cnt {
                let child_idx = read_be_uint(&refs_slice[i * ref_size..(i + 1) * ref_size])
                    .context("bad array ref")? as usize;
                items.push(decode_bplist_object(
                    bytes,
                    offsets,
                    ref_size,
                    data_end,
                    child_idx,
                    depth + 1,
                    visiting,
                )?);
            }
            ApplePlistValue::Array(items)
        }
        0xd0 => {
            let (cnt, hdr) =
                parse_bplist_count(bytes, off, low).context("invalid bplist dict len")?;
            ensure!(cnt <= MAX_BPLIST_OBJECTS / 2, "bplist dict too large");
            let refs_start = off + hdr;
            let total_refs = cnt
                .checked_mul(2)
                .and_then(|n| n.checked_mul(ref_size))
                .context("bplist dict overflow")?;
            let refs_slice = bytes
                .get(refs_start..refs_start + total_refs)
                .context("truncated bplist dict refs")?;
            let mut entries = Vec::with_capacity(cnt.min(512));
            for i in 0..cnt {
                let k_off = i * ref_size;
                let v_off = (cnt + i) * ref_size;
                let k_idx = read_be_uint(&refs_slice[k_off..k_off + ref_size])
                    .context("bad dict key ref")? as usize;
                let v_idx = read_be_uint(&refs_slice[v_off..v_off + ref_size])
                    .context("bad dict val ref")? as usize;
                let key_val = decode_bplist_object(
                    bytes,
                    offsets,
                    ref_size,
                    data_end,
                    k_idx,
                    depth + 1,
                    visiting,
                )?;
                let key_str = match key_val {
                    ApplePlistValue::String(s) => s,
                    ApplePlistValue::Int(i) => i.to_string(),
                    other => format!("{other:?}"),
                };
                let val = decode_bplist_object(
                    bytes,
                    offsets,
                    ref_size,
                    data_end,
                    v_idx,
                    depth + 1,
                    visiting,
                )?;
                entries.push((key_str, val));
            }
            ApplePlistValue::Dict(entries)
        }
        _ => bail!("unsupported bplist object tag 0x{marker:02x}"),
    };
    visiting.remove(&obj_idx);
    Ok(res)
}

pub fn decode_bplist(bytes: &[u8]) -> Result<ApplePlistValue> {
    ensure!(bytes.len() <= MAX_BPLIST_BYTES, "bplist exceeds 32 MiB cap");
    ensure!(is_bplist(bytes), "missing bplist00 magic");
    let trailer = &bytes[bytes.len() - 32..];
    let offset_int_size = usize::from(trailer[6]);
    let object_ref_size = usize::from(trailer[7]);
    ensure!(
        matches!(offset_int_size, 1 | 2 | 4 | 8) && matches!(object_ref_size, 1 | 2 | 4 | 8),
        "invalid bplist trailer sizes ({offset_int_size}, {object_ref_size})"
    );
    let num_objects = u64::from_be_bytes(trailer[8..16].try_into().unwrap()) as usize;
    let top_object = u64::from_be_bytes(trailer[16..24].try_into().unwrap()) as usize;
    let offset_table_offset = u64::from_be_bytes(trailer[24..32].try_into().unwrap()) as usize;
    ensure!(
        num_objects > 0 && num_objects <= MAX_BPLIST_OBJECTS,
        "invalid object count"
    );
    ensure!(top_object < num_objects, "top_object out of bounds");
    let table_bytes = num_objects
        .checked_mul(offset_int_size)
        .context("offset table overflow")?;
    ensure!(
        offset_table_offset >= 8
            && offset_table_offset.saturating_add(table_bytes) <= bytes.len() - 32,
        "offset table out of bounds"
    );
    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let s = offset_table_offset + i * offset_int_size;
        let off = read_be_uint(&bytes[s..s + offset_int_size]).unwrap_or(0) as usize;
        offsets.push(off);
    }
    let mut visiting = BTreeSet::new();
    decode_bplist_object(
        bytes,
        &offsets,
        object_ref_size,
        offset_table_offset,
        top_object,
        0,
        &mut visiting,
    )
}

pub fn decode_xml_plist(xml: &str) -> Result<ApplePlistValue> {
    enum Frame {
        Dict(Vec<(String, ApplePlistValue)>, Option<String>),
        Array(Vec<ApplePlistValue>),
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut frames: Vec<Frame> = Vec::new();
    let mut root: Option<ApplePlistValue> = None;
    let mut current_tag = String::new();
    let mut current_text = String::new();
    let mut buf = Vec::new();

    let push_val =
        |frames: &mut Vec<Frame>, root: &mut Option<ApplePlistValue>, v: ApplePlistValue| {
            match frames.last_mut() {
                Some(Frame::Array(arr)) => arr.push(v),
                Some(Frame::Dict(entries, cur_key)) => {
                    if let Some(k) = cur_key.take() {
                        entries.push((k, v));
                    }
                }
                None => *root = Some(v),
            }
        };

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                current_text.clear();
                match tag.as_str() {
                    "dict" => frames.push(Frame::Dict(Vec::new(), None)),
                    "array" => frames.push(Frame::Array(Vec::new())),
                    _ => current_tag = tag,
                }
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match tag.as_str() {
                    "true" => push_val(&mut frames, &mut root, ApplePlistValue::Bool(true)),
                    "false" => push_val(&mut frames, &mut root, ApplePlistValue::Bool(false)),
                    "dict" => push_val(&mut frames, &mut root, ApplePlistValue::Dict(Vec::new())),
                    "array" => push_val(&mut frames, &mut root, ApplePlistValue::Array(Vec::new())),
                    "string" => push_val(
                        &mut frames,
                        &mut root,
                        ApplePlistValue::String(String::new()),
                    ),
                    _ => {}
                }
            }
            Ok(Event::Text(t)) => {
                if let Ok(s) = std::str::from_utf8(t.as_ref()) {
                    current_text.push_str(s);
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match tag.as_str() {
                    "dict" => {
                        if let Some(Frame::Dict(entries, _)) = frames.pop() {
                            push_val(&mut frames, &mut root, ApplePlistValue::Dict(entries));
                        }
                    }
                    "array" => {
                        if let Some(Frame::Array(items)) = frames.pop() {
                            push_val(&mut frames, &mut root, ApplePlistValue::Array(items));
                        }
                    }
                    "key" => {
                        if let Some(Frame::Dict(_, cur_key)) = frames.last_mut() {
                            *cur_key = Some(current_text.trim().to_owned());
                        }
                    }
                    "string" => {
                        push_val(
                            &mut frames,
                            &mut root,
                            ApplePlistValue::String(current_text.trim().to_owned()),
                        );
                    }
                    "integer" => {
                        let v = current_text.trim().parse::<i64>().unwrap_or(0);
                        push_val(&mut frames, &mut root, ApplePlistValue::Int(v));
                    }
                    "real" => {
                        let v = current_text.trim().parse::<f64>().unwrap_or(0.0);
                        push_val(&mut frames, &mut root, ApplePlistValue::Real(v));
                    }
                    "true" => push_val(&mut frames, &mut root, ApplePlistValue::Bool(true)),
                    "false" => push_val(&mut frames, &mut root, ApplePlistValue::Bool(false)),
                    "data" => push_val(
                        &mut frames,
                        &mut root,
                        ApplePlistValue::DataBase64(current_text.trim().to_owned()),
                    ),
                    _ => {}
                }
                current_tag.clear();
                current_text.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => bail!("XML plist parse error: {err}"),
            _ => {}
        }
        buf.clear();
    }
    let _ = current_tag;
    root.context("empty XML plist")
}

pub fn decode_any_plist(bytes: &[u8]) -> Result<ApplePlistValue> {
    if is_bplist(bytes) {
        decode_bplist(bytes)
    } else {
        let s = std::str::from_utf8(bytes).context("plist is not UTF-8 XML")?;
        decode_xml_plist(s)
    }
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn should_strip_plist_key(key: &str, strip_keys: &[&str]) -> bool {
    let lk = key.to_ascii_lowercase();
    strip_keys.iter().any(|s| {
        let ls = s.to_ascii_lowercase();
        lk == ls || lk.contains(&ls)
    })
}

fn render_plist_node(val: &ApplePlistValue, indent: usize, strip_keys: &[&str], out: &mut String) {
    let pad = "\t".repeat(indent);
    match val {
        ApplePlistValue::Null | ApplePlistValue::String(_) => {
            let s = val.as_str().unwrap_or("");
            let _ = writeln!(out, "{pad}<string>{}</string>", escape_xml(s));
        }
        ApplePlistValue::Bool(true) => {
            let _ = writeln!(out, "{pad}<true/>");
        }
        ApplePlistValue::Bool(false) => {
            let _ = writeln!(out, "{pad}<false/>");
        }
        ApplePlistValue::Int(v) => {
            let _ = writeln!(out, "{pad}<integer>{v}</integer>");
        }
        ApplePlistValue::Real(v) => {
            let _ = writeln!(out, "{pad}<real>{v}</real>");
        }
        ApplePlistValue::DateSeconds(s) => {
            let _ = writeln!(out, "{pad}<date>{s}</date>");
        }
        ApplePlistValue::DataBase64(b64) => {
            let _ = writeln!(out, "{pad}<data>{b64}</data>");
        }
        ApplePlistValue::Uid(u) => {
            let _ = writeln!(out, "{pad}<integer>{u}</integer>");
        }
        ApplePlistValue::Array(items) => {
            if items.is_empty() {
                let _ = writeln!(out, "{pad}<array/>");
                return;
            }
            let _ = writeln!(out, "{pad}<array>");
            for it in items {
                render_plist_node(it, indent + 1, strip_keys, out);
            }
            let _ = writeln!(out, "{pad}</array>");
        }
        ApplePlistValue::Dict(pairs) => {
            let kept: Vec<&(String, ApplePlistValue)> = pairs
                .iter()
                .filter(|(k, _)| !should_strip_plist_key(k, strip_keys))
                .collect();
            if kept.is_empty() {
                let _ = writeln!(out, "{pad}<dict/>");
                return;
            }
            let _ = writeln!(out, "{pad}<dict>");
            for (k, v) in kept {
                let _ = writeln!(out, "{pad}\t<key>{}</key>", escape_xml(k));
                render_plist_node(v, indent + 1, strip_keys, out);
            }
            let _ = writeln!(out, "{pad}</dict>");
        }
    }
}

pub fn render_plist_xml(val: &ApplePlistValue, strip_keys: &[&str]) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    out.push_str("<plist version=\"1.0\">\n");
    render_plist_node(val, 0, strip_keys, &mut out);
    out.push_str("</plist>\n");
    out
}

// ---------------------------------------------------------------------------
// Mach-O & Fat Binary Inspection, FairPlay DRM Check & Entitlements Recovery
// ---------------------------------------------------------------------------

pub fn is_fat_macho(bytes: &[u8]) -> bool {
    if bytes.len() < 28 {
        return false;
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != FAT_MAGIC_BE && magic != FAT_MAGIC_64_BE {
        return false;
    }
    let nfat = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if nfat == 0 || nfat > 32 {
        return false;
    }
    let stride = if magic == FAT_MAGIC_64_BE { 32 } else { 20 };
    if bytes.len() < 8 + nfat * stride {
        return false;
    }
    let cputype = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    matches!(
        cputype,
        0x0100_000c | 0x0200_000c | 0x0100_0007 | 0x0100_0012 | 12 | 7 | 18
    )
}

pub fn is_thin_macho(bytes: &[u8]) -> bool {
    if bytes.len() < 28 {
        return false;
    }
    let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(le, MH_MAGIC_64 | MH_MAGIC | MH_CIGAM_64 | MH_CIGAM)
}

pub fn is_macho_or_fat(bytes: &[u8]) -> bool {
    is_thin_macho(bytes) || is_fat_macho(bytes)
}

pub fn extract_preferred_macho_slice(bytes: &[u8]) -> Vec<u8> {
    if is_thin_macho(bytes) || !is_fat_macho(bytes) {
        return bytes.to_vec();
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let nfat = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let is_64 = magic == FAT_MAGIC_64_BE;
    let stride = if is_64 { 32 } else { 20 };
    let mut best: Option<(u8, usize, usize)> = None;
    for i in 0..nfat {
        let base = 8 + i * stride;
        let cpu = u32::from_be_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        let (off, sz) = if is_64 {
            let o = u64::from_be_bytes(bytes[base + 8..base + 16].try_into().unwrap()) as usize;
            let s = u64::from_be_bytes(bytes[base + 16..base + 24].try_into().unwrap()) as usize;
            (o, s)
        } else {
            let o = u32::from_be_bytes(bytes[base + 8..base + 12].try_into().unwrap()) as usize;
            let s = u32::from_be_bytes(bytes[base + 12..base + 16].try_into().unwrap()) as usize;
            (o, s)
        };
        if off.saturating_add(sz) <= bytes.len() && sz >= 28 {
            let prio = match cpu {
                0x0100_000c => 0, // ARM64
                0x0200_000c => 1, // ARM64_32
                0x0100_0007 => 2, // x86_64
                12 => 3,          // ARM32
                _ => 4,
            };
            if best.is_none_or(|(bp, _, _)| prio < bp) {
                best = Some((prio, off, sz));
            }
        }
    }
    if let Some((_, off, sz)) = best {
        bytes[off..off + sz].to_vec()
    } else {
        bytes.to_vec()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MachoSecuritySummary {
    pub is_64: bool,
    pub cputype: u32,
    pub fairplay_encrypted: bool,
    pub cryptid: u32,
    pub cryptoff: u32,
    pub cryptsize: u32,
    pub has_code_signature: bool,
    pub entitlements_xml: Option<String>,
    pub entitlement_keys: Vec<String>,
    pub linked_dylibs: Vec<String>,
    pub mod_init_vas: Vec<u64>,
}

fn r_u32_ord(bytes: &[u8], off: usize, big_endian: bool) -> Option<u32> {
    let s: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(s)
    } else {
        u32::from_le_bytes(s)
    })
}

fn r_u64_ord(bytes: &[u8], off: usize, big_endian: bool) -> Option<u64> {
    let s: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(if big_endian {
        u64::from_be_bytes(s)
    } else {
        u64::from_le_bytes(s)
    })
}

pub fn inspect_macho_headers(raw: &[u8]) -> Option<MachoSecuritySummary> {
    let owned = if is_fat_macho(raw) {
        extract_preferred_macho_slice(raw)
    } else {
        raw.to_vec()
    };
    let slice = owned.as_slice();
    if slice.len() < 32 {
        return None;
    }
    let magic_le = u32::from_le_bytes(slice[0..4].try_into().ok()?);
    let (is_64, be) = match magic_le {
        MH_MAGIC_64 => (true, false),
        MH_CIGAM_64 => (true, true),
        MH_MAGIC => (false, false),
        MH_CIGAM => (false, true),
        _ => return None,
    };
    let mut sum = MachoSecuritySummary {
        is_64,
        cputype: r_u32_ord(slice, 4, be).unwrap_or(0),
        ..Default::default()
    };
    let ncmds = r_u32_ord(slice, 16, be)? as usize;
    let mut cursor = if is_64 { 32 } else { 28 };
    let mut linked_set = BTreeSet::new();
    let mut text_base = 0u64;

    for _ in 0..ncmds.min(4096) {
        let cmd = r_u32_ord(slice, cursor, be)?;
        let cmdsize = r_u32_ord(slice, cursor + 4, be)? as usize;
        if cmdsize < 8 || cursor + cmdsize > slice.len() {
            break;
        }
        match cmd {
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 if cmdsize >= 20 => {
                sum.cryptoff = r_u32_ord(slice, cursor + 8, be).unwrap_or(0);
                sum.cryptsize = r_u32_ord(slice, cursor + 12, be).unwrap_or(0);
                sum.cryptid = r_u32_ord(slice, cursor + 16, be).unwrap_or(0);
                if sum.cryptid != 0 {
                    sum.fairplay_encrypted = true;
                }
            }
            LC_CODE_SIGNATURE if cmdsize >= 16 => {
                sum.has_code_signature = true;
                let dataoff = r_u32_ord(slice, cursor + 8, be).unwrap_or(0) as usize;
                let datasize = r_u32_ord(slice, cursor + 12, be).unwrap_or(0) as usize;
                if dataoff + datasize <= slice.len() && datasize >= 12 {
                    let sig = &slice[dataoff..dataoff + datasize];
                    if let Some(xml) = extract_entitlements_from_codesig(sig) {
                        if let Ok(ApplePlistValue::Dict(pairs)) = decode_xml_plist(&xml) {
                            sum.entitlement_keys = pairs.into_iter().map(|(k, _)| k).collect();
                        }
                        sum.entitlements_xml = Some(xml);
                    }
                }
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
                if cmdsize >= 24 =>
            {
                let str_off = r_u32_ord(slice, cursor + 8, be).unwrap_or(24) as usize;
                if str_off < cmdsize {
                    let raw_s = &slice[cursor + str_off..cursor + cmdsize];
                    let nul = raw_s.iter().position(|&b| b == 0).unwrap_or(raw_s.len());
                    if let Ok(s) = std::str::from_utf8(&raw_s[..nul])
                        && !s.is_empty()
                        && linked_set.insert(s.to_owned())
                    {
                        sum.linked_dylibs.push(s.to_owned());
                    }
                }
            }
            LC_SEGMENT_64 if is_64 && cmdsize >= 72 => {
                let segname = fixed_name(&slice[cursor + 8..cursor + 24]);
                let vmaddr = r_u64_ord(slice, cursor + 24, be).unwrap_or(0);
                if segname == "__TEXT" {
                    text_base = vmaddr;
                }
                let nsects = r_u32_ord(slice, cursor + 64, be).unwrap_or(0) as usize;
                for si in 0..nsects.min(512) {
                    let soff = cursor + 72 + si * 80;
                    if soff + 80 > cursor + cmdsize {
                        break;
                    }
                    let secname = fixed_name(&slice[soff..soff + 16]);
                    let s_size = r_u64_ord(slice, soff + 40, be).unwrap_or(0) as usize;
                    let s_off = r_u32_ord(slice, soff + 48, be).unwrap_or(0) as usize;
                    if secname == "__mod_init_func" && s_off + s_size <= slice.len() && s_size >= 8
                    {
                        for c in slice[s_off..s_off + s_size].chunks_exact(8) {
                            let va = r_u64_ord(c, 0, be).unwrap_or(0);
                            if va != 0 {
                                sum.mod_init_vas.push(va);
                            }
                        }
                    } else if secname == "__init_offsets"
                        && s_off + s_size <= slice.len()
                        && s_size >= 4
                        && text_base != 0
                    {
                        for c in slice[s_off..s_off + s_size].chunks_exact(4) {
                            let rel = u64::from(r_u32_ord(c, 0, be).unwrap_or(0));
                            if rel != 0 {
                                sum.mod_init_vas.push(text_base.saturating_add(rel));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        cursor += cmdsize;
    }
    Some(sum)
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn extract_entitlements_from_codesig(sig: &[u8]) -> Option<String> {
    if sig.len() < 12 {
        return None;
    }
    let magic = u32::from_be_bytes(sig[0..4].try_into().ok()?);
    if magic != CS_SUPERBLOB_MAGIC {
        return None;
    }
    let count = u32::from_be_bytes(sig[8..12].try_into().ok()?) as usize;
    for i in 0..count.min(32) {
        let entry_off = 12 + i * 8;
        if entry_off + 8 > sig.len() {
            break;
        }
        let blob_off =
            u32::from_be_bytes(sig[entry_off + 4..entry_off + 8].try_into().ok()?) as usize;
        if blob_off + 8 > sig.len() {
            continue;
        }
        let bmagic = u32::from_be_bytes(sig[blob_off..blob_off + 4].try_into().ok()?);
        let blen = u32::from_be_bytes(sig[blob_off + 4..blob_off + 8].try_into().ok()?) as usize;
        if blen < 8 || blob_off + blen > sig.len() {
            continue;
        }
        if bmagic == CS_ENTITLEMENTS_MAGIC {
            return Some(
                String::from_utf8_lossy(&sig[blob_off + 8..blob_off + blen])
                    .trim_matches('\0')
                    .to_owned(),
            );
        } else if bmagic == CS_DER_ENTITLEMENTS_MAGIC && blen > 16 {
            let txt = String::from_utf8_lossy(&sig[blob_off + 8..blob_off + blen]).into_owned();
            if txt.contains("com.apple.") || txt.contains("application-identifier") {
                return Some(txt);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Swift (.swift) & Objective-C (.h/.m) AST Reconstructor & .ipa Bundle Repacker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppleStoryboardBinding {
    pub file: String,
    pub custom_classes: Vec<String>,
    pub strings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppleBundleReport {
    pub status: String,
    pub bundle_id: Option<String>,
    pub bundle_name: Option<String>,
    pub version: Option<String>,
    pub minimum_os_version: Option<String>,
    pub executable_name: Option<String>,
    pub fairplay_encrypted: bool,
    pub unity_ios_detected: bool,
    pub flutter_ios_detected: bool,
    pub entitlements: Vec<String>,
    pub frameworks: Vec<String>,
    pub ats_exception_domains: Vec<String>,
    pub swift_types_count: usize,
    pub objc_classes_count: usize,
    pub swift_files_emitted: usize,
    pub objc_files_emitted: usize,
    pub generated_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpaRepackReport {
    pub status: String,
    pub output_ipa: String,
    pub entries_kept: usize,
    pub entries_stripped: usize,
    pub cleaned_info_plist: bool,
    pub code_resources_written: bool,
}

fn sanitize_swift_ident(raw: &str) -> String {
    let base = raw.rsplit('.').next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "ReconstructedType".into()
    } else if cleaned.as_bytes()[0].is_ascii_digit() {
        format!("T_{cleaned}")
    } else {
        cleaned
    }
}

fn escape_swift_keyword(ident: &str) -> String {
    if matches!(
        ident,
        "case"
            | "default"
            | "class"
            | "struct"
            | "enum"
            | "protocol"
            | "extension"
            | "func"
            | "init"
            | "self"
            | "Self"
            | "let"
            | "var"
            | "in"
            | "for"
            | "while"
            | "switch"
            | "return"
            | "operator"
            | "associatedtype"
            | "typealias"
    ) {
        format!("`{ident}`")
    } else {
        ident.to_owned()
    }
}

fn translate_c_to_swift_lines(c_src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let is_async = c_src.contains("swift_task_switch")
        || c_src.contains("swift_task_alloc")
        || c_src.contains("async_frame");
    if is_async {
        out.push("// [CUTS-SWIFT-ASYNC] Unfolded Swift concurrency task continuation".into());
    }
    for line in c_src.lines().skip(1) {
        let t = line.trim();
        if t.is_empty() || t == "{" || t == "}" {
            continue;
        }
        let mut s = t.trim_end_matches(';').to_owned();
        if s.contains("swift_task_switch") {
            s = format!("await Task.yield() // {s}");
        } else if s.contains("swift_task_alloc") || s.contains("swift_task_dealloc") {
            s = format!("// [async task frame] {s}");
        } else if s.starts_with("swift_retain(")
            || s.starts_with("swift_release(")
            || s.starts_with("swift_bridgeObjectRetain(")
            || s.starts_with("swift_bridgeObjectRelease(")
        {
            s = format!("// [ARC] {s}");
        } else if s.starts_with("return ") {
            s = s
                .replace("(int64_t)", "")
                .replace("(uint64_t)", "")
                .replace("(int32_t)", "");
        } else if s.contains(" = ") {
            s = s
                .replace("uint64_t ", "var ")
                .replace("int64_t ", "var ")
                .replace("uint32_t ", "var ")
                .replace("int32_t ", "var ");
        }
        out.push(s);
    }
    out
}

fn rewrite_objc_selector_line(line: &str) -> String {
    let t = line.trim();
    if let Some(pos) = t.find("objc_msgSend$") {
        let tail = &t[pos + "objc_msgSend$".len()..];
        let sel: String = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'))
            .collect();
        if !sel.is_empty() {
            return format!("[receiver {sel}] /* {t} */");
        }
    }
    t.to_owned()
}

pub fn render_swift_source(
    swift_meta: &SwiftMetadata,
    objc_meta: &ObjcMetadata,
    store_info: Option<(&Path, &str, &Image)>,
    strip_modules: &[String],
    max_functions: usize,
) -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut budget = max_functions;
    let imports: Vec<String> = objc_meta
        .classrefs
        .iter()
        .filter_map(|r| r.target.name().map(str::to_owned))
        .take(8)
        .collect();

    let is_stripped_name = |nm: &str| -> bool {
        strip_modules
            .iter()
            .any(|m| nm.to_ascii_lowercase().contains(&m.to_ascii_lowercase()))
    };

    // Emit `apple/swift/Protocols.swift` from `__swift5_proto` descriptors when available.
    let kept_protocols: Vec<&swift::SwiftProtocol> = swift_meta
        .protocols
        .iter()
        .filter(|p| {
            let q = p
                .qualified_name
                .as_deref()
                .or(p.name.as_deref())
                .unwrap_or("");
            !q.is_empty() && !is_stripped_name(q)
        })
        .collect();
    if !kept_protocols.is_empty() {
        let mut ps = String::from(
            "// Reconstructed Swift Protocol Descriptors (`__swift5_proto`)\nimport Foundation\n\n",
        );
        for proto in kept_protocols {
            let qname = proto
                .qualified_name
                .as_deref()
                .or(proto.name.as_deref())
                .unwrap_or("SwiftProtocol");
            let simple_proto = escape_swift_keyword(&sanitize_swift_ident(qname));
            let _ = writeln!(
                ps,
                "/// @lineage Swift protocol `{qname}` @ 0x{:x} (requirements: {}, signature_requirements: {})",
                proto.address, proto.requirements, proto.requirements_in_signature
            );
            let _ = writeln!(ps, "public protocol {simple_proto} {{");
            for assoc in &proto.associated_types {
                let clean_assoc = escape_swift_keyword(&sanitize_swift_ident(assoc));
                let _ = writeln!(ps, "    associatedtype {clean_assoc}");
            }
            if proto.requirements > 0 {
                let _ = writeln!(
                    ps,
                    "    // {} witness requirement slot(s) in protocol descriptor",
                    proto.requirements
                );
            }
            let _ = writeln!(ps, "}}\n");
        }
        files.push(("apple/swift/Protocols.swift".into(), ps));
    }

    // Index protocol conformances (`__swift5_conform`) and associated types (`__swift5_assocty`) per type.
    let mut direct_conformances: BTreeMap<String, Vec<(String, Option<u64>)>> = BTreeMap::new();
    let mut extension_conformances: BTreeMap<String, Vec<(String, Option<u64>, bool, u32)>> =
        BTreeMap::new();
    for conf in &swift_meta.conformances {
        let (Some(raw_ty), Some(raw_proto)) =
            (conf.conforming_type.as_deref(), conf.protocol.as_deref())
        else {
            continue;
        };
        if is_stripped_name(raw_ty) || is_stripped_name(raw_proto) {
            continue;
        }
        let ty_key = sanitize_swift_ident(raw_ty);
        let proto_simple = escape_swift_keyword(&sanitize_swift_ident(raw_proto));
        if conf.retroactive || conf.conditional_requirements > 0 {
            extension_conformances
                .entry(ty_key)
                .or_default()
                .push((
                    proto_simple,
                    conf.witness_table,
                    conf.retroactive,
                    conf.conditional_requirements,
                ));
        } else {
            let list = direct_conformances.entry(ty_key).or_default();
            if !list.iter().any(|(p, _)| p == &proto_simple) {
                list.push((proto_simple, conf.witness_table));
            }
        }
    }

    let mut assoc_by_type: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for assoc in &swift_meta.associated_types {
        let Some(ct) = assoc
            .conforming_type
            .as_ref()
            .and_then(|t| t.demangled.as_deref().or(Some(t.mangled.as_str())))
        else {
            continue;
        };
        let ty_key = sanitize_swift_ident(ct);
        for (aname, atarget) in &assoc.types {
            let clean_aname = escape_swift_keyword(&sanitize_swift_ident(aname));
            let target_str = atarget
                .as_ref()
                .and_then(|t| {
                    t.demangled
                        .as_deref()
                        .filter(|d| !d.is_empty())
                        .or(Some(t.mangled.as_str()))
                })
                .unwrap_or("Any")
                .to_owned();
            let entry = assoc_by_type.entry(ty_key.clone()).or_default();
            if !entry.iter().any(|(n, _)| n == &clean_aname) {
                entry.push((clean_aname, target_str));
            }
        }
    }

    for ty in &swift_meta.types {
        let qname = ty
            .qualified_name
            .clone()
            .unwrap_or_else(|| format!("SwiftType_{:x}", ty.address));
        let simple = sanitize_swift_ident(&qname);
        if is_stripped_name(&qname) {
            continue;
        }
        let kind_kw = match ty.kind {
            "struct" => "struct",
            "enum" => "enum",
            "protocol" => "protocol",
            _ => "class",
        };
        let mut s = String::new();
        let _ = writeln!(
            s,
            "// Reconstructed by Cuts Anything Apple Swift AST Engine"
        );
        let _ = writeln!(s, "import Foundation");
        if !imports.is_empty() {
            let _ = writeln!(s, "// Referenced runtime classes: {}", imports.join(", "));
        }
        let _ = writeln!(s, "\n/// @lineage Swift `{qname}` @ 0x{:x}", ty.address);

        let mut inheritance_items: Vec<String> = Vec::new();
        if let Some(sc) = ty
            .superclass
            .as_ref()
            .and_then(|sc| sc.demangled.as_ref().or(Some(&sc.mangled)))
            && !sc.is_empty()
        {
            inheritance_items.push(sc.clone());
        }
        if let Some(confs) = direct_conformances.get(&simple) {
            for (proto_name, wt) in confs {
                if let Some(wva) = wt {
                    let _ = writeln!(
                        s,
                        "/// @conformance `{proto_name}` witness_table @ 0x{wva:x}"
                    );
                }
                if !inheritance_items.contains(proto_name) {
                    inheritance_items.push(proto_name.clone());
                }
            }
        }
        let inherit_clause = if inheritance_items.is_empty() {
            String::new()
        } else {
            format!(": {}", inheritance_items.join(", "))
        };
        let _ = writeln!(s, "public {kind_kw} {simple}{inherit_clause} {{");

        if let Some(assocs) = assoc_by_type.get(&simple) {
            for (aname, atarget) in assocs {
                let _ = writeln!(s, "    public typealias {aname} = {atarget}");
            }
        }

        if ty.kind == "enum" {
            if ty.fields.is_empty() {
                let _ = writeln!(s, "    case unknown");
            } else {
                for fld in &ty.fields {
                    let case_ident = escape_swift_keyword(&sanitize_swift_ident(&fld.name));
                    let ind_kw = if fld.indirect_case { "indirect " } else { "" };
                    let payload_ty = fld.type_name.as_ref().and_then(|t| {
                        t.demangled
                            .as_deref()
                            .filter(|d| !d.is_empty())
                            .or_else(|| (!t.mangled.is_empty()).then_some(t.mangled.as_str()))
                    });
                    if let Some(pty) = payload_ty {
                        if pty.starts_with('(') && pty.ends_with(')') {
                            let _ = writeln!(s, "    {ind_kw}case {case_ident}{pty}");
                        } else {
                            let _ = writeln!(s, "    {ind_kw}case {case_ident}({pty})");
                        }
                    } else {
                        let _ = writeln!(s, "    {ind_kw}case {case_ident}");
                    }
                }
            }
        } else {
            for fld in &ty.fields {
                let fkw = if fld.is_var { "var" } else { "let" };
                let fty = fld
                    .type_name
                    .as_ref()
                    .and_then(|t| t.demangled.as_deref().or(Some(t.mangled.as_str())))
                    .unwrap_or("Any");
                let f_ident = escape_swift_keyword(&sanitize_swift_ident(&fld.name));
                let _ = writeln!(s, "    public {fkw} {f_ident}: {fty}?");
            }
        }

        if let Some(acc) = ty.access_function
            && budget > 0
            && let Some((sr, bid, img)) = store_info
        {
            budget -= 1;
            let (c_body, _) =
                reconstruct::decompile_one_to_clean_c(sr, bid, img, acc, &format!("{simple}_meta"));
            let _ = writeln!(s, "    /// Type metadata accessor @ 0x{acc:x}");
            let _ = writeln!(
                s,
                "    public static func metadataAccessor() -> Any.Type? {{"
            );
            for line in translate_c_to_swift_lines(&c_body) {
                let _ = writeln!(s, "        {line}");
            }
            let _ = writeln!(s, "    }}");
        }

        for (vi, m) in ty.vtable.iter().enumerate() {
            if budget == 0 {
                break;
            }
            let Some(v_va) = m.implementation else {
                continue;
            };
            if let Some((sr, bid, img)) = store_info {
                budget -= 1;
                let fn_name = format!("vtableSlot_{vi}");
                let (c_body, _) =
                    reconstruct::decompile_one_to_clean_c(sr, bid, img, v_va, &fn_name);
                let async_kw = if m.is_async || c_body.contains("swift_task_switch") {
                    "async "
                } else {
                    ""
                };
                let _ = writeln!(s, "    /// Virtual method ({}) @ 0x{v_va:x}", m.kind);
                let _ = writeln!(s, "    public func {fn_name}() {async_kw}{{");
                for line in translate_c_to_swift_lines(&c_body) {
                    let _ = writeln!(s, "        {line}");
                }
                let _ = writeln!(s, "    }}");
            }
        }
        let _ = writeln!(s, "}}");

        if let Some(ext_confs) = extension_conformances.get(&simple) {
            for (proto_name, wt, retro, cond_reqs) in ext_confs {
                let _ = writeln!(
                    s,
                    "\n/// @conformance extension (retroactive={retro}, conditional_requirements={cond_reqs}, witness_table={})",
                    wt.map(|v| format!("0x{v:x}"))
                        .unwrap_or_else(|| "none".into())
                );
                let _ = writeln!(s, "extension {simple}: {proto_name} {{}}");
            }
        }

        files.push((format!("apple/swift/{simple}.swift"), s));
    }

    if let Some(ep) = swift_meta.entry_point
        && let Some((sr, bid, img)) = store_info
        && budget > 0
    {
        let (c_body, _) = reconstruct::decompile_one_to_clean_c(sr, bid, img, ep, "main");
        let mut s = String::from(
            "// Reconstructed Swift @main Entry Point\nimport Foundation\n\n@main\npublic struct AppEntry {\n    public static func main() {\n",
        );
        for line in translate_c_to_swift_lines(&c_body) {
            let _ = writeln!(s, "        {line}");
        }
        s.push_str("    }\n}\n");
        files.push(("apple/swift/AppEntry.swift".into(), s));
    }

    files
}

fn render_objc_sources(
    objc_meta: &ObjcMetadata,
    store_info: Option<(&Path, &str, &Image)>,
    max_functions: usize,
) -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut budget = max_functions;

    for cls in &objc_meta.classes {
        let cname = cls
            .name
            .clone()
            .unwrap_or_else(|| format!("ObjcClass_{:x}", cls.address));
        let clean_name = sanitize_swift_ident(&cname);
        let super_name = cls
            .superclass
            .name()
            .map(sanitize_swift_ident)
            .unwrap_or_else(|| "NSObject".into());

        let mut hdr = String::new();
        let _ = writeln!(hdr, "// Reconstructed Objective-C Header by Cuts Anything");
        let _ = writeln!(hdr, "#import <Foundation/Foundation.h>\n");
        let proto_list = if cls.protocols.is_empty() {
            String::new()
        } else {
            format!(" <{}>", cls.protocols.join(", "))
        };
        let _ = writeln!(hdr, "@interface {clean_name} : {super_name}{proto_list}");
        for iv in &cls.ivars {
            let ty = iv
                .decoded_type
                .as_deref()
                .or(iv.types.as_deref())
                .unwrap_or("id");
            let nm = iv.name.as_str();
            let _ = writeln!(hdr, "// ivar @ +0x{:x}: {ty} {nm}", iv.offset.unwrap_or(0));
        }
        for prop in &cls.properties {
            let _ = writeln!(
                hdr,
                "@property (nonatomic) id {}; // {}",
                sanitize_swift_ident(&prop.name),
                prop.attributes
            );
        }
        for m in &cls.methods.instance {
            let _ = writeln!(hdr, "- (id){};", m.selector);
        }
        for m in &cls.methods.class {
            let _ = writeln!(hdr, "+ (id){};", m.selector);
        }
        let _ = writeln!(hdr, "@end");

        let mut imp = String::new();
        let _ = writeln!(
            imp,
            "// Reconstructed Objective-C Implementation by Cuts Anything"
        );
        let _ = writeln!(imp, "#import \"{clean_name}.h\"\n");
        let _ = writeln!(imp, "@implementation {clean_name}");
        for (methods, prefix) in [(&cls.methods.instance, '-'), (&cls.methods.class, '+')] {
            for m in methods {
                let _ = writeln!(imp, "{prefix} (id){} {{", m.selector);
                if let (Some(va), Some((sr, bid, img))) = (m.imp, store_info)
                    && budget > 0
                {
                    budget -= 1;
                    let sym = format!("{clean_name}_{}", sanitize_swift_ident(&m.selector));
                    let (c_body, _) = reconstruct::decompile_one_to_clean_c(sr, bid, img, va, &sym);
                    for line in c_body.lines().skip(1) {
                        let t = line.trim();
                        if t == "}" || t.is_empty() {
                            continue;
                        }
                        let _ = writeln!(imp, "    {}", rewrite_objc_selector_line(t));
                    }
                } else if let Some(va) = m.imp {
                    let _ = writeln!(imp, "    // IMP @ 0x{va:x}");
                }
                let _ = writeln!(imp, "    return self;\n}}\n");
            }
        }
        let _ = writeln!(imp, "@end");

        files.push((format!("apple/objc/{clean_name}.h"), hdr));
        files.push((format!("apple/objc/{clean_name}.m"), imp));
    }
    files
}

fn read_zip_member_bounded(
    entry: &mut zip::read::ZipFile<'_, File>,
    cap: usize,
) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    entry.take(cap as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

fn detect_storyboard_classes(val: &ApplePlistValue, file: &str) -> AppleStoryboardBinding {
    let mut strings = Vec::new();
    val.collect_strings(&mut strings, 256);
    let mut custom_classes = Vec::new();
    for s in &strings {
        if (s.ends_with("ViewController")
            || s.ends_with("Controller")
            || s.ends_with("AppDelegate")
            || s.starts_with("UI")
            || s.ends_with("Cell"))
            && s.len() <= 96
            && !custom_classes.contains(s)
        {
            custom_classes.push(s.clone());
        }
    }
    AppleStoryboardBinding {
        file: file.to_owned(),
        custom_classes,
        strings: strings.into_iter().take(64).collect(),
    }
}

pub fn reconstruct_apple_app(
    input: &Path,
    output_dir: &Path,
    store_root: Option<&Path>,
    _oss_policy: OssPolicy,
    strip_libs: &[String],
    max_functions: usize,
) -> Result<AppleBundleReport> {
    fs::create_dir_all(output_dir.join("apple"))?;

    let mut info_plist_raw: Option<Vec<u8>> = None;
    let mut prov_raw: Option<Vec<u8>> = None;
    let mut main_exec_raw: Option<(String, Vec<u8>)> = None;
    let mut frameworks = BTreeSet::new();
    let mut storyboards = Vec::new();
    let mut unity_ios_detected = false;
    let mut flutter_ios_detected = false;

    if input.is_file() {
        let bytes = fs::read(input)?;
        if is_macho_or_fat(&bytes) {
            let name = input
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "main_exec".into());
            main_exec_raw = Some((name, bytes));
        } else if bytes.starts_with(b"PK\x03\x04") {
            let f = File::open(input)?;
            let mut zf = ZipArchive::new(f)?;
            let mut exec_candidate_name: Option<String> = None;
            let mut macho_candidates: Vec<(String, Vec<u8>)> = Vec::new();

            for i in 0..zf.len().min(MAX_ZIP_ENTRIES) {
                let Ok(mut e) = zf.by_index(i) else {
                    continue;
                };
                if e.is_dir() || e.size() == 0 || e.size() > MAX_APPLE_FILE_BYTES {
                    continue;
                }
                let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                    continue;
                };
                let nl = nm.to_ascii_lowercase();
                if nl.ends_with(".app/info.plist") {
                    if let Ok(b) = read_zip_member_bounded(&mut e, MAX_BPLIST_BYTES) {
                        if let Ok(p) = decode_any_plist(&b)
                            && let Some(exe) = p.get("CFBundleExecutable").and_then(|v| v.as_str())
                        {
                            exec_candidate_name = Some(exe.to_owned());
                        }
                        info_plist_raw = Some(b);
                    }
                } else if nl.ends_with(".app/embedded.mobileprovision") {
                    if let Ok(b) = read_zip_member_bounded(&mut e, 2 * 1024 * 1024) {
                        prov_raw = Some(b);
                    }
                } else if nl.contains("/frameworks/") {
                    if let Some(after) = nm.split("Frameworks/").nth(1)
                        && let Some(fw) = after.split('/').next()
                    {
                        let fw_clean = fw.trim_end_matches(".framework").trim_end_matches(".dylib");
                        if !fw_clean.is_empty() {
                            frameworks.insert(fw_clean.to_owned());
                        }
                        if fw_clean.eq_ignore_ascii_case("UnityFramework") {
                            unity_ios_detected = true;
                        }
                        if fw_clean.eq_ignore_ascii_case("Flutter")
                            || fw_clean.eq_ignore_ascii_case("App")
                        {
                            flutter_ios_detected = true;
                        }
                    }
                } else if nl.ends_with("global-metadata.dat") {
                    unity_ios_detected = true;
                } else if nl.ends_with(".nib") || nl.ends_with("info.plist") {
                    if let Ok(b) = read_zip_member_bounded(&mut e, 2 * 1024 * 1024)
                        && let Ok(p) = decode_any_plist(&b)
                    {
                        storyboards.push(detect_storyboard_classes(&p, &nm));
                    }
                } else if (nl.contains(".app/")
                    && !nl.contains("/_codesignature/")
                    && macho_candidates.len() < 8)
                    && let Ok(b) = read_zip_member_bounded(&mut e, MAX_APPLE_FILE_BYTES as usize)
                    && is_macho_or_fat(&b)
                {
                    macho_candidates.push((nm, b));
                }
            }
            main_exec_raw = if let Some(ref target_exe) = exec_candidate_name {
                macho_candidates
                    .iter()
                    .find(|(nm, _)| nm.ends_with(&format!("/{target_exe}")))
                    .cloned()
                    .or_else(|| macho_candidates.into_iter().next())
            } else {
                macho_candidates.into_iter().next()
            };
        } else {
            bail!("unsupported Apple input {}", input.display());
        }
    } else if input.is_dir() {
        let mut stack = vec![input.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str())
                        && let Some(fw) = name.strip_suffix(".framework")
                    {
                        frameworks.insert(fw.to_owned());
                        if fw.eq_ignore_ascii_case("UnityFramework") {
                            unity_ios_detected = true;
                        }
                        if fw.eq_ignore_ascii_case("Flutter") || fw.eq_ignore_ascii_case("App") {
                            flutter_ios_detected = true;
                        }
                    }
                    stack.push(p);
                } else if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                    if fname.eq_ignore_ascii_case("Info.plist")
                        && info_plist_raw.is_none()
                        && let Ok(b) = fs::read(&p)
                    {
                        info_plist_raw = Some(b);
                    } else if fname.eq_ignore_ascii_case("embedded.mobileprovision")
                        && let Ok(b) = fs::read(&p)
                    {
                        prov_raw = Some(b);
                    } else if main_exec_raw.is_none()
                        && let Ok(b) = fs::read(&p)
                        && is_macho_or_fat(&b)
                    {
                        main_exec_raw = Some((fname.to_owned(), b));
                    }
                }
            }
        }
    }

    let mut generated_files = Vec::new();
    let mut bundle_id = None;
    let mut bundle_name = None;
    let mut version = None;
    let mut minimum_os_version = None;
    let mut executable_name = main_exec_raw.as_ref().map(|(n, _)| {
        Path::new(n)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| n.clone())
    });
    let mut ats_exception_domains = Vec::new();

    if let Some(ref raw_plist) = info_plist_raw
        && let Ok(pv) = decode_any_plist(raw_plist)
    {
        bundle_id = pv
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        bundle_name = pv
            .get("CFBundleName")
            .or_else(|| pv.get("CFBundleDisplayName"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        version = pv
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        minimum_os_version = pv
            .get("MinimumOSVersion")
            .or_else(|| pv.get("LSMinimumSystemVersion"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if let Some(exe) = pv.get("CFBundleExecutable").and_then(|v| v.as_str()) {
            executable_name = Some(exe.to_owned());
        }
        if let Some(ats) = pv.get("NSAppTransportSecurity")
            && let Some(domains) = ats.get("NSExceptionDomains").and_then(|d| d.as_dict())
        {
            ats_exception_domains = domains.iter().map(|(k, _)| k.clone()).collect();
        }
        let mut strip_keys: Vec<&str> = Vec::new();
        for s in strip_libs {
            let ls = s.to_ascii_lowercase();
            if ls.contains("admob") || ls == "ads" || ls == "all-ads" {
                strip_keys.extend(["GADApplicationIdentifier", "SKAdNetworkItems"]);
            }
            if ls.contains("facebook") || ls == "ads" || ls == "all-ads" {
                strip_keys.extend(["FacebookAppID", "FacebookClientToken"]);
            }
            if ls.contains("firebase") {
                strip_keys.extend([
                    "FirebaseAutomaticScreenReportingEnabled",
                    "IS_ANALYTICS_ENABLED",
                ]);
            }
        }
        let xml = render_plist_xml(&pv, &strip_keys);
        let p = output_dir.join("apple/Info.plist");
        fs::write(&p, xml)?;
        generated_files.push("apple/Info.plist".into());
    }

    let mut entitlements = Vec::new();
    if let Some(prov_bytes) = prov_raw {
        let raw_s = String::from_utf8_lossy(&prov_bytes);
        if let (Some(start), Some(end)) = (raw_s.find("<plist"), raw_s.rfind("</plist>")) {
            let xml_slice = &raw_s[start..end + "</plist>".len()];
            let p = output_dir.join("apple/mobileprovision.plist");
            fs::write(&p, xml_slice)?;
            generated_files.push("apple/mobileprovision.plist".into());
        }
    }

    let mut fairplay_encrypted = false;
    let mut swift_types_count = 0usize;
    let mut objc_classes_count = 0usize;
    let mut swift_files_emitted = 0usize;
    let mut objc_files_emitted = 0usize;

    if let Some((_, exec_bytes)) = main_exec_raw {
        let thin = extract_preferred_macho_slice(&exec_bytes);
        if let Some(hdr_sum) = inspect_macho_headers(&thin) {
            fairplay_encrypted = hdr_sum.fairplay_encrypted;
            entitlements.extend(hdr_sum.entitlement_keys);
            if let Some(ent_xml) = hdr_sum.entitlements_xml {
                fs::write(output_dir.join("apple/entitlements.plist"), ent_xml)?;
                generated_files.push("apple/entitlements.plist".into());
            }
            for dylib in hdr_sum.linked_dylibs {
                if let Some(fw) = dylib
                    .split('/')
                    .find(|seg| seg.ends_with(".framework"))
                    .map(|s| s.trim_end_matches(".framework"))
                {
                    frameworks.insert(fw.to_owned());
                    if fw.eq_ignore_ascii_case("UnityFramework") {
                        unity_ios_detected = true;
                    }
                    if fw.eq_ignore_ascii_case("Flutter") || fw.eq_ignore_ascii_case("App") {
                        flutter_ios_detected = true;
                    }
                }
            }
        }

        if let Ok(meta) = MachoMeta::from_file_bytes(&thin) {
            let fixups = macho_fixups::decode_bytes(&thin);
            let pointers = macho_meta::pointer_source(&meta, Some(&fixups));
            let swift_meta = swift::parse(&meta, pointers.as_ref());
            let objc_meta = objc::parse(&meta, pointers.as_ref());
            swift_types_count = swift_meta.types.len();
            objc_classes_count = objc_meta.classes.len();

            let temp_dir = crate::oss_resolver::create_scoped_temp_dir("apple_macho_ast")?;
            let thin_path = temp_dir.path().join("thin_macho");
            fs::write(&thin_path, &thin)?;
            let active_store = store_root
                .map(Path::to_path_buf)
                .unwrap_or_else(|| temp_dir.path().join(".cuts"));
            let snap_opt = store::snapshot_input(&thin_path, &active_store, 256 * 1024 * 1024).ok();
            let img_opt = Image::open(&thin_path).ok();
            let store_info = match (&snap_opt, &img_opt) {
                (Some(snap), Some(img)) => {
                    Some((active_store.as_path(), snap.binary_id.as_str(), img))
                }
                _ => None,
            };

            let swift_files = render_swift_source(
                &swift_meta,
                &objc_meta,
                store_info,
                strip_libs,
                max_functions,
            );
            if !swift_files.is_empty() {
                fs::create_dir_all(output_dir.join("apple/swift"))?;
                for (rel, body) in swift_files {
                    fs::write(output_dir.join(&rel), body)?;
                    generated_files.push(rel);
                    swift_files_emitted += 1;
                }
            }
            let objc_files = render_objc_sources(&objc_meta, store_info, max_functions);
            if !objc_files.is_empty() {
                fs::create_dir_all(output_dir.join("apple/objc"))?;
                for (rel, body) in objc_files {
                    fs::write(output_dir.join(&rel), body)?;
                    generated_files.push(rel);
                    objc_files_emitted += 1;
                }
            }
        }
    }

    if !storyboards.is_empty() {
        fs::write(
            output_dir.join("apple/storyboard-views.json"),
            serde_json::to_string_pretty(&storyboards)?,
        )?;
        generated_files.push("apple/storyboard-views.json".into());
    }

    // Emit SwiftPM `Package.swift` & CocoaPods `Podfile` excluding stripped 3rd-party frameworks
    let kept_frameworks: Vec<String> = frameworks
        .iter()
        .filter(|fw| {
            let lfw = fw.to_ascii_lowercase();
            !strip_libs.iter().any(|s| {
                let ls = s.to_ascii_lowercase();
                lfw.contains(&ls) || (ls.contains("admob") && lfw.contains("googlemobileads"))
            })
        })
        .cloned()
        .collect();
    let pkg_name = bundle_name
        .as_deref()
        .or(executable_name.as_deref())
        .map(sanitize_swift_ident)
        .unwrap_or_else(|| "ReconstructedAppleApp".into());
    let mut pkg_swift = format!(
        "// swift-tools-version: 5.9\n// Reconstructed by Cuts Anything\nimport PackageDescription\n\nlet package = Package(\n    name: \"{pkg_name}\",\n    platforms: [.iOS(.v15), .macOS(.v13)],\n    products: [\n        .library(name: \"{pkg_name}\", targets: [\"{pkg_name}\"])\n    ],\n    targets: [\n        .target(name: \"{pkg_name}\", path: \"swift\")\n    ]\n)\n"
    );
    if !kept_frameworks.is_empty() {
        let _ = writeln!(
            pkg_swift,
            "// Detected Apple frameworks: {}",
            kept_frameworks.join(", ")
        );
    }
    fs::write(output_dir.join("apple/Package.swift"), pkg_swift)?;
    generated_files.push("apple/Package.swift".into());

    if !kept_frameworks.is_empty() {
        let mut podfile = format!(
            "platform :ios, '{}'\nuse_frameworks!\n\ntarget '{pkg_name}' do\n",
            minimum_os_version.as_deref().unwrap_or("14.0")
        );
        for fw in &kept_frameworks {
            let _ = writeln!(podfile, "  # pod '{fw}'");
        }
        podfile.push_str("end\n");
        fs::write(output_dir.join("apple/Podfile"), podfile)?;
        generated_files.push("apple/Podfile".into());
    }

    let report = AppleBundleReport {
        status: if fairplay_encrypted {
            "partial_fairplay_encrypted".into()
        } else {
            "complete".into()
        },
        bundle_id,
        bundle_name,
        version,
        minimum_os_version,
        executable_name,
        fairplay_encrypted,
        unity_ios_detected,
        flutter_ios_detected,
        entitlements,
        frameworks: frameworks.into_iter().collect(),
        ats_exception_domains,
        swift_types_count,
        objc_classes_count,
        swift_files_emitted,
        objc_files_emitted,
        generated_files: generated_files.clone(),
    };
    fs::write(
        output_dir.join("apple/app-bundle.json"),
        serde_json::to_string_pretty(&report)?,
    )?;
    Ok(report)
}

pub fn repack_ipa_adhoc(
    source_ipa: &Path,
    output_ipa: &Path,
    strip_frameworks: &[String],
    clean_info_plist_xml: Option<&str>,
) -> Result<IpaRepackReport> {
    let f = File::open(source_ipa)?;
    let mut zf = ZipArchive::new(f)?;
    if let Some(parent) = output_ipa.parent() {
        fs::create_dir_all(parent)?;
    }
    let out_f = File::create(output_ipa)?;
    let mut zw = ZipWriter::new(out_f);

    let mut kept = 0usize;
    let mut stripped = 0usize;
    let mut cleaned_plist = false;
    let mut app_prefix: Option<String> = None;
    let mut files_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for i in 0..zf.len().min(MAX_ZIP_ENTRIES) {
        let Ok(mut e) = zf.by_index(i) else {
            continue;
        };
        if e.is_dir() {
            continue;
        }
        let Ok(nm) = e.name().map(|c| c.into_owned()) else {
            continue;
        };
        if app_prefix.is_none()
            && let Some(pos) = nm.find(".app/")
        {
            app_prefix = Some(nm[..pos + 5].to_owned());
        }
        let nl = nm.to_ascii_lowercase();
        let should_strip = (nl.contains("/frameworks/") || nl.ends_with(".dylib"))
            && strip_frameworks.iter().any(|s| {
                let ls = s.to_ascii_lowercase();
                nl.contains(&ls) || (ls.contains("admob") && nl.contains("googlemobileads"))
            });
        if should_strip {
            stripped += 1;
            continue;
        }
        let mut raw = Vec::new();
        e.read_to_end(&mut raw)?;
        if nl.ends_with(".app/info.plist")
            && let Some(xml) = clean_info_plist_xml
        {
            raw = xml.as_bytes().to_vec();
            cleaned_plist = true;
        }
        if nl.contains("/_codesignature/coderesources") {
            continue;
        }
        let sum = Sha256::digest(&raw);
        let b64 = base64::engine::general_purpose::STANDARD.encode(sum);
        if let Some(ref ap) = app_prefix
            && let Some(rel) = nm.strip_prefix(ap)
        {
            files_map.insert(rel.to_owned(), sum.to_vec());
        }
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file(&nm, opts)?;
        zw.write_all(&raw)?;
        let _ = b64;
        kept += 1;
    }

    let mut code_resources_written = false;
    if let Some(ref ap) = app_prefix {
        let mut cr_files = Vec::new();
        for (rel, digest) in files_map {
            let b64 = base64::engine::general_purpose::STANDARD.encode(digest);
            cr_files.push((rel, ApplePlistValue::DataBase64(b64)));
        }
        let cr_plist =
            ApplePlistValue::Dict(vec![("files2".into(), ApplePlistValue::Dict(cr_files))]);
        let cr_xml = render_plist_xml(&cr_plist, &[]);
        let cr_path = sanitize_ipa_entry(&format!("{ap}_CodeSignature/CodeResources"));
        zw.start_file(cr_path, SimpleFileOptions::default())?;
        zw.write_all(cr_xml.as_bytes())?;
        code_resources_written = true;
    }
    zw.finish()?;

    Ok(IpaRepackReport {
        status: "complete".into(),
        output_ipa: output_ipa.display().to_string(),
        entries_kept: kept,
        entries_stripped: stripped,
        cleaned_info_plist: cleaned_plist,
        code_resources_written,
    })
}

fn sanitize_ipa_entry(raw: &str) -> String {
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        if let Component::Normal(p) = comp {
            parts.push(p.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_bplist_ascii(body: &mut Vec<u8>, s: &str) {
        let len = s.len();
        if len < 15 {
            body.push(0x50 | (len as u8));
        } else {
            body.push(0x5f);
            body.push(0x10);
            body.push(len as u8);
        }
        body.extend_from_slice(s.as_bytes());
    }

    fn encode_test_bplist(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut body = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        let mut k_indices = Vec::new();
        let mut v_indices = Vec::new();
        for (k, v) in entries {
            let k_idx = offsets.len() as u8;
            offsets.push(body.len() as u16);
            push_bplist_ascii(&mut body, k);
            k_indices.push(k_idx);

            let v_idx = offsets.len() as u8;
            offsets.push(body.len() as u16);
            push_bplist_ascii(&mut body, v);
            v_indices.push(v_idx);
        }
        let top_idx = offsets.len() as u64;
        offsets.push(body.len() as u16);
        body.push(0xd0 | (entries.len() as u8));
        body.extend_from_slice(&k_indices);
        body.extend_from_slice(&v_indices);

        let table_off = body.len() as u64;
        for off in &offsets {
            body.extend_from_slice(&off.to_be_bytes());
        }
        let mut trailer = [0u8; 32];
        trailer[6] = 2; // offset_int_size
        trailer[7] = 1; // object_ref_size
        trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
        trailer[16..24].copy_from_slice(&top_idx.to_be_bytes());
        trailer[24..32].copy_from_slice(&table_off.to_be_bytes());
        body.extend_from_slice(&trailer);
        body
    }

    #[test]
    fn bplist_fat_macho_fairplay_and_ipa_repack_roundtrip() {
        let raw_bp = encode_test_bplist(&[
            ("CFBundleIdentifier", "com.demo.ios"),
            ("CFBundleExecutable", "DemoApp"),
            ("GADApplicationIdentifier", "ca-app-pub-123"),
        ]);
        let parsed = decode_bplist(&raw_bp).unwrap();
        assert_eq!(
            parsed.get("CFBundleIdentifier").and_then(|v| v.as_str()),
            Some("com.demo.ios")
        );
        let stripped_xml = render_plist_xml(&parsed, &["GADApplicationIdentifier"]);
        assert!(stripped_xml.contains("com.demo.ios"));
        assert!(!stripped_xml.contains("GADApplicationIdentifier"));

        // Java .class 0xcafebabe must NOT misidentify as Fat Mach-O, while genuine Fat Mach-O MUST.
        let java_cls = b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x10\x0a\x00\x02\x00\x03\x07\x00\x04\x0c\x00\x05\x00\x06\x01\x00\x01a\x01";
        assert!(!is_fat_macho(java_cls));

        // Build synthetic ARM64 Mach-O with LC_ENCRYPTION_INFO_64 (cryptid=1) + LC_CODE_SIGNATURE Entitlements
        let ent_xml = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>get-task-allow</key><true/></dict></plist>";
        let mut cs_blob = Vec::new();
        cs_blob.extend_from_slice(&CS_SUPERBLOB_MAGIC.to_be_bytes());
        cs_blob.extend_from_slice(&((20 + 8 + ent_xml.len()) as u32).to_be_bytes());
        cs_blob.extend_from_slice(&1u32.to_be_bytes());
        cs_blob.extend_from_slice(&0x05u32.to_be_bytes());
        cs_blob.extend_from_slice(&20u32.to_be_bytes());
        cs_blob.extend_from_slice(&CS_ENTITLEMENTS_MAGIC.to_be_bytes());
        cs_blob.extend_from_slice(&((8 + ent_xml.len()) as u32).to_be_bytes());
        cs_blob.extend_from_slice(ent_xml.as_bytes());

        let mut macho = vec![0u8; 512];
        macho[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        macho[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        macho[20..24].copy_from_slice(&40u32.to_le_bytes()); // sizeofcmds
        // cmd 0: LC_ENCRYPTION_INFO_64 (24 bytes at 32)
        macho[32..36].copy_from_slice(&LC_ENCRYPTION_INFO_64.to_le_bytes());
        macho[36..40].copy_from_slice(&24u32.to_le_bytes());
        macho[40..44].copy_from_slice(&0x1000u32.to_le_bytes());
        macho[44..48].copy_from_slice(&0x2000u32.to_le_bytes());
        macho[48..52].copy_from_slice(&1u32.to_le_bytes()); // cryptid = 1
        // cmd 1: LC_CODE_SIGNATURE (16 bytes at 56)
        macho[56..60].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        macho[60..64].copy_from_slice(&16u32.to_le_bytes());
        macho[64..68].copy_from_slice(&128u32.to_le_bytes());
        macho[68..72].copy_from_slice(&(cs_blob.len() as u32).to_le_bytes());
        macho[128..128 + cs_blob.len()].copy_from_slice(&cs_blob);

        let sum = inspect_macho_headers(&macho).unwrap();
        assert!(sum.fairplay_encrypted);
        assert!(sum.entitlement_keys.iter().any(|k| k == "get-task-allow"));

        // Wrap in Fat Mach-O header and verify slice extraction recovers exact slice
        let mut fat = vec![0u8; 64];
        fat[0..4].copy_from_slice(&FAT_MAGIC_BE.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
        fat[16..20].copy_from_slice(&64u32.to_be_bytes());
        fat[20..24].copy_from_slice(&(macho.len() as u32).to_be_bytes());
        fat.extend_from_slice(&macho);
        assert!(is_fat_macho(&fat));
        let extracted = extract_preferred_macho_slice(&fat);
        assert_eq!(extracted.len(), macho.len());
    }

    #[test]
    fn swift_enum_cases_protocols_and_conformances_reconstruct_idiomatically() {
        use crate::macho_meta::MetaStatus;

        let mut meta = SwiftMetadata::default();
        meta.protocols.push(swift::SwiftProtocol {
            address: 0x4000,
            name: Some("Serializable".into()),
            qualified_name: Some("AppCore.Serializable".into()),
            requirements: 2,
            requirements_in_signature: 1,
            associated_types: vec!["Payload".into()],
            status: MetaStatus::Complete,
            problems: Vec::new(),
        });
        meta.types.push(swift::SwiftType {
            address: 0x5000,
            kind: "enum",
            name: Some("PacketState".into()),
            qualified_name: Some("AppCore.PacketState".into()),
            flags: 18,
            generic: false,
            access_function: None,
            superclass: None,
            fields: vec![
                swift::SwiftField {
                    name: "ready".into(),
                    type_name: Some(swift::TypeName {
                        mangled: "SS".into(),
                        demangled: Some("Swift.String".into()),
                        state: "swift",
                    }),
                    is_var: false,
                    indirect_case: false,
                },
                swift::SwiftField {
                    name: "chained".into(),
                    type_name: Some(swift::TypeName {
                        mangled: "PacketState".into(),
                        demangled: Some("AppCore.PacketState".into()),
                        state: "swift",
                    }),
                    is_var: false,
                    indirect_case: true,
                },
                swift::SwiftField {
                    name: "idle".into(),
                    type_name: None,
                    is_var: false,
                    indirect_case: false,
                },
                swift::SwiftField {
                    name: "default".into(),
                    type_name: None,
                    is_var: false,
                    indirect_case: false,
                },
            ],
            field_descriptor: Some(0x5100),
            vtable: Vec::new(),
            overrides: Vec::new(),
            status: MetaStatus::Complete,
            problems: Vec::new(),
        });
        meta.conformances.push(swift::SwiftConformance {
            address: 0x6000,
            protocol: Some("AppCore.Serializable".into()),
            type_reference: "direct_type_descriptor",
            conforming_type: Some("AppCore.PacketState".into()),
            witness_table: Some(0x6100),
            flags: 0,
            retroactive: false,
            conditional_requirements: 0,
            status: MetaStatus::Complete,
            problems: Vec::new(),
        });
        meta.conformances.push(swift::SwiftConformance {
            address: 0x6200,
            protocol: Some("Swift.Sendable".into()),
            type_reference: "direct_type_descriptor",
            conforming_type: Some("AppCore.PacketState".into()),
            witness_table: Some(0x6300),
            flags: 0x40,
            retroactive: true,
            conditional_requirements: 0,
            status: MetaStatus::Complete,
            problems: Vec::new(),
        });
        meta.associated_types.push(swift::AssociatedTypes {
            address: 0x7000,
            conforming_type: Some(swift::TypeName {
                mangled: "PacketState".into(),
                demangled: Some("AppCore.PacketState".into()),
                state: "swift",
            }),
            protocol: None,
            types: vec![(
                "Payload".into(),
                Some(swift::TypeName {
                    mangled: "SS".into(),
                    demangled: Some("Swift.String".into()),
                    state: "swift",
                }),
            )],
        });

        let files = render_swift_source(&meta, &ObjcMetadata::default(), None, &[], 0);
        let proto_file = files
            .iter()
            .find(|(p, _)| p == "apple/swift/Protocols.swift")
            .expect("Protocols.swift emitted");
        assert!(proto_file.1.contains("public protocol Serializable {"));
        assert!(proto_file.1.contains("associatedtype Payload"));

        let enum_file = files
            .iter()
            .find(|(p, _)| p == "apple/swift/PacketState.swift")
            .expect("PacketState.swift emitted");
        assert!(
            enum_file
                .1
                .contains("public enum PacketState: Serializable {"),
            "got:\n{}",
            enum_file.1
        );
        assert!(
            enum_file
                .1
                .contains("public typealias Payload = Swift.String")
        );
        assert!(enum_file.1.contains("case ready(Swift.String)"));
        assert!(
            enum_file
                .1
                .contains("indirect case chained(AppCore.PacketState)")
        );
        assert!(enum_file.1.contains("case idle"));
        assert!(enum_file.1.contains("case `default`"));
        assert!(enum_file.1.contains("extension PacketState: Sendable {}"));
        assert!(!enum_file.1.contains("public let ready:"));
    }
}

//! Pure-Rust Google Play App Bundle (`.aab`) AAPT2 Protobuf decoder.
//!
//! Decodes `aapt.pb.XmlNode` (`base/manifest/AndroidManifest.xml`, `base/res/layout/*.xml`)
//! into standard indented XML text + `(package_name, version_name, version_code)`, and
//! `aapt.pb.ResourceTable` (`base/resources.pb`) into `0x7fPPTTEEEE -> "@type/name"` maps.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates. Zero network calls.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_PB_BYTES: usize = 64 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 64;
const MAX_NODES: usize = 250_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AabManifestSummary {
    pub package_name: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<String>,
    pub xml_text: String,
    pub permissions: Vec<String>,
    pub activities: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AabResourceSummary {
    pub package_name: Option<String>,
    pub id_to_name: BTreeMap<u32, String>,
    pub string_values: BTreeMap<String, String>,
    pub resource_count: usize,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let &b = buf.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn read_len_slice<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::try_from(read_varint(buf, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= buf.len()).then_some(())
        }
        2 => {
            read_len_slice(buf, pos)?;
            Some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= buf.len()).then_some(())
        }
        _ => None,
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Returns true if `bytes` looks like a Protobuf-encoded `aapt.pb.XmlNode` (not binary AXML `0x00080003`).
pub fn looks_like_pb_xml(bytes: &[u8]) -> bool {
    if bytes.len() < 4
        || bytes.starts_with(&[0x03, 0x00, 0x08, 0x00])
        || bytes.starts_with(b"<?xml")
        || bytes.starts_with(b"<manifest")
    {
        return false;
    }
    // Field 1 (`element`), wire type 2 => tag byte 0x0a
    bytes[0] == 0x0a
}

fn decode_pb_reference(slice: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut id = 0u32;
    let mut name = String::new();
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (2, 0) => id = read_varint(slice, &mut pos)? as u32,
            (3, 2) => name = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned(),
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    if !name.is_empty() {
        Some(format!("@{name}"))
    } else if id != 0 {
        Some(format!("@0x{id:08x}"))
    } else {
        None
    }
}

fn decode_pb_primitive(slice: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, 0) => return Some(read_varint(slice, &mut pos)?.to_string()), // null
            (2, 0) => return Some(format!("0x{:x}", read_varint(slice, &mut pos)?)), // empty
            (3, 5) => {
                let b = slice.get(pos..pos + 4)?;
                return Some(format!("{}", f32::from_le_bytes(b.try_into().unwrap())));
            }
            (6, 0) => return Some((read_varint(slice, &mut pos)? as i32).to_string()),
            (7, 0) => return Some(format!("0x{:x}", read_varint(slice, &mut pos)?)),
            (8, 0) => {
                return Some(
                    if read_varint(slice, &mut pos)? != 0 {
                        "true"
                    } else {
                        "false"
                    }
                    .to_owned(),
                );
            }
            (9, 0) => return Some(format!("#{:08x}", read_varint(slice, &mut pos)? as u32)),
            (10..=12, 0) => return Some(format!("#{:08x}", read_varint(slice, &mut pos)? as u32)),
            _ => skip_field(slice, &mut pos, wt)?,
        }
    }
    None
}

fn decode_pb_item(slice: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, 2) => return decode_pb_reference(read_len_slice(slice, &mut pos)?),
            (2, 2) => {
                return Some(
                    String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned(),
                );
            }
            (3, 2) => {
                return Some(
                    String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned(),
                );
            }
            (7, 2) => return decode_pb_primitive(read_len_slice(slice, &mut pos)?),
            _ => skip_field(slice, &mut pos, wt)?,
        }
    }
    None
}

fn decode_pb_xml_attr(slice: &[u8]) -> Option<(String, String, String)> {
    let mut pos = 0usize;
    let mut ns_uri = String::new();
    let mut name = String::new();
    let mut value = String::new();
    let mut compiled = None;
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                ns_uri = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned()
            }
            (2, 2) => name = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned(),
            (3, 2) => {
                value = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned()
            }
            (6, 2) => compiled = decode_pb_item(read_len_slice(slice, &mut pos)?),
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    let val = if !value.is_empty() {
        value
    } else {
        compiled.unwrap_or_default()
    };
    let prefix = if ns_uri.contains("schemas.android.com/apk/res/android") {
        "android:"
    } else {
        ""
    };
    Some((prefix.to_owned(), name, val))
}

fn decode_pb_xml_element(
    slice: &[u8],
    depth: usize,
    out: &mut String,
    summary: &mut AabManifestSummary,
    node_count: &mut usize,
) -> Option<()> {
    if depth > MAX_XML_DEPTH || *node_count >= MAX_NODES {
        return Some(());
    }
    *node_count += 1;
    let mut pos = 0usize;
    let mut tag_name = String::new();
    let mut attrs: Vec<(String, String, String)> = Vec::new();
    let mut ns_decls: Vec<(String, String)> = Vec::new();
    let mut children: Vec<&[u8]> = Vec::new();

    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                // XmlNamespace { prefix = 1, uri = 2 }
                let ns_bytes = read_len_slice(slice, &mut pos)?;
                let mut np = 0usize;
                let mut pref = String::new();
                let mut uri = String::new();
                while np < ns_bytes.len() {
                    let nt = read_varint(ns_bytes, &mut np)?;
                    match (nt >> 3, nt & 7) {
                        (1, 2) => {
                            pref = String::from_utf8_lossy(read_len_slice(ns_bytes, &mut np)?)
                                .into_owned()
                        }
                        (2, 2) => {
                            uri = String::from_utf8_lossy(read_len_slice(ns_bytes, &mut np)?)
                                .into_owned()
                        }
                        (_, wt) => skip_field(ns_bytes, &mut np, wt)?,
                    }
                }
                if !pref.is_empty() {
                    ns_decls.push((pref, uri));
                }
            }
            (3, 2) => {
                tag_name = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned()
            }
            (4, 2) => {
                if let Some(a) = decode_pb_xml_attr(read_len_slice(slice, &mut pos)?) {
                    attrs.push(a);
                }
            }
            (5, 2) => children.push(read_len_slice(slice, &mut pos)?),
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    if tag_name.is_empty() {
        return Some(());
    }

    let indent = "  ".repeat(depth);
    let _ = write!(out, "{indent}<{tag_name}");
    for (p, u) in &ns_decls {
        let _ = write!(out, " xmlns:{p}=\"{}\"", xml_escape(u));
    }
    for (pref, k, v) in &attrs {
        let _ = write!(out, " {pref}{k}=\"{}\"", xml_escape(v));
        if tag_name == "manifest" {
            if k == "package" && summary.package_name.is_none() && !v.is_empty() {
                summary.package_name = Some(v.clone());
            } else if k == "versionName" && summary.version_name.is_none() {
                summary.version_name = Some(v.clone());
            } else if k == "versionCode" && summary.version_code.is_none() {
                summary.version_code = Some(v.clone());
            }
        } else if tag_name == "uses-permission" && k == "name" && !v.is_empty() {
            summary.permissions.push(v.clone());
        } else if tag_name == "activity" && k == "name" && !v.is_empty() {
            summary.activities.push(v.clone());
        }
    }

    if children.is_empty() {
        out.push_str(" />\n");
    } else {
        out.push_str(">\n");
        for child in children {
            decode_pb_xml_node_inner(child, depth + 1, out, summary, node_count);
        }
        let _ = writeln!(out, "{indent}</{tag_name}>");
    }
    Some(())
}

fn decode_pb_xml_node_inner(
    slice: &[u8],
    depth: usize,
    out: &mut String,
    summary: &mut AabManifestSummary,
    node_count: &mut usize,
) {
    let mut pos = 0usize;
    while pos < slice.len() {
        let Some(tag) = read_varint(slice, &mut pos) else {
            break;
        };
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                if let Some(el) = read_len_slice(slice, &mut pos) {
                    let _ = decode_pb_xml_element(el, depth, out, summary, node_count);
                }
            }
            (2, 2) => {
                if let Some(txt) = read_len_slice(slice, &mut pos) {
                    let s = String::from_utf8_lossy(txt);
                    if !s.trim().is_empty() {
                        let _ = writeln!(out, "{}{}", "  ".repeat(depth), xml_escape(s.trim()));
                    }
                }
            }
            (_, wt) => {
                if skip_field(slice, &mut pos, wt).is_none() {
                    break;
                }
            }
        }
    }
}

/// Decode a Protobuf `aapt.pb.XmlNode` into XML text plus manifest metadata summary.
pub fn decode_pb_xml(bytes: &[u8]) -> Result<AabManifestSummary> {
    ensure!(
        bytes.len() <= MAX_PB_BYTES,
        "AAB Protobuf XML exceeds 64 MiB limit"
    );
    ensure!(
        looks_like_pb_xml(bytes),
        "bytes do not match aapt.pb.XmlNode header"
    );
    let mut summary = AabManifestSummary::default();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let mut node_count = 0usize;
    decode_pb_xml_node_inner(bytes, 0, &mut xml, &mut summary, &mut node_count);
    summary.xml_text = xml;
    Ok(summary)
}

fn decode_pb_value(slice: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => return decode_pb_item(read_len_slice(slice, &mut pos)?),
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    None
}

fn decode_pb_config_value(slice: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (2, 2) => return decode_pb_value(read_len_slice(slice, &mut pos)?),
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    None
}

fn decode_pb_entry(
    slice: &[u8],
    pkg_id: u32,
    type_id: u32,
    type_name: &str,
    out: &mut AabResourceSummary,
) -> Option<()> {
    let mut pos = 0usize;
    let mut entry_id = 0u32;
    let mut name = String::new();
    let mut first_val = None;
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                // EntryId { id = 1 }
                let id_b = read_len_slice(slice, &mut pos)?;
                let mut ip = 0usize;
                while ip < id_b.len() {
                    let it = read_varint(id_b, &mut ip)?;
                    match (it >> 3, it & 7) {
                        (1, 0) => entry_id = read_varint(id_b, &mut ip)? as u32,
                        (_, wt) => skip_field(id_b, &mut ip, wt)?,
                    }
                }
            }
            (2, 2) => name = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned(),
            (5, 2) => {
                let cv = read_len_slice(slice, &mut pos)?;
                if first_val.is_none() {
                    first_val = decode_pb_config_value(cv);
                }
            }
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    if !name.is_empty() && out.resource_count < MAX_NODES {
        let res_id = (pkg_id << 24) | ((type_id & 0xff) << 16) | (entry_id & 0xffff);
        let fq = format!("@{type_name}/{name}");
        out.id_to_name.insert(res_id, fq);
        if type_name == "string"
            && let Some(val) = first_val
        {
            out.string_values.insert(name, val);
        }
        out.resource_count += 1;
    }
    Some(())
}

fn decode_pb_type(slice: &[u8], pkg_id: u32, out: &mut AabResourceSummary) -> Option<()> {
    let mut pos = 0usize;
    let mut type_id = 0u32;
    let mut type_name = String::new();
    let mut entries: Vec<&[u8]> = Vec::new();
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                let id_b = read_len_slice(slice, &mut pos)?;
                let mut ip = 0usize;
                while ip < id_b.len() {
                    let it = read_varint(id_b, &mut ip)?;
                    match (it >> 3, it & 7) {
                        (1, 0) => type_id = read_varint(id_b, &mut ip)? as u32,
                        (_, wt) => skip_field(id_b, &mut ip, wt)?,
                    }
                }
            }
            (2, 2) => {
                type_name = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned()
            }
            (3, 2) => entries.push(read_len_slice(slice, &mut pos)?),
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    if !type_name.is_empty() {
        for e in entries {
            decode_pb_entry(e, pkg_id, type_id, &type_name, out);
        }
    }
    Some(())
}

fn decode_pb_package(slice: &[u8], out: &mut AabResourceSummary) -> Option<()> {
    let mut pos = 0usize;
    let mut pkg_id = 0x7fu32;
    let mut types: Vec<&[u8]> = Vec::new();
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                let id_b = read_len_slice(slice, &mut pos)?;
                let mut ip = 0usize;
                while ip < id_b.len() {
                    let it = read_varint(id_b, &mut ip)?;
                    match (it >> 3, it & 7) {
                        (1, 0) => pkg_id = read_varint(id_b, &mut ip)? as u32,
                        (_, wt) => skip_field(id_b, &mut ip, wt)?,
                    }
                }
            }
            (2, 2) => {
                let pn = String::from_utf8_lossy(read_len_slice(slice, &mut pos)?).into_owned();
                if out.package_name.is_none() && !pn.is_empty() {
                    out.package_name = Some(pn);
                }
            }
            (3, 2) => types.push(read_len_slice(slice, &mut pos)?),
            (_, wt) => skip_field(slice, &mut pos, wt)?,
        }
    }
    for t in types {
        decode_pb_type(t, pkg_id, out);
    }
    Some(())
}

/// Decode Google Play `.aab` `base/resources.pb` (`aapt.pb.ResourceTable`).
pub fn decode_pb_resources(bytes: &[u8]) -> Result<AabResourceSummary> {
    ensure!(
        bytes.len() <= MAX_PB_BYTES,
        "AAB resources.pb exceeds 64 MiB limit"
    );
    let mut out = AabResourceSummary::default();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(tag) = read_varint(bytes, &mut pos) else {
            break;
        };
        match (tag >> 3, tag & 7) {
            (2, 2) => {
                if let Some(pkg) = read_len_slice(bytes, &mut pos) {
                    decode_pb_package(pkg, &mut out);
                }
            }
            (_, wt) => {
                if skip_field(bytes, &mut pos, wt).is_none() {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Fuzz-safe probe for `fuzz_aab_and_xamarin_blob`.
pub fn fuzz_probe_aab_bytes(bytes: &[u8]) {
    if bytes.len() > 2 * 1024 * 1024 {
        return;
    }
    let _ = decode_pb_xml(bytes);
    let _ = decode_pb_resources(bytes);
}

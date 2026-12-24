//! Pure-Rust Android binary XML (`AXML` / `ResXMLTree`) parser and manifest extractor.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const MAX_AXML_BYTES: usize = 32 * 1024 * 1024;

const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_XML_TREE: u16 = 0x0003;
const CHUNK_XML_RESOURCE_MAP: u16 = 0x0180;
const CHUNK_XML_START_NAMESPACE: u16 = 0x0100;
const CHUNK_XML_END_NAMESPACE: u16 = 0x0101;
const CHUNK_XML_START_ELEMENT: u16 = 0x0102;
const CHUNK_XML_END_ELEMENT: u16 = 0x0103;
const CHUNK_XML_CDATA: u16 = 0x0104;

const UTF8_FLAG: u32 = 0x0100;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AndroidManifestSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_sdk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debuggable: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receivers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxmlReport {
    pub status: &'static str,
    pub byte_size: usize,
    pub string_count: usize,
    pub element_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<AndroidManifestSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xml: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 16 {
        return false;
    }
    if bytes[0..4] != [0x03, 0x00, 0x08, 0x00] {
        return false;
    }
    let total_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if total_size < 16 {
        return false;
    }
    let sub_type = u16::from_le_bytes([bytes[8], bytes[9]]);
    matches!(
        sub_type,
        CHUNK_STRING_POOL | CHUNK_XML_RESOURCE_MAP | CHUNK_XML_START_NAMESPACE..=CHUNK_XML_CDATA
    )
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16> {
    let slice = bytes
        .get(off..off + 2)
        .with_context(|| format!("unexpected EOF reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32> {
    let slice = bytes
        .get(off..off + 4)
        .with_context(|| format!("unexpected EOF reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn framework_attr_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0x0101_0000 => "theme",
        0x0101_0001 => "label",
        0x0101_0002 => "icon",
        0x0101_0003 => "name",
        0x0101_000f => "debuggable",
        0x0101_0010 => "enabled",
        0x0101_001e => "exported",
        0x0101_0025 => "permission",
        0x0101_002b => "launchMode",
        0x0101_002d => "screenOrientation",
        0x0101_002e => "configChanges",
        0x0101_0095 => "textSize",
        0x0101_0097 => "textStyle",
        0x0101_0098 => "textColor",
        0x0101_00af => "gravity",
        0x0101_00b3 => "layout_gravity",
        0x0101_00c4 => "orientation",
        0x0101_00d0 => "id",
        0x0101_00d1 => "tag",
        0x0101_00d4 => "background",
        0x0101_00d5 => "padding",
        0x0101_00d6 => "paddingLeft",
        0x0101_00d7 => "paddingTop",
        0x0101_00d8 => "paddingRight",
        0x0101_00d9 => "paddingBottom",
        0x0101_00da => "focusable",
        0x0101_00dc => "visibility",
        0x0101_00dd => "fitsSystemWindows",
        0x0101_00e5 => "clickable",
        0x0101_00f4 => "layout_width",
        0x0101_00f5 => "layout_height",
        0x0101_00f6 => "layout_margin",
        0x0101_00f7 => "layout_marginLeft",
        0x0101_00f8 => "layout_marginTop",
        0x0101_00f9 => "layout_marginRight",
        0x0101_00fa => "layout_marginBottom",
        0x0101_0119 => "src",
        0x0101_011d => "scaleType",
        0x0101_0121 => "tint",
        0x0101_014f => "text",
        0x0101_0150 => "hint",
        0x0101_0181 => "layout_weight",
        0x0101_020c => "minSdkVersion",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_026f => "onClick",
        0x0101_0270 => "targetSdkVersion",
        0x0101_0271 => "maxSdkVersion",
        0x0101_0272 => "installLocation",
        0x0101_0280 => "allowBackup",
        0x0101_031f => "alpha",
        0x0101_03b3 => "paddingStart",
        0x0101_03b4 => "paddingEnd",
        0x0101_03b5 => "layout_marginStart",
        0x0101_03b6 => "layout_marginEnd",
        0x0101_0440 => "elevation",
        0x0101_0573 => "extractNativeLibs",
        _ => return None,
    })
}

fn framework_attr_id(name: &str) -> Option<u32> {
    Some(match name {
        "theme" => 0x0101_0000,
        "label" => 0x0101_0001,
        "icon" => 0x0101_0002,
        "name" => 0x0101_0003,
        "debuggable" => 0x0101_000f,
        "enabled" => 0x0101_0010,
        "exported" => 0x0101_001e,
        "permission" => 0x0101_0025,
        "launchMode" => 0x0101_002b,
        "screenOrientation" => 0x0101_002d,
        "configChanges" => 0x0101_002e,
        "textSize" => 0x0101_0095,
        "textStyle" => 0x0101_0097,
        "textColor" => 0x0101_0098,
        "gravity" => 0x0101_00af,
        "layout_gravity" => 0x0101_00b3,
        "orientation" => 0x0101_00c4,
        "id" => 0x0101_00d0,
        "tag" => 0x0101_00d1,
        "background" => 0x0101_00d4,
        "padding" => 0x0101_00d5,
        "paddingLeft" => 0x0101_00d6,
        "paddingTop" => 0x0101_00d7,
        "paddingRight" => 0x0101_00d8,
        "paddingBottom" => 0x0101_00d9,
        "focusable" => 0x0101_00da,
        "visibility" => 0x0101_00dc,
        "fitsSystemWindows" => 0x0101_00dd,
        "clickable" => 0x0101_00e5,
        "layout_width" => 0x0101_00f4,
        "layout_height" => 0x0101_00f5,
        "layout_margin" => 0x0101_00f6,
        "layout_marginLeft" => 0x0101_00f7,
        "layout_marginTop" => 0x0101_00f8,
        "layout_marginRight" => 0x0101_00f9,
        "layout_marginBottom" => 0x0101_00fa,
        "src" => 0x0101_0119,
        "scaleType" => 0x0101_011d,
        "tint" => 0x0101_0121,
        "text" => 0x0101_014f,
        "hint" => 0x0101_0150,
        "layout_weight" => 0x0101_0181,
        "minSdkVersion" => 0x0101_020c,
        "versionCode" => 0x0101_021b,
        "versionName" => 0x0101_021c,
        "onClick" => 0x0101_026f,
        "targetSdkVersion" => 0x0101_0270,
        "maxSdkVersion" => 0x0101_0271,
        "installLocation" => 0x0101_0272,
        "allowBackup" => 0x0101_0280,
        "alpha" => 0x0101_031f,
        "paddingStart" => 0x0101_03b3,
        "paddingEnd" => 0x0101_03b4,
        "layout_marginStart" => 0x0101_03b5,
        "layout_marginEnd" => 0x0101_03b6,
        "elevation" => 0x0101_0440,
        "extractNativeLibs" => 0x0101_0573,
        _ => return None,
    })
}

fn decode_utf8_len(slice: &[u8], pos: &mut usize) -> Result<usize> {
    let b0 = *slice.get(*pos).context("truncated UTF-8 string length")?;
    *pos += 1;
    if (b0 & 0x80) == 0 {
        return Ok(usize::from(b0));
    }
    let b1 = *slice
        .get(*pos)
        .context("truncated 2-byte UTF-8 string length")?;
    *pos += 1;
    Ok((usize::from(b0 & 0x7f) << 8) | usize::from(b1))
}

fn parse_string_pool(chunk: &[u8], header_size: usize) -> Result<Vec<String>> {
    if chunk.len() < header_size.max(28) {
        bail!("truncated AXML string pool header");
    }
    let string_count = usize::try_from(read_u32_le(chunk, 8)?)?;
    let _style_count = read_u32_le(chunk, 12)?;
    let flags = read_u32_le(chunk, 16)?;
    let strings_start = usize::try_from(read_u32_le(chunk, 20)?)?;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    if string_count > 2_000_000 || header_size + string_count * 4 > chunk.len() {
        bail!("invalid AXML string count {string_count}");
    }
    if strings_start > chunk.len() {
        bail!("invalid AXML strings_start offset 0x{strings_start:x}");
    }

    let mut out = Vec::with_capacity(string_count);
    for i in 0..string_count {
        let rel_off = usize::try_from(read_u32_le(chunk, header_size + i * 4)?)?;
        let str_off = strings_start
            .checked_add(rel_off)
            .context("AXML string offset overflow")?;
        if str_off >= chunk.len() {
            out.push(String::new());
            continue;
        }
        if is_utf8 {
            let mut cursor = str_off;
            let _utf16_chars = decode_utf8_len(chunk, &mut cursor)?;
            let byte_len = decode_utf8_len(chunk, &mut cursor)?;
            let end = cursor.saturating_add(byte_len).min(chunk.len());
            out.push(String::from_utf8_lossy(&chunk[cursor..end]).into_owned());
        } else {
            let mut cursor = str_off;
            let u0 = read_u16_le(chunk, cursor)?;
            cursor += 2;
            let unit_len = if (u0 & 0x8000) != 0 {
                let u1 = read_u16_le(chunk, cursor)?;
                cursor += 2;
                ((usize::from(u0 & 0x7fff)) << 16) | usize::from(u1)
            } else {
                usize::from(u0)
            };
            let byte_len = unit_len.saturating_mul(2);
            let avail_units = chunk.len().saturating_sub(cursor).min(byte_len) / 2;
            let mut units = Vec::with_capacity(avail_units);
            for j in 0..avail_units {
                units.push(read_u16_le(chunk, cursor + j * 2)?);
            }
            out.push(String::from_utf16_lossy(&units));
        }
    }
    Ok(out)
}

fn format_complex(data: u32, is_fraction: bool) -> String {
    const RADIX_MULTS: [f64; 4] = [
        1.0,
        1.0 / (1u32 << 7) as f64,
        1.0 / (1u32 << 15) as f64,
        1.0 / (1u32 << 23) as f64,
    ];
    let mantissa = (data as i32 >> 8) as f64;
    let radix = ((data >> 4) & 0x3) as usize;
    let value = mantissa * RADIX_MULTS[radix];
    let unit = data & 0xf;
    if is_fraction {
        let suffix = match unit {
            0 => "%",
            1 => "%p",
            _ => "%?",
        };
        format!("{}{suffix}", value * 100.0)
    } else {
        let suffix = match unit {
            0 => "px",
            1 => "dp",
            2 => "sp",
            3 => "pt",
            4 => "in",
            5 => "mm",
            _ => "?",
        };
        format!("{value}{suffix}")
    }
}

fn format_typed_value(
    data_type: u8,
    data: u32,
    raw_value: u32,
    strings: &[String],
    attr_local: &str,
    res_id_map: Option<&std::collections::BTreeMap<u32, String>>,
) -> String {
    match data_type {
        0x00 => "null".to_owned(),
        0x01 => {
            if let Some(m) = res_id_map
                && let Some(sym) = m.get(&data)
            {
                return sym.clone();
            }
            format!("@0x{data:08x}")
        }
        0x02 => format!("?0x{data:08x}"),
        0x03 => strings
            .get(data as usize)
            .cloned()
            .or_else(|| {
                (raw_value != u32::MAX)
                    .then(|| strings.get(raw_value as usize).cloned())
                    .flatten()
            })
            .unwrap_or_else(|| format!("@str_{data}")),
        0x04 => format!("{}", f32::from_bits(data)),
        0x05 => format_complex(data, false),
        0x06 => format_complex(data, true),
        0x10 => {
            let signed = data as i32;
            if matches!(attr_local, "layout_width" | "layout_height") {
                if signed == -1 {
                    return "match_parent".to_owned();
                }
                if signed == -2 {
                    return "wrap_content".to_owned();
                }
            }
            format!("{signed}")
        }
        0x11 => format!("0x{data:x}"),
        0x12 => if data != 0 { "true" } else { "false" }.to_owned(),
        0x1c..=0x1f => format!("#{data:08x}"),
        _ => {
            if raw_value != u32::MAX
                && let Some(s) = strings.get(raw_value as usize)
            {
                return s.clone();
            }
            format!("0x{data:08x}")
        }
    }
}

fn escape_xml_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_xml_attr(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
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

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

pub fn decode(bytes: &[u8], include_xml: bool) -> Result<AxmlReport> {
    decode_with_resource_map(bytes, include_xml, None)
}

pub fn decode_with_resource_map(
    bytes: &[u8],
    include_xml: bool,
    res_id_map: Option<&std::collections::BTreeMap<u32, String>>,
) -> Result<AxmlReport> {
    if crate::aab_proto::looks_like_pb_xml(bytes) {
        let pb = crate::aab_proto::decode_pb_xml(bytes)?;
        let manifest =
            (pb.package_name.is_some() || !pb.permissions.is_empty() || !pb.activities.is_empty())
                .then(|| AndroidManifestSummary {
                    package: pb.package_name.clone(),
                    version_code: pb.version_code.clone(),
                    version_name: pb.version_name.clone(),
                    uses_permissions: pb.permissions.clone(),
                    activities: pb.activities.clone(),
                    ..Default::default()
                });
        let elem_count = pb.xml_text.matches('<').count().saturating_sub(1);
        return Ok(AxmlReport {
            status: "complete",
            byte_size: bytes.len(),
            string_count: 0,
            element_count: elem_count,
            manifest,
            xml: include_xml.then_some(pb.xml_text),
            message: Some("decoded from AAB aapt.pb.XmlNode protobuf".to_owned()),
        });
    }
    if bytes.len() < 8 {
        bail!("AXML input too small ({} bytes)", bytes.len());
    }
    if bytes.len() > MAX_AXML_BYTES {
        bail!("AXML input exceeds {MAX_AXML_BYTES} byte limit");
    }
    let root_type = read_u16_le(bytes, 0)?;
    let root_header = usize::from(read_u16_le(bytes, 2)?);
    let root_size = usize::try_from(read_u32_le(bytes, 4)?)?;
    if root_type != CHUNK_XML_TREE || root_header < 8 || root_size < root_header {
        bail!("invalid AXML root chunk header");
    }
    let tree_end = root_size.min(bytes.len());

    let mut pos = root_header;
    let mut strings: Vec<String> = Vec::new();
    let mut res_map: Vec<u32> = Vec::new();
    let mut ns_by_uri: HashMap<String, Vec<String>> = HashMap::new();
    let mut pending_xmlns: Vec<(String, String)> = Vec::new();
    let mut element_count = 0usize;
    let mut root_is_manifest = false;
    let mut manifest = AndroidManifestSummary::default();
    let mut xml = if include_xml {
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
    } else {
        String::new()
    };
    let mut open_stack: Vec<(String, bool)> = Vec::new();

    while pos + 8 <= tree_end {
        let chunk_type = read_u16_le(bytes, pos)?;
        let header_size = usize::from(read_u16_le(bytes, pos + 2)?);
        let chunk_size = usize::try_from(read_u32_le(bytes, pos + 4)?)?;
        if chunk_size < 8 || header_size < 8 || pos + chunk_size > bytes.len() {
            break;
        }
        let chunk = &bytes[pos..pos + chunk_size];
        match chunk_type {
            CHUNK_STRING_POOL => {
                strings = parse_string_pool(chunk, header_size)?;
            }
            CHUNK_XML_RESOURCE_MAP => {
                let mut rpos = header_size;
                while rpos + 4 <= chunk.len() {
                    res_map.push(read_u32_le(chunk, rpos)?);
                    rpos += 4;
                }
            }
            CHUNK_XML_START_NAMESPACE => {
                if header_size + 8 <= chunk.len() {
                    let prefix_idx = read_u32_le(chunk, header_size)? as usize;
                    let uri_idx = read_u32_le(chunk, header_size + 4)? as usize;
                    let prefix = strings.get(prefix_idx).cloned().unwrap_or_default();
                    let uri = strings.get(uri_idx).cloned().unwrap_or_default();
                    if !uri.is_empty() {
                        ns_by_uri
                            .entry(uri.clone())
                            .or_default()
                            .push(prefix.clone());
                        if include_xml {
                            pending_xmlns.push((prefix, uri));
                        }
                    }
                }
            }
            CHUNK_XML_END_NAMESPACE => {
                if header_size + 8 <= chunk.len() {
                    let _prefix_idx = read_u32_le(chunk, header_size)?;
                    let uri_idx = read_u32_le(chunk, header_size + 4)? as usize;
                    if let Some(uri) = strings.get(uri_idx)
                        && let Some(prefixes) = ns_by_uri.get_mut(uri)
                    {
                        prefixes.pop();
                    }
                }
            }
            CHUNK_XML_START_ELEMENT => {
                if header_size + 20 <= chunk.len() {
                    let ns_idx = read_u32_le(chunk, header_size)?;
                    let name_idx = read_u32_le(chunk, header_size + 4)? as usize;
                    let attr_start = usize::from(read_u16_le(chunk, header_size + 8)?);
                    let attr_size = usize::from(read_u16_le(chunk, header_size + 10)?);
                    let attr_count = usize::from(read_u16_le(chunk, header_size + 12)?);

                    let local_name = strings
                        .get(name_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("tag_{name_idx}"));
                    let qname = if ns_idx != u32::MAX {
                        if let Some(uri) = strings.get(ns_idx as usize) {
                            if let Some(prefix) = ns_by_uri.get(uri).and_then(|v| v.last()) {
                                if prefix.is_empty() {
                                    local_name.clone()
                                } else {
                                    format!("{prefix}:{local_name}")
                                }
                            } else {
                                local_name.clone()
                            }
                        } else {
                            local_name.clone()
                        }
                    } else {
                        local_name.clone()
                    };

                    if element_count == 0 && local_name == "manifest" {
                        root_is_manifest = true;
                    }
                    element_count += 1;

                    let mut parsed_attrs: Vec<(String, String, String)> =
                        Vec::with_capacity(attr_count);
                    if attr_size >= 20 {
                        for i in 0..attr_count {
                            let aoff = header_size + attr_start + i * attr_size;
                            if aoff + 20 > chunk.len() {
                                break;
                            }
                            let a_ns = read_u32_le(chunk, aoff)?;
                            let a_name_idx = read_u32_le(chunk, aoff + 4)? as usize;
                            let a_raw = read_u32_le(chunk, aoff + 8)?;
                            let a_type = chunk[aoff + 15];
                            let a_data = read_u32_le(chunk, aoff + 16)?;

                            let a_local = strings
                                .get(a_name_idx)
                                .filter(|s| !s.is_empty())
                                .cloned()
                                .or_else(|| {
                                    res_map.get(a_name_idx).map(|&id| {
                                        framework_attr_name(id)
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| format!("attr_0x{id:08x}"))
                                    })
                                })
                                .unwrap_or_else(|| format!("attr_{a_name_idx}"));

                            let a_qname = if a_ns != u32::MAX {
                                if let Some(uri) = strings.get(a_ns as usize) {
                                    if let Some(prefix) = ns_by_uri.get(uri).and_then(|v| v.last())
                                    {
                                        if prefix.is_empty() {
                                            a_local.clone()
                                        } else {
                                            format!("{prefix}:{a_local}")
                                        }
                                    } else {
                                        a_local.clone()
                                    }
                                } else {
                                    a_local.clone()
                                }
                            } else {
                                a_local.clone()
                            };

                            let a_val = format_typed_value(
                                a_type, a_data, a_raw, &strings, &a_local, res_id_map,
                            );
                            parsed_attrs.push((a_local, a_qname, a_val));
                        }
                    }

                    if root_is_manifest {
                        let find_attr = |key: &str| -> Option<String> {
                            parsed_attrs
                                .iter()
                                .find(|(local, _, _)| local == key)
                                .map(|(_, _, val)| val.clone())
                        };
                        match local_name.as_str() {
                            "manifest" => {
                                manifest.package = find_attr("package");
                                manifest.version_code = find_attr("versionCode");
                                manifest.version_name = find_attr("versionName");
                            }
                            "uses-sdk" => {
                                manifest.min_sdk = find_attr("minSdkVersion");
                                manifest.target_sdk = find_attr("targetSdkVersion");
                            }
                            "application" => {
                                manifest.application_name = find_attr("name");
                                if let Some(dbg) = find_attr("debuggable") {
                                    manifest.debuggable = Some(dbg == "true");
                                }
                            }
                            "uses-permission" | "uses-permission-sdk-23" => {
                                if let Some(name) = find_attr("name") {
                                    manifest.uses_permissions.push(name);
                                }
                            }
                            "activity" | "activity-alias" => {
                                if let Some(name) = find_attr("name") {
                                    manifest.activities.push(name);
                                }
                            }
                            "service" => {
                                if let Some(name) = find_attr("name") {
                                    manifest.services.push(name);
                                }
                            }
                            "receiver" => {
                                if let Some(name) = find_attr("name") {
                                    manifest.receivers.push(name);
                                }
                            }
                            "provider" => {
                                if let Some(name) = find_attr("name") {
                                    manifest.providers.push(name);
                                }
                            }
                            _ => {}
                        }
                    }

                    if include_xml {
                        if let Some((_, has_children)) = open_stack.last_mut()
                            && !*has_children
                        {
                            xml.push_str(">\n");
                            *has_children = true;
                        }
                        push_indent(&mut xml, open_stack.len());
                        xml.push('<');
                        xml.push_str(&qname);
                        for (prefix, uri) in pending_xmlns.drain(..) {
                            if prefix.is_empty() {
                                xml.push_str(&format!(" xmlns=\"{}\"", escape_xml_attr(&uri)));
                            } else {
                                xml.push_str(&format!(
                                    " xmlns:{prefix}=\"{}\"",
                                    escape_xml_attr(&uri)
                                ));
                            }
                        }
                        for (_, attr_qname, attr_val) in &parsed_attrs {
                            xml.push_str(&format!(
                                " {attr_qname}=\"{}\"",
                                escape_xml_attr(attr_val)
                            ));
                        }
                    } else {
                        pending_xmlns.clear();
                    }
                    open_stack.push((qname, false));
                }
            }
            CHUNK_XML_END_ELEMENT => {
                if let Some((qname, has_children)) = open_stack.pop()
                    && include_xml
                {
                    if has_children {
                        push_indent(&mut xml, open_stack.len());
                        xml.push_str(&format!("</{qname}>\n"));
                    } else {
                        xml.push_str("/>\n");
                    }
                }
            }
            CHUNK_XML_CDATA if header_size + 4 <= chunk.len() && include_xml => {
                let data_idx = read_u32_le(chunk, header_size)? as usize;
                if let Some(text) = strings.get(data_idx)
                    && !text.trim().is_empty()
                {
                    if let Some((_, has_children)) = open_stack.last_mut()
                        && !*has_children
                    {
                        xml.push_str(">\n");
                        *has_children = true;
                    }
                    push_indent(&mut xml, open_stack.len());
                    xml.push_str(&escape_xml_text(text));
                    xml.push('\n');
                }
            }
            _ => {}
        }

        pos += chunk_size;
    }

    while let Some((qname, has_children)) = open_stack.pop() {
        if include_xml {
            if has_children {
                push_indent(&mut xml, open_stack.len());
                xml.push_str(&format!("</{qname}>\n"));
            } else {
                xml.push_str("/>\n");
            }
        }
    }

    Ok(AxmlReport {
        status: "complete",
        byte_size: bytes.len(),
        string_count: strings.len(),
        element_count,
        manifest: root_is_manifest.then_some(manifest),
        xml: include_xml.then_some(xml),
        message: None,
    })
}

fn write_axml_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_axml_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_utf8_len_axml(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let clamped = n.min(0x7fff);
        out.push(0x80 | ((clamped >> 8) as u8));
        out.push((clamped & 0xff) as u8);
    }
}

/// Encodes plain UTF-8 Android XML (manifest / layout) back into valid Binary AXML (`ResXMLTree`).
pub fn encode_xml_to_axml(xml_str: &str) -> Result<Vec<u8>> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    #[derive(Clone)]
    struct XmlNode {
        tag: String,
        attrs: Vec<(String, String, String)>, // (ns_prefix, local, value)
        cdata: Vec<String>,
        children: Vec<XmlNode>,
    }

    let mut reader = Reader::from_str(xml_str);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut roots: Vec<XmlNode> = Vec::new();
    let mut ns_decls: Vec<(String, String)> = Vec::new();

    let push_elem = |e: &quick_xml::events::BytesStart<'_>,
                     ns_decls: &mut Vec<(String, String)>|
     -> Result<XmlNode> {
        let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        let mut attrs = Vec::new();
        for a in e.attributes().flatten() {
            let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
            let v = String::from_utf8_lossy(a.value.as_ref())
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");
            if k == "xmlns" {
                ns_decls.push((String::new(), v));
            } else if let Some(pref) = k.strip_prefix("xmlns:") {
                if !ns_decls.iter().any(|(p, _)| p == pref) {
                    ns_decls.push((pref.to_owned(), v));
                }
            } else if let Some((pref, local)) = k.split_once(':') {
                attrs.push((pref.to_owned(), local.to_owned(), v));
            } else {
                attrs.push((String::new(), k, v));
            }
        }
        Ok(XmlNode {
            tag: qname,
            attrs,
            cdata: Vec::new(),
            children: Vec::new(),
        })
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                stack.push(push_elem(e, &mut ns_decls)?);
            }
            Ok(Event::Empty(ref e)) => {
                let node = push_elem(e, &mut ns_decls)?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    roots.push(node);
                }
            }
            Ok(Event::End(_)) => {
                if let Some(node) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else {
                        roots.push(node);
                    }
                }
            }
            Ok(Event::Text(ref t)) => {
                let txt = String::from_utf8_lossy(t.as_ref()).into_owned();
                if !txt.trim().is_empty()
                    && let Some(cur) = stack.last_mut()
                {
                    cur.cdata.push(txt);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("XML parse error while encoding AXML: {e}"),
            _ => {}
        }
    }
    if ns_decls.is_empty() {
        ns_decls.push((
            "android".into(),
            "http://schemas.android.com/apk/res/android".into(),
        ));
    }

    // Reserve front slots for framework attribute names mapped via CHUNK_XML_RESOURCE_MAP
    let mut res_ids: Vec<u32> = Vec::new();
    let mut res_idx_by_name: HashMap<String, u32> = HashMap::new();
    let mut strings: Vec<String> = Vec::new();
    let mut extra_intern: HashMap<String, u32> = HashMap::new();

    fn collect_res_attrs(
        node: &XmlNode,
        res_ids: &mut Vec<u32>,
        res_idx_by_name: &mut HashMap<String, u32>,
        strings: &mut Vec<String>,
    ) {
        for (pref, local, _) in &node.attrs {
            if pref == "android"
                && !res_idx_by_name.contains_key(local)
                && let Some(id) = framework_attr_id(local)
            {
                let idx = strings.len() as u32;
                strings.push(local.clone());
                res_ids.push(id);
                res_idx_by_name.insert(local.clone(), idx);
            }
        }
        for c in &node.children {
            collect_res_attrs(c, res_ids, res_idx_by_name, strings);
        }
    }
    for r in &roots {
        collect_res_attrs(r, &mut res_ids, &mut res_idx_by_name, &mut strings);
    }

    fn axml_intern_str(s: &str, strings: &mut Vec<String>, map: &mut HashMap<String, u32>) -> u32 {
        if let Some(&i) = map.get(s) {
            return i;
        }
        let idx = strings.len() as u32;
        strings.push(s.to_owned());
        map.insert(s.to_owned(), idx);
        idx
    }

    let mut ns_pairs_idx: Vec<(u32, u32)> = Vec::new();
    let mut ns_uri_by_prefix: HashMap<String, u32> = HashMap::new();
    for (pref, uri) in &ns_decls {
        let pid = axml_intern_str(pref, &mut strings, &mut extra_intern);
        let uid = axml_intern_str(uri, &mut strings, &mut extra_intern);
        ns_pairs_idx.push((pid, uid));
        ns_uri_by_prefix.insert(pref.clone(), uid);
    }

    let mut nodes_buf = Vec::new();
    for &(pid, uid) in &ns_pairs_idx {
        write_axml_u16(&mut nodes_buf, CHUNK_XML_START_NAMESPACE);
        write_axml_u16(&mut nodes_buf, 16);
        write_axml_u32(&mut nodes_buf, 24);
        write_axml_u32(&mut nodes_buf, 1);
        write_axml_u32(&mut nodes_buf, u32::MAX);
        write_axml_u32(&mut nodes_buf, pid);
        write_axml_u32(&mut nodes_buf, uid);
    }

    fn emit_xml_node(
        node: &XmlNode,
        strings: &mut Vec<String>,
        extra_intern: &mut HashMap<String, u32>,
        res_idx_by_name: &HashMap<String, u32>,
        ns_uri_by_prefix: &HashMap<String, u32>,
        out: &mut Vec<u8>,
    ) {
        let (tag_ns_idx, tag_local) = if let Some((pref, loc)) = node.tag.split_once(':') {
            (ns_uri_by_prefix.get(pref).copied().unwrap_or(u32::MAX), loc)
        } else {
            (u32::MAX, node.tag.as_str())
        };
        let tag_idx = axml_intern_str(tag_local, strings, extra_intern);

        let chunk_sz = 36 + node.attrs.len() * 20;
        write_axml_u16(out, CHUNK_XML_START_ELEMENT);
        write_axml_u16(out, 16);
        write_axml_u32(out, chunk_sz as u32);
        write_axml_u32(out, 1);
        write_axml_u32(out, u32::MAX);
        write_axml_u32(out, tag_ns_idx);
        write_axml_u32(out, tag_idx);
        write_axml_u16(out, 20);
        write_axml_u16(out, 20);
        write_axml_u16(out, node.attrs.len() as u16);
        write_axml_u16(out, 0);
        write_axml_u16(out, 0);
        write_axml_u16(out, 0);

        for (pref, local, val) in &node.attrs {
            let a_ns = if pref.is_empty() {
                u32::MAX
            } else {
                ns_uri_by_prefix.get(pref).copied().unwrap_or(u32::MAX)
            };
            let a_name_idx = if pref == "android"
                && let Some(&ri) = res_idx_by_name.get(local)
            {
                ri
            } else {
                axml_intern_str(local, strings, extra_intern)
            };

            let (dt, data, raw) = if val == "true" {
                (0x12u8, 1u32, u32::MAX)
            } else if val == "false" {
                (0x12u8, 0u32, u32::MAX)
            } else if (local == "layout_width" || local == "layout_height") && val == "match_parent"
            {
                (0x10u8, (-1i32) as u32, u32::MAX)
            } else if (local == "layout_width" || local == "layout_height") && val == "wrap_content"
            {
                (0x10u8, (-2i32) as u32, u32::MAX)
            } else if let Some(hex_s) = val.strip_prefix("@0x")
                && let Ok(rid) = u32::from_str_radix(hex_s, 16)
            {
                (0x01u8, rid, u32::MAX)
            } else if matches!(
                local.as_str(),
                "versionCode" | "minSdkVersion" | "targetSdkVersion" | "maxSdkVersion"
            ) && let Ok(iv) = val.parse::<i32>()
            {
                (0x10u8, iv as u32, u32::MAX)
            } else {
                let sidx = axml_intern_str(val, strings, extra_intern);
                (0x03u8, sidx, sidx)
            };
            write_axml_u32(out, a_ns);
            write_axml_u32(out, a_name_idx);
            write_axml_u32(out, raw);
            write_axml_u16(out, 8);
            out.push(0);
            out.push(dt);
            write_axml_u32(out, data);
        }

        for c in &node.cdata {
            let sidx = axml_intern_str(c, strings, extra_intern);
            write_axml_u16(out, CHUNK_XML_CDATA);
            write_axml_u16(out, 16);
            write_axml_u32(out, 28);
            write_axml_u32(out, 1);
            write_axml_u32(out, u32::MAX);
            write_axml_u32(out, sidx);
            write_axml_u16(out, 8);
            out.push(0);
            out.push(0);
            write_axml_u32(out, 0);
        }

        for child in &node.children {
            emit_xml_node(
                child,
                strings,
                extra_intern,
                res_idx_by_name,
                ns_uri_by_prefix,
                out,
            );
        }

        write_axml_u16(out, CHUNK_XML_END_ELEMENT);
        write_axml_u16(out, 16);
        write_axml_u32(out, 24);
        write_axml_u32(out, 1);
        write_axml_u32(out, u32::MAX);
        write_axml_u32(out, tag_ns_idx);
        write_axml_u32(out, tag_idx);
    }

    for r in &roots {
        emit_xml_node(
            r,
            &mut strings,
            &mut extra_intern,
            &res_idx_by_name,
            &ns_uri_by_prefix,
            &mut nodes_buf,
        );
    }
    for &(pid, uid) in ns_pairs_idx.iter().rev() {
        write_axml_u16(&mut nodes_buf, CHUNK_XML_END_NAMESPACE);
        write_axml_u16(&mut nodes_buf, 16);
        write_axml_u32(&mut nodes_buf, 24);
        write_axml_u32(&mut nodes_buf, 1);
        write_axml_u32(&mut nodes_buf, u32::MAX);
        write_axml_u32(&mut nodes_buf, pid);
        write_axml_u32(&mut nodes_buf, uid);
    }

    // Build UTF-8 ResStringPool chunk
    let mut pool_data = Vec::new();
    let mut offsets = Vec::with_capacity(strings.len());
    for s in &strings {
        offsets.push(pool_data.len() as u32);
        let u16_cnt = s.encode_utf16().count();
        let b = s.as_bytes();
        push_utf8_len_axml(&mut pool_data, u16_cnt);
        push_utf8_len_axml(&mut pool_data, b.len());
        pool_data.extend_from_slice(b);
        pool_data.push(0);
    }
    while !pool_data.len().is_multiple_of(4) {
        pool_data.push(0);
    }
    let sp_header = 28u32;
    let strings_start = sp_header + (strings.len() as u32) * 4;
    let sp_size = strings_start + pool_data.len() as u32;

    let mut body = Vec::new();
    write_axml_u16(&mut body, CHUNK_STRING_POOL);
    write_axml_u16(&mut body, sp_header as u16);
    write_axml_u32(&mut body, sp_size);
    write_axml_u32(&mut body, strings.len() as u32);
    write_axml_u32(&mut body, 0);
    write_axml_u32(&mut body, UTF8_FLAG);
    write_axml_u32(&mut body, strings_start);
    write_axml_u32(&mut body, 0);
    for off in offsets {
        write_axml_u32(&mut body, off);
    }
    body.extend_from_slice(&pool_data);

    if !res_ids.is_empty() {
        let rm_size = 8 + res_ids.len() * 4;
        write_axml_u16(&mut body, CHUNK_XML_RESOURCE_MAP);
        write_axml_u16(&mut body, 8);
        write_axml_u32(&mut body, rm_size as u32);
        for rid in res_ids {
            write_axml_u32(&mut body, rid);
        }
    }

    body.extend_from_slice(&nodes_buf);

    let mut tree = Vec::with_capacity(8 + body.len());
    write_axml_u16(&mut tree, CHUNK_XML_TREE);
    write_axml_u16(&mut tree, 8);
    write_axml_u32(&mut tree, (8 + body.len()) as u32);
    tree.extend_from_slice(&body);
    Ok(tree)
}

pub fn inspect(bytes: &[u8]) -> AxmlReport {
    match decode(bytes, false) {
        Ok(report) => report,
        Err(error) => AxmlReport {
            status: "failed",
            byte_size: bytes.len(),
            string_count: 0,
            element_count: 0,
            manifest: None,
            xml: None,
            message: Some(error.to_string()),
        },
    }
}

pub fn read_axml_from_path(path: &Path, member: Option<&str>) -> Result<Vec<u8>> {
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let target = member.unwrap_or("AndroidManifest.xml");
        if target == "AndroidManifest.xml"
            && let Some(base) = vc.base_apk_name()
            && let Ok(buf) = vc.read_specific(base, target)
        {
            ensure_axml_size(&buf, target)?;
            return Ok(buf);
        }
        if target == "AndroidManifest.xml"
            && let Ok(buf) = vc.read_specific("<aab>", "base/manifest/AndroidManifest.xml")
        {
            ensure_axml_size(&buf, target)?;
            return Ok(buf);
        }
        let buf = vc.read_entry(target)?;
        ensure_axml_size(&buf, target)?;
        return Ok(buf);
    }
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut head = [0u8; 4];
    let n = file.read(&mut head)?;
    let is_zip = n >= 2 && &head[..2] == b"PK";
    if is_zip || member.is_some() {
        drop(file);
        let zip_file =
            File::open(path).with_context(|| format!("opening archive {}", path.display()))?;
        let mut archive = ZipArchive::new(zip_file)?;
        let target = member.unwrap_or("AndroidManifest.xml");
        if let Ok(entry) = archive.by_name(target) {
            if entry.size() > MAX_AXML_BYTES as u64 {
                bail!(
                    "AXML member '{target}' ({} bytes) exceeds limit ({MAX_AXML_BYTES})",
                    entry.size()
                );
            }
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry
                .take(MAX_AXML_BYTES as u64 + 1)
                .read_to_end(&mut buf)?;
            ensure_axml_size(&buf, target)?;
            return Ok(buf);
        }
        drop(archive);
        // Fallback: if outer ZIP carries inner `.apk` splits without a root manifest.
        if let Ok(vc) = crate::split_apk::VirtualSplitContainer::open(path)
            && !vc.inner_apks.is_empty()
        {
            let buf = vc.read_entry(target)?;
            ensure_axml_size(&buf, target)?;
            return Ok(buf);
        }
        bail!("member '{target}' not found in {}", path.display());
    } else {
        let len = file.metadata()?.len();
        if len > MAX_AXML_BYTES as u64 {
            bail!("AXML file ({len} bytes) exceeds limit ({MAX_AXML_BYTES})");
        }
        let mut buf = Vec::with_capacity(len as usize);
        buf.extend_from_slice(&head[..n]);
        file.take(MAX_AXML_BYTES as u64 + 1).read_to_end(&mut buf)?;
        ensure_axml_size(&buf, "file")?;
        Ok(buf)
    }
}

fn ensure_axml_size(buf: &[u8], label: &str) -> Result<()> {
    if buf.len() > MAX_AXML_BYTES {
        bail!("AXML member '{label}' exceeds limit ({MAX_AXML_BYTES})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn build_synthetic_axml() -> Vec<u8> {
        let strings = [
            "android",
            "http://schemas.android.com/apk/res/android",
            "manifest",
            "package",
            "com.example.app",
            "versionCode",
            "uses-permission",
            "name",
            "android.permission.INTERNET",
            "activity",
            ".MainActivity",
        ];

        // Build UTF-8 ResStringPool chunk
        let mut pool_data = Vec::new();
        let mut offsets = Vec::with_capacity(strings.len());
        for s in &strings {
            offsets.push(pool_data.len() as u32);
            let b = s.as_bytes();
            pool_data.push(b.len() as u8);
            pool_data.push(b.len() as u8);
            pool_data.extend_from_slice(b);
            pool_data.push(0);
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }

        let header_size = 28u32;
        let strings_start = header_size + (strings.len() as u32) * 4;
        let pool_chunk_size = strings_start + pool_data.len() as u32;
        let mut body = Vec::new();
        push_u16(&mut body, CHUNK_STRING_POOL);
        push_u16(&mut body, header_size as u16);
        push_u32(&mut body, pool_chunk_size);
        push_u32(&mut body, strings.len() as u32);
        push_u32(&mut body, 0);
        push_u32(&mut body, UTF8_FLAG);
        push_u32(&mut body, strings_start);
        push_u32(&mut body, 0);
        for off in offsets {
            push_u32(&mut body, off);
        }
        body.extend_from_slice(&pool_data);

        // Start namespace android=...
        push_u16(&mut body, CHUNK_XML_START_NAMESPACE);
        push_u16(&mut body, 16);
        push_u32(&mut body, 24);
        push_u32(&mut body, 1);
        push_u32(&mut body, u32::MAX);
        push_u32(&mut body, 0);
        push_u32(&mut body, 1);

        let push_start = |buf: &mut Vec<u8>, tag_idx: u32, attrs: &[(u32, u32, u32, u8, u32)]| {
            let chunk_sz = 36 + attrs.len() * 20;
            push_u16(buf, CHUNK_XML_START_ELEMENT);
            push_u16(buf, 16);
            push_u32(buf, chunk_sz as u32);
            push_u32(buf, 1);
            push_u32(buf, u32::MAX);
            push_u32(buf, u32::MAX);
            push_u32(buf, tag_idx);
            push_u16(buf, 20);
            push_u16(buf, 20);
            push_u16(buf, attrs.len() as u16);
            push_u16(buf, 0);
            push_u16(buf, 0);
            push_u16(buf, 0);
            for &(ns, name, raw, dt, data) in attrs {
                push_u32(buf, ns);
                push_u32(buf, name);
                push_u32(buf, raw);
                push_u16(buf, 8);
                buf.push(0);
                buf.push(dt);
                push_u32(buf, data);
            }
        };
        let push_end = |buf: &mut Vec<u8>, tag_idx: u32| {
            push_u16(buf, CHUNK_XML_END_ELEMENT);
            push_u16(buf, 16);
            push_u32(buf, 24);
            push_u32(buf, 1);
            push_u32(buf, u32::MAX);
            push_u32(buf, u32::MAX);
            push_u32(buf, tag_idx);
        };

        // <manifest package="com.example.app" android:versionCode="42">
        push_start(
            &mut body,
            2,
            &[(u32::MAX, 3, 4, 0x03, 4), (1, 5, u32::MAX, 0x10, 42)],
        );
        // <uses-permission android:name="android.permission.INTERNET"/>
        push_start(&mut body, 6, &[(1, 7, 8, 0x03, 8)]);
        push_end(&mut body, 6);
        // <activity android:name=".MainActivity"/>
        push_start(&mut body, 9, &[(1, 7, 10, 0x03, 10)]);
        push_end(&mut body, 9);
        push_end(&mut body, 2);

        let mut tree = Vec::new();
        push_u16(&mut tree, CHUNK_XML_TREE);
        push_u16(&mut tree, 8);
        push_u32(&mut tree, (8 + body.len()) as u32);
        tree.extend_from_slice(&body);
        tree
    }

    #[test]
    fn decodes_synthetic_axml_manifest_and_extracts_summary() {
        let bytes = build_synthetic_axml();
        assert!(has_magic(&bytes));
        let report = decode(&bytes, true).expect("decode synthetic axml");
        assert_eq!(report.status, "complete");
        assert_eq!(report.element_count, 3);
        let manifest = report.manifest.as_ref().expect("manifest summary");
        assert_eq!(manifest.package.as_deref(), Some("com.example.app"));
        assert_eq!(manifest.version_code.as_deref(), Some("42"));
        assert_eq!(
            manifest.uses_permissions,
            vec!["android.permission.INTERNET"]
        );
        assert_eq!(manifest.activities, vec![".MainActivity"]);
        let xml = report.xml.as_deref().expect("xml output");
        assert!(xml.contains("package=\"com.example.app\""));
        assert!(xml.contains("android:versionCode=\"42\""));
        assert!(xml.contains("<uses-permission android:name=\"android.permission.INTERNET\"/>"));
    }

    #[test]
    fn decodes_real_1941_air_attack_apk_manifest_when_present() {
        let Some(apk_os) = std::env::var_os("CUTS_TEST_AXML_APK") else {
            return;
        };
        let apk = Path::new(&apk_os);
        if !apk.exists() {
            return;
        }
        let bytes = read_axml_from_path(apk, None).expect("read AndroidManifest.xml");
        assert!(has_magic(&bytes));
        let report = decode(&bytes, true).expect("decode APK manifest");
        assert_eq!(report.status, "complete");
        let manifest = report.manifest.as_ref().expect("manifest summary");
        assert!(manifest.package.is_some());
        assert!(!manifest.activities.is_empty());
        assert!(report.xml.as_deref().unwrap_or("").contains("<manifest"));
    }

    #[test]
    fn encodes_xml_to_axml_and_roundtrips_cleanly() {
        let src_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="wrap_content" android:orientation="vertical">
  <Button android:id="@0x7f080001" android:layout_width="wrap_content" android:layout_height="wrap_content" android:text="Play" android:onClick="onPlayClick"/>
</LinearLayout>"#;
        let encoded = encode_xml_to_axml(src_xml).expect("encode layout to axml");
        assert!(has_magic(&encoded));
        let mut rmap = std::collections::BTreeMap::new();
        rmap.insert(0x7f08_0001, "@id/btn_play".to_owned());
        let dec = decode_with_resource_map(&encoded, true, Some(&rmap)).expect("decode roundtrip");
        assert_eq!(dec.status, "complete");
        assert_eq!(dec.element_count, 2);
        let xml = dec.xml.as_deref().unwrap_or("");
        assert!(xml.contains("<LinearLayout"));
        assert!(xml.contains("android:layout_width=\"match_parent\""));
        assert!(xml.contains("android:id=\"@id/btn_play\""));
        assert!(xml.contains("android:onClick=\"onPlayClick\""));
    }
}

//! Android UI View Container (`res/layout/*.xml`), `values/*.xml` reconstructor,
//! `Activity/Fragment <-> Layout <-> ViewID` linker, Dagger/Hilt/Koin DI Container extractor,
//! and 4-byte aligned APK repacker (`v1 META-INF` SHA-256 digest signer).

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::android_axml;
use crate::android_resources::{self, EntryContents, PoolRole, ResourceRecord};
use crate::crypto_hash;
use crate::dex;
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MAX_XML_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_LAYOUT_FILES: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewContainerNode {
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view_id: Option<String>,
    pub is_container: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_click: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub included_layout: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ViewContainerNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedLayoutSummary {
    pub archive_path: String,
    pub layout_name: String,
    pub kind: String,
    pub element_count: usize,
    pub root: Option<ViewContainerNode>,
    pub view_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityLayoutBinding {
    pub component_class: String,
    #[serde(default)]
    pub bound_layouts: Vec<String>,
    #[serde(default)]
    pub bound_view_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiBinding {
    pub container_framework: String,
    pub provider_class: String,
    pub requested_type: String,
    pub implementation_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidComponentsReport {
    pub status: String,
    pub resource_ids_mapped: usize,
    pub layouts_decoded: usize,
    pub values_files_emitted: usize,
    pub activity_bindings_count: usize,
    pub di_bindings_count: usize,
    pub layouts: Vec<DecodedLayoutSummary>,
    pub activity_bindings: Vec<ActivityLayoutBinding>,
    pub di_bindings: Vec<DiBinding>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkRepackReport {
    pub status: String,
    pub output_apk: String,
    pub entries_written: usize,
    pub overrides_applied: usize,
    pub aligned_stored_entries: usize,
}

fn is_android_container_tag(tag: &str) -> bool {
    let short = tag.rsplit('.').next().unwrap_or(tag);
    matches!(
        short,
        "LinearLayout"
            | "RelativeLayout"
            | "FrameLayout"
            | "ConstraintLayout"
            | "CoordinatorLayout"
            | "RecyclerView"
            | "ListView"
            | "GridLayout"
            | "TableLayout"
            | "ScrollView"
            | "NestedScrollView"
            | "ViewPager"
            | "ViewPager2"
            | "FragmentContainerView"
            | "DrawerLayout"
            | "Toolbar"
            | "AppBarLayout"
            | "CardView"
            | "navigation"
            | "menu"
            | "group"
            | "merge"
    ) || short.ends_with("Layout")
        || short.ends_with("Container")
        || short.ends_with("Group")
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_view_hierarchy(xml: &str) -> (Option<ViewContainerNode>, Vec<String>) {
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<ViewContainerNode> = Vec::new();
    let mut root: Option<ViewContainerNode> = None;
    let mut view_ids = BTreeSet::new();

    let build_node = |e: &quick_xml::events::BytesStart<'_>,
                      view_ids: &mut BTreeSet<String>|
     -> ViewContainerNode {
        let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        let mut view_id = None;
        let mut on_click = None;
        let mut included_layout = None;
        for a in e.attributes().flatten() {
            let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
            let v = String::from_utf8_lossy(a.value.as_ref())
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");
            if k == "android:id" || k == "id" {
                let norm = v
                    .trim_start_matches("@+id/")
                    .trim_start_matches("@id/")
                    .to_owned();
                if !norm.is_empty() {
                    view_ids.insert(norm.clone());
                }
                view_id = Some(v);
            } else if k == "android:onClick" || k == "onClick" {
                on_click = Some(v);
            } else if k == "layout" && tag == "include" {
                included_layout = Some(v);
            }
        }
        ViewContainerNode {
            is_container: is_android_container_tag(&tag),
            tag,
            view_id,
            on_click,
            included_layout,
            children: Vec::new(),
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                stack.push(build_node(e, &mut view_ids));
            }
            Ok(Event::Empty(ref e)) => {
                let node = build_node(e, &mut view_ids);
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if root.is_none() {
                    root = Some(node);
                }
            }
            Ok(Event::End(_)) => {
                if let Some(node) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else if root.is_none() {
                        root = Some(node);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }
    if root.is_none() {
        root = stack.into_iter().next();
    }
    (root, view_ids.into_iter().collect())
}

/// Decode an Android complex dimension / fraction value into standard XML units (`dp`/`sp`/`px`/`pt`/`in`/`mm`).
fn format_android_dimension(data: u32) -> String {
    const UNITS: [&str; 6] = ["px", "dp", "sp", "pt", "in", "mm"];
    const RADIX_MULTS: [f64; 4] = [
        1.0 / 256.0,
        1.0 / (1u32 << 15) as f64,
        1.0 / (1u32 << 23) as f64,
        1.0 / (1u32 << 31) as f64,
    ];
    let mantissa = (data as i32) >> 8;
    let radix = ((data >> 4) & 0x3) as usize;
    let unit = (data & 0xF) as usize;
    let val = (mantissa as f64) * RADIX_MULTS[radix] * 256.0;
    let unit_str = UNITS.get(unit).copied().unwrap_or("px");
    if (val - val.round()).abs() < 1e-4 {
        format!("{}{}", val.round() as i64, unit_str)
    } else {
        format!("{val:.2}{unit_str}")
    }
}

fn sanitize_res_filename(raw: &str, fallback_idx: usize) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch);
        } else {
            let _ = write!(out, "u{:x}", ch as u32);
        }
    }
    let clean = out.trim_matches(['.', '-', '_']).to_owned();
    if clean.is_empty() {
        format!("res_{fallback_idx:04}")
    } else if clean.len() > 80 {
        format!("{}_{fallback_idx:04}", &clean[..64])
    } else {
        clean
    }
}

/// Builds a full `0x7f...... -> @type/name` map, archive-path -> `(type, name)` reverse map
/// (for AndResGuard / MT-ResGuard obfuscated XML entries), AND reconstructs
/// `values/{strings,colors,dimens,integers,bools,ids,plurals,arrays,styles,public}.xml` from `resources.arsc`.
pub fn reconstruct_values_from_arsc(
    arsc_bytes: &[u8],
) -> (BTreeMap<u32, String>, BTreeMap<String, String>) {
    let (id_map, values_xml, _) = reconstruct_values_and_paths_from_arsc(arsc_bytes);
    (id_map, values_xml)
}

pub fn reconstruct_values_and_paths_from_arsc(
    arsc_bytes: &[u8],
) -> (
    BTreeMap<u32, String>,
    BTreeMap<String, String>,
    BTreeMap<String, (String, String)>,
) {
    let mut id_map = BTreeMap::new();
    let mut values_xml = BTreeMap::new();
    let mut path_to_res: BTreeMap<String, (String, String)> = BTreeMap::new();
    let Ok(parsed) = android_resources::parse(arsc_bytes) else {
        return (id_map, values_xml, path_to_res);
    };

    let mut global_pool_offset: Option<usize> = None;
    let mut strings: BTreeMap<(usize, u32), String> = BTreeMap::new();
    let mut type_names: BTreeMap<(u8, u8), String> = BTreeMap::new();

    for row in &parsed.rows {
        match &row.record {
            ResourceRecord::StringPool {
                role: PoolRole::GlobalValues,
                package_offset: None,
                ..
            } => {
                if global_pool_offset.is_none() {
                    global_pool_offset = Some(row.offset);
                }
            }
            ResourceRecord::String {
                pool_offset,
                index,
                text: Some(txt),
                ..
            } => {
                strings.insert((*pool_offset, *index), txt.to_string());
            }
            _ => {}
        }
    }
    for row in &parsed.rows {
        if let ResourceRecord::TypeConfiguration {
            package_id,
            effective_type_id,
            type_name_index,
            type_pool_offset: Some(po),
            ..
        } = &row.record
            && let Some(tn) = strings.get(&(*po, *type_name_index))
        {
            type_names.insert((*package_id, *effective_type_id), tn.clone());
        }
    }

    // Index BagItem rows by `(config_offset, resource_id)` so we can reconstruct
    // `styles.xml`, `plurals.xml`, and `arrays.xml` in one pass.
    let mut bag_items_by_res: BTreeMap<(usize, u32), Vec<(u32, android_resources::ResourceValue)>> =
        BTreeMap::new();
    for row in &parsed.rows {
        if let ResourceRecord::BagItem {
            config_offset,
            resource_id,
            name_id,
            value,
            ..
        } = &row.record
        {
            bag_items_by_res
                .entry((*config_offset, *resource_id))
                .or_default()
                .push((*name_id, value.clone()));
        }
    }

    let mut strings_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut colors_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut dimens_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut bools_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut ints_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut ids_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut plurals_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut arrays_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut styles_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut public_xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    let mut seen_public_ids: BTreeSet<u32> = BTreeSet::new();
    let mut seen_bags: BTreeSet<u32> = BTreeSet::new();
    let mut has_s = false;
    let mut has_c = false;
    let mut has_d = false;
    let mut has_b = false;
    let mut has_i = false;
    let mut has_id = false;
    let mut has_pl = false;
    let mut has_arr = false;
    let mut has_st = false;
    let mut has_pub = false;

    for row in &parsed.rows {
        let ResourceRecord::Entry { entry } = &row.record else {
            continue;
        };
        let Some(po) = entry.key_pool_offset else {
            continue;
        };
        let Some(key) = strings.get(&(po, entry.key_index)) else {
            continue;
        };
        let tname = type_names
            .get(&(entry.package_id, entry.effective_type_id))
            .map(String::as_str)
            .unwrap_or("res");
        id_map.insert(entry.resource_id, format!("@{tname}/{key}"));

        if seen_public_ids.insert(entry.resource_id) {
            let _ = writeln!(
                public_xml,
                "  <public type=\"{}\" name=\"{}\" id=\"0x{:08x}\" />",
                escape_xml(tname),
                escape_xml(key),
                entry.resource_id
            );
            has_pub = true;
        }

        match &entry.contents {
            EntryContents::Bag { parent_id, .. } => {
                if !seen_bags.insert(entry.resource_id) {
                    continue;
                }
                let items = bag_items_by_res
                    .get(&(entry.config_offset, entry.resource_id))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if tname == "plurals" && !items.is_empty() {
                    let _ = writeln!(plurals_xml, "  <plurals name=\"{}\">", escape_xml(key));
                    for (nid, v) in items {
                        let qty = match *nid {
                            0x0100_0004 => "other",
                            0x0100_0005 => "zero",
                            0x0100_0006 => "one",
                            0x0100_0007 => "two",
                            0x0100_0008 => "few",
                            0x0100_0009 => "many",
                            _ => "other",
                        };
                        let p_off = v.string_pool_offset.or(global_pool_offset);
                        if v.value_type == 0x03
                            && let Some(po2) = p_off
                            && let Some(txt) = strings.get(&(po2, v.value_data))
                        {
                            let _ = writeln!(
                                plurals_xml,
                                "    <item quantity=\"{qty}\">{}</item>",
                                escape_xml(txt)
                            );
                        }
                    }
                    plurals_xml.push_str("  </plurals>\n");
                    has_pl = true;
                } else if tname == "array" && !items.is_empty() {
                    let _ = writeln!(arrays_xml, "  <array name=\"{}\">", escape_xml(key));
                    for (_, v) in items {
                        let p_off = v.string_pool_offset.or(global_pool_offset);
                        if v.value_type == 0x03
                            && let Some(po2) = p_off
                            && let Some(txt) = strings.get(&(po2, v.value_data))
                        {
                            let _ = writeln!(arrays_xml, "    <item>{}</item>", escape_xml(txt));
                        } else if v.value_type == 0x10 {
                            let _ = writeln!(arrays_xml, "    <item>{}</item>", v.value_data as i32);
                        }
                    }
                    arrays_xml.push_str("  </array>\n");
                    has_arr = true;
                } else if tname == "style" && (!items.is_empty() || *parent_id != 0) {
                    if *parent_id != 0 {
                        let _ = writeln!(
                            styles_xml,
                            "  <style name=\"{}\" parent=\"@0x{:08x}\">",
                            escape_xml(key),
                            parent_id
                        );
                    } else {
                        let _ = writeln!(styles_xml, "  <style name=\"{}\">", escape_xml(key));
                    }
                    for (nid, v) in items {
                        let p_off = v.string_pool_offset.or(global_pool_offset);
                        let rendered = if v.value_type == 0x03
                            && let Some(po2) = p_off
                            && let Some(txt) = strings.get(&(po2, v.value_data))
                        {
                            escape_xml(txt)
                        } else if (0x1c..=0x1f).contains(&v.value_type) {
                            format!("#{:08x}", v.value_data)
                        } else if v.value_type == 0x05 {
                            format_android_dimension(v.value_data)
                        } else if v.value_type == 0x12 {
                            if v.value_data != 0 {
                                "true".into()
                            } else {
                                "false".into()
                            }
                        } else if v.value_type == 0x01 {
                            format!("@0x{:08x}", v.value_data)
                        } else {
                            format!("0x{:x}", v.value_data)
                        };
                        let _ = writeln!(
                            styles_xml,
                            "    <item name=\"attr_0x{:08x}\">{rendered}</item>",
                            nid
                        );
                    }
                    styles_xml.push_str("  </style>\n");
                    has_st = true;
                } else if tname == "id" {
                    let _ = writeln!(
                        ids_xml,
                        "  <item type=\"id\" name=\"{}\" />",
                        escape_xml(key)
                    );
                    has_id = true;
                }
                continue;
            }
            EntryContents::Simple { value: val } | EntryContents::Compact { value: val } => {
                // Record archive file-path -> (type, key) reverse index for obfuscated AXML layouts/menus/xmls.
                if val.value_type == 0x03
                    && let Some(p_off) = val.string_pool_offset.or(global_pool_offset)
                    && let Some(text_val) = strings.get(&(p_off, val.value_data))
                {
                    if tname != "string"
                        && !text_val.is_empty()
                        && !text_val.contains('\n')
                        && text_val.len() <= 256
                    {
                        path_to_res
                            .entry(text_val.clone())
                            .or_insert_with(|| (tname.to_owned(), key.clone()));
                    }
                    if tname == "string" {
                        let _ = writeln!(
                            strings_xml,
                            "  <string name=\"{}\">{}</string>",
                            escape_xml(key),
                            escape_xml(text_val)
                        );
                        has_s = true;
                    }
                } else {
                    match tname {
                        "color" if (0x1c..=0x1f).contains(&val.value_type) => {
                            let _ = writeln!(
                                colors_xml,
                                "  <color name=\"{}\">#{:08x}</color>",
                                escape_xml(key),
                                val.value_data
                            );
                            has_c = true;
                        }
                        "dimen" if val.value_type == 0x05 => {
                            let _ = writeln!(
                                dimens_xml,
                                "  <dimen name=\"{}\">{}</dimen>",
                                escape_xml(key),
                                format_android_dimension(val.value_data)
                            );
                            has_d = true;
                        }
                        "bool" if val.value_type == 0x12 => {
                            let _ = writeln!(
                                bools_xml,
                                "  <bool name=\"{}\">{}</bool>",
                                escape_xml(key),
                                if val.value_data != 0 { "true" } else { "false" }
                            );
                            has_b = true;
                        }
                        "integer" if val.value_type == 0x10 => {
                            let _ = writeln!(
                                ints_xml,
                                "  <integer name=\"{}\">{}</integer>",
                                escape_xml(key),
                                val.value_data as i32
                            );
                            has_i = true;
                        }
                        "id" => {
                            let _ = writeln!(
                                ids_xml,
                                "  <item type=\"id\" name=\"{}\" />",
                                escape_xml(key)
                            );
                            has_id = true;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if has_s {
        strings_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/strings.xml".into(), strings_xml);
    }
    if has_c {
        colors_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/colors.xml".into(), colors_xml);
    }
    if has_d {
        dimens_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/dimens.xml".into(), dimens_xml);
    }
    if has_b {
        bools_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/bools.xml".into(), bools_xml);
    }
    if has_i {
        ints_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/integers.xml".into(), ints_xml);
    }
    if has_id {
        ids_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/ids.xml".into(), ids_xml);
    }
    if has_pl {
        plurals_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/plurals.xml".into(), plurals_xml);
    }
    if has_arr {
        arrays_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/arrays.xml".into(), arrays_xml);
    }
    if has_st {
        styles_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/styles.xml".into(), styles_xml);
    }
    if has_pub {
        public_xml.push_str("</resources>\n");
        values_xml.insert("android/res/values/public.xml".into(), public_xml);
    }
    (id_map, values_xml, path_to_res)
}

fn is_unlikely_axml_asset(lower: &str) -> bool {
    const NON_XML_EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".mp3", ".ogg", ".wav", ".m4a",
        ".mp4", ".webm", ".ttf", ".otf", ".woff", ".woff2", ".dex", ".so", ".arsc", ".sf", ".rsa",
        ".dsa", ".ec", ".mf", ".bin", ".dat", ".pak", ".json", ".txt", ".properties", ".kotlin_builtins",
        ".version", ".pro", ".cfg", ".cert", ".pem",
    ];
    lower.starts_with("meta-inf/")
        || lower.starts_with("lib/")
        || lower.starts_with("assets/")
        || NON_XML_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn collect_xml_entries_from_apk(
    apk_path: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
    arsc_out: &mut Option<Vec<u8>>,
    dex_out: &mut Vec<Vec<u8>>,
) -> Result<()> {
    let f = File::open(apk_path).with_context(|| format!("opening {}", apk_path.display()))?;
    let mut zip =
        ZipArchive::new(f).with_context(|| format!("reading zip {}", apk_path.display()))?;
    for i in 0..zip.len() {
        let Ok(mut entry) = zip.by_index(i) else {
            continue;
        };
        if entry.is_dir() || entry.size() > (MAX_XML_ENTRY_BYTES * 2) as u64 {
            continue;
        }
        let Ok(name_cow) = entry.name() else {
            continue;
        };
        let name = name_cow.into_owned();
        let lower = name.to_ascii_lowercase();
        if lower == "resources.arsc" && arsc_out.is_none() {
            let mut buf = Vec::new();
            if entry.read_to_end(&mut buf).is_ok() {
                *arsc_out = Some(buf);
            }
        } else if lower.starts_with("classes") && lower.ends_with(".dex") && dex_out.len() < 8 {
            let mut buf = Vec::new();
            if entry.read_to_end(&mut buf).is_ok() {
                dex_out.push(buf);
            }
        } else if out.len() < MAX_LAYOUT_FILES {
            let explicit_xml = lower == "androidmanifest.xml"
                || (lower.starts_with("res/")
                    && lower.ends_with(".xml")
                    && (lower.contains("/layout")
                        || lower.contains("/navigation")
                        || lower.contains("/menu")
                        || lower.contains("/xml")));
            // Also detect obfuscated AndResGuard / MT-ResGuard binary AXML files anywhere
            // (root Unicode `*.xml`, `res/<obf>`, `r/<obf>`) by inspecting the 4-byte AXML magic `0x00080003`.
            let probe_axml = !explicit_xml
                && entry.size() >= 8
                && entry.size() <= 4 * 1024 * 1024
                && !is_unlikely_axml_asset(&lower)
                && (lower.ends_with(".xml")
                    || lower.starts_with("res/")
                    || lower.starts_with("r/")
                    || !lower.contains('/'));
            if explicit_xml {
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok() {
                    out.push((name, buf));
                }
            } else if probe_axml {
                let mut hdr = [0u8; 4];
                if entry.read_exact(&mut hdr).is_ok() && android_axml::has_magic(&hdr) {
                    let mut buf = Vec::with_capacity(entry.size() as usize);
                    buf.extend_from_slice(&hdr);
                    if entry.read_to_end(&mut buf).is_ok() {
                        out.push((name, buf));
                    }
                }
            }
        }
    }
    Ok(())
}

fn link_activities_and_di(
    dex_blobs: &[Vec<u8>],
    extra_source_texts: &[(String, String)],
    res_id_map: &BTreeMap<u32, String>,
) -> (Vec<ActivityLayoutBinding>, Vec<DiBinding>) {
    let mut bindings = Vec::new();
    let mut di = Vec::new();
    let mut seen_di = BTreeSet::new();

    for blob in dex_blobs {
        let Ok(refs) = dex::DalvikReferences::parse(blob) else {
            continue;
        };
        let total = refs.class_count();
        for ci in 0..total.min(8_192) {
            let Ok(def) = refs.class_def(ci) else {
                continue;
            };
            let cls = def
                .descriptor
                .value
                .trim_start_matches('L')
                .trim_end_matches(';')
                .replace('/', ".");
            if cls.is_empty() {
                continue;
            }
            let short = cls.rsplit('.').next().unwrap_or(&cls);
            if short.starts_with("Dagger")
                && (short.contains("Component") || short.ends_with("Component"))
                && seen_di.insert(("dagger", cls.clone()))
            {
                di.push(DiBinding {
                    container_framework: "Dagger/Hilt".into(),
                    provider_class: cls.clone(),
                    requested_type: short.trim_start_matches("Dagger").to_owned(),
                    implementation_type: cls.clone(),
                    scope: Some("SingletonComponent".into()),
                });
            } else if let Some(target) = short.strip_suffix("_Factory")
                && seen_di.insert(("factory", cls.clone()))
            {
                di.push(DiBinding {
                    container_framework: "Dagger/Hilt".into(),
                    provider_class: cls.clone(),
                    requested_type: target.to_owned(),
                    implementation_type: cls.trim_end_matches("_Factory").to_owned(),
                    scope: Some("FactoryProvider".into()),
                });
            } else if short.starts_with("Hilt_") && seen_di.insert(("hilt", cls.clone())) {
                di.push(DiBinding {
                    container_framework: "Hilt".into(),
                    provider_class: cls.clone(),
                    requested_type: short.trim_start_matches("Hilt_").to_owned(),
                    implementation_type: cls.clone(),
                    scope: Some("AndroidEntryPoint".into()),
                });
            }
        }
    }

    // Link Activity/Fragment/ViewModel source files against `R.layout.*` and `R.id.*`
    for (name, src) in extra_source_texts {
        let mut layouts = BTreeSet::new();
        let mut view_ids = BTreeSet::new();
        let mut cursor = 0usize;
        while let Some(rel) = src[cursor..].find("R.layout.") {
            let s = cursor + rel + 9;
            let end = src[s..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .map(|r| s + r)
                .unwrap_or(src.len());
            if end > s {
                layouts.insert(src[s..end].to_owned());
            }
            cursor = end;
        }
        cursor = 0;
        while let Some(rel) = src[cursor..].find("R.id.") {
            let s = cursor + rel + 5;
            let end = src[s..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .map(|r| s + r)
                .unwrap_or(src.len());
            if end > s {
                view_ids.insert(src[s..end].to_owned());
            }
            cursor = end;
        }
        if !layouts.is_empty() || !view_ids.is_empty() {
            bindings.push(ActivityLayoutBinding {
                component_class: name.clone(),
                bound_layouts: layouts.into_iter().collect(),
                bound_view_ids: view_ids.into_iter().collect(),
            });
        }
        // Also scan source files for Dagger/Hilt annotations when DEX wasn't re-parsed
        if (src.contains("Dagger") || src.contains("@Inject") || src.contains("@AndroidEntryPoint"))
            && seen_di.insert(("src_di", name.clone()))
        {
            di.push(DiBinding {
                container_framework: "Dagger/Hilt".into(),
                provider_class: name.clone(),
                requested_type: name.clone(),
                implementation_type: name.clone(),
                scope: Some("InjectedComponent".into()),
            });
        }
    }

    let _ = res_id_map;
    (bindings, di)
}

pub fn reconstruct_android_components(
    input: &Path,
    output_dir: Option<&Path>,
    dex_paths: &[PathBuf],
    source_texts: &[(String, String)],
) -> Result<AndroidComponentsReport> {
    let mut xml_entries = Vec::new();
    let mut arsc_bytes_opt: Option<Vec<u8>> = None;
    let mut pb_res_bytes_opt: Option<Vec<u8>> = None;
    let mut dex_blobs = Vec::new();

    if input.is_file() {
        let ext = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if crate::split_apk::is_split_container_path(input) {
            let vc = crate::split_apk::VirtualSplitContainer::open(input)?;
            let batch = vc.read_entries_batch(|e| {
                let lower = e.virtual_path.to_ascii_lowercase();
                let is_res = lower == "resources.arsc"
                    || lower == "resources.pb"
                    || lower.ends_with("/resources.pb");
                let is_dex = lower.ends_with(".dex")
                    && (lower.starts_with("classes") || lower.contains("/dex/classes"));
                let skip_media = lower.ends_with(".png")
                    || lower.ends_with(".webp")
                    || lower.ends_with(".jpg")
                    || lower.ends_with(".jpeg")
                    || lower.ends_with(".gif")
                    || lower.ends_with(".mp3")
                    || lower.ends_with(".ogg")
                    || lower.ends_with(".wav")
                    || lower.ends_with(".mp4")
                    || lower.ends_with(".so")
                    || lower.ends_with(".ttf")
                    || lower.ends_with(".otf")
                    || lower.ends_with(".rsa")
                    || lower.ends_with(".sf")
                    || lower.ends_with(".mf")
                    || lower.starts_with("meta-inf/");
                let is_xml_cand = lower == "androidmanifest.xml"
                    || lower.ends_with("/androidmanifest.xml")
                    || lower.ends_with(".xml")
                    || (!skip_media && e.size >= 16 && e.size <= 512 * 1024);
                is_xml_cand || is_res || is_dex
            })?;
            for (_, vp, buf) in batch {
                let lower = vp.to_ascii_lowercase();
                if lower == "resources.arsc" && arsc_bytes_opt.is_none() {
                    arsc_bytes_opt = Some(buf);
                } else if (lower == "resources.pb" || lower.ends_with("/resources.pb"))
                    && pb_res_bytes_opt.is_none()
                {
                    pb_res_bytes_opt = Some(buf);
                } else if lower.ends_with(".dex") && dex_blobs.len() < 8 {
                    dex_blobs.push(buf);
                } else if (android_axml::has_magic(&buf)
                    || crate::aab_proto::looks_like_pb_xml(&buf)
                    || lower.ends_with(".xml"))
                    && xml_entries.len() < MAX_LAYOUT_FILES
                {
                    xml_entries.push((vp, buf));
                }
            }
        } else if ext == "apk" || ext == "zip" {
            collect_xml_entries_from_apk(
                input,
                &mut xml_entries,
                &mut arsc_bytes_opt,
                &mut dex_blobs,
            )?;
        } else {
            let raw = fs::read(input).unwrap_or_default();
            if android_axml::has_magic(&raw) || crate::aab_proto::looks_like_pb_xml(&raw) {
                let nm = input
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "layout.xml".into());
                xml_entries.push((format!("res/layout/{nm}"), raw));
            }
        }
    } else if input.is_dir() {
        let mut stack = vec![input.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let lower = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
                if lower.ends_with("resources.arsc") && arsc_bytes_opt.is_none() {
                    arsc_bytes_opt = fs::read(&p).ok();
                } else if lower.ends_with(".dex") && dex_blobs.len() < 8 {
                    if let Ok(b) = fs::read(&p) {
                        dex_blobs.push(b);
                    }
                } else if lower.ends_with(".xml")
                    && (lower.contains("layout")
                        || lower.contains("navigation")
                        || lower.contains("menu")
                        || lower.contains("androidmanifest.xml"))
                    && xml_entries.len() < MAX_LAYOUT_FILES
                    && let Ok(b) = fs::read(&p)
                {
                    let rel = p
                        .strip_prefix(input)
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| lower.clone());
                    xml_entries.push((rel, b));
                }
            }
        }
    }

    for dp in dex_paths {
        if dex_blobs.len() >= 8 {
            break;
        }
        if let Ok(b) = fs::read(dp) {
            dex_blobs.push(b);
        }
    }

    let (res_id_map, values_files, path_to_res) =
        match (arsc_bytes_opt.as_deref(), pb_res_bytes_opt.as_deref()) {
            (Some(ab), _) => reconstruct_values_and_paths_from_arsc(ab),
            (None, Some(pb)) => {
                if let Ok(sum) = crate::aab_proto::decode_pb_resources(pb) {
                    let mut vf = BTreeMap::new();
                    if !sum.string_values.is_empty() {
                        let mut sx =
                            String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
                        for (k, v) in &sum.string_values {
                            let _ = writeln!(
                                sx,
                                "  <string name=\"{}\">{}</string>",
                                escape_xml(k),
                                escape_xml(v)
                            );
                        }
                        sx.push_str("</resources>\n");
                        vf.insert("android/res/values/strings.xml".into(), sx);
                    }
                    (sum.id_to_name, vf, BTreeMap::new())
                } else {
                    (BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
                }
            }
            (None, None) => (BTreeMap::new(), BTreeMap::new(), BTreeMap::new()),
        };

    let mut decoded_layouts = Vec::new();
    let mut xml_outputs: Vec<(String, String)> = Vec::new();
    let mut used_out_paths: BTreeSet<String> = BTreeSet::new();
    for (entry_idx, (arch_path, raw)) in xml_entries.iter().enumerate() {
        let decoded_str =
            if android_axml::has_magic(raw) || crate::aab_proto::looks_like_pb_xml(raw) {
                android_axml::decode_with_resource_map(raw, true, Some(&res_id_map))
                    .ok()
                    .and_then(|r| r.xml)
            } else if raw.starts_with(b"<?xml") || raw.starts_with(b"<") {
                Some(String::from_utf8_lossy(raw).into_owned())
            } else {
                None
            };
        let Some(xml_text) = decoded_str else {
            continue;
        };
        let norm = arch_path.replace('\\', "/");
        let arsc_hint = path_to_res.get(&norm);
        let (root, view_ids) = parse_view_hierarchy(&xml_text);
        let root_tag = root.as_ref().map(|n| n.tag.as_str()).unwrap_or("");
        let kind: &str = if norm.eq_ignore_ascii_case("AndroidManifest.xml") {
            "manifest"
        } else if let Some((rt, _)) = arsc_hint {
            match rt.as_str() {
                "layout" => "layout",
                "menu" => "menu",
                "navigation" => "navigation",
                "drawable" | "color" => "drawable",
                "anim" | "animator" | "interpolator" => "anim",
                "xml" => "xml",
                _ => "xml",
            }
        } else if norm.contains("/navigation") || root_tag == "navigation" {
            "navigation"
        } else if norm.contains("/menu") || root_tag == "menu" {
            "menu"
        } else if norm.contains("/layout") || is_android_container_tag(root_tag) {
            "layout"
        } else if matches!(root_tag, "vector" | "selector" | "shape" | "layer-list" | "ripple" | "animated-selector") {
            "drawable"
        } else {
            "xml"
        };
        let layout_name = if let Some((_, rk)) = arsc_hint {
            sanitize_res_filename(rk, entry_idx)
        } else {
            Path::new(&norm)
                .file_stem()
                .map(|s| sanitize_res_filename(&s.to_string_lossy(), entry_idx))
                .unwrap_or_else(|| format!("res_{entry_idx:04}"))
        };
        let mut clean_rel = if norm.eq_ignore_ascii_case("AndroidManifest.xml") {
            "android/AndroidManifest.xml".to_owned()
        } else if norm.starts_with("android/") && norm.is_ascii() {
            norm.clone()
        } else if norm.starts_with("res/") && norm.ends_with(".xml") && norm.is_ascii() {
            format!("android/{norm}")
        } else {
            format!("android/res/{kind}/{layout_name}.xml")
        };
        let low_rel = clean_rel.to_ascii_lowercase();
        if !used_out_paths.insert(low_rel) {
            clean_rel = format!("android/res/{kind}/{layout_name}_{entry_idx:04}.xml");
            used_out_paths.insert(clean_rel.to_ascii_lowercase());
        }
        let elem_count = xml_text.matches('<').count().saturating_sub(1);
        decoded_layouts.push(DecodedLayoutSummary {
            archive_path: norm,
            layout_name,
            kind: kind.into(),
            element_count: elem_count,
            root,
            view_ids,
        });
        xml_outputs.push((clean_rel, xml_text));
    }

    let (activity_bindings, di_bindings) =
        link_activities_and_di(&dex_blobs, source_texts, &res_id_map);

    let mut report = AndroidComponentsReport {
        status: "ok".into(),
        resource_ids_mapped: res_id_map.len(),
        layouts_decoded: decoded_layouts.len(),
        values_files_emitted: values_files.len(),
        activity_bindings_count: activity_bindings.len(),
        di_bindings_count: di_bindings.len(),
        layouts: decoded_layouts,
        activity_bindings,
        di_bindings,
        written_files: Vec::new(),
    };

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        let mut written = Vec::new();
        for (rel, body) in xml_outputs {
            let dest = out.join(rel);
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&dest, body)?;
            written.push(dest.display().to_string());
        }
        for (rel, body) in &values_files {
            let dest = out.join(rel);
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&dest, body)?;
            written.push(dest.display().to_string());
        }
        let ui_p = out.join("android/ui-containers.json");
        if let Some(p) = ui_p.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&ui_p, serde_json::to_string_pretty(&report.layouts)?)?;
        written.push(ui_p.display().to_string());

        let di_p = out.join("android/di-containers.json");
        fs::write(&di_p, serde_json::to_string_pretty(&report.di_bindings)?)?;
        written.push(di_p.display().to_string());

        report.written_files = written;
    }

    Ok(report)
}

/// Repacks an original APK applying modified XML (re-encoded to binary AXML), DEX, or `.so` overrides,
/// enforcing `Stored` + 4-byte `zipalign` for `resources.arsc` / `.so` and generating fresh v1 `META-INF` SHA-256 manifests.
pub fn repack_apk_aligned(
    orig_apk: &Path,
    overrides: &BTreeMap<String, Vec<u8>>,
    out_apk: &Path,
) -> Result<ApkRepackReport> {
    if let Some(p) = out_apk.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    let src_f = File::open(orig_apk).with_context(|| format!("opening {}", orig_apk.display()))?;
    let mut src_zip = ZipArchive::new(src_f)?;

    let out_f = File::create(out_apk).with_context(|| format!("creating {}", out_apk.display()))?;
    let mut zw = ZipWriter::new(out_f);

    let mut manifest_mf =
        String::from("Manifest-Version: 1.0\r\nCreated-By: Cuts-Anything SAR Repacker\r\n\r\n");
    let mut cuts_sf =
        String::from("Signature-Version: 1.0\r\nCreated-By: Cuts-Anything SAR Repacker\r\n\r\n");
    let mut seen_names = BTreeSet::new();
    let mut entries_written = 0usize;
    let mut overrides_applied = 0usize;
    let mut aligned_stored_entries = 0usize;

    let normalize_payload = |name: &str, raw: Vec<u8>| -> Result<Vec<u8>> {
        let lower = name.to_ascii_lowercase();
        let is_axml_target = lower == "androidmanifest.xml"
            || (lower.starts_with("res/") && lower.ends_with(".xml"));
        if is_axml_target
            && !android_axml::has_magic(&raw)
            && (raw.starts_with(b"<?xml") || raw.starts_with(b"<"))
        {
            let s = std::str::from_utf8(&raw).context("non-UTF8 XML override")?;
            android_axml::encode_xml_to_axml(s)
        } else {
            Ok(raw)
        }
    };

    for i in 0..src_zip.len() {
        let Ok(mut entry) = src_zip.by_index(i) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let Ok(name_cow) = entry.name() else {
            continue;
        };
        let name = name_cow.into_owned();
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && (upper == "META-INF/MANIFEST.MF"
                || upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC"))
        {
            continue;
        }
        seen_names.insert(name.clone());

        let data = if let Some(ov) = overrides.get(&name) {
            overrides_applied += 1;
            normalize_payload(&name, ov.clone())?
        } else {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf)?;
            buf
        };

        let lower = name.to_ascii_lowercase();
        let store_aligned = lower == "resources.arsc" || lower.ends_with(".so");
        let opts = if store_aligned {
            aligned_stored_entries += 1;
            SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_alignment(4)
        } else {
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated)
        };
        zw.start_file(&name, opts)?;
        zw.write_all(&data)?;
        entries_written += 1;

        let digest_b64 = B64.encode(crypto_hash::sha256(&data));
        let entry_block = format!("Name: {name}\r\nSHA-256-Digest: {digest_b64}\r\n\r\n");
        manifest_mf.push_str(&entry_block);
        let sf_block_digest = B64.encode(crypto_hash::sha256(entry_block.as_bytes()));
        cuts_sf.push_str(&format!(
            "Name: {name}\r\nSHA-256-Digest: {sf_block_digest}\r\n\r\n"
        ));
    }

    // Write any brand-new overrides not originally in source APK
    for (name, ov) in overrides {
        if seen_names.contains(name) {
            continue;
        }
        let data = normalize_payload(name, ov.clone())?;
        let lower = name.to_ascii_lowercase();
        let store_aligned = lower == "resources.arsc" || lower.ends_with(".so");
        let opts = if store_aligned {
            aligned_stored_entries += 1;
            SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_alignment(4)
        } else {
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated)
        };
        zw.start_file(name, opts)?;
        zw.write_all(&data)?;
        overrides_applied += 1;
        entries_written += 1;

        let digest_b64 = B64.encode(crypto_hash::sha256(&data));
        let entry_block = format!("Name: {name}\r\nSHA-256-Digest: {digest_b64}\r\n\r\n");
        manifest_mf.push_str(&entry_block);
        let sf_block_digest = B64.encode(crypto_hash::sha256(entry_block.as_bytes()));
        cuts_sf.push_str(&format!(
            "Name: {name}\r\nSHA-256-Digest: {sf_block_digest}\r\n\r\n"
        ));
    }

    let mf_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zw.start_file("META-INF/MANIFEST.MF", mf_opts)?;
    zw.write_all(manifest_mf.as_bytes())?;
    zw.start_file("META-INF/CUTS.SF", mf_opts)?;
    zw.write_all(cuts_sf.as_bytes())?;
    entries_written += 2;
    zw.finish()?;

    if out_apk.is_file() == false {
        bail!("repacked APK was not finalized");
    }

    Ok(ApkRepackReport {
        status: "ok".into(),
        output_apk: out_apk.display().to_string(),
        entries_written,
        overrides_applied,
        aligned_stored_entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_layout_parses_containers_and_repacks_aligned_apk() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("android_comp_test").unwrap();
        let apk_in = dir.path().join("sample.apk");
        let apk_out = dir.path().join("sample_rebuilt.apk");

        let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.sar">
  <application android:name=".DemoApp">
    <activity android:name=".MainActivity"/>
  </application>
</manifest>"#;
        let layout_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="match_parent" android:orientation="vertical">
  <Button android:id="@0x7f080001" android:layout_width="wrap_content" android:layout_height="wrap_content" android:text="Launch"/>
</LinearLayout>"#;

        let manifest_axml = android_axml::encode_xml_to_axml(manifest_xml).unwrap();
        let layout_axml = android_axml::encode_xml_to_axml(layout_xml).unwrap();

        {
            let mut zw = ZipWriter::new(File::create(&apk_in).unwrap());
            let stored = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_alignment(4);
            let defl = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("AndroidManifest.xml", defl).unwrap();
            zw.write_all(&manifest_axml).unwrap();
            zw.start_file("res/layout/activity_main.xml", defl).unwrap();
            zw.write_all(&layout_axml).unwrap();
            zw.start_file("lib/arm64-v8a/libnative.so", stored).unwrap();
            zw.write_all(b"\x7fELF\x02\x01\x01\x00").unwrap();
            zw.finish().unwrap();
        }

        let src_pairs = vec![(
            "com.demo.sar.MainActivity".into(),
            "setContentView(R.layout.activity_main); findViewById(R.id.btn_launch);".into(),
        )];
        let rep =
            reconstruct_android_components(&apk_in, Some(&dir.path().join("out")), &[], &src_pairs)
                .expect("reconstruct android components");
        assert_eq!(rep.layouts_decoded, 2);
        assert_eq!(rep.activity_bindings_count, 1);
        let lay = rep
            .layouts
            .iter()
            .find(|l| l.layout_name == "activity_main")
            .unwrap();
        let root = lay.root.as_ref().unwrap();
        assert_eq!(root.tag, "LinearLayout");
        assert!(root.is_container);
        assert_eq!(root.children.len(), 1);
        assert_eq!(root.children[0].tag, "Button");

        let edited_layout = r#"<?xml version="1.0" encoding="utf-8"?>
<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="match_parent">
  <TextView android:id="@0x7f080002" android:text="Updated"/>
</FrameLayout>"#;
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "res/layout/activity_main.xml".into(),
            edited_layout.as_bytes().to_vec(),
        );
        let rrep = repack_apk_aligned(&apk_in, &overrides, &apk_out).expect("repack apk");
        assert_eq!(rrep.overrides_applied, 1);
        assert_eq!(rrep.aligned_stored_entries, 1);

        let zf = ZipArchive::new(File::open(&apk_out).unwrap()).unwrap();
        let mut z2 = zf;
        let mut axml_bytes = Vec::new();
        z2.by_name("res/layout/activity_main.xml")
            .unwrap()
            .read_to_end(&mut axml_bytes)
            .unwrap();
        assert!(android_axml::has_magic(&axml_bytes));
        let dec = android_axml::decode(&axml_bytes, true).unwrap();
        assert!(dec.xml.unwrap().contains("<FrameLayout"));
        let lib_e = z2.by_name("lib/arm64-v8a/libnative.so").unwrap();
        assert_eq!(
            lib_e.data_start().expect("stored data_start") % 4,
            0,
            "stored .so must be 4-byte aligned"
        );
    }
}

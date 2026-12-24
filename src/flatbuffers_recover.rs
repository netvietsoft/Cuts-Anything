//! Pure Safe-Rust Schema-less Google FlatBuffers Binary Recovery.
//!
//! Walks binary FlatBuffers tables via `root uoffset_t` -> `soffset_t vtable`
//! without requiring a pre-supplied `.fbs` schema, infers field slot widths and
//! value types (`scalar` / `string` / `vector` / nested `table`), and emits both
//! a synthesized `.fbs` schema and decoded `.json` payloads.
//!
//! Accepts single `.bytes` files, directories, UnityFS `.bundle` archives, `.apk`,
//! or split `.xapk`/`.apks` containers. 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const MAX_FB_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_FB_DEPTH: usize = 20;
pub const MAX_FB_FIELDS: usize = 256;
pub const MAX_FB_VEC_ELEMS: usize = 4_096;
const MAX_JSON_ARRAY_PREVIEW: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlatBufferFieldSchema {
    pub slot: usize,
    pub voffset: u16,
    pub name: String,
    pub fbs_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlatBufferTableSchema {
    pub name: String,
    pub vtable_size: u16,
    pub object_size: u16,
    pub fields: Vec<FlatBufferFieldSchema>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedFlatBufferItem {
    pub name: String,
    pub byte_size: usize,
    pub field_count: usize,
    pub root_json: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlatBuffersRecoverReport {
    pub status: &'static str,
    pub files_scanned: usize,
    pub files_decoded: usize,
    pub schemas_inferred: usize,
    pub fbs_schema: String,
    pub items: Vec<DecodedFlatBufferItem>,
    pub output_dir: Option<String>,
}

fn r_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn r_i16(b: &[u8], off: usize) -> Option<i16> {
    let s = b.get(off..off + 2)?;
    Some(i16::from_le_bytes([s[0], s[1]]))
}

fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_i32(b: &[u8], off: usize) -> Option<i32> {
    let s = b.get(off..off + 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_i64(b: &[u8], off: usize) -> Option<i64> {
    let s = b.get(off..off + 8)?;
    Some(i64::from_le_bytes(s.try_into().ok()?))
}

fn r_f32(b: &[u8], off: usize) -> Option<f32> {
    let s = b.get(off..off + 4)?;
    Some(f32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn validate_table_at(buf: &[u8], table_pos: usize) -> Option<(usize, usize, usize)> {
    let soff = r_i32(buf, table_pos)?;
    if soff == 0 {
        return None;
    }
    let vt_pos_i = i64::try_from(table_pos)
        .ok()?
        .checked_sub(i64::from(soff))?;
    if vt_pos_i < 0 {
        return None;
    }
    let vt_pos = usize::try_from(vt_pos_i).ok()?;
    let vt_size = usize::from(r_u16(buf, vt_pos)?);
    let obj_size = usize::from(r_u16(buf, vt_pos + 2)?);
    if vt_size < 4
        || !vt_size.is_multiple_of(2)
        || vt_size > 4 + MAX_FB_FIELDS * 2
        || vt_pos.checked_add(vt_size)? > buf.len()
        || obj_size < 4
        || table_pos.checked_add(obj_size)? > buf.len()
    {
        return None;
    }
    // Sanity check all present vtable field offsets lie inside [4, obj_size).
    let n_fields = (vt_size - 4) / 2;
    let mut non_zero = 0usize;
    for s in 0..n_fields {
        let off = usize::from(r_u16(buf, vt_pos + 4 + s * 2)?);
        if off != 0 {
            if off < 4 || off >= obj_size {
                return None;
            }
            non_zero += 1;
        }
    }
    if n_fields > 0 && non_zero == 0 {
        // Empty table is still valid when vt_size == 4 or all fields omitted.
    }
    Some((vt_pos, vt_size, obj_size))
}

fn try_decode_fb_string(buf: &[u8], target: usize) -> Option<String> {
    let len = r_u32(buf, target)? as usize;
    if len > 4096 {
        return None;
    }
    let start = target.checked_add(4)?;
    let end = start.checked_add(len)?;
    if end >= buf.len() || buf[end] != 0 {
        return None;
    }
    let slice = buf.get(start..end)?;
    let s = std::str::from_utf8(slice).ok()?;
    if len > 0
        && !s
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    Some(s.to_owned())
}

fn decode_table_recursive(
    buf: &[u8],
    table_pos: usize,
    table_name: &str,
    depth: usize,
    schemas: &mut BTreeMap<String, FlatBufferTableSchema>,
    tables_seen: &mut usize,
) -> Option<(FlatBufferTableSchema, Value)> {
    if depth > MAX_FB_DEPTH || *tables_seen >= 8_192 {
        return None;
    }
    let (vt_pos, vt_size, obj_size) = validate_table_at(buf, table_pos)?;
    *tables_seen += 1;
    let n_fields = (vt_size - 4) / 2;

    // Collect active (slot, voff) pairs sorted by voff to infer slot byte widths.
    let mut active: Vec<(usize, usize)> = Vec::new();
    for s in 0..n_fields {
        let voff = usize::from(r_u16(buf, vt_pos + 4 + s * 2)?);
        if voff >= 4 && voff < obj_size {
            active.push((s, voff));
        }
    }
    let mut sorted_offs: Vec<usize> = active.iter().map(|(_, o)| *o).collect();
    sorted_offs.sort_unstable();
    sorted_offs.dedup();
    let width_of = |voff: usize| -> usize {
        if let Some(pos) = sorted_offs.iter().position(|&o| o == voff) {
            let next = sorted_offs.get(pos + 1).copied().unwrap_or(obj_size);
            next.saturating_sub(voff)
        } else {
            obj_size.saturating_sub(voff)
        }
    };

    let mut obj = Map::new();
    let mut field_schemas = Vec::new();

    for (slot, voff) in active {
        let fpos = table_pos.checked_add(voff)?;
        let w = width_of(voff);
        let fname = format!("field_{slot}");
        let (fbs_type, val) = if w == 1 {
            let byte = *buf.get(fpos)?;
            ("ubyte".to_owned(), json!(byte))
        } else if w == 2 {
            let v = r_i16(buf, fpos)?;
            ("short".to_owned(), json!(v))
        } else if w >= 8 && w % 8 == 0 && w == 8 {
            let v = r_i64(buf, fpos)?;
            ("long".to_owned(), json!(v))
        } else if w >= 4 {
            let raw_u = r_u32(buf, fpos)?;
            let raw_i = raw_u as i32;
            let uoff = raw_u as usize;
            let target_opt = if uoff >= 4 && uoff < buf.len() {
                fpos.checked_add(uoff).filter(|&t| t + 4 <= buf.len())
            } else {
                None
            };
            let min_out_of_table = obj_size.saturating_sub(voff);
            if let Some(target) = target_opt
                && uoff >= min_out_of_table
                && let Some(cnt) = r_u32(buf, target).map(|c| c as usize)
                && (1..=MAX_FB_VEC_ELEMS).contains(&cnt)
                && let Some(vec_end) = target
                    .checked_add(4)
                    .and_then(|s| s.checked_add(cnt.saturating_mul(4)))
                && vec_end <= buf.len()
                && depth < MAX_FB_DEPTH
            {
                // Probe vector element 0 as child table, string, or scalar int32 array.
                let elem0_pos = target + 4;
                let elem0_uoff = r_u32(buf, elem0_pos).unwrap_or(0) as usize;
                let elem0_tgt = elem0_pos
                    .checked_add(elem0_uoff)
                    .filter(|&t| elem0_uoff >= 4 && t + 4 <= buf.len());
                if let Some(et0) = elem0_tgt
                    && validate_table_at(buf, et0).is_some()
                {
                    let child_name = format!("{table_name}_F{slot}");
                    let mut arr = Vec::new();
                    let mut ok = true;
                    for ei in 0..cnt.min(MAX_JSON_ARRAY_PREVIEW) {
                        let ep = target + 4 + ei * 4;
                        let eo = r_u32(buf, ep).unwrap_or(0) as usize;
                        if let Some(et) = ep.checked_add(eo)
                            && let Some((_, cv)) = decode_table_recursive(
                                buf,
                                et,
                                &child_name,
                                depth + 1,
                                schemas,
                                tables_seen,
                            )
                        {
                            arr.push(cv);
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok && !arr.is_empty() {
                        (format!("[{child_name}]"), Value::Array(arr))
                    } else {
                        let mut ints = Vec::new();
                        for ei in 0..cnt.min(MAX_JSON_ARRAY_PREVIEW) {
                            ints.push(json!(r_i32(buf, target + 4 + ei * 4).unwrap_or(0)));
                        }
                        ("[int]".to_owned(), Value::Array(ints))
                    }
                } else if let Some(et0) = elem0_tgt
                    && try_decode_fb_string(buf, et0).is_some()
                {
                    let mut strs = Vec::new();
                    for ei in 0..cnt.min(MAX_JSON_ARRAY_PREVIEW) {
                        let ep = target + 4 + ei * 4;
                        let eo = r_u32(buf, ep).unwrap_or(0) as usize;
                        if let Some(et) = ep.checked_add(eo)
                            && let Some(s) = try_decode_fb_string(buf, et)
                        {
                            strs.push(json!(s));
                        }
                    }
                    ("[string]".to_owned(), Value::Array(strs))
                } else {
                    let mut ints = Vec::new();
                    for ei in 0..cnt.min(MAX_JSON_ARRAY_PREVIEW) {
                        ints.push(json!(r_i32(buf, target + 4 + ei * 4).unwrap_or(0)));
                    }
                    ("[int]".to_owned(), Value::Array(ints))
                }
            } else if let Some(target) = target_opt
                && uoff >= min_out_of_table
                && let Some(s) = try_decode_fb_string(buf, target)
            {
                ("string".to_owned(), json!(s))
            } else if let Some(target) = target_opt
                && uoff >= min_out_of_table
                && depth < MAX_FB_DEPTH
                && validate_table_at(buf, target).is_some()
                && let Some((child_schema, child_val)) = decode_table_recursive(
                    buf,
                    target,
                    &format!("{table_name}_F{slot}"),
                    depth + 1,
                    schemas,
                    tables_seen,
                )
            {
                (child_schema.name, child_val)
            } else if let Some(fv) = r_f32(buf, fpos)
                && fv.is_finite()
                && fv != 0.0
                && raw_u >= 0x3800_0000
                && raw_u <= 0x4E00_0000
            {
                ("float".to_owned(), json!(fv))
            } else {
                ("int".to_owned(), json!(raw_i))
            }
        } else {
            continue;
        };
        obj.insert(fname.clone(), val);
        field_schemas.push(FlatBufferFieldSchema {
            slot,
            voffset: voff as u16,
            name: fname,
            fbs_type,
        });
    }

    let schema = FlatBufferTableSchema {
        name: table_name.to_owned(),
        vtable_size: vt_size as u16,
        object_size: obj_size as u16,
        fields: field_schemas,
    };
    schemas
        .entry(table_name.to_owned())
        .and_modify(|existing| {
            let have: BTreeSet<usize> = existing.fields.iter().map(|f| f.slot).collect();
            for f in &schema.fields {
                if !have.contains(&f.slot) {
                    existing.fields.push(f.clone());
                }
            }
            existing.fields.sort_by_key(|f| f.slot);
        })
        .or_insert_with(|| schema.clone());

    Some((schema, Value::Object(obj)))
}

/// Attempt to decode a single schema-less FlatBuffers binary payload.
pub fn decode_flatbuffer_bytes(
    name: &str,
    buf: &[u8],
) -> Result<(
    FlatBufferTableSchema,
    Value,
    BTreeMap<String, FlatBufferTableSchema>,
)> {
    ensure!(
        buf.len() >= 12 && buf.len() <= MAX_FB_BYTES,
        "invalid FlatBuffers length {}",
        buf.len()
    );
    let first = r_u32(buf, 0).unwrap_or(0) as usize;
    let root_pos = if first.saturating_add(4) == buf.len() && buf.len() >= 16 {
        4usize.saturating_add(r_u32(buf, 4).unwrap_or(0) as usize)
    } else {
        first
    };
    if root_pos < 4 || root_pos.saturating_add(4) > buf.len() {
        bail!("invalid FlatBuffers root offset 0x{root_pos:x}");
    }
    let mut schemas = BTreeMap::new();
    let mut seen = 0usize;
    let Some((root_schema, val)) =
        decode_table_recursive(buf, root_pos, "RootTable", 0, &mut schemas, &mut seen)
    else {
        bail!("'{name}' does not contain a structurally valid FlatBuffers root table");
    };
    Ok((root_schema, val, schemas))
}

/// Render collected table schemas into a `.fbs` schema file.
pub fn render_fbs_schema(schemas: &BTreeMap<String, FlatBufferTableSchema>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Auto-recovered by Cuts Anything FlatBuffers recovery"
    );
    let _ = writeln!(out, "namespace CutsRecovered;\n");
    for (tname, ts) in schemas {
        let _ = writeln!(out, "table {tname} {{");
        for f in &ts.fields {
            let _ = writeln!(
                out,
                "    {}: {}; // voffset +{}",
                f.name, f.fbs_type, f.voffset
            );
        }
        let _ = writeln!(out, "}}\n");
    }
    if schemas.contains_key("RootTable") {
        let _ = writeln!(out, "root_type RootTable;");
    }
    out
}

fn process_payload(
    name: &str,
    bytes: &[u8],
    schemas_all: &mut BTreeMap<String, FlatBufferTableSchema>,
    items: &mut Vec<DecodedFlatBufferItem>,
    max_items: usize,
    out_dir: Option<&Path>,
) -> bool {
    let Ok((root_s, val, local_schemas)) = decode_flatbuffer_bytes(name, bytes) else {
        return false;
    };
    for (k, v) in local_schemas {
        schemas_all
            .entry(k)
            .and_modify(|ex| {
                let have: BTreeSet<usize> = ex.fields.iter().map(|f| f.slot).collect();
                for f in &v.fields {
                    if !have.contains(&f.slot) {
                        ex.fields.push(f.clone());
                    }
                }
                ex.fields.sort_by_key(|f| f.slot);
            })
            .or_insert(v);
    }
    if let Some(dir) = out_dir {
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if let Ok(txt) = serde_json::to_string_pretty(&val) {
            let _ = fs::write(dir.join(format!("{safe}.json")), txt);
        }
    }
    if items.len() < max_items {
        items.push(DecodedFlatBufferItem {
            name: name.to_owned(),
            byte_size: bytes.len(),
            field_count: root_s.fields.len(),
            root_json: val,
        });
    }
    true
}

/// Recover FlatBuffers schemas and JSON payloads from a `.bytes` file, directory,
/// UnityFS `.bundle`, `.apk`, or split `.xapk`/`.apks` container.
pub fn recover_flatbuffers_path(
    path: &Path,
    out_dir: Option<&Path>,
    max_items: usize,
) -> Result<FlatBuffersRecoverReport> {
    if let Some(d) = out_dir {
        fs::create_dir_all(d)?;
    }
    let cap = if max_items == 0 {
        64
    } else {
        max_items.min(500)
    };
    let mut schemas_all = BTreeMap::new();
    let mut items = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_decoded = 0usize;

    if path.is_dir() {
        let mut paths = Vec::new();
        for e in fs::read_dir(path)? {
            let p = e?.path();
            if p.is_file() {
                paths.push(p);
            }
        }
        paths.sort();
        for p in paths {
            let bytes = fs::read(&p)?;
            if bytes.len() > MAX_FB_BYTES {
                continue;
            }
            files_scanned += 1;
            let nm = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if process_payload(&nm, &bytes, &mut schemas_all, &mut items, cap, out_dir) {
                files_decoded += 1;
            }
        }
    } else if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let bundles = vc.read_entries_batch(|e| {
            let low = e.virtual_path.to_ascii_lowercase();
            low.ends_with(".bundle") && low.contains("level")
        })?;
        for (_, vp, bbytes) in bundles {
            let (sc, dc) =
                scan_unityfs_bundle_bytes(&vp, &bbytes, &mut schemas_all, &mut items, cap, out_dir);
            files_scanned += sc;
            files_decoded += dc;
        }
    } else {
        let bytes = fs::read(path)?;
        if bytes.starts_with(b"UnityFS") {
            let nm = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let (sc, dc) =
                scan_unityfs_bundle_bytes(&nm, &bytes, &mut schemas_all, &mut items, cap, out_dir);
            files_scanned += sc;
            files_decoded += dc;
        } else {
            files_scanned = 1;
            let nm = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if process_payload(&nm, &bytes, &mut schemas_all, &mut items, cap, out_dir) {
                files_decoded = 1;
            }
        }
    }

    let fbs_schema = render_fbs_schema(&schemas_all);
    if let Some(d) = out_dir {
        fs::write(d.join("schema.fbs"), &fbs_schema)?;
    }

    Ok(FlatBuffersRecoverReport {
        status: if files_decoded > 0 {
            "complete"
        } else {
            "partial"
        },
        files_scanned,
        files_decoded,
        schemas_inferred: schemas_all.len(),
        fbs_schema,
        items,
        output_dir: out_dir.map(|d| d.display().to_string()),
    })
}

fn scan_unityfs_bundle_bytes(
    _label: &str,
    bundle_bytes: &[u8],
    schemas_all: &mut BTreeMap<String, FlatBufferTableSchema>,
    items: &mut Vec<DecodedFlatBufferItem>,
    cap: usize,
    out_dir: Option<&Path>,
) -> (usize, usize) {
    let mut scanned = 0usize;
    let mut decoded = 0usize;
    if let Ok(assets) = crate::unity_media::extract_unityfs_text_assets_bytes(bundle_bytes) {
        for (aname, abytes) in assets {
            if abytes.len() < 12 || abytes.len() > MAX_FB_BYTES {
                continue;
            }
            scanned += 1;
            if process_payload(&aname, &abytes, schemas_all, items, cap, out_dir) {
                decoded += 1;
            }
        }
    }
    (scanned, decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn build_synthetic_flatbuffer() -> Vec<u8> {
        // Root table at 0x10: soff=-4 -> vtable at 0x0C? Put vtable at 0x04, root at 0x14!
        // Layout:
        // [0x00..0x04]: root_uoff = 0x10 (16)
        // [0x04..0x0E]: vtable (vt_size=10, obj_size=12, f0=4, f1=8, f2=0)
        // [0x10..0x1C]: root table (soff = 0x10 - 0x04 = 12, f0=i32(42), f1=uoff->0x1C (0x1C - 0x18 = 4))
        // [0x1C..0x28]: string len=5 "level\0" + pad
        let mut b = vec![0u8; 0x28];
        b[0..4].copy_from_slice(&0x10u32.to_le_bytes());
        b[4..6].copy_from_slice(&10u16.to_le_bytes()); // vt_size
        b[6..8].copy_from_slice(&12u16.to_le_bytes()); // obj_size
        b[8..10].copy_from_slice(&4u16.to_le_bytes()); // field_0 off
        b[10..12].copy_from_slice(&8u16.to_le_bytes()); // field_1 off
        b[12..14].copy_from_slice(&0u16.to_le_bytes()); // field_2 absent
        b[0x10..0x14].copy_from_slice(&12i32.to_le_bytes()); // soff -> 0x04
        b[0x14..0x18].copy_from_slice(&42i32.to_le_bytes()); // field_0
        b[0x18..0x1C].copy_from_slice(&4u32.to_le_bytes()); // field_1 -> 0x1C
        b[0x1C..0x20].copy_from_slice(&5u32.to_le_bytes());
        b[0x20..0x26].copy_from_slice(b"level\0");
        b
    }

    #[test]
    fn recovers_schemaless_flatbuffer_table_string_and_fbs_schema() {
        let fb = build_synthetic_flatbuffer();
        let (schema, val, map) = decode_flatbuffer_bytes("demo_lvl.bytes", &fb).unwrap();
        assert_eq!(schema.fields.len(), 2);
        assert_eq!(val["field_0"], 42);
        assert_eq!(val["field_1"], "level");
        let fbs = render_fbs_schema(&map);
        assert!(fbs.contains("table RootTable"), "{fbs}");
        assert!(fbs.contains("field_1: string;"), "{fbs}");
    }
}

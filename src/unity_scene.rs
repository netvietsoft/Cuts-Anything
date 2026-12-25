//! Unity Scene (`.unity`), Prefab (`.prefab`), `SerializedFile` (v15-v22),
//! `GameObject` <-> `MonoBehaviour` <-> `MonoScript` `.cs.meta` GUID reconstructor,
//! and 2-way `UnityFS` LZ4 repacker.

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::crypto_hash;
use crate::il2cpp;
use crate::unity_fs;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

pub const MAX_UNITY_ASSET_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_UNITY_BUNDLE_BYTES: usize = 512 * 1024 * 1024;
const MAX_SERIALIZED_TYPES: usize = 65_536;
const MAX_SERIALIZED_OBJECTS: usize = 250_000;
const MAX_TYPETREE_NODES: usize = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PPtr {
    pub file_id: i32,
    pub path_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeTreeField {
    pub depth: u8,
    pub type_name: String,
    pub name: String,
    pub byte_size: i32,
    pub meta_flag: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializedTypeEntry {
    pub class_id: i32,
    pub is_stripped: bool,
    pub script_type_index: i16,
    pub type_tree_fields: Vec<TypeTreeField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonoScriptInfo {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub class_name: String,
    pub namespace: String,
    pub assembly_name: String,
    pub script_guid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameObjectNode {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub layer: u32,
    pub tag: u16,
    pub is_active: bool,
    pub parent_go_path_id: Option<i64>,
    pub children_go_path_ids: Vec<i64>,
    pub components: Vec<ComponentAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentAttachment {
    pub path_id: i64,
    pub class_id: i32,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_fqn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_assembly: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_guid: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmittedUnityFile {
    pub kind: String,
    pub relative_path: String,
    pub object_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityProjectReport {
    pub status: String,
    pub unity_version: String,
    pub assets_parsed: usize,
    pub scenes_emitted: usize,
    pub prefabs_emitted: usize,
    pub game_objects_recovered: usize,
    pub components_recovered: usize,
    pub monobehaviours_linked: usize,
    pub meta_guids_emitted: usize,
    pub hierarchy: Vec<GameObjectNode>,
    pub scripts: Vec<MonoScriptInfo>,
    pub files: Vec<EmittedUnityFile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scene_index_map: BTreeMap<String, String>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UnityAssetBlob {
    pub logical_name: String,
    pub bundle_source: String,
    pub is_scene: bool,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct ParsedTransform {
    path_id: i64,
    game_object: PPtr,
    local_rotation: [f32; 4],
    local_position: [f32; 3],
    local_scale: [f32; 3],
    children: Vec<PPtr>,
    father: PPtr,
    is_rect: bool,
    rect_layout: Option<([f32; 2], [f32; 2], [f32; 2], [f32; 2], [f32; 2])>,
}

#[derive(Debug, Clone)]
struct ParsedMonoBehaviour {
    path_id: i64,
    game_object: PPtr,
    enabled: bool,
    script: PPtr,
    name: String,
    payload_tail: Vec<u8>,
    type_index: usize,
}

#[derive(Debug, Clone)]
struct ParsedGenericComp {
    path_id: i64,
    class_id: i32,
    kind: &'static str,
    game_object: PPtr,
    extra_pptr: Option<PPtr>,
    raw_tail: Vec<u8>,
}

#[derive(Debug, Clone)]
struct ParsedSerializedAsset {
    name: String,
    bundle_source: String,
    is_scene: bool,
    unity_version: String,
    types: Vec<SerializedTypeEntry>,
    script_types: Vec<(i32, i64)>,
    externals: Vec<String>,
    mono_scripts: Vec<MonoScriptInfo>,
    mesh_names: BTreeMap<i64, String>,
    sprite_meta: BTreeMap<i64, (String, [f32; 4])>,
    game_objects: BTreeMap<i64, GameObjectNode>,
    transforms: BTreeMap<i64, ParsedTransform>,
    monobehaviours: Vec<ParsedMonoBehaviour>,
    other_components: Vec<ParsedGenericComp>,
}

fn r_u16(bytes: &[u8], off: &mut usize, be: bool) -> Option<u16> {
    let b = bytes.get(*off..*off + 2)?;
    *off += 2;
    Some(if be {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        u16::from_le_bytes([b[0], b[1]])
    })
}

fn r_i16(bytes: &[u8], off: &mut usize, be: bool) -> Option<i16> {
    r_u16(bytes, off, be).map(|v| v as i16)
}

fn r_u32(bytes: &[u8], off: &mut usize, be: bool) -> Option<u32> {
    let b = bytes.get(*off..*off + 4)?;
    *off += 4;
    Some(if be {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn r_i32(bytes: &[u8], off: &mut usize, be: bool) -> Option<i32> {
    r_u32(bytes, off, be).map(|v| v as i32)
}

fn r_u64(bytes: &[u8], off: &mut usize, be: bool) -> Option<u64> {
    let b = bytes.get(*off..*off + 8)?;
    *off += 8;
    Some(if be {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

fn r_i64(bytes: &[u8], off: &mut usize, be: bool) -> Option<i64> {
    r_u64(bytes, off, be).map(|v| v as i64)
}

fn r_f32(bytes: &[u8], off: &mut usize, be: bool) -> Option<f32> {
    r_u32(bytes, off, be).map(f32::from_bits)
}

fn r_cstr(bytes: &[u8], off: &mut usize, max_len: usize) -> Option<String> {
    let start = *off;
    let end_limit = (start + max_len).min(bytes.len());
    let rel = bytes[start..end_limit].iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&bytes[start..start + rel]).into_owned();
    *off = start + rel + 1;
    Some(s)
}

fn r_aligned_str(bytes: &[u8], off: &mut usize, be: bool) -> Option<String> {
    let len = r_i32(bytes, off, be)?;
    if !(0..=262_144).contains(&len) {
        return None;
    }
    let ulen = len as usize;
    let slice = bytes.get(*off..*off + ulen)?;
    *off += ulen;
    *off = (*off + 3) & !3;
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn r_pptr(bytes: &[u8], off: &mut usize, version: u32, be: bool) -> Option<PPtr> {
    let file_id = r_i32(bytes, off, be)?;
    let path_id = if version >= 14 {
        r_i64(bytes, off, be)?
    } else {
        i64::from(r_i32(bytes, off, be)?)
    };
    Some(PPtr { file_id, path_id })
}

/// Computes the deterministic 32-hex Unity `.meta` GUID for a script `(assembly, fqn)`.
pub fn deterministic_script_guid(assembly_name: &str, fqn: &str) -> String {
    let asm = assembly_name.trim_end_matches(".dll");
    let seed = format!("cuts-unity-guid:{asm}:{fqn}");
    crypto_hash::hex_encode(&crypto_hash::md5(seed.as_bytes()))
}

fn class_id_label(class_id: i32) -> &'static str {
    match class_id {
        1 => "GameObject",
        4 => "Transform",
        20 => "Camera",
        23 => "MeshRenderer",
        33 => "MeshFilter",
        54 => "Rigidbody",
        65 => "BoxCollider",
        81 => "AudioListener",
        82 => "AudioSource",
        95 => "Animator",
        108 => "Light",
        114 => "MonoBehaviour",
        115 => "MonoScript",
        120 => "LineRenderer",
        135 => "SphereCollider",
        136 => "CapsuleCollider",
        198 => "ParticleSystem",
        212 => "SpriteRenderer",
        222 => "CanvasRenderer",
        223 => "Canvas",
        224 => "RectTransform",
        225 => "CanvasGroup",
        _ => "Component",
    }
}

fn is_unity_scene_name(lower_base: &str) -> bool {
    lower_base.starts_with("level")
        || lower_base == "mainscene"
        || lower_base.ends_with(".unity")
        || (lower_base.starts_with("cab-") && lower_base.contains("scene"))
}

fn looks_like_serialized_file(bytes: &[u8]) -> bool {
    if bytes.len() < 48 {
        return false;
    }
    let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if !(15..=24).contains(&version) {
        return false;
    }
    let endian = bytes[16];
    if endian > 1 {
        return false;
    }
    let data_offset = if version >= 22 {
        u64::from_be_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ])
    } else {
        u64::from(u32::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15],
        ]))
    };
    data_offset >= 48 && data_offset <= bytes.len() as u64
}

fn sanitize_asset_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "asset".into());
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(['.', ' ']);
    if trimmed.is_empty() {
        "asset".into()
    } else if trimmed.len() > 100 {
        trimmed[..100].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_typetree_common_string(offset: u32, local_buf: &[u8]) -> String {
    const COMMON_STRINGS: &[(u32, &str)] = &[
        (0, "AABB"),
        (5, "AnimationClip"),
        (19, "AnimationCurve"),
        (34, "AnimationState"),
        (49, "Array"),
        (55, "Base"),
        (60, "BitField"),
        (69, "bitset"),
        (76, "bool"),
        (81, "char"),
        (86, "ColorRGBA"),
        (96, "Component"),
        (106, "data"),
        (111, "deque"),
        (117, "double"),
        (124, "dynamic_array"),
        (138, "FastPropertyName"),
        (155, "first"),
        (161, "float"),
        (167, "Font"),
        (172, "GameObject"),
        (183, "Generic Mono"),
        (196, "GradientNEW"),
        (208, "GUID"),
        (213, "GUIStyle"),
        (222, "int"),
        (226, "list"),
        (231, "long long"),
        (241, "map"),
        (245, "Matrix4x4f"),
        (256, "MdFour"),
        (263, "MonoBehaviour"),
        (277, "MonoScript"),
        (288, "m_ByteSize"),
        (299, "m_Curve"),
        (307, "m_EditorClassIdentifier"),
        (331, "m_EditorHideFlags"),
        (350, "m_Enabled"),
        (360, "m_ExtensionPtr"),
        (375, "m_GameObject"),
        (388, "m_Index"),
        (396, "m_IsArray"),
        (406, "m_IsStatic"),
        (417, "m_MetaFlag"),
        (428, "m_Name"),
        (435, "m_ObjectHideFlags"),
        (454, "m_PrefabInternal"),
        (471, "m_PrefabParentObject"),
        (492, "m_Script"),
        (501, "m_StaticEditorFlags"),
        (521, "m_Type"),
        (528, "m_Version"),
        (538, "Object"),
        (545, "pair"),
        (550, "PPtr<Component>"),
        (566, "PPtr<GameObject>"),
        (583, "PPtr<Material>"),
        (598, "PPtr<MonoBehaviour>"),
        (618, "PPtr<MonoScript>"),
        (635, "PPtr<Object>"),
        (648, "PPtr<Prefab>"),
        (661, "PPtr<Sprite>"),
        (674, "PPtr<TextAsset>"),
        (690, "PPtr<Texture>"),
        (704, "PPtr<Texture2D>"),
        (720, "PPtr<Transform>"),
        (736, "Prefab"),
        (743, "Quaternionf"),
        (755, "Rectf"),
        (761, "RectInt"),
        (769, "RectOffset"),
        (780, "second"),
        (787, "set"),
        (791, "short"),
        (797, "size"),
        (802, "SInt16"),
        (809, "SInt32"),
        (816, "SInt64"),
        (823, "SInt8"),
        (829, "staticvector"),
        (842, "string"),
        (849, "TextAsset"),
        (859, "TextMesh"),
        (868, "Texture"),
        (876, "Texture2D"),
        (886, "Transform"),
        (896, "TypelessData"),
        (909, "UInt16"),
        (916, "UInt32"),
        (923, "UInt64"),
        (930, "UInt8"),
        (936, "unsigned int"),
        (949, "unsigned long long"),
        (968, "unsigned short"),
        (983, "vector"),
        (990, "Vector2f"),
        (999, "Vector3f"),
        (1008, "Vector4f"),
    ];
    if (offset & 0x8000_0000) != 0 {
        let idx = offset & 0x7fff_ffff;
        COMMON_STRINGS
            .iter()
            .find(|(k, _)| *k == idx)
            .map(|(_, s)| (*s).to_owned())
            .unwrap_or_else(|| format!("common_{idx}"))
    } else {
        let u = offset as usize;
        if let Some(tail) = local_buf.get(u..)
            && let Some(nul) = tail.iter().position(|&b| b == 0)
        {
            return String::from_utf8_lossy(&tail[..nul]).into_owned();
        }
        format!("str_{offset}")
    }
}

pub(crate) fn parse_typetree_blob_full(
    bytes: &[u8],
    pos: &mut usize,
    version: u32,
    be: bool,
    max_nodes: usize,
) -> Option<Vec<TypeTreeField>> {
    let node_count = r_i32(bytes, pos, be)?;
    let str_len = r_i32(bytes, pos, be)?;
    if !(0..=MAX_TYPETREE_NODES as i32).contains(&node_count)
        || !(0..=16 * 1024 * 1024).contains(&str_len)
    {
        return None;
    }
    let n = node_count as usize;
    let s_len = str_len as usize;
    let node_stride = if version >= 19 { 32 } else { 24 };
    let nodes_start = *pos;
    let nodes_bytes_len = n.checked_mul(node_stride)?;
    let str_start = nodes_start.checked_add(nodes_bytes_len)?;
    let str_buf = bytes.get(str_start..str_start.checked_add(s_len)?)?;
    *pos = str_start + s_len;

    if version >= 21 {
        let dep_count = r_i32(bytes, pos, be)?;
        if !(0..=4096).contains(&dep_count) {
            return None;
        }
        *pos = pos.checked_add((dep_count as usize) * 4)?;
        if *pos > bytes.len() {
            return None;
        }
    }

    let take = n.min(max_nodes);
    let mut fields = Vec::with_capacity(take.min(256));
    for ni in 0..take {
        let mut npos = nodes_start + ni * node_stride;
        let _ver = r_u16(bytes, &mut npos, be)?;
        let depth = *bytes.get(npos)?;
        npos += 1;
        let _flags = *bytes.get(npos)?;
        npos += 1;
        let type_off = r_u32(bytes, &mut npos, be)?;
        let name_off = r_u32(bytes, &mut npos, be)?;
        let byte_size = r_i32(bytes, &mut npos, be)?;
        let _index = r_i32(bytes, &mut npos, be)?;
        let meta_flag = r_u32(bytes, &mut npos, be)?;
        fields.push(TypeTreeField {
            depth,
            type_name: resolve_typetree_common_string(type_off, str_buf),
            name: resolve_typetree_common_string(name_off, str_buf),
            byte_size,
            meta_flag,
        });
    }
    Some(fields)
}

fn parse_typetree_blob(
    bytes: &[u8],
    pos: &mut usize,
    version: u32,
    be: bool,
) -> Option<Vec<TypeTreeField>> {
    parse_typetree_blob_full(bytes, pos, version, be, 512)
}

fn decode_monoscript(
    payload: &[u8],
    source_asset: &str,
    path_id: i64,
    version: u32,
    be: bool,
) -> Option<MonoScriptInfo> {
    let mut off = 0usize;
    let name = r_aligned_str(payload, &mut off, be)?;
    let _exec_order = r_i32(payload, &mut off, be)?;
    // `m_PropertiesHash` is 16 bytes (Hash128) on modern Unity and 4 bytes (u32) on older versions.
    let after_hash = if off + 16 + 4 <= payload.len() {
        let probe_len = if be {
            i32::from_be_bytes([
                payload[off + 16],
                payload[off + 17],
                payload[off + 18],
                payload[off + 19],
            ])
        } else {
            i32::from_le_bytes([
                payload[off + 16],
                payload[off + 17],
                payload[off + 18],
                payload[off + 19],
            ])
        };
        if (0..=256).contains(&probe_len) {
            off + 16
        } else if version < 5 {
            off + 4
        } else {
            off + 16
        }
    } else {
        off + 4
    };
    off = after_hash;
    let class_name = r_aligned_str(payload, &mut off, be)?;
    let namespace = r_aligned_str(payload, &mut off, be)?;
    let assembly_name = r_aligned_str(payload, &mut off, be)?;
    let fqn = if namespace.is_empty() {
        class_name.clone()
    } else {
        format!("{namespace}.{class_name}")
    };
    let script_guid = deterministic_script_guid(&assembly_name, &fqn);
    Some(MonoScriptInfo {
        source_asset: source_asset.to_owned(),
        path_id,
        name,
        class_name,
        namespace,
        assembly_name,
        script_guid,
    })
}

fn decode_game_object(
    payload: &[u8],
    source_asset: &str,
    path_id: i64,
    version: u32,
    be: bool,
) -> Option<GameObjectNode> {
    let mut off = 0usize;
    let count = r_i32(payload, &mut off, be)?;
    if !(0..=1024).contains(&count) {
        return None;
    }
    let mut comp_refs = Vec::with_capacity(count as usize);
    for _ in 0..count {
        comp_refs.push(r_pptr(payload, &mut off, version, be)?);
    }
    let layer = r_u32(payload, &mut off, be)?;
    let name = r_aligned_str(payload, &mut off, be)?;
    let tag = r_u16(payload, &mut off, be).unwrap_or(0);
    let is_active = payload.get(off).copied().unwrap_or(1) != 0;
    let _ = comp_refs;
    Some(GameObjectNode {
        source_asset: source_asset.to_owned(),
        path_id,
        name,
        layer,
        tag,
        is_active,
        parent_go_path_id: None,
        children_go_path_ids: Vec::new(),
        components: Vec::new(),
    })
}

fn decode_transform(
    payload: &[u8],
    path_id: i64,
    version: u32,
    be: bool,
    is_rect: bool,
) -> Option<ParsedTransform> {
    let mut off = 0usize;
    let game_object = r_pptr(payload, &mut off, version, be)?;
    let rot = [
        r_f32(payload, &mut off, be)?,
        r_f32(payload, &mut off, be)?,
        r_f32(payload, &mut off, be)?,
        r_f32(payload, &mut off, be)?,
    ];
    let pos = [
        r_f32(payload, &mut off, be)?,
        r_f32(payload, &mut off, be)?,
        r_f32(payload, &mut off, be)?,
    ];
    let scale = [
        r_f32(payload, &mut off, be)?,
        r_f32(payload, &mut off, be)?,
        r_f32(payload, &mut off, be)?,
    ];
    if version < 5 {
        let _ = r_i32(payload, &mut off, be);
    }
    let ccount = r_i32(payload, &mut off, be)?;
    if !(0..=8192).contains(&ccount) {
        return None;
    }
    let mut children = Vec::with_capacity(ccount as usize);
    for _ in 0..ccount {
        children.push(r_pptr(payload, &mut off, version, be)?);
    }
    let father = r_pptr(payload, &mut off, version, be)?;
    let rect_layout = if is_rect && off + 40 <= payload.len() {
        let amin = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
        let amax = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
        let apos = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
        let sdel = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
        let piv = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
        let finite = amin
            .into_iter()
            .chain(amax)
            .chain(apos)
            .chain(sdel)
            .chain(piv)
            .all(f32::is_finite);
        finite.then_some((amin, amax, apos, sdel, piv))
    } else {
        None
    };
    Some(ParsedTransform {
        path_id,
        game_object,
        local_rotation: rot,
        local_position: pos,
        local_scale: scale,
        children,
        father,
        is_rect,
        rect_layout,
    })
}

fn decode_monobehaviour(
    payload: &[u8],
    path_id: i64,
    type_index: usize,
    version: u32,
    be: bool,
) -> Option<ParsedMonoBehaviour> {
    let mut off = 0usize;
    let game_object = r_pptr(payload, &mut off, version, be)?;
    let enabled = payload.get(off).copied().unwrap_or(1) != 0;
    off += 1;
    off = (off + 3) & !3;
    let script = r_pptr(payload, &mut off, version, be)?;
    let name = r_aligned_str(payload, &mut off, be).unwrap_or_default();
    let tail = payload.get(off..).unwrap_or(&[]).to_vec();
    Some(ParsedMonoBehaviour {
        path_id,
        game_object,
        enabled,
        script,
        name,
        payload_tail: tail,
        type_index,
    })
}

fn decode_inspector_fields(
    tail: &[u8],
    be: bool,
    ty_entry: Option<&SerializedTypeEntry>,
    il2cpp_meta: Option<&il2cpp::ParsedMetadata>,
    script_fqn: Option<&str>,
) -> BTreeMap<String, Value> {
    let mut fields = BTreeMap::new();
    if tail.is_empty() {
        return fields;
    }

    // 1) Try TypeTree field layout when embedded (AssetBundles)
    if let Some(entry) = ty_entry
        && !entry.type_tree_fields.is_empty()
    {
        let mut off = 0usize;
        let mut seen_m_name = false;
        for f in &entry.type_tree_fields {
            if f.name == "m_Name" {
                seen_m_name = true;
                continue;
            }
            if !seen_m_name || f.depth != 1 {
                continue;
            }
            match f.type_name.as_str() {
                "int" | "SInt32" => {
                    if let Some(v) = r_i32(tail, &mut off, be) {
                        fields.insert(f.name.clone(), json!(v));
                    }
                }
                "UInt32" | "unsigned int" => {
                    if let Some(v) = r_u32(tail, &mut off, be) {
                        fields.insert(f.name.clone(), json!(v));
                    }
                }
                "float" => {
                    if let Some(v) = r_f32(tail, &mut off, be) {
                        fields.insert(f.name.clone(), json!(v));
                    }
                }
                "bool" | "UInt8" => {
                    if let Some(&b) = tail.get(off) {
                        off += 1;
                        if (f.meta_flag & 0x4000) != 0 {
                            off = (off + 3) & !3;
                        }
                        fields.insert(f.name.clone(), json!(b != 0));
                    }
                }
                "string" => {
                    if let Some(s) = r_aligned_str(tail, &mut off, be) {
                        fields.insert(f.name.clone(), json!(s));
                    }
                }
                _ => break,
            }
        }
        if !fields.is_empty() {
            return fields;
        }
    }

    // 2) Try IL2CPP field names + sequential scalar/string decoding if metadata exists and script FQN matches
    if let (Some(meta), Some(fqn)) = (il2cpp_meta, script_fqn)
        && let Some(trec) = meta.types.iter().find(|t| {
            let full = if t.namespace.is_empty() {
                t.name.clone()
            } else {
                format!("{}.{}", t.namespace, t.name)
            };
            full == fqn || t.name == fqn
        })
    {
        let mut off = 0usize;
        let mut recovered = serde_json::Map::new();
        for (fi, f) in trec.fields.iter().take(12).enumerate() {
            fields.insert(
                format!("il2cpp_field_{fi}_{}", f.name),
                json!(format!("token:0x{:x}", f.token)),
            );
            if off + 4 <= tail.len() {
                let mut probe = off;
                if let Some(s) = r_aligned_str(tail, &mut probe, be)
                    && !s.is_empty()
                    && s.len() <= 64
                    && s.bytes().all(|b| (0x20..0x7f).contains(&b))
                {
                    recovered.insert(f.name.clone(), json!(s));
                    off = probe;
                } else if let Some(v) = r_i32(tail, &mut off, be) {
                    recovered.insert(f.name.clone(), json!(v));
                }
            }
        }
        if !recovered.is_empty() {
            fields.insert("recovered_fields".into(), Value::Object(recovered));
        }
    }

    // 3) Fallback printable length-prefixed string scan + scalar summary
    let mut off = 0usize;
    let mut str_hits = 0usize;
    while off + 8 <= tail.len() && str_hits < 6 {
        let mut probe = off;
        if let Some(len) = r_i32(tail, &mut probe, be)
            && (2..=64).contains(&len)
            && probe + (len as usize) <= tail.len()
        {
            let sl = &tail[probe..probe + len as usize];
            if sl.iter().all(|&b| (0x20..0x7f).contains(&b)) {
                let s = String::from_utf8_lossy(sl).into_owned();
                fields.insert(format!("string_{str_hits}"), json!(s));
                str_hits += 1;
                off = (probe + len as usize + 3) & !3;
                continue;
            }
        }
        off += 4;
    }
    if fields.is_empty() {
        fields.insert("raw_inspector_bytes".into(), json!(tail.len()));
    }
    fields
}

fn parse_serialized_asset(
    name: &str,
    bundle_source: &str,
    is_scene: bool,
    bytes: &[u8],
) -> Result<ParsedSerializedAsset> {
    ensure!(bytes.len() >= 48, "SerializedFile {name} too small");
    let mut hpos = 0usize;
    let meta_sz_v1 = r_u32(bytes, &mut hpos, true).context("header meta")?;
    let file_sz_v1 = r_u32(bytes, &mut hpos, true).context("header file_size")?;
    let version = r_u32(bytes, &mut hpos, true).context("header version")?;
    let data_off_v1 = r_u32(bytes, &mut hpos, true).context("header data_off")?;
    let endian = *bytes.get(hpos).context("endian byte")?;
    let be = endian != 0;

    let (data_offset, mut pos) = if version >= 22 {
        ensure!(bytes.len() >= 48, "v22 header too small");
        let mut ext = 20usize;
        let _meta_sz = r_u32(bytes, &mut ext, true).context("v22 meta")?;
        let _file_sz = r_u64(bytes, &mut ext, true).context("v22 file_sz")?;
        let data_off = r_u64(bytes, &mut ext, true).context("v22 data_off")?;
        let _unk = r_u64(bytes, &mut ext, true).context("v22 unk")?;
        (usize::try_from(data_off).unwrap_or(usize::MAX), 48usize)
    } else {
        let _ = (meta_sz_v1, file_sz_v1);
        (data_off_v1 as usize, 20usize)
    };
    ensure!(
        data_offset <= bytes.len(),
        "SerializedFile {name} dataOffset 0x{data_offset:x} > len 0x{:x}",
        bytes.len()
    );

    let unity_version = r_cstr(bytes, &mut pos, 256).context("unity_version")?;
    let _platform = r_i32(bytes, &mut pos, be).context("platform")?;
    let enable_type_tree = *bytes.get(pos).context("enableTypeTree")? != 0;
    pos += 1;

    let type_count = r_i32(bytes, &mut pos, be).context("type_count")?;
    ensure!(
        (0..=MAX_SERIALIZED_TYPES as i32).contains(&type_count),
        "bad type count {type_count}"
    );
    let mut types = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        let class_id = r_i32(bytes, &mut pos, be).context("type class_id")?;
        let is_stripped = if version >= 16 {
            let b = *bytes.get(pos).context("is_stripped")?;
            pos += 1;
            b != 0
        } else {
            false
        };
        let script_type_index = if version >= 17 {
            r_i16(bytes, &mut pos, be).context("script_type_index")?
        } else {
            -1
        };
        let has_script_id = (version < 16 && class_id < 0)
            || (version >= 16 && (class_id == 114 || script_type_index >= 0));
        if has_script_id {
            ensure!(pos + 16 <= bytes.len(), "truncated script_id");
            pos += 16;
        }
        ensure!(pos + 16 <= bytes.len(), "truncated old_type_hash");
        pos += 16;
        let tt_fields = if enable_type_tree {
            parse_typetree_blob(bytes, &mut pos, version, be).context("parse type tree")?
        } else {
            Vec::new()
        };
        types.push(SerializedTypeEntry {
            class_id,
            is_stripped,
            script_type_index,
            type_tree_fields: tt_fields,
        });
    }

    let obj_count = r_i32(bytes, &mut pos, be).context("obj_count")?;
    ensure!(
        (0..=MAX_SERIALIZED_OBJECTS as i32).contains(&obj_count),
        "bad object count {obj_count}"
    );
    if version >= 14 {
        pos = (pos + 3) & !3;
    }

    struct RawObj {
        path_id: i64,
        byte_start: u64,
        byte_size: u32,
        type_index: usize,
    }
    let mut raw_objs = Vec::with_capacity(obj_count as usize);
    for _ in 0..obj_count {
        if version >= 14 {
            pos = (pos + 3) & !3;
        }
        let path_id = if version >= 14 {
            r_i64(bytes, &mut pos, be).context("obj path_id")?
        } else {
            i64::from(r_i32(bytes, &mut pos, be).context("obj path_id32")?)
        };
        let byte_start = if version >= 22 {
            r_u64(bytes, &mut pos, be).context("obj byte_start64")?
        } else {
            u64::from(r_u32(bytes, &mut pos, be).context("obj byte_start32")?)
        };
        let byte_size = r_u32(bytes, &mut pos, be).context("obj byte_size")?;
        let type_idx_raw = r_i32(bytes, &mut pos, be).context("obj type_index")?;
        if version < 16 {
            pos = pos.checked_add(4).context("legacy class_id")?;
        }
        if version == 15 || version == 16 {
            pos = pos.checked_add(1).context("stripped byte")?;
        }
        if type_idx_raw >= 0 && (type_idx_raw as usize) < types.len() {
            raw_objs.push(RawObj {
                path_id,
                byte_start,
                byte_size,
                type_index: type_idx_raw as usize,
            });
        }
    }

    let mut script_types = Vec::new();
    if version >= 11 && pos + 4 <= bytes.len() {
        let sc_cnt = r_i32(bytes, &mut pos, be).unwrap_or(0);
        if (0..=65_536).contains(&sc_cnt) {
            for _ in 0..sc_cnt {
                let Some(fidx) = r_i32(bytes, &mut pos, be) else {
                    break;
                };
                if version >= 14 {
                    pos = (pos + 3) & !3;
                }
                let pid = if version >= 14 {
                    r_i64(bytes, &mut pos, be).unwrap_or(0)
                } else {
                    i64::from(r_i32(bytes, &mut pos, be).unwrap_or(0))
                };
                script_types.push((fidx, pid));
            }
        }
    }

    let mut externals = Vec::new();
    if pos + 4 <= bytes.len() {
        let ext_cnt = r_i32(bytes, &mut pos, be).unwrap_or(0);
        if (0..=4096).contains(&ext_cnt) {
            for _ in 0..ext_cnt {
                if version >= 6 && r_cstr(bytes, &mut pos, 256).is_none() {
                    break;
                }
                if version >= 5 {
                    if pos + 20 > bytes.len() {
                        break;
                    }
                    pos += 16 + 4; // guid + external type
                }
                let Some(path_name) = r_cstr(bytes, &mut pos, 512) else {
                    break;
                };
                let norm = Path::new(&path_name)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_else(|| path_name.to_ascii_lowercase());
                externals.push(norm);
            }
        }
    }

    let mut mono_scripts = Vec::new();
    let mut mesh_names = BTreeMap::new();
    let mut sprite_meta = BTreeMap::new();
    let mut game_objects = BTreeMap::new();
    let mut transforms = BTreeMap::new();
    let mut monobehaviours = Vec::new();
    let mut other_components = Vec::new();

    for obj in raw_objs {
        let Ok(rel_start) = usize::try_from(obj.byte_start) else {
            continue;
        };
        let Some(abs_start) = data_offset.checked_add(rel_start) else {
            continue;
        };
        let Some(abs_end) = abs_start.checked_add(obj.byte_size as usize) else {
            continue;
        };
        let Some(payload) = bytes.get(abs_start..abs_end) else {
            continue;
        };
        let cid = types[obj.type_index].class_id;
        match cid {
            115 => {
                if let Some(ms) = decode_monoscript(payload, name, obj.path_id, version, be) {
                    mono_scripts.push(ms);
                }
            }
            43 => {
                let mut moff = 0usize;
                if let Some(mn) = r_aligned_str(payload, &mut moff, be) {
                    mesh_names.insert(obj.path_id, mn);
                }
            }
            213 => {
                let mut soff = 0usize;
                if let Some(sn) = r_aligned_str(payload, &mut soff, be)
                    && soff + 40 <= payload.len()
                {
                    soff += 24; // m_Rect (16B) + m_Offset (8B)
                    let border = [
                        r_f32(payload, &mut soff, be).unwrap_or(0.0),
                        r_f32(payload, &mut soff, be).unwrap_or(0.0),
                        r_f32(payload, &mut soff, be).unwrap_or(0.0),
                        r_f32(payload, &mut soff, be).unwrap_or(0.0),
                    ];
                    sprite_meta.insert(obj.path_id, (sn, border));
                }
            }
            1 => {
                if let Some(go) = decode_game_object(payload, name, obj.path_id, version, be) {
                    game_objects.insert(obj.path_id, go);
                }
            }
            4 | 224 => {
                if let Some(tr) = decode_transform(payload, obj.path_id, version, be, cid == 224) {
                    transforms.insert(obj.path_id, tr);
                }
            }
            114 => {
                if let Some(mb) =
                    decode_monobehaviour(payload, obj.path_id, obj.type_index, version, be)
                {
                    monobehaviours.push(mb);
                }
            }
            _ => {
                if payload.len() >= 12 {
                    let mut coff = 0usize;
                    if let Some(go_pptr) = r_pptr(payload, &mut coff, version, be)
                        && go_pptr.file_id == 0
                        && go_pptr.path_id != 0
                    {
                        let extra_pptr = if cid == 33 {
                            r_pptr(payload, &mut coff, version, be)
                        } else {
                            None
                        };
                        let raw_tail = if cid == 212 {
                            payload.get(coff..).unwrap_or(&[]).to_vec()
                        } else {
                            Vec::new()
                        };
                        other_components.push(ParsedGenericComp {
                            path_id: obj.path_id,
                            class_id: cid,
                            kind: class_id_label(cid),
                            game_object: go_pptr,
                            extra_pptr,
                            raw_tail,
                        });
                    }
                }
            }
        }
    }

    Ok(ParsedSerializedAsset {
        name: name.to_owned(),
        bundle_source: bundle_source.to_owned(),
        is_scene,
        unity_version,
        types,
        script_types,
        externals,
        mono_scripts,
        mesh_names,
        sprite_meta,
        game_objects,
        transforms,
        monobehaviours,
        other_components,
    })
}

fn collect_split_ordered_zip(zip: &mut ZipArchive<File>) -> Result<Vec<UnityAssetBlob>> {
    let mut split_groups: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    let mut standalone: Vec<String> = Vec::new();
    for i in 0..zip.len() {
        let Ok(entry) = zip.by_index(i) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let Ok(ename_cow) = entry.name() else {
            continue;
        };
        let ename = ename_cow.into_owned();
        let lower = ename.to_ascii_lowercase();
        if let Some((prefix, idx_s)) = lower.rsplit_once(".split")
            && let Ok(split_num) = idx_s.parse::<usize>()
        {
            split_groups
                .entry(prefix.to_owned())
                .or_default()
                .push((split_num, ename));
            continue;
        }
        let fname = Path::new(&lower)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let is_cand = fname == "globalgamemanagers"
            || fname == "globalgamemanagers.assets"
            || fname.starts_with("level")
            || (fname.starts_with("sharedassets") && fname.ends_with(".assets"))
            || fname.ends_with(".unity3d")
            || fname.ends_with(".bundle");
        let cap = if fname.ends_with(".unity3d") || fname.ends_with(".bundle") {
            MAX_UNITY_BUNDLE_BYTES as u64
        } else {
            MAX_UNITY_ASSET_BYTES as u64
        };
        if is_cand && entry.size() <= cap {
            standalone.push(ename);
        }
    }

    let mut blobs = Vec::new();
    let mut seen_cabs = HashSet::new();
    for (prefix, mut parts) in split_groups {
        parts.sort_by_key(|(num, _)| *num);
        let mut combined = Vec::new();
        for (_, ename) in parts {
            if let Ok(mut entry) = zip.by_name(&ename) {
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok()
                    && combined.len() + buf.len() <= MAX_UNITY_ASSET_BYTES
                {
                    combined.extend_from_slice(&buf);
                }
            }
        }
        let base = Path::new(&prefix)
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or(prefix);
        if looks_like_serialized_file(&combined) && seen_cabs.insert(base.clone()) {
            blobs.push(UnityAssetBlob {
                is_scene: is_unity_scene_name(&base),
                bundle_source: base.clone(),
                logical_name: base,
                bytes: combined,
            });
        }
    }

    for ename in standalone {
        let mut buf = Vec::new();
        if let Ok(mut entry) = zip.by_name(&ename)
            && entry.read_to_end(&mut buf).is_ok()
        {
            collect_from_raw_blob(&ename, buf, &mut blobs, &mut seen_cabs);
        }
    }
    Ok(blobs)
}

fn collect_from_raw_blob(
    name: &str,
    bytes: Vec<u8>,
    out: &mut Vec<UnityAssetBlob>,
    seen_cabs: &mut HashSet<String>,
) {
    let base = Path::new(name)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| name.to_ascii_lowercase());
    if crate::unity_webgl::has_unity_web_data_magic(&bytes)
        || matches!(
            crate::unity_webgl::probe_bytes(&bytes),
            Some((_, crate::unity_webgl::WebglInnerKind::UnityWebData))
        )
    {
        if let Ok(parsed) = crate::unity_webgl::parse_unity_web_data_bytes(&bytes) {
            for entry in &parsed.entries {
                let nl = entry.name.to_ascii_lowercase();
                if nl.ends_with(".ress") || nl.ends_with(".resource") {
                    continue;
                }
                let slice = parsed.entry_bytes(entry);
                if unity_fs::has_magic(slice) || looks_like_serialized_file(slice) {
                    collect_from_raw_blob(&entry.name, slice.to_vec(), out, seen_cabs);
                }
            }
        }
        return;
    }
    if unity_fs::has_magic(&bytes) {
        let len = bytes.len() as u64;
        let mut cur = Cursor::new(bytes);
        let rep = unity_fs::inspect_reader(&mut cur, len, 0, 1024);
        if rep.status == "complete" {
            let mut candidates: Vec<(u8, String)> = rep
                .nodes
                .into_iter()
                .filter_map(|node| {
                    let nl = node.path.to_ascii_lowercase();
                    if nl.ends_with(".ress")
                        || nl.ends_with(".resource")
                        || node.size > MAX_UNITY_ASSET_BYTES as u64
                    {
                        return None;
                    }
                    let nbase = Path::new(&nl)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&nl);
                    let prio =
                        if nbase == "globalgamemanagers" || nbase == "globalgamemanagers.assets" {
                            0u8
                        } else if is_unity_scene_name(nbase) {
                            1u8
                        } else {
                            2u8
                        };
                    Some((prio, node.path))
                })
                .collect();
            candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (_, node_path) in candidates.into_iter().take(64) {
                let nbase = Path::new(&node_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_else(|| node_path.to_ascii_lowercase());
                if !seen_cabs.insert(nbase.clone()) {
                    continue;
                }
                let mut node_bytes = Vec::new();
                if unity_fs::extract_node_to_writer(
                    &mut cur,
                    len,
                    &node_path,
                    MAX_UNITY_ASSET_BYTES as u64,
                    &mut node_bytes,
                )
                .is_ok()
                    && looks_like_serialized_file(&node_bytes)
                {
                    out.push(UnityAssetBlob {
                        is_scene: is_unity_scene_name(&nbase),
                        bundle_source: base.clone(),
                        logical_name: nbase,
                        bytes: node_bytes,
                    });
                }
            }
        }
    } else if looks_like_serialized_file(&bytes) && seen_cabs.insert(base.clone()) {
        out.push(UnityAssetBlob {
            is_scene: is_unity_scene_name(&base),
            bundle_source: base.clone(),
            logical_name: base,
            bytes,
        });
    }
}

fn is_unity_scene_blob_entry(lower: &str) -> bool {
    let norm = lower.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let fname = match base.rsplit_once(".split") {
        Some((prefix, idx_s)) if !idx_s.is_empty() && idx_s.bytes().all(|b| b.is_ascii_digit()) => {
            prefix
        }
        _ => base,
    };
    fname == "globalgamemanagers"
        || fname == "globalgamemanagers.assets"
        || (fname.len() > 5
            && fname.starts_with("level")
            && fname[5..].bytes().all(|b| b.is_ascii_digit()))
        || (fname.starts_with("sharedassets") && fname.ends_with(".assets"))
        || fname.ends_with(".unity3d")
        || fname.ends_with(".bundle")
        || (fname.starts_with("cab-") && !fname.ends_with(".ress") && !fname.ends_with(".resource"))
}

fn parse_numbered_suffix(lower_name: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let rest = lower_name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<usize>().ok()
}

fn blob_sort_key(blob: &UnityAssetBlob) -> (u8, usize, String) {
    let lower = blob.logical_name.to_ascii_lowercase();
    if lower == "globalgamemanagers" {
        (0, 0, lower)
    } else if lower == "globalgamemanagers.assets" {
        (0, 1, lower)
    } else if let Some(n) = parse_numbered_suffix(&lower, "level", "") {
        (1, n, lower)
    } else if let Some(n) = parse_numbered_suffix(&lower, "sharedassets", ".assets") {
        (2, n, lower)
    } else {
        (3, 0, lower)
    }
}

/// Extract ordered `m_Scenes` paths from Unity `BuildSettings` (ClassID 141) inside
/// `globalgamemanagers`.
fn extract_build_settings_scenes(blobs: &[UnityAssetBlob]) -> Vec<String> {
    let Some(ggm) = blobs
        .iter()
        .find(|b| b.logical_name.eq_ignore_ascii_case("globalgamemanagers"))
    else {
        return Vec::new();
    };
    let bytes = &ggm.bytes;
    if bytes.len() < 48 {
        return Vec::new();
    }
    let mut hpos = 0usize;
    let Some(_meta_v1) = r_u32(bytes, &mut hpos, true) else {
        return Vec::new();
    };
    let Some(_file_v1) = r_u32(bytes, &mut hpos, true) else {
        return Vec::new();
    };
    let Some(version) = r_u32(bytes, &mut hpos, true) else {
        return Vec::new();
    };
    let Some(data_off_v1) = r_u32(bytes, &mut hpos, true) else {
        return Vec::new();
    };
    let Some(&endian) = bytes.get(hpos) else {
        return Vec::new();
    };
    let be = endian != 0;
    let (data_offset, mut pos) = if version >= 22 {
        let mut ext = 20usize;
        let _ = r_u32(bytes, &mut ext, true);
        let _ = r_u64(bytes, &mut ext, true);
        let Some(data_off) = r_u64(bytes, &mut ext, true) else {
            return Vec::new();
        };
        let _ = r_u64(bytes, &mut ext, true);
        (usize::try_from(data_off).unwrap_or(usize::MAX), 48usize)
    } else {
        (data_off_v1 as usize, 20usize)
    };
    if data_offset > bytes.len() {
        return Vec::new();
    }
    if r_cstr(bytes, &mut pos, 256).is_none() || r_i32(bytes, &mut pos, be).is_none() {
        return Vec::new();
    }
    let Some(&enable_tt_b) = bytes.get(pos) else {
        return Vec::new();
    };
    let enable_type_tree = enable_tt_b != 0;
    pos += 1;
    let Some(type_count) = r_i32(bytes, &mut pos, be) else {
        return Vec::new();
    };
    if !(0..=MAX_SERIALIZED_TYPES as i32).contains(&type_count) {
        return Vec::new();
    }
    let mut type_class_ids = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        let Some(class_id) = r_i32(bytes, &mut pos, be) else {
            return Vec::new();
        };
        if version >= 16 {
            pos = pos.saturating_add(1);
        }
        let script_type_index = if version >= 17 {
            r_i16(bytes, &mut pos, be).unwrap_or(-1)
        } else {
            -1
        };
        let has_script_id = (version < 16 && class_id < 0)
            || (version >= 16 && (class_id == 114 || script_type_index >= 0));
        if has_script_id {
            pos = pos.saturating_add(16);
        }
        pos = pos.saturating_add(16);
        if enable_type_tree && parse_typetree_blob(bytes, &mut pos, version, be).is_none() {
            return Vec::new();
        }
        if pos > bytes.len() {
            return Vec::new();
        }
        type_class_ids.push(class_id);
    }
    let Some(obj_count) = r_i32(bytes, &mut pos, be) else {
        return Vec::new();
    };
    if !(0..=MAX_SERIALIZED_OBJECTS as i32).contains(&obj_count) {
        return Vec::new();
    }
    if version >= 14 {
        pos = (pos + 3) & !3;
    }
    for _ in 0..obj_count {
        if version >= 14 {
            pos = (pos + 3) & !3;
        }
        let _pid = if version >= 14 {
            r_i64(bytes, &mut pos, be)
        } else {
            r_i32(bytes, &mut pos, be).map(i64::from)
        };
        let Some(byte_start) = (if version >= 22 {
            r_u64(bytes, &mut pos, be)
        } else {
            r_u32(bytes, &mut pos, be).map(u64::from)
        }) else {
            return Vec::new();
        };
        let Some(byte_size) = r_u32(bytes, &mut pos, be) else {
            return Vec::new();
        };
        let Some(type_idx_raw) = r_i32(bytes, &mut pos, be) else {
            return Vec::new();
        };
        if version < 16 {
            pos = pos.saturating_add(4);
        }
        if version == 15 || version == 16 {
            pos = pos.saturating_add(1);
        }
        if type_idx_raw >= 0 && type_class_ids.get(type_idx_raw as usize) == Some(&141) {
            let start =
                data_offset.saturating_add(usize::try_from(byte_start).unwrap_or(usize::MAX));
            let end = start.saturating_add(byte_size as usize);
            let Some(payload) = bytes.get(start..end) else {
                return Vec::new();
            };
            let mut p = 0usize;
            let Some(scnt) = r_i32(payload, &mut p, be) else {
                return Vec::new();
            };
            if !(0..=16_384).contains(&scnt) {
                return Vec::new();
            }
            let mut scenes = Vec::with_capacity(scnt as usize);
            for _ in 0..scnt {
                let Some(s) = r_aligned_str(payload, &mut p, be) else {
                    break;
                };
                scenes.push(s);
            }
            return scenes;
        }
    }
    Vec::new()
}

pub fn collect_unity_serialized_blobs(input: &Path) -> Result<Vec<UnityAssetBlob>> {
    let mut seen_cabs = HashSet::new();
    if input.is_file() {
        if crate::split_apk::is_split_container_path(input) {
            let vc = crate::split_apk::VirtualSplitContainer::open(input)?;
            let mut out = Vec::new();
            let blobs = vc.read_entries_batch(|e| {
                is_unity_scene_blob_entry(&e.virtual_path.to_ascii_lowercase())
            })?;
            let mut split_groups: BTreeMap<String, Vec<(usize, Vec<u8>)>> = BTreeMap::new();
            for (_, vp, data) in blobs {
                let lower = vp.to_ascii_lowercase();
                if let Some((prefix, idx_s)) = lower.rsplit_once(".split")
                    && let Ok(split_num) = idx_s.parse::<usize>()
                {
                    split_groups
                        .entry(prefix.to_owned())
                        .or_default()
                        .push((split_num, data));
                } else {
                    collect_from_raw_blob(&vp, data, &mut out, &mut seen_cabs);
                }
            }
            for (prefix, mut parts) in split_groups {
                parts.sort_by_key(|(num, _)| *num);
                let mut combined = Vec::new();
                for (_, part) in parts {
                    if combined.len().saturating_add(part.len()) <= MAX_UNITY_ASSET_BYTES {
                        combined.extend_from_slice(&part);
                    }
                }
                collect_from_raw_blob(&prefix, combined, &mut out, &mut seen_cabs);
            }
            return Ok(out);
        }
        let ext = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "apk" || ext == "zip" {
            let f = File::open(input).with_context(|| format!("opening {}", input.display()))?;
            let mut zip =
                ZipArchive::new(f).with_context(|| format!("reading zip {}", input.display()))?;
            return collect_split_ordered_zip(&mut zip);
        }
        let bytes = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
        let mut out = Vec::new();
        collect_from_raw_blob(
            &input.display().to_string(),
            bytes,
            &mut out,
            &mut seen_cabs,
        );
        return Ok(out);
    }

    if !input.is_dir() {
        bail!("Unity project input not found: {}", input.display());
    }

    let mut stack = vec![input.to_path_buf()];
    let mut split_groups: BTreeMap<String, Vec<(usize, PathBuf)>> = BTreeMap::new();
    let mut singles = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let raw_name = p.to_string_lossy().into_owned();
            let lower = raw_name.to_ascii_lowercase();
            if let Some((prefix, idx_s)) = lower.rsplit_once(".split")
                && let Ok(num) = idx_s.parse::<usize>()
            {
                split_groups
                    .entry(prefix.to_owned())
                    .or_default()
                    .push((num, p));
                continue;
            }
            let fname = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if fname == "globalgamemanagers"
                || fname == "globalgamemanagers.assets"
                || fname.starts_with("level")
                || (fname.starts_with("sharedassets") && fname.ends_with(".assets"))
                || fname.ends_with(".unity3d")
                || fname.ends_with(".bundle")
                || fname.ends_with(".data")
                || fname.ends_with(".data.br")
                || fname.ends_with(".data.gz")
                || fname.ends_with(".data.unityweb")
                || fname.starts_with("cab-")
            {
                singles.push(p);
            }
        }
    }

    let mut blobs = Vec::new();
    for (prefix, mut parts) in split_groups {
        parts.sort_by_key(|(num, _)| *num);
        let mut combined = Vec::new();
        for (_, p) in parts {
            if let Ok(buf) = fs::read(&p)
                && combined.len() + buf.len() <= MAX_UNITY_ASSET_BYTES
            {
                combined.extend_from_slice(&buf);
            }
        }
        let base = Path::new(&prefix)
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or(prefix);
        if looks_like_serialized_file(&combined) && seen_cabs.insert(base.clone()) {
            blobs.push(UnityAssetBlob {
                is_scene: is_unity_scene_name(&base),
                bundle_source: base.clone(),
                logical_name: base,
                bytes: combined,
            });
        }
    }
    for p in singles {
        if let Ok(bytes) = fs::read(&p) {
            collect_from_raw_blob(&p.display().to_string(), bytes, &mut blobs, &mut seen_cabs);
        }
    }
    Ok(blobs)
}

fn format_meta_file(guid: &str) -> String {
    format!(
        "fileFormatVersion: 2\nguid: {guid}\nMonoImporter:\n  externalObjects: {{}}\n  serializedVersion: 2\n  defaultReferences: []\n  executionOrder: 0\n  icon: {{instanceID: 0}}\n  userData: \n  assetBundleName: \n  assetBundleVariant: \n"
    )
}

fn render_unity_scene_yaml(
    scene_name: &str,
    asset: &ParsedSerializedAsset,
    hierarchy: &[&GameObjectNode],
) -> String {
    let mut yaml = String::from("%YAML 1.1\n%TAG !u! tag:unity3d.com,2011:\n");
    let _ = writeln!(yaml, "# Reconstructed by Cuts Anything ({scene_name})");
    for tr in asset.transforms.values() {
        let mut children_yaml = String::new();
        for ch in &tr.children {
            let _ = writeln!(children_yaml, "  - {{fileID: {}}}", ch.path_id);
        }
        if children_yaml.is_empty() {
            children_yaml.push_str(" []\n");
        } else {
            children_yaml.insert(0, '\n');
        }
        let tag = if tr.is_rect { 224 } else { 4 };
        let label = if tr.is_rect {
            "RectTransform"
        } else {
            "Transform"
        };
        let _ = write!(
            yaml,
            "--- !u!{tag} &{id}\n{label}:\n  m_GameObject: {{fileID: {go}}}\n  m_LocalRotation: {{x: {}, y: {}, z: {}, w: {}}}\n  m_LocalPosition: {{x: {}, y: {}, z: {}}}\n  m_LocalScale: {{x: {}, y: {}, z: {}}}\n  m_Children:{children_yaml}  m_Father: {{fileID: {father}}}\n",
            tr.local_rotation[0],
            tr.local_rotation[1],
            tr.local_rotation[2],
            tr.local_rotation[3],
            tr.local_position[0],
            tr.local_position[1],
            tr.local_position[2],
            tr.local_scale[0],
            tr.local_scale[1],
            tr.local_scale[2],
            id = tr.path_id,
            go = tr.game_object.path_id,
            father = tr.father.path_id,
        );
        if let Some((amin, amax, apos, sdel, piv)) = tr.rect_layout {
            let _ = write!(
                yaml,
                "  m_AnchorMin: {{x: {}, y: {}}}\n  m_AnchorMax: {{x: {}, y: {}}}\n  m_AnchoredPosition: {{x: {}, y: {}}}\n  m_SizeDelta: {{x: {}, y: {}}}\n  m_Pivot: {{x: {}, y: {}}}\n",
                amin[0],
                amin[1],
                amax[0],
                amax[1],
                apos[0],
                apos[1],
                sdel[0],
                sdel[1],
                piv[0],
                piv[1],
            );
        }
    }

    for go in hierarchy {
        let _ = write!(
            yaml,
            "--- !u!1 &{}\nGameObject:\n  m_Component:\n",
            go.path_id
        );
        for comp in &go.components {
            let _ = writeln!(yaml, "  - component: {{fileID: {}}}", comp.path_id);
        }
        let _ = write!(
            yaml,
            "  m_Layer: {}\n  m_Name: {}\n  m_TagString: {}\n  m_IsActive: {}\n",
            go.layer,
            go.name,
            go.tag,
            u8::from(go.is_active)
        );
        for comp in &go.components {
            if comp.class_id == 114 {
                let guid = comp
                    .script_guid
                    .as_deref()
                    .unwrap_or("00000000000000000000000000000000");
                let fqn = comp.script_fqn.as_deref().unwrap_or("MonoBehaviour");
                let _ = write!(
                    yaml,
                    "--- !u!114 &{}\nMonoBehaviour:\n  m_ObjectHideFlags: 0\n  m_GameObject: {{fileID: {}}}\n  m_Enabled: 1\n  m_EditorHideFlags: 0\n  m_Script: {{fileID: 11500000, guid: {guid}, type: 3}} # {fqn}\n  m_Name: \n",
                    comp.path_id, go.path_id
                );
                for (fk, fv) in &comp.fields {
                    let _ = writeln!(yaml, "  {fk}: {fv}");
                }
            }
        }
    }
    yaml
}

pub fn reconstruct_unity_project(
    input: &Path,
    metadata_path: Option<&Path>,
    output_dir: Option<&Path>,
    max_assets: usize,
) -> Result<UnityProjectReport> {
    let il2cpp_meta = metadata_path
        .and_then(|p| crate::unity_webgl::load_il2cpp_metadata_from_path(p).ok())
        .and_then(|b| il2cpp::parse_metadata(&b).ok())
        .or_else(|| {
            if crate::split_apk::is_split_container_path(input) {
                il2cpp::discover_and_parse_metadata_from_container(input)
                    .ok()
                    .map(|(_, _, p)| p)
            } else {
                None
            }
        });

    let mut blobs = collect_unity_serialized_blobs(input)?;
    if blobs.is_empty() {
        return Ok(UnityProjectReport {
            status: "no_unity_assets".into(),
            unity_version: String::new(),
            assets_parsed: 0,
            scenes_emitted: 0,
            prefabs_emitted: 0,
            game_objects_recovered: 0,
            components_recovered: 0,
            monobehaviours_linked: 0,
            meta_guids_emitted: 0,
            hierarchy: Vec::new(),
            scripts: Vec::new(),
            files: Vec::new(),
            scene_index_map: BTreeMap::new(),
            written_files: Vec::new(),
        });
    }

    blobs.sort_by_key(blob_sort_key);
    let build_scenes = extract_build_settings_scenes(&blobs);
    let mut scene_index_map = BTreeMap::new();
    for (idx, scene_path) in build_scenes.into_iter().enumerate() {
        scene_index_map.insert(format!("level{idx}"), scene_path);
    }

    let mut parsed_assets = Vec::new();
    let mut unity_version = String::new();
    let emit_limit = max_assets.clamp(1, 4096);
    for blob in blobs.into_iter().take(4096) {
        if let Ok(pa) = parse_serialized_asset(
            &blob.logical_name,
            &blob.bundle_source,
            blob.is_scene,
            &blob.bytes,
        ) {
            if unity_version.is_empty() && !pa.unity_version.is_empty() {
                unity_version = pa.unity_version.clone();
            }
            parsed_assets.push(pa);
        }
    }

    // Build cross-asset MonoScript, Mesh, and Sprite tables keyed by `(lowercased_cab, path_id)`.
    let mut script_index: BTreeMap<(String, i64), MonoScriptInfo> = BTreeMap::new();
    let mut mesh_index: BTreeMap<(String, i64), (String, String)> = BTreeMap::new();
    let mut sprite_index: BTreeMap<(String, i64), (String, [f32; 4])> = BTreeMap::new();
    let mut all_scripts = Vec::new();
    for asset in &parsed_assets {
        let key_name = asset.name.to_ascii_lowercase();
        for ms in &asset.mono_scripts {
            script_index.insert((key_name.clone(), ms.path_id), ms.clone());
            all_scripts.push(ms.clone());
        }
        for (&pid, mname) in &asset.mesh_names {
            mesh_index.insert(
                (key_name.clone(), pid),
                (mname.clone(), asset.bundle_source.clone()),
            );
        }
        for (&pid, sinfo) in &asset.sprite_meta {
            sprite_index.insert((key_name.clone(), pid), sinfo.clone());
        }
    }

    let mut all_hierarchy = Vec::new();
    let mut files = Vec::new();
    let mut scenes_emitted = 0usize;
    let mut prefabs_emitted = 0usize;
    let mut components_recovered = 0usize;
    let mut monobehaviours_linked = 0usize;
    let mut emitted_assets = 0usize;
    let mut used_scene_rel_paths = BTreeSet::new();

    for asset in &mut parsed_assets {
        let cur_name = asset.name.clone();
        // Link Transform parent-child hierarchies & attach Transform components to GameObjects
        let mut tr_to_go: BTreeMap<i64, i64> = BTreeMap::new();
        for (&tr_id, tr) in &asset.transforms {
            if tr.game_object.file_id == 0 {
                tr_to_go.insert(tr_id, tr.game_object.path_id);
                if let Some(go) = asset.game_objects.get_mut(&tr.game_object.path_id) {
                    let mut fields = BTreeMap::new();
                    if let Some((amin, amax, apos, sdel, piv)) = tr.rect_layout {
                        fields.insert("anchorMin".into(), json!(amin));
                        fields.insert("anchorMax".into(), json!(amax));
                        fields.insert("anchoredPosition".into(), json!(apos));
                        fields.insert("sizeDelta".into(), json!(sdel));
                        fields.insert("pivot".into(), json!(piv));
                    }
                    go.components.push(ComponentAttachment {
                        path_id: tr_id,
                        class_id: if tr.is_rect { 224 } else { 4 },
                        kind: if tr.is_rect {
                            "RectTransform".into()
                        } else {
                            "Transform".into()
                        },
                        script_fqn: None,
                        script_assembly: None,
                        script_guid: None,
                        fields,
                    });
                    components_recovered += 1;
                }
            }
        }
        for tr in asset.transforms.values() {
            if tr.father.file_id == 0
                && tr.father.path_id != 0
                && let Some(&parent_go) = tr_to_go.get(&tr.father.path_id)
                && tr.game_object.file_id == 0
            {
                if let Some(go) = asset.game_objects.get_mut(&tr.game_object.path_id) {
                    go.parent_go_path_id = Some(parent_go);
                }
                if let Some(pgo) = asset.game_objects.get_mut(&parent_go) {
                    pgo.children_go_path_ids.push(tr.game_object.path_id);
                }
            }
        }

        // Attach generic engine components (with cross-CAB MeshFilter & SpriteRenderer resolution)
        for gc in &asset.other_components {
            if gc.game_object.file_id == 0
                && let Some(go) = asset.game_objects.get_mut(&gc.game_object.path_id)
            {
                let mut fields = BTreeMap::new();
                if gc.class_id == 33
                    && let Some(mp) = gc.extra_pptr
                    && mp.path_id != 0
                {
                    let target_cab = if mp.file_id == 0 {
                        cur_name.to_ascii_lowercase()
                    } else {
                        asset
                            .externals
                            .get((mp.file_id as usize).saturating_sub(1))
                            .cloned()
                            .unwrap_or_default()
                    };
                    if let Some((mname, mbundle)) =
                        mesh_index.get(&(target_cab.clone(), mp.path_id))
                    {
                        fields.insert("mesh_name".into(), json!(mname));
                        fields.insert("mesh_bundle".into(), json!(mbundle));
                        fields.insert("mesh_cab".into(), json!(target_cab));
                        fields.insert("mesh_path_id".into(), json!(mp.path_id));
                    }
                } else if gc.class_id == 212 && !gc.raw_tail.is_empty() && !sprite_index.is_empty()
                {
                    let max_fid = asset.externals.len() as i32;
                    let mut off = 0usize;
                    while off + 12 <= gc.raw_tail.len() {
                        let mut p = off;
                        if let Some(sp) = r_pptr(&gc.raw_tail, &mut p, 20, false)
                            && sp.file_id >= 0
                            && sp.file_id <= max_fid
                            && sp.path_id != 0
                        {
                            let tcab = if sp.file_id == 0 {
                                cur_name.to_ascii_lowercase()
                            } else {
                                asset
                                    .externals
                                    .get((sp.file_id as usize).saturating_sub(1))
                                    .cloned()
                                    .unwrap_or_default()
                            };
                            if let Some((sname, border)) = sprite_index.get(&(tcab, sp.path_id)) {
                                fields.insert("sprite_name".into(), json!(sname));
                                fields.insert("sprite_border".into(), json!(border));
                                break;
                            }
                        }
                        off += 4;
                    }
                }
                go.components.push(ComponentAttachment {
                    path_id: gc.path_id,
                    class_id: gc.class_id,
                    kind: gc.kind.to_owned(),
                    script_fqn: None,
                    script_assembly: None,
                    script_guid: None,
                    fields,
                });
                components_recovered += 1;
            }
        }

        // Attach & link MonoBehaviours to MonoScripts via cross-file PPtr or script_types
        for mb in &asset.monobehaviours {
            let resolve_pptr = |p: PPtr| -> Option<&MonoScriptInfo> {
                if p.path_id == 0 {
                    return None;
                }
                let target_asset = if p.file_id == 0 {
                    cur_name.to_ascii_lowercase()
                } else {
                    asset
                        .externals
                        .get((p.file_id as usize).saturating_sub(1))
                        .cloned()
                        .unwrap_or_default()
                };
                script_index.get(&(target_asset, p.path_id))
            };

            let ms_hit = resolve_pptr(mb.script).or_else(|| {
                let st_idx = asset.types.get(mb.type_index)?.script_type_index;
                if st_idx >= 0
                    && let Some(&(fidx, pid)) = asset.script_types.get(st_idx as usize)
                {
                    resolve_pptr(PPtr {
                        file_id: fidx,
                        path_id: pid,
                    })
                } else {
                    None
                }
            });

            let (fqn, asm, guid) = if let Some(ms) = ms_hit {
                monobehaviours_linked += 1;
                let full = if ms.namespace.is_empty() {
                    ms.class_name.clone()
                } else {
                    format!("{}.{}", ms.namespace, ms.class_name)
                };
                (
                    Some(full),
                    Some(ms.assembly_name.clone()),
                    Some(ms.script_guid.clone()),
                )
            } else {
                (None, None, None)
            };

            let fields = decode_inspector_fields(
                &mb.payload_tail,
                false,
                asset.types.get(mb.type_index),
                il2cpp_meta.as_ref(),
                fqn.as_deref(),
            );
            let attach = ComponentAttachment {
                path_id: mb.path_id,
                class_id: 114,
                kind: "MonoBehaviour".into(),
                script_fqn: fqn,
                script_assembly: asm,
                script_guid: guid,
                fields,
            };
            if mb.game_object.file_id == 0
                && let Some(go) = asset.game_objects.get_mut(&mb.game_object.path_id)
            {
                go.components.push(attach);
                components_recovered += 1;
            }
        }

        if !asset.game_objects.is_empty() && emitted_assets < emit_limit {
            emitted_assets += 1;
            let preferred_name = if asset.name.starts_with("cab-")
                && !asset.bundle_source.is_empty()
                && asset.bundle_source != asset.name
            {
                asset
                    .bundle_source
                    .trim_end_matches(".bundle")
                    .trim_end_matches(".unity3d")
            } else {
                &asset.name
            };
            let safe = sanitize_asset_filename(preferred_name);
            let go_refs: Vec<&GameObjectNode> = asset.game_objects.values().collect();
            let yaml = render_unity_scene_yaml(&asset.name, asset, &go_refs);
            let (kind, rel) = if asset.is_scene {
                scenes_emitted += 1;
                let lower_name = asset.name.to_ascii_lowercase();
                let base_stem = if let (Some(idx), Some(scene_path)) = (
                    parse_numbered_suffix(&lower_name, "level", ""),
                    scene_index_map.get(&lower_name),
                ) {
                    let scene_stem = Path::new(scene_path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(sanitize_asset_filename)
                        .unwrap_or_else(|| safe.clone());
                    format!("level{idx:03}_{scene_stem}")
                } else {
                    safe
                };
                let mut candidate = format!("unity/Assets/Scenes/{base_stem}.unity");
                let mut dup = 2usize;
                while !used_scene_rel_paths.insert(candidate.clone()) {
                    candidate = format!("unity/Assets/Scenes/{base_stem}_{dup}.unity");
                    dup += 1;
                }
                ("unity_scene".to_owned(), candidate)
            } else {
                prefabs_emitted += 1;
                (
                    "unity_prefab".to_owned(),
                    format!("unity/Assets/Prefabs/{safe}.prefab"),
                )
            };
            files.push(EmittedUnityFile {
                kind,
                relative_path: rel,
                object_count: asset.game_objects.len(),
                guid: None,
                content: yaml,
            });
            all_hierarchy.extend(asset.game_objects.values().cloned());
        }
    }

    let mut emitted_meta_paths = BTreeSet::new();
    let mut meta_guids_emitted = 0usize;
    for ms in all_scripts.iter().take(1024) {
        let ns_parts: Vec<String> = ms
            .namespace
            .split(['.', '/', '\\'])
            .map(sanitize_asset_filename)
            .filter(|s| !s.is_empty() && s != "asset")
            .collect();
        let ns_dir = if ns_parts.is_empty() {
            String::new()
        } else {
            format!("{}/", ns_parts.join("/"))
        };
        let cls_clean = sanitize_asset_filename(&ms.class_name);
        let rel = format!("unity/Assets/Scripts/{ns_dir}{cls_clean}.cs.meta");
        if emitted_meta_paths.insert(rel.clone()) {
            meta_guids_emitted += 1;
            files.push(EmittedUnityFile {
                kind: "unity_meta".into(),
                relative_path: rel,
                object_count: 1,
                guid: Some(ms.script_guid.clone()),
                content: format_meta_file(&ms.script_guid),
            });
        }
    }

    if !unity_version.is_empty() {
        files.push(EmittedUnityFile {
            kind: "project_settings".into(),
            relative_path: "unity/ProjectSettings/ProjectVersion.txt".into(),
            object_count: 1,
            guid: None,
            content: format!("m_EditorVersion: {unity_version}\n"),
        });
        files.push(EmittedUnityFile {
            kind: "packages_manifest".into(),
            relative_path: "unity/Packages/manifest.json".into(),
            object_count: 1,
            guid: None,
            content: "{\n  \"dependencies\": {\n    \"com.unity.ugui\": \"1.0.0\"\n  }\n}\n".into(),
        });
    }

    let game_objects_recovered = all_hierarchy.len();
    let mut report = UnityProjectReport {
        status: "ok".into(),
        unity_version,
        assets_parsed: parsed_assets.len(),
        scenes_emitted,
        prefabs_emitted,
        game_objects_recovered,
        components_recovered,
        monobehaviours_linked,
        meta_guids_emitted,
        hierarchy: all_hierarchy,
        scripts: all_scripts,
        files,
        scene_index_map,
        written_files: Vec::new(),
    };

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        let mut written = Vec::new();
        for f in &report.files {
            let dest = out.join(&f.relative_path);
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&dest, &f.content)?;
            written.push(dest.display().to_string());
        }
        let json_path = out.join("unity/scene-hierarchy.json");
        if let Some(p) = json_path.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;
        written.push(json_path.display().to_string());
        report.written_files = written;
    }

    Ok(report)
}

fn lz4_encode_literals(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let n = data.len();
    if n < 15 {
        out.push((n as u8) << 4);
    } else {
        out.push(0xf0);
        let mut rem = n - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(data);
    out
}

/// Repacks raw node payloads into a compliant UnityFS v8 archive (LZ4 block framing).
pub fn repack_unityfs_lz4(
    nodes: &[(String, Vec<u8>)],
    unity_version: &str,
    engine_revision: &str,
) -> Vec<u8> {
    let mut raw_data = Vec::new();
    let mut offsets = Vec::with_capacity(nodes.len());
    for (_, data) in nodes {
        offsets.push((raw_data.len() as u64, data.len() as u64));
        raw_data.extend_from_slice(data);
    }
    let comp_block = lz4_encode_literals(&raw_data);

    let mut blocks_info = Vec::new();
    blocks_info.extend_from_slice(&[0u8; 16]);
    blocks_info.extend_from_slice(&1i32.to_be_bytes());
    blocks_info.extend_from_slice(&(raw_data.len() as u32).to_be_bytes());
    blocks_info.extend_from_slice(&(comp_block.len() as u32).to_be_bytes());
    blocks_info.extend_from_slice(&2u16.to_be_bytes()); // LZ4
    blocks_info.extend_from_slice(&(nodes.len() as i32).to_be_bytes());
    for (i, (name, _)) in nodes.iter().enumerate() {
        let (off, sz) = offsets[i];
        blocks_info.extend_from_slice(&off.to_be_bytes());
        blocks_info.extend_from_slice(&sz.to_be_bytes());
        blocks_info.extend_from_slice(&4u32.to_be_bytes());
        blocks_info.extend_from_slice(name.as_bytes());
        blocks_info.push(0);
    }
    let comp_info = lz4_encode_literals(&blocks_info);

    let mut hdr = Vec::new();
    hdr.extend_from_slice(unity_fs::MAGIC);
    hdr.extend_from_slice(&8u32.to_be_bytes());
    hdr.extend_from_slice(unity_version.as_bytes());
    hdr.push(0);
    hdr.extend_from_slice(engine_revision.as_bytes());
    hdr.push(0);
    let size_pos = hdr.len();
    hdr.extend_from_slice(&0u64.to_be_bytes());
    hdr.extend_from_slice(&(comp_info.len() as u32).to_be_bytes());
    hdr.extend_from_slice(&(blocks_info.len() as u32).to_be_bytes());
    hdr.extend_from_slice(&0x0000_0242u32.to_be_bytes()); // LZ4 + has dir + align-data

    while !hdr.len().is_multiple_of(16) {
        hdr.push(0);
    }
    hdr.extend_from_slice(&comp_info);
    while !hdr.len().is_multiple_of(16) {
        hdr.push(0);
    }
    hdr.extend_from_slice(&comp_block);

    let total = hdr.len() as u64;
    hdr[size_pos..size_pos + 8].copy_from_slice(&total.to_be_bytes());
    hdr
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn push_aligned_str(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as i32).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn build_synthetic_v22_asset(
        types: &[(i32, i16)],
        objs: &[(i64, i32, Vec<u8>)],
        externals: &[&str],
    ) -> Vec<u8> {
        let mut meta = Vec::new();
        meta.extend_from_slice(b"6000.0.1f1\0");
        meta.extend_from_slice(&13i32.to_le_bytes()); // Android
        meta.push(0); // enableTypeTree = false
        meta.extend_from_slice(&(types.len() as i32).to_le_bytes());
        for &(cid, sidx) in types {
            meta.extend_from_slice(&cid.to_le_bytes());
            meta.push(0); // isStripped
            meta.extend_from_slice(&sidx.to_le_bytes());
            if cid == 114 || sidx >= 0 {
                meta.extend_from_slice(&[0x11u8; 16]);
            }
            meta.extend_from_slice(&[0x22u8; 16]);
        }

        meta.extend_from_slice(&(objs.len() as i32).to_le_bytes());
        while !meta.len().is_multiple_of(4) {
            meta.push(0);
        }

        let mut data = Vec::new();
        for (pid, tid, payload) in objs {
            while !data.len().is_multiple_of(8) {
                data.push(0);
            }
            let bstart = data.len() as u64;
            data.extend_from_slice(payload);
            while !meta.len().is_multiple_of(4) {
                meta.push(0);
            }
            meta.extend_from_slice(&pid.to_le_bytes());
            meta.extend_from_slice(&bstart.to_le_bytes());
            meta.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            meta.extend_from_slice(&tid.to_le_bytes());
        }

        meta.extend_from_slice(&0i32.to_le_bytes()); // script_types
        meta.extend_from_slice(&(externals.len() as i32).to_le_bytes());
        for ext in externals {
            meta.push(0); // empty temp string
            meta.extend_from_slice(&[0u8; 20]); // guid + type
            meta.extend_from_slice(ext.as_bytes());
            meta.push(0);
        }

        let header_len = 48usize;
        let data_off = (header_len + meta.len() + 15) & !15;
        let total = data_off + data.len();

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&22u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(&(total as u64).to_be_bytes());
        out.extend_from_slice(&(data_off as u64).to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes());
        out.extend_from_slice(&meta);
        out.resize(data_off, 0);
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn parses_v22_scene_hierarchy_links_monobehaviour_and_repacks_unityfs() {
        // MonoScript object in level0 (same file_id = 0)
        let mut ms = Vec::new();
        push_aligned_str(&mut ms, "PlayerShip");
        ms.extend_from_slice(&0i32.to_le_bytes());
        ms.extend_from_slice(&[0u8; 16]);
        push_aligned_str(&mut ms, "PlayerShip");
        push_aligned_str(&mut ms, "Game.Combat");
        push_aligned_str(&mut ms, "Assembly-CSharp.dll");

        // GameObject Root (path_id = 1) + Child (path_id = 2)
        let mut go1 = Vec::new();
        go1.extend_from_slice(&2i32.to_le_bytes());
        go1.extend_from_slice(&0i32.to_le_bytes());
        go1.extend_from_slice(&10i64.to_le_bytes());
        go1.extend_from_slice(&0i32.to_le_bytes());
        go1.extend_from_slice(&20i64.to_le_bytes());
        go1.extend_from_slice(&0u32.to_le_bytes());
        push_aligned_str(&mut go1, "PlayerRoot");
        go1.extend_from_slice(&0u16.to_le_bytes());
        go1.push(1);

        let mut go2 = Vec::new();
        go2.extend_from_slice(&1i32.to_le_bytes());
        go2.extend_from_slice(&0i32.to_le_bytes());
        go2.extend_from_slice(&11i64.to_le_bytes());
        go2.extend_from_slice(&0u32.to_le_bytes());
        push_aligned_str(&mut go2, "WingTurret");
        go2.extend_from_slice(&0u16.to_le_bytes());
        go2.push(1);

        // Transform parent (path_id = 10 -> go 1, child 11) + child (path_id = 11 -> go 2, father 10)
        let mut tr1 = Vec::new();
        tr1.extend_from_slice(&0i32.to_le_bytes());
        tr1.extend_from_slice(&1i64.to_le_bytes());
        for f in [0.0f32, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 1.0, 1.0] {
            tr1.extend_from_slice(&f.to_le_bytes());
        }
        tr1.extend_from_slice(&1i32.to_le_bytes());
        tr1.extend_from_slice(&0i32.to_le_bytes());
        tr1.extend_from_slice(&11i64.to_le_bytes());
        tr1.extend_from_slice(&0i32.to_le_bytes());
        tr1.extend_from_slice(&0i64.to_le_bytes());

        let mut tr2 = Vec::new();
        tr2.extend_from_slice(&0i32.to_le_bytes());
        tr2.extend_from_slice(&2i64.to_le_bytes());
        for f in [0.0f32, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0, 1.0] {
            tr2.extend_from_slice(&f.to_le_bytes());
        }
        tr2.extend_from_slice(&0i32.to_le_bytes());
        tr2.extend_from_slice(&0i32.to_le_bytes());
        tr2.extend_from_slice(&10i64.to_le_bytes());

        // MonoBehaviour (path_id = 20 on go 1, script 100)
        let mut mb = Vec::new();
        mb.extend_from_slice(&0i32.to_le_bytes());
        mb.extend_from_slice(&1i64.to_le_bytes());
        mb.extend_from_slice(&[1, 0, 0, 0]);
        mb.extend_from_slice(&0i32.to_le_bytes());
        mb.extend_from_slice(&100i64.to_le_bytes());
        push_aligned_str(&mut mb, "");
        push_aligned_str(&mut mb, "LaserMk2");

        let asset = build_synthetic_v22_asset(
            &[(1, -1), (4, -1), (114, 0), (115, -1)],
            &[
                (1, 0, go1),
                (2, 0, go2),
                (10, 1, tr1),
                (11, 1, tr2),
                (20, 2, mb),
                (100, 3, ms),
            ],
            &[],
        );

        let dir = crate::oss_resolver::create_scoped_temp_dir("unity_scene_test").unwrap();
        let lvl_path = dir.path().join("level0");
        fs::write(&lvl_path, &asset).unwrap();
        let rep = reconstruct_unity_project(&lvl_path, None, Some(&dir.path().join("out")), 16)
            .expect("reconstruct unity");
        assert_eq!(rep.scenes_emitted, 1);
        assert_eq!(rep.game_objects_recovered, 2);
        assert_eq!(rep.monobehaviours_linked, 1);
        assert_eq!(rep.meta_guids_emitted, 1);
        let root_go = rep
            .hierarchy
            .iter()
            .find(|g| g.name == "PlayerRoot")
            .unwrap();
        assert_eq!(root_go.children_go_path_ids, vec![2]);
        let mb_comp = root_go
            .components
            .iter()
            .find(|c| c.kind == "MonoBehaviour")
            .unwrap();
        assert_eq!(
            mb_comp.script_fqn.as_deref(),
            Some("Game.Combat.PlayerShip")
        );
        assert!(
            mb_comp
                .fields
                .values()
                .any(|v| v.as_str() == Some("LaserMk2"))
        );

        let unityfs = repack_unityfs_lz4(
            &[("CAB-test/level0".into(), asset.clone())],
            "5.x.x",
            "6000.0.1f1",
        );
        let len = unityfs.len() as u64;
        let mut cur = Cursor::new(unityfs);
        let urep = unity_fs::inspect_reader(&mut cur, len, 0, 16);
        assert_eq!(urep.status, "complete");
        assert_eq!(urep.total_nodes, 1);
        let mut extracted = Vec::new();
        unity_fs::extract_node_to_writer(&mut cur, len, "0", 1_000_000, &mut extracted).unwrap();
        assert_eq!(extracted, asset);
    }

    #[test]
    fn maps_build_settings_scenes_and_reassembles_split_levels_from_xapk() {
        let mut bs = Vec::new();
        bs.extend_from_slice(&2i32.to_le_bytes()); // 2 scenes
        for s in [
            "Assets/Scenes/LoadingBlank.unity",
            "Assets/Scenes/Level1.unity",
        ] {
            bs.extend_from_slice(&(s.len() as i32).to_le_bytes());
            bs.extend_from_slice(s.as_bytes());
            while !bs.len().is_multiple_of(4) {
                bs.push(0);
            }
        }
        let ggm = build_synthetic_v22_asset(&[(141, -1)], &[(1, 0, bs)], &[]);
        let mut go = Vec::new();
        go.extend_from_slice(&0i32.to_le_bytes()); // 0 components
        go.extend_from_slice(&0u32.to_le_bytes()); // layer
        go.extend_from_slice(&6u32.to_le_bytes());
        go.extend_from_slice(b"Camera\0\0");
        go.extend_from_slice(&0u16.to_le_bytes());
        go.push(1);
        go.push(0);
        let lvl1 = build_synthetic_v22_asset(&[(1, -1)], &[(1, 0, go)], &[]);
        let mid = lvl1.len() / 2;

        let make_zip = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            use std::io::Write as _;
            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let opts = zip::write::SimpleFileOptions::default();
                for (name, data) in entries {
                    zw.start_file(*name, opts).unwrap();
                    zw.write_all(data).unwrap();
                }
                zw.finish().unwrap();
            }
            cur.into_inner()
        };
        let base_apk = make_zip(&[("assets/bin/Data/globalgamemanagers", &ggm)]);
        let pack_apk = make_zip(&[
            ("assets/bin/Data/level1.split0", &lvl1[..mid]),
            ("assets/bin/Data/level1.split1", &lvl1[mid..]),
        ]);
        let xapk = make_zip(&[
            ("base.apk", &base_apk),
            ("UnityDataAssetPack.apk", &pack_apk),
        ]);
        let dir = crate::oss_resolver::create_scoped_temp_dir("unity_scene_xapk_test").unwrap();
        let xapk_path = dir.path().join("game.xapk");
        fs::write(&xapk_path, &xapk).unwrap();

        let rep = reconstruct_unity_project(&xapk_path, None, None, 64).unwrap();
        assert_eq!(rep.scenes_emitted, 1);
        assert_eq!(
            rep.scene_index_map.get("level0").map(String::as_str),
            Some("Assets/Scenes/LoadingBlank.unity")
        );
        assert_eq!(
            rep.scene_index_map.get("level1").map(String::as_str),
            Some("Assets/Scenes/Level1.unity")
        );
        assert!(
            rep.files
                .iter()
                .any(|f| f.relative_path == "unity/Assets/Scenes/level001_Level1.unity")
        );
    }
}

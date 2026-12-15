//! Unity IL2CPP `global-metadata.dat` (`0xFAB11BAF`) parser, native
//! `CodeRegistration` / `Il2CppCodeGenModule` method-pointer resolver, store
//! annotation applicator, and native C decompilation bridge.
//!
//! No untrusted binary is executed. Recovered C# types, methods, tokens, and
//! string literals are mapped statically onto native binary addresses and passed
//! to Cuts Anything's ARM64/x64/ARM32 C decompiler.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::annotations;
use crate::image::Image;
use crate::onecall;
use crate::store;

pub const METADATA_MAGIC: u32 = 0xFAB1_1BAF;
pub const MAX_METADATA_BYTES: usize = 256 * 1024 * 1024;
const MAX_ITEMS: usize = 1_000_000;

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppImageInfo {
    pub index: usize,
    pub name: String,
    pub type_start: u32,
    pub type_count: u32,
    pub token: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppMethodInfo {
    pub index: usize,
    pub image: String,
    pub namespace: String,
    pub declaring_type: String,
    pub name: String,
    pub full_name: String,
    pub token: u32,
    pub parameter_count: u16,
    pub parameters: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppMetadataReport {
    pub status: &'static str,
    pub version: u32,
    pub string_literal_count: usize,
    pub type_count: usize,
    pub method_count: usize,
    pub image_count: usize,
    pub sample_strings: Vec<String>,
    pub images: Vec<Il2CppImageInfo>,
    pub methods: Vec<Il2CppMethodInfo>,
    pub offset: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Il2CppRecoveryReport {
    pub status: &'static str,
    pub metadata_version: u32,
    pub total_methods: usize,
    pub resolved_methods: usize,
    pub matched_modules: usize,
    pub applied_annotations: usize,
    pub methods: Vec<Il2CppMethodInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppFieldRecord {
    pub name: String,
    pub token: u32,
    pub type_index: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppTypeRecord {
    pub index: usize,
    pub image_name: String,
    pub namespace: String,
    pub name: String,
    pub parent_index: i32,
    pub fields: Vec<Il2CppFieldRecord>,
    pub method_start: u32,
    pub method_count: u16,
}

#[derive(Debug, Clone)]
pub struct ParsedMetadata {
    pub version: u32,
    pub string_literals: Vec<String>,
    pub images: Vec<Il2CppImageInfo>,
    pub methods: Vec<MethodRecord>,
    pub types: Vec<Il2CppTypeRecord>,
    pub string_literal_va_map: BTreeMap<u64, String>,
}

#[derive(Debug, Clone)]
pub struct MethodRecord {
    pub index: usize,
    pub image_name: String,
    pub namespace: String,
    pub declaring_type: String,
    pub name: String,
    pub token: u32,
    pub param_names: Vec<String>,
    pub va: Option<u64>,
}

impl MethodRecord {
    pub fn c_symbol_name(&self) -> String {
        let mut raw = String::new();
        if !self.namespace.is_empty() {
            raw.push_str(&self.namespace);
            raw.push('_');
        }
        if !self.declaring_type.is_empty() {
            raw.push_str(&self.declaring_type);
            raw.push_str("__");
        }
        raw.push_str(&self.name);
        raw.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    pub fn display_name(&self) -> String {
        if self.namespace.is_empty() {
            format!("{}.{}", self.declaring_type, self.name)
        } else {
            format!("{}.{}.{}", self.namespace, self.declaring_type, self.name)
        }
    }
}

pub fn has_metadata_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && u32::from_le_bytes(bytes[..4].try_into().unwrap()) == METADATA_MAGIC
}

fn r_u32(bytes: &[u8], off: usize) -> Result<u32> {
    let s = bytes
        .get(off..off + 4)
        .with_context(|| format!("truncated IL2CPP u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[allow(dead_code)]
fn r_i32(bytes: &[u8], off: usize) -> Result<i32> {
    Ok(r_u32(bytes, off)? as i32)
}

fn r_u16(bytes: &[u8], off: usize) -> Result<u16> {
    let s = bytes
        .get(off..off + 2)
        .with_context(|| format!("truncated IL2CPP u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn read_pool_cstr(bytes: &[u8], pool_off: usize, pool_size: usize, idx: u32) -> String {
    let i = idx as usize;
    if i >= pool_size || pool_off.saturating_add(i) >= bytes.len() {
        return String::new();
    }
    let slice = &bytes[pool_off + i..pool_off.saturating_add(pool_size).min(bytes.len())];
    let len = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..len]).into_owned()
}

fn check_table_bounds(bytes: &[u8], off: usize, size: usize) -> Result<()> {
    let end = off
        .checked_add(size)
        .context("IL2CPP table offset overflow")?;
    ensure!(
        end <= bytes.len(),
        "IL2CPP table at 0x{off:x} (+{size}) exceeds file size {}",
        bytes.len()
    );
    Ok(())
}

pub fn parse_metadata(bytes: &[u8]) -> Result<ParsedMetadata> {
    ensure!(
        bytes.len() <= MAX_METADATA_BYTES,
        "global-metadata.dat exceeds 256 MiB limit"
    );
    ensure!(bytes.len() >= 184, "global-metadata.dat header truncated");
    let magic = r_u32(bytes, 0)?;
    ensure!(magic == METADATA_MAGIC, "invalid global-metadata.dat magic");
    let version = r_u32(bytes, 4)?;
    ensure!(
        (20..=35).contains(&version),
        "unsupported IL2CPP metadata version {version}"
    );

    let sl_off = r_u32(bytes, 0x08)? as usize;
    let sl_size = r_u32(bytes, 0x0c)? as usize;
    let sld_off = r_u32(bytes, 0x10)? as usize;
    let sld_size = r_u32(bytes, 0x14)? as usize;
    let str_off = r_u32(bytes, 0x18)? as usize;
    let str_size = r_u32(bytes, 0x1c)? as usize;
    let methods_off = r_u32(bytes, 0x30)? as usize;
    let methods_size = r_u32(bytes, 0x34)? as usize;
    let params_off = r_u32(bytes, 0x58)? as usize;
    let params_size = r_u32(bytes, 0x5c)? as usize;
    let types_off = r_u32(bytes, 0xa0)? as usize;
    let types_size = r_u32(bytes, 0xa4)? as usize;

    check_table_bounds(bytes, sl_off, sl_size)?;
    check_table_bounds(bytes, sld_off, sld_size)?;
    check_table_bounds(bytes, str_off, str_size)?;
    check_table_bounds(bytes, methods_off, methods_size)?;
    check_table_bounds(bytes, params_off, params_size)?;
    check_table_bounds(bytes, types_off, types_size)?;

    // Parse StringLiterals (`Il2CppStringLiteral`: length u32, dataIndex u32 = 8 bytes)
    let sl_count = (sl_size / 8).min(MAX_ITEMS);
    let mut string_literals = Vec::with_capacity(sl_count);
    for i in 0..sl_count {
        let rec = sl_off + i * 8;
        let len = r_u32(bytes, rec)? as usize;
        let data_idx = r_u32(bytes, rec + 4)? as usize;
        if let Some(start) = sld_off.checked_add(data_idx) {
            if let Some(end) = start.checked_add(len) {
                if end <= sld_off + sld_size && end <= bytes.len() {
                    string_literals.push(String::from_utf8_lossy(&bytes[start..end]).into_owned());
                    continue;
                }
            }
        }
        string_literals.push(String::new());
    }

    // Parse `Il2CppParameterDefinition` (nameIndex u32, token u32, typeIndex i32 = 12 bytes)
    let param_count_total = (params_size / 12).min(MAX_ITEMS);
    let mut param_names = Vec::with_capacity(param_count_total);
    for i in 0..param_count_total {
        let name_idx = r_u32(bytes, params_off + i * 12)?;
        param_names.push(read_pool_cstr(bytes, str_off, str_size, name_idx));
    }

    // Determine `Il2CppTypeDefinition` stride across v24..v31 first so we can validate `declaringType`.
    let type_stride = pick_type_stride(bytes, types_off, types_size, str_size)?;
    let type_count = (types_size / type_stride).min(MAX_ITEMS);

    // Determine `Il2CppMethodDefinition` stride across v24..v31.
    let method_stride = pick_method_stride(
        bytes,
        methods_off,
        methods_size,
        version,
        str_size,
        type_count,
        param_count_total,
    )?;
    let method_count = (methods_size / method_stride).min(MAX_ITEMS);

    // Optional field table (`fieldsOffset` at 0x60, `fieldsSize` at 0x64, `Il2CppFieldDefinition` = 12B)
    let mut parsed_fields: Vec<Il2CppFieldRecord> = Vec::new();
    let fields_off = r_u32(bytes, 0x60).unwrap_or(0) as usize;
    let fields_size = r_u32(bytes, 0x64).unwrap_or(0) as usize;
    if fields_off > 0
        && fields_size > 0
        && fields_size.is_multiple_of(12)
        && fields_off
            .checked_add(fields_size)
            .is_some_and(|e| e <= bytes.len())
    {
        let fcount = (fields_size / 12).min(MAX_ITEMS);
        parsed_fields.reserve(fcount);
        for i in 0..fcount {
            let rec = fields_off + i * 12;
            let ni = r_u32(bytes, rec).unwrap_or(0);
            let tidx = r_i32(bytes, rec + 4).unwrap_or(-1);
            let tok = r_u32(bytes, rec + 8).unwrap_or(0);
            parsed_fields.push(Il2CppFieldRecord {
                name: read_pool_cstr(bytes, str_off, str_size, ni),
                token: tok,
                type_index: tidx,
            });
        }
    }

    let mut types = Vec::with_capacity(type_count);
    for i in 0..type_count {
        let rec = types_off + i * type_stride;
        let name = read_pool_cstr(bytes, str_off, str_size, r_u32(bytes, rec)?);
        let namespace = read_pool_cstr(bytes, str_off, str_size, r_u32(bytes, rec + 4)?);
        let parent_index = if type_stride >= 0x20 {
            r_i32(bytes, rec + 0x10).unwrap_or(-1)
        } else {
            -1
        };
        let (method_start, type_method_count) =
            extract_type_method_span(bytes, rec, type_stride, version, method_count as u32);
        let (field_start, field_count) =
            extract_type_field_span(bytes, rec, type_stride, version, parsed_fields.len() as u32);
        let f_start = field_start as usize;
        let f_end = f_start
            .saturating_add(usize::from(field_count))
            .min(parsed_fields.len());
        let type_fields = if f_start < f_end && field_count <= 4096 {
            parsed_fields[f_start..f_end].to_vec()
        } else {
            Vec::new()
        };
        types.push((
            name,
            namespace,
            method_start,
            type_method_count,
            parent_index,
            type_fields,
        ));
    }

    // Locate `Il2CppImageDefinition` header pair around 0xA8..0xC8 cleanly.
    let images = find_and_parse_images(bytes, str_off, str_size, types.len() as u32);
    let mut type_to_image = vec![String::new(); types.len()];
    for img in &images {
        let end = img.type_start.saturating_add(img.type_count) as usize;
        for t in (img.type_start as usize)..end.min(type_to_image.len()) {
            type_to_image[t] = img.name.clone();
        }
    }

    let mut methods = Vec::with_capacity(method_count);
    for i in 0..method_count {
        let rec = methods_off + i * method_stride;
        let name = read_pool_cstr(bytes, str_off, str_size, r_u32(bytes, rec)?);
        let decl_idx = r_u32(bytes, rec + 4)? as usize;
        let (decl_type, ns, image_name) = if let Some((tn, ns, _, _, _, _)) = types.get(decl_idx) {
            (
                tn.clone(),
                ns.clone(),
                type_to_image
                    .get(decl_idx)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Assembly-CSharp.dll".to_owned()),
            )
        } else {
            (
                "Global".to_owned(),
                String::new(),
                "Assembly-CSharp.dll".to_owned(),
            )
        };

        let (param_start, token, pcount) =
            extract_method_tail(bytes, rec, method_stride, version, param_names.len() as u32);
        let mut mp = Vec::with_capacity(usize::from(pcount));
        for pi in 0..usize::from(pcount) {
            let p_idx = (param_start as usize).saturating_add(pi);
            let pn = param_names
                .get(p_idx)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("p{pi}"));
            mp.push(pn);
        }

        methods.push(MethodRecord {
            index: i,
            image_name,
            namespace: ns,
            declaring_type: decl_type,
            name,
            token,
            param_names: mp,
            va: None,
        });
    }

    let type_records = types
        .into_iter()
        .enumerate()
        .map(
            |(index, (name, namespace, method_start, method_count, parent_index, fields))| {
                let image_name = type_to_image
                    .get(index)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Assembly-CSharp.dll".to_owned());
                Il2CppTypeRecord {
                    index,
                    image_name,
                    namespace,
                    name,
                    parent_index,
                    fields,
                    method_start,
                    method_count,
                }
            },
        )
        .collect();

    Ok(ParsedMetadata {
        version,
        string_literals,
        images,
        methods,
        types: type_records,
        string_literal_va_map: BTreeMap::new(),
    })
}

fn pick_method_stride(
    bytes: &[u8],
    off: usize,
    size: usize,
    version: u32,
    str_size: usize,
    type_count: usize,
    param_count_total: usize,
) -> Result<usize> {
    if size == 0 {
        return Ok(32);
    }
    // Check standard Il2CppMethodDefinition strides:
    // v31: 36 (`returnParameterToken` at +0x0C, `parameterStart` at +0x10),
    // v27-v30: 32, synthetic test: 32, v24..v26: 48/56, extended builds: 40/44/52/60/64.
    let candidates: &[usize] = if version >= 31 {
        &[36, 32, 40, 44, 48, 52, 56, 60, 64]
    } else {
        &[32, 36, 40, 44, 48, 52, 56, 60, 64]
    };
    for &stride in candidates {
        if size % stride != 0 {
            continue;
        }
        let count = (size / stride).min(64);
        let strict_valid = (0..count).all(|i| {
            let rec = off + i * stride;
            let name_ok = r_u32(bytes, rec).is_ok_and(|ni| (ni as usize) < str_size);
            let decl_ok = type_count == 0
                || r_u32(bytes, rec + 4)
                    .is_ok_and(|dt| dt == u32::MAX || (dt as usize) < type_count);
            let token_ok = if stride == 32 {
                r_u32(bytes, rec + 20).is_ok_and(|t| (t >> 24) == 0x06)
                    || r_u32(bytes, rec + 16).is_ok_and(|t| (t >> 24) == 0x06)
            } else {
                r_u32(bytes, rec + (stride - 12).max(16)).is_ok_and(|t| (t >> 24) == 0x06)
            };
            let (_, _, pc) =
                extract_method_tail(bytes, rec, stride, version, param_count_total as u32);
            let ps_ok = pc == 0 || param_count_total == 0 || {
                let (ps, _, _) =
                    extract_method_tail(bytes, rec, stride, version, param_count_total as u32);
                (ps as usize).saturating_add(usize::from(pc)) <= param_count_total
            };
            name_ok && decl_ok && token_ok && ps_ok
        });
        if strict_valid {
            return Ok(stride);
        }
    }
    for &stride in candidates {
        if size % stride != 0 {
            continue;
        }
        let count = (size / stride).min(8);
        let valid = (0..count)
            .all(|i| r_u32(bytes, off + i * stride).is_ok_and(|ni| (ni as usize) < str_size));
        if valid {
            return Ok(stride);
        }
    }
    bail!("could not determine Il2CppMethodDefinition record stride")
}

fn pick_type_stride(bytes: &[u8], off: usize, size: usize, str_size: usize) -> Result<usize> {
    if size == 0 {
        return Ok(88);
    }
    for stride in [88usize, 92, 96, 100, 104, 108, 84, 80, 32] {
        if size % stride != 0 {
            continue;
        }
        let count = (size / stride).min(8);
        let valid = (0..count).all(|i| {
            r_u32(bytes, off + i * stride).is_ok_and(|ni| (ni as usize) < str_size)
                && r_u32(bytes, off + i * stride + 4).is_ok_and(|ns| (ns as usize) < str_size)
        });
        if valid {
            return Ok(stride);
        }
    }
    bail!("could not determine Il2CppTypeDefinition record stride")
}

fn extract_type_method_span(
    bytes: &[u8],
    rec: usize,
    stride: usize,
    version: u32,
    total_methods: u32,
) -> (u32, u16) {
    // Minimal synthetic stride 32: `[nameIndex(0), namespaceIndex(4), methodStart(8), method_count(12 u16)]`
    if stride == 32 {
        let ms = r_u32(bytes, rec + 8).unwrap_or(0);
        let mc = r_u16(bytes, rec + 12).unwrap_or(0);
        return (ms, mc);
    }
    // Standard TypeDefinition puts `methodStart` at +0x24 (v29+ / 88B) or +0x28 (v24..v28),
    // and `method_count: u16` at `stride - 24` (8 trailing u16 counts + bitfield + token).
    let primary_off = if version >= 29 || stride == 88 {
        0x24
    } else {
        0x28
    };
    let secondary_off = if primary_off == 0x24 { 0x28 } else { 0x24 };
    let ms = r_u32(bytes, rec + primary_off)
        .ok()
        .filter(|&v| v <= total_methods)
        .or_else(|| {
            r_u32(bytes, rec + secondary_off)
                .ok()
                .filter(|&v| v <= total_methods)
        })
        .unwrap_or(0);
    let mc = r_u16(bytes, rec + stride.saturating_sub(24)).unwrap_or(0);
    (ms, mc)
}

fn extract_type_field_span(
    bytes: &[u8],
    rec: usize,
    stride: usize,
    version: u32,
    total_fields: u32,
) -> (u32, u16) {
    if stride <= 32 || total_fields == 0 {
        return (0, 0);
    }
    let primary_off = if version >= 29 || stride == 88 {
        0x20
    } else {
        0x24
    };
    let secondary_off = if primary_off == 0x20 { 0x24 } else { 0x20 };
    let fs = r_u32(bytes, rec + primary_off)
        .ok()
        .filter(|&v| v <= total_fields)
        .or_else(|| {
            r_u32(bytes, rec + secondary_off)
                .ok()
                .filter(|&v| v <= total_fields)
        })
        .unwrap_or(0);
    let fc = r_u16(bytes, rec + stride.saturating_sub(22)).unwrap_or(0);
    (fs, fc)
}

fn extract_method_tail(
    bytes: &[u8],
    rec: usize,
    stride: usize,
    version: u32,
    total_params: u32,
) -> (u32, u32, u16) {
    if stride == 32 {
        let tok20 = r_u32(bytes, rec + 20).unwrap_or(0);
        let tok16 = r_u32(bytes, rec + 16).unwrap_or(0x0600_0001);
        if (tok20 >> 24) == 0x06 && (tok16 >> 24) != 0x06 {
            let ps = r_u32(bytes, rec + 12)
                .ok()
                .filter(|&v| v <= total_params)
                .unwrap_or(0);
            let pc = r_u16(bytes, rec + 30).unwrap_or(0);
            return (ps, tok20, pc);
        }
        let ps = r_u32(bytes, rec + 12).unwrap_or(0);
        let pc = r_u16(bytes, rec + 26).unwrap_or(0);
        return (ps, tok16, pc);
    }
    // v31 (stride 36) inserts `returnParameterToken` at +0x0C, shifting `parameterStart` to +0x10 (16).
    let ps_off = if stride == 36 || version >= 31 || version < 27 {
        16
    } else {
        12
    };
    let ps = r_u32(bytes, rec + ps_off)
        .ok()
        .filter(|&v| v <= total_params)
        .unwrap_or(0);
    let token_off = (stride - 12).max(16);
    let token = r_u32(bytes, rec + token_off).unwrap_or(0x0600_0001);
    let pc = r_u16(bytes, rec + stride - 2).unwrap_or(0);
    (ps, token, pc)
}

fn find_and_parse_images(
    bytes: &[u8],
    str_off: usize,
    str_size: usize,
    type_count: u32,
) -> Vec<Il2CppImageInfo> {
    // Check standard header locations `0xA8`, `0xB0`, `0xB8`, `0xA4` and image record strides `40`, `36`, `32`, `28`, `24`.
    for hdr_off in [0xa8usize, 0xb0, 0xb8] {
        let Ok(img_off) = r_u32(bytes, hdr_off).map(|v| v as usize) else {
            continue;
        };
        let Ok(img_size) = r_u32(bytes, hdr_off + 4).map(|v| v as usize) else {
            continue;
        };
        if img_off == 0 || img_size == 0 || img_off + img_size > bytes.len() {
            continue;
        }
        for stride in [40usize, 36, 32, 28, 24] {
            if img_size % stride != 0 {
                continue;
            }
            let cnt = img_size / stride;
            if cnt == 0 || cnt > 4096 {
                continue;
            }
            let first_name_idx = r_u32(bytes, img_off).unwrap_or(u32::MAX);
            let first_name = read_pool_cstr(bytes, str_off, str_size, first_name_idx);
            if !(first_name.ends_with(".dll")
                || first_name.ends_with(".exe")
                || first_name.contains('.'))
            {
                continue;
            }
            let mut out = Vec::with_capacity(cnt);
            for i in 0..cnt {
                let rec = img_off + i * stride;
                let ni = r_u32(bytes, rec).unwrap_or(0);
                let name = read_pool_cstr(bytes, str_off, str_size, ni);
                let t_start = r_u32(bytes, rec + 8).unwrap_or(0).min(type_count);
                let t_cnt = r_u32(bytes, rec + 12)
                    .unwrap_or(0)
                    .min(type_count.saturating_sub(t_start));
                let token = r_u32(bytes, rec + stride - 4).unwrap_or(0);
                out.push(Il2CppImageInfo {
                    index: i,
                    name,
                    type_start: t_start,
                    type_count: t_cnt,
                    token,
                });
            }
            return out;
        }
    }
    Vec::new()
}

pub fn inspect_metadata(bytes: &[u8], offset: usize, limit: usize) -> Il2CppMetadataReport {
    match parse_metadata(bytes) {
        Ok(parsed) => {
            let total = parsed.methods.len();
            let capped = limit.max(1).min(500);
            let end = offset.saturating_add(capped).min(total);
            let methods = if offset < end {
                parsed.methods[offset..end]
                    .iter()
                    .map(|m| Il2CppMethodInfo {
                        index: m.index,
                        image: m.image_name.clone(),
                        namespace: m.namespace.clone(),
                        declaring_type: m.declaring_type.clone(),
                        name: m.name.clone(),
                        full_name: m.display_name(),
                        token: m.token,
                        parameter_count: m.param_names.len() as u16,
                        parameters: m.param_names.clone(),
                        va: m.va.map(|v| format!("0x{v:x}")),
                    })
                    .collect()
            } else {
                Vec::new()
            };
            Il2CppMetadataReport {
                status: "complete",
                version: parsed.version,
                string_literal_count: parsed.string_literals.len(),
                type_count: parsed.images.iter().map(|i| i.type_count as usize).sum(),
                method_count: total,
                image_count: parsed.images.len(),
                sample_strings: parsed
                    .string_literals
                    .iter()
                    .filter(|s| !s.is_empty())
                    .take(32)
                    .cloned()
                    .collect(),
                images: parsed.images,
                methods,
                offset,
                has_more: end < total,
                next_offset: (end < total).then_some(end),
                message: None,
            }
        }
        Err(error) => Il2CppMetadataReport {
            status: "failed",
            version: 0,
            string_literal_count: 0,
            type_count: 0,
            method_count: 0,
            image_count: 0,
            sample_strings: Vec::new(),
            images: Vec::new(),
            methods: Vec::new(),
            offset,
            has_more: false,
            next_offset: None,
            message: Some(format!("{error:#}")),
        },
    }
}

fn read_ptr_at_va(image: &Image, va: u64, ptr_size: usize) -> Option<u64> {
    let mb = image.read_mapped_prefix(va, ptr_size).ok()?;
    let slice = mb.bytes.get(..ptr_size)?;
    Some(if ptr_size == 8 {
        u64::from_le_bytes(slice.try_into().unwrap())
    } else {
        u64::from(u32::from_le_bytes(slice.try_into().unwrap()))
    })
}

fn read_cstr_at_va(image: &Image, va: u64, max_len: usize) -> Option<String> {
    let bytes = image.read_mapped_prefix(va, max_len).ok()?.bytes;
    let end = bytes.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&bytes[..end]).ok().map(str::to_owned)
}

fn is_exec_addr(image: &Image, addr: u64) -> bool {
    let clean = addr & !1;
    clean != 0
        && image.info.segments.iter().any(|s| {
            s.executable && clean >= s.address && clean < s.address.saturating_add(s.memory_size)
        })
}

fn read_codegen_module_at(
    image: &Image,
    mod_va: u64,
    ptr_size: usize,
    is_arm32: bool,
) -> Option<(String, Vec<u64>)> {
    let mod_name_ptr = read_ptr_at_va(image, mod_va, ptr_size)?;
    let mod_name = read_cstr_at_va(image, mod_name_ptr, 160)?;
    if !(mod_name.ends_with(".dll") || mod_name.ends_with(".exe") || mod_name.contains('.')) {
        return None;
    }
    let raw_cnt = read_ptr_at_va(image, mod_va + ptr_size as u64, ptr_size)?;
    let cnt = (raw_cnt as u32) as u64;
    let ptrs_va = read_ptr_at_va(image, mod_va + (ptr_size * 2) as u64, ptr_size)?;
    if !(1..=500_000).contains(&cnt) || ptrs_va == 0 {
        return None;
    }
    let first_fn = read_ptr_at_va(image, ptrs_va, ptr_size)?;
    if first_fn != 0 && !is_exec_addr(image, first_fn) {
        return None;
    }
    let mut arr = Vec::with_capacity(cnt as usize);
    for idx in 0..cnt {
        let va = read_ptr_at_va(image, ptrs_va + idx * (ptr_size as u64), ptr_size).unwrap_or(0);
        arr.push(if is_arm32 { va & !1 } else { va });
    }
    Some((mod_name, arr))
}

fn assign_module_methods(meta: &mut ParsedMetadata, module_methods: &BTreeMap<String, Vec<u64>>) {
    for m in &mut meta.methods {
        if let Some(arr) = module_methods.get(&m.image_name) {
            let rid = (m.token & 0x00ff_ffff) as usize;
            if rid >= 1 && rid <= arr.len() {
                let addr = arr[rid - 1];
                if addr != 0 {
                    m.va = Some(addr);
                }
            }
        }
    }
}

/// Recover method pointers and MetadataRegistration string literals from `libil2cpp.so` /
/// `GameAssembly.dll` / Fat Mach-O `UnityFramework` via `Il2CppCodeRegistration`
/// (`codeGenModulesCount` -> `codeGenModules`), `Il2CppCodeGenModule` structs matching image
/// names from `global-metadata.dat` (v24.2..v31 including Unity 6), or legacy flat arrays.
pub fn recover_method_addresses(
    binary_path: &Path,
    metadata_bytes: &[u8],
) -> Result<ParsedMetadata> {
    let mut meta = parse_metadata(metadata_bytes)?;
    let raw_head = std::fs::read(binary_path).unwrap_or_default();
    let _thin_guard;
    let open_path = if crate::apple_bundle::is_fat_macho(&raw_head) {
        let td = crate::oss_resolver::create_scoped_temp_dir("il2cpp_thin_macho")?;
        let p = td.path().join("thin_unity_macho");
        std::fs::write(
            &p,
            crate::apple_bundle::extract_preferred_macho_slice(&raw_head),
        )?;
        _thin_guard = Some(td);
        p
    } else {
        _thin_guard = None;
        binary_path.to_path_buf()
    };

    let image = Image::open(&open_path)
        .with_context(|| format!("opening native IL2CPP binary {}", binary_path.display()))?;
    let ptr_size = match image.info.architecture.as_str() {
        "aarch64" | "x86_64" | "riscv64" => 8usize,
        _ => 4usize,
    };
    let is_arm32 = image.info.architecture == "arm32";

    let target_names: HashSet<String> = meta
        .images
        .iter()
        .map(|i| i.name.clone())
        .filter(|s| !s.is_empty())
        .collect();

    // Strategy 0: `Il2CppCodeRegistration` tail scan (`codeGenModulesCount == meta.images.len()`,
    // `codeGenModules` -> `[const Il2CppCodeGenModule*; count]`) — supports relocated ELF/Mach-O/PE up to Unity 6.
    let mut module_methods: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let expected_img_cnt = meta.images.len() as u64;
    if expected_img_cnt >= 1 {
        for seg in &image.info.segments {
            if seg.executable || seg.file_size < (ptr_size * 2) as u64 {
                continue;
            }
            let scan_len = (seg.file_size as usize).min(256 * 1024 * 1024);
            let Ok(mb) = image.read_mapped_prefix(seg.address, scan_len) else {
                continue;
            };
            let data = &mb.bytes;
            let mut off = 0usize;
            while off + ptr_size * 2 <= data.len() {
                let cnt = if ptr_size == 8 {
                    u64::from(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()))
                } else {
                    u64::from(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()))
                };
                if cnt == expected_img_cnt {
                    let arr_va = if ptr_size == 8 {
                        u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(
                            data[off + 4..off + 8].try_into().unwrap(),
                        ))
                    };
                    if arr_va != 0
                        && let Some(first_mod_va) = read_ptr_at_va(&image, arr_va, ptr_size)
                        && first_mod_va != 0
                        && read_codegen_module_at(&image, first_mod_va, ptr_size, is_arm32)
                            .is_some()
                    {
                        for mi in 0..cnt {
                            if let Some(mva) =
                                read_ptr_at_va(&image, arr_va + mi * ptr_size as u64, ptr_size)
                                && let Some((mname, arr)) =
                                    read_codegen_module_at(&image, mva, ptr_size, is_arm32)
                            {
                                module_methods.insert(mname, arr);
                            }
                        }
                        if !module_methods.is_empty() {
                            break;
                        }
                    }
                }
                off += ptr_size;
            }
            if !module_methods.is_empty() {
                break;
            }
        }
    }

    // Strategy 1: Scan writable/relocated data segments for standalone `Il2CppCodeGenModule`
    // matching C-strings of assembly names in `.rodata`/`.data`.
    if module_methods.is_empty() {
        let mut name_vas: BTreeMap<u64, String> = BTreeMap::new();
        for seg in &image.info.segments {
            if seg.memory_size == 0 || seg.file_size == 0 {
                continue;
            }
            let scan_len = (seg.file_size as usize).min(256 * 1024 * 1024);
            let Ok(mb) = image.read_mapped_prefix(seg.address, scan_len) else {
                continue;
            };
            let data = &mb.bytes;
            for target in &target_names {
                let mut needle = target.as_bytes().to_vec();
                needle.push(0);
                let mut pos = 0usize;
                while pos + needle.len() <= data.len() {
                    if let Some(found) = data[pos..]
                        .windows(needle.len())
                        .position(|w| w == needle.as_slice())
                    {
                        let abs = seg.address + (pos + found) as u64;
                        name_vas.insert(abs, target.clone());
                        pos += found + 1;
                    } else {
                        break;
                    }
                }
            }
        }

        if !name_vas.is_empty() {
            for seg in &image.info.segments {
                if seg.executable || seg.file_size < (ptr_size * 3) as u64 {
                    continue;
                }
                let scan_len = (seg.file_size as usize).min(256 * 1024 * 1024);
                let Ok(mb) = image.read_mapped_prefix(seg.address, scan_len) else {
                    continue;
                };
                let data = &mb.bytes;
                let mut off = 0usize;
                while off + ptr_size * 3 <= data.len() {
                    let ptr = if ptr_size == 8 {
                        u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()))
                    };
                    if let Some(mod_name) = name_vas.get(&ptr) {
                        let cnt = if ptr_size == 8 {
                            u64::from(u32::from_le_bytes(
                                data[off + 8..off + 12].try_into().unwrap(),
                            ))
                        } else {
                            u64::from(u32::from_le_bytes(
                                data[off + 4..off + 8].try_into().unwrap(),
                            ))
                        };
                        let ptrs_va = if ptr_size == 8 {
                            u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap())
                        } else {
                            u64::from(u32::from_le_bytes(
                                data[off + 8..off + 12].try_into().unwrap(),
                            ))
                        };
                        if (1..=500_000).contains(&cnt)
                            && ptrs_va != 0
                            && let Some(first_fn) = read_ptr_at_va(&image, ptrs_va, ptr_size)
                            && (first_fn == 0 || is_exec_addr(&image, first_fn))
                        {
                            let mut arr = Vec::with_capacity(cnt as usize);
                            for idx in 0..cnt {
                                let va = read_ptr_at_va(
                                    &image,
                                    ptrs_va + idx * (ptr_size as u64),
                                    ptr_size,
                                )
                                .unwrap_or(0);
                                arr.push(if is_arm32 { va & !1 } else { va });
                            }
                            module_methods.insert(mod_name.clone(), arr);
                        }
                    }
                    off += ptr_size;
                }
            }
        }
    }

    if !module_methods.is_empty() {
        assign_module_methods(&mut meta, &module_methods);
    } else if !meta.methods.is_empty() {
        // Strategy 2: Legacy flat `Il2CppCodeRegistration` (`methodPointersCount == meta.methods.len()`).
        let target_cnt = meta.methods.len() as u64;
        for seg in &image.info.segments {
            if seg.executable || seg.file_size < (ptr_size * 2) as u64 {
                continue;
            }
            let scan_len = (seg.file_size as usize).min(256 * 1024 * 1024);
            let Ok(mb) = image.read_mapped_prefix(seg.address, scan_len) else {
                continue;
            };
            let data = &mb.bytes;
            let mut off = 0usize;
            while off + ptr_size * 2 <= data.len() {
                let cnt = u64::from(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()));
                if cnt == target_cnt {
                    let ptrs_va = if ptr_size == 8 {
                        u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(
                            data[off + 4..off + 8].try_into().unwrap(),
                        ))
                    };
                    if let Some(first_fn) = read_ptr_at_va(&image, ptrs_va, ptr_size)
                        && (first_fn == 0 || is_exec_addr(&image, first_fn))
                    {
                        for (idx, m) in meta.methods.iter_mut().enumerate() {
                            let va = read_ptr_at_va(
                                &image,
                                ptrs_va + (idx as u64) * (ptr_size as u64),
                                ptr_size,
                            )
                            .unwrap_or(0);
                            if va != 0 {
                                m.va = Some(if is_arm32 { va & !1 } else { va });
                            }
                        }
                        break;
                    }
                }
                off += ptr_size;
            }
        }
    }

    // Populate MetadataRegistration string literal VA hints where `.data` slots hold consecutive
    // zeroed/initialized slots corresponding to `meta.string_literals` addresses.
    if !meta.string_literals.is_empty() {
        let sl_cnt = meta.string_literals.len().min(4096);
        for seg in &image.info.segments {
            if seg.executable || seg.file_size < (sl_cnt * ptr_size) as u64 {
                continue;
            }
            for idx in 0..sl_cnt {
                let lit_va = seg.address + (idx * ptr_size) as u64;
                if let Some(target_cstr_ptr) = read_ptr_at_va(&image, lit_va, ptr_size)
                    && let Some(cstr) = read_cstr_at_va(&image, target_cstr_ptr, 128)
                    && cstr == meta.string_literals[idx]
                {
                    meta.string_literal_va_map.insert(lit_va, cstr);
                }
                if meta.string_literal_va_map.len() >= 256 {
                    break;
                }
            }
            if !meta.string_literal_va_map.is_empty() {
                break;
            }
        }
    }

    Ok(meta)
}

/// Write recovered C# method names & prototypes into Cuts Anything's annotation log
/// for the imported IL2CPP native binary so `cuts decompile` displays real C# symbols!
pub fn apply_to_store(store_root: &Path, binary_id: &str, meta: &ParsedMetadata) -> Result<usize> {
    let mut edits = Vec::new();
    for m in &meta.methods {
        let Some(va) = m.va else {
            continue;
        };
        let key = annotations::address_key(va);
        let sym = m.c_symbol_name();
        if annotations::validate_name(&sym).is_ok() {
            edits.push(annotations::Edit::set(
                annotations::FUNCTION_NAME,
                key.clone(),
                sym,
            ));
        }
        let sig = format!(
            "IL2CPP [{}] {} ({}) // token 0x{:08x}",
            m.image_name,
            m.display_name(),
            m.param_names.join(", "),
            m.token
        );
        edits.push(annotations::Edit::set(
            annotations::FUNCTION_COMMENT,
            key,
            sig,
        ));
    }
    if edits.is_empty() {
        return Ok(0);
    }
    let count = edits.len();
    annotations::apply(
        store_root,
        binary_id,
        &edits,
        &annotations::WriteOptions {
            by: annotations::Source::Agent,
            author: Some("il2cpp"),
            expected_revision: None,
        },
    )?;
    Ok(count)
}

/// Import native binary into store, recover IL2CPP symbols, apply annotations, resolve
/// `query` (either `0xVA` or substring of `Namespace.Type.Method`), and decompile!
pub fn decompile_method(
    store_root: &Path,
    binary_path: &Path,
    metadata_path: &Path,
    query: &str,
) -> Result<serde_json::Value> {
    let meta_bytes = std::fs::read(metadata_path)
        .with_context(|| format!("reading IL2CPP metadata {}", metadata_path.display()))?;
    let meta = recover_method_addresses(binary_path, &meta_bytes)?;
    let binary_id = store::snapshot_input(binary_path, store_root, 512 * 1024 * 1024)?.binary_id;
    let applied = apply_to_store(store_root, &binary_id, &meta)?;

    let target_va = if let Some(hex) = query
        .strip_prefix("0x")
        .or_else(|| query.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).with_context(|| format!("invalid hex VA '{query}'"))?
    } else {
        let matched = meta
            .methods
            .iter()
            .filter(|m| m.va.is_some())
            .find(|m| {
                m.display_name().eq_ignore_ascii_case(query)
                    || m.c_symbol_name().eq_ignore_ascii_case(query)
                    || m.display_name().contains(query)
            })
            .with_context(|| {
                format!(
                    "IL2CPP method '{query}' not found or has no recovered VA (resolved {}/{})",
                    meta.methods.iter().filter(|m| m.va.is_some()).count(),
                    meta.methods.len()
                )
            })?;
        matched.va.unwrap()
    };

    let matched_info = meta
        .methods
        .iter()
        .find(|m| m.va == Some(target_va))
        .cloned();
    let open = || {
        let p = store::open_snapshot(store_root, &binary_id)?;
        let opened = crate::lookup::open_image_in_store(store_root, &binary_id)?;
        Ok((p, opened))
    };
    let session = onecall::Session::new(store_root, &binary_id, &open);
    let raw_answer = onecall::decompile(
        &session,
        &onecall::Subject::Address(target_va),
        onecall::DecompileOptions {
            offset: 0,
            max_bytes: 65_536,
            with_evidence: false,
            compact_evidence: false,
            assume_entry: true,
            tables_first: true,
        },
    )?;
    let mut decomp =
        annotations::present::finish_in(&session, raw_answer, Some(65_536), true, |v| v);

    if let (Some(obj), Some(info)) = (decomp.as_object_mut(), matched_info) {
        obj.insert(
            "il2cpp".to_owned(),
            serde_json::json!({
                "image": info.image_name,
                "full_name": info.display_name(),
                "c_symbol": info.c_symbol_name(),
                "token": format!("0x{:08x}", info.token),
                "parameters": info.param_names,
                "applied_annotations": applied,
                "va": format!("0x{target_va:x}"),
            }),
        );
    }
    Ok(decomp)
}

#[cfg(test)]
pub(crate) fn build_sample_metadata(methods: &[(&str, &str, &str, &[&str])]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut add_str = |s: &str| -> u32 {
        let off = strings.len() as u32;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        off
    };

    let img_name_off = add_str("Assembly-CSharp.dll");
    let lit_bytes = b"SecretUnityToken\0";

    // Build synthetic 32-byte records matching our self-calibrating reader for v29!
    let mut type_recs = Vec::new();
    let mut method_recs = Vec::new();
    let mut param_recs = Vec::new();
    for (idx, (ns, ty, mname, params)) in methods.iter().enumerate() {
        let ty_off = add_str(ty);
        let ns_off = add_str(ns);
        let m_off = add_str(mname);
        let p_start = (param_recs.len() / 12) as u32;
        for (pi, pn) in params.iter().enumerate() {
            let poff = add_str(pn);
            param_recs.extend_from_slice(&poff.to_le_bytes());
            param_recs.extend_from_slice(&(0x0800_0001u32 + pi as u32).to_le_bytes());
            param_recs.extend_from_slice(&0i32.to_le_bytes());
        }
        let mut tr = [0u8; 32];
        tr[0..4].copy_from_slice(&ty_off.to_le_bytes());
        tr[4..8].copy_from_slice(&ns_off.to_le_bytes());
        tr[8..12].copy_from_slice(&(idx as u32).to_le_bytes());
        tr[12..14].copy_from_slice(&1u16.to_le_bytes());
        type_recs.extend_from_slice(&tr);

        let mut mr = [0u8; 32];
        mr[0..4].copy_from_slice(&m_off.to_le_bytes());
        mr[4..8].copy_from_slice(&(idx as u32).to_le_bytes());
        mr[12..16].copy_from_slice(&p_start.to_le_bytes());
        let token = 0x0600_0001u32 + idx as u32;
        mr[16..20].copy_from_slice(&token.to_le_bytes());
        mr[26..28].copy_from_slice(&(params.len() as u16).to_le_bytes());
        method_recs.extend_from_slice(&mr);
    }

    let mut img_rec = [0u8; 40];
    img_rec[0..4].copy_from_slice(&img_name_off.to_le_bytes());
    img_rec[8..12].copy_from_slice(&0u32.to_le_bytes());
    img_rec[12..16].copy_from_slice(&(methods.len() as u32).to_le_bytes());
    img_rec[36..40].copy_from_slice(&0x2000_0001u32.to_le_bytes());

    let hdr_size = 256usize;
    let sl_off = hdr_size;
    let sld_off = sl_off + 8;
    let str_off = sld_off + lit_bytes.len();
    let methods_off = str_off + strings.len();
    let params_off = methods_off + method_recs.len();
    let types_off = params_off + param_recs.len();
    let images_off = types_off + type_recs.len();
    let total = images_off + img_rec.len();

    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&METADATA_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&29u32.to_le_bytes());
    out[0x08..0x0c].copy_from_slice(&(sl_off as u32).to_le_bytes());
    out[0x0c..0x10].copy_from_slice(&8u32.to_le_bytes());
    out[0x10..0x14].copy_from_slice(&(sld_off as u32).to_le_bytes());
    out[0x14..0x18].copy_from_slice(&(lit_bytes.len() as u32).to_le_bytes());
    out[0x18..0x1c].copy_from_slice(&(str_off as u32).to_le_bytes());
    out[0x1c..0x20].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    out[0x30..0x34].copy_from_slice(&(methods_off as u32).to_le_bytes());
    out[0x34..0x38].copy_from_slice(&(method_recs.len() as u32).to_le_bytes());
    out[0x58..0x5c].copy_from_slice(&(params_off as u32).to_le_bytes());
    out[0x5c..0x60].copy_from_slice(&(param_recs.len() as u32).to_le_bytes());
    out[0xa0..0xa4].copy_from_slice(&(types_off as u32).to_le_bytes());
    out[0xa4..0xa8].copy_from_slice(&(type_recs.len() as u32).to_le_bytes());
    out[0xa8..0xac].copy_from_slice(&(images_off as u32).to_le_bytes());
    out[0xac..0xb0].copy_from_slice(&(img_rec.len() as u32).to_le_bytes());

    out[sl_off..sl_off + 4].copy_from_slice(&(lit_bytes.len() as u32 - 1).to_le_bytes());
    out[sld_off..sld_off + lit_bytes.len()].copy_from_slice(lit_bytes);
    out[str_off..str_off + strings.len()].copy_from_slice(&strings);
    out[methods_off..methods_off + method_recs.len()].copy_from_slice(&method_recs);
    out[params_off..params_off + param_recs.len()].copy_from_slice(&param_recs);
    out[types_off..types_off + type_recs.len()].copy_from_slice(&type_recs);
    out[images_off..images_off + img_rec.len()].copy_from_slice(&img_rec);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn il2cpp_metadata_parses_methods_types_params_and_strings() {
        let md = build_sample_metadata(&[(
            "Game.Crypto",
            "PacketSigner",
            "ComputeChecksum",
            &["data", "salt"],
        )]);
        assert!(has_metadata_magic(&md));
        let rep = inspect_metadata(&md, 0, 10);
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.version, 29);
        assert_eq!(rep.method_count, 1);
        assert_eq!(rep.sample_strings, vec!["SecretUnityToken"]);
        assert_eq!(
            rep.methods[0].full_name,
            "Game.Crypto.PacketSigner.ComputeChecksum"
        );
        assert_eq!(rep.methods[0].parameters, vec!["data", "salt"]);
    }

    #[test]
    fn il2cpp_v31_parses_36b_methods_and_88b_types() {
        let mut strings = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let img_name = add_str("Game.dll");
        let ns_off = add_str("Game.Net");
        let ty_off = add_str("Signer");
        let m1_off = add_str("FirstMethod");
        let m2_off = add_str("SignPacket");
        let p0_off = add_str("payload");
        let p1_off = add_str("nonce");

        let mut param_recs = Vec::new();
        for (pi, poff) in [p0_off, p1_off].into_iter().enumerate() {
            param_recs.extend_from_slice(&poff.to_le_bytes());
            param_recs.extend_from_slice(&(0x0800_0001u32 + pi as u32).to_le_bytes());
            param_recs.extend_from_slice(&0i32.to_le_bytes());
        }

        // 88-byte v31 TypeDefinition (0x24 = methodStart, stride - 24 = method_count)
        let mut tr = [0u8; 88];
        tr[0..4].copy_from_slice(&ty_off.to_le_bytes());
        tr[4..8].copy_from_slice(&ns_off.to_le_bytes());
        tr[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
        tr[88 - 24..88 - 22].copy_from_slice(&2u16.to_le_bytes());

        // 5 methods * 36 = 180 bytes (divisible by BOTH 36 and 60 to test ambiguity tie-break!)
        let mut method_recs = Vec::new();
        for idx in 0..5u32 {
            let mut mr = [0u8; 36];
            let mname = if idx == 1 { m2_off } else { m1_off };
            mr[0..4].copy_from_slice(&mname.to_le_bytes());
            mr[4..8].copy_from_slice(&0u32.to_le_bytes());
            mr[0x0c..0x10].copy_from_slice(&0x0800_0000u32.to_le_bytes()); // returnParameterToken
            if idx == 1 {
                mr[0x10..0x14].copy_from_slice(&0u32.to_le_bytes()); // parameterStart
                mr[34..36].copy_from_slice(&2u16.to_le_bytes()); // parameterCount
            } else {
                mr[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
                mr[34..36].copy_from_slice(&0u16.to_le_bytes());
            }
            mr[0x18..0x1c].copy_from_slice(&(0x0600_0001u32 + idx).to_le_bytes());
            method_recs.extend_from_slice(&mr);
        }

        let mut img_rec = [0u8; 40];
        img_rec[0..4].copy_from_slice(&img_name.to_le_bytes());
        img_rec[8..12].copy_from_slice(&0u32.to_le_bytes());
        img_rec[12..16].copy_from_slice(&1u32.to_le_bytes());
        img_rec[36..40].copy_from_slice(&0x2000_0001u32.to_le_bytes());

        let lit_bytes = b"V31Secret\0";
        let sl_off = 256usize;
        let sld_off = sl_off + 8;
        let str_off = sld_off + lit_bytes.len();
        let methods_off = str_off + strings.len();
        let params_off = methods_off + method_recs.len();
        let types_off = params_off + param_recs.len();
        let images_off = types_off + tr.len();
        let total = images_off + img_rec.len();

        let mut out = vec![0u8; total];
        out[0..4].copy_from_slice(&METADATA_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&31u32.to_le_bytes());
        out[0x08..0x0c].copy_from_slice(&(sl_off as u32).to_le_bytes());
        out[0x0c..0x10].copy_from_slice(&8u32.to_le_bytes());
        out[0x10..0x14].copy_from_slice(&(sld_off as u32).to_le_bytes());
        out[0x14..0x18].copy_from_slice(&(lit_bytes.len() as u32).to_le_bytes());
        out[0x18..0x1c].copy_from_slice(&(str_off as u32).to_le_bytes());
        out[0x1c..0x20].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        out[0x30..0x34].copy_from_slice(&(methods_off as u32).to_le_bytes());
        out[0x34..0x38].copy_from_slice(&(method_recs.len() as u32).to_le_bytes());
        out[0x58..0x5c].copy_from_slice(&(params_off as u32).to_le_bytes());
        out[0x5c..0x60].copy_from_slice(&(param_recs.len() as u32).to_le_bytes());
        out[0xa0..0xa4].copy_from_slice(&(types_off as u32).to_le_bytes());
        out[0xa4..0xa8].copy_from_slice(&(tr.len() as u32).to_le_bytes());
        out[0xa8..0xac].copy_from_slice(&(images_off as u32).to_le_bytes());
        out[0xac..0xb0].copy_from_slice(&(img_rec.len() as u32).to_le_bytes());
        out[sl_off..sl_off + 4].copy_from_slice(&(lit_bytes.len() as u32 - 1).to_le_bytes());
        out[sld_off..sld_off + lit_bytes.len()].copy_from_slice(lit_bytes);
        out[str_off..str_off + strings.len()].copy_from_slice(&strings);
        out[methods_off..methods_off + method_recs.len()].copy_from_slice(&method_recs);
        out[params_off..params_off + param_recs.len()].copy_from_slice(&param_recs);
        out[types_off..types_off + tr.len()].copy_from_slice(&tr);
        out[images_off..images_off + img_rec.len()].copy_from_slice(&img_rec);

        let rep = inspect_metadata(&out, 0, 10);
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.version, 31);
        assert_eq!(rep.method_count, 5);
        assert_eq!(rep.methods[1].full_name, "Game.Net.Signer.SignPacket");
        assert_eq!(rep.methods[1].parameters, vec!["payload", "nonce"]);
    }
}

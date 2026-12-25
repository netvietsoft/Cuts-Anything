//! Unity IL2CPP `global-metadata.dat` (`0xFAB11BAF`) parser, native
//! `CodeRegistration` / `Il2CppCodeGenModule` method-pointer resolver, store
//! annotation applicator, and native C decompilation bridge.
//!
//! No untrusted binary is executed. Recovered C# types, methods, tokens, and
//! string literals are mapped statically onto native binary addresses and passed
//! to Cuts Anything's ARM64/x64/ARM32 C decompiler.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use wasmparser::{DataKind, ElementItems, ElementKind, Operator, Parser, Payload, TypeRef};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_func_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_table_slot: Option<u32>,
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Il2CppPropertyRecord {
    pub name: String,
    pub getter_method_offset: Option<u32>,
    pub setter_method_offset: Option<u32>,
    pub attrs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppFieldRecord {
    pub name: String,
    pub token: u32,
    pub type_index: i32,
    #[serde(default)]
    pub attrs: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub const_value: Option<String>,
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
    #[serde(default)]
    pub flags: u32,
    #[serde(default)]
    pub is_valuetype: bool,
    #[serde(default)]
    pub is_enum: bool,
    #[serde(default)]
    pub interface_type_indices: Vec<i32>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub properties: Vec<Il2CppPropertyRecord>,
}

#[derive(Debug, Clone)]
pub struct ParsedMetadata {
    pub version: u32,
    pub string_literals: Vec<String>,
    pub images: Vec<Il2CppImageInfo>,
    pub methods: Vec<MethodRecord>,
    pub types: Vec<Il2CppTypeRecord>,
    pub string_literal_va_map: BTreeMap<u64, String>,
    pub resolved_type_count: usize,
    pub resolved_field_offset_count: usize,
    pub metadata_registration_va: Option<u64>,
    pub metadata_usage_count: usize,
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
    pub param_type_indices: Vec<i32>,
    pub param_types: Vec<String>,
    pub return_type_index: i32,
    pub return_type: Option<String>,
    pub flags: u16,
    pub va: Option<u64>,
    pub wasm_func_index: Option<u32>,
    pub wasm_table_slot: Option<u32>,
}

impl MethodRecord {
    pub fn is_resolved(&self) -> bool {
        self.va.is_some() || self.wasm_func_index.is_some()
    }

    pub fn to_info(&self) -> Il2CppMethodInfo {
        Il2CppMethodInfo {
            index: self.index,
            image: self.image_name.clone(),
            namespace: self.namespace.clone(),
            declaring_type: self.declaring_type.clone(),
            name: self.name.clone(),
            full_name: self.display_name(),
            token: self.token,
            parameter_count: self.param_names.len() as u16,
            parameters: self.param_names.clone(),
            va: self.va.map(|v| format!("0x{v:x}")),
            wasm_func_index: self.wasm_func_index,
            wasm_table_slot: self.wasm_table_slot,
        }
    }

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppRecoverReport {
    pub status: &'static str,
    pub source_member: String,
    pub transform_applied: String,
    pub metadata_version: u32,
    pub byte_size: usize,
    pub image_count: usize,
    pub type_count: usize,
    pub method_count: usize,
    pub string_literal_count: usize,
    pub resolved_methods: usize,
    #[serde(default)]
    pub resolved_types: usize,
    #[serde(default)]
    pub resolved_field_offsets: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_registration_va: Option<String>,
    pub sample_types: Vec<String>,
    pub output_path: Option<String>,
}

fn str_pool_looks_printable(bytes: &[u8], str_off: usize, str_size: usize) -> bool {
    let end = str_off.saturating_add(str_size.min(1024)).min(bytes.len());
    if str_off >= end {
        return false;
    }
    let slice = &bytes[str_off..end];
    let mut checked = 0usize;
    let mut printable = 0usize;
    for &b in slice {
        if b == 0 {
            continue;
        }
        checked += 1;
        if (0x20..=0x7E).contains(&b) {
            printable += 1;
        }
        if checked >= 256 {
            break;
        }
    }
    checked >= 8 && printable * 100 >= checked * 60
}

/// Attempt to parse plain or obfuscated IL2CPP `global-metadata.dat` bytes.
/// Handles standard `0xFAB11BAF` plus commercial index-shifted `u32` word
/// obfuscation (`word_add_k_mod256`, `word_add_k_full`, `word_sub_k_mod256`),
/// 4-byte XOR magic, and stripped-header v29/v30/v31 layouts.
pub fn try_deobfuscate_metadata_bytes(raw: &[u8]) -> Result<(Vec<u8>, String, ParsedMetadata)> {
    ensure!(
        raw.len() <= MAX_METADATA_BYTES,
        "global-metadata.dat exceeds 256 MiB limit"
    );
    ensure!(raw.len() >= 184, "global-metadata.dat header truncated");
    if let Ok(parsed) = parse_metadata_raw(raw) {
        return Ok((raw.to_vec(), "plain".to_owned(), parsed));
    }

    if has_metadata_magic(raw) && raw.len() >= 256 {
        // Transform A/B/C: index-shifted 32-bit little-endian words starting at k = 2 (offset 8).
        for (label, mode) in [
            ("word_add_k_mod256", 0u8),
            ("word_add_k_full", 1u8),
            ("word_sub_k_mod256", 2u8),
        ] {
            let mut buf = raw.to_vec();
            let n_words = buf.len() / 4;
            for k in 2..n_words {
                let off = k * 4;
                let v = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
                let dec = match mode {
                    0 => v.wrapping_add((k & 0xFF) as u32),
                    1 => v.wrapping_add(k as u32),
                    _ => v.wrapping_sub((k & 0xFF) as u32),
                };
                buf[off..off + 4].copy_from_slice(&dec.to_le_bytes());
            }
            let ver = r_u32(&buf, 4).unwrap_or(0);
            if !(20..=39).contains(&ver) && !(100..=115).contains(&ver) {
                continue;
            }
            if ver < 38 {
                let str_off = r_u32(&buf, 0x18).unwrap_or(0) as usize;
                let str_sz = r_u32(&buf, 0x1c).unwrap_or(0) as usize;
                if !str_pool_looks_printable(&buf, str_off, str_sz) {
                    continue;
                }
            }
            if let Ok(parsed) = parse_metadata_raw(&buf) {
                return Ok((buf, label.to_owned(), parsed));
            }
        }
    }

    // Transform D: 4-byte repeating XOR derived from expected `0xFAB11BAF` magic.
    if raw.len() >= 256 {
        let exp_magic = METADATA_MAGIC.to_le_bytes();
        let key = [
            raw[0] ^ exp_magic[0],
            raw[1] ^ exp_magic[1],
            raw[2] ^ exp_magic[2],
            raw[3] ^ exp_magic[3],
        ];
        if key != [0, 0, 0, 0] {
            let ver = u32::from_le_bytes([
                raw[4] ^ key[0],
                raw[5] ^ key[1],
                raw[6] ^ key[2],
                raw[7] ^ key[3],
            ]);
            if (20..=39).contains(&ver) || (100..=115).contains(&ver) {
                let mut buf = raw.to_vec();
                for (i, b) in buf.iter_mut().enumerate() {
                    *b ^= key[i & 3];
                }
                let ok_str = if ver < 38 {
                    let so = r_u32(&buf, 0x18).unwrap_or(0) as usize;
                    let ss = r_u32(&buf, 0x1c).unwrap_or(0) as usize;
                    str_pool_looks_printable(&buf, so, ss)
                } else {
                    true
                };
                if ok_str && let Ok(parsed) = parse_metadata_raw(&buf) {
                    return Ok((buf, "xor_4byte_magic".to_owned(), parsed));
                }
            }
        }
    }

    // Transform E: stripped 8-byte (magic + version) header for v29/v30/v31.
    if !has_metadata_magic(raw) && raw.len() >= 256 {
        let first = r_u32(raw, 0).unwrap_or(0);
        if (0xF0..=0x200).contains(&first) {
            for ver in [30u32, 29, 31] {
                let mut buf = Vec::with_capacity(raw.len() + 8);
                buf.extend_from_slice(&METADATA_MAGIC.to_le_bytes());
                buf.extend_from_slice(&ver.to_le_bytes());
                buf.extend_from_slice(raw);
                if let Ok(parsed) = parse_metadata_raw(&buf) {
                    return Ok((buf, format!("prepend_header_v{ver}"), parsed));
                }
            }
        }
    }

    parse_metadata_raw(raw).map(|p| (raw.to_vec(), "plain".to_owned(), p))
}

pub fn parse_metadata(bytes: &[u8]) -> Result<ParsedMetadata> {
    if let Ok(p) = parse_metadata_raw(bytes) {
        return Ok(p);
    }
    try_deobfuscate_metadata_bytes(bytes).map(|(_, _, p)| p)
}

fn parse_metadata_raw(bytes: &[u8]) -> Result<ParsedMetadata> {
    ensure!(
        bytes.len() <= MAX_METADATA_BYTES,
        "global-metadata.dat exceeds 256 MiB limit"
    );
    ensure!(bytes.len() >= 184, "global-metadata.dat header truncated");
    let magic = r_u32(bytes, 0)?;
    ensure!(magic == METADATA_MAGIC, "invalid global-metadata.dat magic");
    let version = r_u32(bytes, 4)?;
    ensure!(
        (20..=39).contains(&version) || (100..=115).contains(&version),
        "unsupported IL2CPP metadata version {version}"
    );
    if version >= 38 {
        return parse_metadata_v38_plus(bytes, version);
    }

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
    let mut param_type_indices = Vec::with_capacity(param_count_total);
    for i in 0..param_count_total {
        let name_idx = r_u32(bytes, params_off + i * 12)?;
        param_names.push(read_pool_cstr(bytes, str_off, str_size, name_idx));
        param_type_indices.push(r_i32(bytes, params_off + i * 12 + 8).unwrap_or(-1));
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

    // Optional property table (`propertiesOffset` at 0x28, `propertiesSize` at 0x2c, 20B in v27+ / 16B in v24).
    let mut all_properties: Vec<Il2CppPropertyRecord> = Vec::new();
    let props_off = r_u32(bytes, 0x28).unwrap_or(0) as usize;
    let props_size = r_u32(bytes, 0x2c).unwrap_or(0) as usize;
    if props_off > 0
        && props_size > 0
        && props_off
            .checked_add(props_size)
            .is_some_and(|e| e <= bytes.len())
    {
        let p_stride = if props_size.is_multiple_of(20) {
            20usize
        } else if props_size.is_multiple_of(16) {
            16usize
        } else {
            0usize
        };
        if p_stride > 0 {
            let p_cnt = (props_size / p_stride).min(MAX_ITEMS);
            all_properties.reserve(p_cnt);
            for i in 0..p_cnt {
                let rec = props_off + i * p_stride;
                let ni = r_u32(bytes, rec).unwrap_or(0);
                let g = r_i32(bytes, rec + 4).unwrap_or(-1);
                let s = r_i32(bytes, rec + 8).unwrap_or(-1);
                let attrs = r_u32(bytes, rec + 12).unwrap_or(0);
                all_properties.push(Il2CppPropertyRecord {
                    name: read_pool_cstr(bytes, str_off, str_size, ni),
                    getter_method_offset: (g >= 0).then_some(g as u32),
                    setter_method_offset: (s >= 0).then_some(s as u32),
                    attrs,
                });
            }
        }
    }

    // Optional field default values (`fieldDefaultValues` at 0x40/0x44, `data` at 0x48/0x4c) for enum/const literals.
    let mut field_defaults: HashMap<usize, String> = HashMap::new();
    let fdv_off = r_u32(bytes, 0x40).unwrap_or(0) as usize;
    let fdv_size = r_u32(bytes, 0x44).unwrap_or(0) as usize;
    let fdv_data_off = r_u32(bytes, 0x48).unwrap_or(0) as usize;
    let fdv_data_size = r_u32(bytes, 0x4c).unwrap_or(0) as usize;
    if fdv_off > 0
        && fdv_size > 0
        && fdv_size.is_multiple_of(12)
        && fdv_off
            .checked_add(fdv_size)
            .is_some_and(|e| e <= bytes.len())
        && fdv_data_off
            .checked_add(fdv_data_size)
            .is_some_and(|e| e <= bytes.len())
    {
        for i in 0..(fdv_size / 12).min(MAX_ITEMS) {
            let rec = fdv_off + i * 12;
            let fi = r_i32(bytes, rec).unwrap_or(-1);
            let di = r_i32(bytes, rec + 8).unwrap_or(-1);
            if fi >= 0 && di >= 0 && (di as usize) + 4 <= fdv_data_size {
                let dpos = fdv_data_off + di as usize;
                let val_i32 = r_i32(bytes, dpos).unwrap_or(0);
                field_defaults.insert(fi as usize, val_i32.to_string());
            }
        }
    }

    // Optional interfaces table (`interfacesOffset` at 0x80, `interfacesSize` at 0x84, array of i32 typeIndex).
    let mut all_interfaces: Vec<i32> = Vec::new();
    let if_off = r_u32(bytes, 0x80).unwrap_or(0) as usize;
    let if_size = r_u32(bytes, 0x84).unwrap_or(0) as usize;
    if if_off > 0
        && if_size > 0
        && if_size.is_multiple_of(4)
        && if_off
            .checked_add(if_size)
            .is_some_and(|e| e <= bytes.len())
    {
        let cnt = (if_size / 4).min(MAX_ITEMS);
        all_interfaces.reserve(cnt);
        for i in 0..cnt {
            all_interfaces.push(r_i32(bytes, if_off + i * 4).unwrap_or(-1));
        }
    }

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
                attrs: 0,
                resolved_type: None,
                byte_offset: None,
                const_value: field_defaults.remove(&i),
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
        let (flags, is_valuetype, is_enum, iface_indices, type_props) = if type_stride >= 80 {
            let fl = r_u32(bytes, rec + 0x1c).unwrap_or(0);
            let bitfield = r_u32(bytes, rec + type_stride - 8).unwrap_or(0);
            let is_vt = (bitfield & 1) != 0;
            let is_en = (bitfield & 2) != 0;
            let if_start = r_u32(bytes, rec + 0x34).unwrap_or(u32::MAX);
            let if_cnt = r_u16(bytes, rec + type_stride - 12).unwrap_or(0);
            let mut ifs = Vec::new();
            if if_start != u32::MAX && if_cnt > 0 && if_cnt <= 128 {
                let s = if_start as usize;
                let e = s
                    .saturating_add(usize::from(if_cnt))
                    .min(all_interfaces.len());
                if s < e {
                    ifs.extend_from_slice(&all_interfaces[s..e]);
                }
            }
            let pr_start = r_u32(bytes, rec + 0x2c).unwrap_or(u32::MAX);
            let pr_cnt = r_u16(bytes, rec + type_stride - 22).unwrap_or(0);
            let mut prs = Vec::new();
            if pr_start != u32::MAX && pr_cnt > 0 && pr_cnt <= 512 {
                let s = pr_start as usize;
                let e = s
                    .saturating_add(usize::from(pr_cnt))
                    .min(all_properties.len());
                if s < e {
                    prs.extend_from_slice(&all_properties[s..e]);
                }
            }
            (fl, is_vt, is_en, ifs, prs)
        } else {
            (0, false, false, Vec::new(), Vec::new())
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
            flags,
            is_valuetype,
            is_enum,
            iface_indices,
            type_props,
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
        let return_type_index = if method_stride >= 28 {
            r_i32(bytes, rec + 8).unwrap_or(-1)
        } else {
            -1
        };
        let m_flags = if method_stride >= 24 {
            r_u16(bytes, rec + method_stride - 8).unwrap_or(0)
        } else {
            0
        };
        let (decl_type, ns, image_name) = if let Some((tn, ns, ..)) = types.get(decl_idx) {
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
        let mut mp_ty = Vec::with_capacity(usize::from(pcount));
        for pi in 0..usize::from(pcount) {
            let p_idx = (param_start as usize).saturating_add(pi);
            let pn = param_names
                .get(p_idx)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("p{pi}"));
            mp.push(pn);
            mp_ty.push(param_type_indices.get(p_idx).copied().unwrap_or(-1));
        }

        methods.push(MethodRecord {
            index: i,
            image_name,
            namespace: ns,
            declaring_type: decl_type,
            name,
            token,
            param_names: mp,
            param_type_indices: mp_ty,
            param_types: Vec::new(),
            return_type_index,
            return_type: None,
            flags: m_flags,
            va: None,
            wasm_func_index: None,
            wasm_table_slot: None,
        });
    }

    let type_records = types
        .into_iter()
        .enumerate()
        .map(
            |(
                index,
                (
                    name,
                    namespace,
                    method_start,
                    method_count,
                    parent_index,
                    fields,
                    flags,
                    is_valuetype,
                    is_enum,
                    interface_type_indices,
                    properties,
                ),
            )| {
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
                    flags,
                    is_valuetype,
                    is_enum,
                    interface_type_indices,
                    interfaces: Vec::new(),
                    properties,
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
        resolved_type_count: 0,
        resolved_field_offset_count: 0,
        metadata_registration_va: None,
        metadata_usage_count: 0,
    })
}

/// Unity 6000.3+ (IL2CPP metadata v38-v39) and Unity 6000.5+ (v100-v115, e.g. v107) parser.
/// Header entries switch from `(offset, size)` pairs to 12-byte `(offset, size, count)` triples,
/// and compact records use 16-bit type/generic indices where applicable (30B methods, 76B or 64B
/// types, 36B images, 10B params/fields, 4B stringLiteral offsets).
fn parse_metadata_v38_plus(bytes: &[u8], version: u32) -> Result<ParsedMetadata> {
    let min_hdr = if version >= 100 { 0x110 } else { 0x108 };
    ensure!(
        bytes.len() >= min_hdr,
        "IL2CPP v{version} global-metadata.dat header truncated"
    );

    let read_triple = |off: usize| -> Result<(usize, usize, usize)> {
        let t_off = r_u32(bytes, off)? as usize;
        let t_sz = r_u32(bytes, off + 4)? as usize;
        let t_cnt = r_u32(bytes, off + 8)? as usize;
        check_table_bounds(bytes, t_off, t_sz)?;
        Ok((t_off, t_sz, t_cnt))
    };

    let (sl_off, sl_sz, sl_cnt) = read_triple(0x08)?;
    let (sld_off, sld_sz, _sld_cnt) = read_triple(0x14)?;
    let (str_off, str_sz, _str_cnt) = read_triple(0x20)?;
    let (methods_off, methods_sz, methods_cnt) = read_triple(0x44)?;
    let (params_off, params_sz, params_cnt) = read_triple(0x80)?;
    let (fields_off, fields_sz, fields_cnt) = read_triple(0x8c)?;
    let (types_off, types_sz, types_cnt) = read_triple(0xec)?;
    // Unity 6000.5 (v107+) inserts an extra triple at 0xf8 before `images`, shifting images to 0x104.
    let images_hdr_off = if version >= 100 { 0x104 } else { 0xf8 };
    let (images_off, images_sz, images_cnt) = read_triple(images_hdr_off)?;

    // String literals: `sl_cnt` u32 offsets into `stringLiteralData`, giving `sl_cnt - 1` strings.
    let mut string_literals = Vec::new();
    if sl_cnt >= 2 && sl_sz >= sl_cnt * 4 {
        let lit_n = (sl_cnt - 1).min(MAX_ITEMS);
        string_literals.reserve(lit_n);
        for i in 0..lit_n {
            let start = r_u32(bytes, sl_off + i * 4)? as usize;
            let end = r_u32(bytes, sl_off + (i + 1) * 4)? as usize;
            if end >= start && end <= sld_sz && sld_off + end <= bytes.len() {
                string_literals.push(
                    String::from_utf8_lossy(&bytes[sld_off + start..sld_off + end]).into_owned(),
                );
            } else {
                string_literals.push(String::new());
            }
        }
    }

    // Parameters (10B packed in v39: nameIndex u32, token u32, typeIndex u16; or 12B fallback)
    let param_stride = if params_cnt > 0 && params_sz.is_multiple_of(params_cnt) {
        params_sz / params_cnt
    } else {
        10
    };
    let mut param_names = Vec::with_capacity(params_cnt.min(MAX_ITEMS));
    if param_stride >= 8 {
        for i in 0..params_cnt.min(MAX_ITEMS) {
            let rec = params_off + i * param_stride;
            if rec + 4 > bytes.len() {
                break;
            }
            let nidx = r_u32(bytes, rec)?;
            param_names.push(read_pool_cstr(bytes, str_off, str_sz, nidx));
        }
    }

    // Fields (10B packed in v39: nameIndex u32, typeIndex u16, token u32; or 12B fallback)
    let field_stride = if fields_cnt > 0 && fields_sz.is_multiple_of(fields_cnt) {
        fields_sz / fields_cnt
    } else {
        10
    };
    let mut all_fields: Vec<Il2CppFieldRecord> = Vec::with_capacity(fields_cnt.min(MAX_ITEMS));
    if field_stride >= 10 {
        for i in 0..fields_cnt.min(MAX_ITEMS) {
            let rec = fields_off + i * field_stride;
            if rec + field_stride > bytes.len() {
                break;
            }
            let nidx = r_u32(bytes, rec)?;
            let (ty_idx, tok) = if field_stride == 10 {
                (i32::from(r_u16(bytes, rec + 4)?), r_u32(bytes, rec + 6)?)
            } else {
                (r_u32(bytes, rec + 4)? as i32, r_u32(bytes, rec + 8)?)
            };
            all_fields.push(Il2CppFieldRecord {
                name: read_pool_cstr(bytes, str_off, str_sz, nidx),
                token: tok,
                type_index: ty_idx,
                attrs: 0,
                resolved_type: None,
                byte_offset: None,
                const_value: None,
            });
        }
    }

    // Images (36B in v39: nameIndex u32@0, assemblyIndex u32@4, typeStart u16@8, typeCount u16@10,
    // token u32@24; or 40B fallback with u32 typeStart@8, typeCount@12)
    let img_stride = if images_cnt > 0 && images_sz.is_multiple_of(images_cnt) {
        images_sz / images_cnt
    } else {
        36
    };
    let mut images = Vec::with_capacity(images_cnt.min(MAX_ITEMS));
    if img_stride >= 28 {
        for i in 0..images_cnt.min(MAX_ITEMS) {
            let rec = images_off + i * img_stride;
            if rec + img_stride > bytes.len() {
                break;
            }
            let name_idx = r_u32(bytes, rec)?;
            let name = read_pool_cstr(bytes, str_off, str_sz, name_idx);
            let (type_start, type_count, token) = if img_stride == 36 {
                (
                    u32::from(r_u16(bytes, rec + 8)?),
                    u32::from(r_u16(bytes, rec + 10)?),
                    r_u32(bytes, rec + 24)?,
                )
            } else {
                (
                    r_u32(bytes, rec + 8)?,
                    r_u32(bytes, rec + 12)?,
                    r_u32(bytes, rec + img_stride - 4)?,
                )
            };
            images.push(Il2CppImageInfo {
                index: i,
                name,
                type_start,
                type_count,
                token,
            });
        }
    }

    let mut type_to_image: Vec<String> = vec![String::new(); types_cnt.min(MAX_ITEMS)];
    for img in &images {
        let start = img.type_start as usize;
        let end = start
            .saturating_add(img.type_count as usize)
            .min(type_to_image.len());
        if start < end {
            for slot in &mut type_to_image[start..end] {
                *slot = img.name.clone();
            }
        }
    }

    // TypeDefinitions (76B packed in v39:
    // +0x00 nameIndex: u32, +0x04 namespaceIndex: u32, +0x0c parentIndex: u16,
    // +0x14 fieldStart: u32, +0x18 methodStart: u32, +0x34 methodCount: u16, +0x38 fieldCount: u16)
    let type_stride = if types_cnt > 0 && types_sz.is_multiple_of(types_cnt) {
        types_sz / types_cnt
    } else {
        76
    };
    let mut type_records = Vec::with_capacity(types_cnt.min(MAX_ITEMS));
    if type_stride >= 60 {
        for i in 0..types_cnt.min(MAX_ITEMS) {
            let rec = types_off + i * type_stride;
            if rec + type_stride > bytes.len() {
                break;
            }
            let name = read_pool_cstr(bytes, str_off, str_sz, r_u32(bytes, rec)?);
            let namespace = read_pool_cstr(bytes, str_off, str_sz, r_u32(bytes, rec + 4)?);
            let (parent_index, field_start, method_start, method_count, field_count) =
                if type_stride == 64 && version >= 100 {
                    // Unity 6000.5 (v107) compact 64B TypeDefinition:
                    // +0x0c parentIndex u16, +0x14 fieldStart u16, +0x16 methodStart u32,
                    // +0x28 methodCount u16, +0x2c fieldCount u16
                    let p_raw = r_u16(bytes, rec + 0x0c)?;
                    let parent = if p_raw == u16::MAX {
                        -1
                    } else {
                        i32::from(p_raw)
                    };
                    let f_raw = r_u16(bytes, rec + 0x14)?;
                    let fstart = if f_raw == u16::MAX {
                        u32::MAX
                    } else {
                        u32::from(f_raw)
                    };
                    let mstart = r_u32(bytes, rec + 0x16)?;
                    let mcnt = r_u16(bytes, rec + 0x28)?;
                    let fcnt = r_u16(bytes, rec + 0x2c)?;
                    (parent, fstart, mstart, mcnt, fcnt)
                } else if type_stride == 72 && version >= 100 {
                    // Unity 6000.5 (v106) 72B TypeDefinition (u32 type refs, u16 elementType):
                    // +0x10 parentIndex u32, +0x1a fieldStart u32, +0x1e methodStart u32,
                    // +0x32 methodCount u16, +0x36 fieldCount u16
                    let p_raw = r_u32(bytes, rec + 0x10)?;
                    let parent = if p_raw == u32::MAX { -1 } else { p_raw as i32 };
                    let fstart = r_u32(bytes, rec + 0x1a)?;
                    let mstart = r_u32(bytes, rec + 0x1e)?;
                    let mcnt = r_u16(bytes, rec + 0x32)?;
                    let fcnt = r_u16(bytes, rec + 0x36)?;
                    (parent, fstart, mstart, mcnt, fcnt)
                } else if type_stride == 76 {
                    let p_raw = r_u16(bytes, rec + 0x0c)?;
                    let parent = if p_raw == u16::MAX {
                        -1
                    } else {
                        i32::from(p_raw)
                    };
                    let fstart = r_u32(bytes, rec + 0x14)?;
                    let mstart = r_u32(bytes, rec + 0x18)?;
                    let mcnt = r_u16(bytes, rec + 0x34)?;
                    let fcnt = r_u16(bytes, rec + 0x38)?;
                    (parent, fstart, mstart, mcnt, fcnt)
                } else {
                    let parent = r_u32(bytes, rec + 0x14)? as i32;
                    let fstart = r_u32(bytes, rec + 0x20)?;
                    let mstart = r_u32(bytes, rec + 0x24)?;
                    let mcnt = r_u16(bytes, rec + type_stride - 24)?;
                    let fcnt = r_u16(bytes, rec + type_stride - 20)?;
                    (parent, fstart, mstart, mcnt, fcnt)
                };
            let mut fields = Vec::new();
            if field_start != u32::MAX && field_count > 0 {
                let fs = field_start as usize;
                let fe = fs
                    .saturating_add(usize::from(field_count))
                    .min(all_fields.len());
                if fs < fe {
                    fields.extend_from_slice(&all_fields[fs..fe]);
                }
            }
            let image_name = type_to_image
                .get(i)
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Assembly-CSharp.dll".to_owned());
            type_records.push(Il2CppTypeRecord {
                index: i,
                image_name,
                namespace,
                name,
                parent_index,
                fields,
                method_start,
                method_count,
                flags: 0,
                is_valuetype: false,
                is_enum: false,
                interface_type_indices: Vec::new(),
                interfaces: Vec::new(),
                properties: Vec::new(),
            });
        }
    }

    // Methods (dynamic compact strides in Unity 6000.3+ v38-v39 & 6000.5+ v100-v115:
    // 28B when types<=65535 & params<=65535; 30B when params>65535; 32B when returnType u32 & params>65535;
    // 34B/36B when declaringType is also u32. In every compact layout:
    // `+0x00 nameIndex: u32`, `stride - 12: token: u32`, `stride - 2: parameterCount: u16`.)
    let method_stride = if methods_cnt > 0 && methods_sz.is_multiple_of(methods_cnt) {
        methods_sz / methods_cnt
    } else {
        30
    };
    let mut methods = Vec::with_capacity(methods_cnt.min(MAX_ITEMS));
    if method_stride >= 28 {
        for i in 0..methods_cnt.min(MAX_ITEMS) {
            let rec = methods_off + i * method_stride;
            if rec + method_stride > bytes.len() {
                break;
            }
            let name = read_pool_cstr(bytes, str_off, str_sz, r_u32(bytes, rec)?);
            let token = r_u32(bytes, rec + method_stride - 12)?;
            let pcount = r_u16(bytes, rec + method_stride - 2)?;
            let (decl_idx, param_start) = match method_stride {
                28 => (
                    usize::from(r_u16(bytes, rec + 0x04)?),
                    u32::from(r_u16(bytes, rec + 0x0c)?),
                ),
                30 => (
                    usize::from(r_u16(bytes, rec + 0x04)?),
                    r_u32(bytes, rec + 0x0c)?,
                ),
                32 if types_cnt <= 65_535 => (
                    usize::from(r_u16(bytes, rec + 0x04)?),
                    r_u32(bytes, rec + 0x0e)?,
                ),
                _ => (
                    r_u32(bytes, rec + 0x04)? as usize,
                    r_u32(bytes, rec + 0x10)?,
                ),
            };
            let (ns, decl_type, image_name) = type_records
                .get(decl_idx)
                .map(|t| (t.namespace.clone(), t.name.clone(), t.image_name.clone()))
                .unwrap_or_else(|| (String::new(), format!("Type_{decl_idx}"), String::new()));

            let mut mp = Vec::with_capacity(usize::from(pcount));
            if param_start != u32::MAX {
                for pi in 0..usize::from(pcount) {
                    let pidx = (param_start as usize).saturating_add(pi);
                    let pn = param_names
                        .get(pidx)
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or_else(|| format!("p{pi}"));
                    mp.push(pn);
                }
            }
            methods.push(MethodRecord {
                index: i,
                image_name,
                namespace: ns,
                declaring_type: decl_type,
                name,
                token,
                param_names: mp,
                param_type_indices: Vec::new(),
                param_types: Vec::new(),
                return_type_index: -1,
                return_type: None,
                flags: 0,
                va: None,
                wasm_func_index: None,
                wasm_table_slot: None,
            });
        }
    }

    Ok(ParsedMetadata {
        version,
        string_literals,
        images,
        methods,
        types: type_records,
        string_literal_va_map: BTreeMap::new(),
        resolved_type_count: 0,
        resolved_field_offset_count: 0,
        metadata_registration_va: None,
        metadata_usage_count: 0,
    })
}

/// Returns `true` for standard .NET / Mono / Unity engine runtime assemblies so
/// callers can filter down to game-author assemblies (`Assembly-CSharp.dll`, etc.).
pub fn is_runtime_library_assembly(image_name: &str) -> bool {
    let lower = image_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "mscorlib.dll" | "netstandard.dll" | "system.dll" | "mono.security.dll"
    ) || lower.starts_with("system.")
        || lower.starts_with("mono.")
        || lower.starts_with("unityengine.")
        || lower.starts_with("unityengine.dll")
        || lower.starts_with("unity.")
        || lower.starts_with("unityeditor.")
        || lower.starts_with("microsoft.")
        || lower.starts_with("newtonsoft.")
}

/// Match an IL2CPP assembly name against a CLI/MCP filter:
/// - `"user"` or `"game"` keeps only non-runtime game-author assemblies.
/// - Any other value matches case-insensitively by full name, stem without `.dll`, or substring.
pub fn matches_assembly_filter(image_name: &str, filter: &str) -> bool {
    let f = filter.trim();
    if f.is_empty() || f.eq_ignore_ascii_case("all") {
        return true;
    }
    if f.eq_ignore_ascii_case("user") || f.eq_ignore_ascii_case("game") {
        return !is_runtime_library_assembly(image_name);
    }
    let stem = image_name
        .strip_suffix(".dll")
        .or_else(|| image_name.strip_suffix(".DLL"))
        .unwrap_or(image_name);
    image_name.eq_ignore_ascii_case(f)
        || stem.eq_ignore_ascii_case(f)
        || image_name
            .to_ascii_lowercase()
            .contains(&f.to_ascii_lowercase())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppScriptTypeEntry {
    pub image: String,
    pub namespace: String,
    pub name: String,
    pub full_name: String,
    pub fields: Vec<String>,
    pub methods: Vec<Il2CppMethodInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppScriptIndex {
    pub metadata_version: u32,
    pub assembly_filter: String,
    pub assemblies: Vec<String>,
    pub total_types: usize,
    pub total_methods: usize,
    pub resolved_methods: usize,
    pub types: Vec<Il2CppScriptTypeEntry>,
}

/// Group parsed/recovered IL2CPP types, fields, and methods per assembly (optionally
/// filtered by `"user"` or a specific DLL name such as `"Assembly-CSharp.dll"`).
pub fn build_assembly_script_index(
    meta: &ParsedMetadata,
    assembly_filter: Option<&str>,
) -> Il2CppScriptIndex {
    let filter_str = assembly_filter.unwrap_or("all");
    let mut methods_by_type: HashMap<(String, String, String), Vec<Il2CppMethodInfo>> =
        HashMap::new();
    let mut total_methods = 0usize;
    let mut resolved_methods = 0usize;
    let mut assembly_set: BTreeMap<String, ()> = BTreeMap::new();

    for m in &meta.methods {
        if !matches_assembly_filter(&m.image_name, filter_str) {
            continue;
        }
        assembly_set.insert(m.image_name.clone(), ());
        total_methods += 1;
        if m.is_resolved() {
            resolved_methods += 1;
        }
        methods_by_type
            .entry((
                m.image_name.clone(),
                m.namespace.clone(),
                m.declaring_type.clone(),
            ))
            .or_default()
            .push(m.to_info());
    }

    let mut types = Vec::new();
    for ty in &meta.types {
        if !matches_assembly_filter(&ty.image_name, filter_str) {
            continue;
        }
        if ty.name == "<Module>" || ty.name.starts_with('<') {
            continue;
        }
        assembly_set.insert(ty.image_name.clone(), ());
        let full_name = if ty.namespace.is_empty() {
            ty.name.clone()
        } else {
            format!("{}.{}", ty.namespace, ty.name)
        };
        let key = (ty.image_name.clone(), ty.namespace.clone(), ty.name.clone());
        let methods = methods_by_type.remove(&key).unwrap_or_default();
        let fields = ty
            .fields
            .iter()
            .map(|f| f.name.clone())
            .filter(|n| !n.is_empty())
            .collect();
        types.push(Il2CppScriptTypeEntry {
            image: ty.image_name.clone(),
            namespace: ty.namespace.clone(),
            name: ty.name.clone(),
            full_name,
            fields,
            methods,
        });
    }

    Il2CppScriptIndex {
        metadata_version: meta.version,
        assembly_filter: filter_str.to_owned(),
        assemblies: assembly_set.into_keys().collect(),
        total_types: types.len(),
        total_methods,
        resolved_methods,
        types,
    }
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
    let fc_20 = r_u16(bytes, rec + stride.saturating_sub(20)).unwrap_or(0);
    let fc_22 = r_u16(bytes, rec + stride.saturating_sub(22)).unwrap_or(0);
    let fc = if stride >= 80
        && (fs as usize).saturating_add(usize::from(fc_20)) <= total_fields as usize
        && fc_20 <= 4096
    {
        fc_20
    } else {
        fc_22
    };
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
    let parsed_res = crate::unity_webgl::extract_il2cpp_metadata_from_bytes(bytes)
        .and_then(|raw| parse_metadata(&raw));
    match parsed_res {
        Ok(parsed) => {
            let total = parsed.methods.len();
            let capped = limit.max(1).min(500);
            let end = offset.saturating_add(capped).min(total);
            let methods = if offset < end {
                parsed.methods[offset..end]
                    .iter()
                    .map(MethodRecord::to_info)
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

fn read_segment_bytes(image: &Image, address: u64, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(len);
    let mut off = 0usize;
    while off < len {
        let chunk = (len - off).min(crate::image::MAX_MAPPED_BYTE_READ);
        let mb = image
            .read_mapped_prefix(address.checked_add(off as u64)?, chunk)
            .ok()?;
        if mb.bytes.is_empty() {
            break;
        }
        out.extend_from_slice(&mb.bytes);
        if mb.bytes.len() < chunk {
            break;
        }
        off += chunk;
    }
    (!out.is_empty()).then_some(out)
}

fn resolve_loaded_word_opt(loader: Option<&crate::data_refs::Loader>, va: u64, raw: u64) -> u64 {
    if let Some(loader) = loader {
        let loaded = loader.loaded(va, raw);
        if loaded.relocation.is_some() {
            return loaded.value.unwrap_or(0);
        }
    }
    raw
}

fn read_ptr_at_va_relocated_opt(
    image: &Image,
    loader: Option<&crate::data_refs::Loader>,
    va: u64,
    ptr_size: usize,
) -> Option<u64> {
    let raw = read_ptr_at_va(image, va, ptr_size)?;
    Some(resolve_loaded_word_opt(loader, va, raw))
}

fn read_codegen_module_at(
    image: &Image,
    loader: &crate::data_refs::Loader,
    mod_va: u64,
    ptr_size: usize,
    is_arm32: bool,
) -> Option<(String, Vec<u64>)> {
    let mod_name_ptr = read_ptr_at_va_relocated_opt(image, Some(loader), mod_va, ptr_size)?;
    let mod_name = read_cstr_at_va(image, mod_name_ptr, 160)?;
    if !(mod_name.ends_with(".dll") || mod_name.ends_with(".exe") || mod_name.contains('.')) {
        return None;
    }
    let raw_cnt = read_ptr_at_va(image, mod_va + ptr_size as u64, ptr_size)?;
    let cnt = (raw_cnt as u32) as u64;
    let ptrs_va = read_ptr_at_va_relocated_opt(
        image,
        Some(loader),
        mod_va + (ptr_size * 2) as u64,
        ptr_size,
    )?;
    if !(1..=500_000).contains(&cnt) || ptrs_va == 0 {
        return None;
    }
    let first_fn = read_ptr_at_va_relocated_opt(image, Some(loader), ptrs_va, ptr_size)?;
    if first_fn != 0 && !is_exec_addr(image, first_fn) {
        return None;
    }
    let total_bytes = (cnt as usize).checked_mul(ptr_size)?;
    let raw_ptrs = read_segment_bytes(image, ptrs_va, total_bytes)?;
    let mut arr = Vec::with_capacity(cnt as usize);
    for idx in 0..(cnt as usize) {
        let start = idx * ptr_size;
        let raw_va = if let Some(slice) = raw_ptrs.get(start..start + ptr_size) {
            if ptr_size == 8 {
                u64::from_le_bytes(slice.try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(slice.try_into().unwrap()))
            }
        } else {
            0
        };
        let slot_va = ptrs_va.saturating_add((idx * ptr_size) as u64);
        let va = resolve_loaded_word_opt(Some(loader), slot_va, raw_va);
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

struct WasmLinearMemory<'a> {
    segments: Vec<(u32, &'a [u8])>,
    mem_limit: u32,
}

impl<'a> WasmLinearMemory<'a> {
    fn new(mut segments: Vec<(u32, &'a [u8])>, min_memory_bytes: u32) -> Self {
        segments.sort_by_key(|(base, _)| *base);
        let max_seg_end = segments
            .iter()
            .map(|(base, data)| base.saturating_add(u32::try_from(data.len()).unwrap_or(u32::MAX)))
            .max()
            .unwrap_or(0);
        // Round up to a 64 KiB WebAssembly page so trailing zero-initialized BSS
        // bytes omitted by wasm-ld stay readable as 0.
        let rounded_seg_end = max_seg_end.saturating_add(65_535) & !65_535;
        let mem_limit = min_memory_bytes.max(rounded_seg_end);
        Self {
            segments,
            mem_limit,
        }
    }

    fn read_byte(&self, addr: u32) -> Option<u8> {
        if addr >= self.mem_limit {
            return None;
        }
        let idx = self.segments.partition_point(|(base, _)| *base <= addr);
        if idx > 0 {
            let (base, data) = self.segments[idx - 1];
            let off = (addr - base) as usize;
            if let Some(&b) = data.get(off) {
                return Some(b);
            }
        }
        // Uncovered gaps inside linear memory are zero-initialized in WebAssembly.
        Some(0)
    }

    fn read_u32(&self, addr: u32) -> Option<u32> {
        let end = addr.checked_add(4)?;
        if end > self.mem_limit {
            return None;
        }
        let idx = self.segments.partition_point(|(base, _)| *base <= addr);
        if idx > 0 {
            let (base, data) = self.segments[idx - 1];
            let off = (addr - base) as usize;
            if let Some(bytes) = data.get(off..off + 4) {
                return Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
            }
        }
        Some(u32::from_le_bytes([
            self.read_byte(addr)?,
            self.read_byte(addr + 1)?,
            self.read_byte(addr + 2)?,
            self.read_byte(addr + 3)?,
        ]))
    }
}

fn eval_wasm_const_u32(expr: &wasmparser::ConstExpr<'_>, globals: &[u32]) -> Option<u32> {
    let mut reader = expr.get_operators_reader();
    let mut value = None;
    while let Ok(op) = reader.read() {
        match op {
            Operator::I32Const { value: v } => value = Some(v as u32),
            Operator::GlobalGet { global_index } => {
                value = Some(globals.get(global_index as usize).copied().unwrap_or(0));
            }
            Operator::End => break,
            _ => {}
        }
    }
    value
}

fn find_wasm_assembly_names(
    mem: &WasmLinearMemory<'_>,
    target_names: &HashSet<String>,
) -> HashMap<u32, String> {
    let mut name_addrs = HashMap::new();
    let mut suffix_targets = false;
    let mut other_targets = Vec::new();
    for name in target_names {
        if name.ends_with(".dll") || name.ends_with(".exe") {
            suffix_targets = true;
        } else {
            other_targets.push(name.as_str());
        }
    }

    for &(base, seg) in &mem.segments {
        if suffix_targets && seg.len() >= 5 {
            for i in 0..=seg.len() - 5 {
                let tail = &seg[i..i + 5];
                if tail != b".dll\0" && tail != b".exe\0" {
                    continue;
                }
                let end = i + 4;
                let min_start = end.saturating_sub(160);
                let mut start = i;
                while start > min_start {
                    let prev = seg[start - 1];
                    if prev == 0 || !prev.is_ascii_graphic() {
                        break;
                    }
                    start -= 1;
                }
                if let Ok(candidate) = std::str::from_utf8(&seg[start..end])
                    && target_names.contains(candidate)
                {
                    let addr = base.wrapping_add(start as u32);
                    name_addrs
                        .entry(addr)
                        .or_insert_with(|| candidate.to_owned());
                }
            }
        }

        for target in &other_targets {
            let mut needle = target.as_bytes().to_vec();
            needle.push(0);
            if needle.len() > seg.len() {
                continue;
            }
            let mut pos = 0usize;
            while pos + needle.len() <= seg.len() {
                if let Some(found) = seg[pos..]
                    .windows(needle.len())
                    .position(|w| w == needle.as_slice())
                {
                    let abs = base.wrapping_add((pos + found) as u32);
                    name_addrs
                        .entry(abs)
                        .or_insert_with(|| (*target).to_owned());
                    pos += found + 1;
                } else {
                    break;
                }
            }
        }
    }
    name_addrs
}

/// Recover IL2CPP C# method mappings (`wasm_table_slot` -> `wasm_func_index`) from a
/// Unity WebGL `.wasm` (raw, Gzip, or Brotli) paired with `global-metadata.dat`
/// (raw, compressed, or inside `UnityWebData1.0`).
pub fn recover_wasm_method_indices(
    wasm_bytes: &[u8],
    metadata_bytes: &[u8],
) -> Result<ParsedMetadata> {
    let raw_meta = crate::unity_webgl::extract_il2cpp_metadata_from_bytes(metadata_bytes)?;
    let mut meta = parse_metadata(&raw_meta)?;

    let (raw_wasm, _) = crate::unity_webgl::decompress_wasm_bytes_capped(
        wasm_bytes,
        (crate::wasm::MAX_MODULE_BYTES as usize) + 1,
    )?;
    ensure!(
        raw_wasm.starts_with(b"\0asm"),
        "input is not a WebAssembly module"
    );
    ensure!(
        raw_wasm.len() as u64 <= crate::wasm::MAX_MODULE_BYTES,
        "WebAssembly module exceeds the 256 MiB input limit"
    );

    let mut globals: Vec<u32> = Vec::new();
    let mut elem_table: HashMap<u32, u32> = HashMap::new();
    let mut data_segments: Vec<(u32, &[u8])> = Vec::new();
    let mut min_memory_bytes: u32 = 0;

    for payload in Parser::new(0).parse_all(&raw_wasm) {
        let payload = payload.context("parsing WebAssembly module for IL2CPP mapping")?;
        match payload {
            Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import?;
                    match import.ty {
                        TypeRef::Global(_) => {
                            // Emscripten/Unity WebGL imported globals such as `env.tableBase`
                            // default to base 0 for indirect table indexing.
                            globals.push(0);
                        }
                        TypeRef::Memory(mem_ty) => {
                            let bytes = u32::try_from(mem_ty.initial.saturating_mul(65_536))
                                .unwrap_or(u32::MAX);
                            min_memory_bytes = min_memory_bytes.max(bytes);
                        }
                        _ => {}
                    }
                }
            }
            Payload::MemorySection(section) => {
                for mem_ty in section {
                    let mem_ty = mem_ty?;
                    let bytes =
                        u32::try_from(mem_ty.initial.saturating_mul(65_536)).unwrap_or(u32::MAX);
                    min_memory_bytes = min_memory_bytes.max(bytes);
                }
            }
            Payload::GlobalSection(section) => {
                for global in section {
                    let global = global?;
                    let val = eval_wasm_const_u32(&global.init_expr, &globals).unwrap_or(0);
                    globals.push(val);
                }
            }
            Payload::ElementSection(section) => {
                for elem in section {
                    let elem = elem?;
                    if let ElementKind::Active {
                        table_index,
                        offset_expr,
                    } = elem.kind
                        && table_index.unwrap_or(0) == 0
                        && let Some(base) = eval_wasm_const_u32(&offset_expr, &globals)
                    {
                        match elem.items {
                            ElementItems::Functions(reader) => {
                                for (idx, func_idx) in reader.into_iter().enumerate() {
                                    let func_idx = func_idx?;
                                    elem_table.insert(base.wrapping_add(idx as u32), func_idx);
                                }
                            }
                            ElementItems::Expressions(_, reader) => {
                                for (idx, expr) in reader.into_iter().enumerate() {
                                    let expr = expr?;
                                    let mut ops = expr.get_operators_reader();
                                    while let Ok(op) = ops.read() {
                                        if let Operator::RefFunc { function_index } = op {
                                            elem_table.insert(
                                                base.wrapping_add(idx as u32),
                                                function_index,
                                            );
                                            break;
                                        }
                                        if matches!(op, Operator::End) {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Payload::DataSection(section) => {
                for data in section {
                    let data = data?;
                    if let DataKind::Active {
                        memory_index: 0,
                        offset_expr,
                    } = data.kind
                        && let Some(base) = eval_wasm_const_u32(&offset_expr, &globals)
                    {
                        data_segments.push((base, data.data));
                    }
                }
            }
            _ => {}
        }
    }

    if elem_table.is_empty() || data_segments.is_empty() {
        return Ok(meta);
    }

    let mem = WasmLinearMemory::new(data_segments, min_memory_bytes);
    let target_names: HashSet<String> = meta
        .images
        .iter()
        .map(|i| i.name.clone())
        .filter(|s| !s.is_empty())
        .collect();
    let name_addrs = find_wasm_assembly_names(&mem, &target_names);

    // Strategy 1: Scan 4-byte aligned wasm32 `Il2CppCodeGenModule` structs:
    // `{ name_ptr: u32, method_pointer_count: u32, method_pointers: u32 }`.
    // Read fields via `WasmLinearMemory::read_u32` so zero-initialized gaps split
    // by `wasm-ld` inside structs or method pointer arrays decode cleanly as 0.
    let mut best_modules: BTreeMap<String, (usize, u32, u32)> = BTreeMap::new();
    if !name_addrs.is_empty() {
        for &(base, seg) in &mem.segments {
            if seg.is_empty() {
                continue;
            }
            let start_addr = base & !3;
            let end_addr = base.saturating_add(u32::try_from(seg.len()).unwrap_or(0));
            let mut addr = start_addr;
            while addr < end_addr {
                let Some(name_ptr) = mem.read_u32(addr) else {
                    break;
                };
                if let Some(mod_name) = name_addrs.get(&name_ptr)
                    && let Some(count) = mem.read_u32(addr.wrapping_add(4))
                    && let Some(ptrs_addr) = mem.read_u32(addr.wrapping_add(8))
                {
                    if (1..=500_000).contains(&count)
                        && ptrs_addr != 0
                        && (ptrs_addr & 3) == 0
                        && let Some(last_off) = (count - 1).checked_mul(4)
                        && let Some(last_addr) = ptrs_addr.checked_add(last_off)
                        && mem.read_u32(ptrs_addr).is_some()
                        && mem.read_u32(last_addr).is_some()
                    {
                        let sample_head = count.min(32);
                        let mut valid_nonzero = 0usize;
                        let mut bad = false;
                        for idx in 0..sample_head {
                            let Some(slot) = mem.read_u32(ptrs_addr + idx * 4) else {
                                bad = true;
                                break;
                            };
                            if slot != 0 {
                                if elem_table.contains_key(&slot) {
                                    valid_nonzero += 1;
                                } else {
                                    bad = true;
                                    break;
                                }
                            }
                        }
                        if !bad && count > sample_head {
                            let step = ((count - sample_head) / 64).max(1);
                            let mut idx = sample_head;
                            while idx < count {
                                let Some(slot) = mem.read_u32(ptrs_addr + idx * 4) else {
                                    bad = true;
                                    break;
                                };
                                if slot != 0 {
                                    if elem_table.contains_key(&slot) {
                                        valid_nonzero += 1;
                                    } else {
                                        bad = true;
                                        break;
                                    }
                                }
                                idx = idx.saturating_add(step);
                            }
                        }
                        if !bad && valid_nonzero > 0 {
                            let replace = match best_modules.get(mod_name) {
                                None => true,
                                Some(&(prev_valid, prev_cnt, _)) => {
                                    (valid_nonzero, count) > (prev_valid, prev_cnt)
                                }
                            };
                            if replace {
                                best_modules
                                    .insert(mod_name.clone(), (valid_nonzero, count, ptrs_addr));
                            }
                        }
                    }
                }
                addr = match addr.checked_add(4) {
                    Some(next) => next,
                    None => break,
                };
            }
        }
    }

    if !best_modules.is_empty() {
        for m in &mut meta.methods {
            if let Some(&(_, count, ptrs_addr)) = best_modules.get(&m.image_name) {
                let rid = m.token & 0x00ff_ffff;
                if rid >= 1
                    && rid <= count
                    && let Some(slot) = mem.read_u32(ptrs_addr + (rid - 1) * 4)
                    && slot != 0
                    && let Some(&func_idx) = elem_table.get(&slot)
                {
                    m.wasm_table_slot = Some(slot);
                    m.wasm_func_index = Some(func_idx);
                }
            }
        }
        return Ok(meta);
    }

    // Strategy 2: Legacy flat `Il2CppCodeRegistration` array (`methodPointersCount == meta.methods.len()`).
    let target_cnt = u32::try_from(meta.methods.len()).unwrap_or(0);
    if target_cnt > 0 {
        'outer: for &(base, seg) in &mem.segments {
            if seg.len() < 8 {
                continue;
            }
            let align_rem = (base as usize) & 3;
            let mut off = if align_rem == 0 { 0 } else { 4 - align_rem };
            while off + 8 <= seg.len() {
                let cnt = u32::from_le_bytes([seg[off], seg[off + 1], seg[off + 2], seg[off + 3]]);
                if cnt == target_cnt {
                    let ptrs_addr = u32::from_le_bytes([
                        seg[off + 4],
                        seg[off + 5],
                        seg[off + 6],
                        seg[off + 7],
                    ]);
                    if ptrs_addr != 0
                        && (ptrs_addr & 3) == 0
                        && let Some(last_off) = (cnt - 1).checked_mul(4)
                        && let Some(last_addr) = ptrs_addr.checked_add(last_off)
                        && mem.read_u32(ptrs_addr).is_some()
                        && mem.read_u32(last_addr).is_some()
                    {
                        let mut valid_nonzero = 0usize;
                        let mut bad = false;
                        for idx in 0..cnt.min(64) {
                            let Some(slot) = mem.read_u32(ptrs_addr + idx * 4) else {
                                bad = true;
                                break;
                            };
                            if slot != 0 {
                                if elem_table.contains_key(&slot) {
                                    valid_nonzero += 1;
                                } else {
                                    bad = true;
                                    break;
                                }
                            }
                        }
                        if !bad && valid_nonzero > 0 {
                            for (idx, m) in meta.methods.iter_mut().enumerate() {
                                if let Some(slot) = mem.read_u32(ptrs_addr + (idx as u32) * 4)
                                    && slot != 0
                                    && let Some(&func_idx) = elem_table.get(&slot)
                                {
                                    m.wasm_table_slot = Some(slot);
                                    m.wasm_func_index = Some(func_idx);
                                }
                            }
                            break 'outer;
                        }
                    }
                }
                off += 4;
            }
        }
    }

    Ok(meta)
}

/// Recover method pointers and MetadataRegistration string literals from `libil2cpp.so` /
/// `GameAssembly.dll` / Fat Mach-O `UnityFramework`, or indirect function table mappings
/// from a Unity WebGL `.wasm` (raw, Gzip, or Brotli).
pub fn recover_method_addresses(
    binary_path: &Path,
    metadata_bytes: &[u8],
) -> Result<ParsedMetadata> {
    let raw_meta = crate::unity_webgl::extract_il2cpp_metadata_from_bytes(metadata_bytes)?;
    if matches!(
        crate::unity_webgl::probe_file(binary_path)?,
        Some((_, crate::unity_webgl::WebglInnerKind::Wasm))
    ) {
        let (wasm_bytes, _) = crate::unity_webgl::load_wasm_file_capped(
            binary_path,
            (crate::wasm::MAX_MODULE_BYTES as usize) + 1,
        )?;
        return recover_wasm_method_indices(&wasm_bytes, &raw_meta);
    }

    let mut meta = parse_metadata(&raw_meta)?;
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
    let loader = crate::data_refs::load_relocations(&image, &open_path);
    let ptr_size = match image.info.architecture.as_str() {
        "aarch64" | "x86_64" | "riscv64" => 8usize,
        _ => 4usize,
    };
    let is_arm32 = matches!(image.info.architecture.as_str(), "arm" | "arm32");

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
            let Some(data) = read_segment_bytes(&image, seg.address, scan_len) else {
                continue;
            };
            let mut off = 0usize;
            while off + ptr_size * 2 <= data.len() {
                let cnt = u64::from(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()));
                if cnt == expected_img_cnt {
                    let raw_arr_va = if ptr_size == 8 {
                        u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(
                            data[off + 4..off + 8].try_into().unwrap(),
                        ))
                    };
                    let arr_va = resolve_loaded_word_opt(
                        Some(&loader),
                        seg.address.saturating_add((off + ptr_size) as u64),
                        raw_arr_va,
                    );
                    if arr_va != 0
                        && let Some(first_mod_va) =
                            read_ptr_at_va_relocated_opt(&image, Some(&loader), arr_va, ptr_size)
                        && first_mod_va != 0
                        && read_codegen_module_at(&image, &loader, first_mod_va, ptr_size, is_arm32)
                            .is_some()
                    {
                        for mi in 0..cnt {
                            if let Some(mva) = read_ptr_at_va_relocated_opt(
                                &image,
                                Some(&loader),
                                arr_va + mi * ptr_size as u64,
                                ptr_size,
                            ) && let Some((mname, arr)) =
                                read_codegen_module_at(&image, &loader, mva, ptr_size, is_arm32)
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
            let Some(data) = read_segment_bytes(&image, seg.address, scan_len) else {
                continue;
            };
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
                let Some(data) = read_segment_bytes(&image, seg.address, scan_len) else {
                    continue;
                };
                let mut off = 0usize;
                while off + ptr_size * 3 <= data.len() {
                    let raw_ptr = if ptr_size == 8 {
                        u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()))
                    };
                    let ptr = resolve_loaded_word_opt(
                        Some(&loader),
                        seg.address.saturating_add(off as u64),
                        raw_ptr,
                    );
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
                        let raw_ptrs_va = if ptr_size == 8 {
                            u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap())
                        } else {
                            u64::from(u32::from_le_bytes(
                                data[off + 8..off + 12].try_into().unwrap(),
                            ))
                        };
                        let ptrs_va = resolve_loaded_word_opt(
                            Some(&loader),
                            seg.address.saturating_add((off + ptr_size * 2) as u64),
                            raw_ptrs_va,
                        );
                        if (1..=500_000).contains(&cnt)
                            && ptrs_va != 0
                            && let Some(first_fn) = read_ptr_at_va_relocated_opt(
                                &image,
                                Some(&loader),
                                ptrs_va,
                                ptr_size,
                            )
                            && (first_fn == 0 || is_exec_addr(&image, first_fn))
                        {
                            let mut arr = Vec::with_capacity(cnt as usize);
                            for idx in 0..cnt {
                                let va = read_ptr_at_va_relocated_opt(
                                    &image,
                                    Some(&loader),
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
            let Some(data) = read_segment_bytes(&image, seg.address, scan_len) else {
                continue;
            };
            let mut off = 0usize;
            while off + ptr_size * 2 <= data.len() {
                let cnt = u64::from(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()));
                if cnt == target_cnt {
                    let raw_ptrs_va = if ptr_size == 8 {
                        u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(
                            data[off + 4..off + 8].try_into().unwrap(),
                        ))
                    };
                    let ptrs_va = resolve_loaded_word_opt(
                        Some(&loader),
                        seg.address.saturating_add((off + ptr_size) as u64),
                        raw_ptrs_va,
                    );
                    if let Some(first_fn) =
                        read_ptr_at_va_relocated_opt(&image, Some(&loader), ptrs_va, ptr_size)
                        && (first_fn == 0 || is_exec_addr(&image, first_fn))
                    {
                        for (idx, m) in meta.methods.iter_mut().enumerate() {
                            let va = read_ptr_at_va_relocated_opt(
                                &image,
                                Some(&loader),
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
                if let Some(target_cstr_ptr) =
                    read_ptr_at_va_relocated_opt(&image, Some(&loader), lit_va, ptr_size)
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

    // Wave 6.1: Locate and decode `Il2CppMetadataRegistration` (`types`, `fieldOffsets`, `metadataUsages`).
    resolve_metadata_registration_with_loader(&image, Some(&loader), &mut meta);

    Ok(meta)
}

const MAX_IL2CPP_GENERIC_DEPTH: usize = 8;

fn is_mapped_non_exec(image: &Image, va: u64) -> bool {
    va != 0
        && image.info.segments.iter().any(|s| {
            !s.executable && va >= s.address && va < s.address.saturating_add(s.memory_size)
        })
}

fn decode_il2cpp_type_at(
    image: &Image,
    loader: Option<&crate::data_refs::Loader>,
    type_va: u64,
    ptr_size: usize,
    types: &[Il2CppTypeRecord],
    depth: usize,
) -> Option<String> {
    if depth > MAX_IL2CPP_GENERIC_DEPTH || !is_mapped_non_exec(image, type_va) {
        return None;
    }
    let raw = read_segment_bytes(image, type_va, ptr_size + 4)?;
    let raw_data = if ptr_size == 8 {
        u64::from_le_bytes(raw[0..8].try_into().ok()?)
    } else {
        u64::from(u32::from_le_bytes(raw[0..4].try_into().ok()?))
    };
    let bits = u32::from_le_bytes(raw[ptr_size..ptr_size + 4].try_into().ok()?);
    let type_enum = ((bits >> 16) & 0xFF) as u8;
    let byref = ((bits >> 29) & 1) != 0;
    let data = if matches!(type_enum, 0x0f | 0x14 | 0x15 | 0x1d) {
        resolve_loaded_word_opt(loader, type_va, raw_data)
    } else {
        raw_data
    };

    let base = match type_enum {
        0x01 => "void".to_owned(),
        0x02 => "bool".to_owned(),
        0x03 => "char".to_owned(),
        0x04 => "sbyte".to_owned(),
        0x05 => "byte".to_owned(),
        0x06 => "short".to_owned(),
        0x07 => "ushort".to_owned(),
        0x08 => "int".to_owned(),
        0x09 => "uint".to_owned(),
        0x0a => "long".to_owned(),
        0x0b => "ulong".to_owned(),
        0x0c => "float".to_owned(),
        0x0d => "double".to_owned(),
        0x0e => "string".to_owned(),
        0x0f => {
            let inner = decode_il2cpp_type_at(image, loader, data, ptr_size, types, depth + 1)
                .unwrap_or_else(|| "void".to_owned());
            format!("{inner}*")
        }
        0x11 | 0x12 => {
            let idx = (data as u32) as usize;
            if let Some(t) = types.get(idx) {
                t.name.clone()
            } else {
                "object".to_owned()
            }
        }
        0x13 => format!("T{}", data & 0xFFFF),
        0x14 => {
            let elem_ptr = read_ptr_at_va_relocated_opt(image, loader, data, ptr_size).unwrap_or(0);
            let inner = decode_il2cpp_type_at(image, loader, elem_ptr, ptr_size, types, depth + 1)
                .unwrap_or_else(|| "object".to_owned());
            format!("{inner}[]")
        }
        0x15 => {
            let g_type_ptr = read_ptr_at_va_relocated_opt(image, loader, data, ptr_size)?;
            let g_inst_ptr =
                read_ptr_at_va_relocated_opt(image, loader, data + ptr_size as u64, ptr_size)
                    .unwrap_or(0);
            let base_name =
                decode_il2cpp_type_at(image, loader, g_type_ptr, ptr_size, types, depth + 1)
                    .unwrap_or_else(|| "object".to_owned());
            let clean_base = base_name
                .split_once('`')
                .map(|(h, _)| h)
                .unwrap_or(base_name.as_str());
            if is_mapped_non_exec(image, g_inst_ptr) {
                let argc = read_ptr_at_va(image, g_inst_ptr, ptr_size).unwrap_or(0) as u32;
                let argv_ptr = read_ptr_at_va_relocated_opt(
                    image,
                    loader,
                    g_inst_ptr + ptr_size as u64,
                    ptr_size,
                )
                .unwrap_or(0);
                if (1..=16).contains(&argc) && is_mapped_non_exec(image, argv_ptr) {
                    let mut args = Vec::with_capacity(argc as usize);
                    for ai in 0..(argc as usize) {
                        let a_va = read_ptr_at_va_relocated_opt(
                            image,
                            loader,
                            argv_ptr + (ai * ptr_size) as u64,
                            ptr_size,
                        )
                        .unwrap_or(0);
                        args.push(
                            decode_il2cpp_type_at(image, loader, a_va, ptr_size, types, depth + 1)
                                .unwrap_or_else(|| "object".to_owned()),
                        );
                    }
                    format!("{clean_base}<{}>", args.join(", "))
                } else {
                    clean_base.to_owned()
                }
            } else {
                clean_base.to_owned()
            }
        }
        0x18 => "IntPtr".to_owned(),
        0x19 => "UIntPtr".to_owned(),
        0x1c => "object".to_owned(),
        0x1d => {
            let inner = decode_il2cpp_type_at(image, loader, data, ptr_size, types, depth + 1)
                .unwrap_or_else(|| "object".to_owned());
            format!("{inner}[]")
        }
        0x1e => format!("M{}", data & 0xFFFF),
        _ => return None,
    };

    if byref && !base.starts_with("ref ") && base != "void" {
        Some(format!("ref {base}"))
    } else {
        Some(base)
    }
}

/// Locate `Il2CppMetadataRegistration` inside `.data.rel.ro` / `.data` / `.rdata`
/// using structural invariants (`fieldOffsetsCount == types.len()`,
/// `typeDefinitionsSizesCount == types.len()`, `types` pointer array valid).
pub fn resolve_metadata_registration(image: &Image, meta: &mut ParsedMetadata) {
    resolve_metadata_registration_with_loader(image, None, meta);
}

fn resolve_metadata_registration_with_loader(
    image: &Image,
    loader: Option<&crate::data_refs::Loader>,
    meta: &mut ParsedMetadata,
) {
    let type_cnt = meta.types.len();
    if type_cnt == 0 || type_cnt > MAX_ITEMS {
        return;
    }
    let ptr_size = match image.info.architecture.as_str() {
        "aarch64" | "x86_64" | "riscv64" => 8usize,
        _ => 4usize,
    };
    let read_u32_at = |buf: &[u8], off: usize| -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    };
    let read_ptr_at = |buf: &[u8], off: usize| -> u64 {
        if ptr_size == 8 {
            u64::from_le_bytes(buf[off..off + 8].try_into().unwrap_or([0; 8]))
        } else {
            u64::from(read_u32_at(buf, off))
        }
    };

    let pair = ptr_size * 2;
    let reg_size = pair * 8;
    let mut found: Option<(u64, u32, u64, u64, u64, usize)> = None;

    for seg in &image.info.segments {
        if seg.executable || seg.file_size < reg_size as u64 {
            continue;
        }
        let scan_len = (seg.file_size as usize).min(128 * 1024 * 1024);
        let Some(data) = read_segment_bytes(image, seg.address, scan_len) else {
            continue;
        };
        let mut off = 0usize;
        while off + reg_size <= data.len() {
            let fo_cnt = read_u32_at(&data, off + pair * 5) as usize;
            let tds_cnt = read_u32_at(&data, off + pair * 6) as usize;
            if fo_cnt == type_cnt && tds_cnt == type_cnt {
                let types_cnt = read_u32_at(&data, off + pair * 3) as usize;
                let types_off = off + pair * 3 + ptr_size;
                let fo_off = off + pair * 5 + ptr_size;
                let tds_off = off + pair * 6 + ptr_size;
                let types_va = resolve_loaded_word_opt(
                    loader,
                    seg.address.saturating_add(types_off as u64),
                    read_ptr_at(&data, types_off),
                );
                let fo_va = resolve_loaded_word_opt(
                    loader,
                    seg.address.saturating_add(fo_off as u64),
                    read_ptr_at(&data, fo_off),
                );
                let tds_va = resolve_loaded_word_opt(
                    loader,
                    seg.address.saturating_add(tds_off as u64),
                    read_ptr_at(&data, tds_off),
                );
                let usages_cnt = read_ptr_at(&data, off + pair * 7) as usize;
                if types_cnt >= 1
                    && types_cnt <= MAX_ITEMS
                    && is_mapped_non_exec(image, types_va)
                    && is_mapped_non_exec(image, fo_va)
                    && is_mapped_non_exec(image, tds_va)
                {
                    found = Some((
                        seg.address + off as u64,
                        types_cnt as u32,
                        types_va,
                        fo_va,
                        tds_va,
                        usages_cnt.min(MAX_ITEMS),
                    ));
                    break;
                }
            }
            off += ptr_size;
        }
        if found.is_some() {
            break;
        }
    }

    let Some((reg_va, types_cnt, types_va, fo_va, _tds_va, usages_cnt)) = found else {
        return;
    };
    meta.metadata_registration_va = Some(reg_va);
    meta.metadata_usage_count = usages_cnt;

    let mut resolved_types: Vec<Option<String>> = vec![None; types_cnt as usize];
    if let Some(raw_type_ptrs) =
        read_segment_bytes(image, types_va, (types_cnt as usize) * ptr_size)
    {
        let mut ok_cnt = 0usize;
        for idx in 0..(types_cnt as usize) {
            let start = idx * ptr_size;
            let Some(slice) = raw_type_ptrs.get(start..start + ptr_size) else {
                break;
            };
            let raw_t_va = if ptr_size == 8 {
                u64::from_le_bytes(slice.try_into().unwrap_or([0; 8]))
            } else {
                u64::from(u32::from_le_bytes(slice.try_into().unwrap_or([0; 4])))
            };
            let t_va = resolve_loaded_word_opt(
                loader,
                types_va.saturating_add((idx * ptr_size) as u64),
                raw_t_va,
            );
            if let Some(name) = decode_il2cpp_type_at(image, loader, t_va, ptr_size, &meta.types, 0)
            {
                resolved_types[idx] = Some(name);
                ok_cnt += 1;
            }
        }
        meta.resolved_type_count = ok_cnt;
    }

    let mut resolved_fo = 0usize;
    if let Some(raw_fo_ptrs) = read_segment_bytes(image, fo_va, type_cnt * ptr_size) {
        for (ti, ty) in meta.types.iter_mut().enumerate() {
            if !ty.fields.is_empty() {
                let start = ti * ptr_size;
                if let Some(slice) = raw_fo_ptrs.get(start..start + ptr_size) {
                    let raw_arr_va = if ptr_size == 8 {
                        u64::from_le_bytes(slice.try_into().unwrap_or([0; 8]))
                    } else {
                        u64::from(u32::from_le_bytes(slice.try_into().unwrap_or([0; 4])))
                    };
                    let arr_va = resolve_loaded_word_opt(
                        loader,
                        fo_va.saturating_add((ti * ptr_size) as u64),
                        raw_arr_va,
                    );
                    let n_bytes = ty.fields.len().saturating_mul(4);
                    if is_mapped_non_exec(image, arr_va)
                        && let Some(off_bytes) = read_segment_bytes(image, arr_va, n_bytes)
                    {
                        for (fi, fld) in ty.fields.iter_mut().enumerate() {
                            let o = fi * 4;
                            if let Some(ob) = off_bytes.get(o..o + 4) {
                                let raw_off = u32::from_le_bytes([ob[0], ob[1], ob[2], ob[3]]);
                                let adj = if ty.is_valuetype && raw_off >= (ptr_size as u32) * 2 {
                                    raw_off - (ptr_size as u32) * 2
                                } else {
                                    raw_off
                                };
                                fld.byte_offset = Some(adj);
                                resolved_fo += 1;
                            }
                        }
                    }
                }
            }
            for fld in &mut ty.fields {
                if fld.type_index >= 0
                    && let Some(Some(tn)) = resolved_types.get(fld.type_index as usize)
                {
                    fld.resolved_type = Some(tn.clone());
                }
            }
            ty.interfaces = ty
                .interface_type_indices
                .iter()
                .filter_map(|&idx| {
                    if idx >= 0 {
                        resolved_types.get(idx as usize).and_then(|o| o.clone())
                    } else {
                        None
                    }
                })
                .collect();
        }
    }
    meta.resolved_field_offset_count = resolved_fo;

    for m in &mut meta.methods {
        if m.return_type_index >= 0
            && let Some(Some(rt)) = resolved_types.get(m.return_type_index as usize)
        {
            m.return_type = Some(rt.clone());
        }
        m.param_types = m
            .param_type_indices
            .iter()
            .map(|&pi| {
                if pi >= 0 {
                    resolved_types
                        .get(pi as usize)
                        .and_then(|o| o.clone())
                        .unwrap_or_else(|| "object".to_owned())
                } else {
                    "object".to_owned()
                }
            })
            .collect();
    }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmCalleeInfo {
    pub func_index: u32,
    pub symbol: String,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct LiftedWasmFunction {
    pub c_pseudocode: String,
    pub raw_symbolized: String,
    pub callees: Vec<WasmCalleeInfo>,
}

/// Collect imported function names (`func_index -> "module.name"`) from a WASM binary.
pub fn extract_wasm_import_func_names(wasm_bytes: &[u8]) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let mut func_idx = 0u32;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let Ok(payload) = payload else {
            break;
        };
        if let Payload::ImportSection(section) = payload {
            for import in section.into_imports() {
                let Ok(import) = import else {
                    break;
                };
                if matches!(import.ty, TypeRef::Func(_) | TypeRef::FuncExact(_)) {
                    let sym = if import.module.is_empty() {
                        import.name.to_owned()
                    } else {
                        format!("{}.{}", import.module, import.name)
                    };
                    map.insert(func_idx, sym);
                    func_idx = func_idx.saturating_add(1);
                }
            }
            break;
        }
    }
    map
}

/// Build `wasm_func_index -> preferred C# symbol` lookup table from recovered metadata,
/// prioritizing game-author assemblies over merged runtime thunks.
pub fn build_wasm_symbol_map(meta: &ParsedMetadata) -> HashMap<u32, String> {
    let mut symbols: HashMap<u32, (bool, String)> = HashMap::new();
    for m in &meta.methods {
        let Some(fidx) = m.wasm_func_index else {
            continue;
        };
        let is_user = !is_runtime_library_assembly(&m.image_name) && !m.name.starts_with('<');
        let sym = m.c_symbol_name();
        match symbols.get(&fidx) {
            None => {
                symbols.insert(fidx, (is_user, sym));
            }
            Some((prev_user, _)) if is_user && !*prev_user => {
                symbols.insert(fidx, (true, sym));
            }
            _ => {}
        }
    }
    symbols.into_iter().map(|(k, (_, v))| (k, v)).collect()
}

fn format_wasm_const_expr(inner: &str) -> String {
    if let Some(hex) = inner
        .strip_prefix("u32(0x")
        .and_then(|s| s.strip_suffix(')'))
        && let Ok(v) = u32::from_str_radix(hex, 16)
    {
        let signed = v as i32;
        if (-1024..=1024).contains(&signed) {
            return signed.to_string();
        }
        return format!("0x{v:x}");
    }
    if let Some(hex) = inner
        .strip_prefix("u64(0x")
        .and_then(|s| s.strip_suffix(')'))
        && let Ok(v) = u64::from_str_radix(hex, 16)
    {
        if v <= 1024 {
            return v.to_string();
        }
        return format!("0x{v:x}ULL");
    }
    if let Some(hex) = inner
        .strip_prefix("f32_bits(0x")
        .and_then(|s| s.strip_suffix(')'))
        && let Ok(bits) = u32::from_str_radix(hex, 16)
    {
        let f = f32::from_bits(bits);
        if f.is_finite() {
            return format!("{f}f");
        }
    }
    if let Some(hex) = inner
        .strip_prefix("f64_bits(0x")
        .and_then(|s| s.strip_suffix(')'))
        && let Ok(bits) = u64::from_str_radix(hex, 16)
    {
        let f = f64::from_bits(bits);
        if f.is_finite() {
            return format!("{f}");
        }
    }
    inner.to_owned()
}

fn format_local_name(idx: usize, param_names: &[String], has_this: bool) -> String {
    if has_this {
        if idx == 0 {
            return "this".to_owned();
        }
        if let Some(p) = param_names.get(idx - 1)
            && !p.is_empty()
        {
            return p.clone();
        }
    } else if let Some(p) = param_names.get(idx)
        && !p.is_empty()
    {
        return p.clone();
    }
    format!("v{idx}")
}

fn parse_u64_hex_arg(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("u64(0x")
        .and_then(|x| x.strip_suffix(')'))
        .or_else(|| trimmed.strip_prefix("0x"))?;
    u64::from_str_radix(hex, 16).ok()
}

fn format_mem_access(op_name: &str, base: &str, off: u64) -> String {
    let cty = match op_name {
        "i32_load" | "i32_store" => "i32",
        "i64_load" | "i64_store" => "i64",
        "f32_load" | "f32_store" => "f32",
        "f64_load" | "f64_store" => "f64",
        "i32_load8_s" | "i64_load8_s" => "i8",
        "i32_load8_u" | "i64_load8_u" | "i32_store8" | "i64_store8" => "u8",
        "i32_load16_s" | "i64_load16_s" => "i16",
        "i32_load16_u" | "i64_load16_u" | "i32_store16" | "i64_store16" => "u16",
        "i64_load32_s" => "i32",
        "i64_load32_u" | "i64_store32" => "u32",
        _ => op_name,
    };
    if off == 0 {
        format!("*({cty}*)({base})")
    } else {
        format!("*({cty}*)({base} + 0x{off:x})")
    }
}

fn format_binary_op(op: &str, lhs: &str, rhs: &str) -> String {
    let infix = match op {
        "i32_add" | "i64_add" | "f32_add" | "f64_add" => Some("+"),
        "i32_sub" | "i64_sub" | "f32_sub" | "f64_sub" => Some("-"),
        "i32_mul" | "i64_mul" | "f32_mul" | "f64_mul" => Some("*"),
        "i32_div_s" | "i32_div_u" | "i64_div_s" | "i64_div_u" | "f32_div" | "f64_div" => Some("/"),
        "i32_rem_s" | "i32_rem_u" | "i64_rem_s" | "i64_rem_u" => Some("%"),
        "i32_and" | "i64_and" => Some("&"),
        "i32_or" | "i64_or" => Some("|"),
        "i32_xor" | "i64_xor" => Some("^"),
        "i32_shl" | "i64_shl" => Some("<<"),
        "i32_shr_s" | "i32_shr_u" | "i64_shr_s" | "i64_shr_u" => Some(">>"),
        "i32_eq" | "i64_eq" | "f32_eq" | "f64_eq" => Some("=="),
        "i32_ne" | "i64_ne" | "f32_ne" | "f64_ne" => Some("!="),
        "i32_lt_s" | "i32_lt_u" | "i64_lt_s" | "i64_lt_u" | "f32_lt" | "f64_lt" => Some("<"),
        "i32_le_s" | "i32_le_u" | "i64_le_s" | "i64_le_u" | "f32_le" | "f64_le" => Some("<="),
        "i32_gt_s" | "i32_gt_u" | "i64_gt_s" | "i64_gt_u" | "f32_gt" | "f64_gt" => Some(">"),
        "i32_ge_s" | "i32_ge_u" | "i64_ge_s" | "i64_ge_u" | "f32_ge" | "f64_ge" => Some(">="),
        _ => None,
    };
    if let Some(sym) = infix {
        format!("({lhs} {sym} {rhs})")
    } else {
        format!("{op}({lhs}, {rhs})")
    }
}

/// Lift validated stack-based `WasmPseudocodeLine` stream into compact, C/JS-like
/// pseudocode with IL2CPP C# callee symbol resolution and named parameters.
pub fn lift_wasm_to_c_pseudocode(
    lines: &[crate::wasm::WasmPseudocodeLine],
    func_symbols: &HashMap<u32, String>,
    wasm_imports: &HashMap<u32, String>,
    method_info: Option<&MethodRecord>,
    param_count: usize,
) -> LiftedWasmFunction {
    let param_names: Vec<String> = method_info
        .map(|m| m.param_names.clone())
        .unwrap_or_default();
    // In IL2CPP WASM, instance methods take `this` as local[0], followed by C# params + trailing `MethodInfo*`.
    let has_this = method_info.is_some_and(|m| param_count > m.param_names.len());

    let mut callees_map: BTreeMap<u32, WasmCalleeInfo> = BTreeMap::new();
    let mut raw_symbolized = String::new();
    let mut c_out = String::new();
    let mut stack: Vec<String> = Vec::new();
    let mut tmp_id = 0usize;

    let mut resolve_callee = |fidx: u32| -> String {
        if let Some(sym) = func_symbols.get(&fidx) {
            callees_map.entry(fidx).or_insert_with(|| WasmCalleeInfo {
                func_index: fidx,
                symbol: sym.clone(),
                kind: "il2cpp".to_owned(),
            });
            sym.clone()
        } else if let Some(imp) = wasm_imports.get(&fidx) {
            callees_map.entry(fidx).or_insert_with(|| WasmCalleeInfo {
                func_index: fidx,
                symbol: imp.clone(),
                kind: "import".to_owned(),
            });
            imp.clone()
        } else {
            let sym = format!("f_{fidx}");
            callees_map.entry(fidx).or_insert_with(|| WasmCalleeInfo {
                func_index: fidx,
                symbol: sym.clone(),
                kind: "internal".to_owned(),
            });
            sym
        }
    };

    let pop_or =
        |stk: &mut Vec<String>| -> String { stk.pop().unwrap_or_else(|| "pop()".to_owned()) };

    for line in lines {
        let indent = "  ".repeat(line.indent);
        let text = line.text.trim();

        // Build symbolized raw stack-machine line (`call(f_12345, ...)` -> `call(Sym /* f_12345 */, ...)`).
        if let Some(rest) = text.strip_prefix("call(f_")
            && let Some((num_s, tail)) = rest.split_once(',')
            && let Ok(fidx) = num_s.trim().parse::<u32>()
        {
            let sym = resolve_callee(fidx);
            if sym == format!("f_{fidx}") {
                raw_symbolized.push_str(&format!("{indent}{text}\n"));
            } else {
                raw_symbolized.push_str(&format!("{indent}call({sym} /* f_{fidx} */,{tail}\n"));
            }
        } else {
            raw_symbolized.push_str(&format!("{indent}{text}\n"));
        }

        // Lift into C-like expressions/statements:
        if let Some(inner) = text
            .strip_prefix("push(")
            .and_then(|s| s.strip_suffix(");"))
        {
            let expr = if let Some(lidx_s) = inner
                .strip_prefix("local[")
                .and_then(|s| s.strip_suffix(']'))
                && let Ok(lidx) = lidx_s.parse::<usize>()
            {
                format_local_name(lidx, &param_names, has_this)
            } else if let Some(gidx_s) = inner
                .strip_prefix("global[")
                .and_then(|s| s.strip_suffix(']'))
                && let Ok(gidx) = gidx_s.parse::<usize>()
            {
                format!("g{gidx}")
            } else {
                format_wasm_const_expr(inner)
            };
            stack.push(expr);
            continue;
        }

        if let Some(rest) = text.strip_prefix("local[")
            && let Some((idx_s, rhs)) = rest.split_once("] = ")
            && let Ok(lidx) = idx_s.parse::<usize>()
        {
            let lname = format_local_name(lidx, &param_names, has_this);
            if rhs == "pop();" {
                let val = pop_or(&mut stack);
                c_out.push_str(&format!("{indent}{lname} = {val};\n"));
                continue;
            }
            if rhs == "top(0);" {
                let val = stack.last().cloned().unwrap_or_else(|| "top0".to_owned());
                c_out.push_str(&format!("{indent}{lname} = {val};\n"));
                continue;
            }
        }

        if let Some(rest) = text.strip_prefix("global[")
            && let Some((idx_s, rhs)) = rest.split_once("] = ")
            && let Ok(gidx) = idx_s.parse::<usize>()
            && rhs == "pop();"
        {
            let val = pop_or(&mut stack);
            c_out.push_str(&format!("{indent}g{gidx} = {val};\n"));
            continue;
        }

        if text == "pop();" || text == "drop();" {
            if let Some(expr) = stack.pop()
                && expr.contains('(')
            {
                c_out.push_str(&format!("{indent}{expr};\n"));
            }
            continue;
        }

        if let Some(inner) = text
            .strip_prefix("replace(1, ")
            .and_then(|s| s.strip_suffix(");"))
        {
            let arg = pop_or(&mut stack);
            if let Some((op_name, args_part)) = inner.split_once('(')
                && let Some(args_inner) = args_part.strip_suffix(')')
            {
                if op_name.contains("load") {
                    let parts: Vec<&str> = args_inner.split(',').collect();
                    let off = parts.get(2).and_then(|s| parse_u64_hex_arg(s)).unwrap_or(0);
                    stack.push(format_mem_access(op_name, &arg, off));
                    continue;
                }
                let expr = match op_name {
                    "i32_eqz" | "i64_eqz" => format!("({arg} == 0)"),
                    "f32_neg" | "f64_neg" => format!("(-{arg})"),
                    _ => format!("{op_name}({arg})"),
                };
                stack.push(expr);
                continue;
            }
            stack.push(format!("{inner} /* {arg} */"));
            continue;
        }

        if let Some(inner) = text
            .strip_prefix("replace(2, ")
            .and_then(|s| s.strip_suffix(");"))
        {
            let rhs = pop_or(&mut stack);
            let lhs = pop_or(&mut stack);
            if let Some((op_name, _)) = inner.split_once('(') {
                stack.push(format_binary_op(op_name, &lhs, &rhs));
                continue;
            }
            stack.push(format!("{inner} /* {lhs}, {rhs} */"));
            continue;
        }

        if let Some(inner) = text
            .strip_prefix("replace(3, ")
            .and_then(|s| s.strip_suffix(");"))
            && inner.starts_with("select(")
        {
            let cond = pop_or(&mut stack);
            let v_false = pop_or(&mut stack);
            let v_true = pop_or(&mut stack);
            stack.push(format!("({cond} ? {v_true} : {v_false})"));
            continue;
        }

        // Memory stores: `i32_store(memory[0], top(1), u64(0x...), top(0)); pop_n(2);`
        if let Some(store_stmt) = text.strip_suffix("); pop_n(2);")
            && let Some((op_name, args_part)) = store_stmt.split_once('(')
            && op_name.contains("store")
        {
            let val = pop_or(&mut stack);
            let base = pop_or(&mut stack);
            let parts: Vec<&str> = args_part.split(',').collect();
            let off = parts.get(2).and_then(|s| parse_u64_hex_arg(s)).unwrap_or(0);
            let target = format_mem_access(op_name, &base, off);
            c_out.push_str(&format!("{indent}{target} = {val};\n"));
            continue;
        }

        // Direct calls: `call(f_12345, argc, retc);`
        if let Some(inner) = text
            .strip_prefix("call(f_")
            .and_then(|s| s.strip_suffix(");"))
        {
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            if parts.len() == 3
                && let (Ok(fidx), Ok(argc), Ok(retc)) = (
                    parts[0].parse::<u32>(),
                    parts[1].parse::<usize>(),
                    parts[2].parse::<usize>(),
                )
            {
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop_or(&mut stack));
                }
                args.reverse();
                let sym = resolve_callee(fidx);
                let call_expr = format!("{sym}({})", args.join(", "));
                if retc == 0 {
                    c_out.push_str(&format!("{indent}{call_expr};\n"));
                } else {
                    tmp_id += 1;
                    let tname = format!("r{tmp_id}");
                    c_out.push_str(&format!("{indent}{tname} = {call_expr};\n"));
                    stack.push(tname);
                }
                continue;
            }
        }

        // Control flow statements
        if text.starts_with("if ") && text.ends_with(", pop()) {") {
            let cond = pop_or(&mut stack);
            c_out.push_str(&format!("{indent}if ({cond}) {{\n"));
            continue;
        }
        if text == "else {" || text == "}" {
            c_out.push_str(&format!("{indent}{text}\n"));
            continue;
        }
        if let Some(rest) = text.strip_prefix("loop ")
            && let Some(label) = rest.split('(').next()
        {
            c_out.push_str(&format!("{indent}while (1) {{ // {label}\n"));
            continue;
        }
        if let Some(rest) = text.strip_prefix("block ")
            && let Some(label) = rest.split('(').next()
        {
            c_out.push_str(&format!("{indent}{{ // block {label}\n"));
            continue;
        }
        if let Some(rest) = text.strip_prefix("br_if ")
            && let Some(label) = rest.split('(').next()
        {
            let cond = pop_or(&mut stack);
            c_out.push_str(&format!("{indent}if ({cond}) goto {label};\n"));
            continue;
        }
        if let Some(rest) = text.strip_prefix("return_values(")
            && let Some(cnt_s) = rest.strip_suffix(");")
            && let Ok(retc) = cnt_s.parse::<usize>()
        {
            if retc == 0 {
                c_out.push_str(&format!("{indent}return;\n"));
            } else if retc == 1 {
                let val = pop_or(&mut stack);
                c_out.push_str(&format!("{indent}return {val};\n"));
            } else {
                let mut vals = Vec::with_capacity(retc);
                for _ in 0..retc {
                    vals.push(pop_or(&mut stack));
                }
                vals.reverse();
                c_out.push_str(&format!("{indent}return ({});\n", vals.join(", ")));
            }
            continue;
        }

        c_out.push_str(&format!("{indent}{text}\n"));
    }

    LiftedWasmFunction {
        c_pseudocode: c_out,
        raw_symbolized,
        callees: callees_map.into_values().collect(),
    }
}

/// Decompile one resolved WebGL WASM method using pre-recovered metadata & symbol tables
/// (avoids reparsing large `.wasm` + `global-metadata.dat` in batch exports).
pub fn decompile_wasm_method_cached(
    store_root: &Path,
    binary_id: &str,
    snapshot_path: &Path,
    compression: Option<&'static str>,
    meta: &ParsedMetadata,
    func_symbols: &HashMap<u32, String>,
    wasm_imports: &HashMap<u32, String>,
    query: &str,
) -> Result<serde_json::Value> {
    let parsed_direct_idx = query
        .strip_prefix("func#")
        .or_else(|| query.strip_prefix("FUNC#"))
        .and_then(|s| s.parse::<u32>().ok())
        .or_else(|| query.parse::<u32>().ok())
        .or_else(|| {
            query
                .strip_prefix("0x")
                .or_else(|| query.strip_prefix("0X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        });

    let (target_func_idx, matched_info) = if let Some(fidx) = parsed_direct_idx {
        let info = meta
            .methods
            .iter()
            .find(|m| m.wasm_func_index == Some(fidx))
            .cloned();
        (fidx, info)
    } else {
        let q_lower = query.to_ascii_lowercase();
        let matched = meta
            .methods
            .iter()
            .filter(|m| m.wasm_func_index.is_some())
            .find(|m| {
                m.display_name().eq_ignore_ascii_case(query)
                    || m.c_symbol_name().eq_ignore_ascii_case(query)
                    || m.name.eq_ignore_ascii_case(query)
            })
            .or_else(|| {
                meta.methods
                    .iter()
                    .filter(|m| m.wasm_func_index.is_some())
                    .find(|m| m.display_name().contains(query))
            })
            .or_else(|| {
                meta.methods
                    .iter()
                    .filter(|m| m.wasm_func_index.is_some())
                    .find(|m| m.display_name().to_ascii_lowercase().contains(&q_lower))
            })
            .with_context(|| {
                format!(
                    "IL2CPP WebGL method '{query}' not found or has no recovered WASM func index (resolved {}/{})",
                    meta.methods.iter().filter(|m| m.is_resolved()).count(),
                    meta.methods.len()
                )
            })?;
        (matched.wasm_func_index.unwrap(), Some(matched.clone()))
    };

    let artifact = crate::wasm_store::build_pseudocode_with_snapshot(
        store_root,
        binary_id,
        target_func_idx,
        snapshot_path,
    )?;

    const MAX_LINES: usize = 2048;
    let mut lines = Vec::new();
    let mut offset = 0usize;
    let mut truncated = false;
    while lines.len() < MAX_LINES {
        let remaining = MAX_LINES - lines.len();
        let page = crate::wasm_store::pseudocode_page(
            store_root,
            binary_id,
            target_func_idx,
            &artifact.artifact_id,
            offset,
            remaining.min(crate::wasm::MAX_PAGE_ITEMS),
        )?;
        lines.extend(page.lines);
        match page.next_offset {
            Some(next) if lines.len() < MAX_LINES => offset = next,
            Some(_) => {
                truncated = true;
                break;
            }
            None => break,
        }
    }

    let wasm_param_count = artifact
        .metadata
        .function
        .as_ref()
        .and_then(|f| f.signature.as_ref())
        .map_or(0, |s| s.parameter_count);
    let mut lifted = lift_wasm_to_c_pseudocode(
        &lines,
        func_symbols,
        wasm_imports,
        matched_info.as_ref(),
        wasm_param_count,
    );
    if truncated {
        lifted
            .c_pseudocode
            .push_str("// ... truncated at 2048 lines ...\n");
        lifted
            .raw_symbolized
            .push_str("// ... truncated at 2048 lines ...\n");
    }

    let il2cpp_json = if let Some(info) = matched_info {
        serde_json::json!({
            "image": info.image_name,
            "full_name": info.display_name(),
            "c_symbol": info.c_symbol_name(),
            "token": format!("0x{:08x}", info.token),
            "parameters": info.param_names,
            "wasm_func_index": target_func_idx,
            "wasm_table_slot": info.wasm_table_slot,
            "va": format!("func#{target_func_idx}"),
        })
    } else {
        serde_json::json!({
            "wasm_func_index": target_func_idx,
            "va": format!("func#{target_func_idx}"),
        })
    };

    Ok(serde_json::json!({
        "kind": "wasm",
        "binary_id": binary_id,
        "artifact_id": artifact.artifact_id,
        "compression": compression,
        "function_index": target_func_idx,
        "status": artifact.metadata.status,
        "function_body_validated": artifact.metadata.function_body_validated,
        "operator_count": artifact.metadata.operator_count,
        "function": artifact.metadata.function,
        "truncated": truncated,
        "pseudocode": lifted.c_pseudocode,
        "raw_pseudocode": lifted.raw_symbolized,
        "callees": lifted.callees,
        "lines": lines,
        "il2cpp": il2cpp_json,
    }))
}

fn decompile_wasm_method(
    store_root: &Path,
    binary_path: &Path,
    meta_bytes: &[u8],
    query: &str,
) -> Result<serde_json::Value> {
    let (wasm_bytes, compression) = crate::unity_webgl::load_wasm_file_capped(
        binary_path,
        (crate::wasm::MAX_MODULE_BYTES as usize) + 1,
    )?;
    let meta = recover_wasm_method_indices(&wasm_bytes, meta_bytes)?;
    let func_symbols = build_wasm_symbol_map(&meta);
    let wasm_imports = extract_wasm_import_func_names(&wasm_bytes);
    let snapshot = store::snapshot_input(binary_path, store_root, 512 * 1024 * 1024)?;
    decompile_wasm_method_cached(
        store_root,
        &snapshot.binary_id,
        &snapshot.path,
        compression,
        &meta,
        &func_symbols,
        &wasm_imports,
        query,
    )
}

/// Import native or WebGL `.wasm` binary into store, recover IL2CPP symbols, apply
/// annotations (on native images), resolve `query` (either `0xVA`, `func#N`, or
/// substring of `Namespace.Type.Method`), and decompile!
pub fn decompile_method(
    store_root: &Path,
    binary_path: &Path,
    metadata_path: &Path,
    query: &str,
) -> Result<serde_json::Value> {
    let meta_bytes = crate::unity_webgl::load_il2cpp_metadata_from_path(metadata_path)
        .with_context(|| format!("reading IL2CPP metadata {}", metadata_path.display()))?;
    if matches!(
        crate::unity_webgl::probe_file(binary_path)?,
        Some((_, crate::unity_webgl::WebglInnerKind::Wasm))
    ) {
        return decompile_wasm_method(store_root, binary_path, &meta_bytes, query);
    }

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

/// Scan a split `.xapk`/`.apks`/`.aab`, single `.apk`, or directory for the real
/// IL2CPP metadata file (prioritizing `0xFAB11BAF` entries across `Managed/Resources/**`
/// so decoy headerless `global-metadata.dat` files are skipped automatically).
pub fn discover_and_parse_metadata_from_container(
    path: &Path,
) -> Result<(String, Vec<u8>, ParsedMetadata)> {
    let mut best_err: Option<anyhow::Error> = None;
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let cands = vc.read_entries_batch(|e| {
            let low = e.virtual_path.to_ascii_lowercase();
            (low.starts_with("assets/bin/data/managed/")
                && (low.ends_with(".dat") || low.ends_with(".bin")))
                || low.ends_with("global-metadata.dat")
        })?;
        let mut ordered: Vec<(u8, String, Vec<u8>)> = cands
            .into_iter()
            .map(|(_, vp, bytes)| {
                let prio = if has_metadata_magic(&bytes) {
                    0
                } else if vp.to_ascii_lowercase().ends_with("global-metadata.dat") {
                    1
                } else {
                    2
                };
                (prio, vp, bytes)
            })
            .collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.2.len().cmp(&a.2.len())));
        for (_, vp, bytes) in ordered {
            match try_deobfuscate_metadata_bytes(&bytes) {
                Ok((dec, _tx, parsed)) => return Ok((vp, dec, parsed)),
                Err(e) => {
                    if best_err.is_none() {
                        best_err = Some(e);
                    }
                }
            }
        }
        return Err(best_err.unwrap_or_else(|| {
            anyhow::anyhow!("no valid IL2CPP metadata found in split container")
        }));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(ext.as_str(), "apk" | "zip") {
        let file = std::fs::File::open(path)?;
        let mut zip = zip::ZipArchive::new(file)?;
        let mut names = Vec::new();
        for i in 0..zip.len() {
            if let Ok(e) = zip.by_index_raw(i)
                && let Ok(nc) = e.name()
            {
                let n = nc.into_owned();
                let low = n.to_ascii_lowercase();
                if (low.starts_with("assets/bin/data/managed/")
                    && (low.ends_with(".dat") || low.ends_with(".bin")))
                    || low.ends_with("global-metadata.dat")
                {
                    names.push(n);
                }
            }
        }
        let mut ordered = Vec::new();
        for n in names {
            if let Ok(mut e) = zip.by_name(&n) {
                let mut buf = Vec::new();
                if std::io::Read::read_to_end(&mut e, &mut buf).is_ok() {
                    let prio = if has_metadata_magic(&buf) { 0 } else { 1 };
                    ordered.push((prio, n, buf));
                }
            }
        }
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.2.len().cmp(&a.2.len())));
        for (_, n, buf) in ordered {
            match try_deobfuscate_metadata_bytes(&buf) {
                Ok((dec, _tx, parsed)) => return Ok((n, dec, parsed)),
                Err(e) => {
                    if best_err.is_none() {
                        best_err = Some(e);
                    }
                }
            }
        }
        return Err(
            best_err.unwrap_or_else(|| anyhow::anyhow!("no valid IL2CPP metadata found in apk"))
        );
    }
    let raw = crate::unity_webgl::load_il2cpp_metadata_from_path(path)?;
    let (dec, _tx, parsed) = try_deobfuscate_metadata_bytes(&raw)?;
    Ok((
        path.file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        dec,
        parsed,
    ))
}

/// Recover (and optionally persist) plain or disguised/obfuscated IL2CPP metadata
/// from a `.dat` file, directory, `.apk`, or split `.xapk`/`.apks` container, and
/// optionally resolve native method VAs against `libil2cpp.so` / `GameAssembly.dll`.
pub fn recover_il2cpp_from_path(
    path: &Path,
    binary_override: Option<&Path>,
    out_metadata: Option<&Path>,
) -> Result<Il2CppRecoverReport> {
    recover_il2cpp_internal(path, binary_override, out_metadata).map(|(rep, _, _)| rep)
}

/// Recover parsed IL2CPP metadata with native RVAs, resolved types, and field offsets
/// from a `.dat` file, directory, `.apk`, or split `.xapk`/`.apks` container.
pub fn recover_parsed_metadata_from_container(
    path: &Path,
    binary_override: Option<&Path>,
) -> Result<(ParsedMetadata, Option<String>)> {
    recover_il2cpp_internal(path, binary_override, None).map(|(_, parsed, native)| (parsed, native))
}

fn recover_il2cpp_internal(
    path: &Path,
    binary_override: Option<&Path>,
    out_metadata: Option<&Path>,
) -> Result<(Il2CppRecoverReport, ParsedMetadata, Option<String>)> {
    let mut source_member = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut raw_best: Option<(Vec<u8>, String, ParsedMetadata)> = None;
    let mut auto_native_bytes: Option<(String, Vec<u8>)> = None;

    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let cands = vc.read_entries_batch(|e| {
            let low = e.virtual_path.to_ascii_lowercase();
            (low.starts_with("assets/bin/data/managed/")
                && (low.ends_with(".dat") || low.ends_with(".bin")))
                || low.ends_with("global-metadata.dat")
                || (binary_override.is_none() && low.ends_with("libil2cpp.so"))
        })?;
        let mut meta_cands = Vec::new();
        for (_, vp, bytes) in cands {
            let low = vp.to_ascii_lowercase();
            if low.ends_with("libil2cpp.so") {
                if auto_native_bytes.is_none() || low.contains("arm64-v8a") {
                    auto_native_bytes = Some((vp, bytes));
                }
                continue;
            }
            let prio = if has_metadata_magic(&bytes) {
                0
            } else if low.ends_with("global-metadata.dat") {
                1
            } else {
                2
            };
            meta_cands.push((prio, vp, bytes));
        }
        meta_cands.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.2.len().cmp(&a.2.len())));
        for (_, vp, bytes) in meta_cands {
            if let Ok(res) = try_deobfuscate_metadata_bytes(&bytes) {
                source_member = vp;
                raw_best = Some(res);
                break;
            }
        }
    } else if path.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        let mut files = Vec::new();
        while let Some(d) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if let Some(ext) = p.extension().and_then(|s| s.to_str())
                        && (ext.eq_ignore_ascii_case("dat") || ext.eq_ignore_ascii_case("bin"))
                    {
                        files.push(p);
                    } else if binary_override.is_none()
                        && p.file_name()
                            .is_some_and(|n| n == "libil2cpp.so" || n == "GameAssembly.dll")
                        && let Ok(nb) = std::fs::read(&p)
                    {
                        auto_native_bytes = Some((p.display().to_string(), nb));
                    }
                }
            }
        }
        files.sort();
        for f in files {
            if let Ok(b) = std::fs::read(&f)
                && b.len() >= 184
                && b.len() <= MAX_METADATA_BYTES
                && let Ok(res) = try_deobfuscate_metadata_bytes(&b)
            {
                source_member = f
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                raw_best = Some(res);
                break;
            }
        }
    } else {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "apk" | "zip") {
            let file = std::fs::File::open(path)?;
            let mut zip = zip::ZipArchive::new(file)?;
            let mut names = Vec::new();
            for i in 0..zip.len() {
                if let Ok(e) = zip.by_index_raw(i)
                    && let Ok(nc) = e.name()
                {
                    let n = nc.into_owned();
                    let low = n.to_ascii_lowercase();
                    if (low.starts_with("assets/bin/data/managed/")
                        && (low.ends_with(".dat") || low.ends_with(".bin")))
                        || low.ends_with("global-metadata.dat")
                        || (binary_override.is_none() && low.ends_with("libil2cpp.so"))
                    {
                        names.push(n);
                    }
                }
            }
            let mut meta_cands = Vec::new();
            for n in names {
                if let Ok(mut e) = zip.by_name(&n) {
                    let mut buf = Vec::new();
                    if std::io::Read::read_to_end(&mut e, &mut buf).is_ok() {
                        if n.to_ascii_lowercase().ends_with("libil2cpp.so") {
                            if auto_native_bytes.is_none() || n.contains("arm64-v8a") {
                                auto_native_bytes = Some((n, buf));
                            }
                        } else {
                            let prio = if has_metadata_magic(&buf) { 0 } else { 1 };
                            meta_cands.push((prio, n, buf));
                        }
                    }
                }
            }
            meta_cands.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.2.len().cmp(&a.2.len())));
            for (_, n, buf) in meta_cands {
                if let Ok(res) = try_deobfuscate_metadata_bytes(&buf) {
                    source_member = n;
                    raw_best = Some(res);
                    break;
                }
            }
        } else {
            let raw = crate::unity_webgl::load_il2cpp_metadata_from_path(path)?;
            raw_best = Some(try_deobfuscate_metadata_bytes(&raw)?);
        }
    }

    let (dec_bytes, transform_applied, mut parsed) =
        raw_best.context("could not locate or recover any valid IL2CPP metadata")?;

    let mut resolved_methods = 0usize;
    let _tmp_so;
    let mut native_member_name: Option<String> = None;
    let native_path_opt: Option<std::path::PathBuf> = if let Some(b) = binary_override {
        _tmp_so = None;
        native_member_name = Some(b.display().to_string());
        Some(b.to_path_buf())
    } else if let Some((member, so_bytes)) = auto_native_bytes {
        let td = crate::oss_resolver::create_scoped_temp_dir("il2cpp_recover_so")?;
        let p = td.path().join("libil2cpp.so");
        std::fs::write(&p, so_bytes)?;
        _tmp_so = Some(td);
        native_member_name = Some(member);
        Some(p)
    } else {
        _tmp_so = None;
        None
    };

    if let Some(ref np) = native_path_opt
        && let Ok(with_vas) = recover_method_addresses(np, &dec_bytes)
    {
        resolved_methods = with_vas.methods.iter().filter(|m| m.is_resolved()).count();
        parsed = with_vas;
    }

    let output_path = if let Some(outp) = out_metadata {
        if let Some(par) = outp.parent()
            && !par.as_os_str().is_empty()
        {
            std::fs::create_dir_all(par)?;
        }
        std::fs::write(outp, &dec_bytes)?;
        Some(outp.display().to_string())
    } else {
        None
    };

    let sample_types = parsed
        .types
        .iter()
        .filter(|t| !t.name.is_empty() && t.name != "<Module>")
        .take(12)
        .map(|t| {
            if t.namespace.is_empty() {
                t.name.clone()
            } else {
                format!("{}.{}", t.namespace, t.name)
            }
        })
        .collect();

    let report = Il2CppRecoverReport {
        status: "complete",
        source_member,
        transform_applied,
        metadata_version: parsed.version,
        byte_size: dec_bytes.len(),
        image_count: parsed.images.len(),
        type_count: parsed.types.len(),
        method_count: parsed.methods.len(),
        string_literal_count: parsed.string_literals.len(),
        resolved_methods,
        resolved_types: parsed.resolved_type_count,
        resolved_field_offsets: parsed.resolved_field_offset_count,
        metadata_registration_va: parsed.metadata_registration_va.map(|v| format!("0x{v:x}")),
        sample_types,
        output_path,
    };
    Ok((report, parsed, native_member_name))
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

    fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn push_section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
        out.push(id);
        push_leb_u32(out, body.len() as u32);
        out.extend_from_slice(body);
    }

    #[test]
    fn il2cpp_webgl_wasm_maps_codegen_module_and_decompiles_method() {
        let md = build_sample_metadata(&[
            ("Game.Logic", "ScoreManager", "AddScore", &["delta"]),
            ("Game.Logic", "ScoreManager", "ResetScore", &[]),
        ]);

        // Build a valid minimal wasm32 module:
        // - 2 defined functions: func 0 (returns 42), func 1 (returns 0)
        // - funcref table[0] with active element segment at slot 1 -> [func 0, func 1]
        // - linear memory with active data segment at 0x1000:
        //   0x1000: "Assembly-CSharp.dll\0" (20 bytes)
        //   0x1020: methodPointers[2] = [1u32, 2u32] (table slots!)
        //   0x1030: Il2CppCodeGenModule { name_ptr=0x1000, count=2, ptrs=0x1020 }
        let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        // Type section: 1 type () -> i32
        push_section(&mut wasm, 1, &[1, 0x60, 0, 1, 0x7f]);
        // Function section: 2 functions of type 0
        push_section(&mut wasm, 3, &[2, 0, 0]);
        // Table section: 1 funcref table min=4
        push_section(&mut wasm, 4, &[1, 0x70, 0x00, 4]);
        // Memory section: 1 memory min=1 page
        push_section(&mut wasm, 5, &[1, 0x00, 1]);
        // Element section: 1 active segment, table 0, offset i32.const 1, funcs [0, 1]
        push_section(&mut wasm, 9, &[1, 0x00, 0x41, 0x01, 0x0b, 2, 0, 1]);
        // Code section: 2 bodies: (i32.const 42; end), (i32.const 0; end)
        push_section(
            &mut wasm,
            10,
            &[
                2, // 2 bodies
                4, 0, 0x41, 42, 0x0b, // func 0
                4, 0, 0x41, 0, 0x0b, // func 1
            ],
        );
        // Data section: active segment at i32.const 0x1000 (4096)
        let mut seg_payload = vec![0u8; 0x40];
        seg_payload[0..20].copy_from_slice(b"Assembly-CSharp.dll\0");
        seg_payload[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        seg_payload[0x24..0x28].copy_from_slice(&2u32.to_le_bytes());
        seg_payload[0x30..0x34].copy_from_slice(&0x1000u32.to_le_bytes());
        seg_payload[0x34..0x38].copy_from_slice(&2u32.to_le_bytes());
        seg_payload[0x38..0x3c].copy_from_slice(&0x1020u32.to_le_bytes());
        let mut data_sec = vec![1, 0x00, 0x41];
        // signed LEB128 for 0x1000 (4096 = 0b1_0000_0000_0000 -> 0x80, 0x20)
        data_sec.extend_from_slice(&[0x80, 0x20, 0x0b]);
        push_leb_u32(&mut data_sec, seg_payload.len() as u32);
        data_sec.extend_from_slice(&seg_payload);
        push_section(&mut wasm, 11, &data_sec);

        let recovered = recover_wasm_method_indices(&wasm, &md).unwrap();
        assert_eq!(recovered.methods.len(), 2);
        assert_eq!(recovered.methods[0].wasm_table_slot, Some(1));
        assert_eq!(recovered.methods[0].wasm_func_index, Some(0));
        assert_eq!(recovered.methods[1].wasm_table_slot, Some(2));
        assert_eq!(recovered.methods[1].wasm_func_index, Some(1));

        // Verify end-to-end decompile_method using a UnityWebData1.0 container for metadata!
        let root = crate::store::trust::tests::scratch("il2cpp-webgl");
        let staging = crate::store::Materialization::new(&root).unwrap();
        let dir = staging.directory();
        let wasm_path = dir.join("game.wasm");
        let data_path = dir.join("game.data");
        std::fs::write(&wasm_path, &wasm).unwrap();
        let webdata = crate::unity_webgl::build_sample_unity_web_data(&[(
            "Il2CppData/Metadata/global-metadata.dat",
            &md,
        )]);
        std::fs::write(&data_path, &webdata).unwrap();

        let out = decompile_method(dir, &wasm_path, &data_path, "AddScore").unwrap();
        assert_eq!(out["kind"], "wasm");
        assert_eq!(out["function_index"], 0);
        assert_eq!(
            out["il2cpp"]["full_name"],
            "Game.Logic.ScoreManager.AddScore"
        );
        assert_eq!(out["il2cpp"]["wasm_table_slot"], 1);
        assert!(
            out["pseudocode"]
                .as_str()
                .unwrap_or("")
                .contains("return 42;")
        );
        assert!(
            out["raw_pseudocode"]
                .as_str()
                .unwrap_or("")
                .contains("0x0000002a")
        );
    }

    #[test]
    fn il2cpp_v39_parses_12b_header_and_packed_records() {
        let mut strings = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let img_name = add_str("Assembly-CSharp.dll");
        let ns_off = add_str("Game.Play");
        let ty_off = add_str("Player");
        let m_off = add_str("Jump");
        let p_off = add_str("height");
        let f_off = add_str("speed");

        let sld = b"HelloV39";
        let mut sl_offs = Vec::new();
        sl_offs.extend_from_slice(&0u32.to_le_bytes());
        sl_offs.extend_from_slice(&(sld.len() as u32).to_le_bytes());

        // 10B parameter
        let mut param_rec = [0u8; 10];
        param_rec[0..4].copy_from_slice(&p_off.to_le_bytes());
        param_rec[4..8].copy_from_slice(&0x0800_0001u32.to_le_bytes());
        param_rec[8..10].copy_from_slice(&5u16.to_le_bytes());

        // 10B field
        let mut field_rec = [0u8; 10];
        field_rec[0..4].copy_from_slice(&f_off.to_le_bytes());
        field_rec[4..6].copy_from_slice(&5u16.to_le_bytes());
        field_rec[6..10].copy_from_slice(&0x0400_0001u32.to_le_bytes());

        // 76B type
        let mut type_rec = [0u8; 76];
        type_rec[0..4].copy_from_slice(&ty_off.to_le_bytes());
        type_rec[4..8].copy_from_slice(&ns_off.to_le_bytes());
        type_rec[0x0c..0x0e].copy_from_slice(&u16::MAX.to_le_bytes());
        type_rec[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // fieldStart
        type_rec[0x18..0x1c].copy_from_slice(&0u32.to_le_bytes()); // methodStart
        type_rec[0x34..0x36].copy_from_slice(&1u16.to_le_bytes()); // methodCount
        type_rec[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // fieldCount

        // 30B method
        let mut meth_rec = [0u8; 30];
        meth_rec[0..4].copy_from_slice(&m_off.to_le_bytes());
        meth_rec[4..6].copy_from_slice(&0u16.to_le_bytes()); // declaringType
        meth_rec[0x0c..0x10].copy_from_slice(&0u32.to_le_bytes()); // paramStart
        meth_rec[0x12..0x16].copy_from_slice(&0x0600_0001u32.to_le_bytes()); // token
        meth_rec[0x1c..0x1e].copy_from_slice(&1u16.to_le_bytes()); // paramCount

        // 36B image
        let mut img_rec = [0u8; 36];
        img_rec[0..4].copy_from_slice(&img_name.to_le_bytes());
        img_rec[8..10].copy_from_slice(&0u16.to_le_bytes()); // typeStart
        img_rec[10..12].copy_from_slice(&1u16.to_le_bytes()); // typeCount
        img_rec[24..28].copy_from_slice(&0x2000_0001u32.to_le_bytes());

        let hdr_size = 0x180usize;
        let sl_off = hdr_size;
        let sld_off = sl_off + sl_offs.len();
        let str_off = sld_off + sld.len();
        let methods_off = str_off + strings.len();
        let params_off = methods_off + meth_rec.len();
        let fields_off = params_off + param_rec.len();
        let types_off = fields_off + field_rec.len();
        let images_off = types_off + type_rec.len();
        let total = images_off + img_rec.len();

        let mut out = vec![0u8; total];
        out[0..4].copy_from_slice(&METADATA_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&39u32.to_le_bytes());
        let mut put_triple = |off: usize, o: usize, s: usize, c: usize| {
            out[off..off + 4].copy_from_slice(&(o as u32).to_le_bytes());
            out[off + 4..off + 8].copy_from_slice(&(s as u32).to_le_bytes());
            out[off + 8..off + 12].copy_from_slice(&(c as u32).to_le_bytes());
        };
        put_triple(0x08, sl_off, sl_offs.len(), 2);
        put_triple(0x14, sld_off, sld.len(), 1);
        put_triple(0x20, str_off, strings.len(), 6);
        put_triple(0x44, methods_off, meth_rec.len(), 1);
        put_triple(0x80, params_off, param_rec.len(), 1);
        put_triple(0x8c, fields_off, field_rec.len(), 1);
        put_triple(0xec, types_off, type_rec.len(), 1);
        put_triple(0xf8, images_off, img_rec.len(), 1);

        out[sl_off..sl_off + sl_offs.len()].copy_from_slice(&sl_offs);
        out[sld_off..sld_off + sld.len()].copy_from_slice(sld);
        out[str_off..str_off + strings.len()].copy_from_slice(&strings);
        out[methods_off..methods_off + meth_rec.len()].copy_from_slice(&meth_rec);
        out[params_off..params_off + param_rec.len()].copy_from_slice(&param_rec);
        out[fields_off..fields_off + field_rec.len()].copy_from_slice(&field_rec);
        out[types_off..types_off + type_rec.len()].copy_from_slice(&type_rec);
        out[images_off..images_off + img_rec.len()].copy_from_slice(&img_rec);

        let parsed = parse_metadata(&out).unwrap();
        assert_eq!(parsed.version, 39);
        assert_eq!(parsed.string_literals, vec!["HelloV39"]);
        assert_eq!(parsed.images.len(), 1);
        assert_eq!(parsed.images[0].name, "Assembly-CSharp.dll");
        assert_eq!(parsed.types[0].fields[0].name, "speed");
        assert_eq!(parsed.methods[0].display_name(), "Game.Play.Player.Jump");
        assert_eq!(parsed.methods[0].param_names, vec!["height"]);

        let idx = build_assembly_script_index(&parsed, Some("user"));
        assert_eq!(idx.total_types, 1);
        assert_eq!(idx.total_methods, 1);
        assert_eq!(idx.types[0].fields, vec!["speed"]);
    }

    #[test]
    fn il2cpp_v107_parses_unity_6000_5_compact_64b_types_and_shifted_images() {
        let mut strings = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let img_name = add_str("Assembly-CSharp.dll");
        let ns_off = add_str("Sandbox.Core");
        let ty_off = add_str("ItemSpawner");
        let m_off = add_str("SpawnItem");
        let p_off = add_str("itemId");
        let f_off = add_str("maxItems");

        let sld = b"Unity6000_5_V107";
        let mut sl_offs = Vec::new();
        sl_offs.extend_from_slice(&0u32.to_le_bytes());
        sl_offs.extend_from_slice(&(sld.len() as u32).to_le_bytes());

        let mut param_rec = [0u8; 10];
        param_rec[0..4].copy_from_slice(&p_off.to_le_bytes());
        param_rec[4..8].copy_from_slice(&0x0800_0001u32.to_le_bytes());
        param_rec[8..10].copy_from_slice(&3u16.to_le_bytes());

        let mut field_rec = [0u8; 10];
        field_rec[0..4].copy_from_slice(&f_off.to_le_bytes());
        field_rec[4..6].copy_from_slice(&3u16.to_le_bytes());
        field_rec[6..10].copy_from_slice(&0x0400_0001u32.to_le_bytes());

        // Compact 64B v107 TypeDefinition:
        // +0x00 nameIndex:u32, +0x04 nsIndex:u32, +0x0c parent:u16,
        // +0x14 fieldStart:u16, +0x16 methodStart:u32, +0x28 methodCount:u16, +0x2c fieldCount:u16
        let mut type_rec = [0u8; 64];
        type_rec[0..4].copy_from_slice(&ty_off.to_le_bytes());
        type_rec[4..8].copy_from_slice(&ns_off.to_le_bytes());
        type_rec[0x0c..0x0e].copy_from_slice(&u16::MAX.to_le_bytes());
        type_rec[0x14..0x16].copy_from_slice(&0u16.to_le_bytes());
        type_rec[0x16..0x1a].copy_from_slice(&0u32.to_le_bytes());
        type_rec[0x28..0x2a].copy_from_slice(&1u16.to_le_bytes());
        type_rec[0x2c..0x2e].copy_from_slice(&1u16.to_le_bytes());

        let mut meth_rec = [0u8; 30];
        meth_rec[0..4].copy_from_slice(&m_off.to_le_bytes());
        meth_rec[4..6].copy_from_slice(&0u16.to_le_bytes());
        meth_rec[0x0c..0x10].copy_from_slice(&0u32.to_le_bytes());
        meth_rec[0x12..0x16].copy_from_slice(&0x0600_0001u32.to_le_bytes());
        meth_rec[0x1c..0x1e].copy_from_slice(&1u16.to_le_bytes());

        // 36B v107 ImageDefinition: +0x00 nameIndex, +0x08 typeStart:u16, +0x0a typeCount:u16, +0x18 token
        let mut img_rec = [0u8; 36];
        img_rec[0..4].copy_from_slice(&img_name.to_le_bytes());
        img_rec[8..10].copy_from_slice(&0u16.to_le_bytes());
        img_rec[10..12].copy_from_slice(&1u16.to_le_bytes());
        img_rec[24..28].copy_from_slice(&0x2000_0001u32.to_le_bytes());

        let hdr_size = 0x180usize;
        let sl_off = hdr_size;
        let sld_off = sl_off + sl_offs.len();
        let str_off = sld_off + sld.len();
        let methods_off = str_off + strings.len();
        let params_off = methods_off + meth_rec.len();
        let fields_off = params_off + param_rec.len();
        let types_off = fields_off + field_rec.len();
        let images_off = types_off + type_rec.len();
        let total = images_off + img_rec.len();

        let mut out = vec![0u8; total];
        out[0..4].copy_from_slice(&METADATA_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&107u32.to_le_bytes());
        let mut put_triple = |off: usize, o: usize, s: usize, c: usize| {
            out[off..off + 4].copy_from_slice(&(o as u32).to_le_bytes());
            out[off + 4..off + 8].copy_from_slice(&(s as u32).to_le_bytes());
            out[off + 8..off + 12].copy_from_slice(&(c as u32).to_le_bytes());
        };
        put_triple(0x08, sl_off, sl_offs.len(), 2);
        put_triple(0x14, sld_off, sld.len(), 1);
        put_triple(0x20, str_off, strings.len(), 6);
        put_triple(0x44, methods_off, meth_rec.len(), 1);
        put_triple(0x80, params_off, param_rec.len(), 1);
        put_triple(0x8c, fields_off, field_rec.len(), 1);
        put_triple(0xec, types_off, type_rec.len(), 1);
        put_triple(0x104, images_off, img_rec.len(), 1);

        out[sl_off..sl_off + sl_offs.len()].copy_from_slice(&sl_offs);
        out[sld_off..sld_off + sld.len()].copy_from_slice(sld);
        out[str_off..str_off + strings.len()].copy_from_slice(&strings);
        out[methods_off..methods_off + meth_rec.len()].copy_from_slice(&meth_rec);
        out[params_off..params_off + param_rec.len()].copy_from_slice(&param_rec);
        out[fields_off..fields_off + field_rec.len()].copy_from_slice(&field_rec);
        out[types_off..types_off + type_rec.len()].copy_from_slice(&type_rec);
        out[images_off..images_off + img_rec.len()].copy_from_slice(&img_rec);

        let parsed = parse_metadata(&out).unwrap();
        assert_eq!(parsed.version, 107);
        assert_eq!(parsed.string_literals, vec!["Unity6000_5_V107"]);
        assert_eq!(parsed.images[0].name, "Assembly-CSharp.dll");
        assert_eq!(parsed.types[0].fields[0].name, "maxItems");
        assert_eq!(
            parsed.methods[0].display_name(),
            "Sandbox.Core.ItemSpawner.SpawnItem"
        );
        assert_eq!(parsed.methods[0].param_names, vec!["itemId"]);
    }

    #[test]
    fn resolves_rela_relocated_elf_aarch64_il2cpp_pointers() {
        // Minimal ELF64 LE AArch64 ET_DYN with PT_LOAD(RX) @ 0x1000, PT_LOAD(RW) @ 0x2000,
        // PT_DYNAMIC pointing to DT_RELA (R_AARCH64_RELATIVE) filling zeroed CodeRegistration,
        // Il2CppCodeGenModule, and methodPointers[0] slots.
        let mut elf = vec![0u8; 0x3000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

        let put_ph = |b: &mut [u8], idx: usize, ty: u32, fl: u32, off: u64, va: u64, sz: u64| {
            let p = 0x40 + idx * 56;
            b[p..p + 4].copy_from_slice(&ty.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&fl.to_le_bytes());
            b[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            b[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
            b[p + 24..p + 32].copy_from_slice(&va.to_le_bytes());
            b[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
            b[p + 40..p + 48].copy_from_slice(&sz.to_le_bytes());
            b[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        put_ph(&mut elf, 0, 1, 5, 0x1000, 0x1000, 0x1000); // PT_LOAD RX
        put_ph(&mut elf, 1, 1, 6, 0x2000, 0x2000, 0x1000); // PT_LOAD RW
        put_ph(&mut elf, 2, 2, 6, 0x2200, 0x2200, 0x80); // PT_DYNAMIC

        // Executable stub at 0x1000: RET
        elf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        // Module name at 0x2100
        let mod_name = b"Assembly-CSharp.dll\0";
        elf[0x2100..0x2100 + mod_name.len()].copy_from_slice(mod_name);

        // CodeGenModules tail at 0x2000: count=1, ptr=0 (relocated to 0x2010)
        elf[0x2000..0x2008].copy_from_slice(&1u64.to_le_bytes());
        // mod array at 0x2010: [0] = 0 (relocated to 0x2020)
        // Il2CppCodeGenModule at 0x2020: name=0 (rel->0x2100), count=1, ptrs=0 (rel->0x2040)
        elf[0x2028..0x2030].copy_from_slice(&1u64.to_le_bytes());
        // methodPointers at 0x2040: [0] = 0 (rel->0x1000)

        // .rela.dyn at 0x2300 (4 entries * 24 bytes = 96 bytes)
        let relas: [(u64, u64, i64); 4] = [
            (0x2008, 1027, 0x2010), // R_AARCH64_RELATIVE
            (0x2010, 1027, 0x2020),
            (0x2020, 1027, 0x2100),
            (0x2030, 1027, 0x2040),
        ];
        for (i, (r_off, r_info, r_add)) in relas.into_iter().enumerate() {
            let p = 0x2300 + i * 24;
            elf[p..p + 8].copy_from_slice(&r_off.to_le_bytes());
            elf[p + 8..p + 16].copy_from_slice(&r_info.to_le_bytes());
            elf[p + 16..p + 24].copy_from_slice(&(r_add as u64).to_le_bytes());
        }
        // 5th RELA entry: methodPointers[0] -> 0x1000
        let p4 = 0x2300 + 4 * 24;
        elf[p4..p4 + 8].copy_from_slice(&0x2040u64.to_le_bytes());
        elf[p4 + 8..p4 + 16].copy_from_slice(&1027u64.to_le_bytes());
        elf[p4 + 16..p4 + 24].copy_from_slice(&0x1000u64.to_le_bytes());

        // .dynamic at 0x2200: DT_RELA=7, DT_RELASZ=8, DT_RELAENT=9, DT_NULL=0
        let dyns: [(i64, u64); 4] = [(7, 0x2300), (8, 5 * 24), (9, 24), (0, 0)];
        for (i, (tag, val)) in dyns.into_iter().enumerate() {
            let p = 0x2200 + i * 16;
            elf[p..p + 8].copy_from_slice(&(tag as u64).to_le_bytes());
            elf[p + 8..p + 16].copy_from_slice(&val.to_le_bytes());
        }

        let td = crate::oss_resolver::create_scoped_temp_dir("il2cpp_rela_test").unwrap();
        let elf_path = td.path().join("libil2cpp.so");
        std::fs::write(&elf_path, &elf).unwrap();
        let image = Image::open(&elf_path).unwrap();
        let loader = crate::data_refs::load_relocations(&image, &elf_path);
        assert_eq!(resolve_loaded_word_opt(Some(&loader), 0x2008, 0), 0x2010);
        assert_eq!(resolve_loaded_word_opt(Some(&loader), 0x2040, 0), 0x1000);
        let (mname, arr) = read_codegen_module_at(&image, &loader, 0x2020, 8, false).unwrap();
        assert_eq!(mname, "Assembly-CSharp.dll");
        assert_eq!(arr, vec![0x1000]);
    }
}

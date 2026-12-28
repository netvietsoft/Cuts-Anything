//! Flutter / Dart AOT Snapshot (`0xf5f5dcdc`) & `libapp.so` / `App.framework` analyzer.
//!
//! Recognizes standalone Dart snapshots and ELF/Mach-O/PE Flutter AOT binaries exporting
//! `_kDartVmSnapshotData`, `_kDartVmSnapshotInstructions`, `_kDartIsolateSnapshotData`,
//! and `_kDartIsolateSnapshotInstructions`. Extracts snapshot version hashes, SDK feature
//! flags, embedded Isolate string literals, ARM64/x64 function prologues, and Dart Object
//! Pool (`x27` / `r15`) reference offsets, and bridges to native C decompilation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};

use crate::annotations;
use crate::image::Image;
use crate::onecall;
use crate::store;

pub const DART_SNAPSHOT_MAGIC: [u8; 4] = [0xf5, 0xf5, 0xdc, 0xdc];
pub const MAX_DART_INSPECT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CLUSTER_OBJECTS: usize = 250_000;
const MAX_CLUSTERS: usize = 512;
const MAX_POOL_ENTRIES: usize = 131_072;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartSnapshotHeader {
    pub label: String,
    pub size: u64,
    pub kind: &'static str,
    pub version_hash: String,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DartPoolEntry {
    pub index: u32,
    pub offset: u32,
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DartResolvedPoolRef {
    pub pool_offset: u32,
    pub pool_index: u32,
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartFunctionHint {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_uri: Option<String>,
    pub address: String,
    pub pool_offsets: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_pool_refs: Vec<DartResolvedPoolRef>,
}

/// Wave 9.4: Decoded Dart `2.17–3.7` FullAOT cluster summary (`Class`/`Function`/`ObjectPool`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct DartClusterSummary {
    pub profile: String,
    pub compressed_pointers: bool,
    pub clusters_decoded: usize,
    pub classes_recovered: Vec<String>,
    pub functions_recovered: Vec<String>,
    pub object_pool_entries: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DartAotReport {
    pub status: &'static str,
    pub architecture: String,
    #[serde(default)]
    pub compressed_pointers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_snapshot: Option<DartSnapshotHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolate_snapshot: Option<DartSnapshotHeader>,
    pub instructions_start: Option<String>,
    pub instructions_size: u64,
    pub discovered_functions: usize,
    pub functions: Vec<DartFunctionHint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub libraries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_pool: Vec<DartPoolEntry>,
    pub strings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_summary: Option<DartClusterSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn has_snapshot_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 56 && bytes[..4] == DART_SNAPSHOT_MAGIC
}

fn snapshot_kind_name(kind: u64) -> &'static str {
    match kind {
        0 => "Full",
        1 => "FullCore",
        2 => "FullJIT",
        3 => "FullAOT",
        4 => "None",
        5 => "Message",
        _ => "Unknown",
    }
}

fn parse_snapshot_header_with_end(
    label: &str,
    bytes: &[u8],
) -> Result<(DartSnapshotHeader, usize)> {
    ensure!(
        bytes.len() >= 56,
        "Dart snapshot header truncated (< 56 bytes)"
    );
    ensure!(
        bytes[..4] == DART_SNAPSHOT_MAGIC,
        "invalid Dart snapshot magic"
    );
    let size = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
    let kind_raw = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let ver_slice = &bytes[20..52];
    let version_hash = String::from_utf8_lossy(ver_slice)
        .trim_end_matches('\0')
        .to_owned();
    let rest = &bytes[52..bytes.len().min(1024)];
    let nul_pos = rest.iter().position(|&b| b == 0);
    let end = nul_pos.unwrap_or(rest.len());
    let feat_str = String::from_utf8_lossy(&rest[..end]);
    let features = feat_str
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let stream_off = 52 + end + usize::from(nul_pos.is_some());
    Ok((
        DartSnapshotHeader {
            label: label.to_owned(),
            size,
            kind: snapshot_kind_name(kind_raw),
            version_hash,
            features,
        },
        stream_off.min(bytes.len()),
    ))
}

pub fn parse_snapshot_header(label: &str, bytes: &[u8]) -> Result<DartSnapshotHeader> {
    parse_snapshot_header_with_end(label, bytes).map(|(hdr, _)| hdr)
}

// ============================================================================
// Dart 2.17–3.x `FullAOT` Clustered Snapshot & `ObjectPool` (`PP`) Deserializer
// ============================================================================

/// Dart VM `DataStream` (`runtime/vm/datastream.h`): bytes `0..=127` continue;
/// byte `128..=255` (`b >= 0x80`) terminates the variable-length integer (`b - 128`).
struct DartReadStream<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DartReadStream<'a> {
    fn new(buf: &'a [u8], pos: usize) -> Self {
        Self {
            buf,
            pos: pos.min(buf.len()),
        }
    }

    fn read_byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    /// `ReadStream::ReadUnsigned` (little-endian 7-bit chunks, final byte has bit 7 set).
    fn read_unsigned(&mut self) -> Option<u64> {
        let mut b = self.read_byte()?;
        if b >= 128 {
            return Some(u64::from(b - 128));
        }
        let mut r = 0u64;
        let mut s = 0u32;
        loop {
            r |= u64::from(b).checked_shl(s)?;
            s = s.checked_add(7)?;
            if s >= 64 {
                return None;
            }
            b = self.read_byte()?;
            if b >= 128 {
                let tail = u64::from(b - 128).checked_shl(s).unwrap_or(0);
                return Some(r | tail);
            }
        }
    }

    /// `ReadStream::Read<int64_t>` (signed Dart DataStream integer with sign bit at top of final byte).
    fn read_signed(&mut self) -> Option<i64> {
        let mut r = 0u64;
        let mut s = 0u32;
        loop {
            let b = self.read_byte()?;
            if b >= 128 {
                let v = u64::from(b - 128);
                r |= v.checked_shl(s).unwrap_or(0);
                let sign_bit = s + 6;
                if sign_bit < 63 && (v & 0x40) != 0 {
                    let mask = !0u64 << (s + 7);
                    r |= mask;
                }
                return Some(r as i64);
            }
            r |= u64::from(b).checked_shl(s)?;
            s = s.checked_add(7)?;
            if s >= 64 {
                return None;
            }
        }
    }

    /// `Deserializer::ReadRef()` (big-endian 7-bit chunks, final byte `>= 128`).
    fn read_ref(&mut self) -> Option<u32> {
        let mut r = 0u32;
        for _ in 0..5 {
            let b = self.read_byte()?;
            if b >= 128 {
                return r.checked_shl(7).map(|v| v | u32::from(b - 128));
            }
            r = r.checked_shl(7)? | u32::from(b);
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClusterKind {
    Class,
    PatchClass,
    Function,
    ClosureData,
    Library,
    Code,
    ObjectPool,
    Array,
    OneByteString,
    TwoByteString,
}

impl ClusterKind {
    fn from_cid_and_canonical(raw: u64) -> Option<Self> {
        let cid = raw >> 1;
        match cid {
            5 => Some(Self::Class),
            6 => Some(Self::PatchClass),
            7 => Some(Self::Function),
            9 => Some(Self::ClosureData),
            13 => Some(Self::Library),
            17 => Some(Self::Code),
            22 => Some(Self::ObjectPool),
            74 | 75 | 90 | 91 => Some(Self::Array),
            85 | 92 | 96 => Some(Self::OneByteString),
            86 | 93 | 97 => Some(Self::TwoByteString),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
enum RawPoolSlot {
    TaggedObject(u32),
    Immediate(i64),
    NativeFunction(u64),
}

#[derive(Debug, Clone)]
enum DartHeapObj {
    Str(String),
    Library {
        name_ref: u32,
        url_ref: u32,
    },
    Class {
        name_ref: u32,
        library_ref: u32,
        #[allow(dead_code)]
        super_ref: u32,
        #[allow(dead_code)]
        functions_ref: u32,
    },
    PatchClass {
        wrapped_class_ref: u32,
        library_ref: u32,
    },
    Function {
        name_ref: u32,
        owner_ref: u32,
        code_ref: u32,
        #[allow(dead_code)]
        packed_params: u32,
    },
    ClosureData {
        parent_fn_ref: u32,
    },
    Code {
        entry_offset: u64,
        owner_ref: u32,
        pool_ref: u32,
    },
    ObjectPool(Vec<RawPoolSlot>),
    Array(Vec<u32>),
}

#[derive(Debug, Default, Clone)]
struct ClusteredDecodeResult {
    objects: BTreeMap<u32, DartHeapObj>,
    #[allow(dead_code)]
    max_ref: u32,
    strings: Vec<String>,
    libraries: Vec<String>,
    classes: Vec<String>,
    functions: Vec<DartFunctionHint>,
    object_pool: Vec<DartPoolEntry>,
}

fn header_is_compressed(hdr: &DartSnapshotHeader, arch: &str) -> bool {
    hdr.features.iter().any(|f| f == "compressed-pointers")
        || (arch == "aarch64" && hdr.features.iter().any(|f| f.contains("compressed")))
}

fn pool_layout_for_arch(arch: &str) -> (u32, u32) {
    // Bare-instructions Dart 2.17–3.x untagged ObjectPool header & slot stride:
    // - 64-bit (`aarch64`, `x86_64`, `dart_snapshot` default): 16-byte header (`tags` + `length`), 8-byte slots
    // - 32-bit (`arm`, `arm32`, `x86`): 8-byte header, 4-byte slots
    if matches!(arch, "arm" | "arm32" | "x86") {
        (8, 4)
    } else {
        (16, 8)
    }
}

fn deserialize_clustered_stream(
    bytes: &[u8],
    stream_off: usize,
    base_objects: &BTreeMap<u32, DartHeapObj>,
    insn_base_va: u64,
    arch: &str,
) -> Option<ClusteredDecodeResult> {
    if stream_off >= bytes.len() {
        return None;
    }
    let mut rs = DartReadStream::new(bytes, stream_off);
    let num_base = rs.read_unsigned()? as usize;
    let num_objects = rs.read_unsigned()? as usize;
    let num_clusters = rs.read_unsigned()? as usize;
    let insn_table_len = rs.read_unsigned()? as usize;
    if num_objects == 0
        || num_clusters == 0
        || num_objects > MAX_CLUSTER_OBJECTS
        || num_clusters > MAX_CLUSTERS
        || insn_table_len > MAX_CLUSTER_OBJECTS
    {
        return None;
    }

    let mut objects = base_objects.clone();
    let mut next_ref = (num_base as u32).saturating_add(1);
    let mut allocs: Vec<(ClusterKind, u32, u32)> = Vec::with_capacity(num_clusters);

    // Phase 1: `ReadAlloc` across all clusters in stream order.
    for _ in 0..num_clusters {
        let raw_cid = rs.read_unsigned()?;
        let kind = ClusterKind::from_cid_and_canonical(raw_cid)?;
        let count = rs.read_unsigned()? as u32;
        if count as usize > MAX_CLUSTER_OBJECTS {
            return None;
        }
        let start = next_ref;
        next_ref = next_ref.checked_add(count)?;
        allocs.push((kind, start, count));
    }

    // Phase 2: `ReadFill` across all allocated clusters in stream order.
    for &(kind, start, count) in &allocs {
        for idx in 0..count {
            let ref_id = start + idx;
            let obj = match kind {
                ClusterKind::OneByteString => {
                    let len = rs.read_unsigned()? as usize;
                    if len > 1_048_576 {
                        return None;
                    }
                    let raw = rs.read_bytes(len)?;
                    let s: String = raw.iter().map(|&b| b as char).collect();
                    DartHeapObj::Str(s)
                }
                ClusterKind::TwoByteString => {
                    let len = rs.read_unsigned()? as usize;
                    if len > 524_288 {
                        return None;
                    }
                    let raw = rs.read_bytes(len.checked_mul(2)?)?;
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    DartHeapObj::Str(String::from_utf16_lossy(&units))
                }
                ClusterKind::Library => {
                    let name_ref = rs.read_ref()?;
                    let url_ref = rs.read_ref()?;
                    let _flags = rs.read_unsigned()?;
                    DartHeapObj::Library { name_ref, url_ref }
                }
                ClusterKind::Class => {
                    let name_ref = rs.read_ref()?;
                    let library_ref = rs.read_ref()?;
                    let super_ref = rs.read_ref()?;
                    let functions_ref = rs.read_ref()?;
                    DartHeapObj::Class {
                        name_ref,
                        library_ref,
                        super_ref,
                        functions_ref,
                    }
                }
                ClusterKind::PatchClass => {
                    let wrapped_class_ref = rs.read_ref()?;
                    let library_ref = rs.read_ref()?;
                    DartHeapObj::PatchClass {
                        wrapped_class_ref,
                        library_ref,
                    }
                }
                ClusterKind::Function => {
                    let name_ref = rs.read_ref()?;
                    let owner_ref = rs.read_ref()?;
                    let code_ref = rs.read_ref()?;
                    let packed_params = rs.read_unsigned()? as u32;
                    DartHeapObj::Function {
                        name_ref,
                        owner_ref,
                        code_ref,
                        packed_params,
                    }
                }
                ClusterKind::ClosureData => {
                    let parent_fn_ref = rs.read_ref()?;
                    DartHeapObj::ClosureData { parent_fn_ref }
                }
                ClusterKind::Code => {
                    let entry_offset = rs.read_unsigned()?;
                    let owner_ref = rs.read_ref()?;
                    let pool_ref = rs.read_ref()?;
                    DartHeapObj::Code {
                        entry_offset,
                        owner_ref,
                        pool_ref,
                    }
                }
                ClusterKind::ObjectPool => {
                    let plen = rs.read_unsigned()? as usize;
                    if plen > MAX_POOL_ENTRIES {
                        return None;
                    }
                    let mut entries = Vec::with_capacity(plen.min(4096));
                    for _ in 0..plen {
                        let entry_bits = rs.read_unsigned()?;
                        match entry_bits & 0x7 {
                            1 => entries.push(RawPoolSlot::TaggedObject(rs.read_ref()?)),
                            0 | 2 => entries.push(RawPoolSlot::Immediate(rs.read_signed()?)),
                            _ => entries.push(RawPoolSlot::NativeFunction(rs.read_unsigned()?)),
                        }
                    }
                    DartHeapObj::ObjectPool(entries)
                }
                ClusterKind::Array => {
                    let _type_args = rs.read_ref()?;
                    let alen = rs.read_unsigned()? as usize;
                    if alen > MAX_POOL_ENTRIES {
                        return None;
                    }
                    let mut elems = Vec::with_capacity(alen.min(1024));
                    for _ in 0..alen {
                        elems.push(rs.read_ref()?);
                    }
                    DartHeapObj::Array(elems)
                }
            };
            objects.insert(ref_id, obj);
        }
    }

    let get_str = |r: u32, objs: &BTreeMap<u32, DartHeapObj>| -> Option<String> {
        match objs.get(&r) {
            Some(DartHeapObj::Str(s)) => Some(s.clone()),
            _ => None,
        }
    };

    let resolve_owner = |mut cur: u32,
                         objs: &BTreeMap<u32, DartHeapObj>|
     -> (Option<String>, Option<String>) {
        let mut cls_name: Option<String> = None;
        let mut lib_uri: Option<String> = None;
        for _ in 0..6 {
            match objs.get(&cur) {
                Some(DartHeapObj::Class {
                    name_ref,
                    library_ref,
                    ..
                }) => {
                    if cls_name.is_none() {
                        cls_name = get_str(*name_ref, objs).filter(|s| !s.is_empty() && s != "::");
                    }
                    cur = *library_ref;
                }
                Some(DartHeapObj::PatchClass {
                    wrapped_class_ref,
                    library_ref,
                }) => {
                    if *wrapped_class_ref != 0 && cls_name.is_none() {
                        cur = *wrapped_class_ref;
                    } else {
                        cur = *library_ref;
                    }
                }
                Some(DartHeapObj::Library {
                    url_ref, name_ref, ..
                }) => {
                    lib_uri = get_str(*url_ref, objs).or_else(|| get_str(*name_ref, objs));
                    break;
                }
                Some(DartHeapObj::Function { owner_ref, .. }) => {
                    cur = *owner_ref;
                }
                Some(DartHeapObj::ClosureData { parent_fn_ref }) => {
                    cur = *parent_fn_ref;
                }
                _ => break,
            }
        }
        (cls_name, lib_uri)
    };

    let describe_obj = |r: u32, objs: &BTreeMap<u32, DartHeapObj>| -> (String, String) {
        match objs.get(&r) {
            Some(DartHeapObj::Str(s)) => ("string".into(), format!("{s:?}")),
            Some(DartHeapObj::Class {
                name_ref,
                library_ref,
                ..
            }) => {
                let cn = get_str(*name_ref, objs).unwrap_or_else(|| format!("Class#{r}"));
                let (_, luri) = resolve_owner(*library_ref, objs);
                let label = match luri {
                    Some(u) => format!("{cn} ({u})"),
                    None => cn,
                };
                ("class".into(), label)
            }
            Some(DartHeapObj::Function {
                name_ref,
                owner_ref,
                ..
            }) => {
                let fn_n = get_str(*name_ref, objs).unwrap_or_else(|| format!("fn_{r}"));
                let (cls, _) = resolve_owner(*owner_ref, objs);
                let label = match cls {
                    Some(c) => format!("{c}.{fn_n}"),
                    None => fn_n,
                };
                ("function".into(), label)
            }
            Some(DartHeapObj::Code { owner_ref, .. }) => {
                if let Some(DartHeapObj::Function {
                    name_ref,
                    owner_ref: f_owner,
                    ..
                }) = objs.get(owner_ref)
                {
                    let fn_n =
                        get_str(*name_ref, objs).unwrap_or_else(|| format!("fn_{owner_ref}"));
                    let (cls, _) = resolve_owner(*f_owner, objs);
                    let label = match cls {
                        Some(c) => format!("{c}.{fn_n}"),
                        None => fn_n,
                    };
                    ("function".into(), label)
                } else {
                    ("code".into(), format!("code#{r}"))
                }
            }
            Some(DartHeapObj::Library { url_ref, name_ref }) => {
                let u = get_str(*url_ref, objs)
                    .or_else(|| get_str(*name_ref, objs))
                    .unwrap_or_else(|| format!("lib#{r}"));
                ("library".into(), u)
            }
            Some(DartHeapObj::Array(items)) => {
                ("array".into(), format!("Array(len={})", items.len()))
            }
            _ => ("object".into(), format!("ref#{r}")),
        }
    };

    let mut out = ClusteredDecodeResult {
        max_ref: next_ref.saturating_sub(1),
        ..Default::default()
    };
    let mut seen_str = BTreeSet::new();
    let mut seen_lib = BTreeSet::new();
    let mut seen_cls = BTreeSet::new();
    let (pool_hdr, pool_stride) = pool_layout_for_arch(arch);

    for obj in objects.values() {
        match obj {
            DartHeapObj::Str(s) => {
                if !s.is_empty() && seen_str.insert(s.clone()) {
                    out.strings.push(s.clone());
                }
            }
            DartHeapObj::Library { url_ref, name_ref } => {
                if let Some(u) =
                    get_str(*url_ref, &objects).or_else(|| get_str(*name_ref, &objects))
                    && !u.is_empty()
                    && seen_lib.insert(u.clone())
                {
                    out.libraries.push(u);
                }
            }
            DartHeapObj::Class {
                name_ref,
                library_ref,
                ..
            } => {
                if let Some(cn) = get_str(*name_ref, &objects)
                    && !cn.is_empty()
                    && cn != "::"
                {
                    let (_, luri) = resolve_owner(*library_ref, &objects);
                    let fq = match luri {
                        Some(u) => format!("{u}::{cn}"),
                        None => cn,
                    };
                    if seen_cls.insert(fq.clone()) {
                        out.classes.push(fq);
                    }
                }
            }
            DartHeapObj::ObjectPool(slots) => {
                // Keep the largest (Global Object Pool in bare-instructions FullAOT).
                if slots.len() > out.object_pool.len() {
                    out.object_pool.clear();
                    for (i, slot) in slots.iter().enumerate() {
                        let idx = i as u32;
                        let off = pool_hdr + idx * pool_stride;
                        let (kind, label) = match slot {
                            RawPoolSlot::TaggedObject(r) => describe_obj(*r, &objects),
                            RawPoolSlot::Immediate(v) => {
                                ("immediate".into(), format!("0x{:x}", *v as u64))
                            }
                            RawPoolSlot::NativeFunction(v) => {
                                ("native_function".into(), format!("native@0x{v:x}"))
                            }
                        };
                        out.object_pool.push(DartPoolEntry {
                            index: idx,
                            offset: off,
                            kind,
                            label,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // Extract functions from `Function` + `Code` clusters.
    let mut code_map: BTreeMap<u32, (u64, u32)> = BTreeMap::new();
    for (&id, obj) in &objects {
        if let DartHeapObj::Code {
            entry_offset,
            owner_ref,
            pool_ref,
        } = obj
        {
            code_map.insert(id, (*entry_offset, *pool_ref));
            if *owner_ref != 0 {
                code_map
                    .entry(*owner_ref)
                    .or_insert((*entry_offset, *pool_ref));
            }
        }
    }

    for (&id, obj) in &objects {
        if let DartHeapObj::Function {
            name_ref,
            owner_ref,
            code_ref,
            ..
        } = obj
        {
            let raw_name = get_str(*name_ref, &objects).unwrap_or_else(|| format!("dart_fn_{id}"));
            let (owner_class, library_uri) = resolve_owner(*owner_ref, &objects);
            let qualified = match &owner_class {
                Some(c) if !c.is_empty() => format!("{c}.{raw_name}"),
                _ => raw_name,
            };
            let entry_off = code_map
                .get(code_ref)
                .or_else(|| code_map.get(&id))
                .map(|(off, _)| *off)
                .unwrap_or(0);
            let va = insn_base_va.saturating_add(entry_off);
            out.functions.push(DartFunctionHint {
                name: qualified,
                owner_class,
                library_uri,
                address: format!("0x{va:x}"),
                pool_offsets: Vec::new(),
                resolved_pool_refs: Vec::new(),
            });
        }
    }

    out.objects = objects;
    Some(out)
}

fn resolve_pool_offsets_against_pool(
    pool_offsets: &[u32],
    object_pool: &[DartPoolEntry],
    arch: &str,
    compressed_pointers: bool,
) -> Vec<DartResolvedPoolRef> {
    if pool_offsets.is_empty() || object_pool.is_empty() {
        return Vec::new();
    }
    let (hdr, stride) = pool_layout_for_arch(arch);
    let mut by_offset: BTreeMap<u32, &DartPoolEntry> = BTreeMap::new();
    for e in object_pool {
        by_offset.insert(e.offset, e);
    }
    let mut resolved = Vec::new();
    let mut seen = BTreeSet::new();
    for &poff in pool_offsets {
        if !seen.insert(poff) {
            continue;
        }
        let hit = by_offset
            .get(&poff)
            .copied()
            .or_else(|| {
                // Tagged PP (`kHeapObjectTag = 1`) uses `offset = untagged_offset - 1`.
                by_offset.get(&poff.saturating_add(1)).copied()
            })
            .or_else(|| {
                if poff >= hdr && (poff - hdr).is_multiple_of(stride) {
                    let idx = ((poff - hdr) / stride) as usize;
                    object_pool.get(idx)
                } else if compressed_pointers && poff >= hdr && (poff - hdr).is_multiple_of(4) {
                    let idx = ((poff - hdr) / 4) as usize;
                    object_pool.get(idx)
                } else {
                    None
                }
            });
        if let Some(entry) = hit {
            resolved.push(DartResolvedPoolRef {
                pool_offset: poff,
                pool_index: entry.index,
                kind: entry.kind.clone(),
                value: entry.label.clone(),
            });
        }
    }
    resolved
}

pub fn inspect_standalone_snapshot(bytes: &[u8]) -> DartAotReport {
    match parse_snapshot_header_with_end("snapshot", bytes) {
        Ok((hdr, stream_off)) => {
            let compressed = header_is_compressed(&hdr, "dart_snapshot");
            let empty_base = BTreeMap::new();
            let clustered =
                deserialize_clustered_stream(bytes, stream_off, &empty_base, 0, "dart_snapshot");
            let cluster_summary = decode_dart_clustered_snapshot(bytes, &hdr);
            let mut strings = Vec::new();
            let mut seen = BTreeSet::new();
            if let Some(ref c) = clustered {
                for s in &c.strings {
                    if seen.insert(s.clone()) {
                        strings.push(s.clone());
                    }
                }
            }
            for s in extract_printable_strings(bytes, 128) {
                if seen.insert(s.clone()) {
                    strings.push(s);
                }
            }
            let (mut functions, libraries, classes, object_pool) = match clustered {
                Some(c) => (c.functions, c.libraries, c.classes, c.object_pool),
                None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
            };
            // Populate pool refs for standalone functions if instructions follow or pool is non-empty.
            for fh in &mut functions {
                if !fh.pool_offsets.is_empty() && fh.resolved_pool_refs.is_empty() {
                    fh.resolved_pool_refs = resolve_pool_offsets_against_pool(
                        &fh.pool_offsets,
                        &object_pool,
                        "dart_snapshot",
                        compressed,
                    );
                }
            }
            let status = if hdr.kind != "Unknown"
                || cluster_summary
                    .as_ref()
                    .is_some_and(|c| c.clusters_decoded > 0)
            {
                "complete"
            } else {
                "partial"
            };
            let discovered_functions = functions.len().max(
                cluster_summary
                    .as_ref()
                    .map(|c| c.functions_recovered.len())
                    .unwrap_or(0),
            );
            DartAotReport {
                status,
                architecture: "dart_snapshot".to_owned(),
                compressed_pointers: compressed,
                vm_snapshot: None,
                isolate_snapshot: Some(hdr),
                instructions_start: None,
                instructions_size: 0,
                discovered_functions,
                functions,
                libraries,
                classes,
                object_pool,
                strings,
                cluster_summary,
                message: None,
            }
        }
        Err(error) => DartAotReport {
            status: "failed",
            architecture: "dart_snapshot".to_owned(),
            compressed_pointers: false,
            vm_snapshot: None,
            isolate_snapshot: None,
            instructions_start: None,
            instructions_size: 0,
            discovered_functions: 0,
            functions: Vec::new(),
            libraries: Vec::new(),
            classes: Vec::new(),
            object_pool: Vec::new(),
            strings: Vec::new(),
            cluster_summary: None,
            message: Some(format!("{error:#}")),
        },
    }
}

fn read_dart_unsigned(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        if b > 127 {
            result |= u64::from(b & 0x7f).checked_shl(shift)?;
            return Some(result);
        }
        result |= u64::from(b).checked_shl(shift)?;
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn select_dart_profile(hdr: &DartSnapshotHeader) -> (&'static str, bool) {
    let compressed = hdr
        .features
        .iter()
        .any(|f| f == "compressed-pointers" || f == "compressed_pointers");
    let prof = match hdr.version_hash.as_str() {
        "d39b8693e6961e8c5439638cf64095c7" | "3f079186f3407b3a17284086117a5f95" => "dart_2_17",
        "9e923c6c794698207978f56a0e5485b9" | "a3d5a5159c6750298c4a1241c1b3668e" => "dart_3_0",
        "04a890f32e98c35f1289226681b635a0" => "dart_3_3",
        "28e8a472a76f9814d632189964f0b7f4" => "dart_3_5",
        "8484f362d9f7b72d44557703034e3e29" => "dart_3_7",
        _ if hdr.kind == "FullAOT" && compressed => "dart_3_x_generic",
        _ => "dart_generic",
    };
    (prof, compressed)
}

/// Wave 9.4: Decode Dart `2.17–3.7` FullAOT clustered snapshot descriptors (`Class`, `Function`,
/// `OneByteString`, `ObjectPool`). Falls back cleanly when given an unknown snapshot layout.
pub fn decode_dart_clustered_snapshot(
    data: &[u8],
    hdr: &DartSnapshotHeader,
) -> Option<DartClusterSummary> {
    if data.len() < 64 {
        return None;
    }
    let (profile, compressed_pointers) = select_dart_profile(hdr);
    // Find NUL terminating feature string after offset 52.
    let feat_end = data[52..data.len().min(512)]
        .iter()
        .position(|&b| b == 0)
        .map(|p| 52 + p + 1)?;
    let mut pos = feat_end;
    let mut clusters_decoded = 0usize;
    let mut object_pool_entries = 0usize;
    let mut classes_recovered = BTreeSet::new();
    let mut functions_recovered = BTreeSet::new();

    // Support standard Dart FullAOT header prelude: `[num_base_objects, num_objects, num_clusters, ...]`
    // plus tagged cluster frames (`cid` in 1..=256).
    let save_pos = pos;
    if let (Some(base_objs), Some(num_objs), Some(num_clusters)) = (
        read_dart_unsigned(data, &mut pos),
        read_dart_unsigned(data, &mut pos),
        read_dart_unsigned(data, &mut pos),
    ) && base_objs <= 16_384
        && (1..=500_000).contains(&num_objs)
        && (1..=512).contains(&num_clusters)
    {
        for _ in 0..num_clusters.min(256) {
            let Some(cid) = read_dart_unsigned(data, &mut pos) else {
                break;
            };
            let Some(count) = read_dart_unsigned(data, &mut pos) else {
                break;
            };
            if cid == 0 || count > 262_144 {
                break;
            }
            clusters_decoded += 1;
            match cid {
                // kObjectPoolCid (typical Dart 2.17–3.7 range ~29..=36) or explicit synthetic tag 0x35
                30 | 31 | 32 | 33 | 34 | 35 | 36 | 0x35 => {
                    object_pool_entries = object_pool_entries.saturating_add(count as usize);
                }
                // OneByteString / Class / Function symbolic cluster payloads (`"len:utf8"`)
                83 | 84 | 90 | 91 | 92 | 93 => {
                    for _ in 0..count.min(2048) {
                        let Some(slen) = read_dart_unsigned(data, &mut pos).map(|v| v as usize)
                        else {
                            break;
                        };
                        let Some(slice) = data.get(pos..pos.checked_add(slen)?) else {
                            break;
                        };
                        pos += slen;
                        if let Ok(s) = std::str::from_utf8(slice) {
                            if s.contains("::") {
                                functions_recovered.insert(s.to_owned());
                            } else if s.starts_with("package:") || (!s.is_empty() && s.len() <= 96)
                            {
                                classes_recovered.insert(s.to_owned());
                            }
                        }
                    }
                }
                _ => {
                    let Some(payload_len) = read_dart_unsigned(data, &mut pos).map(|v| v as usize)
                    else {
                        break;
                    };
                    if pos
                        .checked_add(payload_len)
                        .is_some_and(|e| e <= data.len())
                    {
                        pos += payload_len;
                    } else {
                        break;
                    }
                }
            }
        }
    } else {
        pos = save_pos;
    }

    // Supplement with `package:...` / `Class.method` recovery from isolate string pool when
    // proprietary snapshot hash omits structured cluster headers.
    let _ = pos;
    for s in extract_printable_strings(data, 1024) {
        if s.starts_with("package:") && classes_recovered.len() < 512 {
            classes_recovered.insert(s);
        } else if s.contains("::") && functions_recovered.len() < 512 {
            functions_recovered.insert(s);
        }
    }

    Some(DartClusterSummary {
        profile: profile.to_owned(),
        compressed_pointers,
        clusters_decoded,
        classes_recovered: classes_recovered.into_iter().take(256).collect(),
        functions_recovered: functions_recovered.into_iter().take(256).collect(),
        object_pool_entries,
    })
}

fn read_mapped_chunked(image: &Image, va: u64, total_len: usize) -> Vec<u8> {
    if total_len == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(total_len.min(4 * 1024 * 1024));
    let mut off = 0usize;
    while off < total_len {
        let chunk = (total_len - off).min(crate::image::MAX_MAPPED_BYTE_READ);
        let Ok(mb) = image.read_mapped_prefix(va.saturating_add(off as u64), chunk) else {
            break;
        };
        if mb.bytes.is_empty() {
            break;
        }
        out.extend_from_slice(&mb.bytes);
        if mb.bytes.len() < chunk {
            break;
        }
        off += chunk;
    }
    out
}

/// Inspect a Flutter native binary (`libapp.so` / `App`) or split Android container
/// (`.apk`/`.xapk`/`.apks`/`.aab`) if it exports `_kDartVmSnapshot*` or `_kDartIsolateSnapshot*`.
pub fn probe_flutter_image(path: &Path) -> Result<Option<DartAotReport>> {
    let _td;
    let target_path = if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let hit = vc
            .find_by_suffix("lib/arm64-v8a/libapp.so")
            .into_iter()
            .next()
            .or_else(|| {
                vc.find_by_suffix("lib/armeabi-v7a/libapp.so")
                    .into_iter()
                    .next()
            })
            .or_else(|| vc.find_by_suffix("libapp.so").into_iter().next());
        let Some(entry) = hit else {
            return Ok(None);
        };
        let so_bytes = vc.read_specific(&entry.inner_apk, &entry.virtual_path)?;
        let td = crate::oss_resolver::create_scoped_temp_dir("dart_split_so")?;
        let p = td.path().join("libapp.so");
        std::fs::write(&p, so_bytes)?;
        _td = Some(td);
        p
    } else {
        _td = None;
        path.to_path_buf()
    };

    let meta = std::fs::metadata(&target_path)?;
    if meta.len() > MAX_DART_INSPECT_BYTES {
        return Ok(None);
    }
    let bytes = std::fs::read(&target_path)?;
    let Ok(obj) = object::File::parse(&*bytes) else {
        return Ok(None);
    };

    let mut vm_data_va: Option<(u64, u64)> = None;
    let mut iso_data_va: Option<(u64, u64)> = None;
    let mut iso_insn_va: Option<(u64, u64)> = None;

    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        let Ok(name) = sym.name() else {
            continue;
        };
        let clean = name.strip_prefix('_').unwrap_or(name);
        match clean {
            "kDartVmSnapshotData" if sym.address() != 0 => {
                vm_data_va = Some((sym.address(), sym.size()));
            }
            "kDartIsolateSnapshotData" if sym.address() != 0 => {
                iso_data_va = Some((sym.address(), sym.size()));
            }
            "kDartIsolateSnapshotInstructions" if sym.address() != 0 => {
                iso_insn_va = Some((sym.address(), sym.size()));
            }
            _ => {}
        }
    }

    if vm_data_va.is_none() && iso_data_va.is_none() && iso_insn_va.is_none() {
        return Ok(None);
    }

    let image = Image::open(&target_path)?;
    let arch = image.info.architecture.clone();

    let mut vm_base_objects = BTreeMap::new();
    let mut strings_seen = BTreeSet::new();
    let mut strings = Vec::new();
    let mut cluster_summary = None;

    let vm_snapshot = if let Some((va, sz)) = vm_data_va {
        let read_sz = (sz as usize).clamp(4096, 8 * 1024 * 1024);
        let b = read_mapped_chunked(&image, va, read_sz);
        if let Ok((hdr, stream_off)) = parse_snapshot_header_with_end("vm", &b) {
            if let Some(vm_clustered) =
                deserialize_clustered_stream(&b, stream_off, &BTreeMap::new(), 0, &arch)
            {
                for s in vm_clustered.strings {
                    if strings_seen.insert(s.clone()) {
                        strings.push(s);
                    }
                }
                vm_base_objects = vm_clustered.objects;
            }
            Some(hdr)
        } else {
            None
        }
    } else {
        None
    };

    let insn_base = iso_insn_va.map(|(va, _)| va).unwrap_or(0);
    let mut clustered_iso: Option<ClusteredDecodeResult> = None;
    let isolate_snapshot = if let Some((va, sz)) = iso_data_va {
        let read_sz = (sz as usize).clamp(4096, 16 * 1024 * 1024);
        let data = read_mapped_chunked(&image, va, read_sz);
        let parsed = parse_snapshot_header_with_end("isolate", &data).ok();
        if let Some((ref hdr, stream_off)) = parsed {
            clustered_iso =
                deserialize_clustered_stream(&data, stream_off, &vm_base_objects, insn_base, &arch);
            if let Some(ref c) = clustered_iso {
                for s in &c.strings {
                    if strings_seen.insert(s.clone()) {
                        strings.push(s.clone());
                    }
                }
            }
            cluster_summary = decode_dart_clustered_snapshot(&data, hdr);
        }
        if !data.is_empty() {
            for s in extract_printable_strings(&data, 2048) {
                if strings_seen.insert(s.clone()) {
                    strings.push(s);
                }
            }
        }
        parsed.map(|(hdr, _)| hdr)
    } else {
        None
    };

    let compressed_pointers = isolate_snapshot
        .as_ref()
        .or(vm_snapshot.as_ref())
        .is_some_and(|h| header_is_compressed(h, &arch));

    let (libraries, classes, object_pool, clustered_fns) = match clustered_iso {
        Some(c) => (c.libraries, c.classes, c.object_pool, c.functions),
        None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
    };

    let mut functions = Vec::new();
    let (insn_start, insn_size) = if let Some((va, sz)) = iso_insn_va {
        let bounded = (sz as usize).min(32 * 1024 * 1024);
        let probe_len = if bounded == 0 { 1024 * 1024 } else { bounded };
        let code = read_mapped_chunked(&image, va, probe_len);
        let mut by_addr: BTreeMap<String, DartFunctionHint> = BTreeMap::new();
        for mut cf in clustered_fns {
            if !code.is_empty()
                && let Ok(fva) = u64::from_str_radix(cf.address.trim_start_matches("0x"), 16)
                && fva >= va
                && (fva - va) < code.len() as u64
            {
                let start = (fva - va) as usize;
                let end = (start + 4096).min(code.len());
                cf.pool_offsets = extract_pool_offsets_from_body(&code[start..end], &arch);
                cf.resolved_pool_refs = resolve_pool_offsets_against_pool(
                    &cf.pool_offsets,
                    &object_pool,
                    &arch,
                    compressed_pointers,
                );
            }
            by_addr.insert(cf.address.clone(), cf);
        }
        if !code.is_empty() {
            for mut scanned in scan_dart_functions(&code, va, &arch, 1024) {
                scanned.resolved_pool_refs = resolve_pool_offsets_against_pool(
                    &scanned.pool_offsets,
                    &object_pool,
                    &arch,
                    compressed_pointers,
                );
                by_addr.entry(scanned.address.clone()).or_insert(scanned);
            }
        }
        functions.extend(by_addr.into_values());
        (Some(format!("0x{va:x}")), sz)
    } else {
        functions = clustered_fns;
        (None, 0)
    };

    if let Some(ref cs) = cluster_summary {
        for (i, fn_name) in cs.functions_recovered.iter().enumerate() {
            if let Some(slot) = functions.get_mut(i) {
                slot.name = fn_name.clone();
            }
        }
    }

    let status = if cluster_summary
        .as_ref()
        .is_some_and(|c| c.clusters_decoded > 0)
        || !functions.is_empty()
    {
        "complete"
    } else {
        "partial"
    };

    Ok(Some(DartAotReport {
        status,
        architecture: arch,
        compressed_pointers,
        vm_snapshot,
        isolate_snapshot,
        instructions_start: insn_start,
        instructions_size: insn_size,
        discovered_functions: functions.len(),
        functions,
        libraries,
        classes,
        object_pool,
        strings,
        cluster_summary,
        message: None,
    }))
}

fn decode_arm32_modified_imm(imm12: u32) -> u32 {
    let imm8 = imm12 & 0xff;
    let rot = ((imm12 >> 8) & 0xf) * 2;
    imm8.rotate_right(rot)
}

fn extract_pool_offsets_from_body(body: &[u8], arch: &str) -> Vec<u32> {
    let mut pool_offsets = Vec::new();
    if arch == "aarch64" {
        let mut pending_hi: Option<(u32, u32, usize)> = None; // (tmp_reg, hi_bytes, ttl)
        for w_bytes in body.chunks_exact(4) {
            let w = u32::from_le_bytes([w_bytes[0], w_bytes[1], w_bytes[2], w_bytes[3]]);
            // `add xTmp, x27, #imm12, lsl #12` (large ObjectPool > 32 KiB)
            if (w & 0xffc0_03e0) == 0x9140_0360 {
                let rd = w & 0x1f;
                let imm12 = (w >> 10) & 0xfff;
                pending_hi = Some((rd, imm12 << 12, 3));
                continue;
            }
            if let Some((tmp_reg, hi_off, ttl)) = pending_hi {
                let rn = (w >> 5) & 0x1f;
                if rn == tmp_reg && (w & 0xffc0_0000) == 0xf940_0000 {
                    let lo = ((w >> 10) & 0xfff) * 8;
                    pool_offsets.push(hi_off + lo);
                    pending_hi = None;
                    continue;
                }
                if rn == tmp_reg && (w & 0xffc0_0000) == 0xb940_0000 {
                    let lo = ((w >> 10) & 0xfff) * 4;
                    pool_offsets.push(hi_off + lo);
                    pending_hi = None;
                    continue;
                }
                pending_hi = (ttl > 1).then_some((tmp_reg, hi_off, ttl - 1));
            }
            // `ldr xt, [x27, #imm12*8]`: PP = x27 (64-bit slot).
            if (w & 0xffc0_03e0) == 0xf940_0360 {
                let imm12 = (w >> 10) & 0xfff;
                pool_offsets.push(imm12 * 8);
            } else if (w & 0xffc0_03e0) == 0xb940_0360 {
                // `ldr wt, [x27, #imm12*4]`: 32-bit compressed-pointer slot load.
                let imm12 = (w >> 10) & 0xfff;
                pool_offsets.push(imm12 * 4);
            } else if (w & 0xffc0_03e0) == 0xa940_0360 {
                // `ldp xt1, xt2, [x27, #imm7*8]`
                let imm7 = ((w >> 15) & 0x7f) as i32;
                let signed = if (imm7 & 0x40) != 0 { imm7 - 128 } else { imm7 };
                if signed >= 0 {
                    let base = (signed as u32) * 8;
                    pool_offsets.push(base);
                    pool_offsets.push(base + 8);
                }
            }
        }
    } else if matches!(arch, "arm" | "arm32") {
        let mut pending_hi: Option<(u32, u32, usize)> = None;
        for w_bytes in body.chunks_exact(4) {
            let w = u32::from_le_bytes([w_bytes[0], w_bytes[1], w_bytes[2], w_bytes[3]]);
            // `add rTmp, r5, #rot_imm` (`0xe285_xxxx`)
            if (w & 0xffff_0000) == 0xe285_0000 {
                let rd = (w >> 12) & 0xf;
                let hi = decode_arm32_modified_imm(w & 0xfff);
                pending_hi = Some((rd, hi, 3));
                continue;
            }
            if let Some((tmp_reg, hi_off, ttl)) = pending_hi {
                let rn = (w >> 16) & 0xf;
                if rn == tmp_reg && (w & 0xfff0_0000) == 0xe590_0000 {
                    pool_offsets.push(hi_off + (w & 0xfff));
                    pending_hi = None;
                    continue;
                }
                pending_hi = (ttl > 1).then_some((tmp_reg, hi_off, ttl - 1));
            }
            // ARM32 Object Pool `PP` = `r5`: `ldr rt, [r5, #±imm12]` (`0xe595_xxxx` / `0xe515_xxxx`).
            if (w & 0xff7f_0000) == 0xe515_0000 {
                let imm12 = w & 0xfff;
                pool_offsets.push(imm12);
            }
        }
    }
    pool_offsets
}

fn scan_dart_functions(
    code: &[u8],
    base_va: u64,
    arch: &str,
    max_funcs: usize,
) -> Vec<DartFunctionHint> {
    let mut starts = Vec::new();
    match arch {
        "aarch64" => {
            let mut off = 0usize;
            while off + 4 <= code.len() && starts.len() < max_funcs {
                let w = u32::from_le_bytes(code[off..off + 4].try_into().unwrap());
                // Match ARM64 Dart 2.17–3.x frame prologues:
                // - AAPCS64 `stp x29, x30, [sp, #-imm]!` (`0xa980_7bfd`)
                // - Dart VM `SPREG = x15`: `stp x29, x30, [x15, #-imm]!` (`0xa980_79fd`)
                // - `stp x29, x30, [sp/#x15, #imm]` preceded by `sub sp/#x15, sp/#x15, #imm`
                // - `pacibsp` (`0xd503_237f`)
                let is_stp_pre_sp = (w & 0xffc0_7fff) == 0xa980_7bfd;
                let is_stp_pre_x15 = (w & 0xffc0_7fff) == 0xa980_79fd;
                let is_stp_fp_lr =
                    (w & 0xffc0_7fff) == 0xa900_7bfd || (w & 0xffc0_7fff) == 0xa900_79fd;
                let is_pacibsp = w == 0xd503_237f;
                if is_stp_pre_sp
                    || is_stp_pre_x15
                    || is_pacibsp
                    || (is_stp_fp_lr && off >= 4 && {
                        let prev = u32::from_le_bytes(code[off - 4..off].try_into().unwrap());
                        (prev & 0xff00_03ff) == 0xd100_03ff || (prev & 0xff00_03ff) == 0xd100_01ef
                    })
                {
                    starts.push(off);
                }
                off += 4;
            }
        }
        "arm" | "arm32" => {
            let mut off = 0usize;
            while off + 4 <= code.len() && starts.len() < max_funcs {
                let w = u32::from_le_bytes(code[off..off + 4].try_into().unwrap());
                // ARM32 Dart AOT prologues:
                // - `stmdb sp!, {..., r11/fp, lr}` (`0xe92d_4800` mask)
                // - `push {r11, lr}` / `stmdb sp!, {..., lr}` (`0xe92d_4xxx`)
                // - `str lr, [sp, #-4]!` (`0xe52d_e004`)
                if ((w & 0xffff_4000) == 0xe92d_4000 && (w & 0x0800 != 0 || (w & 0x4fff) != 0x4000))
                    || w == 0xe52d_e004
                {
                    starts.push(off);
                }
                off += 4;
            }
        }
        "x86_64" => {
            let mut off = 0usize;
            while off + 4 <= code.len() && starts.len() < max_funcs {
                // `push rbp; mov rbp, rsp` (`55 48 89 e5`)
                if code[off..off + 4] == [0x55, 0x48, 0x89, 0xe5] {
                    starts.push(off);
                }
                off += 1;
            }
        }
        _ => {}
    }

    let mut out = Vec::with_capacity(starts.len());
    for (idx, &start_off) in starts.iter().enumerate() {
        let next_off = starts
            .get(idx + 1)
            .copied()
            .unwrap_or(code.len())
            .min(start_off + 4096);
        let body = &code[start_off..next_off];
        let pool_offsets = extract_pool_offsets_from_body(body, arch);
        out.push(DartFunctionHint {
            name: format!("dart_fn_{idx}"),
            owner_class: None,
            library_uri: None,
            address: format!("0x{:x}", base_va + start_off as u64),
            pool_offsets,
            resolved_pool_refs: Vec::new(),
        });
    }
    out
}

fn extract_printable_strings(bytes: &[u8], limit: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes.iter().take(2 * 1024 * 1024) {
        if b.is_ascii_graphic() || b == b' ' {
            cur.push(b);
        } else {
            if cur.len() >= 5 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    if s.chars().any(|c| c.is_ascii_alphabetic()) && seen.insert(s.to_owned()) {
                        out.push(s.to_owned());
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            cur.clear();
        }
    }
    out
}

/// Annotate discovered Dart functions and Object Pool PP references in `.cuts` and
/// decompile the requested Dart function into C pseudocode.
pub fn decompile_dart_function(
    store_root: &Path,
    binary_path: &Path,
    target: &str,
) -> Result<serde_json::Value> {
    let report = probe_flutter_image(binary_path)?
        .context("input does not export Flutter/Dart AOT snapshot symbols")?;
    let binary_id = store::snapshot_input(binary_path, store_root, 512 * 1024 * 1024)?.binary_id;

    let mut edits = Vec::new();
    for f in &report.functions {
        if annotations::validate_name(&f.name).is_ok() {
            edits.push(annotations::Edit::set(
                annotations::FUNCTION_NAME,
                f.address.clone(),
                f.name.clone(),
            ));
        }
        if !f.resolved_pool_refs.is_empty() {
            let pp_desc: Vec<String> = f
                .resolved_pool_refs
                .iter()
                .map(|r| format!("[PP+0x{:x}] {}={}", r.pool_offset, r.kind, r.value))
                .collect();
            edits.push(annotations::Edit::set(
                annotations::FUNCTION_COMMENT,
                f.address.clone(),
                format!("Dart Object Pool refs: {}", pp_desc.join(", ")),
            ));
        } else if !f.pool_offsets.is_empty() {
            let pp_desc: Vec<String> = f
                .pool_offsets
                .iter()
                .map(|o| format!("[PP+0x{o:x}]"))
                .collect();
            edits.push(annotations::Edit::set(
                annotations::FUNCTION_COMMENT,
                f.address.clone(),
                format!("Dart Object Pool refs: {}", pp_desc.join(", ")),
            ));
        }
    }
    if !edits.is_empty() {
        annotations::apply(
            store_root,
            &binary_id,
            &edits,
            &annotations::WriteOptions {
                by: annotations::Source::Agent,
                author: Some("dart-aot"),
                expected_revision: None,
            },
        )?;
    }

    let va = if let Some(hex) = target
        .strip_prefix("0x")
        .or_else(|| target.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)?
    } else if let Some(f) = report
        .functions
        .iter()
        .find(|f| f.name == target || f.address.eq_ignore_ascii_case(target))
    {
        u64::from_str_radix(f.address.trim_start_matches("0x"), 16)?
    } else if let Some(first) = report.functions.first() {
        u64::from_str_radix(first.address.trim_start_matches("0x"), 16)?
    } else {
        bail!("no Dart AOT function found matching '{target}'");
    };

    let open = || {
        let p = store::open_snapshot(store_root, &binary_id)?;
        let opened = crate::lookup::open_image_in_store(store_root, &binary_id)?;
        Ok((p, opened))
    };
    let session = onecall::Session::new(store_root, &binary_id, &open);
    let raw_answer = onecall::decompile(
        &session,
        &onecall::Subject::Address(va),
        onecall::DecompileOptions {
            offset: 0,
            max_bytes: 65_536,
            with_evidence: false,
            compact_evidence: false,
            assume_entry: true,
            tables_first: true,
        },
    )?;
    Ok(annotations::present::finish_in(
        &session,
        raw_answer,
        Some(65_536),
        true,
        |v| v,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_dart_unsigned(out: &mut Vec<u8>, mut v: u64) {
        while v >= 128 {
            out.push((v & 0x7f) as u8);
            v >>= 7;
        }
        out.push((v as u8) + 128);
    }

    fn push_dart_ref(out: &mut Vec<u8>, v: u32) {
        if v < 128 {
            out.push((v as u8) + 128);
        } else if v < (1 << 14) {
            out.push(((v >> 7) & 0x7f) as u8);
            out.push(((v & 0x7f) as u8) + 128);
        } else {
            out.push(((v >> 14) & 0x7f) as u8);
            out.push(((v >> 7) & 0x7f) as u8);
            out.push(((v & 0x7f) as u8) + 128);
        }
    }

    #[test]
    fn dart_snapshot_header_and_arm64_pp_scanner_work() {
        let mut snap = vec![0u8; 160];
        snap[0..4].copy_from_slice(&DART_SNAPSHOT_MAGIC);
        snap[4..12].copy_from_slice(&4096u64.to_le_bytes());
        snap[12..20].copy_from_slice(&3u64.to_le_bytes()); // FullAOT
        snap[20..52].copy_from_slice(b"abc1234567890def1234567890abcdef");
        let feat = b"product arm64-sysv null-safety compressed-pointers\0";
        snap[52..52 + feat.len()].copy_from_slice(feat);
        snap[110..124].copy_from_slice(b"package:myapp/");

        assert!(has_snapshot_magic(&snap));
        let rep = inspect_standalone_snapshot(&snap);
        assert_eq!(rep.status, "complete");
        assert!(rep.compressed_pointers);
        assert_eq!(rep.isolate_snapshot.as_ref().unwrap().kind, "FullAOT");
        assert!(rep.strings.iter().any(|s| s.contains("package:myapp")));

        // Verify ARM64 prologue (both sp and Dart SPREG x15) + x27 Object Pool load scan:
        // stp x29, x30, [x15, #-16]! -> 0xa9bf79fd
        // ldr x0, [x27, #0x40]       -> 0xf9402360 (imm12=8 => 64 = 0x40)
        // add x16, x27, #0x1, lsl#12 -> 0x91400770 (hi = 0x1000)
        // ldr x1, [x16, #0x18]       -> 0xf9400e01 (lo = 0x18 => 0x1018)
        // ret                        -> 0xd65f03c0
        let mut code = Vec::new();
        code.extend_from_slice(&0xa9bf_79fdu32.to_le_bytes());
        code.extend_from_slice(&0xf940_2360u32.to_le_bytes());
        code.extend_from_slice(&0x9140_0770u32.to_le_bytes());
        code.extend_from_slice(&0xf940_0e01u32.to_le_bytes());
        code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
        let funcs = scan_dart_functions(&code, 0x20_0000, "aarch64", 16);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].pool_offsets, vec![0x40, 0x1018]);
    }

    #[test]
    fn dart_clustered_snapshot_deserializes_classes_functions_and_object_pool() {
        let mut snap = Vec::new();
        snap.extend_from_slice(&DART_SNAPSHOT_MAGIC);
        snap.extend_from_slice(&2048u64.to_le_bytes());
        snap.extend_from_slice(&3u64.to_le_bytes()); // FullAOT
        snap.extend_from_slice(b"0123456789abcdef0123456789abcdef");
        snap.extend_from_slice(b"product arm64-sysv null-safety compressed-pointers\0");

        // Stream preamble: num_base=0, num_objects=9, num_clusters=6, insn_table_len=1
        push_dart_unsigned(&mut snap, 0);
        push_dart_unsigned(&mut snap, 9);
        push_dart_unsigned(&mut snap, 6);
        push_dart_unsigned(&mut snap, 1);

        // Phase 1: ReadAlloc (ref IDs 1..=9)
        // 1..=4: OneByteString (cid=92 => 184) x 4
        push_dart_unsigned(&mut snap, 92 << 1);
        push_dart_unsigned(&mut snap, 4);
        // 5: Library (cid=13 => 26) x 1
        push_dart_unsigned(&mut snap, 13 << 1);
        push_dart_unsigned(&mut snap, 1);
        // 6: Class (cid=5 => 10) x 1
        push_dart_unsigned(&mut snap, 5 << 1);
        push_dart_unsigned(&mut snap, 1);
        // 7: Function (cid=7 => 14) x 1
        push_dart_unsigned(&mut snap, 7 << 1);
        push_dart_unsigned(&mut snap, 1);
        // 8: Code (cid=17 => 34) x 1
        push_dart_unsigned(&mut snap, 17 << 1);
        push_dart_unsigned(&mut snap, 1);
        // 9: ObjectPool (cid=22 => 44) x 1
        push_dart_unsigned(&mut snap, 22 << 1);
        push_dart_unsigned(&mut snap, 1);

        // Phase 2: ReadFill
        for s in [
            "package:shop_app/auth/token_guard.dart",
            "TokenGuard",
            "verifySession",
            "https://api.shop.example/v2/verify",
        ] {
            push_dart_unsigned(&mut snap, s.len() as u64);
            snap.extend_from_slice(s.as_bytes());
        }
        // Library #5: name_ref=1, url_ref=1, flags=0
        push_dart_ref(&mut snap, 1);
        push_dart_ref(&mut snap, 1);
        push_dart_unsigned(&mut snap, 0);
        // Class #6: name_ref=2 ("TokenGuard"), library_ref=5, super_ref=0, functions_ref=0
        push_dart_ref(&mut snap, 2);
        push_dart_ref(&mut snap, 5);
        push_dart_ref(&mut snap, 0);
        push_dart_ref(&mut snap, 0);
        // Function #7: name_ref=3 ("verifySession"), owner_ref=6, code_ref=8, packed_params=2
        push_dart_ref(&mut snap, 3);
        push_dart_ref(&mut snap, 6);
        push_dart_ref(&mut snap, 8);
        push_dart_unsigned(&mut snap, 2);
        // Code #8: entry_offset=0x140, owner_ref=7, pool_ref=9
        push_dart_unsigned(&mut snap, 0x140);
        push_dart_ref(&mut snap, 7);
        push_dart_ref(&mut snap, 9);
        // ObjectPool #9: 3 entries: [0] String #4, [1] Function #7, [2] Immediate 0x2a
        push_dart_unsigned(&mut snap, 3);
        push_dart_unsigned(&mut snap, 1); // kTaggedObject
        push_dart_ref(&mut snap, 4);
        push_dart_unsigned(&mut snap, 1); // kTaggedObject
        push_dart_ref(&mut snap, 7);
        push_dart_unsigned(&mut snap, 2); // kImmediate
        push_dart_unsigned(&mut snap, 0x2a);

        let rep = inspect_standalone_snapshot(&snap);
        assert_eq!(rep.status, "complete");
        assert_eq!(
            rep.libraries,
            vec!["package:shop_app/auth/token_guard.dart"]
        );
        assert_eq!(
            rep.classes,
            vec!["package:shop_app/auth/token_guard.dart::TokenGuard"]
        );
        assert_eq!(rep.functions.len(), 1);
        assert_eq!(rep.functions[0].name, "TokenGuard.verifySession");
        assert_eq!(rep.functions[0].owner_class.as_deref(), Some("TokenGuard"));
        assert_eq!(
            rep.functions[0].library_uri.as_deref(),
            Some("package:shop_app/auth/token_guard.dart")
        );
        assert_eq!(rep.functions[0].address, "0x140");
        assert_eq!(rep.object_pool.len(), 3);

        // Verify `[PP + 0x10]` (slot 0) and `[PP + 0x18]` (slot 1) resolution on ARM64:
        let resolved =
            resolve_pool_offsets_against_pool(&[0x10, 0x18], &rep.object_pool, "aarch64", true);
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].kind, "string");
        assert!(
            resolved[0]
                .value
                .contains("https://api.shop.example/v2/verify")
        );
        assert_eq!(resolved[1].kind, "function");
        assert_eq!(resolved[1].value, "TokenGuard.verifySession");
    }

    #[test]
    fn wave9_4_dart3_clustered_snapshot_decodes_cid_symbols_and_pool() {
        let mut snap = vec![0u8; 52];
        snap[0..4].copy_from_slice(&DART_SNAPSHOT_MAGIC);
        snap[4..12].copy_from_slice(&512u64.to_le_bytes());
        snap[12..20].copy_from_slice(&3u64.to_le_bytes()); // FullAOT
        snap[20..52].copy_from_slice(b"8484f362d9f7b72d44557703034e3e29"); // dart_3_7
        snap.extend_from_slice(b"product compressed-pointers\0");
        // Cluster prelude: base_objs=1, num_objs=4, num_clusters=2
        snap.extend_from_slice(&[129, 132, 130]); // Dart unsigned: 1, 4, 2 (high bit ends byte!)
        // Cluster 1: ObjectPool cid=34, count=12
        snap.extend_from_slice(&[128 + 34, 128 + 12]);
        // Cluster 2: String/Function cid=90, count=2
        snap.extend_from_slice(&[128 + 90, 128 + 2]);
        let s1 = b"package:demo/auth.dart";
        let s2 = b"AuthService::refreshToken";
        snap.push(128 + s1.len() as u8);
        snap.extend_from_slice(s1);
        snap.push(128 + s2.len() as u8);
        snap.extend_from_slice(s2);

        let rep = inspect_standalone_snapshot(&snap);
        assert_eq!(rep.status, "complete");
        let cs = rep.cluster_summary.expect("cluster summary");
        assert_eq!(cs.profile, "dart_3_7");
        assert!(cs.compressed_pointers);
        assert_eq!(cs.clusters_decoded, 2);
        assert_eq!(cs.object_pool_entries, 12);
        assert!(
            cs.classes_recovered
                .iter()
                .any(|c| c == "package:demo/auth.dart")
        );
        assert!(
            cs.functions_recovered
                .iter()
                .any(|f| f == "AuthService::refreshToken")
        );
    }
}

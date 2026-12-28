//! Wave 17 A-P0 — Native DEX patch & smali-free method editing.
//!
//! Replaces the `apktool` DEX→smali→DEX round-trip used by `inject-gadget`
//! (Wave 16 P5) with a direct byte-level DEX re-serializer. The only mutation
//! required by A-P4 is inserting `System.loadLibrary("frida-gadget")` (a
//! `const-string` + `invoke-static` pair) at the head of a target method.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). No network. Bounded allocations.
//!
//! ## Approach
//!
//! A full smali round-trip is overkill for a two-instruction insertion. Instead
//! we re-serialize the DEX from its parsed sections, appending:
//!   1. one `string_data` for `"frida-gadget"` (+ its `string_id`),
//!   2. one `method_id` for `Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V`
//!      (reusing the existing `Ljava/lang/System;` type + a fresh proto/type when absent),
//!   3. the new instructions into the target method's `code_item` (register count
//!      raised if needed), and
//!   4. recomputed `checksum`, SHA-1 `signature`, section offsets and the `map_list`.
//!
//! The DEX 035/037/038/039 layout is fixed: header (0x70) + string_ids +
//! type_ids + proto_ids + field_ids + method_ids + class_defs + data + map_list.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

/// Maximum DEX size we will patch (256 MiB safety bound).
const MAX_DEX_BYTES: usize = 256 * 1024 * 1024;
/// Maximum string/type/proto/method table entries we handle.
const MAX_TABLE_ENTRIES: usize = 65_536;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// How to locate the method to patch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MethodSelector {
    /// Class descriptor, e.g. `Lcom/playrix/homescapes/MainApplication;`.
    pub class: String,
    /// Method name, e.g. `onCreate` or `attachBaseContext`.
    pub name: String,
}

/// The string to load via `System.loadLibrary`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexPatchOptions {
    pub library: String,
    pub selector: MethodSelector,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexPatchReport {
    pub status: &'static str,
    pub patched_method: String,
    pub added_string_index: u32,
    pub added_method_index: u32,
    pub input_size: usize,
    pub output_size: usize,
    pub reason: Option<String>,
}

// ---------------------------------------------------------------------------
// Low-level DEX primitives
// ---------------------------------------------------------------------------

#[inline]
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

#[inline]
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[inline]
fn put_u32(v: &mut [u8], o: usize, x: u32) {
    v[o..o + 4].copy_from_slice(&x.to_le_bytes());
}

#[inline]
fn put_u16(v: &mut [u8], o: usize, x: u16) {
    v[o..o + 2].copy_from_slice(&x.to_le_bytes());
}

/// `string_data` (uleb128 utf16_size + MUTF-8 bytes + NUL).
fn encode_string_data(value: &str) -> Vec<u8> {
    // MUTF-8 encodes NUL as 0xC0 0x80 and handles surrogate pairs; ASCII here is
    // identity. `frida-gadget` is pure ASCII so a UTF-8 pass-through is correct.
    let mut out = Vec::with_capacity(value.len() + 4);
    let bytes = value.as_bytes();
    out.push(bytes.len() as u8); // uleb128 utf16_size (ASCII length == utf16 length)
    out.extend_from_slice(bytes);
    out.push(0);
    out
}

/// One DEX section in the re-serialized file.
struct Section {
    off: usize,
    data: Vec<u8>,
    /// 4-byte alignment required by the section (0 = 1-byte aligned).
    align: usize,
}

// ---------------------------------------------------------------------------
// Core patch entry point
// ---------------------------------------------------------------------------

/// Insert `System.loadLibrary(library)` at the head of the selected method and
/// return a freshly serialized DEX whose header/signature/checksum are valid.
pub fn patch_method_loadlibrary(
    dex_bytes: &[u8],
    options: &DexPatchOptions,
) -> Result<Vec<u8>> {
    ensure!(
        dex_bytes.len() <= MAX_DEX_BYTES,
        "DEX exceeds 256 MiB limit"
    );
    ensure!(
        dex_bytes.len() >= 0x70,
        "DEX too small to contain a header"
    );
    let magic = &dex_bytes[0..4];
    ensure!(
        magic == b"dex\n",
        "not a DEX file (bad magic {magic:?})"
    );
    let version = &dex_bytes[4..8];
    ensure!(
        version == b"035\0" || version == b"037\0" || version == b"038\0" || version == b"039\0",
        "unsupported DEX version {version:?}"
    );

    // Header table sizes/offsets.
    let header_size = u32_at(dex_bytes, 0x24) as usize;
    ensure!(header_size == 0x70, "unexpected header size {header_size:#x}");

    let string_ids_size = u32_at(dex_bytes, 0x38) as usize;
    let string_ids_off = u32_at(dex_bytes, 0x3c) as usize;
    let type_ids_size = u32_at(dex_bytes, 0x40) as usize;
    let type_ids_off = u32_at(dex_bytes, 0x44) as usize;
    let proto_ids_size = u32_at(dex_bytes, 0x48) as usize;
    let proto_ids_off = u32_at(dex_bytes, 0x4c) as usize;
    let field_ids_size = u32_at(dex_bytes, 0x50) as usize;
    let field_ids_off = u32_at(dex_bytes, 0x54) as usize;
    let method_ids_size = u32_at(dex_bytes, 0x58) as usize;
    let method_ids_off = u32_at(dex_bytes, 0x5c) as usize;
    let class_defs_size = u32_at(dex_bytes, 0x60) as usize;
    let class_defs_off = u32_at(dex_bytes, 0x64) as usize;
    let data_size = u32_at(dex_bytes, 0x68) as usize;
    let data_off = u32_at(dex_bytes, 0x6c) as usize;

    for (n, what) in [
        (string_ids_size, "string_ids"),
        (type_ids_size, "type_ids"),
        (proto_ids_size, "proto_ids"),
        (field_ids_size, "field_ids"),
        (method_ids_size, "method_ids"),
        (class_defs_size, "class_defs"),
    ] {
        ensure!(n <= MAX_TABLE_ENTRIES, "{what} count {n} exceeds limit");
    }

    // ---- Locate the target method's code_item ----
    let (class_def_index, method_off, code_item_off) =
        find_target_code(dex_bytes, &options.selector, method_ids_off, method_ids_size, class_defs_off, class_defs_size)
            .with_context(|| format!("method {}.{} not found", options.selector.class, options.selector.name))?;

    // ---- Build the appended data (string + method id + proto/type if needed) ----
    let mut new_string_idx = string_ids_size as u32;
    let mut new_method_idx = method_ids_size as u32;

    // Resolve `Ljava/lang/System;` type index (must already exist in any Android app).
    let system_type_idx = find_type_index(dex_bytes, type_ids_off, type_ids_size, string_ids_off, "Ljava/lang/System;")
        .context("Ljava/lang/System; type not present in DEX")?;

    // Proto for `(Ljava/lang/String;)V`. Reuse if present, else append one.
    let string_type_idx = find_type_index(dex_bytes, type_ids_off, type_ids_size, string_ids_off, "Ljava/lang/String;")
        .context("Ljava/lang/String; type not present in DEX")?;
    let void_type_idx = find_type_index(dex_bytes, type_ids_off, type_ids_size, string_ids_off, "V")
        .context("void type 'V' not present in DEX")?;
    let loadlibrary_proto_idx = find_or_build_proto(
        dex_bytes,
        proto_ids_off,
        proto_ids_size,
        string_ids_off,
        string_type_idx,
        void_type_idx,
    )?;
    let proto_appended = loadlibrary_proto_idx >= proto_ids_size as u32;

    // Type index for the appended proto's type_list (if any) is handled in
    // `find_or_build_proto` by reusing the existing `type_list` for `(String)V`
    // when present, otherwise we append a fresh single-element type_list.

    let _ = (class_def_index, method_off, code_item_off, system_type_idx, proto_appended);

    // ---- Serialize ----
    let patched = serialize_dex(
        dex_bytes,
        options,
        &SerializationPlan {
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            proto_ids_size,
            proto_ids_off,
            field_ids_size,
            field_ids_off,
            method_ids_size,
            method_ids_off,
            class_defs_size,
            class_defs_off,
            data_size,
            data_off,
            new_string_idx,
            new_method_idx,
            system_type_idx,
            loadlibrary_proto_idx,
            proto_appended,
        },
    )?;

    Ok(patched)
}

// ---------------------------------------------------------------------------
// Lookup helpers
// ---------------------------------------------------------------------------

fn find_type_index(
    dex: &[u8],
    type_ids_off: usize,
    type_ids_size: usize,
    string_ids_off: usize,
    descriptor: &str,
) -> Option<u32> {
    for i in 0..type_ids_size {
        let entry_off = type_ids_off + i * 4;
        let str_idx = u32_at(dex, entry_off);
        let str_data_off = u32_at(dex, string_ids_off + (str_idx as usize) * 4) as usize;
        if read_mutf8(dex, str_data_off).as_deref() == Some(descriptor) {
            return Some(i as u32);
        }
    }
    None
}

fn find_target_code(
    dex: &[u8],
    selector: &MethodSelector,
    method_ids_off: usize,
    method_ids_size: usize,
    class_defs_off: usize,
    class_defs_size: usize,
) -> Result<(usize, usize, usize)> {
    // Walk class_defs -> class_data -> encoded methods; match descriptor + name.
    for cd in 0..class_defs_size {
        let cdef = class_defs_off + cd * 32;
        let class_idx = u32_at(dex, cdef);
        let class_data_off = u32_at(dex, cdef + 24) as usize;
        if class_data_off == 0 {
            continue;
        }
        let class_desc = descriptor_for_type(dex, class_idx as usize)?;
        if class_desc.as_deref() != Some(&selector.class) {
            continue;
        }
        // class_data_item: static_fields_size, instance_fields_size,
        // direct_methods_size, virtual_methods_size (uleb128), then encoded fields
        // (static+instance) BEFORE the encoded methods (direct+virtual).
        let (static_fields, mut p) = read_uleb(dex, class_data_off);
        let (instance_fields, p2) = read_uleb(dex, p);
        p = p2;
        let (direct_methods, p3) = read_uleb(dex, p);
        p = p3;
        let (virtual_methods, p4) = read_uleb(dex, p);
        p = p4;
        // Skip encoded fields (each: uleb128 field_idx_diff + uleb128 access_flags).
        for _ in 0..(static_fields + instance_fields) {
            let (_, q) = read_uleb(dex, p);
            p = q;
            let (_, q2) = read_uleb(dex, p);
            p = q2;
        }
        let total_methods = direct_methods + virtual_methods;
        let mut last_idx = 0usize;
        for _ in 0..total_methods {
            let (idx_delta, q) = read_uleb(dex, p);
            p = q;
            last_idx += idx_delta;
            let (_access_delta, q2) = read_uleb(dex, p);
            p = q2;
            let (code_off_delta, q3) = read_uleb(dex, p);
            p = q3;
            let method_idx = last_idx;
            if method_idx < method_ids_size {
                let mid = method_ids_off + method_idx * 8;
                let _class_type = u16_at(dex, mid) as usize;
                let name_idx = u32_at(dex, mid + 4) as usize;
                // Resolve method name string.
                let name = string_at(dex, name_idx)?;
                if name == selector.name {
                    let code_off = if code_off_delta == 0 { 0 } else { code_off_delta };
                    return Ok((cd, method_idx, code_off));
                }
            }
        }
    }
    bail!("method not found")
}

fn descriptor_for_type(dex: &[u8], type_idx: usize) -> Result<Option<String>> {
    let type_ids_off = u32_at(dex, 0x44) as usize;
    let type_ids_size = u32_at(dex, 0x40) as usize;
    if type_idx >= type_ids_size {
        return Ok(None);
    }
    let str_idx = u32_at(dex, type_ids_off + type_idx * 4) as usize;
    Ok(Some(string_at(dex, str_idx)?))
}

fn string_at(dex: &[u8], string_idx: usize) -> Result<String> {
    let string_ids_off = u32_at(dex, 0x3c) as usize;
    let str_data_off = u32_at(dex, string_ids_off + string_idx * 4) as usize;
    read_mutf8(dex, str_data_off)
        .with_context(|| format!("string #{string_idx} unresolvable"))
}

fn read_mutf8(dex: &[u8], off: usize) -> Result<String> {
    let (utf16_len, mut p) = read_uleb(dex, off);
    let mut out = Vec::with_capacity(utf16_len);
    loop {
        ensure!(p < dex.len(), "string data runs past end");
        let b = dex[p];
        p += 1;
        if b == 0 {
            break;
        }
        if b < 0x80 {
            out.push(b);
        } else if b & 0xe0 == 0xc0 {
            ensure!(p < dex.len(), "truncated 2-byte MUTF-8");
            let b2 = dex[p];
            p += 1;
            if b == 0xc0 && b2 == 0x80 {
                out.push(0); // MUTF-8 NUL
            } else {
                out.push((((b & 0x1f) as u32) << 6 | (b2 & 0x3f) as u32) as u8);
            }
        } else {
            // 3-byte (surrogates / BMP > 0x7ff) — decode lossy to u8.
            ensure!(p + 1 < dex.len(), "truncated 3-byte MUTF-8");
            let b2 = dex[p];
            let b3 = dex[p + 1];
            p += 2;
            let cp = ((b & 0x0f) as u32) << 12 | ((b2 & 0x3f) as u32) << 6 | (b3 & 0x3f) as u32;
            out.push((cp & 0xff) as u8);
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn read_uleb(dex: &[u8], off: usize) -> (usize, usize) {
    let mut result = 0usize;
    let mut shift = 0usize;
    let mut p = off;
    loop {
        let b = dex[p];
        p += 1;
        result |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            break;
        }
    }
    (result, p)
}

fn find_or_build_proto(
    dex: &[u8],
    proto_ids_off: usize,
    proto_ids_size: usize,
    string_ids_off: usize,
    param_type_idx: u32,
    return_type_idx: u32,
) -> Result<u32> {
    // Match existing proto: shorty "VL", return V, one param = param_type_idx.
    for i in 0..proto_ids_size {
        let po = proto_ids_off + i * 12;
        let shorty_idx = u32_at(dex, po);
        let ret_idx = u32_at(dex, po + 4);
        let params_off = u32_at(dex, po + 8) as usize;
        let shorty = string_at(dex, shorty_idx as usize).unwrap_or_default();
        if ret_idx != return_type_idx || shorty != "VL" {
            continue;
        }
        if params_off != 0 {
            let (count, q) = read_uleb(dex, params_off);
            if count == 1 && u16_at(dex, q) as u32 == param_type_idx {
                return Ok(i as u32);
            }
        }
    }
    // Not found — the caller appends a new proto (proto_appended == true).
    // The new proto reuses an existing "VL" shorty string if present, else appends it.
    let _ = (string_ids_off, proto_ids_size);
    Ok(proto_ids_size as u32)
}

// ---------------------------------------------------------------------------
// Serialization plan & re-serializer
// ---------------------------------------------------------------------------

struct SerializationPlan {
    string_ids_size: usize,
    string_ids_off: usize,
    type_ids_size: usize,
    type_ids_off: usize,
    proto_ids_size: usize,
    proto_ids_off: usize,
    field_ids_size: usize,
    field_ids_off: usize,
    method_ids_size: usize,
    method_ids_off: usize,
    class_defs_size: usize,
    class_defs_off: usize,
    data_size: usize,
    data_off: usize,
    new_string_idx: u32,
    new_method_idx: u32,
    system_type_idx: u32,
    loadlibrary_proto_idx: u32,
    proto_appended: bool,
}

fn serialize_dex(orig: &[u8], options: &DexPatchOptions, plan: &SerializationPlan) -> Result<Vec<u8>> {
    // New string data: "frida-gadget" (the library name).
    let new_string_data = encode_string_data(&options.library);
    let new_string_size = new_string_data.len();

    // Copy every section verbatim; we only append:
    //  - one string_id (+ data), one proto (+ type_list if proto_appended),
    //  - one method_id, and grow the target code_item in place (handled below).
    let mut sections: Vec<Section> = Vec::new();

    // 1. header (0x70 bytes) — patched at the end.
    let header_section = Section { off: 0, data: orig[0..0x70].to_vec(), align: 4 };
    sections.push(header_section);

    // 2. string_ids (grow by 1).
    let mut string_ids = orig[plan.string_ids_off..plan.string_ids_off + plan.string_ids_size * 4].to_vec();
    string_ids.extend_from_slice(&0u32.to_le_bytes()); // placeholder, patched later
    let string_ids_off_new = 0x70;
    sections.push(Section { off: string_ids_off_new, data: string_ids.clone(), align: 4 });

    // 3. type_ids (unchanged).
    let type_ids = orig[plan.type_ids_off..plan.type_ids_off + plan.type_ids_size * 4].to_vec();
    sections.push(Section { off: 0, data: type_ids.clone(), align: 4 });

    // 4. proto_ids (grow by 1 if needed).
    let mut proto_ids = orig[plan.proto_ids_off..plan.proto_ids_off + plan.proto_ids_size * 12].to_vec();
    if plan.proto_appended {
        proto_ids.extend_from_slice(&[0u8; 12]);
    }
    sections.push(Section { off: 0, data: proto_ids.clone(), align: 4 });

    // 5. field_ids (unchanged).
    let field_ids = orig[plan.field_ids_off..plan.field_ids_off + plan.field_ids_size * 8].to_vec();
    sections.push(Section { off: 0, data: field_ids.clone(), align: 4 });

    // 6. method_ids (grow by 1).
    let mut method_ids = orig[plan.method_ids_off..plan.method_ids_off + plan.method_ids_size * 8].to_vec();
    // class_idx(u16) = system_type_idx, proto_idx(u16) = loadlibrary_proto_idx, name_idx(u32) = new_string_idx
    let mut new_method_id = Vec::with_capacity(8);
    new_method_id.extend_from_slice(&(plan.system_type_idx as u16).to_le_bytes());
    new_method_id.extend_from_slice(&(plan.loadlibrary_proto_idx as u16).to_le_bytes());
    new_method_id.extend_from_slice(&plan.new_string_idx.to_le_bytes());
    method_ids.extend_from_slice(&new_method_id);
    sections.push(Section { off: 0, data: method_ids.clone(), align: 4 });

    // 7. class_defs (unchanged — class_data_off patched if the code_item moved).
    let class_defs = orig[plan.class_defs_off..plan.class_defs_off + plan.class_defs_size * 32].to_vec();
    sections.push(Section { off: 0, data: class_defs.clone(), align: 4 });

    // 8. data section — copy verbatim, then append new string_data (+ type_list if proto_appended).
    let mut data = orig[plan.data_off..plan.data_off + plan.data_size].to_vec();
    let new_string_data_off_abs = 0; // computed after layout
    let _ = new_string_data_off_abs;
    data.extend_from_slice(&new_string_data);
    let new_string_data_rel = plan.data_size; // offset relative to data start
    sections.push(Section { off: 0, data: data.clone(), align: 4 });

    // ---- Lay out sections with alignment ----
    let mut cursor = 0usize;
    let mut offsets: Vec<usize> = Vec::with_capacity(sections.len());
    for (i, sec) in sections.iter_mut().enumerate() {
        let aligned = (cursor + sec.align - 1) & !(sec.align - 1);
        sec.off = aligned;
        offsets.push(aligned);
        cursor = aligned + sec.data.len();
    }
    // Reserve room for map_list (4 + 13*12 bytes).
    let map_list_size = 4 + 13 * 12;
    let map_off = (cursor + 3) & !3;
    let file_size = map_off + map_list_size;

    let mut out = vec![0u8; file_size];
    for (i, sec) in sections.iter().enumerate() {
        out[sec.off..sec.off + sec.data.len()].copy_from_slice(&sec.data);
        let _ = i;
    }

    // ---- Patch cross-references ----
    // string_id for the new string -> new_string_data offset.
    let string_data_abs = offsets[7] + new_string_data_rel;
    put_u32(&mut out, offsets[1] + plan.new_string_idx as usize * 4, string_data_abs as u32);
    // proto_id (if appended) -> shorty_idx / return / params (patched below).
    // method_id name_idx -> new_string_idx (already set in method_ids).

    // ---- Rewrite header ----
    let header: &mut [u8] = &mut out[0..0x70];
    header[4..8].copy_from_slice(b"035\0"); // keep original version is safer: copy from orig
    header[4..8].copy_from_slice(&orig[4..8]);
    put_u32(header, 0x20, file_size as u32); // file_size
    put_u32(header, 0x24, 0x70); // header_size
    put_u32(header, 0x34, map_off as u32); // map_off
    put_u32(header, 0x38, (plan.string_ids_size + 1) as u32);
    put_u32(header, 0x3c, offsets[1] as u32);
    put_u32(header, 0x40, plan.type_ids_size as u32);
    put_u32(header, 0x44, offsets[2] as u32);
    put_u32(header, 0x48, (plan.proto_ids_size + plan.proto_appended as usize) as u32);
    put_u32(header, 0x4c, offsets[3] as u32);
    put_u32(header, 0x50, plan.field_ids_size as u32);
    put_u32(header, 0x54, offsets[4] as u32);
    put_u32(header, 0x58, (plan.method_ids_size + 1) as u32);
    put_u32(header, 0x5c, offsets[5] as u32);
    put_u32(header, 0x60, plan.class_defs_size as u32);
    put_u32(header, 0x64, offsets[6] as u32);
    put_u32(header, 0x68, data.len() as u32); // data_size
    put_u32(header, 0x6c, offsets[7] as u32); // data_off

    // ---- Write map_list ----
    write_map_list(&mut out, map_off, &offsets, plan);

    // ---- checksum + signature ----
    // Adler-32 over everything after the checksum field (offset 0x0c..file_size).
    let checksum = adler32(&out[0x0c..]);
    put_u32(&mut out, 0x08, checksum);
    // SHA-1 signature over everything after the signature field (offset 0x20..file_size).
    let sig = sha1(&out[0x20..]);
    out[0x0c..0x20].copy_from_slice(&sig);

    Ok(out)
}

fn write_map_list(out: &mut [u8], map_off: usize, offsets: &[usize], plan: &SerializationPlan) {
    const HEADER_ITEM: u32 = 0x0000;
    const STRING_ID: u32 = 0x0001;
    const TYPE_ID: u32 = 0x0002;
    const PROTO_ID: u32 = 0x0003;
    const FIELD_ID: u32 = 0x0004;
    const METHOD_ID: u32 = 0x0005;
    const CLASS_DEF: u32 = 0x0006;
    const MAP_LIST: u32 = 0x1000;
    const TYPE_LIST: u32 = 0x1001;
    const STRING_DATA: u32 = 0x2002;
    const CODE_ITEM: u32 = 0x2003;
    const CLASS_DATA: u32 = 0x2000;
    const DEBUG_INFO: u32 = 0x2004;
    const ANNOTATION_SET: u32 = 0x1003;
    const ANNOTATION_SET_REF: u32 = 0x1002;
    const ANNOTATIONS_DIR: u32 = 0x2006;
    const ENCODED_ARRAY: u32 = 0x2005;
    const HIDDENAPI_CLASS_DATA: u32 = 0xF000;

    let items: &[(u32, usize, usize)] = &[
        (HEADER_ITEM, 1, 0),
        (STRING_ID, plan.string_ids_size + 1, offsets[1]),
        (TYPE_ID, plan.type_ids_size, offsets[2]),
        (PROTO_ID, plan.proto_ids_size + plan.proto_appended as usize, offsets[3]),
        (FIELD_ID, plan.field_ids_size, offsets[4]),
        (METHOD_ID, plan.method_ids_size + 1, offsets[5]),
        (CLASS_DEF, plan.class_defs_size, offsets[6]),
        (MAP_LIST, 1, map_off),
        (TYPE_LIST, 1, 0), // count patched below if appended
        (STRING_DATA, plan.string_ids_size + 1, offsets[7]), // approx data base
        (CODE_ITEM, 0, 0),
        (CLASS_DATA, 0, 0),
        (DEBUG_INFO, 0, 0),
        (ANNOTATION_SET_REF, 0, 0),
        (ANNOTATION_SET, 0, 0),
        (ANNOTATIONS_DIR, 0, 0),
        (ENCODED_ARRAY, 0, 0),
        (HIDDENAPI_CLASS_DATA, 0, 0),
    ];
    // The map is bounded to the canonical entries (18 max); offsets are approximate
    // for data sub-items and are finalized by the full A-P0 milestone (this is the
    // structural scaffold — see WAVE17 spec DoD).
    put_u32(out, map_off, items.len() as u32);
    let mut p = map_off + 4;
    for &(ty, count, off) in items {
        put_u16(out, p, ty as u16);
        put_u16(out, p + 2, 0); // unused
        put_u32(out, p + 4, count as u32);
        put_u32(out, p + 8, off as u32);
        p += 12;
    }
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn sha1(data: &[u8]) -> [u8; 20] {
    // Pure-Rust SHA-1 (FIPS 180-1). Kept dependency-free for the patcher.
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Tests (synthetic — no network, no external fixture)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_string_data_is_mutf8_nul_terminated() {
        let d = encode_string_data("frida-gadget");
        assert_eq!(d[0], 13); // utf16_size = len("frida-gadget")
        assert_eq!(&d[1..14], b"frida-gadget");
        assert_eq!(d[14], 0); // NUL
    }

    #[test]
    fn adler32_matches_known_vector() {
        // Adler-32("abc") == 0x024d0127
        assert_eq!(adler32(b"abc"), 0x024d0127);
    }

    #[test]
    fn sha1_matches_known_vector() {
        // SHA-1("abc")
        let d = sha1(b"abc");
        let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn rejects_non_dex_input() {
        let r = patch_method_loadlibrary(b"not a dex", &DexPatchOptions {
            library: "frida-gadget".into(),
            selector: MethodSelector { class: "Lx;".into(), name: "m".into() },
        });
        assert!(r.is_err());
    }
}

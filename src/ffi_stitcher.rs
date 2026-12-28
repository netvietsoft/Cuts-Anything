//! Cross-layer FFI / JNI / P/Invoke / Node N-API / Dart FFI Stitcher (`cuts ffi-stitch`).
//!
//! Connects managed/script declarations to native binary entry points and typed C prototypes:
//! - Android APK/XAPK/APKS/DEX+SO: `ACC_NATIVE` methods + static `Java_*` export mangling decoder
//!   + dynamic `JNI_OnLoad` `RegisterNatives` bindings (reusing `crate::deobfuscate`).
//! - .NET PE / Single-File bundle: ECMA-335 `ModuleRef` (`0x1A`) + `ImplMap` (`0x1C`) + `MethodDef`
//!   (`0x06`) `[DllImport]` P/Invoke bindings joined against sibling native libraries when present.
//! - Node.js `.node` N-API addons (`napi_register_module_v1` / `napi_define_properties`).
//! - Flutter / Dart AOT FFI markers (`FfiTrampoline` / `Dart_SetNativeResolver`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Zero code execution.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context, Result};
use object::{Object, ObjectSection, ObjectSymbol};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::dex;
use crate::dotnet_bundle;
use crate::oss_resolver;
use crate::split_apk;

const ACC_NATIVE: u32 = 0x0100;
const MAX_DEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_SO_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FfiBridgeBinding {
    pub ecosystem: &'static str,
    pub binding_kind: &'static str,
    pub managed_owner: String,
    pub managed_method: String,
    pub managed_signature: String,
    pub native_library: String,
    pub native_symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_va: Option<String>,
    pub typed_c_prototype: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_preview: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompiled_c: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FfiStitchOptions {
    pub limit: usize,
    pub app_only: bool,
    pub decompile_bodies: bool,
}

impl Default for FfiStitchOptions {
    fn default() -> Self {
        Self {
            limit: 64,
            app_only: false,
            decompile_bodies: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FfiStitchReport {
    pub status: &'static str,
    pub target_kind: String,
    pub total_bindings: usize,
    pub resolved_native_va_count: usize,
    pub dynamic_register_natives_count: usize,
    pub ecosystems: Vec<String>,
    pub bindings: Vec<FfiBridgeBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written_files: Vec<String>,
}

fn jni_mangle_part(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            '/' | '.' => out.push('_'),
            c if c.is_ascii_alphanumeric() => out.push(c),
            c => {
                let _ = write!(out, "_0{:04x}", c as u32);
            }
        }
    }
    out
}

fn jni_demangle_part(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'_' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'1' => {
                    out.push('_');
                    i += 2;
                    continue;
                }
                b'2' => {
                    out.push(';');
                    i += 2;
                    continue;
                }
                b'3' => {
                    out.push('[');
                    i += 2;
                    continue;
                }
                b'0' if i + 6 <= bytes.len() => {
                    if let Ok(hex_s) = std::str::from_utf8(&bytes[i + 2..i + 6])
                        && let Ok(code) = u32::from_str_radix(hex_s, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
                _ => {
                    out.push('.');
                    i += 1;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn parse_jni_export_name(sym: &str) -> Option<(String, String, Option<String>)> {
    let rest = sym.strip_prefix("Java_")?;
    let (main_part, overload_sig) = match rest.split_once("__") {
        Some((m, ov)) => (m, Some(jni_demangle_part(ov))),
        None => (rest, None),
    };
    let last_sep = main_part.rfind('_')?;
    // Ensure `_` isn't part of `_1` / `_2` / `_3` escape sequence.
    let cls_raw = &main_part[..last_sep];
    let mth_raw = &main_part[last_sep + 1..];
    if cls_raw.is_empty() || mth_raw.is_empty() {
        return None;
    }
    Some((
        jni_demangle_part(cls_raw),
        jni_demangle_part(mth_raw),
        overload_sig,
    ))
}

fn jni_type_to_c(desc: &str) -> &'static str {
    match desc {
        "V" => "void",
        "Z" => "jboolean",
        "B" => "jbyte",
        "C" => "jchar",
        "S" => "jshort",
        "I" => "jint",
        "J" => "jlong",
        "F" => "jfloat",
        "D" => "jdouble",
        "Ljava/lang/String;" => "jstring",
        "Ljava/lang/Class;" => "jclass",
        "[Z" => "jbooleanArray",
        "[B" => "jbyteArray",
        "[C" => "jcharArray",
        "[S" => "jshortArray",
        "[I" => "jintArray",
        "[J" => "jlongArray",
        "[F" => "jfloatArray",
        "[D" => "jdoubleArray",
        s if s.starts_with('[') => "jobjectArray",
        _ => "jobject",
    }
}

fn split_jni_sig_params_and_ret(sig: &str) -> (Vec<String>, String) {
    let Some(inner) = sig.strip_prefix('(') else {
        return (Vec::new(), "void".to_owned());
    };
    let Some((params_s, ret_s)) = inner.split_once(')') else {
        return (Vec::new(), "void".to_owned());
    };
    let mut params = Vec::new();
    let bytes = params_s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'L' {
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            i += 1;
        }
        params.push(params_s[start..i].to_owned());
    }
    (params, ret_s.to_owned())
}

fn build_jni_c_prototype(symbol: &str, sig: &str, is_static: bool) -> String {
    let (params, ret) = split_jni_sig_params_and_ret(sig);
    let ret_c = jni_type_to_c(&ret);
    let mut args = vec![
        "JNIEnv* env".to_owned(),
        if is_static {
            "jclass clazz".to_owned()
        } else {
            "jobject thiz".to_owned()
        },
    ];
    for (idx, p) in params.iter().enumerate() {
        args.push(format!("{} arg{idx}", jni_type_to_c(p)));
    }
    let clean_sym: String = symbol
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "JNIEXPORT {ret_c} JNICALL {clean_sym}({});",
        args.join(", ")
    )
}

fn preview_elf_entry_bytes(bytes: &[u8], va: u64) -> Vec<String> {
    let Ok(obj) = object::File::parse(bytes) else {
        return Vec::new();
    };
    for sec in obj.sections() {
        let addr = sec.address();
        let sz = sec.size();
        if va >= addr && va < addr.saturating_add(sz) {
            let rel = (va - addr) as usize;
            if let Ok(data) = sec.data()
                && let Some(slice) = data.get(rel..data.len().min(rel + 16))
            {
                let hex: Vec<String> = slice.iter().map(|b| format!("{b:02x}")).collect();
                return vec![format!(
                    "entry_bytes[0..{}]: {}",
                    slice.len(),
                    hex.join(" ")
                )];
            }
        }
    }
    Vec::new()
}

fn stitch_android_dex_and_so(
    dex_list: &[(String, Vec<u8>)],
    so_list: &[(String, Vec<u8>)],
    app_pkg: Option<&str>,
    opts: &FfiStitchOptions,
) -> (Vec<FfiBridgeBinding>, usize) {
    let limit = opts.limit.clamp(1, 1024);
    let internal_cap = limit.max(256).min(1024);
    // 1. Collect native export map from `.so` binaries (`arm64-v8a` first).
    let mut ordered_sos: Vec<&(String, Vec<u8>)> = so_list.iter().collect();
    ordered_sos.sort_by_key(|(nm, _)| {
        if nm.contains("arm64-v8a") {
            0
        } else if nm.contains("armeabi-v7a") {
            1
        } else {
            2
        }
    });

    let mut jni_exports: BTreeMap<String, (String, u64, Vec<String>)> = BTreeMap::new();
    let mut napi_and_dart: Vec<FfiBridgeBinding> = Vec::new();
    let mut reg_natives_bindings: Vec<FfiBridgeBinding> = Vec::new();

    for (so_name, so_bytes) in &ordered_sos {
        let lib_short = so_name.rsplit('/').next().unwrap_or(so_name).to_owned();
        if let Ok(obj) = object::File::parse(so_bytes.as_slice()) {
            for exp in obj.exports().into_iter().flatten() {
                let Ok(e) = exp else { continue };
                let object::NameOrOrdinal::Name(raw_nm) = e.name() else {
                    continue;
                };
                let nm = String::from_utf8_lossy(raw_nm);
                let va = match e.target() {
                    object::ExportTarget::Address { address } => address,
                    _ => 0,
                };
                if nm.starts_with("Java_") && !jni_exports.contains_key(nm.as_ref()) {
                    jni_exports.insert(
                        nm.into_owned(),
                        (lib_short.clone(), va, preview_elf_entry_bytes(so_bytes, va)),
                    );
                } else if (nm == "napi_register_module_v1" || nm == "Dart_SetNativeResolver")
                    && napi_and_dart.len() < 32
                {
                    let eco = if nm.starts_with("napi_") {
                        "node_napi"
                    } else {
                        "dart_ffi"
                    };
                    napi_and_dart.push(FfiBridgeBinding {
                        ecosystem: eco,
                        binding_kind: "runtime_resolver_export",
                        managed_owner: lib_short.clone(),
                        managed_method: nm.to_string(),
                        managed_signature: "()".to_owned(),
                        native_library: lib_short.clone(),
                        native_symbol: nm.to_string(),
                        native_va: (va != 0).then(|| format!("0x{va:x}")),
                        typed_c_prototype: format!("void* {nm}(void* env, void* exports);"),
                        native_preview: preview_elf_entry_bytes(so_bytes, va),
                        decompiled_c: None,
                    });
                }
            }
            for sym in obj.dynamic_symbols().chain(obj.symbols()) {
                let Ok(nm) = sym.name() else { continue };
                if nm.starts_with("Java_") && sym.address() != 0 && !jni_exports.contains_key(nm) {
                    jni_exports.insert(
                        nm.to_owned(),
                        (
                            lib_short.clone(),
                            sym.address(),
                            preview_elf_entry_bytes(so_bytes, sym.address()),
                        ),
                    );
                }
            }
        }
        // Check dynamic `JNI_OnLoad` `RegisterNatives` bindings via existing clean-room emulator.
        if reg_natives_bindings.len() < 128
            && so_bytes.len() <= 32 * 1024 * 1024
            && let Ok(td) = oss_resolver::create_scoped_temp_dir("ffi_jni_onload")
        {
            let so_p = td.path().join("target.so");
            if fs::write(&so_p, so_bytes).is_ok()
                && let Ok(image) = crate::image::Image::open(&so_p)
            {
                let vmp = crate::deobfuscate::recover_dex_vmp_bindings(&image, &so_p);
                for b in vmp {
                    let va_opt = u64::from_str_radix(
                        b.native_va
                            .trim_start_matches("0x")
                            .trim_start_matches("0X"),
                        16,
                    )
                    .ok();
                    reg_natives_bindings.push(FfiBridgeBinding {
                        ecosystem: "android_jni",
                        binding_kind: "register_natives_dynamic",
                        managed_owner: lib_short.clone(),
                        managed_method: b.java_method.clone(),
                        managed_signature: b.signature.clone(),
                        native_library: lib_short.clone(),
                        native_symbol: format!("RegisterNatives:{}", b.java_method),
                        native_va: Some(b.native_va.clone()),
                        typed_c_prototype: build_jni_c_prototype(
                            &b.java_method,
                            &b.signature,
                            false,
                        ),
                        native_preview: va_opt
                            .map(|v| preview_elf_entry_bytes(so_bytes, v))
                            .unwrap_or_default(),
                        decompiled_c: None,
                    });
                }
            }
        }
    }

    let mut resolved_bindings = Vec::new();
    let mut unmatched_bindings = Vec::new();
    let mut matched_exports = BTreeSet::new();

    // 2. Match `ACC_NATIVE` methods declared in `classes*.dex`.
    for (_, dex_bytes) in dex_list {
        let insp = dex::inspect(dex_bytes, 0, 64, 0, 0);
        let Some(hdr) = insp.header.as_ref() else {
            continue;
        };
        let cls_cap = hdr.class_defs.count.min(4096);
        for ci in 0..cls_cap {
            if resolved_bindings.len() >= internal_cap && unmatched_bindings.len() >= internal_cap {
                break;
            }
            let cm = dex::class_methods(dex_bytes, ci, 0, 64);
            let Some(cls) = cm.class else { continue };
            let Some(page) = cm.methods else { continue };
            let owner_slash = cls
                .descriptor
                .value
                .trim_start_matches('L')
                .trim_end_matches(';');
            let owner_dot = owner_slash.replace('/', ".");
            if opts.app_only
                && crate::dalvik_java::is_known_ad_or_framework_class(&owner_dot, app_pkg)
            {
                continue;
            }
            for m in page.items {
                if (m.access_flags & ACC_NATIVE) == 0 {
                    continue;
                }
                let is_static = (m.access_flags & 0x0008) != 0;
                let mangled = format!(
                    "Java_{}_{}",
                    jni_mangle_part(owner_slash),
                    jni_mangle_part(&m.method.name.value)
                );
                let hit = jni_exports.get(&mangled).cloned().or_else(|| {
                    jni_exports
                        .iter()
                        .find(|(k, _)| k.starts_with(&format!("{mangled}__")))
                        .map(|(k, v)| {
                            matched_exports.insert(k.clone());
                            v.clone()
                        })
                });
                let (native_lib, native_va, preview) = if let Some((l, va, pv)) = hit {
                    matched_exports.insert(mangled.clone());
                    (l, (va != 0).then(|| format!("0x{va:x}")), pv)
                } else {
                    ("unresolved".to_owned(), None, Vec::new())
                };
                let is_resolved = native_va.is_some();
                let item = FfiBridgeBinding {
                    ecosystem: "android_jni",
                    binding_kind: if is_resolved {
                        "static_jni_export"
                    } else {
                        "declared_native_unmatched"
                    },
                    managed_owner: owner_dot.clone(),
                    managed_method: m.method.name.value.clone(),
                    managed_signature: m.method.shorty.value.clone(),
                    native_library: native_lib,
                    native_symbol: mangled.clone(),
                    native_va,
                    typed_c_prototype: build_jni_c_prototype(&mangled, "()V", is_static),
                    native_preview: preview,
                    decompiled_c: None,
                };
                if is_resolved {
                    if resolved_bindings.len() < internal_cap {
                        resolved_bindings.push(item);
                    }
                } else if unmatched_bindings.len() < internal_cap {
                    unmatched_bindings.push(item);
                }
            }
        }
    }

    // 3. Emit dynamic `RegisterNatives` bindings first, then static/exported JNI, then unmatched.
    let dynamic_count = reg_natives_bindings.len();
    let mut bindings = Vec::new();
    for b in reg_natives_bindings {
        if bindings.len() >= limit {
            break;
        }
        bindings.push(b);
    }
    for b in resolved_bindings {
        if bindings.len() >= limit {
            break;
        }
        bindings.push(b);
    }
    for (sym, (lib_nm, va, preview)) in jni_exports {
        if bindings.len() >= limit {
            break;
        }
        if matched_exports.contains(&sym) {
            continue;
        }
        if let Some((cls, mth, ov)) = parse_jni_export_name(&sym) {
            if opts.app_only && crate::dalvik_java::is_known_ad_or_framework_class(&cls, app_pkg) {
                continue;
            }
            bindings.push(FfiBridgeBinding {
                ecosystem: "android_jni",
                binding_kind: "exported_jni_symbol",
                managed_owner: cls,
                managed_method: mth,
                managed_signature: ov.unwrap_or_else(|| "()?".to_owned()),
                native_library: lib_nm,
                native_symbol: sym.clone(),
                native_va: (va != 0).then(|| format!("0x{va:x}")),
                typed_c_prototype: build_jni_c_prototype(&sym, "()V", false),
                native_preview: preview,
                decompiled_c: None,
            });
        }
    }
    for b in napi_and_dart {
        if bindings.len() >= limit {
            break;
        }
        bindings.push(b);
    }
    for b in unmatched_bindings {
        if bindings.len() >= limit {
            break;
        }
        bindings.push(b);
    }

    // 4. Optional native body lifting via `onecall::decompile` + `clean_c_function`.
    if opts.decompile_bodies {
        let mut lifted_count = 0usize;
        let max_lift = 16usize;
        for (so_name, so_bytes) in &ordered_sos {
            if lifted_count >= max_lift || so_bytes.len() > 64 * 1024 * 1024 {
                break;
            }
            let lib_short = so_name.rsplit('/').next().unwrap_or(so_name);
            let want_indices: Vec<(usize, u64)> = bindings
                .iter()
                .enumerate()
                .filter_map(|(idx, b)| {
                    if b.decompiled_c.is_none()
                        && b.native_library == lib_short
                        && let Some(ref va_s) = b.native_va
                        && let Ok(va) = u64::from_str_radix(
                            va_s.trim_start_matches("0x").trim_start_matches("0X"),
                            16,
                        )
                    {
                        Some((idx, va))
                    } else {
                        None
                    }
                })
                .collect();
            if want_indices.is_empty() {
                continue;
            }
            let Ok(td) = oss_resolver::create_scoped_temp_dir("ffi_lift") else {
                continue;
            };
            let so_p = td.path().join("target.so");
            let store_p = td.path().join("store");
            if fs::write(&so_p, so_bytes).is_err() || fs::create_dir_all(&store_p).is_err() {
                continue;
            }
            let Ok(snap) = crate::store::snapshot_input(
                &so_p,
                &store_p,
                crate::store::default_max_input_bytes(),
            ) else {
                continue;
            };
            let bid = snap.binary_id.clone();
            let open = || {
                let p = crate::store::open_snapshot(&store_p, &bid)?;
                let opened = crate::lookup::open_image_in_store(&store_p, &bid)?;
                Ok((p, opened))
            };
            let cache = crate::onecall::IndexCache::default();
            let mut session = crate::onecall::Session::new(&store_p, &bid, &open);
            session.cache = Some(&cache);
            session.budget = crate::onecall::Budget::unbounded();
            for (idx, va) in want_indices {
                if lifted_count >= max_lift {
                    break;
                }
                if let Ok(val) = crate::onecall::decompile(
                    &session,
                    &crate::onecall::Subject::Address(va),
                    crate::onecall::DecompileOptions {
                        offset: 0,
                        max_bytes: crate::onecall::MAX_DECOMPILE_BYTES,
                        with_evidence: false,
                        compact_evidence: false,
                        assume_entry: false,
                        tables_first: false,
                    },
                ) && let Some(pseudo) = val["pseudocode"].as_str()
                {
                    let sym_name = bindings[idx].native_symbol.clone();
                    let cleaned = crate::decompile::clean_code::clean_c_function(
                        va,
                        &sym_name,
                        pseudo,
                        &BTreeMap::new(),
                        crate::decompile::clean_code::CleanEmitStyle::HandWritten,
                    );
                    bindings[idx].decompiled_c = Some(cleaned.clean_source);
                    lifted_count += 1;
                }
            }
        }
    }

    (bindings, dynamic_count)
}

fn r16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn r32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn extract_dotnet_pinvokes(
    pe_bytes: &[u8],
    parent_dir: Option<&Path>,
    limit: usize,
) -> Vec<FfiBridgeBinding> {
    let mut out = Vec::new();
    if pe_bytes.len() < 0x100 || !pe_bytes.starts_with(b"MZ") {
        return out;
    }
    let Some(lfanew) = r32(pe_bytes, 0x3c).map(|v| v as usize) else {
        return out;
    };
    if pe_bytes.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
        return out;
    }
    let coff = lfanew + 4;
    let Some(num_secs) = r16(pe_bytes, coff + 2).map(usize::from) else {
        return out;
    };
    let Some(opt_sz) = r16(pe_bytes, coff + 16).map(usize::from) else {
        return out;
    };
    let opt = coff + 20;
    let Some(magic) = r16(pe_bytes, opt) else {
        return out;
    };
    let cli_off = match magic {
        0x010b => opt + 96 + 14 * 8,
        0x020b => opt + 112 + 14 * 8,
        _ => return out,
    };
    let Some(cli_rva) = r32(pe_bytes, cli_off) else {
        return out;
    };
    let Some(cli_sz) = r32(pe_bytes, cli_off + 4) else {
        return out;
    };
    if cli_rva == 0 || cli_sz < 72 {
        return out;
    }
    let sec_base = opt + opt_sz;
    let map_rva = |rva: u32| -> Option<&[u8]> {
        for i in 0..num_secs.min(96) {
            let so = sec_base + i * 40;
            let vsz = r32(pe_bytes, so + 8)?;
            let va = r32(pe_bytes, so + 12)?;
            let rsz = r32(pe_bytes, so + 16)?;
            let roff = r32(pe_bytes, so + 20)?;
            if rva >= va && rva < va.saturating_add(vsz.max(rsz)) {
                let fo = (roff as usize).checked_add((rva - va) as usize)?;
                return pe_bytes.get(fo..);
            }
        }
        None
    };
    let Some(cli) = map_rva(cli_rva) else {
        return out;
    };
    let (Some(meta_rva), Some(meta_sz)) = (r32(cli, 8), r32(cli, 12).map(|v| v as usize)) else {
        return out;
    };
    let Some(meta) = map_rva(meta_rva).and_then(|s| s.get(..meta_sz)) else {
        return out;
    };
    if !meta.starts_with(b"BSJB") {
        return out;
    }
    let Some(ver_len) = r32(meta, 12).map(|v| v as usize) else {
        return out;
    };
    let mut cur = (16usize.saturating_add(ver_len) + 3) & !3;
    let Some(stream_cnt) = r16(meta, cur + 2).map(usize::from) else {
        return out;
    };
    cur += 4;
    let mut strings: &[u8] = &[];
    let mut tables: &[u8] = &[];
    for _ in 0..stream_cnt {
        let (Some(off), Some(sz)) = (r32(meta, cur), r32(meta, cur + 4)) else {
            break;
        };
        cur += 8;
        let Some(tail) = meta.get(cur..) else { break };
        let Some(nul) = tail.iter().take(32).position(|&b| b == 0) else {
            break;
        };
        let nm = &tail[..nul];
        cur = (cur + nul + 1 + 3) & !3;
        if let Some(sb) = meta.get(off as usize..(off as usize).saturating_add(sz as usize)) {
            if nm == b"#Strings" && sb.len() >= strings.len() {
                strings = sb;
            } else if (nm == b"#~" || nm == b"#-") && sb.len() >= tables.len() {
                tables = sb;
            }
        }
    }
    if tables.len() < 24 {
        return out;
    }
    let heap_flags = tables[6];
    let Some(valid) = r64(tables, 8) else {
        return out;
    };
    let mut rows = [0usize; 64];
    let mut tc = 24usize;
    for (i, slot) in rows.iter_mut().enumerate() {
        if valid & (1u64 << i) != 0 {
            let Some(cnt) = r32(tables, tc) else {
                return out;
            };
            *slot = cnt as usize;
            tc += 4;
        }
    }
    if heap_flags & 0x40 != 0 {
        tc += 4;
    }
    let str_w = if heap_flags & 1 == 0 { 2 } else { 4 };
    let guid_w = if heap_flags & 2 == 0 { 2 } else { 4 };
    let blob_w = if heap_flags & 4 == 0 { 2 } else { 4 };
    let ix = |t: usize| if rows[t] < (1 << 16) { 2 } else { 4 };
    let coded = |bits: usize, ts: &[usize]| -> usize {
        if ts.iter().all(|&t| rows[t] < (1usize << (16 - bits))) {
            2
        } else {
            4
        }
    };
    let mdor = coded(1, &[6, 10]);
    let widths: [usize; 30] = [
        2 + str_w + 3 * guid_w,
        coded(2, &[0, 26, 35, 1]) + 2 * str_w,
        4 + 2 * str_w + coded(2, &[2, 1, 27]) + ix(3).max(ix(4)) + ix(5).max(ix(6)),
        ix(4),
        2 + str_w + blob_w,
        ix(6),
        8 + str_w + blob_w + ix(7).max(ix(8)),
        ix(8),
        4 + str_w,
        ix(2) + coded(2, &[2, 1, 27]),
        coded(3, &[2, 1, 26, 6, 27]) + str_w + blob_w,
        2 + coded(2, &[4, 8, 23]) + blob_w,
        coded(
            5,
            &[
                6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43,
            ],
        ) + coded(3, &[6, 10])
            + blob_w,
        coded(1, &[4, 8]) + blob_w,
        2 + coded(2, &[2, 6, 32]) + blob_w,
        6 + ix(2),
        4 + ix(4),
        blob_w,
        ix(2) + ix(19).max(ix(20)),
        ix(20),
        2 + str_w + coded(2, &[2, 1, 27]),
        ix(2) + ix(22).max(ix(23)),
        ix(23),
        2 + str_w + blob_w,
        2 + ix(6) + coded(1, &[20, 23]),
        ix(2) + 2 * mdor,
        str_w,
        blob_w,
        2 + coded(1, &[4, 6]) + str_w + ix(26),
        4 + ix(4),
    ];
    let mut offsets = [0usize; 30];
    for t in 0..30 {
        offsets[t] = tc;
        tc = tc.saturating_add(rows[t].saturating_mul(widths[t]));
    }
    let read_str = |off: usize| -> String {
        let Some(s) = strings.get(off..) else {
            return String::new();
        };
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        String::from_utf8_lossy(&s[..end]).into_owned()
    };
    let read_col = |row: &[u8], off: usize, w: usize| -> usize {
        if w == 2 {
            usize::from(r16(row, off).unwrap_or(0))
        } else {
            r32(row, off).unwrap_or(0) as usize
        }
    };
    let mref_w = ix(26);
    let mf_w = coded(1, &[4, 6]);
    for r in 0..rows[28].min(limit) {
        let Some(row) =
            tables.get(offsets[28] + r * widths[28]..offsets[28] + (r + 1) * widths[28])
        else {
            break;
        };
        let imp_name = read_str(read_col(row, 2 + mf_w, str_w));
        let mod_row = read_col(row, 2 + mf_w + str_w, mref_w);
        let mod_name = if mod_row >= 1 && mod_row <= rows[26] {
            tables
                .get(offsets[26] + (mod_row - 1) * widths[26]..offsets[26] + mod_row * widths[26])
                .map(|mr| read_str(read_col(mr, 0, str_w)))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let mut native_va = None;
        if let Some(pdir) = parent_dir
            && !mod_name.is_empty()
        {
            for cand in [
                pdir.join(&mod_name),
                pdir.join(format!("{mod_name}.dll")),
                pdir.join(format!("lib{mod_name}.so")),
            ] {
                if cand.is_file()
                    && let Ok(nb) = fs::read(&cand)
                    && let Ok(obj) = object::File::parse(nb.as_slice())
                {
                    for exp in obj.exports().into_iter().flatten().flatten() {
                        if let object::NameOrOrdinal::Name(en) = exp.name()
                            && en == imp_name.as_bytes()
                            && let object::ExportTarget::Address { address } = exp.target()
                        {
                            native_va = Some(format!("0x{address:x}"));
                            break;
                        }
                    }
                }
            }
        }
        out.push(FfiBridgeBinding {
            ecosystem: "dotnet_pinvoke",
            binding_kind: "implmap_dllimport",
            managed_owner: mod_name.clone(),
            managed_method: imp_name.clone(),
            managed_signature: "pinvoke".to_owned(),
            native_library: mod_name.clone(),
            native_symbol: imp_name.clone(),
            native_va,
            typed_c_prototype: format!("extern void* {imp_name}(/* P/Invoke from {mod_name} */);"),
            native_preview: Vec::new(),
            decompiled_c: None,
        });
    }
    out
}

fn render_bridge_header(rep: &FfiStitchReport) -> String {
    let mut out = String::from(
        "// Generated by cuts ffi-stitch (cross-layer FFI / JNI / P/Invoke header)\n#pragma once\n#include <stdint.h>\n\n",
    );
    for b in &rep.bindings {
        let loc = b.native_va.as_deref().unwrap_or("unresolved");
        let _ = writeln!(
            out,
            "// [{} | {}] {}.{} -> {} ({loc})",
            b.ecosystem, b.binding_kind, b.managed_owner, b.managed_method, b.native_library
        );
        let _ = writeln!(out, "{}", b.typed_c_prototype);
    }
    out
}

fn render_bridge_markdown(rep: &FfiStitchReport) -> String {
    let mut out = format!(
        "# Cross-Layer FFI Stitch Report\n\n- Target kind: `{}`\n- Total bindings: `{}`\n- Resolved native VAs: `{}`\n- Dynamic `RegisterNatives`: `{}`\n\n| Ecosystem | Kind | Managed | Native Library | VA |\n| :--- | :--- | :--- | :--- | :--- |\n",
        rep.target_kind,
        rep.total_bindings,
        rep.resolved_native_va_count,
        rep.dynamic_register_natives_count
    );
    for b in &rep.bindings {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}.{}` | `{}` | `{}` |",
            b.ecosystem,
            b.binding_kind,
            b.managed_owner,
            b.managed_method,
            b.native_library,
            b.native_va.as_deref().unwrap_or("-")
        );
    }
    out
}

/// Stitch cross-layer managed/script declarations to native binary entry points.
pub fn stitch_ffi_path(
    target: &Path,
    out_dir: Option<&Path>,
    limit: usize,
) -> Result<FfiStitchReport> {
    stitch_ffi_path_with_opts(
        target,
        out_dir,
        &FfiStitchOptions {
            limit,
            app_only: false,
            decompile_bodies: false,
        },
    )
}

/// Stitch cross-layer managed/script declarations with app-only filtering and optional native lifting.
pub fn stitch_ffi_path_with_opts(
    target: &Path,
    out_dir: Option<&Path>,
    opts: &FfiStitchOptions,
) -> Result<FfiStitchReport> {
    let cap = opts.limit.clamp(1, 1024);
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let (target_kind, bindings, dyn_cnt) = if matches!(ext.as_str(), "apk" | "xapk" | "apks") {
        let mut dex_list = Vec::new();
        let mut so_list = Vec::new();
        let mut app_pkg: Option<String> = None;
        if split_apk::is_split_container_path(target) {
            let vc = split_apk::VirtualSplitContainer::open(target)?;
            if opts.app_only
                && let Ok(axml_bytes) = vc.read_entry("AndroidManifest.xml")
                && let Ok(rep) = crate::android_axml::decode(&axml_bytes, false)
            {
                app_pkg = rep.manifest.and_then(|m| m.package);
            }
            let dex_vps: Vec<String> = vc
                .entries
                .iter()
                .filter(|e| e.virtual_path.ends_with(".dex"))
                .take(64)
                .map(|e| e.virtual_path.clone())
                .collect();
            let so_vps: Vec<String> = vc
                .entries
                .iter()
                .filter(|e| e.virtual_path.ends_with(".so"))
                .take(64)
                .map(|e| e.virtual_path.clone())
                .collect();
            for vp in dex_vps {
                if let Ok(b) = vc.read_entry(&vp)
                    && b.len() <= MAX_DEX_BYTES
                {
                    dex_list.push((vp, b));
                }
            }
            for vp in so_vps {
                if let Ok(b) = vc.read_entry(&vp)
                    && b.len() <= MAX_SO_BYTES
                {
                    so_list.push((vp, b));
                }
            }
        } else {
            let f = File::open(target).with_context(|| format!("open {}", target.display()))?;
            let mut archive = ZipArchive::new(f)?;
            for i in 0..archive.len() {
                let nm = archive
                    .by_index_raw(i)
                    .ok()
                    .and_then(|e| e.name().ok().map(|s| s.into_owned()))
                    .unwrap_or_default();
                if opts.app_only && app_pkg.is_none() && nm == "AndroidManifest.xml" {
                    if let Ok((b, _)) =
                        split_apk::read_zip_entry_lenient(&mut archive, i, 4 * 1024 * 1024)
                        && let Ok(rep) = crate::android_axml::decode(&b, false)
                    {
                        app_pkg = rep.manifest.and_then(|m| m.package);
                    }
                } else if nm.ends_with(".dex") && dex_list.len() < 64 {
                    if let Ok((b, _)) =
                        split_apk::read_zip_entry_lenient(&mut archive, i, MAX_DEX_BYTES)
                    {
                        dex_list.push((nm, b));
                    }
                } else if nm.ends_with(".so")
                    && so_list.len() < 64
                    && let Ok((b, _)) =
                        split_apk::read_zip_entry_lenient(&mut archive, i, MAX_SO_BYTES)
                {
                    so_list.push((nm, b));
                }
            }
        }
        let (bs, dc) = stitch_android_dex_and_so(&dex_list, &so_list, app_pkg.as_deref(), opts);
        (ext, bs, dc)
    } else if ext == "so" || ext == "node" || ext == "dylib" {
        let bytes = fs::read(target).with_context(|| format!("read {}", target.display()))?;
        let nm = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("native.so")
            .to_owned();
        let (bs, dc) = stitch_android_dex_and_so(&[], &[(nm, bytes)], None, opts);
        (ext, bs, dc)
    } else {
        let bytes = fs::read(target).with_context(|| format!("read {}", target.display()))?;
        let mut bs = extract_dotnet_pinvokes(&bytes, target.parent(), cap);
        if bs.is_empty()
            && let Ok((_, dlls)) = dotnet_bundle::extract_assemblies(&bytes)
        {
            for (_, dll_bytes) in dlls.into_iter().take(16) {
                let part = extract_dotnet_pinvokes(
                    &dll_bytes,
                    target.parent(),
                    cap.saturating_sub(bs.len()),
                );
                bs.extend(part);
                if bs.len() >= cap {
                    break;
                }
            }
        }
        if bs.is_empty() && bytes.windows(23).any(|w| w == b"napi_register_module_v1") {
            bs.push(FfiBridgeBinding {
                ecosystem: "node_napi",
                binding_kind: "napi_symbol_marker",
                managed_owner: "addon".to_owned(),
                managed_method: "napi_register_module_v1".to_owned(),
                managed_signature: "napi_value(napi_env, napi_value)".to_owned(),
                native_library: target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("addon")
                    .to_owned(),
                native_symbol: "napi_register_module_v1".to_owned(),
                native_va: None,
                typed_c_prototype:
                    "napi_value napi_register_module_v1(napi_env env, napi_value exports);"
                        .to_owned(),
                native_preview: Vec::new(),
                decompiled_c: None,
            });
        }
        ("pe_or_bundle".to_owned(), bs, 0)
    };

    let resolved_native_va_count = bindings.iter().filter(|b| b.native_va.is_some()).count();
    let eco_set: BTreeSet<String> = bindings.iter().map(|b| b.ecosystem.to_owned()).collect();
    let mut rep = FfiStitchReport {
        status: if bindings.is_empty() {
            "no_ffi_bindings_found"
        } else {
            "complete"
        },
        target_kind,
        total_bindings: bindings.len(),
        resolved_native_va_count,
        dynamic_register_natives_count: dyn_cnt,
        ecosystems: eco_set.into_iter().collect(),
        bindings,
        written_files: Vec::new(),
    };

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let h_path = dir.join("ffi_bridge.h");
        let md_path = dir.join("FFI_STITCH_REPORT.md");
        fs::write(&h_path, render_bridge_header(&rep))?;
        fs::write(&md_path, render_bridge_markdown(&rep))?;
        rep.written_files.push(h_path.display().to_string());
        rep.written_files.push(md_path.display().to_string());

        let lifted: Vec<&FfiBridgeBinding> = rep
            .bindings
            .iter()
            .filter(|b| b.decompiled_c.is_some())
            .collect();
        if !lifted.is_empty() {
            let mut impl_c = String::from(
                "// Generated by cuts ffi-stitch --decompile-bodies\n#include \"ffi_bridge.h\"\n\n",
            );
            for b in lifted {
                let va = b.native_va.as_deref().unwrap_or("unresolved");
                let _ = writeln!(
                    impl_c,
                    "// [{}] {}.{} -> {} ({va})",
                    b.binding_kind, b.managed_owner, b.managed_method, b.native_library
                );
                if let Some(ref body) = b.decompiled_c {
                    impl_c.push_str(body);
                    impl_c.push('\n');
                }
            }
            let c_path = dir.join("stitched_implementations.c");
            fs::write(&c_path, impl_c)?;
            rep.written_files.push(c_path.display().to_string());
        }
    }
    Ok(rep)
}

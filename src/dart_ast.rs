//! Developer-grade Flutter / Dart AOT `.dart` package & MethodChannel reconstructor.
//!
//! Inspects `libapp.so` / Dart AOT snapshots (`kDartVmSnapshotData`,
//! `kDartIsolateSnapshotData`, `kDartIsolateSnapshotInstructions`), extracts
//! `package:<pkg>/<path>.dart` URIs, Object Pool (`PP` on ARM64 `x27` / x86_64 `r15`)
//! constant references, Flutter `MethodChannel` / `EventChannel` bridges, applies
//! `oss_resolver::detect_dart_oss`, and emits `///` DartDoc-annotated `.dart` libraries.

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::dart_aot;
use crate::dev_polish::{self, ClassNode, DocStyle, LineageGraph, MethodDocContext, MethodSigNode};
use crate::image::Image;
use crate::oss_resolver::{self, ItemDisposition, OssPolicy, OssResolutionReport};
use crate::reconstruct;
use crate::store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct DartDecompileOptions {
    pub max_functions: usize,
    pub package_filter: Option<String>,
    pub oss_policy: OssPolicy,
    pub oss_cache: Option<PathBuf>,
    pub app_only: bool,
}

impl Default for DartDecompileOptions {
    fn default() -> Self {
        Self {
            max_functions: 96,
            package_filter: None,
            oss_policy: OssPolicy::Auto,
            oss_cache: None,
            app_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlutterChannelRecord {
    pub channel: String,
    pub kind: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledDartFile {
    pub package_uri: String,
    pub package_name: String,
    pub relative_path: String,
    #[serde(default)]
    pub disposition: ItemDisposition,
    pub functions_lifted: usize,
    pub pp_loads_annotated: usize,
    pub dart_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlutterWidgetTree {
    pub screen_class: String,
    pub state_container: String,
    pub root_widget: String,
    #[serde(default)]
    pub child_widgets: Vec<String>,
    #[serde(default)]
    pub bound_channels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartAstReport {
    pub status: String,
    pub architecture: String,
    pub packages_detected: usize,
    pub files_emitted: usize,
    pub oss_packages_skipped: usize,
    pub functions_lifted: usize,
    pub pp_loads_annotated: usize,
    pub method_channels: Vec<FlutterChannelRecord>,
    #[serde(default)]
    pub widget_trees: Vec<FlutterWidgetTree>,
    pub files: Vec<DecompiledDartFile>,
    pub oss_report: OssResolutionReport,
    pub lineage: LineageGraph,
}

fn sanitize_dart_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, ch) in raw.chars().enumerate() {
        if i == 0 && ch.is_ascii_digit() {
            out.push('_');
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() { "dartFn".into() } else { out }
}

/// Extract `package:<pkg>/<file>.dart` URIs and Flutter MethodChannel/EventChannel clues
/// from snapshot strings.
pub fn extract_dart_uris_and_channels(
    strings: &[String],
) -> (Vec<String>, Vec<FlutterChannelRecord>) {
    let mut uris = BTreeSet::new();
    let mut channels = Vec::new();
    let mut seen_ch = BTreeSet::new();

    for (idx, s) in strings.iter().enumerate() {
        let mut cursor = 0usize;
        while let Some(rel) = s[cursor..].find("package:") {
            let start = cursor + rel;
            let tail = &s[start..];
            if let Some(end_rel) = tail.find(".dart") {
                let uri = &tail[..end_rel + 5];
                if uri.len() <= 160 && !uri.contains(' ') {
                    uris.insert(uri.to_owned());
                }
            }
            cursor = start + 8;
        }

        // Detect Flutter MethodChannel / EventChannel / BasicMessageChannel identifiers
        let looks_like_channel_name = (s.starts_with("flutter/")
            || s.starts_with("plugins.flutter.io/")
            || (s.contains('/')
                && s.contains('.')
                && !s.starts_with("package:")
                && !s.contains(' ')))
            && s.len() <= 96
            && s.bytes().all(|b| b.is_ascii_graphic());
        if looks_like_channel_name {
            let win_lo = idx.saturating_sub(6);
            let win_hi = (idx + 6).min(strings.len());
            let near_channel_api = strings[win_lo..win_hi].iter().any(|w| {
                w.contains("MethodChannel")
                    || w.contains("EventChannel")
                    || w.contains("BasicMessageChannel")
                    || w.contains("invokeMethod")
                    || w.contains("setMethodCallHandler")
            });
            if (near_channel_api
                || s.starts_with("flutter/")
                || s.starts_with("plugins.flutter.io/"))
                && seen_ch.insert(s.clone())
            {
                let kind = if strings[win_lo..win_hi]
                    .iter()
                    .any(|w| w.contains("EventChannel"))
                {
                    "EventChannel"
                } else {
                    "MethodChannel"
                };
                channels.push(FlutterChannelRecord {
                    channel: s.clone(),
                    kind: kind.into(),
                    evidence: "dart_snapshot_strings".into(),
                });
            }
        }
    }

    (uris.into_iter().collect(), channels)
}

/// Fast full-binary scanner for Dart `package:<pkg>/<path>.dart` URIs and Flutter
/// `MethodChannel` / `EventChannel` strings (works across 25+ MB `libapp.so` binaries
/// where the first 2,048 ELF strings precede the Dart Isolate snapshot).
fn scan_dart_package_uris_and_channels_in_bytes(
    bytes: &[u8],
) -> (Vec<String>, Vec<FlutterChannelRecord>) {
    let mut uris = BTreeSet::new();
    let mut channels = Vec::new();
    let mut seen_ch = BTreeSet::new();
    let cap = bytes.len().min(128 * 1024 * 1024);
    let data = &bytes[..cap];

    // 1. Scan for `package:` URIs ending in `.dart`
    let mut pos = 0usize;
    while pos + 13 < data.len() && uris.len() < 8192 {
        let Some(rel) = data[pos..].windows(8).position(|w| w == b"package:") else {
            break;
        };
        let start = pos + rel;
        let max_end = (start + 192).min(data.len());
        let slice = &data[start..max_end];
        if let Some(dart_rel) = slice.windows(5).position(|w| w == b".dart") {
            let cand = &slice[..dart_rel + 5];
            if cand
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'_' | b'-' | b'.'))
                && let Ok(s) = std::str::from_utf8(cand)
            {
                uris.insert(s.to_owned());
            }
            pos = start + dart_rel + 5;
        } else {
            pos = start + 8;
        }
    }

    // 2. Scan for `flutter/` and `plugins.flutter.io/` MethodChannel / EventChannel names
    for prefix in [b"flutter/".as_slice(), b"plugins.flutter.io/".as_slice()] {
        let mut p = 0usize;
        while p + prefix.len() < data.len() && channels.len() < 256 {
            let Some(rel) = data[p..].windows(prefix.len()).position(|w| w == prefix) else {
                break;
            };
            let start = p + rel;
            let mut end = start + prefix.len();
            while end < data.len()
                && end - start < 96
                && (data[end].is_ascii_alphanumeric()
                    || matches!(data[end], b'/' | b'.' | b'_' | b'-'))
            {
                end += 1;
            }
            if end > start + prefix.len()
                && let Ok(ch) = std::str::from_utf8(&data[start..end])
                && !ch.ends_with(".dart")
                && !ch.ends_with(".so")
                && !ch.contains("//")
                && seen_ch.insert(ch.to_owned())
            {
                channels.push(FlutterChannelRecord {
                    channel: ch.to_owned(),
                    kind: "MethodChannel".into(),
                    evidence: "dart_snapshot_full_scan".into(),
                });
            }
            p = end.max(start + prefix.len());
        }
    }

    (uris.into_iter().collect(), channels)
}

fn c_line_to_dart_stmt(line: &str) -> String {
    let t = line.trim();
    if t.is_empty()
        || t == "}"
        || t == "{"
        || t.starts_with("extern ")
        || t.starts_with("#include")
        || t.starts_with("uint64_t sub_")
        || t.starts_with("uint32_t sub_")
        || t.starts_with("int64_t sub_")
        || t.starts_with("int32_t sub_")
        || t.starts_with("void sub_")
        || t.starts_with("/* ")
    {
        return String::new();
    }
    let mut out = t.to_owned();
    for pat in [
        "uint64_t ",
        "int64_t ",
        "uint32_t ",
        "int32_t ",
        "uint16_t ",
        "int16_t ",
        "uint8_t ",
        "int8_t ",
        "uintptr_t ",
        "size_t ",
        "void* ",
        "void *",
    ] {
        out = out.replace(pat, "var ");
    }
    // Strip C pointer casts and dereference syntax so emitted Dart stays clean & readable.
    for cast in [
        "*(uint64_t *)",
        "*(uint64_t*)",
        "*(int64_t *)",
        "*(int64_t*)",
        "*(uint32_t *)",
        "*(uint32_t*)",
        "*(int32_t *)",
        "*(int32_t*)",
        "*(uint16_t *)",
        "*(uint8_t *)",
        "(uint64_t *)",
        "(uint64_t*)",
        "(uint32_t *)",
        "(uint32_t*)",
        "(int64_t)",
        "(uint64_t)",
        "(int32_t)",
        "(uint32_t)",
        "(int16_t)",
        "(uint16_t)",
        "(int8_t)",
        "(uint8_t)",
        "(uintptr_t)",
        "(void *)",
        "(void*)",
    ] {
        if out.contains(cast) {
            out = out.replace(cast, "");
        }
    }
    out = out.replace("->", ".").replace("NULL", "null");
    // Collapse double `var var ` after cast stripping.
    while out.contains("var var ") {
        out = out.replace("var var ", "var ");
    }
    out
}

pub fn decompile_dart_bytes_or_path(
    path: &Path,
    store_root: Option<&Path>,
    opts: &DartDecompileOptions,
) -> Result<DartAstReport, String> {
    let _split_td;
    let effective_path = if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)
            .map_err(|e| format!("failed to open split container {}: {e}", path.display()))?;
        let hit = vc
            .find_by_suffix("lib/arm64-v8a/libapp.so")
            .into_iter()
            .next()
            .or_else(|| {
                vc.find_by_suffix("lib/armeabi-v7a/libapp.so")
                    .into_iter()
                    .next()
            })
            .or_else(|| vc.find_by_suffix("libapp.so").into_iter().next())
            .ok_or_else(|| format!("no Flutter libapp.so found inside {}", path.display()))?;
        let so_bytes = vc
            .read_specific(&hit.inner_apk, &hit.virtual_path)
            .map_err(|e| format!("failed reading {}: {e}", hit.virtual_path))?;
        let td = oss_resolver::create_scoped_temp_dir("dart_split_ast")
            .map_err(|e| format!("tempdir error: {e}"))?;
        let p = td.path().join("libapp.so");
        fs::write(&p, so_bytes).map_err(|e| format!("write error: {e}"))?;
        _split_td = Some(td);
        p
    } else {
        _split_td = None;
        path.to_path_buf()
    };
    let bytes = fs::read(&effective_path)
        .map_err(|e| format!("failed to read {}: {e}", effective_path.display()))?;
    let is_standalone = dart_aot::has_snapshot_magic(&bytes);
    let probe = if is_standalone {
        Some(dart_aot::inspect_standalone_snapshot(&bytes))
    } else {
        dart_aot::probe_flutter_image(&effective_path).map_err(|e| format!("{e:#}"))?
    };

    let Some(report) = probe else {
        return Err(format!(
            "{} is not a Flutter/Dart AOT binary or standalone Dart snapshot",
            path.display()
        ));
    };

    // Supplement printable strings from the full file/rodata up to bounded cap
    let mut all_strings = report.strings.clone();
    let extra = oss_resolver::extract_ascii_strings_bounded(&bytes, 2048);
    let mut seen_s: BTreeSet<String> = all_strings.iter().cloned().collect();
    for s in extra {
        if seen_s.insert(s.clone()) {
            all_strings.push(s);
        }
    }

    let (mut uris, mut method_channels) = extract_dart_uris_and_channels(&all_strings);
    // Full-binary targeted `package:...dart` and `flutter/` channel scan so 24+ MB `libapp.so`
    // binaries recover all packages even when isolate strings sit past the first 2,048 ELF strings.
    let (full_uris, full_channels) = scan_dart_package_uris_and_channels_in_bytes(&bytes);
    if !full_uris.is_empty() {
        let mut merged_u: BTreeSet<String> = uris.into_iter().collect();
        merged_u.extend(full_uris);
        uris = merged_u.into_iter().collect();
    }
    if !full_channels.is_empty() {
        let mut seen_ch: BTreeSet<String> = method_channels
            .iter()
            .map(|c| c.channel.clone())
            .collect();
        for ch in full_channels {
            if seen_ch.insert(ch.channel.clone()) {
                method_channels.push(ch);
            }
        }
    }
    let oss_report =
        oss_resolver::detect_dart_oss(&uris, opts.oss_policy, opts.oss_cache.as_deref());

    let mut packages = BTreeSet::new();
    for u in &uris {
        if let Some(pkg) = u.strip_prefix("package:").and_then(|r| r.split('/').next()) {
            packages.insert(pkg.to_owned());
        }
    }
    let has_app_pkg = packages.iter().any(|p| {
        let pref = format!("package:{p}/");
        oss_report
            .detected_libraries
            .iter()
            .all(|l| !l.matched_prefixes.iter().any(|mp| pref.starts_with(mp)))
    });

    // Determine active non-skipped Dart package URIs to organize modules
    let mut grouped_uris: BTreeMap<String, (String, ItemDisposition)> = BTreeMap::new();
    let mut oss_packages_skipped = 0usize;
    let mut skipped_pkgs = BTreeSet::new();

    for uri in &uris {
        if opts.app_only
            && (uri.starts_with("dart:")
                || uri.starts_with("package:flutter/")
                || uri.starts_with("package:flutter_"))
        {
            oss_packages_skipped += 1;
            continue;
        }
        if let Some(ref flt) = opts.package_filter
            && !uri.contains(flt.as_str())
        {
            continue;
        }
        let pkg = uri
            .strip_prefix("package:")
            .and_then(|r| r.split('/').next())
            .unwrap_or("app")
            .to_owned();
        let disp = oss_resolver::classify_symbol_or_class(
            uri,
            &oss_report,
            opts.oss_policy,
            has_app_pkg || report.functions.len() > 0,
            opts.package_filter.is_some(),
        );
        if matches!(disp, ItemDisposition::SkipUnmodifiedOss(_)) {
            if skipped_pkgs.insert(pkg) {
                oss_packages_skipped += 1;
            }
            continue;
        }
        grouped_uris.entry(uri.clone()).or_insert((pkg, disp));
    }

    // Ensure at least one app module if snapshot has code/channels even with obfuscated URIs
    if grouped_uris.is_empty() {
        grouped_uris.insert(
            "package:app/main.dart".into(),
            ("app".into(), ItemDisposition::AppCode),
        );
    }

    // Prepare optional native lifting when input is an ELF/Mach-O libapp image
    let temp_dir_guard;
    let active_store = if let Some(sr) = store_root {
        sr.to_path_buf()
    } else {
        temp_dir_guard = oss_resolver::create_scoped_temp_dir("dart_ast")
            .map_err(|e| format!("tempdir error: {e}"))?;
        temp_dir_guard.path().to_path_buf()
    };
    let native_ctx = if !is_standalone && object::File::parse(&*bytes).is_ok() {
        let img = Image::open(&effective_path).ok();
        let snap = store::snapshot_input(
            &effective_path,
            &active_store,
            store::default_max_input_bytes(),
        )
        .ok();
        img.zip(snap)
    } else {
        None
    };

    let ch_labels: Vec<String> = method_channels.iter().map(|c| c.channel.clone()).collect();
    let mut lineage = LineageGraph::new();
    let mut uri_keys: Vec<String> = grouped_uris.keys().cloned().collect();

    // Filter functions when `--app-only` or `package_filter` is set and function carries library_uri.
    let eligible_fns: Vec<&dart_aot::DartFunctionHint> = report
        .functions
        .iter()
        .filter(|fh| {
            if let Some(ref luri) = fh.library_uri {
                if opts.app_only
                    && (luri.starts_with("dart:")
                        || luri.starts_with("package:flutter/")
                        || luri.starts_with("package:flutter_"))
                {
                    return false;
                }
                if let Some(ref flt) = opts.package_filter
                    && !luri.contains(flt.as_str())
                {
                    return false;
                }
                if let Some((_, disp)) = grouped_uris.get(luri)
                    && matches!(disp, ItemDisposition::SkipUnmodifiedOss(_))
                {
                    return false;
                }
                // Ensure library_uri recovered from Clustered Snapshot has an entry in grouped_uris.
                if !grouped_uris.contains_key(luri)
                    && luri.starts_with("package:")
                    && !(opts.app_only
                        && (luri.starts_with("package:flutter/")
                            || luri.starts_with("package:flutter_")))
                {
                    return true;
                }
            }
            true
        })
        .take(opts.max_functions)
        .collect();

    for fh in &eligible_fns {
        if let Some(ref luri) = fh.library_uri
            && luri.starts_with("package:")
            && !grouped_uris.contains_key(luri)
        {
            let pkg = luri
                .strip_prefix("package:")
                .and_then(|r| r.split('/').next())
                .unwrap_or("app")
                .to_owned();
            let disp = oss_resolver::classify_symbol_or_class(
                luri,
                &oss_report,
                opts.oss_policy,
                true,
                opts.package_filter.is_some(),
            );
            if !matches!(disp, ItemDisposition::SkipUnmodifiedOss(_)) {
                grouped_uris.insert(luri.clone(), (pkg, disp));
                uri_keys.push(luri.clone());
            }
        }
    }
    uri_keys.sort();
    uri_keys.dedup();

    // Bucket functions by exact Clustered Snapshot `library_uri` first, distributing remaining
    // unassigned prologue-scanned functions across active modules.
    let mut fns_by_uri: BTreeMap<String, Vec<&dart_aot::DartFunctionHint>> = BTreeMap::new();
    let mut unassigned_fns: Vec<&dart_aot::DartFunctionHint> = Vec::new();
    for &fh in &eligible_fns {
        if let Some(ref luri) = fh.library_uri
            && grouped_uris.contains_key(luri)
        {
            fns_by_uri.entry(luri.clone()).or_default().push(fh);
        } else {
            unassigned_fns.push(fh);
        }
    }
    let num_files = uri_keys.len().max(1);
    let fns_per_file = (unassigned_fns.len() + num_files - 1) / num_files.max(1);
    let mut un_idx = 0usize;
    for uri in &uri_keys {
        let end = (un_idx + fns_per_file).min(unassigned_fns.len());
        if un_idx < end {
            fns_by_uri
                .entry(uri.clone())
                .or_default()
                .extend_from_slice(&unassigned_fns[un_idx..end]);
            un_idx = end;
        }
    }

    let mut functions_lifted = 0usize;
    let mut pp_loads_annotated = 0usize;
    let mut files = Vec::new();

    for uri in &uri_keys {
        let (pkg, disp) = grouped_uris[uri].clone();
        let sub_path = uri
            .strip_prefix(&format!("package:{pkg}/"))
            .unwrap_or("main.dart");
        let assigned_fns = fns_by_uri.get(uri).cloned().unwrap_or_default();
        let default_cls_name = sanitize_dart_ident(
            sub_path
                .trim_end_matches(".dart")
                .rsplit('/')
                .next()
                .unwrap_or("AppModule"),
        );
        let cls_name = assigned_fns
            .iter()
            .find_map(|fh| fh.owner_class.as_deref())
            .filter(|c| !c.is_empty() && *c != "::")
            .map(sanitize_dart_ident)
            .unwrap_or(default_cls_name);
        let fqn = format!("{pkg}.{cls_name}");
        let rel_path = format!("flutter/lib/{sub_path}");

        let mut msigs = Vec::new();
        for fh in &assigned_fns {
            let short_fn = fh
                .name
                .rsplit('.')
                .next()
                .unwrap_or(&fh.name);
            msigs.push(MethodSigNode {
                name: sanitize_dart_ident(short_fn),
                arity: 2,
                vtable_slot: None,
                is_abstract: false,
                is_static: false,
                param_names: vec!["arg0".into(), "arg1".into()],
            });
        }
        lineage.register_class(ClassNode {
            fqn: fqn.clone(),
            simple_name: cls_name.clone(),
            language: "dart".into(),
            super_fqn: None,
            interfaces: Vec::new(),
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: msigs,
            oss_deps: Vec::new(),
        });

        let cnode = lineage.classes.get(&fqn).cloned();
        let mut src = String::new();
        let _ = writeln!(src, "// Library: {uri}");
        let _ = writeln!(src, "// Architecture: {}", report.architecture);
        if !ch_labels.is_empty() && uri == &uri_keys[0] {
            let _ = writeln!(src, "// MethodChannels: {}", ch_labels.join(", "));
        }
        src.push('\n');
        if let Some(ref cn) = cnode {
            src.push_str(&dev_polish::render_class_doc(
                DocStyle::DartDoc,
                cn,
                &lineage,
                None,
            ));
        }
        let _ = writeln!(src, "class {cls_name} {{");

        let mut file_pp_cnt = 0usize;
        for fh in &assigned_fns {
            let short_raw = fh.name.rsplit('.').next().unwrap_or(&fh.name);
            let fn_name = sanitize_dart_ident(short_raw);
            let va_parsed = u64::from_str_radix(fh.address.trim_start_matches("0x"), 16).ok();
            let pp_summary = if !fh.resolved_pool_refs.is_empty() {
                let refs: Vec<String> = fh
                    .resolved_pool_refs
                    .iter()
                    .take(8)
                    .map(|r| format!("[PP+0x{:x}] {}={}", r.pool_offset, r.kind, r.value))
                    .collect();
                let cnt = fh.resolved_pool_refs.len().max(fh.pool_offsets.len());
                file_pp_cnt += cnt;
                pp_loads_annotated += cnt;
                format!(
                    "Dart AOT routine @ {}; ObjectPool: {}",
                    fh.address,
                    refs.join(", ")
                )
            } else if fh.pool_offsets.is_empty() {
                format!("Dart AOT routine @ {}", fh.address)
            } else {
                let offs: Vec<String> = fh
                    .pool_offsets
                    .iter()
                    .take(8)
                    .map(|o| format!("[PP+0x{o:x}]"))
                    .collect();
                file_pp_cnt += fh.pool_offsets.len();
                pp_loads_annotated += fh.pool_offsets.len();
                format!(
                    "Dart AOT routine @ {}; ObjectPool: {}",
                    fh.address,
                    offs.join(", ")
                )
            };
            let chan_slice: &[String] = if uri == &uri_keys[0] { &ch_labels } else { &[] };
            src.push_str(&dev_polish::render_method_doc(
                DocStyle::DartDoc,
                1,
                &MethodDocContext {
                    summary: Some(&pp_summary),
                    overrides: None,
                    callers: &[],
                    resource_refs: &[],
                    jni_library: None,
                    jni_va: None,
                    jni_symbol: None,
                    jni_c_file: None,
                    native_crypto: &[],
                    managed_crypto: &[],
                    channel_links: chan_slice,
                },
            ));
            let _ = writeln!(src, "    dynamic {fn_name}(dynamic arg0, dynamic arg1) {{");
            for r in fh.resolved_pool_refs.iter().take(12) {
                let _ = writeln!(
                    src,
                    "        // [PP+0x{:x} slot#{}] {}: {}",
                    r.pool_offset, r.pool_index, r.kind, r.value
                );
            }
            if let (Some(va), Some((img, snap))) = (va_parsed, &native_ctx) {
                let (c_body, _) = reconstruct::decompile_one_to_clean_c(
                    &active_store,
                    &snap.binary_id,
                    img,
                    va,
                    &fn_name,
                );
                let mut emitted_line = false;
                for line in c_body.lines().skip(1) {
                    let dl = c_line_to_dart_stmt(line);
                    if !dl.is_empty() {
                        let _ = writeln!(src, "        {dl}");
                        emitted_line = true;
                    }
                }
                if !emitted_line {
                    let _ = writeln!(src, "        return arg0;");
                }
            } else {
                let _ = writeln!(
                    src,
                    "        // AOT snapshot stubless placeholder @ {}",
                    fh.address
                );
                let _ = writeln!(src, "        return arg0;");
            }
            src.push_str("    }\n\n");
            functions_lifted += 1;
        }

        if assigned_fns.is_empty() && !ch_labels.is_empty() && uri == &uri_keys[0] {
            for ch in &method_channels {
                let mn = sanitize_dart_ident(ch.channel.rsplit('/').next().unwrap_or("invoke"));
                let _ = writeln!(
                    src,
                    "    /// Invokes Flutter {} channel `{}`.\n    Future<dynamic> {mn}(String method, [dynamic args]) async {{\n        return <String, dynamic>{{'channel': '{}', 'method': method, 'args': args}};\n    }}\n",
                    ch.kind, ch.channel, ch.channel
                );
                functions_lifted += 1;
            }
        }

        src.push_str("}\n");
        files.push(DecompiledDartFile {
            package_uri: uri.clone(),
            package_name: pkg,
            relative_path: rel_path,
            disposition: disp,
            functions_lifted: assigned_fns.len(),
            pp_loads_annotated: file_pp_cnt,
            dart_source: src,
        });
    }
    lineage.finalize();
    let widget_trees = extract_flutter_widget_trees(&all_strings, &files, &method_channels);

    Ok(DartAstReport {
        status: "ok".into(),
        architecture: report.architecture,
        packages_detected: packages.len(),
        files_emitted: files.len(),
        oss_packages_skipped,
        functions_lifted,
        pp_loads_annotated,
        method_channels,
        widget_trees,
        files,
        oss_report,
        lineage,
    })
}

fn extract_flutter_widget_trees(
    strings: &[String],
    files: &[DecompiledDartFile],
    channels: &[FlutterChannelRecord],
) -> Vec<FlutterWidgetTree> {
    const WIDGETS: &[&str] = &[
        "MaterialApp",
        "CupertinoApp",
        "Scaffold",
        "AppBar",
        "Container",
        "Column",
        "Row",
        "Stack",
        "Expanded",
        "Padding",
        "Center",
        "ListView",
        "GridView",
        "Text",
        "Image",
        "ElevatedButton",
        "TextButton",
        "GestureDetector",
        "InkWell",
        "StreamBuilder",
        "BlocBuilder",
        "Consumer",
    ];
    const CONTAINERS: &[&str] = &[
        "BlocBuilder",
        "Bloc",
        "Cubit",
        "Provider",
        "Consumer",
        "Riverpod",
        "ChangeNotifier",
        "StatefulWidget",
        "StatelessWidget",
    ];

    let mut found_widgets = BTreeSet::new();
    let mut found_container: Option<String> = None;
    for s in strings {
        for w in WIDGETS {
            if s == w || s.contains(w) {
                found_widgets.insert((*w).to_owned());
            }
        }
        if found_container.is_none() {
            for sc in CONTAINERS {
                if s.contains(sc) {
                    found_container = Some((*sc).to_owned());
                    break;
                }
            }
        }
    }
    let ch_names: Vec<String> = channels.iter().map(|c| c.channel.clone()).collect();
    if found_widgets.is_empty() && found_container.is_none() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let root_widget = if found_widgets.contains("MaterialApp") {
        "MaterialApp".to_owned()
    } else if found_widgets.contains("Scaffold") {
        "Scaffold".to_owned()
    } else {
        found_widgets
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| "Widget".into())
    };
    let children: Vec<String> = found_widgets
        .into_iter()
        .filter(|w| w != &root_widget)
        .collect();
    let screen = files
        .first()
        .map(|f| f.package_uri.clone())
        .unwrap_or_else(|| "package:app/main.dart".into());
    out.push(FlutterWidgetTree {
        screen_class: screen,
        state_container: found_container.unwrap_or_else(|| "StatelessWidget".into()),
        root_widget,
        child_widgets: children,
        bound_channels: ch_names,
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn extracts_dart_packages_channels_and_emits_dartdoc() {
        let mut snap = vec![0u8; 512];
        snap[0..4].copy_from_slice(&dart_aot::DART_SNAPSHOT_MAGIC);
        snap[12..20].copy_from_slice(&3u64.to_le_bytes()); // FullAOT
        snap[20..28].copy_from_slice(b"abc12345");
        let payload = b"package:my_game/net/auth_service.dart\0package:flutter/material.dart\0MethodChannel\0com.game.app/billing\0";
        snap[64..64 + payload.len()].copy_from_slice(payload);

        let dir = oss_resolver::create_scoped_temp_dir("dart_unit").unwrap();
        let p = dir.path().join("isolate.snapshot");
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(&snap).unwrap();

        let report =
            decompile_dart_bytes_or_path(&p, None, &DartDecompileOptions::default()).expect("dart");
        assert!(report.packages_detected >= 2);
        assert!(
            report
                .method_channels
                .iter()
                .any(|c| c.channel == "com.game.app/billing")
        );
        assert_eq!(report.oss_packages_skipped, 1); // flutter skipped under Auto when my_game exists
        assert!(
            report
                .files
                .iter()
                .any(|df| df.package_name == "my_game" && df.dart_source.contains("/// "))
        );
    }

    #[test]
    fn clustered_snapshot_emits_real_class_and_method_names_with_app_only_filter() {
        fn push_u(out: &mut Vec<u8>, mut v: u64) {
            while v >= 128 {
                out.push((v & 0x7f) as u8);
                v >>= 7;
            }
            out.push((v as u8) + 128);
        }
        fn push_r(out: &mut Vec<u8>, v: u32) {
            out.push((v as u8) + 128);
        }

        let mut snap = Vec::new();
        snap.extend_from_slice(&dart_aot::DART_SNAPSHOT_MAGIC);
        snap.extend_from_slice(&2048u64.to_le_bytes());
        snap.extend_from_slice(&3u64.to_le_bytes());
        snap.extend_from_slice(b"0123456789abcdef0123456789abcdef");
        snap.extend_from_slice(b"product arm64-sysv null-safety compressed-pointers\0");

        push_u(&mut snap, 0);
        push_u(&mut snap, 11);
        push_u(&mut snap, 5);
        push_u(&mut snap, 2);

        // OneByteString (6), Library (2), Class (1), Function (2), Code (0)
        push_u(&mut snap, 92 << 1);
        push_u(&mut snap, 6);
        push_u(&mut snap, 13 << 1);
        push_u(&mut snap, 2);
        push_u(&mut snap, 5 << 1);
        push_u(&mut snap, 1);
        push_u(&mut snap, 7 << 1);
        push_u(&mut snap, 2);
        push_u(&mut snap, 17 << 1);
        push_u(&mut snap, 0);

        for s in [
            "package:wallet_app/pay/checkout_bloc.dart",
            "package:flutter/widgets.dart",
            "CheckoutBloc",
            "submitOrder",
            "buildFrameworkWidget",
            "flutter/platform",
        ] {
            push_u(&mut snap, s.len() as u64);
            snap.extend_from_slice(s.as_bytes());
        }
        // Library #7: wallet_app
        push_r(&mut snap, 1);
        push_r(&mut snap, 1);
        push_u(&mut snap, 0);
        // Library #8: flutter
        push_r(&mut snap, 2);
        push_r(&mut snap, 2);
        push_u(&mut snap, 0);
        // Class #9: CheckoutBloc in Library #7
        push_r(&mut snap, 3);
        push_r(&mut snap, 7);
        push_r(&mut snap, 0);
        push_r(&mut snap, 0);
        // Function #10: CheckoutBloc.submitOrder
        push_r(&mut snap, 4);
        push_r(&mut snap, 9);
        push_r(&mut snap, 0);
        push_u(&mut snap, 2);
        // Function #11: flutter buildFrameworkWidget in Library #8
        push_r(&mut snap, 5);
        push_r(&mut snap, 8);
        push_r(&mut snap, 0);
        push_u(&mut snap, 1);

        let dir = oss_resolver::create_scoped_temp_dir("dart_clustered_ast").unwrap();
        let p = dir.path().join("app_isolate.snapshot");
        fs::write(&p, &snap).unwrap();

        let opts = DartDecompileOptions {
            app_only: true,
            ..Default::default()
        };
        let rep = decompile_dart_bytes_or_path(&p, None, &opts).expect("decompile clustered dart");
        assert!(rep.files.iter().all(|f| f.package_name == "wallet_app"));
        let wallet_src = &rep.files[0].dart_source;
        assert!(wallet_src.contains("class CheckoutBloc {"), "{wallet_src}");
        assert!(
            wallet_src.contains("dynamic submitOrder("),
            "{wallet_src}"
        );
        assert!(!wallet_src.contains("buildFrameworkWidget"));
    }
}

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

fn c_line_to_dart_stmt(line: &str) -> String {
    let t = line.trim();
    if t.is_empty() || t == "}" {
        return String::new();
    }
    let mut out = t.to_owned();
    for pat in ["uint64_t ", "int64_t ", "uint32_t ", "int32_t ", "void* "] {
        out = out.replace(pat, "var ");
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

    let (uris, method_channels) = extract_dart_uris_and_channels(&all_strings);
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
    let uri_keys: Vec<String> = grouped_uris.keys().cloned().collect();
    let total_fns_cap = opts.max_functions.min(report.functions.len());
    let mut fn_idx = 0usize;
    let mut functions_lifted = 0usize;
    let mut pp_loads_annotated = 0usize;
    let mut files = Vec::new();

    // Distribute discovered Dart AOT functions across recovered Dart library URIs
    let num_files = uri_keys.len().max(1);
    let fns_per_file = (total_fns_cap + num_files - 1) / num_files;

    for uri in &uri_keys {
        let (pkg, disp) = grouped_uris[uri].clone();
        let sub_path = uri
            .strip_prefix(&format!("package:{pkg}/"))
            .unwrap_or("main.dart");
        let cls_name = sanitize_dart_ident(
            sub_path
                .trim_end_matches(".dart")
                .rsplit('/')
                .next()
                .unwrap_or("AppModule"),
        );
        let fqn = format!("{pkg}.{cls_name}");
        let rel_path = format!("flutter/lib/{sub_path}");

        let start = fn_idx;
        let end = (start + fns_per_file).min(total_fns_cap);
        fn_idx = end;
        let assigned_fns = &report.functions[start..end];

        let mut msigs = Vec::new();
        for fh in assigned_fns {
            msigs.push(MethodSigNode {
                name: sanitize_dart_ident(&fh.name),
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
        for fh in assigned_fns {
            let fn_name = sanitize_dart_ident(&fh.name);
            let va_parsed = u64::from_str_radix(fh.address.trim_start_matches("0x"), 16).ok();
            let pp_summary = if fh.pool_offsets.is_empty() {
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
}

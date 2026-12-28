//! High-level Dalvik -> Idiomatic Java AST decompiler & cross-layer APK linker.
//!
//! Lifts decoded DEX class/field/method/debug metadata and Dalvik instructions
//! into structured Java AST (`package`, `import`, generic `Signature`, `if/else`,
//! `for`, `while`, `do-while`, `switch`, `try/catch/finally`, `synchronized`),
//! folds Java idioms (`new Foo(...)`, `StringBuilder` `+`, `new T[]{...}`, `?:`,
//! `&&`/`||`), maps `0x7f......` constants via `resources.arsc` (`R.*`), and emits
//! cross-layer JNI native VA/C-file and crypto provenance annotations.

#![allow(dead_code, clippy::large_enum_variant)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::android_axml;
use crate::android_resources::{self, ResourceRecord};
use crate::dalvik_exceptions::{self, DalvikExceptionTarget, ExceptionAnalysis};
use crate::dalvik_flow::{self, ControlFlow};
use crate::dev_polish::{
    self, ClassNode, DocStyle, LineageGraph, MethodDocContext, MethodSigNode, SymbolSuggestion,
    VarRole,
};
use crate::dex::{
    self, DalvikEncodedConst, DalvikFieldDef, DalvikReferences, DexClass, DexCodeItem,
    DexDefinedMethod, DexInstruction, DexMethodKind, DexPayload,
};
use crate::oss_resolver::{self, ItemDisposition, OssPolicy, OssResolutionReport};
use crate::secp256k1_audit;

const MAX_METHOD_ROWS: usize = 65_536;
const MAX_ARRAY_PREVIEW_ELEMS: usize = 256;
const MAX_REGION_DEPTH: usize = 24;
const MAX_DEX_MEMBERS: usize = 32;
const MAX_SO_SCAN_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Public API Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JniNativeInfo {
    pub library: String,
    pub va: u64,
    pub c_file: Option<String>,
    pub crypto_algorithms: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct JavaLinkContext {
    /// Mapping `0x7fPPTTEEEE` -> `"@type/name"` from `resources.arsc`.
    pub resource_ids: BTreeMap<u32, String>,
    /// Application package from `AndroidManifest.xml` (e.g. `"com.game.app"`).
    pub app_package: Option<String>,
    /// Indexed `Java_*` native symbol implementations keyed by JNI symbol name.
    pub jni_targets: BTreeMap<String, JniNativeInfo>,
    /// Optional SHA-256 hex digest of the source `classes*.dex`.
    pub dex_sha256: Option<String>,
    /// Policy controlling open-source library skipping/replacement.
    pub oss_policy: OssPolicy,
    /// Emit contextual semantic variable/parameter names and developer Javadoc.
    pub apply_semantic_names: bool,
    /// Optional pre-merged project-wide lineage graph (inherits & callers across files).
    pub external_lineage: Option<LineageGraph>,
}

impl Default for JavaLinkContext {
    fn default() -> Self {
        Self {
            resource_ids: BTreeMap::new(),
            app_package: None,
            jni_targets: BTreeMap::new(),
            dex_sha256: None,
            oss_policy: OssPolicy::Auto,
            apply_semantic_names: true,
            external_lineage: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct JavaDecompileOptions {
    pub class_filter: Option<String>,
    pub method_filter: Option<String>,
    pub max_classes: usize,
    pub max_methods_per_class: usize,
    pub hide_synthetic: bool,
    pub app_only: bool,
    pub allow_fqns: Option<BTreeSet<String>>,
}

impl Default for JavaDecompileOptions {
    fn default() -> Self {
        Self {
            class_filter: None,
            method_filter: None,
            max_classes: 64,
            max_methods_per_class: 256,
            hide_synthetic: false,
            app_only: false,
            allow_fqns: None,
        }
    }
}

pub fn is_known_ad_or_framework_class(java_name: &str, app_package: Option<&str>) -> bool {
    if let Some(pkg) = app_package
        && !pkg.is_empty()
        && java_name.starts_with(pkg)
        && !java_name.ends_with(".R")
        && !java_name.contains(".R$")
        && !java_name.ends_with(".BuildConfig")
    {
        return false;
    }
    if java_name == "R"
        || java_name.ends_with(".R")
        || java_name.contains(".R$")
        || java_name.ends_with(".BuildConfig")
    {
        return true;
    }
    const SDK_PREFIXES: &[&str] = &[
        "_COROUTINE.",
        "java.",
        "javax.",
        "sun.",
        "dalvik.",
        "android.",
        "kotlin.",
        "kotlinx.",
        "androidx.",
        "com.android.",
        "com.google.android.gms.",
        "com.google.firebase.",
        "com.google.common.",
        "com.google.gson.",
        "com.google.android.",
        "com.google.errorprone.",
        "com.google.j2objc.",
        "io.ktor.",
        "com.besthttp.",
        "okhttp3.",
        "okio.",
        "retrofit2.",
        "com.squareup.",
        "com.applovin.",
        "com.appsflyer.",
        "com.facebook.ads.",
        "com.facebook.internal.",
        "com.facebook.appevents.",
        "com.facebook.share.",
        "com.facebook.login.",
        "com.bytedance.",
        "com.unity3d.",
        "bitter.jnibridge.",
        "org.fmod.",
        "com.ironsource.",
        "com.vungle.",
        "com.chartboost.",
        "com.inmobi.",
        "com.mbridge.",
        "com.fyber.",
        "com.moloco.",
        "com.adcolony.",
        "com.pgl.",
        "com.tapjoy.",
        "com.adjust.",
        "com.singular.",
        "com.onesignal.",
        "io.bidmachine.",
        "com.amazon.device.ads.",
        "com.yandex.",
        "io.appmetrica.",
        "com.my.target.",
        "com.safedk.",
        "sg.bigo.",
        "com.pubmatic.",
        "com.cleverads.",
        "com.smaato.",
        "com.verve.",
        "org.json.",
        "org.apache.",
        "org.slf4j.",
        "org.jetbrains.",
        "org.intellij.",
        "org.checkerframework.",
        "org.w3c.",
        "org.xml.",
    ];
    SDK_PREFIXES.iter().any(|p| java_name.starts_with(p))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledJavaClass {
    pub descriptor: String,
    pub java_name: String,
    pub relative_path: String,
    pub methods_decompiled: usize,
    pub jni_links_annotated: usize,
    pub resource_refs_resolved: usize,
    pub crypto_annotations: usize,
    pub fallback_dispatch_methods: usize,
    #[serde(default)]
    pub disposition: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexJavaReport {
    pub status: &'static str,
    pub app_package: Option<String>,
    pub dex_count: usize,
    pub classes_emitted: usize,
    pub methods_emitted: usize,
    pub jni_links_annotated: usize,
    pub resource_refs_resolved: usize,
    pub crypto_annotations: usize,
    pub fallback_dispatch_methods: usize,
    #[serde(default)]
    pub oss_libraries_detected: usize,
    #[serde(default)]
    pub oss_classes_skipped: usize,
    #[serde(default)]
    pub oss_report: Option<OssResolutionReport>,
    #[serde(default)]
    pub symbol_suggestions: Vec<SymbolSuggestion>,
    pub r_java_path: Option<String>,
    pub r_java_source: Option<String>,
    pub classes: Vec<DecompiledJavaClass>,
}

/// Extract the `package="..."` attribute from decoded `AndroidManifest.xml`.
pub fn extract_manifest_package(xml: &str) -> Option<String> {
    let manifest_pos = xml.find("<manifest")?;
    let tail = &xml[manifest_pos..];
    let end_tag = tail.find('>')?;
    let attrs = &tail[..end_tag];
    for pat in ["package=\"", "package='"] {
        if let Some(pos) = attrs.find(pat) {
            let quote = pat.as_bytes()[pat.len() - 1] as char;
            let rest = &attrs[pos + pat.len()..];
            if let Some(end_q) = rest.find(quote) {
                let pkg = rest[..end_q].trim();
                if !pkg.is_empty() {
                    return Some(pkg.to_owned());
                }
            }
        }
    }
    None
}

/// Generate a compilable `R.java` source mapping `0x7f......` IDs to symbolic names.
pub fn generate_r_java(
    app_package: Option<&str>,
    resource_ids: &BTreeMap<u32, String>,
) -> Option<(String, String)> {
    if resource_ids.is_empty() {
        return None;
    }
    let mut by_type: BTreeMap<String, Vec<(String, u32)>> = BTreeMap::new();
    let mut used_names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (&id, label) in resource_ids {
        let stripped = label.trim_start_matches('@');
        let (rtype_raw, rname_raw) = stripped.split_once('/').unwrap_or(("res", stripped));
        let rtype = sanitize_java_ident(rtype_raw);
        let base_name = sanitize_java_ident(rname_raw);
        let seen = used_names.entry(rtype.clone()).or_default();
        let field_name = if seen.insert(base_name.clone()) {
            base_name
        } else {
            let alt = format!("{base_name}_{id:08x}");
            seen.insert(alt.clone());
            alt
        };
        by_type.entry(rtype).or_default().push((field_name, id));
    }

    let mut out = String::new();
    let mut rel_path = String::new();
    if let Some(pkg) = app_package.map(str::trim).filter(|s| !s.is_empty()) {
        let pkg_clean = pkg
            .split('.')
            .map(sanitize_java_ident)
            .collect::<Vec<_>>()
            .join(".");
        let _ = writeln!(out, "package {pkg_clean};\n");
        rel_path.push_str(&pkg_clean.replace('.', "/"));
        rel_path.push('/');
    }
    rel_path.push_str("R.java");

    out.push_str("public final class R {\n");
    for (rtype, entries) in &by_type {
        let _ = writeln!(out, "    public static final class {rtype} {{");
        for (name, id) in entries {
            let _ = writeln!(out, "        public static final int {name} = 0x{id:08x};");
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n");
    Some((rel_path, out))
}

pub(crate) fn build_dex_lineage_and_oss(
    dex_bytes: &[u8],
    refs: &DalvikReferences<'_>,
    link_ctx: &JavaLinkContext,
) -> (LineageGraph, OssResolutionReport, bool) {
    let total_classes = refs.class_count();
    let scan_limit = total_classes.min(2048);
    let mut graph = link_ctx
        .external_lineage
        .clone()
        .unwrap_or_else(LineageGraph::new);
    let mut descriptors = Vec::with_capacity(scan_limit);
    let mut custom_jni = Vec::new();

    for ci in 0..scan_limit {
        let Ok(cls) = refs.class_def(ci) else {
            continue;
        };
        let desc = cls.descriptor.value.as_str();
        if !desc.starts_with('L') || !desc.ends_with(';') {
            continue;
        }
        descriptors.push(desc.to_owned());
        let fqn = descriptor_to_java_fqn(desc);
        let super_fqn = cls
            .superclass_type_index
            .and_then(|ti| refs.type_descriptor(ti, 0).ok())
            .map(|n| descriptor_to_java_fqn(&n.value));
        let interfaces: Vec<String> = refs
            .class_interfaces(&cls)
            .into_iter()
            .map(|d| descriptor_to_java_fqn(&d))
            .collect();

        let mut sig_methods = Vec::new();
        if let Some(mp) = dex::class_methods(dex_bytes, cls.index, 0, 64).methods {
            for m in mp.items {
                let pdescs = refs.full_parameter_descriptors(m.method.parameters_offset);
                let is_native = (m.access_flags & 0x0100) != 0;
                if is_native {
                    let internal = desc.trim_start_matches('L').trim_end_matches(';');
                    let short_jni = format!(
                        "Java_{}_{}",
                        jni_mangle(internal),
                        jni_mangle(&m.method.name.value)
                    );
                    if link_ctx.jni_targets.contains_key(&short_jni)
                        || link_ctx
                            .jni_targets
                            .keys()
                            .any(|k| k.starts_with(&format!("{short_jni}__")))
                    {
                        custom_jni.push(desc.to_owned());
                    }
                }
                sig_methods.push(MethodSigNode {
                    name: m.method.name.value,
                    arity: pdescs.len(),
                    vtable_slot: None,
                    is_abstract: (m.access_flags & 0x0400) != 0,
                    is_static: (m.access_flags & 0x0008) != 0,
                    param_names: Vec::new(),
                });
            }
        }

        graph.register_class(ClassNode {
            fqn: fqn.clone(),
            simple_name: fqn.rsplit('.').next().unwrap_or(&fqn).to_owned(),
            language: "java".to_owned(),
            super_fqn,
            interfaces,
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: sig_methods,
            oss_deps: Vec::new(),
        });
    }

    graph.finalize();
    let oss_report = oss_resolver::detect_jvm_oss(
        &descriptors,
        &[],
        &custom_jni,
        link_ctx.app_package.as_deref(),
        link_ctx.oss_policy,
        None,
    );
    let has_app_or_modified = descriptors.iter().any(|d| {
        !matches!(
            oss_resolver::classify_symbol_or_class(
                d,
                &oss_report,
                link_ctx.oss_policy,
                true,
                false
            ),
            ItemDisposition::SkipUnmodifiedOss(_)
        )
    });
    (graph, oss_report, has_app_or_modified)
}

/// Decompile classes in a single DEX byte buffer using optional cross-layer linking metadata.
pub fn decompile_dex_bytes(
    dex_bytes: &[u8],
    opts: &JavaDecompileOptions,
    link_ctx: &JavaLinkContext,
) -> Result<DexJavaReport> {
    let refs = DalvikReferences::parse(dex_bytes)
        .map_err(|msg| anyhow::anyhow!("invalid DEX container: {msg}"))?;
    let total_classes = refs.class_count();
    let max_classes = opts.max_classes.clamp(1, 16_384);
    let max_methods = opts.max_methods_per_class.clamp(1, 4_096);

    let sha_hex = link_ctx.dex_sha256.clone().unwrap_or_else(|| {
        let mut h = Sha256::new();
        h.update(dex_bytes);
        hex_lower(&h.finalize())
    });

    let (mut lineage, mut oss_report, has_app_or_modified) =
        build_dex_lineage_and_oss(dex_bytes, &refs, link_ctx);

    let res_lookup = ResourceNameIndex::new(&link_ctx.resource_ids);
    let mut classes = Vec::new();
    let mut suggestions = Vec::new();
    let mut total_methods = 0usize;
    let mut total_jni = 0usize;
    let mut total_res = 0usize;
    let mut total_crypto = 0usize;
    let mut total_fallback = 0usize;
    let mut oss_classes_skipped = 0usize;

    // Collect all candidate class descriptors, prioritize app-package classes ahead of
    // framework/Ad-SDK/`R$*`, and honor `--app-only`.
    let mut candidates = Vec::new();
    let explicit_filter = opts.class_filter.is_some();
    let querying_r = opts
        .class_filter
        .as_deref()
        .is_some_and(|f| f == "R" || f.ends_with(".R") || f.contains("R$"));
    let app_pkg = link_ctx.app_package.as_deref();
    for cls_idx in 0..total_classes {
        let Ok(cls) = refs.class_def(cls_idx) else {
            continue;
        };
        let desc = cls.descriptor.value.as_str();
        if !desc.starts_with('L') || !desc.ends_with(';') {
            continue;
        }
        if opts.hide_synthetic && (cls.access_flags & 0x1000) != 0 {
            continue;
        }
        let java_name = descriptor_to_java_fqn(desc);
        if let Some(ref allow) = opts.allow_fqns
            && !allow.contains(&java_name)
        {
            continue;
        }
        if let Some(ref cf) = opts.class_filter
            && !desc.contains(cf)
            && !java_name.contains(cf)
        {
            continue;
        }
        // Suppress generated `R`, `R$*`, and `BuildConfig` whenever `app_only` or `class_filter` is active (unless querying `R`).
        if !querying_r
            && (opts.app_only || explicit_filter || !link_ctx.resource_ids.is_empty())
            && (java_name == "R"
                || java_name.ends_with(".R")
                || java_name.contains(".R$")
                || java_name.ends_with(".BuildConfig"))
        {
            continue;
        }
        let is_sdk = is_known_ad_or_framework_class(&java_name, app_pkg);
        if opts.app_only && is_sdk && opts.class_filter.is_none() {
            oss_classes_skipped += 1;
            continue;
        }
        let disp = oss_resolver::classify_symbol_or_class(
            desc,
            &oss_report,
            link_ctx.oss_policy,
            has_app_or_modified,
            explicit_filter,
        );
        if matches!(disp, ItemDisposition::SkipUnmodifiedOss(_)) {
            oss_classes_skipped += 1;
            continue;
        }
        let prio: u8 = if let Some(pkg) = app_pkg
            && !pkg.is_empty()
            && java_name.starts_with(pkg)
            && !is_sdk
        {
            0
        } else if !is_sdk {
            1
        } else {
            2
        };
        candidates.push((prio, cls, disp));
    }
    candidates.sort_by_key(|(prio, cls, _)| (*prio, cls.index));
    let selected: Vec<_> = candidates
        .into_iter()
        .take(max_classes)
        .map(|(_, cls, disp)| (cls, disp))
        .collect();

    for (cls, _) in &selected {
        let caller_cls_fqn = descriptor_to_java_fqn(cls.descriptor.value.as_str());
        if let Some(mp) = dex::class_methods(dex_bytes, cls.index, 0, max_methods.min(128)).methods
        {
            for m in mp.items {
                if m.code_item_offset.is_none() {
                    continue;
                }
                let caller_key = format!("{caller_cls_fqn}.{}", m.method.name.value);
                let _ = dex::visit_method(dex_bytes, cls.index, m.method.index, 512, |r| {
                    let op = (r.opcode_unit & 0xff) as u8;
                    if matches!(op, 0x6e..=0x72 | 0x74..=0x78)
                        && let Some(off) = r.file_offset.checked_add(2)
                        && let Some(pair) = dex_bytes.get(off..off + 2)
                    {
                        let mid = u32::from(u16::from_le_bytes([pair[0], pair[1]]));
                        if let Ok(mref) = refs.method_id(mid) {
                            let callee_key = format!(
                                "{}.{}",
                                descriptor_to_java_fqn(&mref.class_descriptor.value),
                                mref.name.value
                            );
                            lineage.record_call(&caller_key, &callee_key);
                        }
                    }
                    Ok::<(), ()>(())
                });
            }
        }
    }
    lineage.finalize();
    oss_report.skipped_unmodified_items += oss_classes_skipped;

    for (cls, disp) in &selected {
        let decompiled = decompile_single_class(
            dex_bytes,
            &refs,
            cls,
            disp,
            &lineage,
            &oss_report,
            max_methods,
            opts,
            link_ctx,
            &res_lookup,
            &sha_hex,
            &mut suggestions,
        );
        if let Some(dc) = decompiled {
            total_methods += dc.methods_decompiled;
            total_jni += dc.jni_links_annotated;
            total_res += dc.resource_refs_resolved;
            total_crypto += dc.crypto_annotations;
            total_fallback += dc.fallback_dispatch_methods;
            classes.push(dc);
        }
    }

    let r_pair = generate_r_java(link_ctx.app_package.as_deref(), &link_ctx.resource_ids);
    let (r_java_path, r_java_source) = match r_pair {
        Some((p, s)) => (Some(p), Some(s)),
        None => (None, None),
    };

    Ok(DexJavaReport {
        status: "complete",
        app_package: link_ctx.app_package.clone(),
        dex_count: 1,
        classes_emitted: classes.len(),
        methods_emitted: total_methods,
        jni_links_annotated: total_jni,
        resource_refs_resolved: total_res,
        crypto_annotations: total_crypto,
        fallback_dispatch_methods: total_fallback,
        oss_libraries_detected: oss_report.detected_libraries.len(),
        oss_classes_skipped,
        oss_report: Some(oss_report),
        symbol_suggestions: suggestions,
        r_java_path,
        r_java_source,
        classes,
    })
}

fn is_split_manifest_xml(xml: &str) -> bool {
    xml.contains("split=\"config.") || xml.contains("android:split=\"")
}

fn maybe_update_manifest(
    manifest_xml: &mut Option<String>,
    manifest_is_base: &mut bool,
    raw: &[u8],
) {
    let xml_opt = android_axml::decode(raw, true)
        .ok()
        .and_then(|rep| rep.xml)
        .or_else(|| {
            String::from_utf8(raw.to_vec())
                .ok()
                .filter(|txt| txt.contains("<manifest"))
        });
    if let Some(xml) = xml_opt {
        let is_base = !is_split_manifest_xml(&xml);
        if manifest_xml.is_none() || (!*manifest_is_base && is_base) {
            *manifest_xml = Some(xml);
            *manifest_is_base = is_base;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_apk_zip_bytes(
    zip_bytes: &[u8],
    label_prefix: &str,
    manifest_xml: &mut Option<String>,
    manifest_is_base: &mut bool,
    arsc_blobs: &mut Vec<Vec<u8>>,
    dex_blobs: &mut Vec<(String, Vec<u8>)>,
    native_blobs: &mut Vec<(String, Vec<u8>)>,
    allow_nested_apks: bool,
) -> Result<()> {
    let cursor = std::io::Cursor::new(zip_bytes);
    let mut zf = zip::ZipArchive::new(cursor)?;
    let mut wanted: Vec<(String, usize)> = Vec::new();
    for i in 0..zf.len().min(262_144) {
        let Ok(entry) = zf.by_index_raw(i) else {
            continue;
        };
        if entry.is_dir() || entry.size() > crate::split_apk::MAX_INNER_APK_BYTES as u64 {
            continue;
        }
        let Ok(name_cow) = entry.name() else {
            continue;
        };
        let name = name_cow.into_owned();
        let lower = name.to_ascii_lowercase();
        if lower == "androidmanifest.xml"
            || lower == "resources.arsc"
            || (lower.ends_with(".dex") && entry.size() <= MAX_SO_SCAN_BYTES as u64)
            || (lower.ends_with(".so") && entry.size() <= MAX_SO_SCAN_BYTES as u64)
            || (allow_nested_apks && lower.ends_with(".apk"))
        {
            wanted.push((name, i));
        }
    }
    for (name, i) in wanted {
        let lower = name.to_ascii_lowercase();
        let label = if label_prefix.is_empty() {
            name.clone()
        } else {
            format!("{label_prefix}!{name}")
        };
        if lower == "androidmanifest.xml" {
            if let Ok((raw, _)) =
                crate::split_apk::read_zip_entry_lenient(&mut zf, i, 32 * 1024 * 1024)
            {
                maybe_update_manifest(manifest_xml, manifest_is_base, &raw);
            }
        } else if lower == "resources.arsc" {
            if let Ok((raw, _)) =
                crate::split_apk::read_zip_entry_lenient(&mut zf, i, 256 * 1024 * 1024)
            {
                arsc_blobs.push(raw);
            }
        } else if lower.ends_with(".dex") && dex_blobs.len() < MAX_DEX_MEMBERS {
            if let Ok((raw, _)) =
                crate::split_apk::read_zip_entry_lenient(&mut zf, i, MAX_SO_SCAN_BYTES)
                && dex::recognizes(&raw)
            {
                dex_blobs.push((label, raw));
            }
        } else if lower.ends_with(".so") && native_blobs.len() < 64 {
            if let Ok((raw, _)) =
                crate::split_apk::read_zip_entry_lenient(&mut zf, i, MAX_SO_SCAN_BYTES)
            {
                native_blobs.push((label, raw));
            }
        } else if allow_nested_apks
            && lower.ends_with(".apk")
            && let Ok((raw, _)) = crate::split_apk::read_zip_entry_lenient(
                &mut zf,
                i,
                crate::split_apk::MAX_INNER_APK_BYTES,
            )
            && raw.starts_with(b"PK\x03\x04")
        {
            let _ = ingest_apk_zip_bytes(
                &raw,
                &label,
                manifest_xml,
                manifest_is_base,
                arsc_blobs,
                dex_blobs,
                native_blobs,
                false,
            );
        }
    }
    Ok(())
}

fn dex_member_sort_key(label: &str) -> (u8, usize, String) {
    let tail = label
        .rsplit(['/', '!', '\\'])
        .next()
        .unwrap_or(label)
        .to_ascii_lowercase();
    let is_nested = if label.contains("assets/") || label.contains("assets\\") {
        1u8
    } else {
        0u8
    };
    let num = if tail == "classes.dex" {
        1usize
    } else {
        tail.strip_prefix("classes")
            .and_then(|s| s.strip_suffix(".dex"))
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(9999)
    };
    (is_nested, num, label.to_owned())
}

/// Decompile `.dex`, `.apk`/`.apks`/`.xapk`/`.zip`, or extracted Android project directories with
/// automatic discovery of `AndroidManifest.xml`, `resources.arsc`, and native `lib/**/*.so` JNI bridges.
pub fn decompile_dex_or_apk_path(
    path: &Path,
    opts: &JavaDecompileOptions,
    extra_arsc: Option<&Path>,
    extra_natives: &[PathBuf],
) -> Result<DexJavaReport> {
    let mut dex_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut arsc_blobs: Vec<Vec<u8>> = Vec::new();
    let mut manifest_xml: Option<String> = None;
    let mut manifest_is_base = false;
    let mut native_blobs: Vec<(String, Vec<u8>)> = Vec::new();

    if path.is_dir() {
        let mut queue = VecDeque::new();
        queue.push_back(path.to_path_buf());
        let mut seen = 0usize;
        while let Some(dir) = queue.pop_front() {
            if seen > 4096 {
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    queue.push_back(p);
                    continue;
                }
                seen += 1;
                let fname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if fname == "androidmanifest.xml" {
                    if let Ok(raw) = fs::read(&p) {
                        maybe_update_manifest(&mut manifest_xml, &mut manifest_is_base, &raw);
                    }
                } else if fname == "resources.arsc" {
                    if let Ok(raw) = fs::read(&p) {
                        arsc_blobs.push(raw);
                    }
                } else if fname.ends_with(".dex") && dex_blobs.len() < MAX_DEX_MEMBERS {
                    if let Ok(raw) = fs::read(&p)
                        && dex::recognizes(&raw)
                    {
                        dex_blobs.push((fname, raw));
                    }
                } else if fname.ends_with(".so")
                    && let Ok(meta) = fs::metadata(&p)
                    && meta.len() <= MAX_SO_SCAN_BYTES as u64
                    && let Ok(raw) = fs::read(&p)
                {
                    let label = p
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or(fname);
                    native_blobs.push((label, raw));
                } else if (fname.ends_with(".apk")
                    || fname.ends_with(".apks")
                    || fname.ends_with(".xapk"))
                    && let Ok(meta) = fs::metadata(&p)
                    && meta.len() <= 256 * 1024 * 1024
                    && let Ok(raw) = fs::read(&p)
                    && raw.starts_with(b"PK\x03\x04")
                {
                    let label = p
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or(fname);
                    let _ = ingest_apk_zip_bytes(
                        &raw,
                        &label,
                        &mut manifest_xml,
                        &mut manifest_is_base,
                        &mut arsc_blobs,
                        &mut dex_blobs,
                        &mut native_blobs,
                        true,
                    );
                }
            }
        }
    } else {
        // Wave 9.2: Stream APK/ZIP archives from `File` instead of loading 800 MB into RAM.
        let mut magic = [0u8; 4];
        let got = fs::File::open(path)
            .and_then(|mut f| std::io::Read::read(&mut f, &mut magic))
            .with_context(|| format!("reading {}", path.display()))?;
        if got >= 4 && &magic == b"PK\x03\x04" {
            let file =
                fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
            let mut zf = zip::ZipArchive::new(file)?;
            let mut wanted_idx: Vec<(String, usize)> = Vec::new();
            for i in 0..zf.len().min(262_144) {
                let Ok(entry) = zf.by_index_raw(i) else {
                    continue;
                };
                if entry.is_dir() || entry.size() > crate::split_apk::MAX_INNER_APK_BYTES as u64 {
                    continue;
                }
                let Ok(name_cow) = entry.name() else {
                    continue;
                };
                let name = name_cow.into_owned();
                let lower = name.to_ascii_lowercase();
                if lower == "androidmanifest.xml"
                    || lower == "resources.arsc"
                    || (lower.ends_with(".dex") && entry.size() <= MAX_SO_SCAN_BYTES as u64)
                    || (lower.ends_with(".so") && entry.size() <= MAX_SO_SCAN_BYTES as u64)
                    || lower.ends_with(".apk")
                {
                    wanted_idx.push((name, i));
                }
            }
            for (name, i) in wanted_idx {
                let lower = name.to_ascii_lowercase();
                if lower == "androidmanifest.xml" {
                    if let Ok((raw, _)) =
                        crate::split_apk::read_zip_entry_lenient(&mut zf, i, 32 * 1024 * 1024)
                    {
                        maybe_update_manifest(&mut manifest_xml, &mut manifest_is_base, &raw);
                    }
                } else if lower == "resources.arsc" {
                    if let Ok((raw, _)) =
                        crate::split_apk::read_zip_entry_lenient(&mut zf, i, 256 * 1024 * 1024)
                    {
                        arsc_blobs.push(raw);
                    }
                } else if lower.ends_with(".dex") && dex_blobs.len() < MAX_DEX_MEMBERS {
                    if let Ok((raw, _)) =
                        crate::split_apk::read_zip_entry_lenient(&mut zf, i, MAX_SO_SCAN_BYTES)
                        && dex::recognizes(&raw)
                    {
                        dex_blobs.push((name, raw));
                    }
                } else if lower.ends_with(".so") && native_blobs.len() < 64 {
                    if let Ok((raw, _)) =
                        crate::split_apk::read_zip_entry_lenient(&mut zf, i, MAX_SO_SCAN_BYTES)
                    {
                        native_blobs.push((name, raw));
                    }
                } else if lower.ends_with(".apk")
                    && let Ok((raw, _)) = crate::split_apk::read_zip_entry_lenient(
                        &mut zf,
                        i,
                        crate::split_apk::MAX_INNER_APK_BYTES,
                    )
                    && raw.starts_with(b"PK\x03\x04")
                {
                    let _ = ingest_apk_zip_bytes(
                        &raw,
                        &name,
                        &mut manifest_xml,
                        &mut manifest_is_base,
                        &mut arsc_blobs,
                        &mut dex_blobs,
                        &mut native_blobs,
                        false,
                    );
                }
            }
        } else {
            let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            if dex::recognizes(&bytes) {
                let label = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "classes.dex".to_owned());
                dex_blobs.push((label, bytes));
            } else if let Ok(art_dexes) = crate::android_art::extract_dex_from_art_bytes(&bytes)
                && !art_dexes.is_empty()
            {
                dex_blobs.extend(art_dexes);
            } else {
                bail!(
                    "{} is neither a valid DEX file, ART (ODEX/VDEX/OAT), APK/ZIP archive, nor extracted Android directory",
                    path.display()
                );
            }
        }
    }

    if let Some(arsc_p) = extra_arsc
        && let Ok(raw) = fs::read(arsc_p)
    {
        arsc_blobs.push(raw);
    }
    for nat in extra_natives {
        if let Ok(raw) = fs::read(nat) {
            let label = nat
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "native.so".to_owned());
            native_blobs.push((label, raw));
        }
    }

    if dex_blobs.is_empty() {
        bail!("no DEX bytecode found in {}", path.display());
    }

    let mut ctx = JavaLinkContext {
        app_package: manifest_xml.as_deref().and_then(extract_manifest_package),
        resource_ids: parse_arsc_resource_map(&arsc_blobs),
        ..JavaLinkContext::default()
    };

    for (lib_name, so_bytes) in &native_blobs {
        index_native_jni_bytes(lib_name, so_bytes, None, &mut ctx.jni_targets);
    }

    dex_blobs.sort_by_key(|a| dex_member_sort_key(&a.0));

    let mut remaining_classes = opts.max_classes.clamp(1, 16_384);
    let mut combined_classes = Vec::new();
    let mut total_methods = 0usize;
    let mut total_jni = 0usize;
    let mut total_res = 0usize;
    let mut total_crypto = 0usize;
    let mut total_fallback = 0usize;
    let mut r_java_path = None;
    let mut r_java_source = None;
    let mut total_oss_detected = 0usize;
    let mut total_oss_skipped = 0usize;
    let mut merged_oss_parts = Vec::new();
    let mut all_suggestions = Vec::new();

    for (_name, blob) in &dex_blobs {
        if remaining_classes == 0 {
            break;
        }
        let mut sub_opts = opts.clone();
        sub_opts.max_classes = remaining_classes;
        let rep = decompile_dex_bytes(blob, &sub_opts, &ctx)?;
        if r_java_path.is_none() {
            r_java_path = rep.r_java_path;
            r_java_source = rep.r_java_source;
        }
        remaining_classes = remaining_classes.saturating_sub(rep.classes_emitted);
        total_methods += rep.methods_emitted;
        total_jni += rep.jni_links_annotated;
        total_res += rep.resource_refs_resolved;
        total_crypto += rep.crypto_annotations;
        total_fallback += rep.fallback_dispatch_methods;
        total_oss_detected = total_oss_detected.max(rep.oss_libraries_detected);
        total_oss_skipped += rep.oss_classes_skipped;
        if let Some(or) = rep.oss_report {
            merged_oss_parts.push(or);
        }
        all_suggestions.extend(rep.symbol_suggestions);
        combined_classes.extend(rep.classes);
    }

    let merged_oss = if merged_oss_parts.is_empty() {
        None
    } else {
        let mut app_ns = Vec::new();
        if let Some(ref p) = ctx.app_package {
            app_ns.push(format!("{p}."));
        }
        Some(oss_resolver::merge_oss_reports(
            ctx.oss_policy,
            app_ns,
            merged_oss_parts,
        ))
    };

    Ok(DexJavaReport {
        status: "complete",
        app_package: ctx.app_package,
        dex_count: dex_blobs.len(),
        classes_emitted: combined_classes.len(),
        methods_emitted: total_methods,
        jni_links_annotated: total_jni,
        resource_refs_resolved: total_res,
        crypto_annotations: total_crypto,
        fallback_dispatch_methods: total_fallback,
        oss_libraries_detected: total_oss_detected,
        oss_classes_skipped: total_oss_skipped,
        oss_report: merged_oss,
        symbol_suggestions: all_suggestions,
        r_java_path,
        r_java_source,
        classes: combined_classes,
    })
}

/// Populate `JavaLinkContext::jni_targets` from ELF `.so` bytes.
pub(crate) fn index_native_jni_bytes(
    lib_name: &str,
    so_bytes: &[u8],
    c_file: Option<String>,
    out: &mut BTreeMap<String, JniNativeInfo>,
) {
    let Ok(obj) = object::File::parse(so_bytes) else {
        return;
    };
    let mut algos: BTreeSet<String> = BTreeSet::new();
    for (algo, _, _) in secp256k1_audit::scan_crypto_bytes(so_bytes) {
        algos.insert(algo.to_owned());
    }
    let crypto_vec: Vec<String> = algos.into_iter().collect();
    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        if sym.address() != 0
            && let Ok(name) = sym.name()
            && name.starts_with("Java_")
        {
            out.entry(name.to_owned()).or_insert_with(|| JniNativeInfo {
                library: lib_name.to_owned(),
                va: sym.address(),
                c_file: c_file.clone(),
                crypto_algorithms: crypto_vec.clone(),
            });
        }
    }
    // Also recover stripped `RegisterNatives` targets from static `JNINativeMethod` tables.
    for binding in crate::deobfuscate::scan_static_jni_native_method_tables_bytes(so_bytes) {
        if let Ok(va) = u64::from_str_radix(binding.native_va.trim_start_matches("0x"), 16) {
            let key = format!("RegisterNatives_{}", binding.java_method);
            out.entry(key).or_insert_with(|| JniNativeInfo {
                library: lib_name.to_owned(),
                va,
                c_file: c_file.clone(),
                crypto_algorithms: crypto_vec.clone(),
            });
        }
    }
}

/// Parse one or more raw `resources.arsc` blobs into `0x7fPPTTEEEE -> "@type/name"`.
pub(crate) fn parse_arsc_resource_map(arsc_blobs: &[Vec<u8>]) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    for raw in arsc_blobs {
        let Ok(res) = android_resources::parse(raw) else {
            continue;
        };
        let mut strings: BTreeMap<(usize, u32), String> = BTreeMap::new();
        let mut type_names: BTreeMap<(u8, u8), String> = BTreeMap::new();
        for row in &res.rows {
            if let ResourceRecord::String {
                pool_offset,
                index,
                text: Some(txt),
                ..
            } = &row.record
            {
                strings.insert((*pool_offset, *index), txt.to_string());
            }
        }
        for row in &res.rows {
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
        for row in &res.rows {
            if let ResourceRecord::Entry { entry } = &row.record
                && let Some(po) = entry.key_pool_offset
                && let Some(key) = strings.get(&(po, entry.key_index))
            {
                let tname = type_names
                    .get(&(entry.package_id, entry.effective_type_id))
                    .map(String::as_str)
                    .unwrap_or("res");
                map.insert(entry.resource_id, format!("@{tname}/{key}"));
            }
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Internal Types, Identifier Sanitization & Import / Generic Signature Table
// ---------------------------------------------------------------------------

struct ResourceNameIndex {
    entries: BTreeMap<u32, (String, String)>,
}

impl ResourceNameIndex {
    fn new(raw: &BTreeMap<u32, String>) -> Self {
        let mut entries = BTreeMap::new();
        let mut used: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (&id, label) in raw {
            let stripped = label.trim_start_matches('@');
            let (rtype_raw, rname_raw) = stripped.split_once('/').unwrap_or(("res", stripped));
            let rtype = sanitize_java_ident(rtype_raw);
            let base_name = sanitize_java_ident(rname_raw);
            let seen = used.entry(rtype.clone()).or_default();
            let field_name = if seen.insert(base_name.clone()) {
                base_name
            } else {
                let alt = format!("{base_name}_{id:08x}");
                seen.insert(alt.clone());
                alt
            };
            entries.insert(id, (rtype, field_name));
        }
        Self { entries }
    }

    fn lookup(&self, id: u32) -> Option<(&str, &str)> {
        self.entries.get(&id).map(|(t, n)| (t.as_str(), n.as_str()))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn is_java_keyword(s: &str) -> bool {
    matches!(
        s,
        "abstract"
            | "assert"
            | "boolean"
            | "break"
            | "byte"
            | "case"
            | "catch"
            | "char"
            | "class"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extends"
            | "false"
            | "final"
            | "finally"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "implements"
            | "import"
            | "instanceof"
            | "int"
            | "interface"
            | "long"
            | "native"
            | "new"
            | "null"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "return"
            | "short"
            | "static"
            | "strictfp"
            | "super"
            | "switch"
            | "synchronized"
            | "this"
            | "throw"
            | "throws"
            | "transient"
            | "true"
            | "try"
            | "void"
            | "volatile"
            | "while"
            | "var"
            | "yield"
            | "record"
            | "sealed"
            | "permits"
            | "_"
    )
}

pub(crate) fn sanitize_java_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (idx, ch) in s.chars().enumerate() {
        let valid_first = ch.is_ascii_alphabetic() || ch == '_' || ch == '$';
        let valid_next = valid_first || ch.is_ascii_digit();
        if idx == 0 {
            if valid_first {
                out.push(ch);
            } else if ch.is_ascii_digit() {
                out.push('_');
                out.push(ch);
            } else {
                out.push('_');
            }
        } else if valid_next {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("_ident");
    }
    if is_java_keyword(&out) {
        out.push_str("_kw");
    }
    out
}

fn sanitize_package_name(internal_pkg: &str) -> String {
    internal_pkg
        .split('/')
        .filter(|s| !s.is_empty())
        .map(sanitize_java_ident)
        .collect::<Vec<_>>()
        .join(".")
}

fn descriptor_to_java_fqn(desc: &str) -> String {
    let inner = desc.trim_start_matches('L').trim_end_matches(';');
    let (pkg, cls) = match inner.rsplit_once('/') {
        Some((p, c)) => (sanitize_package_name(p), c),
        None => (String::new(), inner),
    };
    let cls_clean = cls
        .split('$')
        .filter(|s| !s.is_empty())
        .map(sanitize_java_ident)
        .collect::<Vec<_>>()
        .join(".");
    if pkg.is_empty() {
        cls_clean
    } else {
        format!("{pkg}.{cls_clean}")
    }
}

pub(crate) fn class_relative_java_path(desc: &str) -> String {
    let inner = desc.trim_start_matches('L').trim_end_matches(';');
    let (raw_pkg, raw_cls) = match inner.rsplit_once('/') {
        Some((p, c)) => (p, c),
        None => ("", inner),
    };
    let cls_segments: Vec<String> = raw_cls
        .split('$')
        .filter(|s| !s.is_empty())
        .map(sanitize_java_ident)
        .collect();
    let cls_leaf = if cls_segments.is_empty() {
        "UnknownClass".to_owned()
    } else {
        cls_segments.join("_")
    };
    let pkg_dirs = raw_pkg
        .split('/')
        .filter(|s| !s.is_empty())
        .map(sanitize_java_ident)
        .collect::<Vec<_>>()
        .join("/");
    if pkg_dirs.is_empty() {
        format!("{cls_leaf}.java")
    } else {
        format!("{pkg_dirs}/{cls_leaf}.java")
    }
}

fn jni_mangle(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            '.' | '/' | '$' => out.push('_'),
            c if c.is_ascii_alphanumeric() => out.push(c),
            other => {
                let _ = write!(out, "_0{:04x}", other as u32);
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JavaType {
    Void,
    Boolean,
    Byte,
    Short,
    Char,
    Int,
    Long,
    Float,
    Double,
    Array(Box<JavaType>),
    Class(String),
    Null,
    Unknown,
}

impl JavaType {
    fn from_descriptor(desc: &str) -> Self {
        let bytes = desc.as_bytes();
        let rank = bytes.iter().take_while(|&&b| b == b'[').count();
        let tail = &desc[rank..];
        let base = match tail {
            "V" if rank == 0 => Self::Void,
            "Z" => Self::Boolean,
            "B" => Self::Byte,
            "S" => Self::Short,
            "C" => Self::Char,
            "I" => Self::Int,
            "J" => Self::Long,
            "F" => Self::Float,
            "D" => Self::Double,
            _ if tail.starts_with('L') && tail.ends_with(';') => {
                Self::Class(tail[1..tail.len() - 1].to_owned())
            }
            _ => Self::Unknown,
        };
        let mut ty = base;
        for _ in 0..rank.min(16) {
            ty = Self::Array(Box::new(ty));
        }
        ty
    }

    fn is_wide(&self) -> bool {
        matches!(self, Self::Long | Self::Double)
    }

    fn is_reference(&self) -> bool {
        matches!(self, Self::Class(_) | Self::Array(_) | Self::Null)
    }

    fn is_string(&self) -> bool {
        matches!(self, Self::Class(c) if c == "java/lang/String")
    }

    fn element_type(&self) -> Self {
        match self {
            Self::Array(inner) => (**inner).clone(),
            _ => Self::Unknown,
        }
    }

    fn join(a: &Self, b: &Self) -> Self {
        if a == b {
            return a.clone();
        }
        match (a, b) {
            (Self::Unknown, other) | (other, Self::Unknown) => other.clone(),
            (Self::Null, other) | (other, Self::Null) if other.is_reference() => other.clone(),
            (Self::Null, Self::Int) | (Self::Int, Self::Null) => {
                Self::Class("java/lang/Object".to_owned())
            }
            (Self::Boolean, Self::Int | Self::Byte | Self::Short | Self::Char)
            | (Self::Int | Self::Byte | Self::Short | Self::Char, Self::Boolean) => Self::Int,
            (Self::Byte, Self::Short | Self::Int) | (Self::Short | Self::Int, Self::Byte) => {
                Self::Int
            }
            (Self::Short, Self::Int) | (Self::Int, Self::Short) => Self::Int,
            (Self::Char, Self::Int) | (Self::Int, Self::Char) => Self::Int,
            (Self::Array(ia), Self::Array(ib)) => Self::Array(Box::new(Self::join(ia, ib))),
            (Self::Class(ca), Self::Class(cb)) if ca == cb => Self::Class(ca.clone()),
            (Self::Class(_) | Self::Array(_), Self::Class(_) | Self::Array(_)) => {
                Self::Class("java/lang/Object".to_owned())
            }
            (Self::Long, Self::Double) | (Self::Double, Self::Long) => Self::Long,
            _ => Self::Int,
        }
    }
}

struct ImportTable {
    current_internal: String,
    current_pkg_java: String,
    current_simple: String,
    short_to_fqn: BTreeMap<String, String>,
    imports: BTreeSet<String>,
    r_pkg_java: Option<String>,
    needs_r_import: bool,
    shadowed_names: BTreeSet<String>,
}

impl ImportTable {
    fn new(current_internal: &str, app_package: Option<&str>) -> Self {
        let (pkg_raw, cls_raw) = match current_internal.rsplit_once('/') {
            Some((p, c)) => (p, c),
            None => ("", current_internal),
        };
        let current_pkg_java = sanitize_package_name(pkg_raw);
        let current_simple = cls_raw
            .split('$')
            .filter(|s| !s.is_empty())
            .map(sanitize_java_ident)
            .collect::<Vec<_>>()
            .join("_");
        let top_simple = cls_raw
            .split('$')
            .find(|s| !s.is_empty())
            .map(sanitize_java_ident)
            .unwrap_or_else(|| current_simple.clone());
        let r_pkg_java = app_package
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| {
                p.split('.')
                    .map(sanitize_java_ident)
                    .collect::<Vec<_>>()
                    .join(".")
            });
        let mut short_to_fqn = BTreeMap::new();
        let own_fqn = if current_pkg_java.is_empty() {
            top_simple.clone()
        } else {
            format!("{current_pkg_java}.{top_simple}")
        };
        short_to_fqn.insert(top_simple, own_fqn);
        Self {
            current_internal: current_internal.to_owned(),
            current_pkg_java,
            current_simple,
            short_to_fqn,
            imports: BTreeSet::new(),
            r_pkg_java,
            needs_r_import: false,
            shadowed_names: BTreeSet::new(),
        }
    }

    fn render_r_type_access(&mut self, rtype: &str, rname: &str) -> String {
        if let Some(ref rpkg) = self.r_pkg_java
            && rpkg != &self.current_pkg_java
            && !self.short_to_fqn.contains_key("R")
            && !self.shadowed_names.contains("R")
        {
            self.needs_r_import = true;
            return format!("R.{rtype}.{rname}");
        }
        if let Some(ref rpkg) = self.r_pkg_java
            && rpkg != &self.current_pkg_java
        {
            return format!("{rpkg}.R.{rtype}.{rname}");
        }
        format!("R.{rtype}.{rname}")
    }

    fn render_internal_class(&mut self, internal: &str) -> String {
        if internal == self.current_internal {
            return self.current_simple.clone();
        }
        let (pkg_raw, cls_raw) = match internal.rsplit_once('/') {
            Some((p, c)) => (p, c),
            None => ("", internal),
        };
        let pkg_java = sanitize_package_name(pkg_raw);
        let parts: Vec<String> = cls_raw
            .split('$')
            .filter(|s| !s.is_empty())
            .map(sanitize_java_ident)
            .collect();
        let top_simple = parts
            .first()
            .cloned()
            .unwrap_or_else(|| "Object".to_owned());
        let joined = parts.join(".");

        if pkg_java == self.current_pkg_java {
            if self.shadowed_names.contains(&top_simple) && !pkg_java.is_empty() {
                return format!("{pkg_java}.{joined}");
            }
            return joined;
        }
        if pkg_java == "java.lang" {
            return joined;
        }
        if pkg_java.is_empty() {
            return joined;
        }
        let top_fqn = format!("{pkg_java}.{top_simple}");
        if self.shadowed_names.contains(&top_simple) {
            return format!("{pkg_java}.{joined}");
        }
        match self.short_to_fqn.get(&top_simple) {
            Some(existing) if existing == &top_fqn => joined,
            Some(_) => format!("{pkg_java}.{joined}"),
            None => {
                self.short_to_fqn.insert(top_simple, top_fqn.clone());
                self.imports.insert(top_fqn);
                joined
            }
        }
    }

    fn render_type(&mut self, ty: &JavaType) -> String {
        match ty {
            JavaType::Void => "void".to_owned(),
            JavaType::Boolean => "boolean".to_owned(),
            JavaType::Byte => "byte".to_owned(),
            JavaType::Short => "short".to_owned(),
            JavaType::Char => "char".to_owned(),
            JavaType::Int | JavaType::Unknown | JavaType::Null => "int".to_owned(),
            JavaType::Long => "long".to_owned(),
            JavaType::Float => "float".to_owned(),
            JavaType::Double => "double".to_owned(),
            JavaType::Array(inner) => format!("{}[]", self.render_type(inner)),
            JavaType::Class(internal) => self.render_internal_class(internal),
        }
    }

    fn render_local_decl_type(&mut self, ty: &JavaType) -> String {
        match ty {
            JavaType::Null | JavaType::Unknown => "Object".to_owned(),
            other => self.render_type(other),
        }
    }

    fn all_imports(&self) -> Vec<String> {
        let mut all = self.imports.clone();
        if self.needs_r_import
            && let Some(ref rpkg) = self.r_pkg_java
            && rpkg != &self.current_pkg_java
        {
            all.insert(format!("{rpkg}.R"));
        }
        all.into_iter().collect()
    }
}

// ---------------------------------------------------------------------------
// JVM Generic Signature Recursive-Descent Parser
// ---------------------------------------------------------------------------

struct SigParser<'a> {
    src: &'a [u8],
    at: usize,
}

impl<'a> SigParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            src: s.as_bytes(),
            at: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.at).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.at += 1;
        Some(b)
    }

    fn take_until(&mut self, stops: &[u8]) -> String {
        let start = self.at;
        while let Some(b) = self.peek() {
            if stops.contains(&b) {
                break;
            }
            self.at += 1;
        }
        String::from_utf8_lossy(&self.src[start..self.at]).into_owned()
    }

    fn parse_formal_type_params(&mut self, imp: &mut ImportTable) -> Option<String> {
        if self.peek() != Some(b'<') {
            return Some(String::new());
        }
        self.at += 1;
        let mut params = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'>' {
                self.at += 1;
                return Some(format!("<{}>", params.join(", ")));
            }
            let ident = sanitize_java_ident(&self.take_until(b":"));
            if self.next_byte() != Some(b':') {
                return None;
            }
            let mut bounds = Vec::new();
            if self.peek() != Some(b':') {
                let bnd = self.parse_field_type_sig(imp)?;
                if bnd != "Object" && bnd != "java.lang.Object" {
                    bounds.push(bnd);
                }
            }
            while self.peek() == Some(b':') {
                self.at += 1;
                bounds.push(self.parse_field_type_sig(imp)?);
            }
            if bounds.is_empty() {
                params.push(ident);
            } else {
                params.push(format!("{ident} extends {}", bounds.join(" & ")));
            }
        }
        None
    }

    fn parse_type_args(&mut self, imp: &mut ImportTable) -> Option<String> {
        if self.peek() != Some(b'<') {
            return Some(String::new());
        }
        self.at += 1;
        let mut args = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'>' {
                self.at += 1;
                return Some(format!("<{}>", args.join(", ")));
            }
            let arg = match b {
                b'*' => {
                    self.at += 1;
                    "?".to_owned()
                }
                b'+' => {
                    self.at += 1;
                    format!("? extends {}", self.parse_field_type_sig(imp)?)
                }
                b'-' => {
                    self.at += 1;
                    format!("? super {}", self.parse_field_type_sig(imp)?)
                }
                _ => self.parse_field_type_sig(imp)?,
            };
            args.push(arg);
        }
        None
    }

    fn parse_class_type_sig(&mut self, imp: &mut ImportTable) -> Option<String> {
        if self.next_byte() != Some(b'L') {
            return None;
        }
        let raw_internal = self.take_until(b"<;.");
        let type_args = if self.peek() == Some(b'<') {
            self.parse_type_args(imp)?
        } else {
            String::new()
        };
        let mut base = format!("{}{type_args}", imp.render_internal_class(&raw_internal));
        while self.peek() == Some(b'.') {
            self.at += 1;
            let inner = self.take_until(b"<;.");
            let inner_args = if self.peek() == Some(b'<') {
                self.parse_type_args(imp)?
            } else {
                String::new()
            };
            let inner_clean = inner
                .split('$')
                .filter(|s| !s.is_empty())
                .map(sanitize_java_ident)
                .collect::<Vec<_>>()
                .join(".");
            base = format!("{base}.{inner_clean}{inner_args}");
        }
        if self.next_byte() != Some(b';') {
            return None;
        }
        Some(base)
    }

    fn parse_field_type_sig(&mut self, imp: &mut ImportTable) -> Option<String> {
        match self.peek()? {
            b'L' => self.parse_class_type_sig(imp),
            b'[' => {
                self.at += 1;
                Some(format!("{}[]", self.parse_java_type_sig(imp)?))
            }
            b'T' => {
                self.at += 1;
                let tv = sanitize_java_ident(&self.take_until(b";"));
                if self.next_byte() != Some(b';') {
                    return None;
                }
                Some(tv)
            }
            _ => None,
        }
    }

    fn parse_java_type_sig(&mut self, imp: &mut ImportTable) -> Option<String> {
        let prim = match self.peek()? {
            b'Z' => "boolean",
            b'B' => "byte",
            b'S' => "short",
            b'C' => "char",
            b'I' => "int",
            b'J' => "long",
            b'F' => "float",
            b'D' => "double",
            b'V' => "void",
            _ => return self.parse_field_type_sig(imp),
        };
        self.at += 1;
        Some(prim.to_owned())
    }
}

fn parse_class_generic_sig(
    sig: &str,
    imp: &mut ImportTable,
) -> Option<(String, String, Vec<String>)> {
    let mut p = SigParser::new(sig);
    let formal = p.parse_formal_type_params(imp)?;
    let super_cls = p.parse_class_type_sig(imp)?;
    let mut ifaces = Vec::new();
    while p.peek().is_some() {
        ifaces.push(p.parse_class_type_sig(imp)?);
    }
    Some((formal, super_cls, ifaces))
}

fn parse_method_generic_sig(
    sig: &str,
    imp: &mut ImportTable,
) -> Option<(String, Vec<String>, String)> {
    let mut p = SigParser::new(sig);
    let formal = p.parse_formal_type_params(imp)?;
    if p.next_byte() != Some(b'(') {
        return None;
    }
    let mut params = Vec::new();
    while p.peek() != Some(b')') {
        params.push(p.parse_java_type_sig(imp)?);
    }
    p.at += 1;
    let ret = p.parse_java_type_sig(imp)?;
    Some((formal, params, ret))
}

// ---------------------------------------------------------------------------
// SSA / AST Expression & Statement Representation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct VarKey {
    reg: u16,
    web: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Ushr,
}

impl BinOp {
    fn sym(&self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::And => "&",
            Self::Or => "|",
            Self::Xor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::Ushr => ">>>",
        }
    }

    fn prec(&self) -> u8 {
        match self {
            Self::Mul | Self::Div | Self::Rem => 12,
            Self::Add | Self::Sub => 11,
            Self::Shl | Self::Shr | Self::Ushr => 10,
            Self::And => 7,
            Self::Xor => 6,
            Self::Or => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CondOp {
    Eq,
    Ne,
    Lt,
    Ge,
    Gt,
    Le,
}

impl CondOp {
    fn sym(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Ge => ">=",
            Self::Gt => ">",
            Self::Le => "<=",
        }
    }

    fn negate(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Lt => Self::Ge,
            Self::Ge => Self::Lt,
            Self::Gt => Self::Le,
            Self::Le => Self::Gt,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectKind {
    Pure,
    ReadsMem,
    HasEffects,
}

#[derive(Debug, Clone)]
enum Expr {
    RegRead {
        reg: u16,
        ty: JavaType,
    },
    SsaRead {
        id: usize,
        ty: JavaType,
    },
    IntLit {
        val: i64,
        ty: JavaType,
    },
    StrLit(String),
    ClassLit(String),
    ArrayGet {
        arr: Box<Expr>,
        idx: Box<Expr>,
        ty: JavaType,
    },
    ArrayLen(Box<Expr>),
    FieldGet {
        obj: Box<Expr>,
        owner_internal: String,
        name: String,
        desc: String,
        ty: JavaType,
    },
    StaticGet {
        owner_internal: String,
        name: String,
        desc: String,
        ty: JavaType,
    },
    Call {
        kind: CallKind,
        owner_internal: String,
        name: String,
        param_descs: Vec<String>,
        ret_ty: JavaType,
        receiver: Option<Box<Expr>>,
        args: Vec<Expr>,
    },
    AllocUninit {
        internal: String,
    },
    NewObj {
        internal: String,
        param_descs: Vec<String>,
        args: Vec<Expr>,
    },
    NewArray {
        elem_ty: JavaType,
        len: Box<Expr>,
        ty: JavaType,
    },
    NewArrayInit {
        elem_ty: JavaType,
        elems: Vec<Expr>,
        ty: JavaType,
    },
    StringConcat {
        parts: Vec<Expr>,
    },
    UnaryNeg {
        inner: Box<Expr>,
        ty: JavaType,
    },
    BitNot {
        inner: Box<Expr>,
        ty: JavaType,
    },
    Cast {
        target: JavaType,
        inner: Box<Expr>,
    },
    InstanceOf {
        inner: Box<Expr>,
        target_ty: JavaType,
    },
    Bin {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        ty: JavaType,
    },
    Cmp {
        op_name: &'static str,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    CaughtException {
        ty: JavaType,
    },
    Ternary {
        cond: Box<CondExpr>,
        t_val: Box<Expr>,
        f_val: Box<Expr>,
        ty: JavaType,
    },
    Opaque(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallKind {
    Virtual,
    Super,
    Direct,
    Static,
    Interface,
}

#[derive(Debug, Clone)]
enum CondExpr {
    Cmp { op: CondOp, lhs: Expr, rhs: Expr },
    Not(Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Or(Box<CondExpr>, Box<CondExpr>),
}

impl CondExpr {
    fn negate(&self) -> Self {
        match self {
            Self::Cmp { op, lhs, rhs } => Self::Cmp {
                op: op.negate(),
                lhs: lhs.clone(),
                rhs: rhs.clone(),
            },
            Self::Not(inner) => (**inner).clone(),
            Self::And(a, b) => Self::Or(Box::new(a.negate()), Box::new(b.negate())),
            Self::Or(a, b) => Self::And(Box::new(a.negate()), Box::new(b.negate())),
        }
    }

    fn prec(&self) -> u8 {
        match self {
            Self::Not(_) => 14,
            Self::Cmp { .. } => 9,
            Self::And(_, _) => 4,
            Self::Or(_, _) => 3,
        }
    }
}

#[derive(Debug, Clone)]
enum BlockOp {
    Nop,
    AssignReg {
        reg: u16,
        rhs: Expr,
        def_ty: JavaType,
    },
    AssignSsa {
        ssa_id: usize,
        reg: u16,
        rhs: Expr,
        def_ty: JavaType,
    },
    ArrayPut {
        arr: Expr,
        idx: Expr,
        val: Expr,
        elem_ty: JavaType,
    },
    FillArrayData {
        arr: Expr,
        elem_width: u16,
        elems: Vec<u64>,
    },
    FieldPut {
        obj: Expr,
        owner_internal: String,
        name: String,
        desc: String,
        val: Expr,
    },
    StaticPut {
        owner_internal: String,
        name: String,
        desc: String,
        val: Expr,
    },
    Eval(Expr),
    MonitorEnter(Expr),
    MonitorExit(Expr),
}

#[derive(Debug, Clone)]
enum BlockTerm {
    Fall(usize),
    Goto(usize),
    Cond {
        cond: CondExpr,
        true_bb: usize,
        false_bb: usize,
    },
    Switch {
        scrutinee: Expr,
        cases: Vec<(Vec<i32>, usize)>,
        default_bb: usize,
    },
    Return(Option<Expr>),
    Throw(Expr),
    OpaqueStop(String),
}

#[derive(Debug, Clone)]
struct BasicBlock {
    id: usize,
    start_unit: usize,
    ops: Vec<BlockOp>,
    term: BlockTerm,
    /// Ordered exception handlers guarding this block (`None` = catch-all).
    catches: Vec<(Option<String>, usize)>,
}

impl BasicBlock {
    fn succs(&self) -> Vec<usize> {
        let mut s = Vec::new();
        match &self.term {
            BlockTerm::Fall(t) | BlockTerm::Goto(t) => s.push(*t),
            BlockTerm::Cond {
                true_bb, false_bb, ..
            } => {
                s.push(*true_bb);
                if false_bb != true_bb {
                    s.push(*false_bb);
                }
            }
            BlockTerm::Switch {
                cases, default_bb, ..
            } => {
                for (_, t) in cases {
                    if !s.contains(t) {
                        s.push(*t);
                    }
                }
                if !s.contains(default_bb) {
                    s.push(*default_bb);
                }
            }
            BlockTerm::Return(_) | BlockTerm::Throw(_) | BlockTerm::OpaqueStop(_) => {}
        }
        s
    }
}

#[derive(Debug, Clone)]
enum JavaStmt {
    Block(Vec<JavaStmt>),
    VarDecl {
        ty: String,
        name: String,
        init: Option<String>,
    },
    ExprStmt(String),
    Return(Option<String>),
    Throw(String),
    If {
        cond: String,
        then_body: Vec<JavaStmt>,
        else_body: Vec<JavaStmt>,
    },
    While {
        cond: String,
        body: Vec<JavaStmt>,
    },
    DoWhile {
        body: Vec<JavaStmt>,
        cond: String,
    },
    For {
        init: String,
        cond: String,
        step: String,
        body: Vec<JavaStmt>,
    },
    Switch {
        expr: String,
        arms: Vec<(Vec<i32>, Vec<JavaStmt>)>,
        default_body: Option<Vec<JavaStmt>>,
    },
    TryCatch {
        try_body: Vec<JavaStmt>,
        catches: Vec<(String, String, Vec<JavaStmt>)>,
        finally_body: Option<Vec<JavaStmt>>,
    },
    Synchronized {
        lock: String,
        body: Vec<JavaStmt>,
    },
    Break(Option<String>),
    Continue(Option<String>),
    DispatchFallback {
        init_pc: usize,
        label: String,
        cases: Vec<(usize, Vec<JavaStmt>)>,
    },
}

// ---------------------------------------------------------------------------
// Instruction Decoder -> LinearOps
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum RawStmt {
    Assign {
        dest: u16,
        rhs: Expr,
        def_ty: JavaType,
    },
    ArrayPut {
        arr_reg: u16,
        idx_reg: u16,
        val_reg: u16,
        wide: bool,
        elem_ty: JavaType,
    },
    FillArrayData {
        arr_reg: u16,
        elem_width: u16,
        elems: Vec<u64>,
    },
    FieldPut {
        val_reg: u16,
        obj_reg: u16,
        owner: String,
        name: String,
        desc: String,
        ty: JavaType,
    },
    StaticPut {
        val_reg: u16,
        owner: String,
        name: String,
        desc: String,
        ty: JavaType,
    },
    CallStmt(Expr),
    MonitorEnter(u16),
    MonitorExit(u16),
    Nop,
}

#[derive(Debug, Clone)]
enum RawTerm {
    Fall,
    Goto(usize),
    Cond {
        op: CondOp,
        lhs: u16,
        rhs: Option<u16>,
        true_unit: usize,
        false_unit: usize,
    },
    Switch {
        reg: u16,
        cases: Vec<(i32, usize)>,
        default_unit: usize,
    },
    Return(Option<(u16, JavaType)>),
    Throw(u16),
    OpaqueStop(String),
}

#[derive(Debug, Clone)]
struct LiftedRow {
    unit_offset: usize,
    next_unit: usize,
    stmt: RawStmt,
    term: RawTerm,
}

fn read_u16_le(slice: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([slice[off], slice[off + 1]])
}

fn read_u32_le(slice: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
}

fn decode_invoke_registers(packed: u8, word: u16, range: bool, regs_sz: u16) -> Option<Vec<u16>> {
    let count = usize::from(if range { packed } else { packed >> 4 });
    if range {
        let start = u32::from(word);
        let end = start + count as u32;
        if end > u32::from(regs_sz) {
            return None;
        }
        return Some((word..end as u16).collect());
    }
    if count > 5 {
        return None;
    }
    let slots = [
        word & 0x0f,
        (word >> 4) & 0x0f,
        (word >> 8) & 0x0f,
        (word >> 12) & 0x0f,
        u16::from(packed & 0x0f),
    ];
    let picked = &slots[..count];
    if picked.iter().any(|&r| r >= regs_sz) {
        return None;
    }
    Some(picked.to_vec())
}

fn decode_method_args(
    slots: &[u16],
    has_receiver: bool,
    param_descs: &[String],
) -> Option<(Option<Expr>, Vec<Expr>)> {
    let mut it = slots.iter().copied();
    let recv = if has_receiver {
        let r = it.next()?;
        Some(Expr::RegRead {
            reg: r,
            ty: JavaType::Unknown,
        })
    } else {
        None
    };
    let mut args = Vec::with_capacity(param_descs.len());
    for desc in param_descs {
        let r = it.next()?;
        let pty = JavaType::from_descriptor(desc);
        if pty.is_wide() {
            let _high = it.next()?;
        }
        args.push(Expr::RegRead { reg: r, ty: pty });
    }
    Some((recv, args))
}

fn extract_fill_array_elems(
    code: &[u8],
    rows: &[DexInstruction],
    target_unit: usize,
) -> Option<(u16, Vec<u64>)> {
    let idx = rows
        .binary_search_by_key(&target_unit, |r| r.unit_offset)
        .ok()?;
    let payload = rows.get(idx)?;
    let Some(DexPayload::ArrayData {
        element_width,
        size,
    }) = payload.payload.as_ref()
    else {
        return None;
    };
    let width = usize::from(*element_width);
    if !matches!(width, 1 | 2 | 4 | 8) {
        return None;
    }
    let count = usize::try_from(*size).ok()?.min(MAX_ARRAY_PREVIEW_ELEMS);
    let data_start = target_unit.checked_mul(2)?.checked_add(8)?;
    let need = count.checked_mul(width)?;
    let bytes = code.get(data_start..data_start.checked_add(need)?)?;
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(width) {
        let mut buf = [0u8; 8];
        buf[..width].copy_from_slice(chunk);
        let raw = match width {
            1 => i64::from(chunk[0] as i8) as u64,
            2 => i64::from(i16::from_le_bytes([chunk[0], chunk[1]])) as u64,
            4 => i64::from(i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])) as u64,
            8 => u64::from_le_bytes(buf),
            _ => 0,
        };
        out.push(raw);
    }
    Some((*element_width, out))
}

#[derive(Clone)]
struct PendingProducer {
    expr: Expr,
    ret_ty: JavaType,
}

/// Negate a rendered Java condition cleanly (`a == null` -> `a != null`) instead of wrapping in `!((...))`.
fn negate_java_cond_str(cond: &str) -> String {
    let t = cond.trim();
    let unwrapped = if t.starts_with('(') && t.ends_with(')') {
        let inner = &t[1..t.len() - 1];
        let mut depth = 0i32;
        let mut wraps_whole = true;
        for (idx, ch) in inner.char_indices() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth < 0 && idx + 1 < inner.len() {
                    wraps_whole = false;
                    break;
                }
            }
        }
        if wraps_whole && depth == 0 { inner } else { t }
    } else {
        t
    };
    if let Some(inner_not) = unwrapped.strip_prefix('!')
        && !inner_not.starts_with('=')
    {
        return inner_not.trim().to_owned();
    }
    if !unwrapped.contains(" && ") && !unwrapped.contains(" || ") {
        for (op, inv) in [
            (" == ", " != "),
            (" != ", " == "),
            (" <= ", " > "),
            (" >= ", " < "),
            (" < ", " >= "),
            (" > ", " <= "),
        ] {
            if let Some((lhs, rhs)) = unwrapped.split_once(op) {
                return format!("{lhs}{inv}{rhs}");
            }
        }
    }
    format!("!({unwrapped})")
}

/// Detect method-level DEX bytecode encryption (e.g., Dex2C / packer runtime-decrypted `insns`)
/// by verifying decoded instructions against `ci.registers_size` and Dalvik opcode validity.
fn detect_encrypted_dalvik_method(
    code: &[u8],
    ci: &DexCodeItem,
    rows: &[DexInstruction],
) -> Option<(usize, usize)> {
    let regs = ci.registers_size;
    if regs == 0 || rows.is_empty() {
        return None;
    }
    let mut oob_regs = 0usize;
    let mut invalid_ops = 0usize;
    let mut insn_rows = 0usize;
    for row in rows {
        if row.payload.is_some() {
            continue;
        }
        insn_rows += 1;
        let off = row.unit_offset * 2;
        let len = row.code_units * 2;
        let Some(raw) = code.get(off..off + len) else {
            invalid_ops += 1;
            continue;
        };
        let op = raw[0];
        if matches!(op, 0x3e..=0x43 | 0x73 | 0x79..=0x7a | 0xe3..=0xf9) {
            invalid_ops += 1;
            continue;
        }
        let aa = u16::from(raw.get(1).copied().unwrap_or(0));
        let a = aa & 0x0f;
        let b = aa >> 4;
        let check = |r: u16, oob: &mut usize| {
            if r >= regs {
                *oob += 1;
            }
        };
        match op {
            0x01 | 0x04 | 0x07 | 0x20 | 0x21 | 0x23 | 0x32..=0x37 | 0x52..=0x5f | 0x7b..=0x8f
            | 0xb0..=0xcf | 0xd0..=0xd7 => {
                check(a, &mut oob_regs);
                check(b, &mut oob_regs);
            }
            0x02 | 0x05 | 0x08 if len >= 4 => {
                check(aa, &mut oob_regs);
                check(read_u16_le(raw, 2), &mut oob_regs);
            }
            0x03 | 0x06 | 0x09 if len >= 6 => {
                check(read_u16_le(raw, 2), &mut oob_regs);
                check(read_u16_le(raw, 4), &mut oob_regs);
            }
            0x0a..=0x0d | 0x0f..=0x11 | 0x13..=0x1f | 0x22 | 0x26..=0x27 | 0x2b..=0x2c
            | 0x38..=0x3d | 0x60..=0x6d => {
                check(aa, &mut oob_regs);
            }
            0x12 => {
                check(a, &mut oob_regs);
            }
            0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf if len >= 4 => {
                check(aa, &mut oob_regs);
                check(u16::from(raw[2]), &mut oob_regs);
                check(u16::from(raw[3]), &mut oob_regs);
            }
            0xd8..=0xe2 if len >= 4 => {
                check(aa, &mut oob_regs);
                check(u16::from(raw[2]), &mut oob_regs);
            }
            _ => {}
        }
    }
    let bad = oob_regs + invalid_ops;
    if bad >= 2 || (insn_rows <= 6 && bad >= 1) {
        Some((oob_regs, invalid_ops))
    } else {
        None
    }
}

fn lift_method_rows(
    code: &[u8],
    item: &DexCodeItem,
    method: &DexDefinedMethod,
    rows: &[DexInstruction],
    flow: &dalvik_flow::FlowAnalysis,
    exceptions: Option<&ExceptionAnalysis>,
    refs: &DalvikReferences<'_>,
) -> Vec<LiftedRow> {
    let mut out = Vec::with_capacity(rows.len());
    let mut pending: Option<PendingProducer> = None;

    for (idx, row) in rows.iter().enumerate() {
        if row.payload.is_some() {
            pending = None;
            continue;
        }
        let reachable = flow.reachable.get(idx).copied().unwrap_or(false)
            || exceptions
                .and_then(|e| e.handler_reachable.get(idx).copied())
                .unwrap_or(false);
        if !reachable {
            pending = None;
            continue;
        }
        let off = row.unit_offset * 2;
        let len = row.code_units * 2;
        let Some(raw) = code.get(off..off + len) else {
            pending = None;
            out.push(LiftedRow {
                unit_offset: row.unit_offset,
                next_unit: row.unit_offset + row.code_units.max(1),
                stmt: RawStmt::Nop,
                term: RawTerm::OpaqueStop(format!("truncated row {}", row.mnemonic)),
            });
            continue;
        };
        let op = raw[0];
        let aa = u16::from(raw.get(1).copied().unwrap_or(0));
        let a = aa & 0x0f;
        let b = aa >> 4;
        let second = if len >= 4 { read_u16_le(raw, 2) } else { 0 };
        let third = if len >= 6 { read_u16_le(raw, 4) } else { 0 };
        let next_unit = row.unit_offset + row.code_units;
        let transfer = flow.transfers.get(idx).unwrap_or(&ControlFlow::Unknown);
        let operand_file_off = row.file_offset + 2;

        let prev_prod = pending.take();
        let mut stmt = RawStmt::Nop;
        let mut term = RawTerm::Fall;

        match op {
            0x00 => {}
            0x01..=0x09 => {
                let (dest, src) = match op {
                    0x01 | 0x04 | 0x07 => (a, b),
                    0x02 | 0x05 | 0x08 => (aa, second),
                    _ => (second, third),
                };
                let ty = match op {
                    0x04..=0x06 => JavaType::Long,
                    0x07..=0x09 => JavaType::Unknown,
                    _ => JavaType::Unknown,
                };
                stmt = RawStmt::Assign {
                    dest,
                    rhs: Expr::RegRead {
                        reg: src,
                        ty: ty.clone(),
                    },
                    def_ty: ty,
                };
            }
            0x0a..=0x0c => {
                let ty = match op {
                    0x0b => JavaType::Long,
                    0x0c => JavaType::Class("java/lang/Object".to_owned()),
                    _ => JavaType::Unknown,
                };
                if let Some(prod) = prev_prod {
                    stmt = RawStmt::Assign {
                        dest: aa,
                        rhs: prod.expr,
                        def_ty: if prod.ret_ty == JavaType::Unknown {
                            ty
                        } else {
                            prod.ret_ty
                        },
                    };
                } else {
                    stmt = RawStmt::Assign {
                        dest: aa,
                        rhs: Expr::Opaque("/* move-result without producer */ 0".to_owned()),
                        def_ty: ty,
                    };
                }
            }
            0x0d => {
                let ex_ty = JavaType::Class("java/lang/Throwable".to_owned());
                stmt = RawStmt::Assign {
                    dest: aa,
                    rhs: Expr::CaughtException { ty: ex_ty.clone() },
                    def_ty: ex_ty,
                };
            }
            0x0e => {
                term = RawTerm::Return(None);
            }
            0x0f..=0x11 => {
                let rty = JavaType::from_descriptor(&method.method.return_descriptor.value);
                term = RawTerm::Return(Some((aa, rty)));
            }
            0x12..=0x19 => {
                let (dest, val, ty) = match op {
                    0x12 => (a, i64::from((raw[1] as i8) >> 4), JavaType::Unknown),
                    0x13 => (aa, i64::from(second as i16), JavaType::Unknown),
                    0x14 if len >= 6 => {
                        (aa, i64::from(read_u32_le(raw, 2) as i32), JavaType::Unknown)
                    }
                    0x15 => (aa, i64::from((i32::from(second)) << 16), JavaType::Unknown),
                    0x16 => (aa, i64::from(second as i16), JavaType::Long),
                    0x17 if len >= 6 => (aa, i64::from(read_u32_le(raw, 2) as i32), JavaType::Long),
                    0x18 if len >= 10 => {
                        let lo = read_u32_le(raw, 2) as i64 as u64 & 0xffff_ffff;
                        let hi = u64::from(read_u32_le(raw, 6)) << 32;
                        (aa, (lo | hi) as i64, JavaType::Long)
                    }
                    0x19 => (aa, i64::from(second) << 48, JavaType::Long),
                    _ => (aa, 0, JavaType::Int),
                };
                stmt = RawStmt::Assign {
                    dest,
                    rhs: Expr::IntLit {
                        val,
                        ty: ty.clone(),
                    },
                    def_ty: ty,
                };
            }
            0x1a | 0x1b => {
                let str_idx = if op == 0x1b && len >= 6 {
                    read_u32_le(raw, 2)
                } else {
                    u32::from(second)
                };
                let val = refs
                    .string(str_idx, operand_file_off)
                    .map(|n| n.value)
                    .unwrap_or_else(|_| format!("string@{str_idx}"));
                let ty = JavaType::Class("java/lang/String".to_owned());
                stmt = RawStmt::Assign {
                    dest: aa,
                    rhs: Expr::StrLit(val),
                    def_ty: ty,
                };
            }
            0x1c => {
                let desc = refs
                    .type_descriptor(u32::from(second), operand_file_off)
                    .map(|n| n.value)
                    .unwrap_or_else(|_| "Ljava/lang/Object;".to_owned());
                let ty = JavaType::Class("java/lang/Class".to_owned());
                stmt = RawStmt::Assign {
                    dest: aa,
                    rhs: Expr::ClassLit(desc),
                    def_ty: ty,
                };
            }
            0x1d => stmt = RawStmt::MonitorEnter(aa),
            0x1e => stmt = RawStmt::MonitorExit(aa),
            0x1f => {
                let desc = refs
                    .type_descriptor(u32::from(second), operand_file_off)
                    .map(|n| n.value)
                    .unwrap_or_else(|_| "Ljava/lang/Object;".to_owned());
                let target = JavaType::from_descriptor(&desc);
                stmt = RawStmt::Assign {
                    dest: aa,
                    rhs: Expr::Cast {
                        target: target.clone(),
                        inner: Box::new(Expr::RegRead {
                            reg: aa,
                            ty: JavaType::Unknown,
                        }),
                    },
                    def_ty: target,
                };
            }
            0x20 => {
                let desc = refs
                    .type_descriptor(u32::from(second), operand_file_off)
                    .map(|n| n.value)
                    .unwrap_or_else(|_| "Ljava/lang/Object;".to_owned());
                let target_ty = JavaType::from_descriptor(&desc);
                stmt = RawStmt::Assign {
                    dest: a,
                    rhs: Expr::InstanceOf {
                        inner: Box::new(Expr::RegRead {
                            reg: b,
                            ty: JavaType::Unknown,
                        }),
                        target_ty,
                    },
                    def_ty: JavaType::Boolean,
                };
            }
            0x21 => {
                stmt = RawStmt::Assign {
                    dest: a,
                    rhs: Expr::ArrayLen(Box::new(Expr::RegRead {
                        reg: b,
                        ty: JavaType::Array(Box::new(JavaType::Unknown)),
                    })),
                    def_ty: JavaType::Int,
                };
            }
            0x22 => {
                let desc = refs
                    .type_descriptor(u32::from(second), operand_file_off)
                    .map(|n| n.value)
                    .unwrap_or_else(|_| "Ljava/lang/Object;".to_owned());
                let internal = desc
                    .trim_start_matches('L')
                    .trim_end_matches(';')
                    .to_owned();
                let ty = JavaType::Class(internal.clone());
                stmt = RawStmt::Assign {
                    dest: aa,
                    rhs: Expr::AllocUninit { internal },
                    def_ty: ty,
                };
            }
            0x23 => {
                let desc = refs
                    .type_descriptor(u32::from(second), operand_file_off)
                    .map(|n| n.value)
                    .unwrap_or_else(|_| "[Ljava/lang/Object;".to_owned());
                let ty = JavaType::from_descriptor(&desc);
                let elem_ty = ty.element_type();
                stmt = RawStmt::Assign {
                    dest: a,
                    rhs: Expr::NewArray {
                        elem_ty,
                        len: Box::new(Expr::RegRead {
                            reg: b,
                            ty: JavaType::Int,
                        }),
                        ty: ty.clone(),
                    },
                    def_ty: ty,
                };
            }
            0x24 | 0x25 if len >= 6 => {
                let range = op == 0x25;
                let desc = refs
                    .type_descriptor(u32::from(second), operand_file_off)
                    .map(|n| n.value)
                    .unwrap_or_else(|_| "[I".to_owned());
                let arr_ty = JavaType::from_descriptor(&desc);
                let elem_ty = arr_ty.element_type();
                let elems = decode_invoke_registers(raw[1], third, range, item.registers_size)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|r| Expr::RegRead {
                        reg: r,
                        ty: elem_ty.clone(),
                    })
                    .collect();
                let expr = Expr::NewArrayInit {
                    elem_ty,
                    elems,
                    ty: arr_ty.clone(),
                };
                pending = Some(PendingProducer {
                    expr,
                    ret_ty: arr_ty,
                });
            }
            0x26 if len >= 6 => {
                if let Some(ref target) = row.target
                    && let Some((w, elems)) =
                        extract_fill_array_elems(code, rows, target.unit_offset)
                {
                    stmt = RawStmt::FillArrayData {
                        arr_reg: aa,
                        elem_width: w,
                        elems,
                    };
                }
            }
            0x27 => term = RawTerm::Throw(aa),
            0x28..=0x2a => {
                if let ControlFlow::Branch {
                    target,
                    fallthrough: None,
                } = transfer
                {
                    term = RawTerm::Goto(*target);
                } else {
                    term = RawTerm::OpaqueStop("unresolved goto".to_owned());
                }
            }
            0x2b | 0x2c => {
                if let ControlFlow::Switch { cases, default } = transfer {
                    term = RawTerm::Switch {
                        reg: aa,
                        cases: cases.clone(),
                        default_unit: *default,
                    };
                } else {
                    term = RawTerm::OpaqueStop("unresolved switch".to_owned());
                }
            }
            0x2d..=0x31 if len >= 4 => {
                let wide = matches!(op, 0x2f..=0x31);
                let in_ty = match op {
                    0x2d | 0x2e => JavaType::Float,
                    0x2f | 0x30 => JavaType::Double,
                    _ => JavaType::Long,
                };
                let op_name = match op {
                    0x2d => "cmpl_float",
                    0x2e => "cmpg_float",
                    0x2f => "cmpl_double",
                    0x30 => "cmpg_double",
                    _ => "cmp_long",
                };
                let _ = wide;
                stmt = RawStmt::Assign {
                    dest: aa,
                    rhs: Expr::Cmp {
                        op_name,
                        lhs: Box::new(Expr::RegRead {
                            reg: u16::from(raw[2]),
                            ty: in_ty.clone(),
                        }),
                        rhs: Box::new(Expr::RegRead {
                            reg: u16::from(raw[3]),
                            ty: in_ty,
                        }),
                    },
                    def_ty: JavaType::Int,
                };
            }
            0x32..=0x3d => {
                let cmp = [
                    CondOp::Eq,
                    CondOp::Ne,
                    CondOp::Lt,
                    CondOp::Ge,
                    CondOp::Gt,
                    CondOp::Le,
                ][usize::from((op - 0x32) % 6)];
                let (lhs, rhs) = if op < 0x38 { (a, Some(b)) } else { (aa, None) };
                if let ControlFlow::Branch {
                    target,
                    fallthrough: Some(next),
                } = transfer
                {
                    term = RawTerm::Cond {
                        op: cmp,
                        lhs,
                        rhs,
                        true_unit: *target,
                        false_unit: *next,
                    };
                } else {
                    term = RawTerm::OpaqueStop("unresolved conditional branch".to_owned());
                }
            }
            0x44..=0x51 if len >= 4 => {
                let arr_reg = u16::from(raw[2]);
                let idx_reg = u16::from(raw[3]);
                let elem_ty = match (op - 0x44) % 7 {
                    0 => JavaType::Int,
                    1 => JavaType::Long,
                    2 => JavaType::Unknown,
                    3 => JavaType::Boolean,
                    4 => JavaType::Byte,
                    5 => JavaType::Char,
                    _ => JavaType::Short,
                };
                if op < 0x4b {
                    stmt = RawStmt::Assign {
                        dest: aa,
                        rhs: Expr::ArrayGet {
                            arr: Box::new(Expr::RegRead {
                                reg: arr_reg,
                                ty: JavaType::Array(Box::new(elem_ty.clone())),
                            }),
                            idx: Box::new(Expr::RegRead {
                                reg: idx_reg,
                                ty: JavaType::Int,
                            }),
                            ty: elem_ty.clone(),
                        },
                        def_ty: elem_ty,
                    };
                } else {
                    stmt = RawStmt::ArrayPut {
                        arr_reg,
                        idx_reg,
                        val_reg: aa,
                        wide: (op - 0x44) % 7 == 1,
                        elem_ty,
                    };
                }
            }
            0x52..=0x6d => {
                if let Ok(fref) = refs.field(u32::from(second), operand_file_off) {
                    let owner = fref
                        .class_descriptor
                        .value
                        .trim_start_matches('L')
                        .trim_end_matches(';')
                        .to_owned();
                    let name = fref.name.value;
                    let desc = fref.descriptor.value;
                    let ty = JavaType::from_descriptor(&desc);
                    if op < 0x60 {
                        if op <= 0x58 {
                            stmt = RawStmt::Assign {
                                dest: a,
                                rhs: Expr::FieldGet {
                                    obj: Box::new(Expr::RegRead {
                                        reg: b,
                                        ty: JavaType::Class(owner.clone()),
                                    }),
                                    owner_internal: owner,
                                    name,
                                    desc,
                                    ty: ty.clone(),
                                },
                                def_ty: ty,
                            };
                        } else {
                            stmt = RawStmt::FieldPut {
                                val_reg: a,
                                obj_reg: b,
                                owner,
                                name,
                                desc,
                                ty,
                            };
                        }
                    } else if op <= 0x66 {
                        stmt = RawStmt::Assign {
                            dest: aa,
                            rhs: Expr::StaticGet {
                                owner_internal: owner,
                                name,
                                desc,
                                ty: ty.clone(),
                            },
                            def_ty: ty,
                        };
                    } else {
                        stmt = RawStmt::StaticPut {
                            val_reg: aa,
                            owner,
                            name,
                            desc,
                            ty,
                        };
                    }
                }
            }
            0x6e..=0x72 | 0x74..=0x78 if len >= 6 => {
                let range = op >= 0x74;
                let ord = if range { op - 0x74 } else { op - 0x6e };
                let kind = [
                    CallKind::Virtual,
                    CallKind::Super,
                    CallKind::Direct,
                    CallKind::Static,
                    CallKind::Interface,
                ][usize::from(ord)];
                let has_recv = ord != 3;
                let mid = u32::from(second);
                if let Ok(mref) = refs.method_id(mid) {
                    let pdescs = refs.full_parameter_descriptors(mref.parameters_offset);
                    let slots = decode_invoke_registers(raw[1], third, range, item.registers_size)
                        .unwrap_or_default();
                    let (recv, args) =
                        decode_method_args(&slots, has_recv, &pdescs).unwrap_or((None, Vec::new()));
                    let owner = mref
                        .class_descriptor
                        .value
                        .trim_start_matches('L')
                        .trim_end_matches(';')
                        .to_owned();
                    let ret_ty = JavaType::from_descriptor(&mref.return_descriptor.value);
                    let call_expr = Expr::Call {
                        kind,
                        owner_internal: owner,
                        name: mref.name.value,
                        param_descs: pdescs,
                        ret_ty: ret_ty.clone(),
                        receiver: recv.map(Box::new),
                        args,
                    };
                    let next_row = rows.get(idx + 1);
                    let captured_by_move_res = matches!(transfer, ControlFlow::Fallthrough)
                        && next_row.is_some_and(|nr| {
                            nr.unit_offset == next_unit
                                && nr.payload.is_none()
                                && matches!(nr.opcode_unit as u8, 0x0a..=0x0c)
                        });
                    if captured_by_move_res && ret_ty != JavaType::Void {
                        pending = Some(PendingProducer {
                            expr: call_expr,
                            ret_ty,
                        });
                    } else {
                        stmt = RawStmt::CallStmt(call_expr);
                    }
                }
            }
            0x7b..=0x8f => {
                let (rhs, out_ty) = decode_unary_op(op, b);
                stmt = RawStmt::Assign {
                    dest: a,
                    rhs,
                    def_ty: out_ty,
                };
            }
            0x90..=0xcf => {
                let (dest, lhs, rhs, expr, out_ty) = decode_binop(op, raw);
                let _ = (lhs, rhs);
                stmt = RawStmt::Assign {
                    dest,
                    rhs: expr,
                    def_ty: out_ty,
                };
            }
            0xd0..=0xe2 if len >= 4 => {
                let (dest, src, lit) = if op < 0xd8 {
                    (a, b, i64::from(second as i16))
                } else {
                    (aa, u16::from(raw[2]), i64::from(raw[3] as i8))
                };
                let (bin, swapped) = match (op - 0xd0) % 8 {
                    0 => (BinOp::Add, false),
                    1 => (BinOp::Sub, true),
                    2 => (BinOp::Mul, false),
                    3 => (BinOp::Div, false),
                    4 => (BinOp::Rem, false),
                    5 => (BinOp::And, false),
                    6 => (BinOp::Or, false),
                    _ => (BinOp::Xor, false),
                };
                let lhs_e = Expr::RegRead {
                    reg: src,
                    ty: JavaType::Int,
                };
                let rhs_e = Expr::IntLit {
                    val: lit,
                    ty: JavaType::Int,
                };
                let expr = if swapped {
                    Expr::Bin {
                        op: bin,
                        lhs: Box::new(rhs_e),
                        rhs: Box::new(lhs_e),
                        ty: JavaType::Int,
                    }
                } else {
                    Expr::Bin {
                        op: bin,
                        lhs: Box::new(lhs_e),
                        rhs: Box::new(rhs_e),
                        ty: JavaType::Int,
                    }
                };
                stmt = RawStmt::Assign {
                    dest,
                    rhs: expr,
                    def_ty: JavaType::Int,
                };
            }
            _ => {
                let note = format!("/* dalvik {} */ 0", row.mnemonic);
                stmt = RawStmt::CallStmt(Expr::Opaque(note));
            }
        }

        out.push(LiftedRow {
            unit_offset: row.unit_offset,
            next_unit,
            stmt,
            term,
        });
    }
    out
}

fn decode_unary_op(op: u8, src: u16) -> (Expr, JavaType) {
    let mk_in = |ty: JavaType| Box::new(Expr::RegRead { reg: src, ty });
    match op {
        0x7b => (
            Expr::UnaryNeg {
                inner: mk_in(JavaType::Int),
                ty: JavaType::Int,
            },
            JavaType::Int,
        ),
        0x7c => (
            Expr::BitNot {
                inner: mk_in(JavaType::Int),
                ty: JavaType::Int,
            },
            JavaType::Int,
        ),
        0x7d => (
            Expr::UnaryNeg {
                inner: mk_in(JavaType::Long),
                ty: JavaType::Long,
            },
            JavaType::Long,
        ),
        0x7e => (
            Expr::BitNot {
                inner: mk_in(JavaType::Long),
                ty: JavaType::Long,
            },
            JavaType::Long,
        ),
        0x7f => (
            Expr::UnaryNeg {
                inner: mk_in(JavaType::Float),
                ty: JavaType::Float,
            },
            JavaType::Float,
        ),
        0x80 => (
            Expr::UnaryNeg {
                inner: mk_in(JavaType::Double),
                ty: JavaType::Double,
            },
            JavaType::Double,
        ),
        0x81 => (
            Expr::Cast {
                target: JavaType::Long,
                inner: mk_in(JavaType::Int),
            },
            JavaType::Long,
        ),
        0x82 => (
            Expr::Cast {
                target: JavaType::Float,
                inner: mk_in(JavaType::Int),
            },
            JavaType::Float,
        ),
        0x83 => (
            Expr::Cast {
                target: JavaType::Double,
                inner: mk_in(JavaType::Int),
            },
            JavaType::Double,
        ),
        0x84 => (
            Expr::Cast {
                target: JavaType::Int,
                inner: mk_in(JavaType::Long),
            },
            JavaType::Int,
        ),
        0x85 => (
            Expr::Cast {
                target: JavaType::Float,
                inner: mk_in(JavaType::Long),
            },
            JavaType::Float,
        ),
        0x86 => (
            Expr::Cast {
                target: JavaType::Double,
                inner: mk_in(JavaType::Long),
            },
            JavaType::Double,
        ),
        0x87 => (
            Expr::Cast {
                target: JavaType::Int,
                inner: mk_in(JavaType::Float),
            },
            JavaType::Int,
        ),
        0x88 => (
            Expr::Cast {
                target: JavaType::Long,
                inner: mk_in(JavaType::Float),
            },
            JavaType::Long,
        ),
        0x89 => (
            Expr::Cast {
                target: JavaType::Double,
                inner: mk_in(JavaType::Float),
            },
            JavaType::Double,
        ),
        0x8a => (
            Expr::Cast {
                target: JavaType::Int,
                inner: mk_in(JavaType::Double),
            },
            JavaType::Int,
        ),
        0x8b => (
            Expr::Cast {
                target: JavaType::Long,
                inner: mk_in(JavaType::Double),
            },
            JavaType::Long,
        ),
        0x8c => (
            Expr::Cast {
                target: JavaType::Float,
                inner: mk_in(JavaType::Double),
            },
            JavaType::Float,
        ),
        0x8d => (
            Expr::Cast {
                target: JavaType::Byte,
                inner: mk_in(JavaType::Int),
            },
            JavaType::Byte,
        ),
        0x8e => (
            Expr::Cast {
                target: JavaType::Char,
                inner: mk_in(JavaType::Int),
            },
            JavaType::Char,
        ),
        _ => (
            Expr::Cast {
                target: JavaType::Short,
                inner: mk_in(JavaType::Int),
            },
            JavaType::Short,
        ),
    }
}

fn decode_binop(op: u8, raw: &[u8]) -> (u16, u16, u16, Expr, JavaType) {
    let two_addr = op >= 0xb0;
    let base = if two_addr { op - 0x20 } else { op };
    let (dest, lhs, rhs) = if two_addr {
        let aa = u16::from(raw.get(1).copied().unwrap_or(0));
        (aa & 0x0f, aa & 0x0f, aa >> 4)
    } else {
        (
            u16::from(raw.get(1).copied().unwrap_or(0)),
            u16::from(raw.get(2).copied().unwrap_or(0)),
            u16::from(raw.get(3).copied().unwrap_or(0)),
        )
    };
    let (bin, ty, rhs_shift_int) = match base {
        0x90..=0x9a => (
            match base - 0x90 {
                0 => BinOp::Add,
                1 => BinOp::Sub,
                2 => BinOp::Mul,
                3 => BinOp::Div,
                4 => BinOp::Rem,
                5 => BinOp::And,
                6 => BinOp::Or,
                7 => BinOp::Xor,
                8 => BinOp::Shl,
                9 => BinOp::Shr,
                _ => BinOp::Ushr,
            },
            JavaType::Int,
            false,
        ),
        0x9b..=0xa5 => (
            match base - 0x9b {
                0 => BinOp::Add,
                1 => BinOp::Sub,
                2 => BinOp::Mul,
                3 => BinOp::Div,
                4 => BinOp::Rem,
                5 => BinOp::And,
                6 => BinOp::Or,
                7 => BinOp::Xor,
                8 => BinOp::Shl,
                9 => BinOp::Shr,
                _ => BinOp::Ushr,
            },
            JavaType::Long,
            base >= 0xa3,
        ),
        0xa6..=0xaa => (
            match base - 0xa6 {
                0 => BinOp::Add,
                1 => BinOp::Sub,
                2 => BinOp::Mul,
                3 => BinOp::Div,
                _ => BinOp::Rem,
            },
            JavaType::Float,
            false,
        ),
        _ => (
            match base.saturating_sub(0xab) {
                0 => BinOp::Add,
                1 => BinOp::Sub,
                2 => BinOp::Mul,
                3 => BinOp::Div,
                _ => BinOp::Rem,
            },
            JavaType::Double,
            false,
        ),
    };
    let rhs_ty = if rhs_shift_int {
        JavaType::Int
    } else {
        ty.clone()
    };
    let expr = Expr::Bin {
        op: bin,
        lhs: Box::new(Expr::RegRead {
            reg: lhs,
            ty: ty.clone(),
        }),
        rhs: Box::new(Expr::RegRead {
            reg: rhs,
            ty: rhs_ty,
        }),
        ty: ty.clone(),
    };
    (dest, lhs, rhs, expr, ty)
}

// ---------------------------------------------------------------------------
// CFG Construction, Idiom Folding & Local SSA Inlining
// ---------------------------------------------------------------------------

fn build_cfg(
    lifted: &[LiftedRow],
    exceptions: Option<&ExceptionAnalysis>,
    original_rows: &[DexInstruction],
    refs: &DalvikReferences<'_>,
) -> Vec<BasicBlock> {
    if lifted.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(lifted[0].unit_offset);

    for (idx, r) in lifted.iter().enumerate() {
        let mut need_split_next = false;
        match &r.term {
            RawTerm::Fall => {}
            RawTerm::Goto(t) => {
                leaders.insert(*t);
                need_split_next = true;
            }
            RawTerm::Cond {
                true_unit,
                false_unit,
                ..
            } => {
                leaders.insert(*true_unit);
                leaders.insert(*false_unit);
                need_split_next = true;
            }
            RawTerm::Switch {
                cases,
                default_unit,
                ..
            } => {
                leaders.insert(*default_unit);
                for &(_, tu) in cases {
                    leaders.insert(tu);
                }
                need_split_next = true;
            }
            RawTerm::Return(_) | RawTerm::Throw(_) | RawTerm::OpaqueStop(_) => {
                need_split_next = true;
            }
        }
        if need_split_next && let Some(next_r) = lifted.get(idx + 1) {
            leaders.insert(next_r.unit_offset);
        }
    }

    // Also split at exception region boundaries & catch handler entries.
    let mut row_region: BTreeMap<usize, Vec<(Option<String>, usize)>> = BTreeMap::new();
    if let Some(ex) = exceptions {
        for (idx, orig_row) in original_rows.iter().enumerate() {
            if let Some(Some(region)) = ex.regions.get(idx) {
                leaders.insert(region.start_unit);
                leaders.insert(region.end_unit_exclusive);
                let mut catches = Vec::new();
                for tgt in &region.targets {
                    match tgt {
                        DalvikExceptionTarget::Typed {
                            type_index,
                            target_unit,
                            ..
                        } => {
                            leaders.insert(*target_unit);
                            let desc = refs
                                .type_descriptor(*type_index, 0)
                                .map(|d| d.value)
                                .unwrap_or_else(|_| "Ljava/lang/Exception;".to_owned());
                            catches.push((Some(desc), *target_unit));
                        }
                        DalvikExceptionTarget::CatchAll { target_unit } => {
                            leaders.insert(*target_unit);
                            catches.push((None, *target_unit));
                        }
                    }
                }
                row_region.insert(orig_row.unit_offset, catches);
            }
        }
    }

    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let unit_to_row: BTreeMap<usize, usize> = lifted
        .iter()
        .enumerate()
        .map(|(i, r)| (r.unit_offset, i))
        .collect();
    let mut unit_to_bb: BTreeMap<usize, usize> = BTreeMap::new();
    let mut active_starts: Vec<usize> = Vec::new();
    for u in leader_vec {
        if unit_to_row.contains_key(&u) {
            let bb_id = active_starts.len();
            unit_to_bb.insert(u, bb_id);
            active_starts.push(u);
        }
    }

    let resolve_bb = |u: usize| -> Option<usize> { unit_to_bb.get(&u).copied() };

    let mut blocks = Vec::with_capacity(active_starts.len());
    for (bb_id, &start_unit) in active_starts.iter().enumerate() {
        let mut cur_idx = unit_to_row[&start_unit];
        let mut ops = Vec::new();
        let term;
        let catches = row_region
            .get(&start_unit)
            .map(|c| {
                c.iter()
                    .filter_map(|(d, u)| resolve_bb(*u).map(|hb| (d.clone(), hb)))
                    .collect()
            })
            .unwrap_or_default();

        loop {
            let row = &lifted[cur_idx];
            match &row.stmt {
                RawStmt::Nop => {}
                RawStmt::Assign { dest, rhs, def_ty } => {
                    ops.push(BlockOp::AssignReg {
                        reg: *dest,
                        rhs: rhs.clone(),
                        def_ty: def_ty.clone(),
                    });
                }
                RawStmt::ArrayPut {
                    arr_reg,
                    idx_reg,
                    val_reg,
                    elem_ty,
                    ..
                } => {
                    ops.push(BlockOp::ArrayPut {
                        arr: Expr::RegRead {
                            reg: *arr_reg,
                            ty: JavaType::Array(Box::new(elem_ty.clone())),
                        },
                        idx: Expr::RegRead {
                            reg: *idx_reg,
                            ty: JavaType::Int,
                        },
                        val: Expr::RegRead {
                            reg: *val_reg,
                            ty: elem_ty.clone(),
                        },
                        elem_ty: elem_ty.clone(),
                    });
                }
                RawStmt::FillArrayData {
                    arr_reg,
                    elem_width,
                    elems,
                } => {
                    ops.push(BlockOp::FillArrayData {
                        arr: Expr::RegRead {
                            reg: *arr_reg,
                            ty: JavaType::Array(Box::new(JavaType::Int)),
                        },
                        elem_width: *elem_width,
                        elems: elems.clone(),
                    });
                }
                RawStmt::FieldPut {
                    val_reg,
                    obj_reg,
                    owner,
                    name,
                    desc,
                    ty,
                } => {
                    ops.push(BlockOp::FieldPut {
                        obj: Expr::RegRead {
                            reg: *obj_reg,
                            ty: JavaType::Class(owner.clone()),
                        },
                        owner_internal: owner.clone(),
                        name: name.clone(),
                        desc: desc.clone(),
                        val: Expr::RegRead {
                            reg: *val_reg,
                            ty: ty.clone(),
                        },
                    });
                }
                RawStmt::StaticPut {
                    val_reg,
                    owner,
                    name,
                    desc,
                    ty,
                } => {
                    ops.push(BlockOp::StaticPut {
                        owner_internal: owner.clone(),
                        name: name.clone(),
                        desc: desc.clone(),
                        val: Expr::RegRead {
                            reg: *val_reg,
                            ty: ty.clone(),
                        },
                    });
                }
                RawStmt::CallStmt(e) => ops.push(BlockOp::Eval(e.clone())),
                RawStmt::MonitorEnter(r) => ops.push(BlockOp::MonitorEnter(Expr::RegRead {
                    reg: *r,
                    ty: JavaType::Class("java/lang/Object".to_owned()),
                })),
                RawStmt::MonitorExit(r) => ops.push(BlockOp::MonitorExit(Expr::RegRead {
                    reg: *r,
                    ty: JavaType::Class("java/lang/Object".to_owned()),
                })),
            }

            let finished_term = match &row.term {
                RawTerm::Fall => {
                    if let Some(next_r) = lifted.get(cur_idx + 1)
                        && next_r.unit_offset == row.next_unit
                    {
                        if let Some(next_bb) = resolve_bb(next_r.unit_offset)
                            && next_bb != bb_id
                        {
                            Some(BlockTerm::Fall(next_bb))
                        } else {
                            cur_idx += 1;
                            None
                        }
                    } else {
                        Some(BlockTerm::OpaqueStop("end of method".to_owned()))
                    }
                }
                RawTerm::Goto(tu) => Some(match resolve_bb(*tu) {
                    Some(tbb) => BlockTerm::Goto(tbb),
                    None => BlockTerm::OpaqueStop("missing goto target".to_owned()),
                }),
                RawTerm::Cond {
                    op,
                    lhs,
                    rhs,
                    true_unit,
                    false_unit,
                } => {
                    let cmp_ty = if matches!(op, CondOp::Eq | CondOp::Ne) {
                        JavaType::Unknown
                    } else {
                        JavaType::Int
                    };
                    let rhs_expr = match rhs {
                        Some(r) => Expr::RegRead {
                            reg: *r,
                            ty: cmp_ty.clone(),
                        },
                        None => Expr::IntLit {
                            val: 0,
                            ty: cmp_ty.clone(),
                        },
                    };
                    let cond = CondExpr::Cmp {
                        op: *op,
                        lhs: Expr::RegRead {
                            reg: *lhs,
                            ty: cmp_ty,
                        },
                        rhs: rhs_expr,
                    };
                    Some(match (resolve_bb(*true_unit), resolve_bb(*false_unit)) {
                        (Some(tbb), Some(fbb)) => BlockTerm::Cond {
                            cond,
                            true_bb: tbb,
                            false_bb: fbb,
                        },
                        _ => BlockTerm::OpaqueStop("missing branch target".to_owned()),
                    })
                }
                RawTerm::Switch {
                    reg,
                    cases,
                    default_unit,
                } => {
                    let mut grouped: BTreeMap<usize, Vec<i32>> = BTreeMap::new();
                    for &(val, tu) in cases {
                        if let Some(tbb) = resolve_bb(tu) {
                            grouped.entry(tbb).or_default().push(val);
                        }
                    }
                    let arm_list: Vec<(Vec<i32>, usize)> =
                        grouped.into_iter().map(|(tbb, vals)| (vals, tbb)).collect();
                    Some(match resolve_bb(*default_unit) {
                        Some(dbb) => BlockTerm::Switch {
                            scrutinee: Expr::RegRead {
                                reg: *reg,
                                ty: JavaType::Int,
                            },
                            cases: arm_list,
                            default_bb: dbb,
                        },
                        None => BlockTerm::OpaqueStop("missing switch default".to_owned()),
                    })
                }
                RawTerm::Return(None) => Some(BlockTerm::Return(None)),
                RawTerm::Return(Some((r, ty))) => Some(BlockTerm::Return(Some(Expr::RegRead {
                    reg: *r,
                    ty: ty.clone(),
                }))),
                RawTerm::Throw(r) => Some(BlockTerm::Throw(Expr::RegRead {
                    reg: *r,
                    ty: JavaType::Class("java/lang/Throwable".to_owned()),
                })),
                RawTerm::OpaqueStop(s) => Some(BlockTerm::OpaqueStop(s.clone())),
            };

            if let Some(t) = finished_term {
                term = t;
                break;
            }
        }

        blocks.push(BasicBlock {
            id: bb_id,
            start_unit,
            ops,
            term,
            catches,
        });
    }

    blocks
}

fn expr_effect(e: &Expr) -> EffectKind {
    match e {
        Expr::RegRead { .. }
        | Expr::SsaRead { .. }
        | Expr::IntLit { .. }
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::AllocUninit { .. }
        | Expr::CaughtException { .. }
        | Expr::Opaque(_) => EffectKind::Pure,
        Expr::ArrayGet { arr, idx, .. } => merge_eff(
            EffectKind::ReadsMem,
            merge_eff(expr_effect(arr), expr_effect(idx)),
        ),
        Expr::ArrayLen(a) | Expr::FieldGet { obj: a, .. } => {
            merge_eff(EffectKind::ReadsMem, expr_effect(a))
        }
        Expr::StaticGet { .. } => EffectKind::ReadsMem,
        Expr::UnaryNeg { inner, .. }
        | Expr::BitNot { inner, .. }
        | Expr::Cast { inner, .. }
        | Expr::InstanceOf { inner, .. } => expr_effect(inner),
        Expr::NewArray { len, .. } => expr_effect(len),
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            merge_eff(expr_effect(lhs), expr_effect(rhs))
        }
        Expr::NewArrayInit { elems, .. } | Expr::StringConcat { parts: elems } => elems
            .iter()
            .fold(EffectKind::Pure, |acc, el| merge_eff(acc, expr_effect(el))),
        Expr::Call { .. } | Expr::NewObj { .. } => EffectKind::HasEffects,
        Expr::Ternary {
            cond, t_val, f_val, ..
        } => merge_eff(
            cond_effect(cond),
            merge_eff(expr_effect(t_val), expr_effect(f_val)),
        ),
    }
}

fn cond_effect(c: &CondExpr) -> EffectKind {
    match c {
        CondExpr::Cmp { lhs, rhs, .. } => merge_eff(expr_effect(lhs), expr_effect(rhs)),
        CondExpr::Not(inner) => cond_effect(inner),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => merge_eff(cond_effect(a), cond_effect(b)),
    }
}

fn merge_eff(a: EffectKind, b: EffectKind) -> EffectKind {
    match (a, b) {
        (EffectKind::HasEffects, _) | (_, EffectKind::HasEffects) => EffectKind::HasEffects,
        (EffectKind::ReadsMem, _) | (_, EffectKind::ReadsMem) => EffectKind::ReadsMem,
        _ => EffectKind::Pure,
    }
}

fn op_has_side_effect(op: &BlockOp) -> bool {
    match op {
        BlockOp::Nop => false,
        BlockOp::AssignReg { rhs, .. } | BlockOp::AssignSsa { rhs, .. } => {
            expr_effect(rhs) == EffectKind::HasEffects
        }
        BlockOp::ArrayPut { .. }
        | BlockOp::FillArrayData { .. }
        | BlockOp::FieldPut { .. }
        | BlockOp::StaticPut { .. }
        | BlockOp::Eval(_)
        | BlockOp::MonitorEnter(_)
        | BlockOp::MonitorExit(_) => true,
    }
}

fn rewrite_expr_regs<F: FnMut(u16, &JavaType) -> Expr>(e: &mut Expr, f: &mut F) {
    match e {
        Expr::RegRead { reg, ty } => {
            *e = f(*reg, ty);
        }
        Expr::SsaRead { .. }
        | Expr::IntLit { .. }
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::AllocUninit { .. }
        | Expr::StaticGet { .. }
        | Expr::CaughtException { .. }
        | Expr::Opaque(_) => {}
        Expr::ArrayGet { arr, idx, .. } => {
            rewrite_expr_regs(arr, f);
            rewrite_expr_regs(idx, f);
        }
        Expr::ArrayLen(a)
        | Expr::FieldGet { obj: a, .. }
        | Expr::UnaryNeg { inner: a, .. }
        | Expr::BitNot { inner: a, .. }
        | Expr::Cast { inner: a, .. }
        | Expr::InstanceOf { inner: a, .. }
        | Expr::NewArray { len: a, .. } => rewrite_expr_regs(a, f),
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver.as_mut() {
                rewrite_expr_regs(r, f);
            }
            for a in args {
                rewrite_expr_regs(a, f);
            }
        }
        Expr::NewObj { args, .. }
        | Expr::NewArrayInit { elems: args, .. }
        | Expr::StringConcat { parts: args } => {
            for a in args {
                rewrite_expr_regs(a, f);
            }
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            rewrite_expr_regs(lhs, f);
            rewrite_expr_regs(rhs, f);
        }
        Expr::Ternary {
            cond, t_val, f_val, ..
        } => {
            rewrite_cond_regs(cond, f);
            rewrite_expr_regs(t_val, f);
            rewrite_expr_regs(f_val, f);
        }
    }
}

fn rewrite_cond_regs<F: FnMut(u16, &JavaType) -> Expr>(c: &mut CondExpr, f: &mut F) {
    match c {
        CondExpr::Cmp { lhs, rhs, .. } => {
            rewrite_expr_regs(lhs, f);
            rewrite_expr_regs(rhs, f);
        }
        CondExpr::Not(inner) => rewrite_cond_regs(inner, f),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            rewrite_cond_regs(a, f);
            rewrite_cond_regs(b, f);
        }
    }
}

fn count_ssa_uses_expr(e: &Expr, counts: &mut BTreeMap<usize, usize>) {
    match e {
        Expr::SsaRead { id, .. } => {
            *counts.entry(*id).or_insert(0) += 1;
        }
        Expr::ArrayGet { arr, idx, .. } => {
            count_ssa_uses_expr(arr, counts);
            count_ssa_uses_expr(idx, counts);
        }
        Expr::ArrayLen(a)
        | Expr::FieldGet { obj: a, .. }
        | Expr::UnaryNeg { inner: a, .. }
        | Expr::BitNot { inner: a, .. }
        | Expr::Cast { inner: a, .. }
        | Expr::InstanceOf { inner: a, .. }
        | Expr::NewArray { len: a, .. } => count_ssa_uses_expr(a, counts),
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver.as_ref() {
                count_ssa_uses_expr(r, counts);
            }
            for a in args {
                count_ssa_uses_expr(a, counts);
            }
        }
        Expr::NewObj { args, .. }
        | Expr::NewArrayInit { elems: args, .. }
        | Expr::StringConcat { parts: args } => {
            for a in args {
                count_ssa_uses_expr(a, counts);
            }
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            count_ssa_uses_expr(lhs, counts);
            count_ssa_uses_expr(rhs, counts);
        }
        Expr::Ternary {
            cond, t_val, f_val, ..
        } => {
            count_ssa_uses_cond(cond, counts);
            count_ssa_uses_expr(t_val, counts);
            count_ssa_uses_expr(f_val, counts);
        }
        _ => {}
    }
}

fn count_ssa_uses_cond(c: &CondExpr, counts: &mut BTreeMap<usize, usize>) {
    match c {
        CondExpr::Cmp { lhs, rhs, .. } => {
            count_ssa_uses_expr(lhs, counts);
            count_ssa_uses_expr(rhs, counts);
        }
        CondExpr::Not(inner) => count_ssa_uses_cond(inner, counts),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            count_ssa_uses_cond(a, counts);
            count_ssa_uses_cond(b, counts);
        }
    }
}

fn substitute_ssa_in_expr(e: &mut Expr, target_id: usize, repl: &Expr) -> bool {
    match e {
        Expr::SsaRead { id, .. } if *id == target_id => {
            *e = repl.clone();
            true
        }
        Expr::ArrayGet { arr, idx, .. } => {
            substitute_ssa_in_expr(arr, target_id, repl)
                || substitute_ssa_in_expr(idx, target_id, repl)
        }
        Expr::ArrayLen(a)
        | Expr::FieldGet { obj: a, .. }
        | Expr::UnaryNeg { inner: a, .. }
        | Expr::BitNot { inner: a, .. }
        | Expr::Cast { inner: a, .. }
        | Expr::InstanceOf { inner: a, .. }
        | Expr::NewArray { len: a, .. } => substitute_ssa_in_expr(a, target_id, repl),
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver.as_mut()
                && substitute_ssa_in_expr(r, target_id, repl)
            {
                return true;
            }
            for a in args {
                if substitute_ssa_in_expr(a, target_id, repl) {
                    return true;
                }
            }
            false
        }
        Expr::NewObj { args, .. }
        | Expr::NewArrayInit { elems: args, .. }
        | Expr::StringConcat { parts: args } => {
            for a in args {
                if substitute_ssa_in_expr(a, target_id, repl) {
                    return true;
                }
            }
            false
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            substitute_ssa_in_expr(lhs, target_id, repl)
                || substitute_ssa_in_expr(rhs, target_id, repl)
        }
        Expr::Ternary {
            cond, t_val, f_val, ..
        } => {
            substitute_ssa_in_cond(cond, target_id, repl)
                || substitute_ssa_in_expr(t_val, target_id, repl)
                || substitute_ssa_in_expr(f_val, target_id, repl)
        }
        _ => false,
    }
}

fn substitute_ssa_in_cond(c: &mut CondExpr, target_id: usize, repl: &Expr) -> bool {
    match c {
        CondExpr::Cmp { lhs, rhs, .. } => {
            substitute_ssa_in_expr(lhs, target_id, repl)
                || substitute_ssa_in_expr(rhs, target_id, repl)
        }
        CondExpr::Not(inner) => substitute_ssa_in_cond(inner, target_id, repl),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            substitute_ssa_in_cond(a, target_id, repl) || substitute_ssa_in_cond(b, target_id, repl)
        }
    }
}

fn live_regs_used_op(op: &BlockOp, out: &mut BTreeSet<u16>) {
    let mut collect = |e: &Expr| collect_reg_reads(e, out);
    match op {
        BlockOp::Nop => {}
        BlockOp::AssignReg { rhs, .. } | BlockOp::AssignSsa { rhs, .. } => collect(rhs),
        BlockOp::ArrayPut { arr, idx, val, .. } => {
            collect(arr);
            collect(idx);
            collect(val);
        }
        BlockOp::FillArrayData { arr, .. } => collect(arr),
        BlockOp::FieldPut { obj, val, .. } => {
            collect(obj);
            collect(val);
        }
        BlockOp::StaticPut { val, .. } => collect(val),
        BlockOp::Eval(e) | BlockOp::MonitorEnter(e) | BlockOp::MonitorExit(e) => collect(e),
    }
}

fn collect_reg_reads(e: &Expr, out: &mut BTreeSet<u16>) {
    match e {
        Expr::RegRead { reg, .. } => {
            out.insert(*reg);
        }
        Expr::ArrayGet { arr, idx, .. } => {
            collect_reg_reads(arr, out);
            collect_reg_reads(idx, out);
        }
        Expr::ArrayLen(a)
        | Expr::FieldGet { obj: a, .. }
        | Expr::UnaryNeg { inner: a, .. }
        | Expr::BitNot { inner: a, .. }
        | Expr::Cast { inner: a, .. }
        | Expr::InstanceOf { inner: a, .. }
        | Expr::NewArray { len: a, .. } => collect_reg_reads(a, out),
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver.as_ref() {
                collect_reg_reads(r, out);
            }
            for a in args {
                collect_reg_reads(a, out);
            }
        }
        Expr::NewObj { args, .. }
        | Expr::NewArrayInit { elems: args, .. }
        | Expr::StringConcat { parts: args } => {
            for a in args {
                collect_reg_reads(a, out);
            }
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            collect_reg_reads(lhs, out);
            collect_reg_reads(rhs, out);
        }
        Expr::Ternary {
            cond, t_val, f_val, ..
        } => {
            collect_reg_reads_cond(cond, out);
            collect_reg_reads(t_val, out);
            collect_reg_reads(f_val, out);
        }
        _ => {}
    }
}

fn collect_reg_reads_cond(c: &CondExpr, out: &mut BTreeSet<u16>) {
    match c {
        CondExpr::Cmp { lhs, rhs, .. } => {
            collect_reg_reads(lhs, out);
            collect_reg_reads(rhs, out);
        }
        CondExpr::Not(inner) => collect_reg_reads_cond(inner, out),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            collect_reg_reads_cond(a, out);
            collect_reg_reads_cond(b, out);
        }
    }
}

fn fold_and_inline_blocks(blocks: &mut [BasicBlock]) {
    if blocks.is_empty() {
        return;
    }

    // 1. Compute live-in / live-out per basic block so cross-block defs are preserved.
    let n = blocks.len();
    let mut live_in: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut live_out: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];

    let mut block_uses: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut block_defs: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];

    for (bi, blk) in blocks.iter().enumerate() {
        let mut defined = BTreeSet::new();
        for op in &blk.ops {
            let mut reads = BTreeSet::new();
            live_regs_used_op(op, &mut reads);
            for r in reads {
                if !defined.contains(&r) {
                    block_uses[bi].insert(r);
                }
            }
            if let BlockOp::AssignReg { reg, .. } = op {
                defined.insert(*reg);
            }
        }
        let mut term_reads = BTreeSet::new();
        match &blk.term {
            BlockTerm::Cond { cond, .. } => collect_reg_reads_cond(cond, &mut term_reads),
            BlockTerm::Switch { scrutinee, .. } => collect_reg_reads(scrutinee, &mut term_reads),
            BlockTerm::Return(Some(e)) | BlockTerm::Throw(e) => {
                collect_reg_reads(e, &mut term_reads)
            }
            _ => {}
        }
        for r in term_reads {
            if !defined.contains(&r) {
                block_uses[bi].insert(r);
            }
        }
        block_defs[bi] = defined;
    }

    for _ in 0..64 {
        let mut changed = false;
        for bi in (0..n).rev() {
            let mut out_set = BTreeSet::new();
            for s in blocks[bi].succs() {
                out_set.extend(&live_in[s]);
            }
            for &(_, hb) in &blocks[bi].catches {
                out_set.extend(&live_in[hb]);
            }
            let mut in_set = block_uses[bi].clone();
            for &r in &out_set {
                if !block_defs[bi].contains(&r) {
                    in_set.insert(r);
                }
            }
            if out_set != live_out[bi] || in_set != live_in[bi] {
                live_out[bi] = out_set;
                live_in[bi] = in_set;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // 2. Per-block local SSA conversion, idiom folding, & safe single-use inlining.
    let mut max_reg: u16 = 0;
    for b_uses in &block_uses {
        if let Some(&m) = b_uses.iter().max() {
            max_reg = max_reg.max(m);
        }
    }
    for b_defs in &block_defs {
        if let Some(&m) = b_defs.iter().max() {
            max_reg = max_reg.max(m);
        }
    }
    let mut next_synth_reg = max_reg.saturating_add(1).max(256);
    let mut next_ssa_id = 1usize;
    for (bi, blk) in blocks.iter_mut().enumerate() {
        let mut cur_ssa: BTreeMap<u16, (usize, JavaType)> = BTreeMap::new();
        let mut rewritten: Vec<BlockOp> = Vec::with_capacity(blk.ops.len());

        let map_read =
            |reg: u16, expected_ty: &JavaType, cur: &BTreeMap<u16, (usize, JavaType)>| {
                if let Some((sid, def_ty)) = cur.get(&reg) {
                    let ty = if *expected_ty != JavaType::Unknown {
                        expected_ty.clone()
                    } else {
                        def_ty.clone()
                    };
                    Expr::SsaRead { id: *sid, ty }
                } else {
                    Expr::RegRead {
                        reg,
                        ty: expected_ty.clone(),
                    }
                }
            };

        for op in blk.ops.drain(..) {
            match op {
                BlockOp::Nop | BlockOp::AssignSsa { .. } => {}
                BlockOp::AssignReg {
                    reg,
                    mut rhs,
                    def_ty,
                } => {
                    rewrite_expr_regs(&mut rhs, &mut |r, t| map_read(r, t, &cur_ssa));
                    // Propagate move alias directly if RHS is pure SsaRead and doesn't lose type cast.
                    let ssa_id = next_ssa_id;
                    next_ssa_id += 1;
                    let refined_ty = infer_expr_type(&rhs, &def_ty);
                    cur_ssa.insert(reg, (ssa_id, refined_ty.clone()));
                    rewritten.push(BlockOp::AssignSsa {
                        ssa_id,
                        reg,
                        rhs,
                        def_ty: refined_ty,
                    });
                }
                BlockOp::ArrayPut {
                    mut arr,
                    mut idx,
                    mut val,
                    elem_ty,
                } => {
                    rewrite_expr_regs(&mut arr, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewrite_expr_regs(&mut idx, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewrite_expr_regs(&mut val, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewritten.push(BlockOp::ArrayPut {
                        arr,
                        idx,
                        val,
                        elem_ty,
                    });
                }
                BlockOp::FillArrayData {
                    mut arr,
                    elem_width,
                    elems,
                } => {
                    rewrite_expr_regs(&mut arr, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewritten.push(BlockOp::FillArrayData {
                        arr,
                        elem_width,
                        elems,
                    });
                }
                BlockOp::FieldPut {
                    mut obj,
                    owner_internal,
                    name,
                    desc,
                    mut val,
                } => {
                    rewrite_expr_regs(&mut obj, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewrite_expr_regs(&mut val, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewritten.push(BlockOp::FieldPut {
                        obj,
                        owner_internal,
                        name,
                        desc,
                        val,
                    });
                }
                BlockOp::StaticPut {
                    owner_internal,
                    name,
                    desc,
                    mut val,
                } => {
                    rewrite_expr_regs(&mut val, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewritten.push(BlockOp::StaticPut {
                        owner_internal,
                        name,
                        desc,
                        val,
                    });
                }
                BlockOp::Eval(mut e) => {
                    rewrite_expr_regs(&mut e, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewritten.push(BlockOp::Eval(e));
                }
                BlockOp::MonitorEnter(mut e) => {
                    rewrite_expr_regs(&mut e, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewritten.push(BlockOp::MonitorEnter(e));
                }
                BlockOp::MonitorExit(mut e) => {
                    rewrite_expr_regs(&mut e, &mut |r, t| map_read(r, t, &cur_ssa));
                    rewritten.push(BlockOp::MonitorExit(e));
                }
            }
        }

        // Rewrite terminator reads to latest block-local SSA.
        match &mut blk.term {
            BlockTerm::Cond { cond, .. } => {
                rewrite_cond_regs(cond, &mut |r, t| map_read(r, t, &cur_ssa));
            }
            BlockTerm::Switch { scrutinee, .. } => {
                rewrite_expr_regs(scrutinee, &mut |r, t| map_read(r, t, &cur_ssa));
            }
            BlockTerm::Return(Some(e)) | BlockTerm::Throw(e) => {
                rewrite_expr_regs(e, &mut |r, t| map_read(r, t, &cur_ssa));
            }
            _ => {}
        }

        // Track which SSA ids survive at the end of the block (live_out).
        let live_out_ssas: BTreeSet<usize> = live_out[bi]
            .iter()
            .filter_map(|r| cur_ssa.get(r).map(|(sid, _)| *sid))
            .collect();

        // Idiom pass A: Fold AllocUninit + <init> -> NewObj, FillArrayData, StringBuilder, Cmp.
        fold_block_idioms(&mut rewritten, &mut blk.term, &live_out_ssas);

        // Idiom pass B: Iterative single-use SSA expression inlining.
        inline_single_use_ssas(&mut rewritten, &mut blk.term, &live_out_ssas);

        // Idiom pass C: Fold `new T[N]` followed by sequential constant `arr[0..N] = ...`.
        fold_array_put_initializers(&mut rewritten);

        // Assign final registers for surviving AssignSsa ops (preserving original reg unless overwritten
        // while an earlier SSA value is still read), and lower all remaining SsaRead -> RegRead.
        let mut ssa_to_reg: BTreeMap<usize, u16> = BTreeMap::new();
        for i in 0..rewritten.len() {
            let BlockOp::AssignSsa { ssa_id, reg, .. } = &rewritten[i] else {
                continue;
            };
            let sid = *ssa_id;
            let orig_reg = *reg;
            let next_write = (i + 1..rewritten.len()).find(
                |&j| matches!(&rewritten[j], BlockOp::AssignSsa { reg: r2, .. } if *r2 == orig_reg),
            );
            let mut clobbered_before_last_use = false;
            if let Some(jw) = next_write {
                let mut later_uses = BTreeMap::new();
                for op in rewritten.iter().skip(jw) {
                    count_ssa_uses_op(op, &mut later_uses);
                }
                count_ssa_uses_term(&blk.term, &mut later_uses);
                if later_uses.contains_key(&sid) {
                    clobbered_before_last_use = true;
                }
            }
            let final_reg = if clobbered_before_last_use {
                let r = next_synth_reg;
                next_synth_reg = next_synth_reg.saturating_add(1);
                r
            } else {
                orig_reg
            };
            ssa_to_reg.insert(sid, final_reg);
        }
        let lower_ssa = |sid: usize, ty: &JavaType| -> Option<Expr> {
            ssa_to_reg.get(&sid).map(|&reg| Expr::RegRead {
                reg,
                ty: ty.clone(),
            })
        };
        for op in &mut rewritten {
            rewrite_ssa_reads_op(op, &lower_ssa);
        }
        rewrite_ssa_reads_term(&mut blk.term, &lower_ssa);

        // Convert remaining AssignSsa back to AssignReg (and drop Nops).
        for op in rewritten {
            match op {
                BlockOp::Nop => {}
                BlockOp::AssignSsa {
                    ssa_id,
                    reg,
                    rhs,
                    def_ty,
                } => {
                    let final_reg = ssa_to_reg.get(&ssa_id).copied().unwrap_or(reg);
                    blk.ops.push(BlockOp::AssignReg {
                        reg: final_reg,
                        rhs,
                        def_ty,
                    });
                }
                other => blk.ops.push(other),
            }
        }
    }
}

fn rewrite_ssa_reads_expr<F: Fn(usize, &JavaType) -> Option<Expr>>(e: &mut Expr, f: &F) {
    match e {
        Expr::SsaRead { id, ty } => {
            if let Some(repl) = f(*id, ty) {
                *e = repl;
            }
        }
        Expr::RegRead { .. }
        | Expr::IntLit { .. }
        | Expr::StrLit(_)
        | Expr::ClassLit(_)
        | Expr::AllocUninit { .. }
        | Expr::StaticGet { .. }
        | Expr::CaughtException { .. }
        | Expr::Opaque(_) => {}
        Expr::ArrayGet { arr, idx, .. } => {
            rewrite_ssa_reads_expr(arr, f);
            rewrite_ssa_reads_expr(idx, f);
        }
        Expr::ArrayLen(a)
        | Expr::FieldGet { obj: a, .. }
        | Expr::UnaryNeg { inner: a, .. }
        | Expr::BitNot { inner: a, .. }
        | Expr::Cast { inner: a, .. }
        | Expr::InstanceOf { inner: a, .. }
        | Expr::NewArray { len: a, .. } => rewrite_ssa_reads_expr(a, f),
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver.as_mut() {
                rewrite_ssa_reads_expr(r, f);
            }
            for a in args {
                rewrite_ssa_reads_expr(a, f);
            }
        }
        Expr::NewObj { args, .. }
        | Expr::NewArrayInit { elems: args, .. }
        | Expr::StringConcat { parts: args } => {
            for a in args {
                rewrite_ssa_reads_expr(a, f);
            }
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            rewrite_ssa_reads_expr(lhs, f);
            rewrite_ssa_reads_expr(rhs, f);
        }
        Expr::Ternary {
            cond, t_val, f_val, ..
        } => {
            rewrite_ssa_reads_cond(cond, f);
            rewrite_ssa_reads_expr(t_val, f);
            rewrite_ssa_reads_expr(f_val, f);
        }
    }
}

fn rewrite_ssa_reads_cond<F: Fn(usize, &JavaType) -> Option<Expr>>(c: &mut CondExpr, f: &F) {
    match c {
        CondExpr::Cmp { lhs, rhs, .. } => {
            rewrite_ssa_reads_expr(lhs, f);
            rewrite_ssa_reads_expr(rhs, f);
        }
        CondExpr::Not(inner) => rewrite_ssa_reads_cond(inner, f),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            rewrite_ssa_reads_cond(a, f);
            rewrite_ssa_reads_cond(b, f);
        }
    }
}

fn rewrite_ssa_reads_op<F: Fn(usize, &JavaType) -> Option<Expr>>(op: &mut BlockOp, f: &F) {
    match op {
        BlockOp::Nop => {}
        BlockOp::AssignReg { rhs, .. } | BlockOp::AssignSsa { rhs, .. } => {
            rewrite_ssa_reads_expr(rhs, f);
        }
        BlockOp::ArrayPut { arr, idx, val, .. } => {
            rewrite_ssa_reads_expr(arr, f);
            rewrite_ssa_reads_expr(idx, f);
            rewrite_ssa_reads_expr(val, f);
        }
        BlockOp::FillArrayData { arr, .. } => rewrite_ssa_reads_expr(arr, f),
        BlockOp::FieldPut { obj, val, .. } => {
            rewrite_ssa_reads_expr(obj, f);
            rewrite_ssa_reads_expr(val, f);
        }
        BlockOp::StaticPut { val, .. } => rewrite_ssa_reads_expr(val, f),
        BlockOp::Eval(e) | BlockOp::MonitorEnter(e) | BlockOp::MonitorExit(e) => {
            rewrite_ssa_reads_expr(e, f);
        }
    }
}

fn rewrite_ssa_reads_term<F: Fn(usize, &JavaType) -> Option<Expr>>(term: &mut BlockTerm, f: &F) {
    match term {
        BlockTerm::Cond { cond, .. } => rewrite_ssa_reads_cond(cond, f),
        BlockTerm::Switch { scrutinee, .. } => rewrite_ssa_reads_expr(scrutinee, f),
        BlockTerm::Return(Some(e)) | BlockTerm::Throw(e) => rewrite_ssa_reads_expr(e, f),
        _ => {}
    }
}

fn infer_expr_type(e: &Expr, fallback: &JavaType) -> JavaType {
    match e {
        Expr::StrLit(_) | Expr::StringConcat { .. } => {
            JavaType::Class("java/lang/String".to_owned())
        }
        Expr::ClassLit(_) => JavaType::Class("java/lang/Class".to_owned()),
        Expr::AllocUninit { internal } | Expr::NewObj { internal, .. } => {
            JavaType::Class(internal.clone())
        }
        Expr::NewArray { ty, .. } | Expr::NewArrayInit { ty, .. } => ty.clone(),
        Expr::ArrayGet { ty, .. }
        | Expr::FieldGet { ty, .. }
        | Expr::StaticGet { ty, .. }
        | Expr::Call { ret_ty: ty, .. }
        | Expr::UnaryNeg { ty, .. }
        | Expr::BitNot { ty, .. }
        | Expr::Bin { ty, .. } => {
            if *ty != JavaType::Unknown {
                ty.clone()
            } else {
                fallback.clone()
            }
        }
        Expr::Cast { target, .. } => target.clone(),
        Expr::InstanceOf { .. } => JavaType::Boolean,
        Expr::ArrayLen(_) | Expr::Cmp { .. } => JavaType::Int,
        Expr::RegRead { ty, .. } | Expr::SsaRead { ty, .. } | Expr::IntLit { ty, .. } => {
            if *fallback != JavaType::Unknown {
                fallback.clone()
            } else {
                ty.clone()
            }
        }
        _ => fallback.clone(),
    }
}

fn fold_block_idioms(ops: &mut [BlockOp], term: &mut BlockTerm, live_out_ssas: &BTreeSet<usize>) {
    // 1. Fold Ssa copy aliases inside `AllocUninit` -> `invoke-direct <init>`.
    let mut alias_origin: BTreeMap<usize, usize> = BTreeMap::new();
    let mut alias_op_info: BTreeMap<usize, (usize, u16, usize)> = BTreeMap::new();
    for (idx, op) in ops.iter().enumerate() {
        if let BlockOp::AssignSsa {
            ssa_id,
            reg,
            rhs: Expr::SsaRead { id, .. },
            ..
        } = op
        {
            let root = alias_origin.get(id).copied().unwrap_or(*id);
            alias_origin.insert(*ssa_id, root);
            alias_op_info.insert(*ssa_id, (idx, *reg, *id));
        }
    }
    let root_ssa = |id: usize, map: &BTreeMap<usize, usize>| map.get(&id).copied().unwrap_or(id);

    let mut alloc_idx: BTreeMap<usize, (usize, String, u16)> = BTreeMap::new();
    let mut i = 0usize;
    while i < ops.len() {
        let matched = match &ops[i] {
            BlockOp::AssignSsa {
                ssa_id,
                reg,
                rhs: Expr::AllocUninit { internal },
                ..
            } => {
                alloc_idx.insert(*ssa_id, (i, internal.clone(), *reg));
                None
            }
            BlockOp::Eval(Expr::Call {
                kind: CallKind::Direct,
                owner_internal,
                name,
                param_descs,
                receiver: Some(recv_box),
                args,
                ..
            }) if name == "<init>" => {
                if let Expr::SsaRead { id: recv_id, .. } = recv_box.as_ref() {
                    let origin_id = root_ssa(*recv_id, &alias_origin);
                    if let Some((ai, internal, alloc_reg)) = alloc_idx.get(&origin_id).cloned()
                        && owner_internal == &internal
                    {
                        Some((
                            ai,
                            internal,
                            alloc_reg,
                            origin_id,
                            *recv_id,
                            param_descs.clone(),
                            args.clone(),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some((ai, internal, alloc_reg, origin_id, recv_id, param_descs, args)) = matched {
            // Collect alias chain indices between `ai` and `i` if recv_id != origin_id.
            let mut chain_indices = Vec::new();
            let mut chain_ssas = BTreeSet::new();
            let mut cur = recv_id;
            let mut chain_ok = true;
            while cur != origin_id {
                if let Some(&(apos, _, prev)) = alias_op_info.get(&cur)
                    && apos > ai
                    && apos < i
                    && chain_ssas.insert(cur)
                {
                    chain_indices.push(apos);
                    cur = prev;
                } else {
                    chain_ok = false;
                    break;
                }
            }
            // Ensure no non-chain intervening reads of origin_id or alias ssas exist in (ai..i).
            if chain_ok {
                let chain_set: BTreeSet<usize> = chain_indices.iter().copied().collect();
                for (k, op) in ops.iter().enumerate().take(i).skip(ai + 1) {
                    if chain_set.contains(&k) {
                        continue;
                    }
                    let mut counts = BTreeMap::new();
                    count_ssa_uses_op(op, &mut counts);
                    if counts.contains_key(&origin_id)
                        || chain_ssas.iter().any(|s| counts.contains_key(s))
                    {
                        chain_ok = false;
                        break;
                    }
                }
            }
            // Also check args of <init> itself don't alias origin_id before init.
            if chain_ok {
                let mut arg_counts = BTreeMap::new();
                for a in &args {
                    count_ssa_uses_expr(a, &mut arg_counts);
                }
                if arg_counts.contains_key(&origin_id)
                    || chain_ssas.iter().any(|s| arg_counts.contains_key(s))
                {
                    chain_ok = false;
                }
            }
            if chain_ok {
                let (keep_ssa, keep_reg) =
                    if recv_id == origin_id || live_out_ssas.contains(&origin_id) {
                        (origin_id, alloc_reg)
                    } else if let Some(&(_, r_reg, _)) = alias_op_info.get(&recv_id) {
                        (recv_id, r_reg)
                    } else {
                        (origin_id, alloc_reg)
                    };
                // If an unselected chain/origin SSA is live_out, skip clearing to stay conservative.
                let dropped_live = (keep_ssa != origin_id && live_out_ssas.contains(&origin_id))
                    || chain_ssas
                        .iter()
                        .any(|&s| s != keep_ssa && live_out_ssas.contains(&s));
                if !dropped_live {
                    alloc_idx.remove(&origin_id);
                    let new_obj = Expr::NewObj {
                        internal,
                        param_descs,
                        args,
                    };
                    let ty = infer_expr_type(&new_obj, &JavaType::Unknown);
                    ops[ai] = BlockOp::Nop;
                    for apos in chain_indices {
                        ops[apos] = BlockOp::Nop;
                    }
                    ops[i] = BlockOp::AssignSsa {
                        ssa_id: keep_ssa,
                        reg: keep_reg,
                        rhs: new_obj,
                        def_ty: ty,
                    };
                    let mut rewrite_from: BTreeSet<usize> = chain_ssas;
                    rewrite_from.insert(origin_id);
                    rewrite_from.remove(&keep_ssa);
                    if !rewrite_from.is_empty() {
                        let repl_ssa = |sid: usize, ty: &JavaType| -> Option<Expr> {
                            if rewrite_from.contains(&sid) {
                                Some(Expr::SsaRead {
                                    id: keep_ssa,
                                    ty: ty.clone(),
                                })
                            } else {
                                None
                            }
                        };
                        for op in ops.iter_mut().skip(i + 1) {
                            rewrite_ssa_reads_op(op, &repl_ssa);
                        }
                        rewrite_ssa_reads_term(term, &repl_ssa);
                    }
                }
            }
        }
        i += 1;
    }

    // 2. Fold NewArray + FillArrayData -> NewArrayInit.
    let mut new_arr_pos: BTreeMap<usize, usize> = BTreeMap::new();
    for i in 0..ops.len() {
        if let BlockOp::AssignSsa {
            ssa_id,
            rhs: Expr::NewArray { .. },
            ..
        } = &ops[i]
        {
            new_arr_pos.insert(*ssa_id, i);
        } else if let BlockOp::FillArrayData { arr, elems, .. } = &ops[i]
            && let Expr::SsaRead { id, .. } = arr
            && let Some(&ai) = new_arr_pos.get(id)
            && let BlockOp::AssignSsa {
                ssa_id,
                reg,
                rhs: Expr::NewArray { elem_ty, ty, .. },
                ..
            } = &ops[ai]
        {
            let elem_ty_c = elem_ty.clone();
            let ty_c = ty.clone();
            let ssa_c = *ssa_id;
            let reg_c = *reg;
            let lit_elems: Vec<Expr> = elems
                .iter()
                .map(|&v| Expr::IntLit {
                    val: v as i64,
                    ty: elem_ty_c.clone(),
                })
                .collect();
            ops[ai] = BlockOp::AssignSsa {
                ssa_id: ssa_c,
                reg: reg_c,
                rhs: Expr::NewArrayInit {
                    elem_ty: elem_ty_c,
                    elems: lit_elems,
                    ty: ty_c.clone(),
                },
                def_ty: ty_c,
            };
            ops[i] = BlockOp::Nop;
        }
    }

    // 3. Fold StringBuilder chain: new StringBuilder([s]) -> append(a) ... -> toString()
    #[derive(Clone)]
    struct SbChain {
        parts: Vec<Expr>,
        op_indices: Vec<usize>,
        cur_ssa: usize,
        root_ssa: usize,
    }
    let mut sb_chains: BTreeMap<usize, SbChain> = BTreeMap::new();
    let mut sb_by_root: BTreeMap<usize, usize> = BTreeMap::new();

    for i in 0..ops.len() {
        match &ops[i] {
            BlockOp::AssignSsa {
                ssa_id,
                rhs: Expr::NewObj { internal, args, .. },
                ..
            } if internal == "java/lang/StringBuilder" && args.len() <= 1 => {
                let mut parts = Vec::new();
                if let Some(arg0) = args.first() {
                    parts.push(arg0.clone());
                }
                sb_chains.insert(
                    *ssa_id,
                    SbChain {
                        parts,
                        op_indices: vec![i],
                        cur_ssa: *ssa_id,
                        root_ssa: *ssa_id,
                    },
                );
                sb_by_root.insert(*ssa_id, *ssa_id);
            }
            BlockOp::AssignSsa {
                ssa_id,
                reg,
                rhs:
                    Expr::Call {
                        owner_internal,
                        name,
                        receiver: Some(recv),
                        args,
                        ..
                    },
                ..
            } if owner_internal == "java/lang/StringBuilder"
                && name == "append"
                && args.len() == 1 =>
            {
                if let Expr::SsaRead { id: r_id, .. } = recv.as_ref()
                    && let Some(mut ch) = sb_chains.remove(r_id)
                {
                    ch.parts.push(args[0].clone());
                    ch.op_indices.push(i);
                    ch.cur_ssa = *ssa_id;
                    sb_by_root.insert(ch.root_ssa, *ssa_id);
                    let root_id = ch.root_ssa;
                    sb_chains.insert(*ssa_id, ch);
                    // Wait: ensure later `.toString()` works even if receiver still refers to root_ssa!
                    let _ = (reg, root_id);
                }
            }
            BlockOp::Eval(Expr::Call {
                owner_internal,
                name,
                receiver: Some(recv),
                args,
                ..
            }) if owner_internal == "java/lang/StringBuilder"
                && name == "append"
                && args.len() == 1 =>
            {
                if let Expr::SsaRead { id: r_id, .. } = recv.as_ref()
                    && let Some(ch) = sb_chains.get_mut(r_id)
                {
                    ch.parts.push(args[0].clone());
                    ch.op_indices.push(i);
                }
            }
            BlockOp::AssignSsa {
                ssa_id,
                reg,
                rhs:
                    Expr::Call {
                        owner_internal,
                        name,
                        receiver: Some(recv),
                        args,
                        ..
                    },
                ..
            } if owner_internal == "java/lang/StringBuilder"
                && name == "toString"
                && args.is_empty() =>
            {
                if let Expr::SsaRead { id: r_id, .. } = recv.as_ref()
                    && let Some(ch) = sb_chains
                        .remove(r_id)
                        .or_else(|| sb_by_root.get(r_id).and_then(|k| sb_chains.remove(k)))
                {
                    let mut counts = BTreeMap::new();
                    for op in ops.iter().skip(i + 1) {
                        count_ssa_uses_op(op, &mut counts);
                    }
                    count_ssa_uses_term(term, &mut counts);
                    let leaked = ch
                        .op_indices
                        .iter()
                        .filter_map(|&oi| match &ops[oi] {
                            BlockOp::AssignSsa { ssa_id, .. } => Some(*ssa_id),
                            _ => None,
                        })
                        .any(|sid| live_out_ssas.contains(&sid) || counts.contains_key(&sid));
                    if !leaked && !ch.parts.is_empty() {
                        let str_ty = JavaType::Class("java/lang/String".to_owned());
                        let ssa_c = *ssa_id;
                        let reg_c = *reg;
                        for oi in ch.op_indices {
                            ops[oi] = BlockOp::Nop;
                        }
                        ops[i] = BlockOp::AssignSsa {
                            ssa_id: ssa_c,
                            reg: reg_c,
                            rhs: Expr::StringConcat { parts: ch.parts },
                            def_ty: str_ty.clone(),
                        };
                    }
                }
            }
            _ => {}
        }
    }

    // 4. Fold `vC = cmp*(lhs, rhs);` + terminator `if (vC <rel> 0)` -> `if (lhs <rel> rhs)`.
    if let BlockTerm::Cond {
        cond:
            CondExpr::Cmp {
                op: cmp_op,
                lhs: Expr::SsaRead { id: cid, .. },
                rhs: Expr::IntLit { val: 0, .. },
            },
        ..
    } = term
        && !live_out_ssas.contains(cid)
    {
        let mut counts = BTreeMap::new();
        for op in ops.iter() {
            count_ssa_uses_op(op, &mut counts);
        }
        if !counts.contains_key(cid)
            && let Some(pos) = ops.iter().rposition(|o| {
                matches!(
                    o,
                    BlockOp::AssignSsa {
                        ssa_id,
                        rhs: Expr::Cmp { .. },
                        ..
                    } if ssa_id == cid
                )
            })
        {
            let between_eff = ops[pos + 1..].iter().any(op_has_side_effect);
            if !between_eff
                && let BlockOp::AssignSsa {
                    rhs:
                        Expr::Cmp {
                            lhs: cl, rhs: cr, ..
                        },
                    ..
                } = &ops[pos]
            {
                let cl_c = (**cl).clone();
                let cr_c = (**cr).clone();
                let cop = *cmp_op;
                ops[pos] = BlockOp::Nop;
                if let BlockTerm::Cond { cond, .. } = term {
                    *cond = CondExpr::Cmp {
                        op: cop,
                        lhs: cl_c,
                        rhs: cr_c,
                    };
                }
            }
        }
    }
}

fn count_ssa_uses_op(op: &BlockOp, counts: &mut BTreeMap<usize, usize>) {
    match op {
        BlockOp::Nop => {}
        BlockOp::AssignReg { rhs, .. } | BlockOp::AssignSsa { rhs, .. } => {
            count_ssa_uses_expr(rhs, counts);
        }
        BlockOp::ArrayPut { arr, idx, val, .. } => {
            count_ssa_uses_expr(arr, counts);
            count_ssa_uses_expr(idx, counts);
            count_ssa_uses_expr(val, counts);
        }
        BlockOp::FillArrayData { arr, .. } => count_ssa_uses_expr(arr, counts),
        BlockOp::FieldPut { obj, val, .. } => {
            count_ssa_uses_expr(obj, counts);
            count_ssa_uses_expr(val, counts);
        }
        BlockOp::StaticPut { val, .. } => count_ssa_uses_expr(val, counts),
        BlockOp::Eval(e) | BlockOp::MonitorEnter(e) | BlockOp::MonitorExit(e) => {
            count_ssa_uses_expr(e, counts);
        }
    }
}

fn count_ssa_uses_term(term: &BlockTerm, counts: &mut BTreeMap<usize, usize>) {
    match term {
        BlockTerm::Cond { cond, .. } => count_ssa_uses_cond(cond, counts),
        BlockTerm::Switch { scrutinee, .. } => count_ssa_uses_expr(scrutinee, counts),
        BlockTerm::Return(Some(e)) | BlockTerm::Throw(e) => count_ssa_uses_expr(e, counts),
        _ => {}
    }
}

fn substitute_ssa_in_op(op: &mut BlockOp, id: usize, repl: &Expr) -> bool {
    match op {
        BlockOp::Nop => false,
        BlockOp::AssignReg { rhs, .. } | BlockOp::AssignSsa { rhs, .. } => {
            substitute_ssa_in_expr(rhs, id, repl)
        }
        BlockOp::ArrayPut { arr, idx, val, .. } => {
            substitute_ssa_in_expr(arr, id, repl)
                || substitute_ssa_in_expr(idx, id, repl)
                || substitute_ssa_in_expr(val, id, repl)
        }
        BlockOp::FillArrayData { arr, .. } => substitute_ssa_in_expr(arr, id, repl),
        BlockOp::FieldPut { obj, val, .. } => {
            substitute_ssa_in_expr(obj, id, repl) || substitute_ssa_in_expr(val, id, repl)
        }
        BlockOp::StaticPut { val, .. } => substitute_ssa_in_expr(val, id, repl),
        BlockOp::Eval(e) | BlockOp::MonitorEnter(e) | BlockOp::MonitorExit(e) => {
            substitute_ssa_in_expr(e, id, repl)
        }
    }
}

fn substitute_ssa_in_term(term: &mut BlockTerm, id: usize, repl: &Expr) -> bool {
    match term {
        BlockTerm::Cond { cond, .. } => substitute_ssa_in_cond(cond, id, repl),
        BlockTerm::Switch { scrutinee, .. } => substitute_ssa_in_expr(scrutinee, id, repl),
        BlockTerm::Return(Some(e)) | BlockTerm::Throw(e) => substitute_ssa_in_expr(e, id, repl),
        _ => false,
    }
}

fn inline_single_use_ssas(
    ops: &mut [BlockOp],
    term: &mut BlockTerm,
    live_out_ssas: &BTreeSet<usize>,
) {
    for _pass in 0..8 {
        let mut counts = BTreeMap::new();
        for op in ops.iter() {
            count_ssa_uses_op(op, &mut counts);
        }
        count_ssa_uses_term(term, &mut counts);

        let mut inlined_any = false;
        for i in (0..ops.len()).rev() {
            let (ssa_id, eff) = match &ops[i] {
                BlockOp::AssignSsa { ssa_id, rhs, .. } => (*ssa_id, expr_effect(rhs)),
                _ => continue,
            };
            if live_out_ssas.contains(&ssa_id) {
                continue;
            }
            // Do not inline unused effectful statements (e.g. standalone call whose return was unused).
            let use_cnt = counts.get(&ssa_id).copied().unwrap_or(0);
            if use_cnt == 0 {
                if eff == EffectKind::Pure {
                    ops[i] = BlockOp::Nop;
                    inlined_any = true;
                }
                continue;
            }
            // Never inline CaughtException (`e` in catch) or AllocUninit.
            if matches!(
                &ops[i],
                BlockOp::AssignSsa {
                    rhs: Expr::CaughtException { .. } | Expr::AllocUninit { .. },
                    ..
                }
            ) {
                continue;
            }
            let is_trivial_literal = match &ops[i] {
                BlockOp::AssignSsa {
                    rhs: Expr::IntLit { .. },
                    ..
                } => true,
                BlockOp::AssignSsa {
                    rhs: Expr::StrLit(s),
                    ..
                } => s.len() <= 32,
                _ => false,
            };
            if use_cnt != 1 && !(is_trivial_literal && use_cnt > 1) {
                continue;
            }
            if is_trivial_literal && use_cnt > 1 {
                let repl = match std::mem::replace(&mut ops[i], BlockOp::Nop) {
                    BlockOp::AssignSsa { rhs, .. } => rhs,
                    _ => unreachable!(),
                };
                let repl_fn = |sid: usize, _ty: &JavaType| -> Option<Expr> {
                    if sid == ssa_id {
                        Some(repl.clone())
                    } else {
                        None
                    }
                };
                for op in ops.iter_mut().skip(i + 1) {
                    rewrite_ssa_reads_op(op, &repl_fn);
                }
                rewrite_ssa_reads_term(term, &repl_fn);
                inlined_any = true;
                continue;
            }
            // Locate unique use index (either in `ops[j]` with j > i, or in `term`).
            let mut target_op_idx: Option<usize> = None;
            let mut in_term = false;
            for (j, op) in ops.iter().enumerate().skip(i + 1) {
                let mut tmp = BTreeMap::new();
                count_ssa_uses_op(op, &mut tmp);
                if tmp.contains_key(&ssa_id) {
                    target_op_idx = Some(j);
                    break;
                }
            }
            if target_op_idx.is_none() {
                let mut tmp = BTreeMap::new();
                count_ssa_uses_term(term, &mut tmp);
                if tmp.contains_key(&ssa_id) {
                    in_term = true;
                }
            }
            if target_op_idx.is_none() && !in_term {
                continue;
            }

            let end_k = target_op_idx.unwrap_or(ops.len());
            // Check safety across ops[i+1 .. end_k].
            let mut rhs_reads = BTreeSet::new();
            if let BlockOp::AssignSsa { rhs, .. } = &ops[i] {
                collect_reg_reads(rhs, &mut rhs_reads);
            }
            let intervening_side_effect = ops[i + 1..end_k].iter().any(op_has_side_effect);
            if eff != EffectKind::Pure && intervening_side_effect {
                continue;
            }
            let reg_clobbered = ops[i + 1..end_k]
                .iter()
                .any(|op| matches!(op, BlockOp::AssignSsa { reg, .. } if rhs_reads.contains(reg)));
            if reg_clobbered {
                continue;
            }
            // Avoid reordering two effectful expressions inside the same consumer statement.
            if eff == EffectKind::HasEffects
                && let Some(ti) = target_op_idx
                && op_has_side_effect(&ops[ti])
            {
                // Still safe if the consumer is a single-arg call/field-put/static-put/assign cleanly!
                // Wait: only skip if consumer ALREADY has a nested HasEffects expr on a sibling argument.
                let mut existing_counts = BTreeMap::new();
                count_ssa_uses_op(&ops[ti], &mut existing_counts);
                let consumer_has_eff = match &ops[ti] {
                    BlockOp::AssignSsa { rhs, .. } => expr_effect(rhs) == EffectKind::HasEffects,
                    BlockOp::Eval(e) => expr_effect(e) == EffectKind::HasEffects,
                    _ => false,
                };
                if consumer_has_eff && ti > i + 1 {
                    continue;
                }
            }

            let repl = match std::mem::replace(&mut ops[i], BlockOp::Nop) {
                BlockOp::AssignSsa { rhs, .. } => rhs,
                _ => unreachable!(),
            };
            let ok = if let Some(ti) = target_op_idx {
                substitute_ssa_in_op(&mut ops[ti], ssa_id, &repl)
            } else {
                substitute_ssa_in_term(term, ssa_id, &repl)
            };
            if !ok {
                ops[i] = BlockOp::AssignSsa {
                    ssa_id,
                    reg: 0,
                    def_ty: infer_expr_type(&repl, &JavaType::Unknown),
                    rhs: repl,
                };
            } else {
                inlined_any = true;
            }
        }
        if !inlined_any {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Variable Web Splitting, Parameter & Type Inference
// ---------------------------------------------------------------------------

struct MethodVarInfo {
    param_regs: BTreeMap<u16, (String, JavaType)>,
    local_webs: Vec<(String, JavaType)>,
    /// `(block_id, op_index)` -> `local_webs` index (usize::MAX means param/this).
    def_to_var: BTreeMap<(usize, usize), VarBinding>,
    /// `block_id -> op_index -> read reg -> VarBinding`
    block_read_vars: BTreeMap<(usize, usize, u16), VarBinding>,
    term_read_vars: BTreeMap<(usize, u16), VarBinding>,
    /// Webs that are accessed in multiple blocks (must be hoisted at top of method body).
    hoisted_webs: BTreeSet<usize>,
}

#[derive(Debug, Clone)]
enum VarBinding {
    This,
    Param(String, JavaType),
    Local(usize, String, JavaType),
}

impl VarBinding {
    fn name(&self) -> &str {
        match self {
            Self::This => "this",
            Self::Param(n, _) | Self::Local(_, n, _) => n,
        }
    }

    fn ty(&self) -> &JavaType {
        match self {
            Self::This => &JavaType::Unknown,
            Self::Param(_, t) | Self::Local(_, _, t) => t,
        }
    }
}

fn collect_reg_read_types_op(op: &BlockOp, out: &mut BTreeMap<u16, JavaType>) {
    match op {
        BlockOp::Nop => {}
        BlockOp::AssignReg { rhs, .. } | BlockOp::AssignSsa { rhs, .. } => {
            collect_reg_read_types_expr(rhs, out);
        }
        BlockOp::ArrayPut { arr, idx, val, .. } => {
            collect_reg_read_types_expr(arr, out);
            collect_reg_read_types_expr(idx, out);
            collect_reg_read_types_expr(val, out);
        }
        BlockOp::FillArrayData { arr, .. } => collect_reg_read_types_expr(arr, out),
        BlockOp::FieldPut { obj, val, .. } => {
            collect_reg_read_types_expr(obj, out);
            collect_reg_read_types_expr(val, out);
        }
        BlockOp::StaticPut { val, .. } => collect_reg_read_types_expr(val, out),
        BlockOp::Eval(e) | BlockOp::MonitorEnter(e) | BlockOp::MonitorExit(e) => {
            collect_reg_read_types_expr(e, out);
        }
    }
}

fn collect_reg_read_types_expr(e: &Expr, out: &mut BTreeMap<u16, JavaType>) {
    match e {
        Expr::RegRead { reg, ty } => {
            if *ty != JavaType::Unknown {
                out.entry(*reg)
                    .and_modify(|cur| *cur = JavaType::join(cur, ty))
                    .or_insert_with(|| ty.clone());
            }
        }
        Expr::ArrayGet { arr, idx, .. } => {
            collect_reg_read_types_expr(arr, out);
            collect_reg_read_types_expr(idx, out);
        }
        Expr::ArrayLen(a)
        | Expr::FieldGet { obj: a, .. }
        | Expr::UnaryNeg { inner: a, .. }
        | Expr::BitNot { inner: a, .. }
        | Expr::Cast { inner: a, .. }
        | Expr::InstanceOf { inner: a, .. }
        | Expr::NewArray { len: a, .. } => collect_reg_read_types_expr(a, out),
        Expr::Call { receiver, args, .. } => {
            if let Some(r) = receiver.as_ref() {
                collect_reg_read_types_expr(r, out);
            }
            for a in args {
                collect_reg_read_types_expr(a, out);
            }
        }
        Expr::NewObj { args, .. }
        | Expr::NewArrayInit { elems: args, .. }
        | Expr::StringConcat { parts: args } => {
            for a in args {
                collect_reg_read_types_expr(a, out);
            }
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            collect_reg_read_types_expr(lhs, out);
            collect_reg_read_types_expr(rhs, out);
        }
        Expr::Ternary {
            cond, t_val, f_val, ..
        } => {
            collect_reg_read_types_cond(cond, out);
            collect_reg_read_types_expr(t_val, out);
            collect_reg_read_types_expr(f_val, out);
        }
        _ => {}
    }
}

fn collect_reg_read_types_cond(c: &CondExpr, out: &mut BTreeMap<u16, JavaType>) {
    match c {
        CondExpr::Cmp { lhs, rhs, .. } => {
            collect_reg_read_types_expr(lhs, out);
            collect_reg_read_types_expr(rhs, out);
        }
        CondExpr::Not(inner) => collect_reg_read_types_cond(inner, out),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            collect_reg_read_types_cond(a, out);
            collect_reg_read_types_cond(b, out);
        }
    }
}

fn suggest_var_name(
    ty: &JavaType,
    idx: usize,
    used: &mut BTreeSet<String>,
    dbg: Option<&str>,
    producer_hint: Option<&str>,
    semantic: bool,
) -> String {
    if let Some(d) = dbg
        && !d.is_empty()
    {
        let clean = sanitize_java_ident(d);
        if used.insert(clean.clone()) {
            return clean;
        }
    }
    if semantic {
        let ty_hint = match ty {
            JavaType::Boolean => "boolean",
            JavaType::Byte => "byte",
            JavaType::Short => "short",
            JavaType::Char => "char",
            JavaType::Int | JavaType::Unknown => "int",
            JavaType::Long => "long",
            JavaType::Float => "float",
            JavaType::Double => "double",
            JavaType::Array(_) => "Object[]",
            JavaType::Class(c) => c.as_str(),
            JavaType::Null | JavaType::Void => "Object",
        };
        let role = if matches!(ty, JavaType::Class(c) if c.ends_with("Throwable") || c.ends_with("Exception"))
        {
            VarRole::CaughtEx
        } else {
            VarRole::Local
        };
        return dev_polish::suggest_identifier(
            ty_hint,
            producer_hint,
            None,
            role,
            idx,
            DocStyle::Javadoc,
            used,
        );
    }
    let prefix = match ty {
        JavaType::Boolean => "flag",
        JavaType::Byte => "b",
        JavaType::Short => "s",
        JavaType::Char => "ch",
        JavaType::Int | JavaType::Unknown => "i",
        JavaType::Long => "l",
        JavaType::Float => "f",
        JavaType::Double => "d",
        JavaType::Array(_) => "arr",
        JavaType::Class(c) => {
            if c == "java/lang/String" {
                "str"
            } else if c.ends_with("Throwable") || c.ends_with("Exception") {
                "ex"
            } else {
                "obj"
            }
        }
        JavaType::Null | JavaType::Void => "v",
    };
    let mut candidate = if idx == 0 {
        prefix.to_owned()
    } else {
        format!("{prefix}{idx}")
    };
    let mut n = idx.max(1);
    while !used.insert(candidate.clone()) {
        candidate = format!("{prefix}{n}");
        n += 1;
    }
    candidate
}

fn extract_rhs_producer_hint(rhs: &Expr) -> Option<String> {
    match rhs {
        Expr::Call { name, .. } if name != "<init>" => Some(name.clone()),
        Expr::FieldGet { name, .. } | Expr::StaticGet { name, .. } => Some(name.clone()),
        Expr::NewObj { internal, .. } => {
            Some(internal.rsplit('/').next().unwrap_or(internal).to_owned())
        }
        _ => None,
    }
}

fn analyze_method_variables(
    blocks: &[BasicBlock],
    item: &DexCodeItem,
    method: &DexDefinedMethod,
    param_descs: &[String],
    param_dbg: &[Option<String>],
    local_dbg: &BTreeMap<u16, String>,
    canonical_params: Option<&[String]>,
    semantic: bool,
) -> MethodVarInfo {
    let is_static = (method.access_flags & 0x0008) != 0;
    let first_param_reg = item.registers_size.saturating_sub(item.ins_size);
    let mut used_names = BTreeSet::new();
    used_names.insert("this".to_owned());

    let mut param_regs: BTreeMap<u16, (String, JavaType)> = BTreeMap::new();
    let mut slot = first_param_reg;
    if !is_static && slot < item.registers_size {
        param_regs.insert(
            slot,
            (
                "this".to_owned(),
                JavaType::Class(
                    method
                        .method
                        .class_descriptor
                        .value
                        .trim_start_matches('L')
                        .trim_end_matches(';')
                        .to_owned(),
                ),
            ),
        );
        slot += 1;
    }

    for (pi, desc) in param_descs.iter().enumerate() {
        if slot >= item.registers_size {
            break;
        }
        let ty = JavaType::from_descriptor(desc);
        let wide = ty.is_wide();
        let dbg = param_dbg
            .get(pi)
            .and_then(|o| o.as_deref())
            .or_else(|| canonical_params.and_then(|c| c.get(pi).map(String::as_str)));
        let name = suggest_var_name(&ty, pi + 1, &mut used_names, dbg, None, semantic);
        param_regs.insert(slot, (name, ty));
        slot += if wide { 2 } else { 1 };
    }

    // Standard forward reaching-definitions dataflow over `(block_id, op_id)` definitions.
    // Encode initial parameter entries with sentinel `(usize::MAX, reg as usize)`.
    type DefLoc = (usize, usize);
    let n = blocks.len();
    let mut reach_in: Vec<BTreeMap<u16, BTreeSet<DefLoc>>> = vec![BTreeMap::new(); n];
    let mut reach_out: Vec<BTreeMap<u16, BTreeSet<DefLoc>>> = vec![BTreeMap::new(); n];

    if n > 0 {
        for &preg in param_regs.keys() {
            reach_in[0]
                .entry(preg)
                .or_default()
                .insert((usize::MAX, usize::from(preg)));
        }
    }

    for _ in 0..64 {
        let mut changed = false;
        for bi in 0..n {
            if bi > 0 {
                let merged = BTreeMap::<u16, BTreeSet<DefLoc>>::new();
                let _ = merged;
            }
            let mut cur = reach_in[bi].clone();
            for (oi, op) in blocks[bi].ops.iter().enumerate() {
                if let BlockOp::AssignReg { reg, .. } = op {
                    let mut set = BTreeSet::new();
                    set.insert((bi, oi));
                    cur.insert(*reg, set);
                }
            }
            if cur != reach_out[bi] {
                reach_out[bi] = cur.clone();
                changed = true;
            }
            let mut succs = blocks[bi].succs();
            for &(_, hb) in &blocks[bi].catches {
                if !succs.contains(&hb) {
                    succs.push(hb);
                }
            }
            for sb in succs {
                for (r, defs) in &reach_out[bi] {
                    let entry = reach_in[sb].entry(*r).or_default();
                    let prev_len = entry.len();
                    entry.extend(defs.iter().copied());
                    if entry.len() != prev_len {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Union-Find over DefLocs that share a use, split by register number.
    let mut all_defs: Vec<(DefLoc, u16, JavaType)> = Vec::new();
    let mut def_nonzero_lit: Vec<bool> = Vec::new();
    let mut def_producer_hint: Vec<Option<String>> = Vec::new();
    for (&preg, (_, ty)) in &param_regs {
        all_defs.push(((usize::MAX, usize::from(preg)), preg, ty.clone()));
        def_nonzero_lit.push(false);
        def_producer_hint.push(None);
    }
    for (bi, blk) in blocks.iter().enumerate() {
        for (oi, op) in blk.ops.iter().enumerate() {
            if let BlockOp::AssignReg { reg, def_ty, rhs } = op {
                all_defs.push(((bi, oi), *reg, def_ty.clone()));
                def_nonzero_lit.push(matches!(rhs, Expr::IntLit { val, .. } if *val != 0));
                def_producer_hint.push(extract_rhs_producer_hint(rhs));
            }
        }
    }
    let def_to_idx: BTreeMap<DefLoc, usize> = all_defs
        .iter()
        .enumerate()
        .map(|(i, (loc, _, _))| (*loc, i))
        .collect();
    let mut parent: Vec<usize> = (0..all_defs.len()).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    let union = |p: &mut [usize], a: usize, b: usize| {
        let ra = find(p, a);
        let rb = find(p, b);
        if ra != rb {
            p[rb] = ra;
        }
    };

    let mut read_reaching: BTreeMap<(usize, usize, u16), usize> = BTreeMap::new();
    let mut term_reaching: BTreeMap<(usize, u16), usize> = BTreeMap::new();
    let mut use_type_constraints: Vec<(usize, JavaType)> = Vec::new();
    let mut move_edges: Vec<(usize, usize)> = Vec::new();

    for (bi, blk) in blocks.iter().enumerate() {
        let mut cur = reach_in[bi].clone();
        for (oi, op) in blk.ops.iter().enumerate() {
            let mut reads = BTreeSet::new();
            live_regs_used_op(op, &mut reads);
            let mut op_exp_tys = BTreeMap::new();
            collect_reg_read_types_op(op, &mut op_exp_tys);
            for r in reads {
                if let Some(defs) = cur.get(&r)
                    && let Some(&first_loc) = defs.iter().next()
                    && let Some(&first_idx) = def_to_idx.get(&first_loc)
                {
                    for loc in defs.iter().skip(1) {
                        if let Some(&idx2) = def_to_idx.get(loc) {
                            union(&mut parent, first_idx, idx2);
                        }
                    }
                    if let Some(ety) = op_exp_tys.get(&r)
                        && *ety != JavaType::Unknown
                    {
                        use_type_constraints.push((first_idx, ety.clone()));
                    }
                    if let BlockOp::AssignReg {
                        rhs: Expr::RegRead { reg: src_r, .. },
                        ..
                    } = op
                        && *src_r == r
                        && let Some(&dst_idx) = def_to_idx.get(&(bi, oi))
                    {
                        move_edges.push((first_idx, dst_idx));
                    }
                    read_reaching.insert((bi, oi, r), first_idx);
                }
            }
            if let BlockOp::AssignReg { reg, .. } = op {
                let mut s = BTreeSet::new();
                s.insert((bi, oi));
                cur.insert(*reg, s);
            }
        }
        let mut t_reads = BTreeSet::new();
        let mut term_exp_tys = BTreeMap::new();
        match &blk.term {
            BlockTerm::Cond { cond, .. } => {
                collect_reg_reads_cond(cond, &mut t_reads);
                collect_reg_read_types_cond(cond, &mut term_exp_tys);
            }
            BlockTerm::Switch { scrutinee, .. } => {
                collect_reg_reads(scrutinee, &mut t_reads);
                collect_reg_read_types_expr(scrutinee, &mut term_exp_tys);
            }
            BlockTerm::Return(Some(e)) | BlockTerm::Throw(e) => {
                collect_reg_reads(e, &mut t_reads);
                collect_reg_read_types_expr(e, &mut term_exp_tys);
            }
            _ => {}
        }
        for r in t_reads {
            if let Some(defs) = cur.get(&r)
                && let Some(&first_loc) = defs.iter().next()
                && let Some(&first_idx) = def_to_idx.get(&first_loc)
            {
                for loc in defs.iter().skip(1) {
                    if let Some(&idx2) = def_to_idx.get(loc) {
                        union(&mut parent, first_idx, idx2);
                    }
                }
                if let Some(ety) = term_exp_tys.get(&r)
                    && *ety != JavaType::Unknown
                {
                    use_type_constraints.push((first_idx, ety.clone()));
                }
                term_reaching.insert((bi, r), first_idx);
            }
        }
    }

    // Group each connected component into either a Param binding or a Local Web.
    let mut root_to_binding: BTreeMap<usize, VarBinding> = BTreeMap::new();
    let mut local_webs: Vec<(String, JavaType)> = Vec::new();
    let mut web_blocks: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut web_def_counts: BTreeMap<usize, usize> = BTreeMap::new();

    // Pre-pass: join types per UF root, incorporating use-site types for unknown/null defs.
    let mut root_types: BTreeMap<usize, JavaType> = BTreeMap::new();
    let mut root_use_types: BTreeMap<usize, JavaType> = BTreeMap::new();
    let mut root_nonzero_lit: BTreeMap<usize, bool> = BTreeMap::new();
    let mut root_producer: BTreeMap<usize, String> = BTreeMap::new();
    let mut root_param: BTreeMap<usize, u16> = BTreeMap::new();
    let mut root_reg: BTreeMap<usize, u16> = BTreeMap::new();
    for (idx, (loc, reg, ty)) in all_defs.iter().enumerate() {
        let root = find(&mut parent, idx);
        root_reg.entry(root).or_insert(*reg);
        if loc.0 == usize::MAX {
            root_param.entry(root).or_insert(*reg);
        }
        if def_nonzero_lit[idx] {
            root_nonzero_lit.insert(root, true);
        }
        if let Some(ref ph) = def_producer_hint[idx] {
            root_producer.entry(root).or_insert_with(|| ph.clone());
        }
        root_types
            .entry(root)
            .and_modify(|cur| *cur = JavaType::join(cur, ty))
            .or_insert_with(|| ty.clone());
    }
    for (def_idx, uty) in use_type_constraints {
        let root = find(&mut parent, def_idx);
        root_use_types
            .entry(root)
            .and_modify(|cur| *cur = JavaType::join(cur, &uty))
            .or_insert(uty);
    }
    for _ in 0..6 {
        let mut changed = false;
        for &(src_idx, dst_idx) in &move_edges {
            let sr = find(&mut parent, src_idx);
            let dr = find(&mut parent, dst_idx);
            if sr != dr {
                if let Some(d_ty) = root_use_types
                    .get(&dr)
                    .or_else(|| root_types.get(&dr))
                    .cloned()
                    && d_ty != JavaType::Unknown
                {
                    let prev = root_use_types.get(&sr).cloned();
                    let next = match prev {
                        Some(ref p) => JavaType::join(p, &d_ty),
                        None => d_ty,
                    };
                    if root_use_types.get(&sr) != Some(&next) {
                        root_use_types.insert(sr, next);
                        changed = true;
                    }
                }
                if root_nonzero_lit.get(&sr).copied().unwrap_or(false)
                    && root_nonzero_lit.insert(dr, true) != Some(true)
                {
                    changed = true;
                }
                if let Some(s_ty) = root_types
                    .get(&sr)
                    .filter(|t| **t != JavaType::Unknown)
                    .or_else(|| root_use_types.get(&sr))
                    .cloned()
                    && s_ty != JavaType::Unknown
                {
                    let prev = root_use_types.get(&dr).cloned();
                    let next = match prev {
                        Some(ref p) => JavaType::join(p, &s_ty),
                        None => s_ty,
                    };
                    if root_use_types.get(&dr) != Some(&next) {
                        root_use_types.insert(dr, next);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (root, cur_ty) in &mut root_types {
        if *cur_ty == JavaType::Unknown {
            if let Some(uty) = root_use_types.get(root)
                && *uty != JavaType::Unknown
            {
                *cur_ty = uty.clone();
            } else if root_nonzero_lit.get(root).copied().unwrap_or(false) {
                *cur_ty = JavaType::Int;
            }
        } else if *cur_ty == JavaType::Null
            && let Some(uty) = root_use_types.get(root)
            && uty.is_reference()
        {
            *cur_ty = uty.clone();
        }
    }

    // Sort roots deterministically to assign readable sequential variable names.
    let roots: Vec<usize> = root_types.keys().copied().collect();
    let mut local_counter = 1usize;
    for root in roots {
        if let Some(&preg) = root_param.get(&root) {
            if !is_static && preg == first_param_reg {
                root_to_binding.insert(root, VarBinding::This);
            } else if let Some((pname, pty)) = param_regs.get(&preg) {
                root_to_binding.insert(root, VarBinding::Param(pname.clone(), pty.clone()));
            }
        } else {
            let ty = root_types.get(&root).cloned().unwrap_or(JavaType::Int);
            let reg = root_reg.get(&root).copied().unwrap_or(0);
            let dbg = local_dbg.get(&reg).map(String::as_str);
            let prod = root_producer.get(&root).map(String::as_str);
            let name = suggest_var_name(&ty, local_counter, &mut used_names, dbg, prod, semantic);
            local_counter += 1;
            let web_id = local_webs.len();
            local_webs.push((name.clone(), ty.clone()));
            root_to_binding.insert(root, VarBinding::Local(web_id, name, ty));
        }
    }

    let mut def_to_var = BTreeMap::new();
    for (idx, (loc, _, _)) in all_defs.iter().enumerate() {
        if loc.0 == usize::MAX {
            continue;
        }
        let root = find(&mut parent, idx);
        if let Some(binding) = root_to_binding.get(&root) {
            if let VarBinding::Local(wid, _, _) = binding {
                web_blocks.entry(*wid).or_default().insert(loc.0);
                *web_def_counts.entry(*wid).or_insert(0) += 1;
            }
            def_to_var.insert(*loc, binding.clone());
        }
    }

    let mut block_read_vars = BTreeMap::new();
    for ((bi, oi, r), def_idx) in read_reaching {
        let root = find(&mut parent, def_idx);
        if let Some(binding) = root_to_binding.get(&root) {
            if let VarBinding::Local(wid, _, _) = binding {
                web_blocks.entry(*wid).or_default().insert(bi);
            }
            block_read_vars.insert((bi, oi, r), binding.clone());
        }
    }

    let mut term_read_vars = BTreeMap::new();
    for ((bi, r), def_idx) in term_reaching {
        let root = find(&mut parent, def_idx);
        if let Some(binding) = root_to_binding.get(&root) {
            if let VarBinding::Local(wid, _, _) = binding {
                web_blocks.entry(*wid).or_default().insert(bi);
            }
            term_read_vars.insert((bi, r), binding.clone());
        }
    }

    let mut hoisted_webs = BTreeSet::new();
    for wid in 0..local_webs.len() {
        let b_cnt = web_blocks.get(&wid).map_or(0, BTreeSet::len);
        let d_cnt = web_def_counts.get(&wid).copied().unwrap_or(0);
        if b_cnt > 1 || d_cnt > 1 {
            hoisted_webs.insert(wid);
        }
    }

    MethodVarInfo {
        param_regs,
        local_webs,
        def_to_var,
        block_read_vars,
        term_read_vars,
        hoisted_webs,
    }
}

// ---------------------------------------------------------------------------
// Java Expression & Statement Printer (Precedence + Context Types + R.*)
// ---------------------------------------------------------------------------

struct PrintCtx<'a> {
    imp: &'a mut ImportTable,
    vars: &'a MethodVarInfo,
    res_lookup: &'a ResourceNameIndex,
    current_internal: &'a str,
    local_var_names: BTreeSet<String>,
    declared_webs: BTreeSet<usize>,
    cur_block: usize,
    cur_op: usize,
    is_term: bool,
    resource_refs_resolved: usize,
    resolved_resource_names: BTreeSet<String>,
}

impl<'a> PrintCtx<'a> {
    fn resolve_reg_binding(&self, reg: u16) -> Option<&VarBinding> {
        if self.is_term {
            self.vars.term_read_vars.get(&(self.cur_block, reg))
        } else {
            self.vars
                .block_read_vars
                .get(&(self.cur_block, self.cur_op, reg))
        }
    }

    fn render_int_lit(&mut self, val: i64, expected: &JavaType) -> String {
        match expected {
            JavaType::Boolean => {
                if val == 0 {
                    "false".to_owned()
                } else {
                    "true".to_owned()
                }
            }
            JavaType::Class(_) | JavaType::Array(_) | JavaType::Null if val == 0 => {
                "null".to_owned()
            }
            JavaType::Float => {
                let f = f32::from_bits(val as u32);
                if f.is_nan() {
                    "Float.NaN".to_owned()
                } else if f.is_infinite() {
                    if f.is_sign_positive() {
                        "Float.POSITIVE_INFINITY".to_owned()
                    } else {
                        "Float.NEGATIVE_INFINITY".to_owned()
                    }
                } else {
                    let s = format!("{f}");
                    if s.contains('.') || s.contains('e') || s.contains('E') {
                        format!("{s}f")
                    } else {
                        format!("{s}.0f")
                    }
                }
            }
            JavaType::Double => {
                let d = f64::from_bits(val as u64);
                if d.is_nan() {
                    "Double.NaN".to_owned()
                } else if d.is_infinite() {
                    if d.is_sign_positive() {
                        "Double.POSITIVE_INFINITY".to_owned()
                    } else {
                        "Double.NEGATIVE_INFINITY".to_owned()
                    }
                } else {
                    let s = format!("{d}");
                    if s.contains('.') || s.contains('e') || s.contains('E') {
                        s
                    } else {
                        format!("{s}.0")
                    }
                }
            }
            JavaType::Long => format!("{val}L"),
            JavaType::Char if (0x20..=0x7e).contains(&val) => {
                let ch = (val as u8) as char;
                match ch {
                    '\'' => "'\\''".to_owned(),
                    '\\' => "'\\\\'".to_owned(),
                    _ => format!("'{ch}'"),
                }
            }
            _ => {
                if (0x7f00_0000..=0x7fff_ffff).contains(&val)
                    && let Some((rt, rn)) = self.res_lookup.lookup(val as u32)
                {
                    let rt_s = rt.to_owned();
                    let rn_s = rn.to_owned();
                    self.resource_refs_resolved += 1;
                    self.resolved_resource_names
                        .insert(format!("R.{rt_s}.{rn_s}"));
                    return self.imp.render_r_type_access(&rt_s, &rn_s);
                }
                if val.abs() >= 0x10000 && val >= i64::from(i32::MIN) && val <= i64::from(i32::MAX)
                {
                    format!("0x{:x}", val as u32 as i32)
                } else {
                    format!("{val}")
                }
            }
        }
    }

    fn render_expr(&mut self, e: &Expr, expected: &JavaType, min_prec: u8) -> String {
        let (txt, prec): (String, u8) = match e {
            Expr::RegRead { reg, .. } => {
                let name = self
                    .resolve_reg_binding(*reg)
                    .map(|b| b.name().to_owned())
                    .or_else(|| self.vars.param_regs.get(reg).map(|(n, _)| n.clone()))
                    .unwrap_or_else(|| format!("v{reg}"));
                (name, 16)
            }
            Expr::SsaRead { id, .. } => (format!("ssa_{id}"), 16),
            Expr::IntLit { val, ty } => {
                let eff_ty = if *expected != JavaType::Unknown {
                    expected
                } else {
                    ty
                };
                (self.render_int_lit(*val, eff_ty), 16)
            }
            Expr::StrLit(s) => (escape_java_string(s), 16),
            Expr::ClassLit(desc) => {
                let jt = JavaType::from_descriptor(desc);
                let name = self.imp.render_type(&jt);
                (format!("{name}.class"), 15)
            }
            Expr::ArrayGet { arr, idx, .. } => {
                let a = self.render_expr(arr, &JavaType::Unknown, 15);
                let i = self.render_expr(idx, &JavaType::Int, 0);
                (format!("{a}[{i}]"), 15)
            }
            Expr::ArrayLen(arr) => {
                let a = self.render_expr(arr, &JavaType::Unknown, 15);
                (format!("{a}.length"), 15)
            }
            Expr::FieldGet {
                obj,
                owner_internal,
                name,
                ..
            } => {
                let o = self.render_expr(obj, &JavaType::Class(owner_internal.clone()), 15);
                let fname = sanitize_java_ident(name);
                if o == "this"
                    && !self.local_var_names.contains(&fname)
                    && owner_internal == self.current_internal
                {
                    (fname, 16)
                } else {
                    (format!("{o}.{fname}"), 15)
                }
            }
            Expr::StaticGet {
                owner_internal,
                name,
                ..
            } => {
                let fname = sanitize_java_ident(name);
                if owner_internal == self.current_internal && !self.local_var_names.contains(&fname)
                {
                    (fname, 16)
                } else {
                    let cls_ref = self.imp.render_internal_class(owner_internal);
                    (format!("{cls_ref}.{fname}"), 15)
                }
            }
            Expr::Call {
                kind,
                owner_internal,
                name,
                param_descs,
                receiver,
                args,
                ..
            } => {
                let rendered_args = self.render_arg_list(args, param_descs);
                if name == "<init>" {
                    let recv_rendered = receiver.as_ref().map(|recv| {
                        self.render_expr(recv, &JavaType::Class(owner_internal.clone()), 15)
                    });
                    if recv_rendered.as_deref() == Some("this") || recv_rendered.is_none() {
                        let prefix = if owner_internal == self.current_internal {
                            "this"
                        } else {
                            "super"
                        };
                        (format!("{prefix}({rendered_args})"), 15)
                    } else {
                        let r = recv_rendered.unwrap_or_default();
                        let cname = self.imp.render_internal_class(owner_internal);
                        if is_simple_java_ident(&r) {
                            (format!("{r} = new {cname}({rendered_args})"), 1)
                        } else {
                            (format!("new {cname}({rendered_args})"), 14)
                        }
                    }
                } else {
                    let mname = sanitize_java_ident(name);
                    if *kind == CallKind::Static {
                        if owner_internal == self.current_internal {
                            (format!("{mname}({rendered_args})"), 15)
                        } else {
                            let cls_ref = self.imp.render_internal_class(owner_internal);
                            (format!("{cls_ref}.{mname}({rendered_args})"), 15)
                        }
                    } else if *kind == CallKind::Super {
                        (format!("super.{mname}({rendered_args})"), 15)
                    } else if let Some(recv) = receiver {
                        let r =
                            self.render_expr(recv, &JavaType::Class(owner_internal.clone()), 15);
                        if r == "this" && owner_internal == self.current_internal {
                            (format!("{mname}({rendered_args})"), 15)
                        } else {
                            (format!("{r}.{mname}({rendered_args})"), 15)
                        }
                    } else {
                        (format!("{mname}({rendered_args})"), 15)
                    }
                }
            }
            Expr::AllocUninit { internal } => {
                let cname = self.imp.render_internal_class(internal);
                (format!("null /* uninit {cname} */"), 14)
            }
            Expr::NewObj {
                internal,
                param_descs,
                args,
            } => {
                let cname = self.imp.render_internal_class(internal);
                let rendered_args = self.render_arg_list(args, param_descs);
                (format!("new {cname}({rendered_args})"), 14)
            }
            Expr::NewArray { elem_ty, len, .. } => {
                let tname = self.imp.render_local_decl_type(elem_ty);
                let l = self.render_expr(len, &JavaType::Int, 0);
                // Multi-dim brackets: `Foo[]` -> `new Foo[len][]`
                if let Some((base, extra)) = tname.split_once('[') {
                    (format!("new {base}[{l}][{extra}"), 14)
                } else {
                    (format!("new {tname}[{l}]"), 14)
                }
            }
            Expr::NewArrayInit { elem_ty, elems, .. } => {
                let ety = if *elem_ty == JavaType::Unknown {
                    expected.element_type()
                } else {
                    elem_ty.clone()
                };
                let tname = self.imp.render_local_decl_type(&ety);
                let mut rendered_elems = Vec::with_capacity(elems.len());
                for el in elems {
                    rendered_elems.push(self.render_expr(el, &ety, 0));
                }
                (
                    format!("new {tname}[]{{{}}}", rendered_elems.join(", ")),
                    14,
                )
            }
            Expr::StringConcat { parts } => {
                let mut chunks = Vec::new();
                let mut first_two_has_str = false;
                for (pi, p) in parts.iter().enumerate() {
                    let inferred = infer_expr_type(p, &JavaType::Unknown);
                    if pi < 2 && inferred.is_string() {
                        first_two_has_str = true;
                    }
                    chunks.push(self.render_expr(p, &inferred, 12));
                }
                if !first_two_has_str && chunks.len() >= 2 {
                    chunks.insert(0, "\"\"".to_owned());
                }
                (chunks.join(" + "), 11)
            }
            Expr::UnaryNeg { inner, ty } => {
                let s = self.render_expr(inner, ty, 14);
                (format!("-{s}"), 14)
            }
            Expr::BitNot { inner, ty } => {
                let s = self.render_expr(inner, ty, 14);
                (format!("~{s}"), 14)
            }
            Expr::Cast { target, inner } => {
                let tname = self.imp.render_local_decl_type(target);
                let inner_s = self.render_expr(inner, &JavaType::Unknown, 14);
                (format!("({tname}) {inner_s}"), 14)
            }
            Expr::InstanceOf { inner, target_ty } => {
                let inner_s = self.render_expr(inner, &JavaType::Unknown, 9);
                let tname = self.imp.render_local_decl_type(target_ty);
                (format!("{inner_s} instanceof {tname}"), 9)
            }
            Expr::Bin { op, lhs, rhs, ty } => {
                let p = op.prec();
                let rhs_ty = if matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Ushr) {
                    JavaType::Int
                } else {
                    ty.clone()
                };
                let ls = self.render_expr(lhs, ty, p);
                let rs = self.render_expr(rhs, &rhs_ty, p + 1);
                (format!("{ls} {} {rs}", op.sym()), p)
            }
            Expr::Cmp { op_name, lhs, rhs } => {
                let l = self.render_expr(lhs, &JavaType::Unknown, 0);
                let r = self.render_expr(rhs, &JavaType::Unknown, 0);
                (format!("Double.compare({l}, {r}) /* {op_name} */"), 15)
            }
            Expr::CaughtException { .. } => ("ex".to_owned(), 16),
            Expr::Ternary {
                cond,
                t_val,
                f_val,
                ty,
            } => {
                let cs = self.render_cond(cond, 3);
                let ts = self.render_expr(t_val, ty, 2);
                let fs = self.render_expr(f_val, ty, 2);
                (format!("{cs} ? {ts} : {fs}"), 2)
            }
            Expr::Opaque(s) => (s.clone(), 16),
        };
        if prec < min_prec {
            format!("({txt})")
        } else {
            txt
        }
    }

    fn render_arg_list(&mut self, args: &[Expr], param_descs: &[String]) -> String {
        let mut out = Vec::with_capacity(args.len());
        for (idx, a) in args.iter().enumerate() {
            let pty = param_descs
                .get(idx)
                .map(|d| JavaType::from_descriptor(d))
                .unwrap_or(JavaType::Unknown);
            out.push(self.render_expr(a, &pty, 0));
        }
        out.join(", ")
    }

    fn render_cond(&mut self, c: &CondExpr, min_prec: u8) -> String {
        let p = c.prec();
        let txt = match c {
            CondExpr::Not(inner) => {
                if let CondExpr::Cmp { op, lhs, rhs } = inner.as_ref() {
                    return self.render_cond(
                        &CondExpr::Cmp {
                            op: op.negate(),
                            lhs: lhs.clone(),
                            rhs: rhs.clone(),
                        },
                        min_prec,
                    );
                }
                let s = self.render_cond(inner, 14);
                format!("!{s}")
            }
            CondExpr::And(a, b) => {
                let ls = self.render_cond(a, 4);
                let rs = self.render_cond(b, 5);
                format!("{ls} && {rs}")
            }
            CondExpr::Or(a, b) => {
                let ls = self.render_cond(a, 3);
                let rs = self.render_cond(b, 4);
                format!("{ls} || {rs}")
            }
            CondExpr::Cmp { op, lhs, rhs } => {
                let lt = self.expr_effective_type(lhs);
                let rt = self.expr_effective_type(rhs);
                // Render boolean comparison against 0/1 cleanly: `if (flag != 0)` -> `if (flag)`.
                if let Expr::IntLit { val: 0, .. } = rhs {
                    if matches!(lhs, Expr::InstanceOf { .. }) || lt == JavaType::Boolean {
                        let inner = self.render_expr(lhs, &JavaType::Boolean, 14);
                        return match op {
                            CondOp::Ne => inner,
                            CondOp::Eq => format!("!{inner}"),
                            _ => format!("{inner} {} false", op.sym()),
                        };
                    }
                    if lt.is_reference()
                        || (lt == JavaType::Unknown && matches!(lhs, Expr::RegRead { .. }))
                    {
                        let ls = self.render_expr(lhs, &lt, 9);
                        return format!("{ls} {} null", op.sym());
                    }
                }
                let cmp_ty = JavaType::join(&lt, &rt);
                let ls = self.render_expr(lhs, &cmp_ty, 9);
                let rs = self.render_expr(rhs, &cmp_ty, 10);
                format!("{ls} {} {rs}", op.sym())
            }
        };
        if p < min_prec {
            format!("({txt})")
        } else {
            txt
        }
    }

    fn expr_effective_type(&self, e: &Expr) -> JavaType {
        match e {
            Expr::RegRead { reg, ty } => {
                if let Some(binding) = self.resolve_reg_binding(*reg) {
                    if *binding.ty() != JavaType::Unknown {
                        return binding.ty().clone();
                    }
                } else if let Some((_, pty)) = self.vars.param_regs.get(reg) {
                    return pty.clone();
                }
                ty.clone()
            }
            other => infer_expr_type(other, &JavaType::Unknown),
        }
    }
}

fn escape_java_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Control-Flow Graph Structurer (Loops, Branches, Switches, Try/Catch, Sync)
// ---------------------------------------------------------------------------

struct CfgAnalysis {
    rpo: Vec<usize>,
    rpo_idx: Vec<usize>,
    preds: Vec<Vec<usize>>,
    idom: Vec<Option<usize>>,
    pdom: Vec<Option<usize>>,
    loops: BTreeMap<usize, BTreeSet<usize>>,
    /// Map header -> optional unique conditional do-while latch
    do_while_latches: BTreeMap<usize, usize>,
}

fn analyze_cfg(blocks: &[BasicBlock]) -> CfgAnalysis {
    let n = blocks.len();
    let mut preds = vec![Vec::new(); n];
    for (bi, blk) in blocks.iter().enumerate() {
        for s in blk.succs() {
            if !preds[s].contains(&bi) {
                preds[s].push(bi);
            }
        }
    }

    let mut visited = vec![false; n];
    let mut postorder = Vec::new();
    fn dfs_rpo(u: usize, blocks: &[BasicBlock], visited: &mut [bool], postorder: &mut Vec<usize>) {
        visited[u] = true;
        for s in blocks[u].succs() {
            if !visited[s] {
                dfs_rpo(s, blocks, visited, postorder);
            }
        }
        postorder.push(u);
    }
    if n > 0 {
        dfs_rpo(0, blocks, &mut visited, &mut postorder);
    }
    let rpo: Vec<usize> = postorder.into_iter().rev().collect();
    let mut rpo_idx = vec![usize::MAX; n];
    for (i, &b) in rpo.iter().enumerate() {
        rpo_idx[b] = i;
    }

    // Immediate dominators (Cooper-Harvey-Kennedy iterative algorithm)
    let mut idom: Vec<Option<usize>> = vec![None; n];
    if n > 0 {
        idom[0] = Some(0);
    }
    let intersect = |idom: &[Option<usize>], mut b1: usize, mut b2: usize| -> usize {
        while b1 != b2 {
            while rpo_idx[b1] > rpo_idx[b2] {
                b1 = idom[b1].unwrap_or(0);
            }
            while rpo_idx[b2] > rpo_idx[b1] {
                b2 = idom[b2].unwrap_or(0);
            }
        }
        b1
    };
    for _ in 0..32 {
        let mut changed = false;
        for &b in &rpo {
            if b == 0 {
                continue;
            }
            let valid_preds: Vec<usize> = preds[b]
                .iter()
                .copied()
                .filter(|&p| idom[p].is_some())
                .collect();
            if valid_preds.is_empty() {
                continue;
            }
            let mut new_idom = valid_preds[0];
            for &p in &valid_preds[1..] {
                new_idom = intersect(&idom, p, new_idom);
            }
            if idom[b] != Some(new_idom) {
                idom[b] = Some(new_idom);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let dominates = |a: usize, mut b: usize| -> bool {
        if rpo_idx[a] == usize::MAX || rpo_idx[b] == usize::MAX {
            return false;
        }
        loop {
            if b == a {
                return true;
            }
            let Some(p) = idom[b] else {
                return false;
            };
            if p == b {
                return false;
            }
            b = p;
        }
    };

    // Detect natural loops via back-edges u -> h where h dominates u.
    let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut back_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (u, blk) in blocks.iter().enumerate() {
        for h in blk.succs() {
            if dominates(h, u) {
                back_edges.insert((u, h));
                let set = loops.entry(h).or_default();
                set.insert(h);
                let mut stack = vec![u];
                while let Some(cur) = stack.pop() {
                    if set.insert(cur) {
                        for &p in &preds[cur] {
                            if !set.contains(&p) {
                                stack.push(p);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut do_while_latches = BTreeMap::new();
    for (&h, body) in &loops {
        if !matches!(blocks[h].term, BlockTerm::Cond { .. }) {
            let latches: Vec<usize> = preds[h]
                .iter()
                .copied()
                .filter(|&p| back_edges.contains(&(p, h)))
                .collect();
            if latches.len() == 1 {
                let l = latches[0];
                if let BlockTerm::Cond {
                    true_bb, false_bb, ..
                } = blocks[l].term
                    && (true_bb == h || false_bb == h)
                    && (!body.contains(&true_bb) || !body.contains(&false_bb))
                {
                    do_while_latches.insert(h, l);
                }
            }
        }
    }

    // Immediate post-dominator on acyclic forward CFG (ignoring back-edges).
    let pdom = compute_acyclic_pdom(blocks, &rpo, &back_edges);

    CfgAnalysis {
        rpo,
        rpo_idx,
        preds,
        idom,
        pdom,
        loops,
        do_while_latches,
    }
}

fn compute_acyclic_pdom(
    blocks: &[BasicBlock],
    rpo: &[usize],
    back_edges: &BTreeSet<(usize, usize)>,
) -> Vec<Option<usize>> {
    let n = blocks.len();
    let mut rev_succs = vec![Vec::new(); n];
    let mut exits = Vec::new();
    for &b in rpo {
        let mut fsuccs = Vec::new();
        for s in blocks[b].succs() {
            if !back_edges.contains(&(b, s)) {
                fsuccs.push(s);
            }
        }
        if fsuccs.is_empty() {
            exits.push(b);
        }
        rev_succs[b] = fsuccs;
    }

    let virtual_exit = n;
    let mut rev_idx = vec![usize::MAX; n + 1];
    for (i, &b) in rpo.iter().rev().enumerate() {
        rev_idx[b] = i + 1;
    }
    rev_idx[virtual_exit] = 0;

    let intersect_pdom = |pd: &[Option<usize>], mut a: usize, mut b: usize| -> usize {
        while a != b {
            while rev_idx[a] > rev_idx[b] {
                a = pd[a].unwrap_or(virtual_exit);
            }
            while rev_idx[b] > rev_idx[a] {
                b = pd[b].unwrap_or(virtual_exit);
            }
        }
        a
    };

    let run_pdom = |only_non_throw_exits: bool| -> Vec<Option<usize>> {
        let mut pdom: Vec<Option<usize>> = vec![None; n + 1];
        pdom[virtual_exit] = Some(virtual_exit);
        for _ in 0..32 {
            let mut changed = false;
            for &b in rpo.iter().rev() {
                let succs: Vec<usize> = if rev_succs[b].is_empty() {
                    if !only_non_throw_exits || !matches!(blocks[b].term, BlockTerm::Throw(_)) {
                        vec![virtual_exit]
                    } else {
                        Vec::new()
                    }
                } else {
                    rev_succs[b]
                        .iter()
                        .copied()
                        .filter(|&s| pdom[s].is_some())
                        .collect()
                };
                if succs.is_empty() {
                    continue;
                }
                let mut new_pd = succs[0];
                for &s in &succs[1..] {
                    new_pd = intersect_pdom(&pdom, s, new_pd);
                }
                if pdom[b] != Some(new_pd) {
                    pdom[b] = Some(new_pd);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        pdom.truncate(n);
        pdom
    };

    let has_normal_exit = exits
        .iter()
        .any(|&b| !matches!(blocks[b].term, BlockTerm::Throw(_)));
    let pdom_all = run_pdom(false);
    if has_normal_exit {
        let pdom_norm = run_pdom(true);
        (0..n)
            .map(|b| {
                if let Some(pd) = pdom_norm[b] {
                    (pd != virtual_exit).then_some(pd)
                } else {
                    pdom_all[b].filter(|&pd| pd != virtual_exit)
                }
            })
            .collect()
    } else {
        pdom_all
            .into_iter()
            .map(|o| o.filter(|&pd| pd != virtual_exit))
            .collect()
    }
}

#[derive(Clone, Copy)]
struct LoopContext {
    break_target: Option<usize>,
    continue_target: Option<usize>,
    is_switch: bool,
}

struct Structurer<'a, 'b> {
    blocks: &'a [BasicBlock],
    cfg: &'a CfgAnalysis,
    pctx: &'a mut PrintCtx<'b>,
    opened_try_starts: BTreeSet<usize>,
    opened_loops: BTreeSet<usize>,
    fallback_triggered: bool,
    block_emissions: usize,
    max_block_emissions: usize,
    region_calls: usize,
    max_region_calls: usize,
    budget_exceeded: bool,
}

impl<'a, 'b> Structurer<'a, 'b> {
    fn emit_block_ops(&mut self, bb: usize) -> Vec<JavaStmt> {
        self.block_emissions += 1;
        if self.block_emissions > self.max_block_emissions {
            self.budget_exceeded = true;
            self.fallback_triggered = true;
            return Vec::new();
        }
        let mut out = Vec::new();
        self.pctx.cur_block = bb;
        self.pctx.is_term = false;
        let ops = &self.blocks[bb].ops;
        for (oi, op) in ops.iter().enumerate() {
            self.pctx.cur_op = oi;
            match op {
                BlockOp::Nop | BlockOp::AssignSsa { .. } => {}
                BlockOp::AssignReg { reg, rhs, .. } => {
                    let expected = self
                        .pctx
                        .vars
                        .def_to_var
                        .get(&(bb, oi))
                        .map(|b| b.ty().clone())
                        .unwrap_or(JavaType::Unknown);
                    let rhs_s = self.pctx.render_expr(rhs, &expected, 0);
                    if let Some(binding) = self.pctx.vars.def_to_var.get(&(bb, oi)).cloned() {
                        let name = binding.name().to_owned();
                        if let VarBinding::Local(wid, _, _) = &binding
                            && !self.pctx.vars.hoisted_webs.contains(wid)
                            && self.pctx.declared_webs.insert(*wid)
                        {
                            let ty_s = self.pctx.imp.render_local_decl_type(binding.ty());
                            out.push(JavaStmt::VarDecl {
                                ty: ty_s,
                                name,
                                init: Some(rhs_s),
                            });
                            continue;
                        }
                        if rhs_s != name {
                            out.push(JavaStmt::ExprStmt(format!("{name} = {rhs_s}")));
                        }
                    } else {
                        out.push(JavaStmt::ExprStmt(format!("v{reg} = {rhs_s}")));
                    }
                }
                BlockOp::ArrayPut {
                    arr,
                    idx,
                    val,
                    elem_ty,
                } => {
                    let a = self.pctx.render_expr(arr, &JavaType::Unknown, 15);
                    let i = self.pctx.render_expr(idx, &JavaType::Int, 0);
                    let v = self.pctx.render_expr(val, elem_ty, 0);
                    out.push(JavaStmt::ExprStmt(format!("{a}[{i}] = {v}")));
                }
                BlockOp::FillArrayData { arr, elems, .. } => {
                    let a = self.pctx.render_expr(arr, &JavaType::Unknown, 15);
                    let vals: Vec<String> =
                        elems.iter().map(|e| format!("{}", *e as i64)).collect();
                    out.push(JavaStmt::ExprStmt(format!(
                        "{a} = new int[]{{{}}}",
                        vals.join(", ")
                    )));
                }
                BlockOp::FieldPut {
                    obj,
                    owner_internal,
                    name,
                    desc,
                    val,
                } => {
                    let o =
                        self.pctx
                            .render_expr(obj, &JavaType::Class(owner_internal.clone()), 15);
                    let fty = JavaType::from_descriptor(desc);
                    let v = self.pctx.render_expr(val, &fty, 0);
                    let fname = sanitize_java_ident(name);
                    if o == "this"
                        && !self.pctx.local_var_names.contains(&fname)
                        && owner_internal == self.pctx.current_internal
                    {
                        out.push(JavaStmt::ExprStmt(format!("{fname} = {v}")));
                    } else {
                        out.push(JavaStmt::ExprStmt(format!("{o}.{fname} = {v}")));
                    }
                }
                BlockOp::StaticPut {
                    owner_internal,
                    name,
                    desc,
                    val,
                } => {
                    let fty = JavaType::from_descriptor(desc);
                    let v = self.pctx.render_expr(val, &fty, 0);
                    let fname = sanitize_java_ident(name);
                    if owner_internal == self.pctx.current_internal
                        && !self.pctx.local_var_names.contains(&fname)
                    {
                        out.push(JavaStmt::ExprStmt(format!("{fname} = {v}")));
                    } else {
                        let cls_ref = self.pctx.imp.render_internal_class(owner_internal);
                        out.push(JavaStmt::ExprStmt(format!("{cls_ref}.{fname} = {v}")));
                    }
                }
                BlockOp::Eval(e) => {
                    let es = self.pctx.render_expr(e, &JavaType::Unknown, 0);
                    out.push(JavaStmt::ExprStmt(es));
                }
                BlockOp::MonitorEnter(_) | BlockOp::MonitorExit(_) => {}
            }
        }
        out
    }

    fn emit_term_expr(&mut self, bb: usize, e: &Expr, ty: &JavaType) -> String {
        self.pctx.cur_block = bb;
        self.pctx.is_term = true;
        self.pctx.render_expr(e, ty, 0)
    }

    fn emit_term_cond(&mut self, bb: usize, c: &CondExpr) -> String {
        self.pctx.cur_block = bb;
        self.pctx.is_term = true;
        self.pctx.render_cond(c, 0)
    }

    fn is_pure_cond_block(&self, bb: usize, expected_pred: usize) -> bool {
        self.blocks[bb].ops.is_empty()
            && self.cfg.preds[bb].len() == 1
            && self.cfg.preds[bb][0] == expected_pred
            && matches!(self.blocks[bb].term, BlockTerm::Cond { .. })
            && !self.cfg.loops.contains_key(&bb)
            && self.blocks[bb].catches.is_empty()
    }

    fn coalesce_cond_chain(
        &mut self,
        bb: usize,
        stop_set: &BTreeSet<usize>,
    ) -> Option<(String, usize, usize)> {
        let BlockTerm::Cond {
            cond,
            true_bb,
            false_bb,
        } = &self.blocks[bb].term
        else {
            return None;
        };
        let mut cur_cond_str = self.emit_term_cond(bb, cond);
        let mut cur_t = *true_bb;
        let mut cur_f = *false_bb;

        for _ in 0..8 {
            if !stop_set.contains(&cur_t)
                && self.is_pure_cond_block(cur_t, bb)
                && let BlockTerm::Cond {
                    cond: c2,
                    true_bb: t2,
                    false_bb: f2,
                } = &self.blocks[cur_t].term
            {
                if *f2 == cur_f {
                    let s2 = self.emit_term_cond(cur_t, c2);
                    cur_cond_str = format!("({cur_cond_str}) && ({s2})");
                    cur_t = *t2;
                    continue;
                } else if *t2 == cur_f {
                    let s2 = self.emit_term_cond(cur_t, &c2.negate());
                    cur_cond_str = format!("({cur_cond_str}) && ({s2})");
                    cur_t = *f2;
                    continue;
                }
            }
            if !stop_set.contains(&cur_f)
                && self.is_pure_cond_block(cur_f, bb)
                && let BlockTerm::Cond {
                    cond: c2,
                    true_bb: t2,
                    false_bb: f2,
                } = &self.blocks[cur_f].term
            {
                if *t2 == cur_t {
                    let s2 = self.emit_term_cond(cur_f, c2);
                    cur_cond_str = format!("({cur_cond_str}) || ({s2})");
                    cur_f = *f2;
                    continue;
                } else if *f2 == cur_t {
                    let s2 = self.emit_term_cond(cur_f, &c2.negate());
                    cur_cond_str = format!("({cur_cond_str}) || ({s2})");
                    cur_f = *t2;
                    continue;
                }
            }
            break;
        }
        Some((cur_cond_str, cur_t, cur_f))
    }

    fn find_common_forward_merge(
        &self,
        arms: &[usize],
        stop_set: &BTreeSet<usize>,
        lctx: LoopContext,
    ) -> Option<usize> {
        let mut unique_arms = Vec::new();
        let mut seen_arm = BTreeSet::new();
        for &a in arms {
            if !stop_set.contains(&a)
                && Some(a) != lctx.break_target
                && Some(a) != lctx.continue_target
                && seen_arm.insert(a)
            {
                unique_arms.push(a);
            }
        }
        if unique_arms.len() < 2 {
            return None;
        }
        let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
        for a in unique_arms {
            if self.cfg.rpo_idx.get(a).copied().unwrap_or(usize::MAX) == usize::MAX {
                continue;
            }
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            visited.insert(a);
            queue.push_back(a);
            while let Some(u) = queue.pop_front() {
                if visited.len() >= 512 {
                    break;
                }
                let u_idx = self.cfg.rpo_idx[u];
                for v in self.blocks[u].succs() {
                    let v_idx = self.cfg.rpo_idx.get(v).copied().unwrap_or(usize::MAX);
                    if v_idx != usize::MAX
                        && v_idx > u_idx
                        && !stop_set.contains(&v)
                        && Some(v) != lctx.break_target
                        && Some(v) != lctx.continue_target
                        && visited.insert(v)
                    {
                        queue.push_back(v);
                        if visited.len() >= 512 {
                            break;
                        }
                    }
                }
            }
            for x in visited {
                *counts.entry(x).or_insert(0) += 1;
            }
        }
        counts
            .into_iter()
            .filter(|(_, cnt)| *cnt >= 2)
            .max_by_key(|&(x, cnt)| (cnt, std::cmp::Reverse(self.cfg.rpo_idx[x])))
            .map(|(x, _)| x)
    }

    fn arm_always_aborts(
        &self,
        start: usize,
        stop_set: &BTreeSet<usize>,
        lctx: LoopContext,
    ) -> Option<usize> {
        if stop_set.contains(&start) {
            return None;
        }
        if Some(start) == lctx.break_target || Some(start) == lctx.continue_target {
            return Some(1);
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(start);
        queue.push_back(start);
        while let Some(u) = queue.pop_front() {
            if visited.len() > 16 {
                return None;
            }
            match &self.blocks[u].term {
                BlockTerm::Return(_) | BlockTerm::Throw(_) => {}
                BlockTerm::OpaqueStop(_) => return None,
                _ => {
                    let u_idx = self.cfg.rpo_idx.get(u).copied().unwrap_or(usize::MAX);
                    for s in self.blocks[u].succs() {
                        if stop_set.contains(&s) {
                            return None;
                        }
                        if Some(s) == lctx.break_target || Some(s) == lctx.continue_target {
                            continue;
                        }
                        let s_idx = self.cfg.rpo_idx.get(s).copied().unwrap_or(usize::MAX);
                        if s_idx == usize::MAX || u_idx == usize::MAX || s_idx <= u_idx {
                            return None;
                        }
                        if visited.insert(s) {
                            if visited.len() > 16 {
                                return None;
                            }
                            queue.push_back(s);
                        }
                    }
                }
            }
        }
        Some(visited.len())
    }

    fn structurize_region(
        &mut self,
        start: usize,
        stop_set: &BTreeSet<usize>,
        lctx: LoopContext,
        depth: usize,
    ) -> Vec<JavaStmt> {
        if self.budget_exceeded {
            return Vec::new();
        }
        self.region_calls += 1;
        if self.region_calls > self.max_region_calls {
            self.budget_exceeded = true;
            self.fallback_triggered = true;
            return Vec::new();
        }
        if depth > MAX_REGION_DEPTH {
            self.fallback_triggered = true;
            return self.emit_region_fallback(start, stop_set);
        }
        let mut out = Vec::new();
        let mut cur = Some(start);
        let mut steps = 0usize;

        while let Some(bb) = cur {
            if self.budget_exceeded {
                break;
            }
            if stop_set.contains(&bb) {
                break;
            }
            if Some(bb) == lctx.continue_target && steps > 0 {
                out.push(JavaStmt::Continue(None));
                break;
            }
            if Some(bb) == lctx.break_target {
                out.push(JavaStmt::Break(None));
                break;
            }
            steps += 1;
            if steps > self.blocks.len().saturating_mul(3).max(64) {
                self.fallback_triggered = true;
                out.extend(self.emit_region_fallback(bb, stop_set));
                break;
            }

            // 1. Check `try / catch / finally / synchronized` wrapping when entering an exception region.
            if !self.blocks[bb].catches.is_empty() && !self.opened_try_starts.contains(&bb) {
                self.opened_try_starts.insert(bb);
                let catches_spec = self.blocks[bb].catches.clone();
                // Collect all blocks sharing these catch handlers, and find exit target.
                let mut try_stops = stop_set.clone();
                let mut handler_bbs = BTreeSet::new();
                for &(_, hb) in &catches_spec {
                    try_stops.insert(hb);
                    handler_bbs.insert(hb);
                }
                let mut try_exit: Option<usize> = self.cfg.pdom[bb];
                while let Some(pe) = try_exit {
                    if (!self.blocks[pe].catches.is_empty()
                        && self.blocks[pe].catches == catches_spec)
                        || handler_bbs.contains(&pe)
                    {
                        try_exit = self.cfg.pdom[pe];
                    } else {
                        break;
                    }
                }
                if let Some(te) = try_exit {
                    try_stops.insert(te);
                }

                // Check `synchronized` pattern: MonitorEnter just before/at try entry + CatchAll ending in MonitorExit + Throw.
                let is_sync_catch = catches_spec.last().is_some_and(|(d, hb)| {
                    d.is_none()
                        && self.blocks[*hb]
                            .ops
                            .iter()
                            .any(|o| matches!(o, BlockOp::MonitorExit(_)))
                        && matches!(self.blocks[*hb].term, BlockTerm::Throw(_))
                });
                let sync_lock = if is_sync_catch {
                    let hb = catches_spec.last().map(|(_, h)| *h).unwrap_or(0);
                    self.blocks[hb].ops.iter().find_map(|o| match o {
                        BlockOp::MonitorExit(e) => Some(e.clone()),
                        _ => None,
                    })
                } else {
                    None
                };

                let try_body = self.structurize_region(bb, &try_stops, lctx, depth + 1);
                if let Some(lock_e) = sync_lock {
                    let lock_s = self.emit_term_expr(bb, &lock_e, &JavaType::Unknown);
                    out.push(JavaStmt::Synchronized {
                        lock: lock_s,
                        body: try_body,
                    });
                } else {
                    let mut catch_arms = Vec::new();
                    let mut finally_body = None;
                    let mut handler_stops = stop_set.clone();
                    if let Some(te) = try_exit {
                        handler_stops.insert(te);
                    }
                    for (desc_opt, hb) in catches_spec {
                        let mut arm = self.structurize_region(hb, &handler_stops, lctx, depth + 1);
                        if let Some(desc) = desc_opt {
                            let jty = JavaType::from_descriptor(&desc);
                            let ex_ty = self.pctx.imp.render_local_decl_type(&jty);
                            let mut ex_name = "ex".to_owned();
                            if let Some(first) = arm.first()
                                && let Some(extracted) = extract_caught_ex_var_name(first)
                            {
                                ex_name = extracted;
                                arm.remove(0);
                            }
                            catch_arms.push((ex_ty, ex_name, arm));
                        } else if matches!(arm.last(), Some(JavaStmt::Throw(_))) {
                            if let Some(first) = arm.first()
                                && extract_caught_ex_var_name(first).is_some()
                            {
                                arm.remove(0);
                            }
                            arm.pop();
                            finally_body = Some(arm);
                        } else {
                            let mut ex_name = "th".to_owned();
                            if let Some(first) = arm.first()
                                && let Some(extracted) = extract_caught_ex_var_name(first)
                            {
                                ex_name = extracted;
                                arm.remove(0);
                            }
                            catch_arms.push(("Throwable".to_owned(), ex_name, arm));
                        }
                    }
                    out.push(JavaStmt::TryCatch {
                        try_body,
                        catches: catch_arms,
                        finally_body,
                    });
                }
                cur = try_exit.filter(|te| !stop_set.contains(te));
                continue;
            }

            // 2. Check Loop Header.
            if self.cfg.loops.contains_key(&bb) && !self.opened_loops.contains(&bb) {
                self.opened_loops.insert(bb);
                let body_nodes = self.cfg.loops[&bb].clone();
                let mut exit_candidates = BTreeSet::new();
                for &ln in &body_nodes {
                    for s in self.blocks[ln].succs() {
                        if !body_nodes.contains(&s) {
                            exit_candidates.insert(s);
                        }
                    }
                }
                let loop_exit = exit_candidates.iter().next().copied();
                let mut loop_stops = stop_set.clone();
                loop_stops.insert(bb);
                if let Some(le) = loop_exit {
                    loop_stops.insert(le);
                }
                let inner_lctx = LoopContext {
                    break_target: loop_exit,
                    continue_target: Some(bb),
                    is_switch: false,
                };

                if let Some(&latch) = self.cfg.do_while_latches.get(&bb)
                    && let BlockTerm::Cond {
                        cond,
                        true_bb,
                        false_bb,
                    } = &self.blocks[latch].term
                {
                    let loop_cond = if *true_bb == bb {
                        self.emit_term_cond(latch, cond)
                    } else {
                        self.emit_term_cond(latch, &cond.negate())
                    };
                    let mut latch_stops = loop_stops.clone();
                    latch_stops.insert(latch);
                    let mut body = Vec::new();
                    body.extend(self.emit_block_ops(bb));
                    let next_after_hdr = self.blocks[bb].succs().into_iter().next();
                    if let Some(nh) = next_after_hdr
                        && nh != latch
                    {
                        body.extend(self.structurize_region(
                            nh,
                            &latch_stops,
                            inner_lctx,
                            depth + 1,
                        ));
                    }
                    body.extend(self.emit_block_ops(latch));
                    out.push(JavaStmt::DoWhile {
                        body,
                        cond: loop_cond,
                    });
                    let after = if *true_bb == bb { *false_bb } else { *true_bb };
                    cur = (!stop_set.contains(&after)).then_some(after);
                    continue;
                }

                if self.blocks[bb].ops.is_empty()
                    && let BlockTerm::Cond {
                        cond,
                        true_bb,
                        false_bb,
                    } = &self.blocks[bb].term
                    && (!body_nodes.contains(true_bb) || !body_nodes.contains(false_bb))
                {
                    let (cond_str, body_entry, after_bb) = if body_nodes.contains(true_bb) {
                        (self.emit_term_cond(bb, cond), *true_bb, *false_bb)
                    } else {
                        (self.emit_term_cond(bb, &cond.negate()), *false_bb, *true_bb)
                    };
                    let mut body =
                        self.structurize_region(body_entry, &loop_stops, inner_lctx, depth + 1);
                    if let Some(for_stmt) = try_upgrade_while_to_for(&mut out, &cond_str, &mut body)
                    {
                        out.push(for_stmt);
                    } else {
                        out.push(JavaStmt::While {
                            cond: cond_str,
                            body,
                        });
                    }
                    cur = (!stop_set.contains(&after_bb)).then_some(after_bb);
                    continue;
                }

                // General loop -> `while (true) { ... }` with break/continue.
                let mut body = self.emit_block_ops(bb);
                let succs = self.blocks[bb].succs();
                match &self.blocks[bb].term {
                    BlockTerm::Fall(s) | BlockTerm::Goto(s) => {
                        if Some(*s) == loop_exit {
                            body.push(JavaStmt::Break(None));
                        } else if *s != bb {
                            body.extend(self.structurize_region(
                                *s,
                                &loop_stops,
                                inner_lctx,
                                depth + 1,
                            ));
                        }
                    }
                    BlockTerm::Cond { .. } => {
                        if let Some((c_str, t_bb, f_bb)) = self.coalesce_cond_chain(bb, &loop_stops)
                        {
                            let cond_stmt = self.build_branch_stmt(
                                bb,
                                &c_str,
                                t_bb,
                                f_bb,
                                &loop_stops,
                                inner_lctx,
                                depth + 1,
                            );
                            body.extend(cond_stmt.0);
                            if let Some(rest) = cond_stmt.1
                                && rest != bb
                                && Some(rest) != loop_exit
                                && !stop_set.contains(&rest)
                            {
                                body.extend(self.structurize_region(
                                    rest,
                                    &loop_stops,
                                    inner_lctx,
                                    depth + 1,
                                ));
                            }
                        }
                    }
                    _ => {
                        let _ = succs;
                    }
                }
                out.push(JavaStmt::While {
                    cond: "true".to_owned(),
                    body,
                });
                cur = loop_exit.filter(|le| !stop_set.contains(le));
                continue;
            }

            // 3. Emit current block's non-terminating statements.
            out.extend(self.emit_block_ops(bb));

            // 4. Process block terminator.
            match &self.blocks[bb].term.clone() {
                BlockTerm::Fall(s) | BlockTerm::Goto(s) => {
                    if Some(*s) == lctx.continue_target {
                        out.push(JavaStmt::Continue(None));
                        cur = None;
                    } else if Some(*s) == lctx.break_target {
                        out.push(JavaStmt::Break(None));
                        cur = None;
                    } else if stop_set.contains(s) {
                        cur = None;
                    } else {
                        cur = Some(*s);
                    }
                }
                BlockTerm::Cond { .. } => {
                    let Some((c_str, t_bb, f_bb)) = self.coalesce_cond_chain(bb, stop_set) else {
                        break;
                    };
                    let (mut stmts, next_bb) =
                        self.build_branch_stmt(bb, &c_str, t_bb, f_bb, stop_set, lctx, depth + 1);
                    out.append(&mut stmts);
                    cur = next_bb.filter(|nb| !stop_set.contains(nb));
                }
                BlockTerm::Switch {
                    scrutinee,
                    cases,
                    default_bb,
                } => {
                    let scr_str = self.emit_term_expr(bb, scrutinee, &JavaType::Int);
                    let mut exit_bb = self.cfg.pdom[bb].filter(|p| !stop_set.contains(p));
                    if exit_bb.is_none() {
                        let mut sw_arms: Vec<usize> = cases.iter().map(|(_, a)| *a).collect();
                        sw_arms.push(*default_bb);
                        exit_bb = self
                            .find_common_forward_merge(&sw_arms, stop_set, lctx)
                            .filter(|&p| p != bb && !stop_set.contains(&p));
                    }
                    let mut sw_stops = stop_set.clone();
                    if let Some(ex) = exit_bb {
                        sw_stops.insert(ex);
                    }
                    let sw_lctx = LoopContext {
                        break_target: exit_bb,
                        continue_target: lctx.continue_target,
                        is_switch: true,
                    };
                    let mut arms = Vec::new();
                    for (vals, arm_bb) in cases {
                        let mut arm_body = if sw_stops.contains(arm_bb) || Some(*arm_bb) == exit_bb
                        {
                            Vec::new()
                        } else {
                            self.structurize_region(*arm_bb, &sw_stops, sw_lctx, depth + 1)
                        };
                        if !arm_ends_with_jump(&arm_body) {
                            arm_body.push(JavaStmt::Break(None));
                        }
                        arms.push((vals.clone(), arm_body));
                    }
                    let def_body = if sw_stops.contains(default_bb) || Some(*default_bb) == exit_bb
                    {
                        None
                    } else {
                        let mut d =
                            self.structurize_region(*default_bb, &sw_stops, sw_lctx, depth + 1);
                        if !arm_ends_with_jump(&d) {
                            d.push(JavaStmt::Break(None));
                        }
                        Some(d)
                    };
                    out.push(JavaStmt::Switch {
                        expr: scr_str,
                        arms,
                        default_body: def_body,
                    });
                    cur = exit_bb;
                }
                BlockTerm::Return(None) => {
                    out.push(JavaStmt::Return(None));
                    cur = None;
                }
                BlockTerm::Return(Some(e)) => {
                    let rty = JavaType::Unknown;
                    let es = self.emit_term_expr(bb, e, &rty);
                    out.push(JavaStmt::Return(Some(es)));
                    cur = None;
                }
                BlockTerm::Throw(e) => {
                    let es = self.emit_term_expr(bb, e, &JavaType::Unknown);
                    out.push(JavaStmt::Throw(es));
                    cur = None;
                }
                BlockTerm::OpaqueStop(msg) => {
                    out.push(JavaStmt::ExprStmt(format!("/* partial: {msg} */")));
                    cur = None;
                }
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn build_branch_stmt(
        &mut self,
        bb: usize,
        cond_str: &str,
        t_bb: usize,
        f_bb: usize,
        stop_set: &BTreeSet<usize>,
        lctx: LoopContext,
        depth: usize,
    ) -> (Vec<JavaStmt>, Option<usize>) {
        // Early-exit guard optimization: if one arm doesn't rejoin the other (or rejoins at stop_set),
        // let the other arm continue inline cleanly!
        let mut merge_bb = self.cfg.pdom[bb].filter(|&p| p != bb && !stop_set.contains(&p));
        if merge_bb.is_none() {
            merge_bb = self
                .find_common_forward_merge(&[t_bb, f_bb], stop_set, lctx)
                .filter(|&p| p != bb && !stop_set.contains(&p));
        }
        if merge_bb.is_none() {
            let t_ab = self.arm_always_aborts(t_bb, stop_set, lctx);
            let f_ab = self.arm_always_aborts(f_bb, stop_set, lctx);
            match (t_ab, f_ab) {
                (Some(_), None) => merge_bb = Some(f_bb),
                (None, Some(_)) => merge_bb = Some(t_bb),
                (Some(ts), Some(fs)) if ts < fs && fs > 1 => merge_bb = Some(f_bb),
                (Some(ts), Some(fs)) if fs < ts && ts > 1 => merge_bb = Some(t_bb),
                _ => {}
            }
        }

        if merge_bb == Some(f_bb) || (merge_bb.is_none() && stop_set.contains(&f_bb)) {
            let mut br_stops = stop_set.clone();
            br_stops.insert(f_bb);
            let then_body = self.structurize_region(t_bb, &br_stops, lctx, depth + 1);
            return (
                vec![JavaStmt::If {
                    cond: cond_str.to_owned(),
                    then_body,
                    else_body: Vec::new(),
                }],
                (!stop_set.contains(&f_bb)).then_some(f_bb),
            );
        }
        if merge_bb == Some(t_bb) || (merge_bb.is_none() && stop_set.contains(&t_bb)) {
            let mut br_stops = stop_set.clone();
            br_stops.insert(t_bb);
            let then_body = self.structurize_region(f_bb, &br_stops, lctx, depth + 1);
            return (
                vec![JavaStmt::If {
                    cond: negate_java_cond_str(cond_str),
                    then_body,
                    else_body: Vec::new(),
                }],
                (!stop_set.contains(&t_bb)).then_some(t_bb),
            );
        }

        let mut br_stops = stop_set.clone();
        if let Some(m) = merge_bb {
            br_stops.insert(m);
        }
        let then_body = self.structurize_region(t_bb, &br_stops, lctx, depth + 1);
        let else_body = self.structurize_region(f_bb, &br_stops, lctx, depth + 1);

        // Ternary assignment or ternary return fold when both arms are 1 simple statement.
        if let Some(folded) = try_fold_if_ternary(cond_str, &then_body, &else_body) {
            return (vec![folded], merge_bb);
        }

        (
            vec![JavaStmt::If {
                cond: cond_str.to_owned(),
                then_body,
                else_body,
            }],
            merge_bb,
        )
    }

    fn emit_region_fallback(&mut self, start: usize, stop_set: &BTreeSet<usize>) -> Vec<JavaStmt> {
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        if start < self.blocks.len() {
            reachable.insert(start);
            queue.push_back(start);
        }
        while let Some(u) = queue.pop_front() {
            for s in self.blocks[u].succs() {
                if !stop_set.contains(&s) && s < self.blocks.len() && reachable.insert(s) {
                    queue.push_back(s);
                }
            }
            for &(_, hb) in &self.blocks[u].catches {
                if !stop_set.contains(&hb) && hb < self.blocks.len() && reachable.insert(hb) {
                    queue.push_back(hb);
                }
            }
        }
        let mut cases = Vec::new();
        for &bb in &self.cfg.rpo {
            if !reachable.contains(&bb) {
                continue;
            }
            let mut stmts = self.emit_block_ops(bb);
            match &self.blocks[bb].term.clone() {
                BlockTerm::Fall(s) | BlockTerm::Goto(s) => {
                    if stop_set.contains(s) || !reachable.contains(s) {
                        stmts.push(JavaStmt::Break(Some("_cuts_dispatch".to_owned())));
                    } else {
                        stmts.push(JavaStmt::ExprStmt(format!("_pc = {s}")));
                        stmts.push(JavaStmt::Break(None));
                    }
                }
                BlockTerm::Cond {
                    cond,
                    true_bb,
                    false_bb,
                } => {
                    let cs = self.emit_term_cond(bb, cond);
                    let t_s = if stop_set.contains(true_bb) || !reachable.contains(true_bb) {
                        JavaStmt::Break(Some("_cuts_dispatch".to_owned()))
                    } else {
                        JavaStmt::ExprStmt(format!("_pc = {true_bb}"))
                    };
                    let f_s = if stop_set.contains(false_bb) || !reachable.contains(false_bb) {
                        JavaStmt::Break(Some("_cuts_dispatch".to_owned()))
                    } else {
                        JavaStmt::ExprStmt(format!("_pc = {false_bb}"))
                    };
                    stmts.push(JavaStmt::If {
                        cond: cs,
                        then_body: vec![t_s],
                        else_body: vec![f_s],
                    });
                    stmts.push(JavaStmt::Break(None));
                }
                BlockTerm::Switch {
                    scrutinee,
                    cases: scases,
                    default_bb,
                } => {
                    let ss = self.emit_term_expr(bb, scrutinee, &JavaType::Int);
                    let mut sw_arms = Vec::new();
                    for (vals, arm_bb) in scases {
                        let arm_stmt = if stop_set.contains(arm_bb) || !reachable.contains(arm_bb) {
                            vec![JavaStmt::Break(Some("_cuts_dispatch".to_owned()))]
                        } else {
                            vec![
                                JavaStmt::ExprStmt(format!("_pc = {arm_bb}")),
                                JavaStmt::Break(None),
                            ]
                        };
                        sw_arms.push((vals.clone(), arm_stmt));
                    }
                    let def_stmt =
                        if stop_set.contains(default_bb) || !reachable.contains(default_bb) {
                            vec![JavaStmt::Break(Some("_cuts_dispatch".to_owned()))]
                        } else {
                            vec![
                                JavaStmt::ExprStmt(format!("_pc = {default_bb}")),
                                JavaStmt::Break(None),
                            ]
                        };
                    stmts.push(JavaStmt::Switch {
                        expr: ss,
                        arms: sw_arms,
                        default_body: Some(def_stmt),
                    });
                    stmts.push(JavaStmt::Break(None));
                }
                BlockTerm::Return(None) => stmts.push(JavaStmt::Return(None)),
                BlockTerm::Return(Some(e)) => {
                    let es = self.emit_term_expr(bb, e, &JavaType::Unknown);
                    stmts.push(JavaStmt::Return(Some(es)));
                }
                BlockTerm::Throw(e) => {
                    let es = self.emit_term_expr(bb, e, &JavaType::Unknown);
                    stmts.push(JavaStmt::Throw(es));
                }
                BlockTerm::OpaqueStop(msg) => {
                    stmts.push(JavaStmt::ExprStmt(format!("/* partial: {msg} */")));
                    stmts.push(JavaStmt::Break(Some("_cuts_dispatch".to_owned())));
                }
            }
            cases.push((bb, stmts));
        }
        vec![JavaStmt::DispatchFallback {
            init_pc: start,
            label: "_cuts_dispatch".to_owned(),
            cases,
        }]
    }
}

fn extract_caught_ex_var_name(stmt: &JavaStmt) -> Option<String> {
    match stmt {
        JavaStmt::VarDecl {
            name,
            init: Some(init),
            ..
        } if init == "ex" => Some(name.clone()),
        JavaStmt::ExprStmt(s) => s
            .strip_suffix(" = ex")
            .map(|lhs| lhs.trim().to_owned())
            .filter(|n| !n.is_empty()),
        _ => None,
    }
}

fn arm_ends_with_jump(stmts: &[JavaStmt]) -> bool {
    matches!(
        stmts.last(),
        Some(JavaStmt::Return(_) | JavaStmt::Throw(_) | JavaStmt::Break(_) | JavaStmt::Continue(_))
    )
}

fn stmts_have_outer_continue(stmts: &[JavaStmt]) -> bool {
    for st in stmts {
        match st {
            JavaStmt::Continue(_) => return true,
            JavaStmt::Block(b) | JavaStmt::Synchronized { body: b, .. } => {
                if stmts_have_outer_continue(b) {
                    return true;
                }
            }
            JavaStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if stmts_have_outer_continue(then_body) || stmts_have_outer_continue(else_body) {
                    return true;
                }
            }
            JavaStmt::Switch {
                arms, default_body, ..
            } => {
                if arms.iter().any(|(_, b)| stmts_have_outer_continue(b))
                    || default_body
                        .as_deref()
                        .is_some_and(stmts_have_outer_continue)
                {
                    return true;
                }
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                if stmts_have_outer_continue(try_body)
                    || catches.iter().any(|(_, _, b)| stmts_have_outer_continue(b))
                    || finally_body
                        .as_deref()
                        .is_some_and(stmts_have_outer_continue)
                {
                    return true;
                }
            }
            JavaStmt::While { .. }
            | JavaStmt::DoWhile { .. }
            | JavaStmt::For { .. }
            | JavaStmt::DispatchFallback { .. }
            | JavaStmt::VarDecl { .. }
            | JavaStmt::ExprStmt(_)
            | JavaStmt::Return(_)
            | JavaStmt::Throw(_)
            | JavaStmt::Break(_) => {}
        }
    }
    false
}

fn try_upgrade_while_to_for(
    preceding: &mut Vec<JavaStmt>,
    cond_str: &str,
    body: &mut Vec<JavaStmt>,
) -> Option<JavaStmt> {
    while matches!(body.last(), Some(JavaStmt::Continue(None))) {
        body.pop();
    }
    if body.len() >= 2 && stmts_have_outer_continue(&body[..body.len() - 1]) {
        return None;
    }
    let last_body = body.last()?;
    let JavaStmt::ExprStmt(step_raw) = last_body else {
        return None;
    };
    let (var, rhs) = step_raw.split_once(" = ")?;
    let var = var.trim();
    if var.is_empty() || var.contains(['.', '[', ' ']) {
        return None;
    }
    if !cond_str.contains(var) {
        return None;
    }
    let step = if rhs == format!("{var} + 1") {
        format!("{var}++")
    } else if rhs == format!("{var} - 1") {
        format!("{var}--")
    } else if let Some(rest) = rhs.strip_prefix(&format!("{var} + ")) {
        format!("{var} += {rest}")
    } else if let Some(rest) = rhs.strip_prefix(&format!("{var} - ")) {
        format!("{var} -= {rest}")
    } else {
        return None;
    };

    let init = match preceding.last()? {
        JavaStmt::VarDecl {
            ty,
            name,
            init: Some(iv),
        } if name == var => {
            format!("{ty} {name} = {iv}")
        }
        JavaStmt::ExprStmt(s) if s.starts_with(&format!("{var} = ")) => s.clone(),
        _ => return None,
    };

    preceding.pop();
    body.pop();
    Some(JavaStmt::For {
        init,
        cond: cond_str.to_owned(),
        step,
        body: std::mem::take(body),
    })
}

fn try_fold_if_ternary(
    cond_str: &str,
    then_body: &[JavaStmt],
    else_body: &[JavaStmt],
) -> Option<JavaStmt> {
    if cond_str.len() > 64 {
        return None;
    }
    match (then_body, else_body) {
        ([JavaStmt::Return(Some(a))], [JavaStmt::Return(Some(b))]) => {
            Some(JavaStmt::Return(Some(format!("{cond_str} ? {a} : {b}"))))
        }
        ([JavaStmt::ExprStmt(a)], [JavaStmt::ExprStmt(b)]) => {
            let (la, ra) = a.split_once(" = ")?;
            let (lb, rb) = b.split_once(" = ")?;
            if la.trim() == lb.trim() && !la.contains('(') && ra.len() + rb.len() < 96 {
                Some(JavaStmt::ExprStmt(format!(
                    "{} = {cond_str} ? {ra} : {rb}",
                    la.trim()
                )))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_simple_java_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return false;
    }
    !matches!(s, "null" | "this" | "super" | "true" | "false")
}

fn default_literal_for_java_type_name(ty: &str) -> String {
    match ty.trim() {
        "int" | "byte" | "short" | "char" => "0".to_owned(),
        "long" => "0L".to_owned(),
        "float" => "0.0f".to_owned(),
        "double" => "0.0".to_owned(),
        "boolean" => "false".to_owned(),
        other => format!("(({other}) null)"),
    }
}

fn substitute_java_idents(expr: &str, map: &BTreeMap<String, String>) -> String {
    if map.is_empty() {
        return expr.to_owned();
    }
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;
    let mut last_non_ws: Option<u8> = None;
    while i < bytes.len() {
        let ch = expr[i..].chars().next().unwrap();
        if ch == '"' || ch == '\'' {
            let start = i;
            let q = ch;
            i += ch.len_utf8();
            let mut escaped = false;
            while i < bytes.len() {
                let c = expr[i..].chars().next().unwrap();
                i += c.len_utf8();
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    break;
                }
            }
            out.push_str(&expr[start..i]);
            last_non_ws = Some(q as u8);
        } else if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' {
            let start = i;
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
                    i += 1;
                } else {
                    break;
                }
            }
            let tok = &expr[start..i];
            if last_non_ws != Some(b'.')
                && let Some(rep) = map.get(tok)
            {
                out.push_str(rep);
                if let Some(last) = rep
                    .as_bytes()
                    .iter()
                    .rev()
                    .copied()
                    .find(|b| !b.is_ascii_whitespace())
                {
                    last_non_ws = Some(last);
                }
            } else {
                out.push_str(tok);
                last_non_ws = Some(tok.as_bytes()[tok.len() - 1]);
            }
        } else if ch.is_ascii_digit() {
            let start = i;
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str(&expr[start..i]);
            last_non_ws = Some(bytes[i - 1]);
        } else {
            out.push(ch);
            i += ch.len_utf8();
            if !ch.is_ascii_whitespace() {
                last_non_ws = Some(if ch.is_ascii() { ch as u8 } else { b'?' });
            }
        }
    }
    out
}

fn parse_plain_assign(stmt: &str) -> Option<(&str, &str)> {
    let t = stmt.trim();
    let eq = find_top_level_char(t, '=')?;
    let lhs = t[..eq].trim();
    let rhs = t[eq + 1..].trim();
    if rhs.starts_with('=')
        || matches!(
            lhs.chars().next_back(),
            Some('!' | '=' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^')
        )
    {
        return None;
    }
    Some((lhs, rhs))
}

fn cleanup_method_stmts(
    stmts: &mut Vec<JavaStmt>,
    is_ctor: bool,
    is_clinit: bool,
    current_class_super_is_object: bool,
    hoisted_decls: &[(String, String)],
) {
    if is_ctor {
        let _ = current_class_super_is_object;
        stmts.retain(|st| !matches!(st, JavaStmt::ExprStmt(s) if s == "super()"));
    }
    if is_ctor && stmts.len() >= 2 {
        let first_is_chained = matches!(
            &stmts[0],
            JavaStmt::ExprStmt(s) if s.starts_with("super(") || s.starts_with("this(")
        );
        if !first_is_chained
            && let Some(si) = stmts[1..]
                .iter()
                .position(|st| matches!(st, JavaStmt::ExprStmt(s) if s.starts_with("super(") || s.starts_with("this(")))
                .map(|rel| rel + 1)
        {
            let only_capture_assigns = stmts[..si].iter().all(|st| {
                matches!(st, JavaStmt::ExprStmt(a) if {
                    let lhs = a.split_once(" = ").map_or("", |(l, _)| l.trim());
                    lhs.starts_with("this$")
                        || lhs.starts_with("val$")
                        || lhs.starts_with("this.this$")
                        || lhs.starts_with("this.val$")
                })
            });
            if only_capture_assigns {
                let sup = stmts.remove(si);
                stmts.insert(0, sup);
            } else {
                let mut local_defaults: BTreeMap<String, String> = BTreeMap::new();
                for (lname, lty) in hoisted_decls {
                    local_defaults.insert(lname.clone(), default_literal_for_java_type_name(lty));
                }
                for st in &stmts[..si] {
                    if let JavaStmt::VarDecl { ty, name, .. } = st {
                        local_defaults.insert(name.clone(), default_literal_for_java_type_name(ty));
                    }
                }
                let mut env: BTreeMap<String, String> = BTreeMap::new();
                let mut deferred_post: Vec<JavaStmt> = Vec::new();
                let mut fold_clean = true;
                for st in &stmts[..si] {
                    match st {
                        JavaStmt::VarDecl { init: None, .. } => {}
                        JavaStmt::VarDecl {
                            name,
                            init: Some(rhs),
                            ..
                        } => {
                            let sub = substitute_java_idents(rhs.trim(), &env);
                            env.insert(name.clone(), format!("({sub})"));
                        }
                        JavaStmt::ExprStmt(e) => {
                            if let Some((lhs, rhs)) = parse_plain_assign(e)
                                && is_simple_java_ident(lhs)
                            {
                                let sub = substitute_java_idents(rhs, &env);
                                env.insert(lhs.to_owned(), format!("({sub})"));
                            } else if e.starts_with("Intrinsics.checkNotNull") {
                                deferred_post.push(JavaStmt::ExprStmt(substitute_java_idents(e, &env)));
                            } else {
                                fold_clean = false;
                                deferred_post.push(st.clone());
                            }
                        }
                        JavaStmt::If {
                            cond,
                            then_body,
                            else_body,
                        } => {
                            if else_body.is_empty()
                                && then_body.len() == 1
                                && let JavaStmt::ExprStmt(te) = &then_body[0]
                                && let Some((lhs, rhs)) = parse_plain_assign(te)
                                && is_simple_java_ident(lhs)
                            {
                                let prev = env.get(lhs).cloned().unwrap_or_else(|| lhs.to_owned());
                                let sc = substitute_java_idents(cond, &env);
                                let sr = substitute_java_idents(rhs, &env);
                                env.insert(lhs.to_owned(), format!("({sc} ? {sr} : {prev})"));
                            } else if then_body.len() == 1
                                && else_body.len() == 1
                                && let (JavaStmt::ExprStmt(te), JavaStmt::ExprStmt(fe)) =
                                    (&then_body[0], &else_body[0])
                                && let (Some((la, ra)), Some((lb, rb))) =
                                    (parse_plain_assign(te), parse_plain_assign(fe))
                                && la == lb
                                && is_simple_java_ident(la)
                            {
                                let sc = substitute_java_idents(cond, &env);
                                let st_r = substitute_java_idents(ra, &env);
                                let sf_r = substitute_java_idents(rb, &env);
                                env.insert(la.to_owned(), format!("({sc} ? {st_r} : {sf_r})"));
                            } else {
                                fold_clean = false;
                                deferred_post.push(st.clone());
                            }
                        }
                        _ => {
                            fold_clean = false;
                            deferred_post.push(st.clone());
                        }
                    }
                }
                let call_str = match &stmts[si] {
                    JavaStmt::ExprStmt(s) => s.as_str(),
                    _ => "",
                };
                let (head, args_inner) = if let Some(inner) = call_str.strip_prefix("this(").and_then(|s| s.strip_suffix(')')) {
                    ("this(", inner)
                } else if let Some(inner) = call_str.strip_prefix("super(").and_then(|s| s.strip_suffix(')')) {
                    ("super(", inner)
                } else {
                    ("super(", "")
                };
                let after_env = substitute_java_idents(args_inner, &env);
                let final_args = substitute_java_idents(&after_env, &local_defaults);
                let new_call = format!("{head}{final_args})");

                let mut post_buf = String::new();
                format_stmts(&stmts[si + 1..], 0, &mut post_buf);
                let mut def_buf = String::new();
                format_stmts(&deferred_post, 0, &mut def_buf);
                let post_uses_env = env.keys().any(|k| contains_java_ident(&post_buf, k))
                    || local_defaults.keys().any(|k| contains_java_ident(&def_buf, k) && !env.contains_key(k));

                if fold_clean && !post_uses_env {
                    stmts.splice(
                        ..=si,
                        std::iter::once(JavaStmt::ExprStmt(new_call)).chain(deferred_post),
                    );
                } else {
                    let _ = stmts.remove(si);
                    stmts.insert(0, JavaStmt::ExprStmt(new_call));
                }
            }
        }
    }
    if !is_ctor {
        let _ = is_clinit;
    }
    if matches!(stmts.last(), Some(JavaStmt::Return(None))) {
        stmts.pop();
    }
}

fn default_java_literal_for_desc(desc: &str) -> &'static str {
    match desc {
        "I" | "B" | "S" | "C" => "0",
        "J" => "0L",
        "F" => "0.0f",
        "D" => "0.0",
        "Z" => "false",
        _ => "null",
    }
}

fn find_top_level_char(s: &str, target: char) -> Option<usize> {
    let mut depth_paren = 0i32;
    let mut depth_brack = 0i32;
    let mut depth_brace = 0i32;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_str = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_str = Some(ch),
            '(' => depth_paren += 1,
            ')' => depth_paren -= 1,
            '[' => depth_brack += 1,
            ']' => depth_brack -= 1,
            '{' => depth_brace += 1,
            '}' => depth_brace -= 1,
            _ if ch == target && depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                return Some(idx);
            }
            _ => {}
        }
    }
    None
}

fn find_matching_ternary_colon(rest: &str) -> Option<usize> {
    let mut depth_paren = 0i32;
    let mut depth_brack = 0i32;
    let mut depth_brace = 0i32;
    let mut nested_q = 0i32;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if let Some(q) = in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_str = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_str = Some(ch),
            '(' => depth_paren += 1,
            ')' => depth_paren -= 1,
            '[' => depth_brack += 1,
            ']' => depth_brack -= 1,
            '{' => depth_brace += 1,
            '}' => depth_brace -= 1,
            '?' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                nested_q += 1;
            }
            ':' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                if nested_q > 0 {
                    nested_q -= 1;
                } else {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn rewrite_expr_ternary<F: Fn(&str) -> String>(expr: &str, leaf_fn: &F) -> String {
    let t = expr.trim();
    if let Some(q_idx) = find_top_level_char(t, '?') {
        let cond = t[..q_idx].trim();
        let rest = &t[q_idx + 1..];
        if let Some(c_idx) = find_matching_ternary_colon(rest) {
            let then_arm = rewrite_expr_ternary(&rest[..c_idx], leaf_fn);
            let else_arm = rewrite_expr_ternary(&rest[c_idx + 1..], leaf_fn);
            return format!("{cond} ? {then_arm} : {else_arm}");
        }
    }
    leaf_fn(expr)
}

fn rewrite_ref_expr_zero_to_null(expr: &str) -> String {
    rewrite_expr_ternary(expr, &|part| {
        if part.trim() == "0" {
            "null".to_owned()
        } else {
            part.trim().to_owned()
        }
    })
}

fn rewrite_return_exprs<F: Fn(&str) -> String>(stmts: &mut [JavaStmt], f: &F) {
    for st in stmts {
        match st {
            JavaStmt::Return(Some(expr)) => {
                let rewritten = f(expr);
                if rewritten != *expr {
                    *expr = rewritten;
                }
            }
            JavaStmt::Block(inner) | JavaStmt::Synchronized { body: inner, .. } => {
                rewrite_return_exprs(inner, f);
            }
            JavaStmt::If {
                then_body,
                else_body,
                ..
            } => {
                rewrite_return_exprs(then_body, f);
                rewrite_return_exprs(else_body, f);
            }
            JavaStmt::While { body, .. }
            | JavaStmt::DoWhile { body, .. }
            | JavaStmt::For { body, .. } => {
                rewrite_return_exprs(body, f);
            }
            JavaStmt::Switch {
                arms, default_body, ..
            } => {
                for (_, body) in arms {
                    rewrite_return_exprs(body, f);
                }
                if let Some(def) = default_body {
                    rewrite_return_exprs(def, f);
                }
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                rewrite_return_exprs(try_body, f);
                for (_, _, cbody) in catches {
                    rewrite_return_exprs(cbody, f);
                }
                if let Some(fb) = finally_body {
                    rewrite_return_exprs(fb, f);
                }
            }
            JavaStmt::DispatchFallback { cases, .. } => {
                for (_, cbody) in cases {
                    rewrite_return_exprs(cbody, f);
                }
            }
            JavaStmt::VarDecl { .. }
            | JavaStmt::ExprStmt(_)
            | JavaStmt::Return(None)
            | JavaStmt::Throw(_)
            | JavaStmt::Break(_)
            | JavaStmt::Continue(_) => {}
        }
    }
}

fn normalize_reference_null_returns(stmts: &mut [JavaStmt]) {
    rewrite_return_exprs(stmts, &|e| {
        if find_top_level_char(e.trim(), '?').is_some() || e.trim() == "0" {
            rewrite_ref_expr_zero_to_null(e)
        } else {
            e.to_owned()
        }
    });
}

fn collect_bool_and_const_int_vars(
    stmts: &[JavaStmt],
    bool_vars: &mut BTreeSet<String>,
    int_writes: &mut std::collections::BTreeMap<String, (usize, Option<String>)>,
    mutated_vars: &mut BTreeSet<String>,
) {
    fn mark_if_assignment(
        stmt: &str,
        int_writes: &mut std::collections::BTreeMap<String, (usize, Option<String>)>,
        mutated_vars: &mut BTreeSet<String>,
    ) {
        let t = stmt.trim();
        for op in ["++", "--"] {
            if let Some(id) = t.strip_prefix(op).or_else(|| t.strip_suffix(op)) {
                mutated_vars.insert(id.trim().to_owned());
                return;
            }
        }
        if let Some(eq) = find_top_level_char(t, '=') {
            let left = t[..eq].trim();
            let after_eq = t[eq + 1..].trim();
            let prev = left.chars().next_back();
            let is_comp = matches!(prev, Some('!' | '=' | '<' | '>')) || after_eq.starts_with('=');
            if !is_comp {
                if let Some(base) = left
                    .strip_suffix('+')
                    .or_else(|| left.strip_suffix('-'))
                    .or_else(|| left.strip_suffix('*'))
                    .or_else(|| left.strip_suffix('/'))
                    .or_else(|| left.strip_suffix('%'))
                    .or_else(|| left.strip_suffix('&'))
                    .or_else(|| left.strip_suffix('|'))
                    .or_else(|| left.strip_suffix('^'))
                {
                    mutated_vars.insert(base.trim().to_owned());
                } else {
                    let ent = int_writes
                        .entry(left.to_owned())
                        .or_insert_with(|| (0, None));
                    ent.0 += 1;
                    ent.1 = Some(after_eq.to_owned());
                }
            }
        }
    }

    for st in stmts {
        match st {
            JavaStmt::VarDecl { ty, name, init } => {
                if ty == "boolean" {
                    bool_vars.insert(name.clone());
                } else if ty == "int"
                    && let Some(rhs) = init
                {
                    let ent = int_writes.entry(name.clone()).or_insert_with(|| (0, None));
                    ent.0 += 1;
                    ent.1 = Some(rhs.trim().to_owned());
                }
            }
            JavaStmt::ExprStmt(s) => mark_if_assignment(s, int_writes, mutated_vars),
            JavaStmt::Block(inner) | JavaStmt::Synchronized { body: inner, .. } => {
                collect_bool_and_const_int_vars(inner, bool_vars, int_writes, mutated_vars);
            }
            JavaStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_bool_and_const_int_vars(then_body, bool_vars, int_writes, mutated_vars);
                collect_bool_and_const_int_vars(else_body, bool_vars, int_writes, mutated_vars);
            }
            JavaStmt::While { body, .. } | JavaStmt::DoWhile { body, .. } => {
                collect_bool_and_const_int_vars(body, bool_vars, int_writes, mutated_vars);
            }
            JavaStmt::For {
                init, step, body, ..
            } => {
                mark_if_assignment(init, int_writes, mutated_vars);
                mark_if_assignment(step, int_writes, mutated_vars);
                collect_bool_and_const_int_vars(body, bool_vars, int_writes, mutated_vars);
            }
            JavaStmt::Switch {
                arms, default_body, ..
            } => {
                for (_, body) in arms {
                    collect_bool_and_const_int_vars(body, bool_vars, int_writes, mutated_vars);
                }
                if let Some(def) = default_body {
                    collect_bool_and_const_int_vars(def, bool_vars, int_writes, mutated_vars);
                }
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                collect_bool_and_const_int_vars(try_body, bool_vars, int_writes, mutated_vars);
                for (_, _, cbody) in catches {
                    collect_bool_and_const_int_vars(cbody, bool_vars, int_writes, mutated_vars);
                }
                if let Some(fb) = finally_body {
                    collect_bool_and_const_int_vars(fb, bool_vars, int_writes, mutated_vars);
                }
            }
            JavaStmt::DispatchFallback { cases, .. } => {
                for (_, cbody) in cases {
                    collect_bool_and_const_int_vars(cbody, bool_vars, int_writes, mutated_vars);
                }
            }
            JavaStmt::Return(_)
            | JavaStmt::Throw(_)
            | JavaStmt::Break(_)
            | JavaStmt::Continue(_) => {}
        }
    }
}

fn rewrite_bool_expr_with_consts(
    expr: &str,
    const_bool_vars: &std::collections::BTreeMap<String, &'static str>,
) -> String {
    rewrite_expr_ternary(expr, &|part| {
        let t = part.trim();
        if t == "1" {
            "true".to_owned()
        } else if t == "0" {
            "false".to_owned()
        } else if let Some(&b) = const_bool_vars.get(t) {
            b.to_owned()
        } else {
            t.to_owned()
        }
    })
}

fn rewrite_bool_assignments_in_stmts(
    stmts: &mut [JavaStmt],
    bool_vars: &BTreeSet<String>,
    const_bool_vars: &std::collections::BTreeMap<String, &'static str>,
) {
    for st in stmts {
        match st {
            JavaStmt::VarDecl {
                ty,
                init: Some(expr),
                ..
            } if ty == "boolean" => {
                if find_top_level_char(expr.trim(), '?').is_some()
                    || matches!(expr.trim(), "0" | "1")
                    || const_bool_vars.contains_key(expr.trim())
                {
                    let rewritten = rewrite_bool_expr_with_consts(expr, const_bool_vars);
                    if rewritten != *expr {
                        *expr = rewritten;
                    }
                }
            }
            JavaStmt::ExprStmt(s) => {
                if let Some(eq) = find_top_level_char(s, '=') {
                    let lhs = s[..eq].trim();
                    let rhs = s[eq + 1..].trim();
                    let is_plain_assign = !rhs.starts_with('=')
                        && !matches!(
                            lhs.chars().next_back(),
                            Some(
                                '!' | '='
                                    | '<'
                                    | '>'
                                    | '+'
                                    | '-'
                                    | '*'
                                    | '/'
                                    | '%'
                                    | '&'
                                    | '|'
                                    | '^'
                            )
                        );
                    if is_plain_assign
                        && bool_vars.contains(lhs)
                        && (find_top_level_char(rhs, '?').is_some()
                            || matches!(rhs, "0" | "1")
                            || const_bool_vars.contains_key(rhs))
                    {
                        let rewritten = rewrite_bool_expr_with_consts(rhs, const_bool_vars);
                        if rewritten != rhs {
                            *s = format!("{lhs} = {rewritten}");
                        }
                    }
                }
            }
            JavaStmt::Block(inner) | JavaStmt::Synchronized { body: inner, .. } => {
                rewrite_bool_assignments_in_stmts(inner, bool_vars, const_bool_vars);
            }
            JavaStmt::If {
                then_body,
                else_body,
                ..
            } => {
                rewrite_bool_assignments_in_stmts(then_body, bool_vars, const_bool_vars);
                rewrite_bool_assignments_in_stmts(else_body, bool_vars, const_bool_vars);
            }
            JavaStmt::While { body, .. }
            | JavaStmt::DoWhile { body, .. }
            | JavaStmt::For { body, .. } => {
                rewrite_bool_assignments_in_stmts(body, bool_vars, const_bool_vars);
            }
            JavaStmt::Switch {
                arms, default_body, ..
            } => {
                for (_, body) in arms {
                    rewrite_bool_assignments_in_stmts(body, bool_vars, const_bool_vars);
                }
                if let Some(def) = default_body {
                    rewrite_bool_assignments_in_stmts(def, bool_vars, const_bool_vars);
                }
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                rewrite_bool_assignments_in_stmts(try_body, bool_vars, const_bool_vars);
                for (_, _, cbody) in catches {
                    rewrite_bool_assignments_in_stmts(cbody, bool_vars, const_bool_vars);
                }
                if let Some(fb) = finally_body {
                    rewrite_bool_assignments_in_stmts(fb, bool_vars, const_bool_vars);
                }
            }
            JavaStmt::DispatchFallback { cases, .. } => {
                for (_, cbody) in cases {
                    rewrite_bool_assignments_in_stmts(cbody, bool_vars, const_bool_vars);
                }
            }
            _ => {}
        }
    }
}

fn collect_const_bool_int_map(
    stmts: &[JavaStmt],
) -> (
    BTreeSet<String>,
    std::collections::BTreeMap<String, &'static str>,
) {
    let mut bool_vars = BTreeSet::new();
    let mut int_writes = std::collections::BTreeMap::new();
    let mut mutated_vars = BTreeSet::new();
    collect_bool_and_const_int_vars(stmts, &mut bool_vars, &mut int_writes, &mut mutated_vars);
    let mut const_bool = std::collections::BTreeMap::new();
    for (name, (count, rhs_opt)) in int_writes {
        if count == 1
            && !mutated_vars.contains(&name)
            && let Some(rhs) = rhs_opt
        {
            if rhs == "0" {
                const_bool.insert(name, "false");
            } else if rhs == "1" {
                const_bool.insert(name, "true");
            }
        }
    }
    (bool_vars, const_bool)
}

fn normalize_boolean_locals(stmts: &mut [JavaStmt], hoisted_decls: &[(String, String)]) {
    let (mut bool_vars, const_bool) = collect_const_bool_int_map(stmts);
    for (lname, lty) in hoisted_decls {
        if lty == "boolean" {
            bool_vars.insert(lname.clone());
        }
    }
    if bool_vars.is_empty() {
        return;
    }
    rewrite_bool_assignments_in_stmts(stmts, &bool_vars, &const_bool);
}

fn collect_all_catch_names(stmts: &[JavaStmt], out: &mut BTreeSet<String>) {
    for st in stmts {
        match st {
            JavaStmt::Block(b)
            | JavaStmt::Synchronized { body: b, .. }
            | JavaStmt::While { body: b, .. }
            | JavaStmt::DoWhile { body: b, .. }
            | JavaStmt::For { body: b, .. } => collect_all_catch_names(b, out),
            JavaStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_all_catch_names(then_body, out);
                collect_all_catch_names(else_body, out);
            }
            JavaStmt::Switch {
                arms, default_body, ..
            } => {
                for (_, b) in arms {
                    collect_all_catch_names(b, out);
                }
                if let Some(def) = default_body {
                    collect_all_catch_names(def, out);
                }
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                collect_all_catch_names(try_body, out);
                for (_, cname, cbody) in catches {
                    out.insert(cname.clone());
                    collect_all_catch_names(cbody, out);
                }
                if let Some(fb) = finally_body {
                    collect_all_catch_names(fb, out);
                }
            }
            JavaStmt::DispatchFallback { cases, .. } => {
                for (_, b) in cases {
                    collect_all_catch_names(b, out);
                }
            }
            JavaStmt::VarDecl { .. }
            | JavaStmt::ExprStmt(_)
            | JavaStmt::Return(_)
            | JavaStmt::Throw(_)
            | JavaStmt::Break(_)
            | JavaStmt::Continue(_) => {}
        }
    }
}

fn stmts_reference_ident_outside_own_catch(stmts: &[JavaStmt], ident: &str) -> bool {
    for st in stmts {
        let hit = match st {
            JavaStmt::Block(b) => stmts_reference_ident_outside_own_catch(b, ident),
            JavaStmt::VarDecl { init, .. } => init
                .as_deref()
                .is_some_and(|s| contains_java_ident(s, ident)),
            JavaStmt::ExprStmt(e) | JavaStmt::Throw(e) => contains_java_ident(e, ident),
            JavaStmt::Return(Some(e)) => contains_java_ident(e, ident),
            JavaStmt::Return(None) | JavaStmt::Break(_) | JavaStmt::Continue(_) => false,
            JavaStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                contains_java_ident(cond, ident)
                    || stmts_reference_ident_outside_own_catch(then_body, ident)
                    || stmts_reference_ident_outside_own_catch(else_body, ident)
            }
            JavaStmt::While { cond, body } | JavaStmt::DoWhile { body, cond } => {
                contains_java_ident(cond, ident)
                    || stmts_reference_ident_outside_own_catch(body, ident)
            }
            JavaStmt::For {
                init,
                cond,
                step,
                body,
            } => {
                contains_java_ident(init, ident)
                    || contains_java_ident(cond, ident)
                    || contains_java_ident(step, ident)
                    || stmts_reference_ident_outside_own_catch(body, ident)
            }
            JavaStmt::Synchronized { lock, body } => {
                contains_java_ident(lock, ident)
                    || stmts_reference_ident_outside_own_catch(body, ident)
            }
            JavaStmt::Switch {
                expr,
                arms,
                default_body,
            } => {
                contains_java_ident(expr, ident)
                    || arms
                        .iter()
                        .any(|(_, b)| stmts_reference_ident_outside_own_catch(b, ident))
                    || default_body
                        .as_deref()
                        .is_some_and(|b| stmts_reference_ident_outside_own_catch(b, ident))
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                stmts_reference_ident_outside_own_catch(try_body, ident)
                    || catches.iter().any(|(_, cname, cbody)| {
                        cname != ident && stmts_reference_ident_outside_own_catch(cbody, ident)
                    })
                    || finally_body
                        .as_deref()
                        .is_some_and(|b| stmts_reference_ident_outside_own_catch(b, ident))
            }
            JavaStmt::DispatchFallback { cases, .. } => cases
                .iter()
                .any(|(_, b)| stmts_reference_ident_outside_own_catch(b, ident)),
        };
        if hit {
            return true;
        }
    }
    false
}

fn rename_ident_in_stmts(stmts: &mut [JavaStmt], map: &BTreeMap<String, String>) {
    if map.is_empty() {
        return;
    }
    for st in stmts {
        match st {
            JavaStmt::Block(b) => rename_ident_in_stmts(b, map),
            JavaStmt::VarDecl { init, .. } => {
                if let Some(iv) = init {
                    *iv = substitute_java_idents(iv, map);
                }
            }
            JavaStmt::ExprStmt(e) | JavaStmt::Throw(e) => {
                *e = substitute_java_idents(e, map);
            }
            JavaStmt::Return(Some(e)) => {
                *e = substitute_java_idents(e, map);
            }
            JavaStmt::Return(None) | JavaStmt::Break(_) | JavaStmt::Continue(_) => {}
            JavaStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                *cond = substitute_java_idents(cond, map);
                rename_ident_in_stmts(then_body, map);
                rename_ident_in_stmts(else_body, map);
            }
            JavaStmt::While { cond, body } | JavaStmt::DoWhile { body, cond } => {
                *cond = substitute_java_idents(cond, map);
                rename_ident_in_stmts(body, map);
            }
            JavaStmt::For {
                init,
                cond,
                step,
                body,
            } => {
                *init = substitute_java_idents(init, map);
                *cond = substitute_java_idents(cond, map);
                *step = substitute_java_idents(step, map);
                rename_ident_in_stmts(body, map);
            }
            JavaStmt::Synchronized { lock, body } => {
                *lock = substitute_java_idents(lock, map);
                rename_ident_in_stmts(body, map);
            }
            JavaStmt::Switch {
                expr,
                arms,
                default_body,
            } => {
                *expr = substitute_java_idents(expr, map);
                for (_, b) in arms {
                    rename_ident_in_stmts(b, map);
                }
                if let Some(def) = default_body {
                    rename_ident_in_stmts(def, map);
                }
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                rename_ident_in_stmts(try_body, map);
                for (_, cname, cbody) in catches {
                    if map.contains_key(cname) {
                        let mut sub_map = map.clone();
                        sub_map.remove(cname);
                        rename_ident_in_stmts(cbody, &sub_map);
                    } else {
                        rename_ident_in_stmts(cbody, map);
                    }
                }
                if let Some(fb) = finally_body {
                    rename_ident_in_stmts(fb, map);
                }
            }
            JavaStmt::DispatchFallback { cases, .. } => {
                for (_, b) in cases {
                    rename_ident_in_stmts(b, map);
                }
            }
        }
    }
}

fn dedup_stmts_in_scope(
    stmts: &mut Vec<JavaStmt>,
    scope: &mut BTreeSet<String>,
    hoisted_types: &BTreeMap<String, String>,
    counter: &mut usize,
) {
    let mut i = 0usize;
    while i < stmts.len() {
        match &mut stmts[i] {
            JavaStmt::VarDecl { ty: _, name, init } => {
                if scope.contains(name) {
                    if let Some(iv) = init.take() {
                        let lhs = name.clone();
                        stmts[i] = JavaStmt::ExprStmt(format!("{lhs} = {iv}"));
                        i += 1;
                    } else {
                        stmts.remove(i);
                    }
                } else {
                    scope.insert(name.clone());
                    i += 1;
                }
            }
            JavaStmt::Block(b)
            | JavaStmt::Synchronized { body: b, .. }
            | JavaStmt::While { body: b, .. }
            | JavaStmt::DoWhile { body: b, .. } => {
                let mut sub = scope.clone();
                dedup_stmts_in_scope(b, &mut sub, hoisted_types, counter);
                i += 1;
            }
            JavaStmt::For { init, body, .. } => {
                let mut sub = scope.clone();
                if let Some((lhs, rhs)) = parse_plain_assign(init)
                    && let Some((ty_part, var_name)) = lhs.rsplit_once(' ')
                    && !ty_part.trim().is_empty()
                    && is_simple_java_ident(var_name)
                {
                    if sub.contains(var_name) {
                        *init = format!("{var_name} = {rhs}");
                    } else {
                        sub.insert(var_name.to_owned());
                    }
                }
                dedup_stmts_in_scope(body, &mut sub, hoisted_types, counter);
                i += 1;
            }
            JavaStmt::If {
                then_body,
                else_body,
                ..
            } => {
                let mut tsub = scope.clone();
                dedup_stmts_in_scope(then_body, &mut tsub, hoisted_types, counter);
                let mut esub = scope.clone();
                dedup_stmts_in_scope(else_body, &mut esub, hoisted_types, counter);
                i += 1;
            }
            JavaStmt::Switch {
                arms, default_body, ..
            } => {
                for (_, b) in arms {
                    let mut asub = scope.clone();
                    dedup_stmts_in_scope(b, &mut asub, hoisted_types, counter);
                }
                if let Some(def) = default_body {
                    let mut dsub = scope.clone();
                    dedup_stmts_in_scope(def, &mut dsub, hoisted_types, counter);
                }
                i += 1;
            }
            JavaStmt::DispatchFallback { cases, .. } => {
                for (_, b) in cases {
                    let mut csub = scope.clone();
                    dedup_stmts_in_scope(b, &mut csub, hoisted_types, counter);
                }
                i += 1;
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                let mut tsub = scope.clone();
                dedup_stmts_in_scope(try_body, &mut tsub, hoisted_types, counter);
                for (cty, cname, cbody) in catches {
                    let mut cscope = scope.clone();
                    if cscope.contains(cname) {
                        let old_name = cname.clone();
                        let fresh = loop {
                            *counter += 1;
                            let cand = format!("{old_name}_c{}", *counter);
                            if !cscope.contains(&cand) {
                                break cand;
                            }
                        };
                        let mut rename_map = BTreeMap::new();
                        rename_map.insert(old_name.clone(), fresh.clone());
                        rename_ident_in_stmts(cbody, &rename_map);
                        if let Some(hty) = hoisted_types.get(&old_name)
                            && (hty == "Throwable" || hty == "Object" || hty == cty)
                            && !matches!(
                                cbody.last(),
                                Some(JavaStmt::Return(_) | JavaStmt::Throw(_))
                            )
                        {
                            cbody.insert(0, JavaStmt::ExprStmt(format!("{old_name} = {fresh}")));
                        }
                        *cname = fresh.clone();
                        cscope.insert(fresh);
                    } else {
                        cscope.insert(cname.clone());
                    }
                    dedup_stmts_in_scope(cbody, &mut cscope, hoisted_types, counter);
                }
                if let Some(fb) = finally_body {
                    let mut fsub = scope.clone();
                    dedup_stmts_in_scope(fb, &mut fsub, hoisted_types, counter);
                }
                i += 1;
            }
            JavaStmt::ExprStmt(_)
            | JavaStmt::Return(_)
            | JavaStmt::Throw(_)
            | JavaStmt::Break(_)
            | JavaStmt::Continue(_) => {
                i += 1;
            }
        }
    }
}

fn dedup_scoped_variables(
    stmts: &mut Vec<JavaStmt>,
    param_names: &BTreeSet<String>,
    hoisted_decls: &mut Vec<(String, String)>,
) {
    let mut all_catch_names = BTreeSet::new();
    collect_all_catch_names(stmts, &mut all_catch_names);
    hoisted_decls.retain(|(lname, _)| {
        !all_catch_names.contains(lname) || stmts_reference_ident_outside_own_catch(stmts, lname)
    });

    let mut body_preview = String::new();
    format_stmts(stmts, 0, &mut body_preview);

    let mut root_scope = param_names.clone();
    let mut hoisted_types = BTreeMap::new();
    for (lname, lty) in hoisted_decls.iter() {
        if contains_java_ident(&body_preview, lname) {
            root_scope.insert(lname.clone());
            hoisted_types.insert(lname.clone(), lty.clone());
        }
    }
    let mut counter = 0usize;
    dedup_stmts_in_scope(stmts, &mut root_scope, &hoisted_types, &mut counter);
}

fn normalize_boolean_returns(stmts: &mut [JavaStmt]) {
    let (_, const_bool) = collect_const_bool_int_map(stmts);
    rewrite_return_exprs(stmts, &|e| {
        if find_top_level_char(e.trim(), '?').is_some()
            || matches!(e.trim(), "0" | "1")
            || const_bool.contains_key(e.trim())
        {
            rewrite_bool_expr_with_consts(e, &const_bool)
        } else {
            e.to_owned()
        }
    });
}

fn contains_java_ident(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(ident) {
        let pos = start + rel;
        let end = pos + ident.len();
        let left_ok = pos == 0 || !is_word(bytes[pos - 1]);
        let right_ok = end >= bytes.len() || !is_word(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn split_top_level_csv(inner: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut depth_paren = 0i32;
    let mut depth_brack = 0i32;
    let mut depth_brace = 0i32;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    let mut cur_start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if let Some(q) = in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_str = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_str = Some(ch),
            '(' => depth_paren += 1,
            ')' => depth_paren -= 1,
            '[' => depth_brack += 1,
            ']' => depth_brack -= 1,
            '{' => depth_brace += 1,
            '}' => depth_brace -= 1,
            ',' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                args.push(inner[cur_start..idx].trim().to_owned());
                cur_start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[cur_start..].trim();
    if !tail.is_empty() || !args.is_empty() {
        args.push(tail.to_owned());
    }
    args
}

fn parse_new_enum_call(expr: &str) -> Option<(String, Vec<String>)> {
    let trimmed = expr.trim();
    let rest = trimmed.strip_prefix("new ")?.trim_start();
    let open_idx = rest.find('(')?;
    let ctor_ty = rest[..open_idx].trim();
    if ctor_ty.is_empty() || ctor_ty.contains(['[', '{', ';']) || !trimmed.ends_with(')') {
        return None;
    }
    let inner = &rest[open_idx + 1..rest.len() - 1];
    let args = split_top_level_csv(inner);
    if args.len() < 2 {
        return None;
    }
    let name_arg = args[0].trim();
    if name_arg.len() < 2 || !name_arg.starts_with('"') || !name_arg.ends_with('"') {
        return None;
    }
    let raw_name = &name_arg[1..name_arg.len() - 1];
    let extra = args[2..].iter().map(|s| s.trim().to_owned()).collect();
    Some((sanitize_java_ident(raw_name), extra))
}

fn extract_and_clean_enum_clinit(
    stmts: &mut Vec<JavaStmt>,
    enum_field_set: &BTreeSet<String>,
    out_consts: &mut Vec<(String, Vec<String>)>,
) {
    let mut cand_new: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    let mut cand_arr: BTreeMap<String, usize> = BTreeMap::new();
    let mut drop_indices: BTreeSet<usize> = BTreeSet::new();
    let mut seen_consts: BTreeSet<String> = out_consts.iter().map(|(n, _)| n.clone()).collect();

    for (idx, stmt) in stmts.iter().enumerate() {
        match stmt {
            JavaStmt::VarDecl {
                name,
                init: Some(iv),
                ..
            } => {
                if let Some((_cname, extra)) = parse_new_enum_call(iv) {
                    cand_new.insert(name.clone(), (idx, extra));
                } else if iv.trim_start().starts_with("new ") && iv.contains("[]") {
                    cand_arr.insert(name.clone(), idx);
                }
            }
            JavaStmt::ExprStmt(expr) => {
                if let Some((lhs_raw, rhs_raw)) = expr.split_once(" = ") {
                    let lhs = lhs_raw.trim();
                    let rhs = rhs_raw.trim();
                    if enum_field_set.contains(lhs) {
                        let extra_opt = if let Some((def_idx, extra)) = cand_new.get(rhs) {
                            drop_indices.insert(*def_idx);
                            Some(extra.clone())
                        } else if let Some((_cname, extra)) = parse_new_enum_call(rhs) {
                            Some(extra)
                        } else {
                            None
                        };
                        if let Some(extra) = extra_opt {
                            if seen_consts.insert(lhs.to_owned()) {
                                out_consts.push((lhs.to_owned(), extra));
                            }
                            drop_indices.insert(idx);
                        }
                    } else if lhs == "$VALUES" || lhs == "ENUM$VALUES" {
                        if let Some(&arr_idx) = cand_arr.get(rhs) {
                            drop_indices.insert(arr_idx);
                        }
                        drop_indices.insert(idx);
                    } else if !lhs.contains(['.', '[', ' ']) {
                        if let Some((_cname, extra)) = parse_new_enum_call(rhs) {
                            cand_new.insert(lhs.to_owned(), (idx, extra));
                        } else if rhs.starts_with("new ") && rhs.contains("[]") {
                            cand_arr.insert(lhs.to_owned(), idx);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !drop_indices.is_empty() {
        let mut keep = Vec::with_capacity(stmts.len());
        for (idx, stmt) in stmts.drain(..).enumerate() {
            if !drop_indices.contains(&idx) {
                keep.push(stmt);
            }
        }
        *stmts = keep;
    }
}

fn collect_clinit_assigned_fields(stmts: &[JavaStmt], out: &mut BTreeSet<String>) {
    for st in stmts {
        if let JavaStmt::ExprStmt(expr) = st
            && let Some((lhs, _)) = expr.split_once(" = ")
        {
            let lhs_t = lhs.trim();
            if !lhs_t.is_empty() && !lhs_t.contains(['.', '[', ' ']) {
                out.insert(lhs_t.to_owned());
            }
        }
    }
}

fn format_stmts(stmts: &[JavaStmt], indent: usize, out: &mut String) {
    let pad = "    ".repeat(indent);
    for st in stmts {
        match st {
            JavaStmt::Block(inner) => {
                let _ = writeln!(out, "{pad}{{");
                format_stmts(inner, indent + 1, out);
                let _ = writeln!(out, "{pad}}}");
            }
            JavaStmt::VarDecl { ty, name, init } => {
                if let Some(iv) = init {
                    let _ = writeln!(out, "{pad}{ty} {name} = {iv};");
                } else {
                    let _ = writeln!(out, "{pad}{ty} {name};");
                }
            }
            JavaStmt::ExprStmt(e) => {
                if e.starts_with("/*") && e.ends_with("*/") {
                    let _ = writeln!(out, "{pad}{e}");
                } else {
                    let _ = writeln!(out, "{pad}{e};");
                }
            }
            JavaStmt::Return(None) => {
                let _ = writeln!(out, "{pad}return;");
            }
            JavaStmt::Return(Some(v)) => {
                let _ = writeln!(out, "{pad}return {v};");
            }
            JavaStmt::Throw(e) => {
                let _ = writeln!(out, "{pad}throw {e};");
            }
            JavaStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let _ = writeln!(out, "{pad}if ({cond}) {{");
                format_stmts(then_body, indent + 1, out);
                let mut cur_else = else_body.as_slice();
                while cur_else.len() == 1
                    && let JavaStmt::If {
                        cond: ec,
                        then_body: et,
                        else_body: ee,
                    } = &cur_else[0]
                {
                    let _ = writeln!(out, "{pad}}} else if ({ec}) {{");
                    format_stmts(et, indent + 1, out);
                    cur_else = ee.as_slice();
                }
                if !cur_else.is_empty() {
                    let _ = writeln!(out, "{pad}}} else {{");
                    format_stmts(cur_else, indent + 1, out);
                }
                let _ = writeln!(out, "{pad}}}");
            }
            JavaStmt::While { cond, body } => {
                let _ = writeln!(out, "{pad}while ({cond}) {{");
                format_stmts(body, indent + 1, out);
                let _ = writeln!(out, "{pad}}}");
            }
            JavaStmt::DoWhile { body, cond } => {
                let _ = writeln!(out, "{pad}do {{");
                format_stmts(body, indent + 1, out);
                let _ = writeln!(out, "{pad}}} while ({cond});");
            }
            JavaStmt::For {
                init,
                cond,
                step,
                body,
            } => {
                let _ = writeln!(out, "{pad}for ({init}; {cond}; {step}) {{");
                format_stmts(body, indent + 1, out);
                let _ = writeln!(out, "{pad}}}");
            }
            JavaStmt::Switch {
                expr,
                arms,
                default_body,
            } => {
                let _ = writeln!(out, "{pad}switch ({expr}) {{");
                for (vals, body) in arms {
                    for v in vals {
                        let _ = writeln!(out, "{pad}    case {v}:");
                    }
                    format_stmts(body, indent + 2, out);
                }
                if let Some(def) = default_body {
                    let _ = writeln!(out, "{pad}    default:");
                    format_stmts(def, indent + 2, out);
                }
                let _ = writeln!(out, "{pad}}}");
            }
            JavaStmt::TryCatch {
                try_body,
                catches,
                finally_body,
            } => {
                let _ = writeln!(out, "{pad}try {{");
                format_stmts(try_body, indent + 1, out);
                for (ex_ty, ex_name, cbody) in catches {
                    let _ = writeln!(out, "{pad}}} catch ({ex_ty} {ex_name}) {{");
                    format_stmts(cbody, indent + 1, out);
                }
                if let Some(fb) = finally_body {
                    let _ = writeln!(out, "{pad}}} finally {{");
                    format_stmts(fb, indent + 1, out);
                }
                let _ = writeln!(out, "{pad}}}");
            }
            JavaStmt::Synchronized { lock, body } => {
                let _ = writeln!(out, "{pad}synchronized ({lock}) {{");
                format_stmts(body, indent + 1, out);
                let _ = writeln!(out, "{pad}}}");
            }
            JavaStmt::Break(None) => {
                let _ = writeln!(out, "{pad}break;");
            }
            JavaStmt::Break(Some(lbl)) => {
                let _ = writeln!(out, "{pad}break {lbl};");
            }
            JavaStmt::Continue(None) => {
                let _ = writeln!(out, "{pad}continue;");
            }
            JavaStmt::Continue(Some(lbl)) => {
                let _ = writeln!(out, "{pad}continue {lbl};");
            }
            JavaStmt::DispatchFallback {
                init_pc,
                label,
                cases,
            } => {
                let _ = writeln!(out, "{pad}int _pc = {init_pc};");
                let _ = writeln!(out, "{pad}{label}: while (true) {{");
                let _ = writeln!(out, "{pad}    switch (_pc) {{");
                for (cid, body) in cases {
                    let _ = writeln!(out, "{pad}        case {cid}:");
                    format_stmts(body, indent + 3, out);
                }
                let _ = writeln!(out, "{pad}        default:");
                let _ = writeln!(out, "{pad}            break {label};");
                let _ = writeln!(out, "{pad}    }}");
                let _ = writeln!(out, "{pad}}}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Single Class Reconstruction & Rendering
// ---------------------------------------------------------------------------

fn format_encoded_const(
    c: &DalvikEncodedConst,
    expected: &JavaType,
    imp: &mut ImportTable,
) -> String {
    match c {
        DalvikEncodedConst::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        DalvikEncodedConst::Byte(v) => format!("{v}"),
        DalvikEncodedConst::Short(v) => format!("{v}"),
        DalvikEncodedConst::Char(v) => {
            if (0x20..=0x7e).contains(v) {
                let ch = (*v as u8) as char;
                match ch {
                    '\'' => "'\\''".to_owned(),
                    '\\' => "'\\\\'".to_owned(),
                    _ => format!("'{ch}'"),
                }
            } else {
                format!("'\\u{v:04x}'")
            }
        }
        DalvikEncodedConst::Int(v) => {
            if *expected == JavaType::Boolean {
                if *v == 0 { "false" } else { "true" }.to_owned()
            } else {
                format!("{v}")
            }
        }
        DalvikEncodedConst::Long(v) => format!("{v}L"),
        DalvikEncodedConst::Float(bits) => {
            let f = f32::from_bits(*bits);
            if f.is_nan() {
                "Float.NaN".to_owned()
            } else if f.is_infinite() {
                if f.is_sign_positive() {
                    "Float.POSITIVE_INFINITY".to_owned()
                } else {
                    "Float.NEGATIVE_INFINITY".to_owned()
                }
            } else {
                let s = format!("{f}");
                if s.contains('.') || s.contains('e') || s.contains('E') {
                    format!("{s}f")
                } else {
                    format!("{s}.0f")
                }
            }
        }
        DalvikEncodedConst::Double(bits) => {
            let d = f64::from_bits(*bits);
            if d.is_nan() {
                "Double.NaN".to_owned()
            } else if d.is_infinite() {
                if d.is_sign_positive() {
                    "Double.POSITIVE_INFINITY".to_owned()
                } else {
                    "Double.NEGATIVE_INFINITY".to_owned()
                }
            } else {
                let s = format!("{d}");
                if s.contains('.') || s.contains('e') || s.contains('E') {
                    s
                } else {
                    format!("{s}.0")
                }
            }
        }
        DalvikEncodedConst::String(s) => escape_java_string(s),
        DalvikEncodedConst::Type(desc) => {
            let jt = JavaType::from_descriptor(desc);
            format!("{}.class", imp.render_type(&jt))
        }
        DalvikEncodedConst::Null => "null".to_owned(),
    }
}

fn access_modifiers(flags: u32, for_field: bool, is_interface: bool) -> String {
    let mut parts = Vec::new();
    if flags & 0x0001 != 0 {
        parts.push("public");
    } else if flags & 0x0002 != 0 {
        parts.push("private");
    } else if flags & 0x0004 != 0 {
        parts.push("protected");
    }
    if flags & 0x0008 != 0 {
        parts.push("static");
    }
    if flags & 0x0010 != 0 {
        parts.push("final");
    }
    if for_field {
        if flags & 0x0040 != 0 {
            parts.push("volatile");
        }
        if flags & 0x0080 != 0 {
            parts.push("transient");
        }
    } else {
        if flags & 0x0400 != 0 && !is_interface {
            parts.push("abstract");
        }
        if flags & 0x0100 != 0 {
            parts.push("native");
        }
        if (flags & 0x0020 != 0) || (flags & 0x20000 != 0) {
            parts.push("synchronized");
        }
    }
    parts.join(" ")
}

fn scan_jca_crypto_in_method(blocks: &[BasicBlock]) -> Vec<&'static str> {
    let mut found = BTreeSet::new();
    fn visit_e(e: &Expr, out: &mut BTreeSet<&'static str>) {
        match e {
            Expr::Call {
                owner_internal,
                args,
                receiver,
                ..
            } => {
                if owner_internal.starts_with("java/security/MessageDigest") {
                    out.insert("MessageDigest");
                } else if owner_internal.starts_with("javax/crypto/Cipher") {
                    out.insert("Cipher");
                } else if owner_internal.starts_with("javax/crypto/Mac") {
                    out.insert("HMAC/Mac");
                } else if owner_internal.starts_with("java/security/Signature") {
                    out.insert("Signature");
                } else if owner_internal.starts_with("javax/crypto/spec/SecretKeySpec") {
                    out.insert("SecretKeySpec");
                }
                if let Some(r) = receiver.as_ref() {
                    visit_e(r, out);
                }
                for a in args {
                    visit_e(a, out);
                }
            }
            Expr::StrLit(s) => {
                let u = s.to_ascii_uppercase();
                if u.starts_with("AES/") || u == "AES" {
                    out.insert("AES");
                } else if u == "SHA-256" || u == "SHA256" {
                    out.insert("SHA-256");
                } else if u == "MD5" {
                    out.insert("MD5");
                } else if u.starts_with("HMACSHA") {
                    out.insert("HMAC");
                }
            }
            Expr::ArrayGet { arr, idx, .. }
            | Expr::Bin {
                lhs: arr, rhs: idx, ..
            } => {
                visit_e(arr, out);
                visit_e(idx, out);
            }
            Expr::NewObj { args, .. }
            | Expr::NewArrayInit { elems: args, .. }
            | Expr::StringConcat { parts: args } => {
                for a in args {
                    visit_e(a, out);
                }
            }
            _ => {}
        }
    }
    for blk in blocks {
        for op in &blk.ops {
            match op {
                BlockOp::AssignReg { rhs, .. } | BlockOp::AssignSsa { rhs, .. } => {
                    visit_e(rhs, &mut found);
                }
                BlockOp::Eval(e) | BlockOp::StaticPut { val: e, .. } => visit_e(e, &mut found),
                BlockOp::FieldPut { obj, val, .. } => {
                    visit_e(obj, &mut found);
                    visit_e(val, &mut found);
                }
                BlockOp::ArrayPut { arr, idx, val, .. } => {
                    visit_e(arr, &mut found);
                    visit_e(idx, &mut found);
                    visit_e(val, &mut found);
                }
                _ => {}
            }
        }
    }
    found.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn decompile_single_class(
    dex_bytes: &[u8],
    refs: &DalvikReferences<'_>,
    cls: &DexClass,
    disposition: &ItemDisposition,
    lineage: &LineageGraph,
    oss_report: &OssResolutionReport,
    max_methods: usize,
    opts: &JavaDecompileOptions,
    link_ctx: &JavaLinkContext,
    res_lookup: &ResourceNameIndex,
    dex_sha256: &str,
    suggestions: &mut Vec<SymbolSuggestion>,
) -> Option<DecompiledJavaClass> {
    let desc = cls.descriptor.value.as_str();
    let internal = desc.trim_start_matches('L').trim_end_matches(';');
    let java_name = descriptor_to_java_fqn(desc);
    let relative_path = class_relative_java_path(desc);
    let semantic = link_ctx.apply_semantic_names;

    let mut imp = ImportTable::new(internal, link_ctx.app_package.as_deref());
    let (cls_sig_opt, method_sigs) = refs.class_and_method_signatures(cls);
    let fields: Vec<DalvikFieldDef> = refs.class_fields(cls);

    // Pre-pass: gather field/method output buffers before emitting `package`/`import` header!
    let is_interface = (cls.access_flags & 0x0200) != 0;
    let is_annotation = (cls.access_flags & 0x2000) != 0;
    let is_enum = (cls.access_flags & 0x4000) != 0;
    for f in &fields {
        if is_enum
            && ((f.access_flags & 0x1000) != 0 || f.name == "$VALUES" || f.name == "ENUM$VALUES")
        {
            continue;
        }
        imp.shadowed_names.insert(sanitize_java_ident(&f.name));
    }

    let mut cls_mods = Vec::new();
    if (cls.access_flags & 0x0001) != 0 {
        cls_mods.push("public");
    } else if (cls.access_flags & 0x0002) != 0 {
        cls_mods.push("private");
    } else if (cls.access_flags & 0x0004) != 0 {
        cls_mods.push("protected");
    }
    if (cls.access_flags & 0x0008) != 0 && internal.contains('$') {
        cls_mods.push("static");
    }
    if !is_interface && !is_annotation && !is_enum {
        if (cls.access_flags & 0x0400) != 0 {
            cls_mods.push("abstract");
        }
        if (cls.access_flags & 0x0010) != 0 {
            cls_mods.push("final");
        }
    }
    let kind_kw = if is_annotation {
        "@interface"
    } else if is_interface {
        "interface"
    } else if is_enum {
        "enum"
    } else {
        "class"
    };

    let (_, raw_cls_simple) = internal.rsplit_once('/').unwrap_or(("", internal));
    let simple_cls_name = raw_cls_simple
        .split('$')
        .filter(|s| !s.is_empty())
        .map(sanitize_java_ident)
        .collect::<Vec<_>>()
        .join("_");

    // Superclass & interfaces
    let super_desc = cls
        .superclass_type_index
        .and_then(|ti| refs.type_descriptor(ti, 0).ok())
        .map(|n| n.value);
    let iface_descs = refs.class_interfaces(cls);

    let (formal_cls_params, super_clause, impl_clause) = if let Some(ref sig) = cls_sig_opt
        && let Some((fp, sup, ifaces)) = parse_class_generic_sig(sig, &mut imp)
    {
        let sup_out = if sup == "Object" || is_interface || is_enum || is_annotation {
            String::new()
        } else {
            format!(" extends {sup}")
        };
        let impl_clean: Vec<String> = if is_annotation {
            ifaces
                .into_iter()
                .filter(|x| x != "Annotation" && x != "java.lang.annotation.Annotation")
                .collect()
        } else {
            ifaces
        };
        let impl_out = if impl_clean.is_empty() {
            String::new()
        } else if is_interface {
            format!(" extends {}", impl_clean.join(", "))
        } else {
            format!(" implements {}", impl_clean.join(", "))
        };
        (fp, sup_out, impl_out)
    } else {
        let sup_out = if let Some(ref sd) = super_desc
            && sd != "Ljava/lang/Object;"
            && !(is_enum && sd == "Ljava/lang/Enum;")
            && !is_interface
            && !is_annotation
        {
            let jt = JavaType::from_descriptor(sd);
            format!(" extends {}", imp.render_type(&jt))
        } else {
            String::new()
        };
        let mut rendered_ifaces = Vec::new();
        for idesc in &iface_descs {
            if is_annotation && idesc == "Ljava/lang/annotation/Annotation;" {
                continue;
            }
            let jt = JavaType::from_descriptor(idesc);
            rendered_ifaces.push(imp.render_type(&jt));
        }
        let impl_out = if rendered_ifaces.is_empty() {
            String::new()
        } else if is_interface {
            format!(" extends {}", rendered_ifaces.join(", "))
        } else {
            format!(" implements {}", rendered_ifaces.join(", "))
        };
        (String::new(), sup_out, impl_out)
    };

    let mut enum_field_names: Vec<String> = Vec::new();
    let mut enum_field_set: BTreeSet<String> = BTreeSet::new();
    if is_enum {
        for f in &fields {
            if (f.access_flags & 0x4000) != 0 {
                let cname = sanitize_java_ident(&f.name);
                if enum_field_set.insert(cname.clone()) {
                    enum_field_names.push(cname);
                }
            }
        }
    }
    let mut enum_clinit_consts: Vec<(String, Vec<String>)> = Vec::new();
    let mut enum_ctor_extra_descs: Vec<Vec<String>> = Vec::new();
    let mut clinit_assigned_fields: BTreeSet<String> = BTreeSet::new();

    // Collect defined methods across pages
    let mut defined_methods = Vec::new();
    let mut start = 0usize;
    loop {
        let page = dex::class_methods(dex_bytes, cls.index, start, 64);
        let Some(mp) = page.methods else {
            break;
        };
        defined_methods.extend(mp.items);
        let Some(ns) = mp.next_start else {
            break;
        };
        start = ns;
        if defined_methods.len() >= max_methods {
            break;
        }
    }

    let mut methods_buf = String::new();
    let mut methods_decompiled = 0usize;
    let mut jni_links_annotated = 0usize;
    let mut resource_refs_resolved = 0usize;
    let mut crypto_annotations = 0usize;
    let mut fallback_dispatch_methods = 0usize;
    let mut all_class_crypto: Vec<String> = Vec::new();
    let super_is_object = super_desc.as_deref() == Some("Ljava/lang/Object;");

    for m in defined_methods.into_iter().take(max_methods) {
        if let Some(ref mf) = opts.method_filter
            && !m.method.name.value.contains(mf)
        {
            continue;
        }
        if opts.hide_synthetic && ((m.access_flags & 0x1000) != 0 || (m.access_flags & 0x0040) != 0)
        {
            continue;
        }
        if (m.access_flags & 0x1040) == 0x1040 {
            continue;
        }

        let is_ctor = m.method.name.value == "<init>";
        let is_clinit = m.method.name.value == "<clinit>";
        let is_native = (m.access_flags & 0x0100) != 0;
        let is_abstract = (m.access_flags & 0x0400) != 0;
        let pdescs = refs.full_parameter_descriptors(m.method.parameters_offset);
        if is_enum {
            let is_static_m = (m.access_flags & 0x0008) != 0;
            let is_synth_values =
                (is_static_m && m.method.name.value == "values" && pdescs.is_empty())
                    || (is_static_m
                        && m.method.name.value == "valueOf"
                        && pdescs.len() == 1
                        && pdescs[0] == "Ljava/lang/String;")
                    || m.method.name.value == "$values"
                    || ((m.access_flags & 0x1000) != 0
                        && m.method.name.value.contains("values")
                        && pdescs.is_empty());
            if is_synth_values {
                continue;
            }
        }

        // Check JNI bridge linking
        let short_jni = format!(
            "Java_{}_{}",
            jni_mangle(internal),
            jni_mangle(&m.method.name.value)
        );
        let overload_jni = format!(
            "{}__{}",
            short_jni,
            pdescs.iter().map(|d| jni_mangle(d)).collect::<String>()
        );
        let jni_hit = link_ctx
            .jni_targets
            .get(&overload_jni)
            .or_else(|| link_ctx.jni_targets.get(&short_jni));

        // Decode bytecode rows first (if any) so we have debug param names and AST!
        let mut raw_rows: Vec<DexInstruction> = Vec::new();
        let mut decoded_code_item: Option<DexCodeItem> = None;
        let mut fully_decoded = false;
        if m.code_item_offset.is_some() {
            let locator_page =
                dex::visit_method(dex_bytes, cls.index, m.method.index, MAX_METHOD_ROWS, |r| {
                    raw_rows.push(r);
                    Ok::<(), ()>(())
                })
                .ok();
            if let Some((ip, _)) = locator_page {
                decoded_code_item = ip.code_item;
                fully_decoded = ip.issue.is_none();
            }
        }

        let (param_dbg, local_dbg) = decoded_code_item
            .as_ref()
            .map(|ci| refs.debug_names(ci))
            .unwrap_or_default();

        // Build parameter types & names
        let m_sig = method_sigs.get(&m.method.index);
        let parsed_sig = m_sig.and_then(|s| parse_method_generic_sig(s, &mut imp));
        let (formal_m_params, sig_param_types, sig_ret_type) = match parsed_sig {
            Some((fp, pts, rt)) if pts.len() == pdescs.len() => (fp, Some(pts), Some(rt)),
            _ => (String::new(), None, None),
        };

        let mut body_vars_info: Option<MethodVarInfo> = None;
        let mut body_blocks: Vec<BasicBlock> = Vec::new();
        let mut body_jca_crypto: Vec<&'static str> = Vec::new();

        let ov_prov = if !is_ctor && !is_clinit {
            lineage.resolve_override(&java_name, &m.method.name.value, pdescs.len(), None)
        } else {
            None
        };
        let canon_params = ov_prov
            .as_ref()
            .map(|ov| ov.canonical_param_names.as_slice());

        let mut encrypted_bytecode_diag: Option<(usize, usize)> = None;
        if let Some(ref ci) = decoded_code_item
            && !raw_rows.is_empty()
        {
            let code_start = ci.instruction_bytes_offset;
            let code_end = code_start + ci.instruction_code_units * 2;
            if let Some(code_slice) = dex_bytes.get(code_start..code_end) {
                if let Some(diag) = detect_encrypted_dalvik_method(code_slice, ci, &raw_rows) {
                    encrypted_bytecode_diag = Some(diag);
                } else {
                    let flow = dalvik_flow::analyze(code_slice, &raw_rows, fully_decoded);
                    let ex = dalvik_exceptions::analyze(
                        dex_bytes,
                        ci,
                        &raw_rows,
                        &flow.transfers,
                        fully_decoded,
                        refs,
                    );
                    let lifted =
                        lift_method_rows(code_slice, ci, &m, &raw_rows, &flow, Some(&ex), refs);
                    let mut blocks = build_cfg(&lifted, Some(&ex), &raw_rows, refs);
                    fold_and_inline_blocks(&mut blocks);
                    body_jca_crypto = scan_jca_crypto_in_method(&blocks);
                    let vinfo = analyze_method_variables(
                        &blocks,
                        ci,
                        &m,
                        &pdescs,
                        &param_dbg,
                        &local_dbg,
                        canon_params,
                        semantic,
                    );
                    body_blocks = blocks;
                    body_vars_info = Some(vinfo);
                }
            }
        }

        // Render method body (for non-abstract, non-native methods)
        let mut body_str = String::new();
        let mut used_param_names = BTreeSet::new();
        let mut param_decl_list = Vec::new();
        let mut local_names_in_method = BTreeSet::new();
        let mut method_res_names: Vec<String> = Vec::new();

        if let Some(ref vinfo) = body_vars_info {
            let is_static = (m.access_flags & 0x0008) != 0;
            let first_p = decoded_code_item
                .as_ref()
                .map_or(0, |ci| ci.registers_size.saturating_sub(ci.ins_size));
            let mut slot = if is_static { first_p } else { first_p + 1 };
            for (pi, pdesc) in pdescs.iter().enumerate() {
                let pty = JavaType::from_descriptor(pdesc);
                let wide = pty.is_wide();
                let pname = vinfo
                    .param_regs
                    .get(&slot)
                    .map(|(n, _)| n.clone())
                    .unwrap_or_else(|| format!("arg{pi}"));
                let pty_str = sig_param_types
                    .as_ref()
                    .and_then(|v| v.get(pi).cloned())
                    .unwrap_or_else(|| imp.render_local_decl_type(&pty));
                local_names_in_method.insert(pname.clone());
                param_decl_list.push(format!("{pty_str} {pname}"));
                slot += if wide { 2 } else { 1 };
            }
            let mut hoisted_decls: Vec<(String, String)> = Vec::new();
            for (wid, (lname, _)) in vinfo.local_webs.iter().enumerate() {
                local_names_in_method.insert(lname.clone());
                if vinfo.hoisted_webs.contains(&wid) {
                    let lty = imp.render_local_decl_type(&vinfo.local_webs[wid].1);
                    hoisted_decls.push((lname.clone(), lty));
                }
            }

            let mut pctx = PrintCtx {
                imp: &mut imp,
                vars: vinfo,
                res_lookup,
                current_internal: internal,
                local_var_names: local_names_in_method,
                declared_webs: BTreeSet::new(),
                cur_block: 0,
                cur_op: 0,
                is_term: false,
                resource_refs_resolved: 0,
                resolved_resource_names: BTreeSet::new(),
            };
            let mut body_stmts = if body_blocks.is_empty() {
                Vec::new()
            } else {
                let cfg = analyze_cfg(&body_blocks);
                let stop_set = BTreeSet::new();
                let lctx = LoopContext {
                    break_target: None,
                    continue_target: None,
                    is_switch: false,
                };
                let n_blks = body_blocks.len();
                let mut structurer = Structurer {
                    blocks: &body_blocks,
                    cfg: &cfg,
                    pctx: &mut pctx,
                    opened_try_starts: BTreeSet::new(),
                    opened_loops: BTreeSet::new(),
                    fallback_triggered: false,
                    block_emissions: 0,
                    max_block_emissions: n_blks.saturating_mul(6).clamp(256, 8192),
                    region_calls: 0,
                    max_region_calls: n_blks.saturating_mul(12).clamp(512, 16384),
                    budget_exceeded: false,
                };
                let mut s = structurer.structurize_region(0, &stop_set, lctx, 0);
                if structurer.budget_exceeded {
                    structurer.pctx.declared_webs.clear();
                    structurer.budget_exceeded = false;
                    structurer.block_emissions = 0;
                    structurer.max_block_emissions = usize::MAX;
                    s = structurer.emit_region_fallback(0, &stop_set);
                }
                if structurer.fallback_triggered {
                    fallback_dispatch_methods += 1;
                }
                s
            };
            resource_refs_resolved += pctx.resource_refs_resolved;
            method_res_names = pctx.resolved_resource_names.into_iter().collect();
            let param_names_set: BTreeSet<String> =
                vinfo.param_regs.values().map(|(n, _)| n.clone()).collect();
            cleanup_method_stmts(
                &mut body_stmts,
                is_ctor,
                is_clinit,
                super_is_object,
                &hoisted_decls,
            );
            let ret_desc = m.method.return_descriptor.value.as_str();
            if ret_desc.starts_with('L') || ret_desc.starts_with('[') {
                normalize_reference_null_returns(&mut body_stmts);
            } else if ret_desc == "Z" {
                normalize_boolean_returns(&mut body_stmts);
            }
            normalize_boolean_locals(&mut body_stmts, &hoisted_decls);
            dedup_scoped_variables(&mut body_stmts, &param_names_set, &mut hoisted_decls);
            if is_enum
                && is_ctor
                && pdescs.len() >= 2
                && pdescs[0] == "Ljava/lang/String;"
                && pdescs[1] == "I"
            {
                enum_ctor_extra_descs.push(pdescs[2..].to_vec());
                if param_decl_list.len() >= 2 {
                    param_decl_list.drain(..2);
                }
                if matches!(body_stmts.first(), Some(JavaStmt::ExprStmt(s)) if s.starts_with("super("))
                {
                    body_stmts.remove(0);
                }
            }
            if is_clinit {
                if is_enum {
                    extract_and_clean_enum_clinit(
                        &mut body_stmts,
                        &enum_field_set,
                        &mut enum_clinit_consts,
                    );
                }
                collect_clinit_assigned_fields(&body_stmts, &mut clinit_assigned_fields);
            }
            if !body_stmts.is_empty() {
                let starts_with_chained_ctor = is_ctor
                    && matches!(
                        body_stmts.first(),
                        Some(JavaStmt::ExprStmt(s)) if s.starts_with("this(") || s.starts_with("super(")
                    );
                if starts_with_chained_ctor {
                    let mut first_buf = String::new();
                    format_stmts(&body_stmts[..1], 2, &mut first_buf);
                    let mut rest_buf = String::new();
                    format_stmts(&body_stmts[1..], 2, &mut rest_buf);
                    body_str.push_str(&first_buf);
                    for (lname, lty) in hoisted_decls {
                        if contains_java_ident(&rest_buf, &lname) {
                            let _ = writeln!(body_str, "        {lty} {lname};");
                        }
                    }
                    body_str.push_str(&rest_buf);
                } else {
                    let mut stmts_buf = String::new();
                    format_stmts(&body_stmts, 2, &mut stmts_buf);
                    for (lname, lty) in hoisted_decls {
                        if contains_java_ident(&stmts_buf, &lname) {
                            let _ = writeln!(body_str, "        {lty} {lname};");
                        }
                    }
                    body_str.push_str(&stmts_buf);
                }
            }
        } else {
            for (pi, pdesc) in pdescs.iter().enumerate() {
                let pty = JavaType::from_descriptor(pdesc);
                let dbg = param_dbg
                    .get(pi)
                    .and_then(|o| o.as_deref())
                    .or_else(|| canon_params.and_then(|c| c.get(pi).map(String::as_str)));
                let pname =
                    suggest_var_name(&pty, pi + 1, &mut used_param_names, dbg, None, semantic);
                let pty_str = sig_param_types
                    .as_ref()
                    .and_then(|v| v.get(pi).cloned())
                    .unwrap_or_else(|| imp.render_local_decl_type(&pty));
                param_decl_list.push(format!("{pty_str} {pname}"));
            }
            if is_enum
                && is_ctor
                && pdescs.len() >= 2
                && pdescs[0] == "Ljava/lang/String;"
                && pdescs[1] == "I"
            {
                enum_ctor_extra_descs.push(pdescs[2..].to_vec());
                if param_decl_list.len() >= 2 {
                    param_decl_list.drain(..2);
                }
            }
            if let Some((oob_regs, invalid_ops)) = encrypted_bytecode_diag {
                let regs = decoded_code_item.as_ref().map_or(0, |ci| ci.registers_size);
                let units = decoded_code_item
                    .as_ref()
                    .map_or(0, |ci| ci.instruction_code_units);
                let _ = writeln!(
                    body_str,
                    "        /* [cuts:DEX-GUARD] Bytecode fails Dalvik verifier (out_of_range_regs={oob_regs}, invalid_ops={invalid_ops}, regs={regs}, insns_units={units}); likely runtime-decrypted by native packer/Dex2C */"
                );
                let ret_desc = m.method.return_descriptor.value.as_str();
                if !is_ctor && !is_clinit && ret_desc != "V" {
                    body_str.push_str(
                        "        throw new UnsupportedOperationException(\"Runtime-encrypted Dalvik bytecode\");\n",
                    );
                }
            }
        }

        // Cross-layer provenance & developer Javadoc comments above method
        let mut sym_used = short_jni.clone();
        let (jni_lib, jni_va, jni_sym_opt, jni_cfile, nat_crypto_owned): (
            Option<&str>,
            Option<u64>,
            Option<&str>,
            Option<&str>,
            Vec<String>,
        ) = if let Some(info) = jni_hit {
            jni_links_annotated += 1;
            if link_ctx.jni_targets.contains_key(&overload_jni) {
                sym_used = overload_jni.clone();
            }
            if !info.crypto_algorithms.is_empty() {
                crypto_annotations += 1;
                for c in &info.crypto_algorithms {
                    if !all_class_crypto.contains(c) {
                        all_class_crypto.push(c.clone());
                    }
                }
            }
            (
                Some(info.library.as_str()),
                Some(info.va),
                Some(sym_used.as_str()),
                info.c_file.as_deref(),
                info.crypto_algorithms.clone(),
            )
        } else {
            (None, None, None, None, Vec::new())
        };
        let managed_crypto_owned: Vec<String> = body_jca_crypto
            .iter()
            .map(|&s| {
                if !all_class_crypto.contains(&s.to_owned()) {
                    all_class_crypto.push(s.to_owned());
                }
                s.to_owned()
            })
            .collect();
        if !managed_crypto_owned.is_empty() {
            crypto_annotations += 1;
        }
        let callers_list = lineage.callers_of(&format!("{java_name}.{}", m.method.name.value));
        let jdoc = dev_polish::render_method_doc(
            DocStyle::Javadoc,
            1,
            &MethodDocContext {
                summary: None,
                overrides: ov_prov.as_ref(),
                callers: &callers_list,
                resource_refs: &method_res_names,
                jni_library: jni_lib,
                jni_va,
                jni_symbol: jni_sym_opt,
                jni_c_file: jni_cfile,
                native_crypto: &nat_crypto_owned,
                managed_crypto: &managed_crypto_owned,
                channel_links: &[],
            },
        );
        if !jdoc.is_empty() {
            methods_buf.push_str(&jdoc);
        }

        // Render method signature & body
        if is_clinit {
            if !body_str.trim().is_empty() {
                methods_buf.push_str("    static {\n");
                methods_buf.push_str(&body_str);
                methods_buf.push_str("    }\n\n");
            }
        } else {
            let mut mods = access_modifiers(
                m.access_flags & !(0x0040 | 0x0080 | 0x1000),
                false,
                is_interface,
            );
            if is_ctor {
                mods = if is_enum {
                    "private".to_owned()
                } else {
                    access_modifiers(m.access_flags & 0x0007, false, false)
                };
            }
            let prefix = if mods.is_empty() {
                String::new()
            } else {
                format!("{mods} ")
            };
            let tp = if formal_m_params.is_empty() {
                String::new()
            } else {
                format!("{formal_m_params} ")
            };
            let params_joined = param_decl_list.join(", ");
            if is_ctor {
                let _ = writeln!(
                    methods_buf,
                    "    {prefix}{tp}{simple_cls_name}({params_joined}) {{"
                );
                methods_buf.push_str(&body_str);
                methods_buf.push_str("    }\n\n");
            } else {
                let ret_ty = sig_ret_type.unwrap_or_else(|| {
                    let r = JavaType::from_descriptor(&m.method.return_descriptor.value);
                    imp.render_type(&r)
                });
                let mname = sanitize_java_ident(&m.method.name.value);
                if is_native || is_abstract || m.code_item_offset.is_none() {
                    let _ = writeln!(
                        methods_buf,
                        "    {prefix}{tp}{ret_ty} {mname}({params_joined});\n"
                    );
                } else {
                    let _ = writeln!(
                        methods_buf,
                        "    {prefix}{tp}{ret_ty} {mname}({params_joined}) {{"
                    );
                    methods_buf.push_str(&body_str);
                    methods_buf.push_str("    }\n\n");
                }
            }
        }

        let _ = (m.kind == DexMethodKind::Direct, m.ordinal);
        methods_decompiled += 1;
    }

    // Render enum constants & non-enum fields after `<clinit>` / `<init>` analysis
    let mut enum_consts_buf = String::new();
    if is_enum {
        let mut ordered_consts: Vec<(String, Option<Vec<String>>)> = Vec::new();
        let mut emitted_names = BTreeSet::new();
        for (cname, extra) in &enum_clinit_consts {
            if emitted_names.insert(cname.clone()) {
                ordered_consts.push((cname.clone(), Some(extra.clone())));
            }
        }
        for cname in &enum_field_names {
            if emitted_names.insert(cname.clone()) {
                ordered_consts.push((cname.clone(), None));
            }
        }
        if ordered_consts.is_empty() {
            enum_consts_buf.push_str("    ;\n\n");
        } else {
            let fallback_extra_args: Option<Vec<&'static str>> = if !enum_ctor_extra_descs
                .is_empty()
                && enum_ctor_extra_descs.iter().all(|v| !v.is_empty())
            {
                enum_ctor_extra_descs
                    .iter()
                    .min_by_key(|v| v.len())
                    .map(|descs| {
                        descs
                            .iter()
                            .map(|d| default_java_literal_for_desc(d.as_str()))
                            .collect()
                    })
            } else {
                None
            };
            let last_idx = ordered_consts.len() - 1;
            for (ci, (cname, extra_opt)) in ordered_consts.iter().enumerate() {
                let sep = if ci == last_idx { ";" } else { "," };
                match extra_opt {
                    Some(args) if !args.is_empty() => {
                        let _ = writeln!(enum_consts_buf, "    {cname}({}){sep}", args.join(", "));
                    }
                    None if fallback_extra_args.as_ref().is_some_and(|a| !a.is_empty()) => {
                        let args = fallback_extra_args.as_deref().unwrap_or(&[]);
                        let _ = writeln!(enum_consts_buf, "    {cname}({}){sep}", args.join(", "));
                    }
                    _ => {
                        let _ = writeln!(enum_consts_buf, "    {cname}{sep}");
                    }
                }
            }
            enum_consts_buf.push('\n');
        }
    }

    let mut fields_buf = String::new();
    for f in &fields {
        if opts.hide_synthetic && (f.access_flags & 0x1000) != 0 {
            continue;
        }
        if is_enum
            && ((f.access_flags & 0x4000) != 0
                || (f.access_flags & 0x1000) != 0
                || f.name == "$VALUES"
                || f.name == "ENUM$VALUES")
        {
            continue;
        }
        let fty = JavaType::from_descriptor(&f.descriptor);
        let fty_str = imp.render_local_decl_type(&fty);
        let mods = access_modifiers(f.access_flags, true, is_interface);
        let fname = sanitize_java_ident(&f.name);
        let is_static_final = (f.access_flags & 0x0018) == 0x0018;
        let init_str = if is_static_final && clinit_assigned_fields.contains(&fname) {
            String::new()
        } else if let Some(c) = &f.initial_value {
            format!(" = {}", format_encoded_const(c, &fty, &mut imp))
        } else if is_static_final {
            format!(" = {}", default_java_literal_for_desc(&f.descriptor))
        } else {
            String::new()
        };
        if mods.is_empty() {
            let _ = writeln!(fields_buf, "    {fty_str} {fname}{init_str};");
        } else {
            let _ = writeln!(fields_buf, "    {mods} {fty_str} {fname}{init_str};");
        }
    }

    // Assemble final top-level Java file with `package`, sorted `import`s, class header, fields & methods.
    let mut final_src = String::new();
    let _ = writeln!(final_src, "// DEX source: {dex_sha256}");
    if !imp.current_pkg_java.is_empty() {
        let _ = writeln!(final_src, "package {};\n", imp.current_pkg_java);
    }
    let imports_list = imp.all_imports();
    if !imports_list.is_empty() {
        for im in &imports_list {
            let _ = writeln!(final_src, "import {im};");
        }
        final_src.push('\n');
    }

    let cls_node_owned;
    let cls_node_ref = if let Some(node) = lineage.classes.get(&java_name) {
        node
    } else {
        let ifaces_fqn: Vec<String> = iface_descs
            .iter()
            .map(|d| descriptor_to_java_fqn(d))
            .collect();
        cls_node_owned = ClassNode {
            fqn: java_name.clone(),
            simple_name: simple_cls_name.clone(),
            language: "java".to_owned(),
            super_fqn: super_desc.as_deref().map(descriptor_to_java_fqn),
            interfaces: ifaces_fqn,
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: Vec::new(),
            oss_deps: oss_report
                .detected_libraries
                .iter()
                .map(|l| l.package_coord.clone())
                .collect(),
        };
        &cls_node_owned
    };
    let cls_sug = dev_polish::suggest_obfuscated_role(
        &java_name,
        cls_node_ref.super_fqn.as_deref(),
        &cls_node_ref.interfaces,
        &[],
        &[],
        &all_class_crypto,
    );
    let cls_jdoc =
        dev_polish::render_class_doc(DocStyle::Javadoc, cls_node_ref, lineage, cls_sug.as_ref());
    if let Some(sug) = cls_sug {
        suggestions.push(sug);
    }
    if matches!(disposition, ItemDisposition::ModifiedOss(_)) {
        let _ = writeln!(
            final_src,
            "// [MODIFIED OSS: {} diverges or bridges native JNI beyond upstream SDK]",
            java_name
        );
    }
    final_src.push_str(&cls_jdoc);

    let cls_mod_str = if cls_mods.is_empty() {
        String::new()
    } else {
        format!("{} ", cls_mods.join(" "))
    };
    let _ = writeln!(
        final_src,
        "{cls_mod_str}{kind_kw} {simple_cls_name}{formal_cls_params}{super_clause}{impl_clause} {{"
    );
    if !enum_consts_buf.is_empty() {
        final_src.push_str(&enum_consts_buf);
    }
    if !fields_buf.is_empty() {
        final_src.push_str(&fields_buf);
        if !methods_buf.is_empty() {
            final_src.push('\n');
        }
    }
    if !methods_buf.is_empty() {
        final_src.push_str(&methods_buf);
    }
    final_src.push_str("}\n");

    let disp_label = match disposition {
        ItemDisposition::AppCode => "app",
        ItemDisposition::ModifiedOss(_) => "modified_oss",
        ItemDisposition::ThirdPartyDecompile(_) => "third_party",
        ItemDisposition::SkipUnmodifiedOss(_) => "skipped_oss",
    }
    .to_owned();

    Some(DecompiledJavaClass {
        descriptor: desc.to_owned(),
        java_name,
        relative_path,
        methods_decompiled,
        jni_links_annotated,
        resource_refs_resolved,
        crypto_annotations,
        fallback_dispatch_methods,
        disposition: disp_label,
        source: final_src,
    })
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

fn fold_array_put_initializers(ops: &mut [BlockOp]) {
    for i in 0..ops.len() {
        let (arr_ssa, arr_reg, elem_ty, arr_ty, len_n) = match &ops[i] {
            BlockOp::AssignSsa {
                ssa_id,
                reg,
                rhs:
                    Expr::NewArray {
                        elem_ty,
                        len: len_box,
                        ty,
                    },
                ..
            } => {
                let Expr::IntLit { val, .. } = len_box.as_ref() else {
                    continue;
                };
                if *val <= 0 || *val > 64 {
                    continue;
                }
                (*ssa_id, *reg, elem_ty.clone(), ty.clone(), *val as usize)
            }
            _ => continue,
        };
        let mut elems: Vec<Option<Expr>> = vec![None; len_n];
        let mut put_indices = Vec::new();
        let mut ok = true;
        for (j, op) in ops.iter().enumerate().skip(i + 1) {
            match op {
                BlockOp::Nop => {}
                BlockOp::ArrayPut {
                    arr: Expr::SsaRead { id, .. },
                    idx: Expr::IntLit { val, .. },
                    val: v_expr,
                    ..
                } if *id == arr_ssa && *val >= 0 && (*val as usize) < len_n => {
                    let k = *val as usize;
                    if elems[k].is_none() {
                        elems[k] = Some(v_expr.clone());
                        put_indices.push(j);
                        if put_indices.len() == len_n {
                            break;
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && put_indices.len() == len_n && elems.iter().all(Option::is_some) {
            let final_elems = elems.into_iter().map(Option::unwrap).collect();
            ops[i] = BlockOp::AssignSsa {
                ssa_id: arr_ssa,
                reg: arr_reg,
                rhs: Expr::NewArrayInit {
                    elem_ty,
                    elems: final_elems,
                    ty: arr_ty.clone(),
                },
                def_ty: arr_ty,
            };
            for pj in put_indices {
                ops[pj] = BlockOp::Nop;
            }
        }
    }
}

/// Commercial Java/Android obfuscator hit detected statically from DEX metadata/strings (BU-19).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexObfuscatorHit {
    pub name: String,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

/// Aggregate DEX obfuscation & static char-array audit report (BU-19).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexObfuscationReport {
    pub status: &'static str,
    pub total_classes: usize,
    pub short_ident_ratio: f32,
    pub detected_obfuscators: Vec<DexObfuscatorHit>,
    pub folded_char_arrays: Vec<String>,
}

pub fn audit_dex_obfuscation_bytes(dex_buffers: &[&[u8]]) -> DexObfuscationReport {
    let mut total_classes = 0usize;
    let mut short_classes = 0usize;
    let mut sample_denom = 0usize;
    let mut hit_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut folded_char_arrays: BTreeSet<String> = BTreeSet::new();

    for &raw in dex_buffers {
        // Lightweight marker scan over raw DEX bytes (safe, read-only).
        let markers: &[(&str, &str)] = &[
            ("Allatori", "allatori"),
            ("Stringer", "stringer"),
            ("DashO", "PreEmptive"),
            ("Zelix KlassMaster", "ZKM"),
            ("LSParanoid", "LSParanoid"),
            ("LSParanoid", "org/lsposed/lsparanoid"),
            ("DexGuard", "dexguard"),
            ("360 Jiagu Packer", "libjiagu"),
            ("360 Jiagu Packer", "com/qihoo/util/StubApplication"),
            ("Bangcle Packer", "libsecexe"),
            ("SecNeo Packer", "libDexHelper"),
        ];
        for (obf_name, pat) in markers {
            if raw.windows(pat.len()).any(|w| w == pat.as_bytes()) {
                let list = hit_map.entry((*obf_name).to_owned()).or_default();
                if list.len() < 8 {
                    let ev = format!("marker:{pat}");
                    if !list.contains(&ev) {
                        list.push(ev);
                    }
                }
            }
        }
        // Extract printable class descriptors via DEX class_defs count & simple `L...;` scan
        let insp = dex::inspect(raw, 0, 64, 0, 0);
        if let Some(hdr) = insp.header.as_ref() {
            total_classes += hdr.class_defs.count;
        }
        if let Some(page) = insp.classes.as_ref() {
            sample_denom += page.items.len();
            for cls in &page.items {
                let desc = cls
                    .descriptor
                    .value
                    .trim_start_matches('L')
                    .trim_end_matches(';');
                let simple = desc.rsplit('/').next().unwrap_or(desc);
                if simple.len() <= 2 && simple.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
                {
                    short_classes += 1;
                }
            }
        }
        // Fold ASCII printable `fill-array-data` char/byte literal payload tables (opcode 0x0300).
        let mut i = 0usize;
        while i + 8 <= raw.len() && folded_char_arrays.len() < 64 {
            if raw[i] == 0x00 && raw[i + 1] == 0x03 {
                let elem_w = u16::from_le_bytes([raw[i + 2], raw[i + 3]]) as usize;
                let elem_cnt =
                    u32::from_le_bytes([raw[i + 4], raw[i + 5], raw[i + 6], raw[i + 7]]) as usize;
                if (4..=64).contains(&elem_cnt) && (elem_w == 1 || elem_w == 2) {
                    let byte_len = elem_cnt * elem_w;
                    if let Some(data) = raw.get(i + 8..i + 8 + byte_len) {
                        let chars_opt: Option<String> = if elem_w == 1 {
                            data.iter()
                                .all(|&b| (0x20..=0x7e).contains(&b))
                                .then(|| String::from_utf8_lossy(data).into_owned())
                        } else {
                            let ok = data.chunks_exact(2).all(|c| {
                                let u = u16::from_le_bytes([c[0], c[1]]);
                                (0x20..=0x7e).contains(&u)
                            });
                            ok.then(|| {
                                data.chunks_exact(2)
                                    .map(|c| c[0] as char)
                                    .collect::<String>()
                            })
                        };
                        if let Some(text) = chars_opt {
                            folded_char_arrays.insert(text);
                        }
                    }
                }
            }
            i += 2;
        }
    }

    let short_ident_ratio = (short_classes as f32) / (sample_denom.max(1) as f32);
    if short_ident_ratio >= 0.35 && total_classes >= 8 {
        hit_map
            .entry("R8/ProGuard".to_owned())
            .or_default()
            .push(format!("short_ident_ratio={short_ident_ratio:.2}"));
    }

    let detected_obfuscators: Vec<DexObfuscatorHit> = hit_map
        .into_iter()
        .map(|(name, evidence)| {
            let confidence = if name == "R8/ProGuard" {
                (short_ident_ratio + 0.25).clamp(0.4, 0.95)
            } else {
                (0.75 + 0.1 * (evidence.len().saturating_sub(1) as f32)).min(0.98)
            };
            DexObfuscatorHit {
                name,
                confidence,
                evidence,
            }
        })
        .collect();

    DexObfuscationReport {
        status: "complete",
        total_classes,
        short_ident_ratio,
        detected_obfuscators,
        folded_char_arrays: folded_char_arrays.into_iter().collect(),
    }
}

pub fn audit_dex_obfuscation_path(path: &Path) -> Result<DexObfuscationReport> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let mut buffers: Vec<Vec<u8>> = Vec::new();
    if ext == "dex" {
        buffers.push(fs::read(path).with_context(|| format!("read {}", path.display()))?);
    } else if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let dex_entries: Vec<String> = vc
            .entries
            .iter()
            .filter(|e| e.virtual_path.ends_with(".dex"))
            .take(16)
            .map(|e| e.virtual_path.clone())
            .collect();
        for vp in dex_entries {
            if let Ok(bytes) = vc.read_entry(&vp) {
                buffers.push(bytes);
            }
        }
    } else {
        let f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut archive = zip::ZipArchive::new(f)?;
        for i in 0..archive.len() {
            if buffers.len() >= 16 {
                break;
            }
            let nm = archive
                .by_index_raw(i)
                .ok()
                .and_then(|e| e.name().ok().map(|s| s.into_owned()))
                .unwrap_or_default();
            if nm.ends_with(".dex")
                && let Ok((bytes, _)) =
                    crate::split_apk::read_zip_entry_lenient(&mut archive, i, 64 * 1024 * 1024)
            {
                buffers.push(bytes);
            }
        }
    }
    let refs: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
    Ok(audit_dex_obfuscation_bytes(&refs))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn push_uleb(buf: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            buf.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn assemble_test_dex() -> Vec<u8> {
        let str_vals = [
            "<clinit>",                  // 0
            "<init>",                    // 1
            "I",                         // 2
            "II",                        // 3
            "Ljava/lang/Object;",        // 4
            "Ljava/lang/String;",        // 5
            "Ljava/lang/StringBuilder;", // 6
            "Ldemo/App;",                // 7
            "Ldemo/Helper;",             // 8
            "LI",                        // 9
            "LL",                        // 10
            "V",                         // 11
            "append",                    // 12
            "compute",                   // 13
            "cached",                    // 14
            "L",                         // 15
            "nativeSign",                // 16
            "tag=",                      // 17
            "toString",                  // 18
            "transform",                 // 19
            "seed",                      // 20
        ];
        let mut dex = vec![0u8; 4096];
        dex[..8].copy_from_slice(b"dex\n039\0");
        dex[36..40].copy_from_slice(&0x70u32.to_le_bytes());
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        let str_off = 0x70usize;
        let type_off = str_off + str_vals.len() * 4;
        let proto_off = type_off + 7 * 4;
        let field_off = proto_off + 7 * 12;
        let meth_off = field_off + 2 * 8;
        let cls_off = meth_off + 10 * 8;
        let mut data_at = (cls_off + 32 + 15) & !3;
        let data_start = data_at;

        for (i, s) in str_vals.iter().enumerate() {
            let at = str_off + i * 4;
            dex[at..at + 4].copy_from_slice(&(data_at as u32).to_le_bytes());
            let mut uleb = Vec::new();
            push_uleb(&mut uleb, s.encode_utf16().count() as u32);
            dex[data_at..data_at + uleb.len()].copy_from_slice(&uleb);
            data_at += uleb.len();
            dex[data_at..data_at + s.len()].copy_from_slice(s.as_bytes());
            data_at += s.len();
            dex[data_at] = 0;
            data_at += 1;
        }
        while !data_at.is_multiple_of(4) {
            data_at += 1;
        }

        let tmap = [2u32, 4, 5, 6, 7, 8, 11];
        for (i, &si) in tmap.iter().enumerate() {
            let at = type_off + i * 4;
            dex[at..at + 4].copy_from_slice(&si.to_le_bytes());
        }

        let tl_int = data_at;
        dex[data_at..data_at + 4].copy_from_slice(&1u32.to_le_bytes());
        dex[data_at + 4..data_at + 6].copy_from_slice(&0u16.to_le_bytes());
        data_at += 8;

        let tl_str = data_at;
        dex[data_at..data_at + 4].copy_from_slice(&1u32.to_le_bytes());
        dex[data_at + 4..data_at + 6].copy_from_slice(&2u16.to_le_bytes());
        data_at += 8;

        let proto_defs = [
            (11u32, 6u32, 0usize),
            (15, 2, 0),
            (3, 0, tl_int),
            (10, 2, tl_str),
            (10, 3, tl_str),
            (9, 3, tl_int),
            (9, 2, tl_int),
        ];
        for (i, &(sh, rt, po)) in proto_defs.iter().enumerate() {
            let at = proto_off + i * 12;
            dex[at..at + 4].copy_from_slice(&sh.to_le_bytes());
            dex[at + 4..at + 8].copy_from_slice(&rt.to_le_bytes());
            dex[at + 8..at + 12].copy_from_slice(&(po as u32).to_le_bytes());
        }

        // Field 0: Ldemo/App;.cached:Ljava/lang/String;
        // Field 1: Ldemo/Helper;.seed:Ljava/lang/String;
        let f_defs = [(4u16, 2u16, 14u32), (5, 2, 20)];
        for (i, &(c, t, n)) in f_defs.iter().enumerate() {
            let at = field_off + i * 8;
            dex[at..at + 2].copy_from_slice(&c.to_le_bytes());
            dex[at + 2..at + 4].copy_from_slice(&t.to_le_bytes());
            dex[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
        }

        let m_defs = [
            (4u16, 0u16, 0u32), // 0: App.<clinit>()V
            (4, 0, 1),          // 1: App.<init>()V
            (4, 6, 13),         // 2: App.compute(I)String
            (4, 2, 16),         // 3: App.nativeSign(I)I
            (5, 3, 19),         // 4: Helper.transform(String)String
            (1, 0, 1),          // 5: Object.<init>()V
            (3, 0, 1),          // 6: StringBuilder.<init>()V
            (3, 4, 12),         // 7: StringBuilder.append(String)StringBuilder
            (3, 5, 12),         // 8: StringBuilder.append(I)StringBuilder
            (3, 1, 18),         // 9: StringBuilder.toString()String
        ];
        for (i, &(c, p, n)) in m_defs.iter().enumerate() {
            let at = meth_off + i * 8;
            dex[at..at + 2].copy_from_slice(&c.to_le_bytes());
            dex[at + 2..at + 4].copy_from_slice(&p.to_le_bytes());
            dex[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
        }

        // Helper to emit a code_item at aligned data_at
        let write_code = |buf: &mut Vec<u8>,
                          at: &mut usize,
                          regs: u16,
                          ins: u16,
                          outs: u16,
                          units: &[u16]|
         -> usize {
            while !(*at).is_multiple_of(4) {
                *at += 1;
            }
            let off = *at;
            buf[*at..*at + 2].copy_from_slice(&regs.to_le_bytes());
            buf[*at + 2..*at + 4].copy_from_slice(&ins.to_le_bytes());
            buf[*at + 4..*at + 6].copy_from_slice(&outs.to_le_bytes());
            buf[*at + 6..*at + 8].copy_from_slice(&0u16.to_le_bytes());
            buf[*at + 8..*at + 12].copy_from_slice(&0u32.to_le_bytes());
            buf[*at + 12..*at + 16].copy_from_slice(&(units.len() as u32).to_le_bytes());
            *at += 16;
            for &u in units {
                buf[*at..*at + 2].copy_from_slice(&u.to_le_bytes());
                *at += 2;
            }
            off
        };

        // Method 0: App.<clinit>()V: cached = Helper.transform(Helper.seed);
        //  0: sget-object v0, field@1
        //  2: invoke-static {v0}, method@4
        //  5: move-result-object v0
        //  6: sput-object v0, field@0
        //  8: return-void
        let clinit_off = write_code(
            &mut dex,
            &mut data_at,
            1,
            0,
            1,
            &[0x0062, 1, 0x1071, 4, 0, 0x000c, 0x0069, 0, 0x000e],
        );

        // Method 1: App.<init>()V: Object.<init>(this); return;
        let init_off = write_code(&mut dex, &mut data_at, 1, 1, 1, &[0x1070, 5, 0, 0x000e]);

        // Method 2: App.compute(int n):
        // regs=4, ins=1 (v3 = n), outs=2
        //   0: const/4 v0, 0           (sum = 0)        [0x0012]
        //   1: const/4 v1, 0           (idx = 0)        [0x0112]
        //   2: if-ge v1, v3, +4 -> L6                   [0x3135, 4]
        //   4: add-int/2addr v0, v1    (sum += idx)     [0x10b0]
        //   5: add-int/lit8 v1, v1, 1  (idx++)          [0x01d8, 0x0101]
        //   7: goto -5 -> L2                            [0xfb28] -> wait: 7 + (-5) = 2! Let's recount unit offsets:
        //      u0: 0x0012 (1u)
        //      u1: 0x0112 (1u)
        //      u2: 0x3135, 6 (2u -> target 2+6 = 8)
        //      u4: 0x10b0 (1u)
        //      u5: 0x01d8, 0x0101 (2u)
        //      u7: 0xfb28 (1u -> target 7 + (-5) = 2!)
        //      u8: const v1, 0x7f080001 (3u: 0x0114, 0x0001, 0x7f08)
        //     u11: add-int/2addr v0, v1 (1u: 0x10b0)
        //     u12: new-instance v1, StringBuilder (2u: 0x0122, 3)
        //     u14: invoke-direct {v1}, StringBuilder.<init> (3u: 0x1070, 6, 1)
        //     u17: const-string v2, "tag=" (2u: 0x021a, 17)
        //     u19: invoke-virtual {v1, v2}, append(String) (3u: 0x206e, 7, 0x0021)
        //     u22: invoke-virtual {v1, v0}, append(int) (3u: 0x206e, 8, 0x0001)
        //     u25: invoke-virtual {v1}, toString() (3u: 0x106e, 9, 1)
        //     u28: move-result-object v0 (1u: 0x000c)
        //     u29: return-object v0 (1u: 0x0011)
        let compute_off = write_code(
            &mut dex,
            &mut data_at,
            4,
            1,
            2,
            &[
                0x0012, 0x0112, 0x3135, 6, 0x10b0, 0x01d8, 0x0101, 0xfb28, 0x0114, 0x0001, 0x7f08,
                0x10b0, 0x0122, 3, 0x1070, 6, 1, 0x021a, 17, 0x206e, 7, 0x0021, 0x206e, 8, 0x0001,
                0x106e, 9, 1, 0x000c, 0x0011,
            ],
        );

        // Class data @ data_at
        let class_data_off = data_at;
        let mut cd = Vec::new();
        push_uleb(&mut cd, 1); // 1 static field (0: cached)
        push_uleb(&mut cd, 0); // 0 instance fields
        push_uleb(&mut cd, 3); // 3 direct methods (0: clinit, 1: init, 3: nativeSign? native static goes direct)
        push_uleb(&mut cd, 1); // 1 virtual method (2: compute)
        // Static field 0: ACC_PUBLIC | ACC_STATIC (0x0009)
        push_uleb(&mut cd, 0);
        push_uleb(&mut cd, 0x0009);
        // Direct methods (indices must be strictly increasing!):
        //  0: clinit (ACC_STATIC | ACC_CONSTRUCTOR = 0x10008? 0x0008 is enough)
        push_uleb(&mut cd, 0);
        push_uleb(&mut cd, 0x0008);
        push_uleb(&mut cd, clinit_off as u32);
        //  1: init (delta 1, ACC_PUBLIC = 0x0001)
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x0001);
        push_uleb(&mut cd, init_off as u32);
        //  3: nativeSign (delta 2, ACC_PUBLIC | ACC_STATIC | ACC_NATIVE = 0x0109)
        push_uleb(&mut cd, 2);
        push_uleb(&mut cd, 0x0109);
        push_uleb(&mut cd, 0);
        // Virtual method 2: compute (ACC_PUBLIC = 0x0001)
        push_uleb(&mut cd, 2);
        push_uleb(&mut cd, 0x0001);
        push_uleb(&mut cd, compute_off as u32);
        dex[data_at..data_at + cd.len()].copy_from_slice(&cd);
        data_at += cd.len();
        while !data_at.is_multiple_of(4) {
            data_at += 1;
        }

        // Map list @ data_at (just minimal placeholder >= data_start, 4-byte aligned)
        let map_off = data_at;
        dex[map_off..map_off + 4].copy_from_slice(&1u32.to_le_bytes());
        data_at += 16;

        // ClassDef @ cls_off: Ldemo/App; public class
        dex[cls_off..cls_off + 4].copy_from_slice(&4u32.to_le_bytes()); // Ldemo/App;
        dex[cls_off + 4..cls_off + 8].copy_from_slice(&1u32.to_le_bytes()); // public
        dex[cls_off + 8..cls_off + 12].copy_from_slice(&1u32.to_le_bytes()); // super Object
        dex[cls_off + 16..cls_off + 20].copy_from_slice(&u32::MAX.to_le_bytes()); // no source file
        dex[cls_off + 24..cls_off + 28].copy_from_slice(&(class_data_off as u32).to_le_bytes());

        let file_size = (data_at + 15) & !3;
        dex.truncate(file_size);
        dex[32..36].copy_from_slice(&(file_size as u32).to_le_bytes());
        dex[52..56].copy_from_slice(&(map_off as u32).to_le_bytes());
        dex[56..60].copy_from_slice(&(str_vals.len() as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(str_off as u32).to_le_bytes());
        dex[64..68].copy_from_slice(&7u32.to_le_bytes());
        dex[68..72].copy_from_slice(&(type_off as u32).to_le_bytes());
        dex[72..76].copy_from_slice(&7u32.to_le_bytes());
        dex[76..80].copy_from_slice(&(proto_off as u32).to_le_bytes());
        dex[80..84].copy_from_slice(&2u32.to_le_bytes());
        dex[84..88].copy_from_slice(&(field_off as u32).to_le_bytes());
        dex[88..92].copy_from_slice(&10u32.to_le_bytes());
        dex[92..96].copy_from_slice(&(meth_off as u32).to_le_bytes());
        dex[96..100].copy_from_slice(&1u32.to_le_bytes());
        dex[100..104].copy_from_slice(&(cls_off as u32).to_le_bytes());
        let data_size = file_size - data_start;
        dex[104..108].copy_from_slice(&(data_size as u32).to_le_bytes());
        dex[108..112].copy_from_slice(&(data_start as u32).to_le_bytes());
        dex
    }

    #[test]
    fn decompiles_dex_into_clean_java_ast_with_r_and_jni_links() {
        let dex_bytes = assemble_test_dex();
        let mut ctx = JavaLinkContext {
            app_package: Some("demo".to_owned()),
            resource_ids: BTreeMap::from([(0x7f08_0001u32, "@id/magic_salt".to_owned())]),
            ..JavaLinkContext::default()
        };
        ctx.jni_targets.insert(
            "Java_demo_App_nativeSign".to_owned(),
            JniNativeInfo {
                library: "libnative.so".to_owned(),
                va: 0x40100,
                c_file: Some("native/src/libnative.c".to_owned()),
                crypto_algorithms: vec!["sha256".to_owned()],
            },
        );
        let rep = decompile_dex_bytes(&dex_bytes, &JavaDecompileOptions::default(), &ctx).unwrap();
        assert_eq!(rep.classes_emitted, 1);
        let cls = &rep.classes[0];
        let src = &cls.source;
        assert!(src.contains("package demo;"), "{src}");
        assert!(src.contains("public static String cached;"), "{src}");
        assert!(
            src.contains("cached = Helper.transform(Helper.seed);"),
            "{src}"
        );
        assert!(src.contains("R.id.magic_salt"), "{src}");
        assert!(src.contains("for (") || src.contains("while ("), "{src}");
        assert!(src.contains("\"tag=\" +"), "{src}");
        assert!(
            src.contains("@cuts_jni_bridge library=\"libnative.so\" va=0x40100"),
            "{src}"
        );
        assert!(src.contains("@cuts_native_crypto [sha256]"), "{src}");
        assert!(
            src.contains("public static native int nativeSign("),
            "{src}"
        );
        assert!(!src.contains("sget_object"), "{src}");
        assert!(!src.contains("invoke-static"), "{src}");
        assert!(!src.contains("goto L"), "{src}");
        let (r_path, r_src) = generate_r_java(Some("demo"), &ctx.resource_ids).unwrap();
        assert_eq!(r_path, "demo/R.java");
        assert!(r_src.contains("public static final int magic_salt = 0x7f080001;"));
    }

    #[test]
    fn sanitize_ident_and_generic_signatures_work() {
        assert_eq!(sanitize_java_ident("do"), "do_kw");
        assert_eq!(sanitize_java_ident("1bad-name"), "_1bad_name");
        let mut imp = ImportTable::new("com/app/MyMap", None);
        let (fp, sup, ifaces) = parse_class_generic_sig(
            "<K:Ljava/lang/Object;V:Ljava/lang/Number;>Ljava/util/HashMap<TK;Ljava/util/List<TV;>;>;Ljava/io/Serializable;",
            &mut imp,
        )
        .unwrap();
        assert!(fp.contains("K, V extends Number"), "{fp}");
        assert_eq!(sup, "HashMap<K, List<V>>");
        assert_eq!(ifaces, vec!["Serializable"]);
        assert!(imp.all_imports().contains(&"java.util.HashMap".to_owned()));
        assert!(imp.all_imports().contains(&"java.util.List".to_owned()));
        assert!(
            imp.all_imports()
                .contains(&"java.io.Serializable".to_owned())
        );
    }

    fn assemble_enum_test_dex() -> Vec<u8> {
        let str_vals = [
            "$VALUES",                  // 0
            "<clinit>",                 // 1
            "<init>",                   // 2
            "EDITION_2023",             // 3
            "EDITION_UNKNOWN",          // 4
            "I",                        // 5
            "Lcom/acme/ProtoEdition;",  // 6
            "Ljava/lang/Enum;",         // 7
            "Ljava/lang/String;",       // 8
            "LI",                       // 9
            "LL",                       // 10
            "UNKNOWN_VALUE",            // 11
            "V",                        // 12
            "VLII",                     // 13
            "VLI",                      // 14
            "[Lcom/acme/ProtoEdition;", // 15
            "forNumber",                // 16
            "value",                    // 17
            "valueOf",                  // 18
            "values",                   // 19
        ];
        let mut dex = vec![0u8; 4096];
        dex[..8].copy_from_slice(b"dex\n039\0");
        dex[36..40].copy_from_slice(&0x70u32.to_le_bytes());
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        // Types: 0:I, 1:ProtoEdition, 2:Enum, 3:String, 4:V, 5:[ProtoEdition
        let tmap = [5u32, 6, 7, 8, 12, 15];
        let str_off = 0x70usize;
        let type_off = str_off + str_vals.len() * 4;
        let proto_off = type_off + tmap.len() * 4;
        let num_protos = 6usize;
        let num_fields = 5usize;
        let num_methods = 6usize;
        let field_off = proto_off + num_protos * 12;
        let meth_off = field_off + num_fields * 8;
        let cls_off = meth_off + num_methods * 8;
        let mut data_at = (cls_off + 32 + 15) & !3;
        let data_start = data_at;

        for (i, s) in str_vals.iter().enumerate() {
            let at = str_off + i * 4;
            dex[at..at + 4].copy_from_slice(&(data_at as u32).to_le_bytes());
            let mut uleb = Vec::new();
            push_uleb(&mut uleb, s.encode_utf16().count() as u32);
            dex[data_at..data_at + uleb.len()].copy_from_slice(&uleb);
            data_at += uleb.len();
            dex[data_at..data_at + s.len()].copy_from_slice(s.as_bytes());
            data_at += s.len();
            dex[data_at] = 0;
            data_at += 1;
        }
        while !data_at.is_multiple_of(4) {
            data_at += 1;
        }
        for (i, &si) in tmap.iter().enumerate() {
            let at = type_off + i * 4;
            dex[at..at + 4].copy_from_slice(&si.to_le_bytes());
        }

        let mut push_typelist = |types: &[u16]| -> usize {
            while !data_at.is_multiple_of(4) {
                data_at += 1;
            }
            let off = data_at;
            dex[data_at..data_at + 4].copy_from_slice(&(types.len() as u32).to_le_bytes());
            data_at += 4;
            for &t in types {
                dex[data_at..data_at + 2].copy_from_slice(&t.to_le_bytes());
                data_at += 2;
            }
            off
        };
        let tl_int = push_typelist(&[0]);
        let tl_str = push_typelist(&[3]);
        let tl_str_int = push_typelist(&[3, 0]);
        let tl_str_int_int = push_typelist(&[3, 0, 0]);

        // Protos:
        // 0: ()V
        // 1: (String, int)V
        // 2: (String, int, int)V
        // 3: (int)ProtoEdition
        // 4: (String)ProtoEdition
        // 5: ()[ProtoEdition
        let proto_defs = [
            (12u32, 4u32, 0usize),
            (14, 4, tl_str_int),
            (13, 4, tl_str_int_int),
            (9, 1, tl_int),
            (10, 1, tl_str),
            (15, 5, 0usize),
        ];
        for (i, &(sh, rt, po)) in proto_defs.iter().enumerate() {
            let at = proto_off + i * 12;
            dex[at..at + 4].copy_from_slice(&sh.to_le_bytes());
            dex[at + 4..at + 8].copy_from_slice(&rt.to_le_bytes());
            dex[at + 8..at + 12].copy_from_slice(&(po as u32).to_le_bytes());
        }

        // Fields (all on type 1: ProtoEdition):
        // 0: $VALUES: [ProtoEdition (type 5, str 0)
        // 1: EDITION_2023: ProtoEdition (type 1, str 3)
        // 2: EDITION_UNKNOWN: ProtoEdition (type 1, str 4)
        // 3: UNKNOWN_VALUE: I (type 0, str 11)
        // 4: value: I (type 0, str 17)
        let f_defs = [
            (1u16, 5u16, 0u32),
            (1, 1, 3),
            (1, 1, 4),
            (1, 0, 11),
            (1, 0, 17),
        ];
        for (i, &(c, t, n)) in f_defs.iter().enumerate() {
            let at = field_off + i * 8;
            dex[at..at + 2].copy_from_slice(&c.to_le_bytes());
            dex[at + 2..at + 4].copy_from_slice(&t.to_le_bytes());
            dex[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
        }

        // Methods:
        // 0: ProtoEdition.<clinit>()V (proto 0, str 1)
        // 1: ProtoEdition.<init>(String, int, int)V (proto 2, str 2)
        // 2: ProtoEdition.forNumber(int)ProtoEdition (proto 3, str 16)
        // 3: ProtoEdition.valueOf(String)ProtoEdition (proto 4, str 18)
        // 4: ProtoEdition.values()[ProtoEdition (proto 5, str 19)
        // 5: Enum.<init>(String, int)V (cls 2, proto 1, str 2)
        let m_defs = [
            (1u16, 0u16, 1u32),
            (1, 2, 2),
            (1, 3, 16),
            (1, 4, 18),
            (1, 5, 19),
            (2, 1, 2),
        ];
        for (i, &(c, p, n)) in m_defs.iter().enumerate() {
            let at = meth_off + i * 8;
            dex[at..at + 2].copy_from_slice(&c.to_le_bytes());
            dex[at + 2..at + 4].copy_from_slice(&p.to_le_bytes());
            dex[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
        }

        let write_code = |buf: &mut Vec<u8>,
                          at: &mut usize,
                          regs: u16,
                          ins: u16,
                          outs: u16,
                          units: &[u16]|
         -> usize {
            while !(*at).is_multiple_of(4) {
                *at += 1;
            }
            let off = *at;
            buf[*at..*at + 2].copy_from_slice(&regs.to_le_bytes());
            buf[*at + 2..*at + 4].copy_from_slice(&ins.to_le_bytes());
            buf[*at + 4..*at + 6].copy_from_slice(&outs.to_le_bytes());
            buf[*at + 6..*at + 8].copy_from_slice(&0u16.to_le_bytes());
            buf[*at + 8..*at + 12].copy_from_slice(&0u32.to_le_bytes());
            buf[*at + 12..*at + 16].copy_from_slice(&(units.len() as u32).to_le_bytes());
            *at += 16;
            for &u in units {
                buf[*at..*at + 2].copy_from_slice(&u.to_le_bytes());
                *at += 2;
            }
            off
        };

        // Method 0 (<clinit>):
        let clinit_off = write_code(
            &mut dex,
            &mut data_at,
            4,
            0,
            4,
            &[
                0x0022, 1, // new-instance v0, ProtoEdition
                0x011a, 4,      // const-string v1, "EDITION_UNKNOWN"
                0x0212, // const/4 v2, 0
                0x0312, // const/4 v3, 0
                0x4070, 1, 0x3210, // invoke-direct {v0, v1, v2, v3}, ProtoEdition.<init>
                0x0069, 2, // sput-object v0, EDITION_UNKNOWN
                0x0022, 1, // new-instance v0, ProtoEdition
                0x011a, 3,      // const-string v1, "EDITION_2023"
                0x1212, // const/4 v2, 1
                0x0313, 1000, // const/16 v3, 1000
                0x4070, 1, 0x3210, // invoke-direct {v0, v1, v2, v3}, ProtoEdition.<init>
                0x0069, 1,      // sput-object v0, EDITION_2023
                0x2112, // const/4 v1, 2
                0x1123, 5,      // new-array v1, v1, [ProtoEdition
                0x0212, // const/4 v2, 0
                0x0362, 2, // sget-object v3, EDITION_UNKNOWN
                0x034d, 0x0201, // aput-object v3, v1, v2
                0x1212, // const/4 v2, 1
                0x0362, 1, // sget-object v3, EDITION_2023
                0x034d, 0x0201, // aput-object v3, v1, v2
                0x0169, 0,      // sput-object v1, $VALUES
                0x000e, // return-void
            ],
        );
        // Method 1 (<init>(String, int, int)V): regs=4, ins=4, outs=3
        let init_off = write_code(
            &mut dex,
            &mut data_at,
            4,
            4,
            3,
            &[
                0x3070, 5, 0x0210, // invoke-direct {v0, v1, v2}, Enum.<init>
                0x0359, 4,      // iput v3, v0, value
                0x000e, // return-void
            ],
        );
        // Method 2 (forNumber(int)ProtoEdition):
        let for_num_off = write_code(
            &mut dex,
            &mut data_at,
            2,
            1,
            0,
            &[
                0x0139, 5, // if-nez v1, +5
                0x0062, 2,      // sget-object v0, EDITION_UNKNOWN
                0x0011, // return-object v0
                0x0012, // const/4 v0, 0
                0x0011, // return-object v0
            ],
        );
        // Method 3 (valueOf(String)): dummy null return
        let val_of_off = write_code(&mut dex, &mut data_at, 2, 1, 0, &[0x0012, 0x0011]);
        // Method 4 (values()): dummy null return
        let values_off = write_code(&mut dex, &mut data_at, 1, 0, 0, &[0x0012, 0x0011]);

        let class_data_off = data_at;
        let mut cd = Vec::new();
        push_uleb(&mut cd, 4); // 4 static fields (0, 1, 2, 3)
        push_uleb(&mut cd, 1); // 1 instance field (4)
        push_uleb(&mut cd, 5); // 5 direct methods (0..4)
        push_uleb(&mut cd, 0); // 0 virtual methods
        push_uleb(&mut cd, 0);
        push_uleb(&mut cd, 0x101a); // $VALUES
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x4019); // EDITION_2023
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x4019); // EDITION_UNKNOWN
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x0019); // UNKNOWN_VALUE
        push_uleb(&mut cd, 4);
        push_uleb(&mut cd, 0x0012); // value (delta from 0 in instance)
        push_uleb(&mut cd, 0);
        push_uleb(&mut cd, 0x0008);
        push_uleb(&mut cd, clinit_off as u32);
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x0002);
        push_uleb(&mut cd, init_off as u32);
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x0009);
        push_uleb(&mut cd, for_num_off as u32);
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x0009);
        push_uleb(&mut cd, val_of_off as u32);
        push_uleb(&mut cd, 1);
        push_uleb(&mut cd, 0x0009);
        push_uleb(&mut cd, values_off as u32);
        dex[data_at..data_at + cd.len()].copy_from_slice(&cd);
        data_at += cd.len();
        while !data_at.is_multiple_of(4) {
            data_at += 1;
        }
        let map_off = data_at;
        dex[map_off..map_off + 4].copy_from_slice(&1u32.to_le_bytes());
        data_at += 16;

        dex[cls_off..cls_off + 4].copy_from_slice(&1u32.to_le_bytes()); // ProtoEdition
        dex[cls_off + 4..cls_off + 8].copy_from_slice(&0x4011u32.to_le_bytes()); // public final enum
        dex[cls_off + 8..cls_off + 12].copy_from_slice(&2u32.to_le_bytes()); // super Enum
        dex[cls_off + 16..cls_off + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        dex[cls_off + 24..cls_off + 28].copy_from_slice(&(class_data_off as u32).to_le_bytes());

        let file_size = (data_at + 15) & !3;
        dex.truncate(file_size);
        dex[32..36].copy_from_slice(&(file_size as u32).to_le_bytes());
        dex[52..56].copy_from_slice(&(map_off as u32).to_le_bytes());
        dex[56..60].copy_from_slice(&(str_vals.len() as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(str_off as u32).to_le_bytes());
        dex[64..68].copy_from_slice(&(tmap.len() as u32).to_le_bytes());
        dex[68..72].copy_from_slice(&(type_off as u32).to_le_bytes());
        dex[72..76].copy_from_slice(&(num_protos as u32).to_le_bytes());
        dex[76..80].copy_from_slice(&(proto_off as u32).to_le_bytes());
        dex[80..84].copy_from_slice(&(num_fields as u32).to_le_bytes());
        dex[84..88].copy_from_slice(&(field_off as u32).to_le_bytes());
        dex[88..92].copy_from_slice(&(num_methods as u32).to_le_bytes());
        dex[92..96].copy_from_slice(&(meth_off as u32).to_le_bytes());
        dex[96..100].copy_from_slice(&1u32.to_le_bytes());
        dex[100..104].copy_from_slice(&(cls_off as u32).to_le_bytes());
        let data_size = file_size - data_start;
        dex[104..108].copy_from_slice(&(data_size as u32).to_le_bytes());
        dex[108..112].copy_from_slice(&(data_start as u32).to_le_bytes());
        dex
    }

    #[test]
    fn decompiles_java_enum_and_passes_javac() {
        let dex_bytes = assemble_enum_test_dex();
        let ctx = JavaLinkContext {
            app_package: Some("com.acme".to_owned()),
            ..JavaLinkContext::default()
        };
        let rep = decompile_dex_bytes(&dex_bytes, &JavaDecompileOptions::default(), &ctx).unwrap();
        assert_eq!(rep.classes_emitted, 1);
        let src = &rep.classes[0].source;
        assert!(src.contains("public enum ProtoEdition {"), "{src}");
        assert!(src.contains("EDITION_UNKNOWN(0),"), "{src}");
        assert!(src.contains("EDITION_2023(1000);"), "{src}");
        assert!(src.contains("UNKNOWN_VALUE = 0;"), "{src}");
        assert!(
            src.contains("return null;") || src.contains("? null :"),
            "{src}"
        );
        assert!(!src.contains("? 0 :"), "{src}");
        assert!(!src.contains("$VALUES"), "{src}");
        assert!(!src.contains("super("), "{src}");
        assert!(!src.contains("static values("), "{src}");

        let ws_dir = crate::oss_resolver::create_scoped_temp_dir("enum_javac_unit").unwrap();
        let jpath = ws_dir.path().join("java/com/acme/ProtoEdition.java");
        fs::create_dir_all(jpath.parent().unwrap()).unwrap();
        fs::write(&jpath, src).unwrap();
        let vrep = crate::verify_build::verify_workspace_build(ws_dir.path()).unwrap();
        assert_eq!(vrep.status, "ok", "{vrep:?}");
        if std::process::Command::new("javac")
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            assert_eq!(vrep.toolchain_status, "compiler_verified", "{vrep:?}");
        }
    }

    #[test]
    fn ctor_catch_dedup_and_nested_bool_ternary_normalize_cleanly() {
        // 1A: Kotlin $default pre-`this(...)` folding
        let mut default_ctor = vec![
            JavaStmt::VarDecl {
                ty: "Object".into(),
                name: "obj1".into(),
                init: None,
            },
            JavaStmt::If {
                cond: "(mask & 1) != 0".into(),
                then_body: vec![JavaStmt::ExprStmt("obj = factory.make()".into())],
                else_body: Vec::new(),
            },
            JavaStmt::ExprStmt("obj1 = obj".into()),
            JavaStmt::ExprStmt("Intrinsics.checkNotNullParameter(tag, \"tag\")".into()),
            JavaStmt::ExprStmt("this(obj1, tag)".into()),
        ];
        cleanup_method_stmts(&mut default_ctor, true, false, false, &[]);
        assert!(
            matches!(default_ctor.first(), Some(JavaStmt::ExprStmt(s)) if s.starts_with("this(")),
            "expected folded `this(...)` at index 0, got: {default_ctor:?}"
        );
        let mut out_ctor = String::new();
        format_stmts(&default_ctor, 1, &mut out_ctor);
        assert!(out_ctor.contains("factory.make()"), "{out_ctor}");
        assert!(
            out_ctor.contains("Intrinsics.checkNotNullParameter(tag, \"tag\")"),
            "{out_ctor}"
        );

        // 1B: Pre-`super()` Intrinsics check removes bare `super()` everywhere
        let mut simple_ctor = vec![
            JavaStmt::ExprStmt("Intrinsics.checkNotNullParameter(x, \"x\")".into()),
            JavaStmt::ExprStmt("super()".into()),
            JavaStmt::ExprStmt("a = x".into()),
        ];
        cleanup_method_stmts(&mut simple_ctor, true, false, false, &[]);
        let mut out_simple = String::new();
        format_stmts(&simple_ctor, 1, &mut out_simple);
        assert!(!out_simple.contains("super()"), "{out_simple}");
        assert!(out_simple.contains("a = x;"), "{out_simple}");

        // 2: Scoped catch parameter & hoisted Throwable deduplication
        let mut hoisted = vec![
            ("ex".to_owned(), "Throwable".to_owned()),
            ("exShared".to_owned(), "Throwable".to_owned()),
        ];
        let mut try_stmts = vec![
            JavaStmt::TryCatch {
                try_body: vec![JavaStmt::ExprStmt("work()".into())],
                catches: vec![
                    (
                        "UnsatisfiedLinkError".into(),
                        "ex".into(),
                        vec![JavaStmt::TryCatch {
                            try_body: vec![JavaStmt::ExprStmt("retry()".into())],
                            catches: vec![(
                                "SecurityException".into(),
                                "ex".into(),
                                vec![JavaStmt::Return(Some("ex.toString()".into()))],
                            )],
                            finally_body: None,
                        }],
                    ),
                    (
                        "SecurityException".into(),
                        "ex".into(),
                        vec![JavaStmt::Return(Some("ex.toString()".into()))],
                    ),
                ],
                finally_body: None,
            },
            JavaStmt::TryCatch {
                try_body: vec![JavaStmt::ExprStmt("exShared = new Throwable()".into())],
                catches: vec![(
                    "Exception".into(),
                    "exShared".into(),
                    vec![JavaStmt::Throw("exShared".into())],
                )],
                finally_body: None,
            },
        ];
        dedup_scoped_variables(&mut try_stmts, &BTreeSet::new(), &mut hoisted);
        assert!(
            !hoisted.iter().any(|(n, _)| n == "ex"),
            "catch-only `ex` should be pruned: {hoisted:?}"
        );
        assert!(
            hoisted.iter().any(|(n, _)| n == "exShared"),
            "`exShared` referenced in try_body must stay hoisted: {hoisted:?}"
        );
        let mut out_try = String::new();
        format_stmts(&try_stmts, 1, &mut out_try);
        assert!(
            out_try.contains("catch (SecurityException ex_c1)"),
            "{out_try}"
        );
        assert!(
            out_try.contains("catch (Exception exShared_c2)"),
            "{out_try}"
        );

        // 3: Nested right-associative boolean ternary normalization with hoisted `boolean` local
        let hoisted_bool = vec![("flag".to_owned(), "boolean".to_owned())];
        let mut ternary_stmts = vec![JavaStmt::ExprStmt(
            "flag = c1 ? c2 ? c3 ? check() : 1 : prev : prev".into(),
        )];
        normalize_boolean_locals(&mut ternary_stmts, &hoisted_bool);
        let mut out_tern = String::new();
        format_stmts(&ternary_stmts, 1, &mut out_tern);
        assert!(out_tern.contains(": true : prev : prev"), "{out_tern}");
    }
}

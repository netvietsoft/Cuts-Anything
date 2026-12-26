//! One-shot Unity WebGL -> HTML5 port kit exporter (`cuts unity-html5-kit`).
//!
//! Discovers `.data`/`.data.br`/`.data.unityweb` + sibling `.wasm`/`.wasm.br`/`.wasm.code.unityweb`
//! from a game directory or build file, then produces a clean, self-contained HTML5 kit:
//! - `textures/*.png` (all decoded Texture2D formats)
//! - `sprites/*.png` + `sprites/spritesheet.json` (cropped Sprite atlas frames)
//! - `audio/*.m4a|ogg|mp3|wav` (browser-ready audio)
//! - `data/*` (TextAsset JSON/CSV/XML/txt)
//! - `fonts/*.ttf|otf` (UI fonts)
//! - `meshes/*.obj` + `meshes/*.glb` (3D meshes)
//! - `scenes/` (reconstructed Unity scene hierarchy & GameObject/RectTransform layout)
//! - `scripts/user-assemblies.json` (game-author classes, fields, methods & WASM func indices)
//! - `scripts/decompiled/*.c` (optional symbolized C-like pseudocode for user gameplay methods)
//! - `kit-manifest.json`

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::il2cpp::{self, Il2CppScriptIndex};
use crate::store;
use crate::unity_media::{self, ExtractMediaOptions, MediaKindFilter};
use crate::unity_scene;
use crate::unity_webgl::{self, WebglInnerKind};

#[derive(Debug, Clone)]
pub struct UnityHtml5KitOptions {
    pub wasm_path: Option<PathBuf>,
    pub assembly_filter: String,
    pub asset_limit: usize,
    pub raw_fallback: bool,
    pub decompile_user_limit: usize,
    pub store_root: Option<PathBuf>,
    pub bake_spine: bool,
    pub html_preview: bool,
}

impl Default for UnityHtml5KitOptions {
    fn default() -> Self {
        Self {
            wasm_path: None,
            assembly_filter: "user".to_owned(),
            asset_limit: 2000,
            raw_fallback: false,
            decompile_user_limit: 0,
            store_root: None,
            bake_spine: false,
            html_preview: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledUserMethodInfo {
    pub full_name: String,
    pub image: String,
    pub wasm_func_index: u32,
    pub operator_count: usize,
    pub output_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityHtml5KitSummary {
    pub status: String,
    pub unity_version: String,
    pub data_input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_input: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_binary_input: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
    pub textures_found: usize,
    pub textures_exported: usize,
    pub textures_unsupported: usize,
    pub sprites_found: usize,
    pub sprites_exported: usize,
    pub audio_found: usize,
    pub audio_exported: usize,
    #[serde(default)]
    pub fmod_audio_found: usize,
    #[serde(default)]
    pub fmod_audio_exported: usize,
    #[serde(default)]
    pub addressable_bundles_scanned: usize,
    #[serde(default)]
    pub addressables_entries_count: usize,
    pub text_assets_found: usize,
    pub text_assets_exported: usize,
    #[serde(default)]
    pub scriptable_objects_exported: usize,
    pub fonts_found: usize,
    pub fonts_exported: usize,
    pub meshes_found: usize,
    pub meshes_exported: usize,
    pub scenes_emitted: usize,
    pub prefabs_emitted: usize,
    pub game_objects_recovered: usize,
    pub il2cpp_metadata_version: u32,
    #[serde(default)]
    pub il2cpp_resolved_types: usize,
    #[serde(default)]
    pub il2cpp_resolved_field_offsets: usize,
    pub assembly_filter: String,
    pub user_assemblies: Vec<String>,
    pub user_types: usize,
    pub user_methods_total: usize,
    pub user_methods_resolved: usize,
    pub decompiled_methods_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decompiled_methods: Vec<DecompiledUserMethodInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spritesheet_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_assemblies_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_layouts_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addressables_catalog_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scene_hierarchy_path: Option<String>,
    #[serde(default)]
    pub wwise_audio_found: usize,
    #[serde(default)]
    pub wwise_audio_exported: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwise_manifest_path: Option<String>,
    #[serde(default)]
    pub spine_baked_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spine_manifest_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_preview_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kit_manifest_path: Option<String>,
}

struct DiscoveredUnityInputs {
    data_path: PathBuf,
    wasm_path: Option<PathBuf>,
    metadata_path: Option<PathBuf>,
    fmod_banks: Vec<PathBuf>,
    addressable_bundles: Vec<PathBuf>,
}

fn find_files_shallow(dir: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Parse `index.html` for Unity `dataUrl` / `codeUrl` string literals when a Build/
/// folder holds multiple `.data`/`.wasm` variants (e.g. an old smaller build alongside
/// the primary build).
fn extract_index_html_build_hint(root: &Path, key: &str) -> Option<PathBuf> {
    let html_path = root.join("index.html");
    let raw = fs::read_to_string(&html_path).ok()?;
    let idx = raw.find(key)?;
    let tail = &raw[idx + key.len()..];
    let q_off = tail.find(['"', '\''])?;
    let quote = tail.as_bytes()[q_off] as char;
    let rest = &tail[q_off + 1..];
    let end = rest.find(quote)?;
    let rel = rest[..end].trim();
    if rel.is_empty() || rel.contains("${") || rel.starts_with("http") {
        return None;
    }
    let clean = rel.trim_start_matches("./").trim_start_matches('/');
    let cand = root.join(clean);
    if cand.is_file() {
        return Some(cand);
    }
    // Also check Build/<basename> in case buildUrl was concatenated
    if let Some(fname) = Path::new(clean).file_name() {
        let b = root.join("Build").join(fname);
        if b.is_file() {
            return Some(b);
        }
    }
    None
}

fn file_size_or_zero(p: &Path) -> u64 {
    fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

fn build_stem_prefix(p: &Path) -> String {
    let name = p
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.split('.').next().unwrap_or(&name).to_owned()
}

fn discover_unity_inputs(
    input: &Path,
    explicit_wasm: Option<&Path>,
) -> Result<DiscoveredUnityInputs> {
    if input.is_file() {
        let mut wasm_path = explicit_wasm.map(Path::to_path_buf);
        let mut fmod_banks = Vec::new();
        let mut addressable_bundles = Vec::new();
        if let Some(parent) = input.parent() {
            if wasm_path.is_none() {
                let target_stem = build_stem_prefix(input);
                let mut wasm_cands: Vec<PathBuf> = find_files_shallow(parent, 0)
                    .into_iter()
                    .filter(|p| {
                        if p == input {
                            return false;
                        }
                        let lower = p
                            .file_name()
                            .map(|s| s.to_string_lossy().to_ascii_lowercase())
                            .unwrap_or_default();
                        lower.contains("wasm")
                            && !lower.contains("framework")
                            && matches!(
                                unity_webgl::probe_file(p).ok().flatten(),
                                Some((_, WebglInnerKind::Wasm))
                            )
                    })
                    .collect();
                wasm_cands.sort_by_key(|p| {
                    let same_stem = build_stem_prefix(p) == target_stem;
                    (
                        std::cmp::Reverse(same_stem),
                        std::cmp::Reverse(file_size_or_zero(p)),
                    )
                });
                wasm_path = wasm_cands.into_iter().next();
            }
            // Check sibling/parent StreamingAssets for FMOD .bank & Addressables .bundle
            let game_root = if parent
                .file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("build"))
            {
                parent.parent().unwrap_or(parent)
            } else {
                parent
            };
            let sa = game_root.join("StreamingAssets");
            if sa.is_dir() {
                for p in find_files_shallow(&sa, 4) {
                    let lower = p
                        .file_name()
                        .map(|s| s.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    if lower.ends_with(".bank") && !lower.ends_with(".strings.bank") {
                        fmod_banks.push(p);
                    } else if lower.ends_with(".bundle") {
                        addressable_bundles.push(p);
                    }
                }
            }
        }
        return Ok(DiscoveredUnityInputs {
            data_path: input.to_path_buf(),
            wasm_path,
            metadata_path: None,
            fmod_banks,
            addressable_bundles,
        });
    }

    if !input.is_dir() {
        bail!("Unity HTML5 kit input path not found: {}", input.display());
    }

    let files = find_files_shallow(input, 4);
    let mut data_cands: Vec<PathBuf> = Vec::new();
    let mut wasm_cands: Vec<PathBuf> = Vec::new();
    let mut fallback_assets: Option<PathBuf> = None;
    let mut metadata_path: Option<PathBuf> = None;
    let mut fmod_banks: Vec<PathBuf> = Vec::new();
    let mut addressable_bundles: Vec<PathBuf> = Vec::new();

    for p in &files {
        let lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower == "global-metadata.dat" && metadata_path.is_none() {
            metadata_path = Some(p.clone());
            continue;
        }
        if lower.ends_with(".bank") && !lower.ends_with(".strings.bank") {
            fmod_banks.push(p.clone());
            continue;
        }
        if lower.ends_with(".bundle") {
            addressable_bundles.push(p.clone());
            continue;
        }
        if lower.contains("wasm")
            && !lower.contains("framework")
            && matches!(
                unity_webgl::probe_file(p).ok().flatten(),
                Some((_, WebglInnerKind::Wasm))
            )
        {
            wasm_cands.push(p.clone());
            continue;
        }
        if (lower.contains(".data") || lower.ends_with(".unityweb"))
            && !lower.contains("wasm")
            && !lower.contains("framework")
            && matches!(
                unity_webgl::probe_file(p).ok().flatten(),
                Some((_, WebglInnerKind::UnityWebData))
            )
        {
            data_cands.push(p.clone());
            continue;
        }
        if fallback_assets.is_none()
            && (lower.ends_with(".unity3d") || lower == "sharedassets0.assets")
        {
            fallback_assets = Some(p.clone());
        }
    }

    // Prefer index.html `dataUrl` if valid, otherwise pick the LARGEST UnityWebData file!
    let html_data = extract_index_html_build_hint(input, "dataUrl").filter(|p| {
        matches!(
            unity_webgl::probe_file(p).ok().flatten(),
            Some((_, WebglInnerKind::UnityWebData))
        )
    });
    data_cands.sort_by_key(|p| std::cmp::Reverse(file_size_or_zero(p)));
    let chosen_data = html_data
        .or_else(|| data_cands.into_iter().next())
        .or(fallback_assets)
        .unwrap_or_else(|| input.to_path_buf());

    // Prefer explicit --wasm, then index.html `codeUrl`, then stem-matching/largest WASM!
    let chosen_wasm = if let Some(ew) = explicit_wasm {
        Some(ew.to_path_buf())
    } else if let Some(hw) = extract_index_html_build_hint(input, "codeUrl").filter(|p| {
        matches!(
            unity_webgl::probe_file(p).ok().flatten(),
            Some((_, WebglInnerKind::Wasm))
        )
    }) {
        Some(hw)
    } else {
        let target_stem = build_stem_prefix(&chosen_data);
        wasm_cands.sort_by_key(|p| {
            let same_stem = build_stem_prefix(p) == target_stem;
            (
                std::cmp::Reverse(same_stem),
                std::cmp::Reverse(file_size_or_zero(p)),
            )
        });
        wasm_cands.into_iter().next()
    };

    Ok(DiscoveredUnityInputs {
        data_path: chosen_data,
        wasm_path: chosen_wasm,
        metadata_path,
        fmod_banks,
        addressable_bundles,
    })
}

fn method_decompile_priority(name: &str) -> u8 {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "start"
            | "awake"
            | "update"
            | "fixedupdate"
            | "lateupdate"
            | "onenable"
            | "ondisable"
            | "init"
            | "initialize"
            | "play"
            | "startgame"
            | "gameover"
            | "onclick"
    ) {
        0
    } else if lower.starts_with("on")
        || lower.contains("score")
        || lower.contains("level")
        || lower.contains("move")
        || lower.contains("spawn")
        || lower.contains("damage")
        || lower.contains("click")
        || lower.contains("buy")
        || lower.contains("win")
        || lower.contains("lose")
    {
        1
    } else if lower == ".ctor"
        || lower == ".cctor"
        || lower.starts_with("get_")
        || lower.starts_with("set_")
    {
        3
    } else {
        2
    }
}

fn sanitize_script_filename(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.len() > 100 {
        out.truncate(100);
    }
    if out.is_empty() {
        "method".to_owned()
    } else {
        out
    }
}

/// Inspect or export a complete Unity WebGL -> HTML5 port kit.
/// Pass `output_dir: None` for read-only inspection (used by MCP).
pub fn build_unity_html5_kit(
    input: &Path,
    output_dir: Option<&Path>,
    options: &UnityHtml5KitOptions,
) -> Result<UnityHtml5KitSummary> {
    let discovered = discover_unity_inputs(input, options.wasm_path.as_deref())?;

    if let Some(out) = output_dir {
        fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    }

    let is_split_container = crate::split_apk::is_split_container_path(&discovered.data_path);
    let is_android_container = is_split_container
        || discovered
            .data_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("apk"));

    // 1. Media assets (Texture2D PNG, Sprite + SpriteAtlas slices, AudioClip, TextAsset,
    //    ScriptableObject JSON, Font, Mesh OBJ+textured GLB) + sibling Addressables `.bundle`s
    let embedded_bundles = if is_split_container {
        crate::split_apk::VirtualSplitContainer::open(&discovered.data_path)
            .map(|vc| vc.report().unity_bundles.len())
            .unwrap_or(0)
    } else {
        0
    };
    let addressable_bundles_scanned = discovered.addressable_bundles.len() + embedded_bundles;
    let media_report = unity_media::extract_unity_media_with_extras(
        &discovered.data_path,
        &discovered.addressable_bundles,
        output_dir,
        &ExtractMediaOptions {
            kind: MediaKindFilter::All,
            limit: options.asset_limit,
            raw_fallback: options.raw_fallback,
        },
    )?;

    // 1b. FMOD `.bank` audio banks under StreamingAssets (RIFF -> multi-sample FSB5 -> WAV/MP3)
    let mut fmod_audio_found = 0usize;
    let mut fmod_audio_exported = 0usize;
    for bank in &discovered.fmod_banks {
        if let Ok(clips) =
            unity_media::extract_fmod_bank_audio(bank, output_dir, options.asset_limit)
        {
            fmod_audio_found += clips.len();
            fmod_audio_exported += clips.iter().filter(|c| c.status == "exported").count();
        }
    }

    // 1c. Addressables catalog (`catalog.json` or binary Unity 6 `catalog.bin`)
    let addressables_report =
        crate::unity_addressables::inspect_addressables_path(&discovered.data_path, 2000).ok();
    let addressables_entries_count = addressables_report
        .as_ref()
        .map_or(0, |r| r.entries_decoded);
    let mut addressables_catalog_path = None;
    if let (Some(out), Some(cat)) = (output_dir, &addressables_report) {
        let cat_path = out.join("addressables-catalog.json");
        fs::write(&cat_path, serde_json::to_string_pretty(cat)?)?;
        addressables_catalog_path = Some(cat_path.display().to_string());
    }

    // 2. Scene hierarchy & GameObjects / MonoBehaviours
    let scene_out = output_dir.map(|d| d.join("scenes"));
    let scene_meta = discovered
        .metadata_path
        .as_deref()
        .or(Some(discovered.data_path.as_path()));
    let max_scene_assets = if is_android_container { 1024 } else { 128 };
    let scene_report = unity_scene::reconstruct_unity_project(
        &discovered.data_path,
        scene_meta,
        scene_out.as_deref(),
        max_scene_assets,
    )
    .ok();

    let scene_hierarchy_path = scene_out.as_ref().and_then(|d| {
        let p = d.join("unity/scene-hierarchy.json");
        p.exists().then(|| p.display().to_string())
    });

    // 3. IL2CPP Metadata + native ARM/ELF or WebGL WASM method mapping + filtered user-assemblies index
    let mut parsed_meta_opt = None;
    let mut loaded_wasm_opt: Option<(Vec<u8>, Option<&'static str>)> = None;
    let mut native_binary_input: Option<String> = None;

    if is_android_container
        && let Ok((recovered, native_member)) =
            il2cpp::recover_parsed_metadata_from_container(&discovered.data_path, None)
    {
        parsed_meta_opt = Some(recovered);
        native_binary_input = native_member;
    }

    if parsed_meta_opt.is_none() {
        let meta_source = discovered
            .metadata_path
            .as_deref()
            .unwrap_or(&discovered.data_path);
        let raw_meta_opt = unity_webgl::load_il2cpp_metadata_from_path(meta_source).ok();
        if let Some(ref raw_meta) = raw_meta_opt {
            if let Some(ref wasm_p) = discovered.wasm_path {
                if let Ok((wasm_bytes, comp)) = unity_webgl::load_wasm_file_capped(
                    wasm_p,
                    (crate::wasm::MAX_MODULE_BYTES as usize) + 1,
                ) {
                    if let Ok(recovered) =
                        il2cpp::recover_wasm_method_indices(&wasm_bytes, raw_meta)
                    {
                        parsed_meta_opt = Some(recovered);
                        loaded_wasm_opt = Some((wasm_bytes, comp));
                    }
                }
            }
            if parsed_meta_opt.is_none() {
                parsed_meta_opt = il2cpp::parse_metadata(raw_meta).ok();
            }
        }
    }

    let script_index: Option<Il2CppScriptIndex> = parsed_meta_opt
        .as_ref()
        .map(|m| il2cpp::build_assembly_script_index(m, Some(&options.assembly_filter)));

    let mut user_assemblies_path = None;
    let mut type_layouts_path = None;
    if let (Some(out), Some(idx)) = (output_dir, &script_index) {
        let scripts_dir = out.join("scripts");
        fs::create_dir_all(&scripts_dir)?;
        let idx_path = scripts_dir.join("user-assemblies.json");
        fs::write(&idx_path, serde_json::to_string_pretty(idx)?)?;
        user_assemblies_path = Some(idx_path.display().to_string());

        if let Some(meta) = &parsed_meta_opt
            && meta.resolved_field_offset_count > 0
        {
            let layouts: Vec<serde_json::Value> = meta
                .types
                .iter()
                .filter(|ty| {
                    il2cpp::matches_assembly_filter(&ty.image_name, &options.assembly_filter)
                        && ty.name != "<Module>"
                        && !ty.name.starts_with('<')
                })
                .map(|ty| {
                    let full_name = if ty.namespace.is_empty() {
                        ty.name.clone()
                    } else {
                        format!("{}.{}", ty.namespace, ty.name)
                    };
                    let fields: Vec<serde_json::Value> = ty
                        .fields
                        .iter()
                        .map(|f| {
                            serde_json::json!({
                                "name": f.name,
                                "token": f.token,
                                "type": f.resolved_type,
                                "byte_offset": f.byte_offset,
                                "const_value": f.const_value,
                            })
                        })
                        .collect();
                    let m_start = ty.method_start as usize;
                    let m_end = m_start
                        .saturating_add(usize::from(ty.method_count))
                        .min(meta.methods.len());
                    let methods: Vec<serde_json::Value> = if m_start < m_end {
                        meta.methods[m_start..m_end]
                            .iter()
                            .map(|m| {
                                serde_json::json!({
                                    "name": m.name,
                                    "va": m.va.map(|v| format!("0x{v:x}")),
                                    "return_type": m.return_type,
                                    "param_names": m.param_names,
                                    "param_types": m.param_types,
                                })
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                    serde_json::json!({
                        "image": ty.image_name,
                        "namespace": ty.namespace,
                        "name": ty.name,
                        "full_name": full_name,
                        "is_valuetype": ty.is_valuetype,
                        "is_enum": ty.is_enum,
                        "interfaces": ty.interfaces,
                        "fields": fields,
                        "properties": ty.properties,
                        "methods": methods,
                    })
                })
                .collect();
            let layouts_doc = serde_json::json!({
                "metadata_version": meta.version,
                "assembly_filter": options.assembly_filter,
                "native_binary": native_binary_input,
                "metadata_registration_va": meta.metadata_registration_va.map(|v| format!("0x{v:x}")),
                "resolved_types": meta.resolved_type_count,
                "resolved_field_offsets": meta.resolved_field_offset_count,
                "type_count": layouts.len(),
                "types": layouts,
            });
            let lp = scripts_dir.join("type-layouts.json");
            fs::write(&lp, serde_json::to_string_pretty(&layouts_doc)?)?;
            type_layouts_path = Some(lp.display().to_string());
        }
    }

    // 4. Optional batch decompilation of user gameplay methods to symbolized C-like pseudocode
    let mut decompiled_methods = Vec::new();
    if options.decompile_user_limit > 0
        && let (Some(out), Some(wasm_p), Some((wasm_bytes, comp)), Some(meta)) = (
            output_dir,
            discovered.wasm_path.as_ref(),
            loaded_wasm_opt.as_ref(),
            parsed_meta_opt.as_ref(),
        )
    {
        let store_dir = options
            .store_root
            .clone()
            .unwrap_or_else(|| out.join(".cuts-store"));
        if let Ok(snapshot) = store::snapshot_input(wasm_p, &store_dir, 512 * 1024 * 1024) {
            let func_symbols = il2cpp::build_wasm_symbol_map(meta);
            let wasm_imports = il2cpp::extract_wasm_import_func_names(wasm_bytes);
            let decomp_dir = out.join("scripts").join("decompiled");
            fs::create_dir_all(&decomp_dir)?;

            let mut candidates: Vec<&il2cpp::MethodRecord> = meta
                .methods
                .iter()
                .filter(|m| {
                    m.wasm_func_index.is_some()
                        && il2cpp::matches_assembly_filter(&m.image_name, &options.assembly_filter)
                        && !m.declaring_type.starts_with('<')
                        && !m.name.starts_with('<')
                })
                .collect();
            candidates.sort_by_key(|m| (method_decompile_priority(&m.name), m.index));

            let mut seen_funcs = std::collections::HashSet::new();
            for m in candidates {
                if decompiled_methods.len() >= options.decompile_user_limit {
                    break;
                }
                let Some(fidx) = m.wasm_func_index else {
                    continue;
                };
                if !seen_funcs.insert(fidx) {
                    continue;
                }
                if let Ok(val) = il2cpp::decompile_wasm_method_cached(
                    &store_dir,
                    &snapshot.binary_id,
                    &snapshot.path,
                    *comp,
                    meta,
                    &func_symbols,
                    &wasm_imports,
                    &format!("func#{fidx}"),
                ) {
                    let fname =
                        format!("{}_f{fidx}.c", sanitize_script_filename(&m.c_symbol_name()));
                    let dest = decomp_dir.join(&fname);
                    let header = format!(
                        "// IL2CPP [{}] {}({}) @ func#{fidx}\n",
                        m.image_name,
                        m.display_name(),
                        m.param_names.join(", ")
                    );
                    let body = val["pseudocode"].as_str().unwrap_or("");
                    let _ = fs::write(&dest, format!("{header}{body}"));
                    decompiled_methods.push(DecompiledUserMethodInfo {
                        full_name: m.display_name(),
                        image: m.image_name.clone(),
                        wasm_func_index: fidx,
                        operator_count: val["operator_count"].as_u64().unwrap_or(0) as usize,
                        output_path: dest.display().to_string(),
                    });
                }
            }
        }
    }

    let unity_version = if !media_report.unity_version.is_empty() {
        media_report.unity_version.clone()
    } else {
        scene_report
            .as_ref()
            .map(|s| s.unity_version.clone())
            .unwrap_or_default()
    };

    let mut summary = UnityHtml5KitSummary {
        status: "complete".to_owned(),
        unity_version,
        data_input: discovered.data_path.display().to_string(),
        wasm_input: discovered.wasm_path.map(|p| p.display().to_string()),
        native_binary_input,
        output_dir: output_dir.map(|p| p.display().to_string()),
        textures_found: media_report.textures_found,
        textures_exported: media_report.textures_exported,
        textures_unsupported: media_report.textures_unsupported,
        sprites_found: media_report.sprites_found,
        sprites_exported: media_report.sprites_exported,
        audio_found: media_report.audio_found + fmod_audio_found,
        audio_exported: media_report.audio_exported + fmod_audio_exported,
        fmod_audio_found,
        fmod_audio_exported,
        addressable_bundles_scanned,
        addressables_entries_count,
        text_assets_found: media_report.text_assets_found,
        text_assets_exported: media_report.text_assets_exported,
        scriptable_objects_exported: media_report.scriptable_objects_exported,
        fonts_found: media_report.fonts_found,
        fonts_exported: media_report.fonts_exported,
        meshes_found: media_report.meshes_found,
        meshes_exported: media_report.meshes_exported,
        scenes_emitted: scene_report.as_ref().map_or(0, |s| s.scenes_emitted),
        prefabs_emitted: scene_report.as_ref().map_or(0, |s| s.prefabs_emitted),
        game_objects_recovered: scene_report
            .as_ref()
            .map_or(0, |s| s.game_objects_recovered),
        il2cpp_metadata_version: parsed_meta_opt.as_ref().map_or(0, |m| m.version),
        il2cpp_resolved_types: parsed_meta_opt
            .as_ref()
            .map_or(0, |m| m.resolved_type_count),
        il2cpp_resolved_field_offsets: parsed_meta_opt
            .as_ref()
            .map_or(0, |m| m.resolved_field_offset_count),
        assembly_filter: options.assembly_filter.clone(),
        user_assemblies: script_index
            .as_ref()
            .map(|s| s.assemblies.clone())
            .unwrap_or_default(),
        user_types: script_index.as_ref().map_or(0, |s| s.total_types),
        user_methods_total: script_index.as_ref().map_or(0, |s| s.total_methods),
        user_methods_resolved: script_index.as_ref().map_or(0, |s| s.resolved_methods),
        decompiled_methods_count: decompiled_methods.len(),
        decompiled_methods,
        spritesheet_path: media_report.spritesheet_path,
        user_assemblies_path,
        type_layouts_path,
        addressables_catalog_path,
        scene_hierarchy_path,
        wwise_audio_found: 0,
        wwise_audio_exported: 0,
        wwise_manifest_path: None,
        spine_baked_count: 0,
        spine_manifest_path: None,
        html_preview_path: None,
        kit_manifest_path: None,
    };

    // 5. Wwise SoundBank (.bnk/.pck) auto-scan
    if let Ok(wrep) =
        crate::wwise::unpack_wwise_path(&discovered.data_path, output_dir, options.asset_limit)
        && !wrep.entries.is_empty()
    {
        summary.wwise_audio_found = wrep.entries.len();
        summary.wwise_audio_exported = wrep.exported_count;
        summary.wwise_manifest_path = wrep.manifest_path;
    }

    // 6. Optional Spine atlas + rig baker (`--bake-spine`)
    if options.bake_spine
        && let Some(out) = output_dir
    {
        let (baked, sp_manifest) = bake_spine_rigs_in_kit(out);
        summary.spine_baked_count = baked;
        summary.spine_manifest_path = sp_manifest;
    }

    // 7. Optional zero-CDN HTML5 reference preview (`--html-preview`)
    if options.html_preview
        && let Some(out) = output_dir
        && let Ok(hp) = write_zero_cdn_html_preview(out, &summary)
    {
        summary.html_preview_path = Some(hp);
    }

    if let Some(out) = output_dir {
        let manifest_path = out.join("kit-manifest.json");
        summary.kit_manifest_path = Some(manifest_path.display().to_string());
        fs::write(&manifest_path, serde_json::to_string_pretty(&summary)?)?;
    }

    Ok(summary)
}

#[derive(Debug, Clone)]
struct AtlasRegion {
    page: String,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    orig_w: i32,
    orig_h: i32,
    off_x: i32,
    off_y: i32,
    rotated: bool,
}

fn parse_spine_atlas_text(text: &str) -> std::collections::HashMap<String, AtlasRegion> {
    let mut map = std::collections::HashMap::new();
    let mut cur_page = String::new();
    let mut cur_name = String::new();
    let mut cur = AtlasRegion {
        page: String::new(),
        x: 0,
        y: 0,
        w: 0,
        h: 0,
        orig_w: 0,
        orig_h: 0,
        off_x: 0,
        off_y: 0,
        rotated: false,
    };
    let flush = |m: &mut std::collections::HashMap<String, AtlasRegion>,
                 name: &mut String,
                 r: &mut AtlasRegion| {
        if !name.is_empty() && r.w > 0 && r.h > 0 {
            if r.orig_w == 0 {
                r.orig_w = r.w;
            }
            if r.orig_h == 0 {
                r.orig_h = r.h;
            }
            m.insert(name.clone(), r.clone());
        }
        name.clear();
    };
    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() {
            flush(&mut map, &mut cur_name, &mut cur);
            cur_page.clear();
            continue;
        }
        let t = line.trim();
        if cur_page.is_empty() {
            cur_page = t.to_owned();
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if cur_name.is_empty() {
                continue;
            }
            let nums = |s: &str| -> Vec<i32> {
                s.split(',')
                    .filter_map(|p| p.trim().parse::<i32>().ok())
                    .collect()
            };
            match k.as_str() {
                "xy" => {
                    let n = nums(v);
                    if n.len() >= 2 {
                        cur.x = n[0];
                        cur.y = n[1];
                    }
                }
                "size" => {
                    let n = nums(v);
                    if n.len() >= 2 {
                        cur.w = n[0];
                        cur.h = n[1];
                    }
                }
                "bounds" => {
                    let n = nums(v);
                    if n.len() >= 4 {
                        cur.x = n[0];
                        cur.y = n[1];
                        cur.w = n[2];
                        cur.h = n[3];
                    }
                }
                "orig" => {
                    let n = nums(v);
                    if n.len() >= 2 {
                        cur.orig_w = n[0];
                        cur.orig_h = n[1];
                    }
                }
                "offset" => {
                    let n = nums(v);
                    if n.len() >= 2 {
                        cur.off_x = n[0];
                        cur.off_y = n[1];
                    }
                }
                "offsets" => {
                    let n = nums(v);
                    if n.len() >= 4 {
                        cur.off_x = n[0];
                        cur.off_y = n[1];
                        cur.orig_w = n[2];
                        cur.orig_h = n[3];
                    }
                }
                "rotate" => {
                    cur.rotated = v.eq_ignore_ascii_case("true") || v == "90" || v == "270";
                }
                _ => {}
            }
        } else {
            flush(&mut map, &mut cur_name, &mut cur);
            cur_name = t.to_owned();
            cur = AtlasRegion {
                page: cur_page.clone(),
                x: 0,
                y: 0,
                w: 0,
                h: 0,
                orig_w: 0,
                orig_h: 0,
                off_x: 0,
                off_y: 0,
                rotated: false,
            };
        }
    }
    flush(&mut map, &mut cur_name, &mut cur);
    map
}

fn bake_single_spine_unit(
    skel_json: &serde_json::Value,
    atlas: &std::collections::HashMap<String, AtlasRegion>,
    tex_dir: &Path,
) -> Option<(u32, u32, Vec<u8>)> {
    let bones_arr = skel_json.get("bones")?.as_array()?;
    let slots_arr = skel_json.get("slots")?.as_array()?;
    let default_skin = skel_json.get("skins").and_then(|s| {
        s.get("default").or_else(|| {
            s.as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|e| e.get("name").and_then(|n| n.as_str()) == Some("default"))
                })
                .and_then(|e| e.get("attachments"))
        })
    })?;

    // Compute world 2D affine transforms: (a, b, c, d, wx, wy)
    let mut world: std::collections::HashMap<String, [f32; 6]> = std::collections::HashMap::new();
    for b in bones_arr {
        let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let parent = b.get("parent").and_then(|v| v.as_str());
        let bx = b.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let by = b.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let rot = (b.get("rotation").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32).to_radians();
        let sx = b.get("scaleX").and_then(|v| v.as_f64()).unwrap_or(1.0) as f32;
        let sy = b.get("scaleY").and_then(|v| v.as_f64()).unwrap_or(1.0) as f32;
        let (sin_r, cos_r) = rot.sin_cos();
        let la = cos_r * sx;
        let lb = -sin_r * sy;
        let lc = sin_r * sx;
        let ld = cos_r * sy;
        let m = if let Some(p) = parent.and_then(|pn| world.get(pn)) {
            [
                p[0] * la + p[1] * lc,
                p[0] * lb + p[1] * ld,
                p[2] * la + p[3] * lc,
                p[2] * lb + p[3] * ld,
                p[0] * bx + p[1] * by + p[4],
                p[2] * bx + p[3] * by + p[5],
            ]
        } else {
            [la, lb, lc, ld, bx, by]
        };
        world.insert(name.to_owned(), m);
    }

    let mut page_cache: std::collections::HashMap<String, (u32, u32, Vec<u8>)> =
        std::collections::HashMap::new();
    let canvas_w = 512u32;
    let canvas_h = 512u32;
    let mut canvas = vec![0u8; (canvas_w as usize) * (canvas_h as usize) * 4];
    let mut drew_any = false;
    let cx = canvas_w as f32 * 0.5;
    let cy = canvas_h as f32 * 0.5;

    for slot in slots_arr {
        let Some(sname) = slot.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(bname) = slot.get("bone").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(aname) = slot.get("attachment").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(att) = default_skin.get(sname).and_then(|s| s.get(aname)) else {
            continue;
        };
        let atype = att.get("type").and_then(|v| v.as_str()).unwrap_or("region");
        if atype != "region" {
            continue;
        }
        let rkey = att.get("path").and_then(|v| v.as_str()).unwrap_or(aname);
        let Some(reg) = atlas.get(rkey).or_else(|| atlas.get(aname)) else {
            continue;
        };
        if !page_cache.contains_key(&reg.page) {
            let p_path = tex_dir.join(&reg.page);
            let Ok(bytes) = fs::read(&p_path) else {
                continue;
            };
            let Ok(decoded) = unity_media::decode_rgba8_png(&bytes) else {
                continue;
            };
            page_cache.insert(reg.page.clone(), decoded);
        }
        let Some((tw, th, rgba)) = page_cache.get(&reg.page) else {
            continue;
        };
        let Some(bm) = world.get(bname) else {
            continue;
        };
        let ax = att.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let ay = att.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let wx = bm[0] * ax + bm[1] * ay + bm[4];
        let wy = bm[2] * ax + bm[3] * ay + bm[5];
        let dw = reg.w.max(1) as f32;
        let dh = reg.h.max(1) as f32;
        let dst_x0 = (cx + wx - dw * 0.5).round() as i32;
        let dst_y0 = (cy - wy - dh * 0.5).round() as i32;
        for py in 0..reg.h {
            for px in 0..reg.w {
                let (sx, sy) = if reg.rotated {
                    (reg.x + py, reg.y + (reg.w - 1 - px))
                } else {
                    (reg.x + px, reg.y + py)
                };
                if sx < 0 || sy < 0 || sx >= *tw as i32 || sy >= *th as i32 {
                    continue;
                }
                let dx = dst_x0 + px;
                let dy = dst_y0 + py;
                if dx < 0 || dy < 0 || dx >= canvas_w as i32 || dy >= canvas_h as i32 {
                    continue;
                }
                let si = ((sy as usize) * (*tw as usize) + (sx as usize)) * 4;
                let di = ((dy as usize) * (canvas_w as usize) + (dx as usize)) * 4;
                let sa = f32::from(rgba[si + 3]) / 255.0;
                if sa <= 0.0 {
                    continue;
                }
                let inv = 1.0 - sa;
                for c in 0..3 {
                    canvas[di + c] = (f32::from(rgba[si + c]) * sa
                        + f32::from(canvas[di + c]) * inv)
                        .clamp(0.0, 255.0) as u8;
                }
                canvas[di + 3] = (f32::from(rgba[si + 3]) + f32::from(canvas[di + 3]) * inv)
                    .clamp(0.0, 255.0) as u8;
                drew_any = true;
            }
        }
    }
    drew_any.then_some((canvas_w, canvas_h, canvas))
}

fn bake_spine_rigs_in_kit(out: &Path) -> (usize, Option<String>) {
    let data_dir = out.join("data");
    let tex_dir = out.join("textures");
    let baked_dir = out.join("spine_baked");
    if !data_dir.is_dir() {
        return (0, None);
    }
    let mut baked_items = Vec::new();
    let Ok(rd) = fs::read_dir(&data_dir) else {
        return (0, None);
    };
    let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    files.sort();
    for p in &files {
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".atlas") || lower.ends_with(".atlas.txt")) {
            continue;
        }
        let stem = name
            .strip_suffix(".atlas.txt")
            .or_else(|| name.strip_suffix(".atlas"))
            .unwrap_or(name);
        let Ok(atlas_txt) = fs::read_to_string(p) else {
            continue;
        };
        let atlas = parse_spine_atlas_text(&atlas_txt);
        if atlas.is_empty() {
            continue;
        }
        let skel_json = [
            data_dir.join(format!("{stem}.json")),
            data_dir.join(format!("{stem}.skel.json")),
        ]
        .into_iter()
        .find_map(|jp| {
            fs::read_to_string(jp)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
        })
        .or_else(|| {
            [
                data_dir.join(format!("{stem}.skel")),
                data_dir.join(format!("{stem}.skel.bytes")),
            ]
            .into_iter()
            .find_map(|sp| {
                fs::read(sp)
                    .ok()
                    .and_then(|b| crate::game_formats::convert_spine_skel_to_json(&b).ok())
            })
        });
        let Some(sj) = skel_json else {
            continue;
        };
        if let Some((w, h, rgba)) = bake_single_spine_unit(&sj, &atlas, &tex_dir)
            && let Ok(png) = unity_media::encode_rgba8_png(w, h, &rgba)
        {
            let _ = fs::create_dir_all(&baked_dir);
            let out_png = baked_dir.join(format!("{}.png", sanitize_script_filename(stem)));
            if fs::write(&out_png, &png).is_ok() {
                baked_items.push(serde_json::json!({
                    "unit": stem,
                    "png": out_png.file_name().and_then(|s| s.to_str()).unwrap_or(""),
                    "width": w,
                    "height": h,
                }));
            }
        }
    }
    let manifest_path = out.join("spine-manifest.json");
    let _ = fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "baked_count": baked_items.len(),
            "units": baked_items,
        }))
        .unwrap_or_default(),
    );
    (baked_items.len(), Some(manifest_path.display().to_string()))
}

fn list_rel_files(dir: &Path, exts: &[&str], cap: usize) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file()
            && let Some(ext) = p.extension().and_then(|e| e.to_str())
            && exts.iter().any(|x| ext.eq_ignore_ascii_case(x))
            && let Some(nm) = p.file_name().and_then(|s| s.to_str())
        {
            out.push(nm.to_owned());
        }
    }
    out.sort();
    out.truncate(cap);
    out
}

fn write_zero_cdn_html_preview(out: &Path, summary: &UnityHtml5KitSummary) -> Result<String> {
    let pdir = out.join("preview");
    fs::create_dir_all(&pdir)?;
    let texs = list_rel_files(&out.join("textures"), &["png"], 200);
    let sprites = list_rel_files(&out.join("sprites"), &["png"], 200);
    let baked = list_rel_files(&out.join("spine_baked"), &["png"], 200);
    let audios = list_rel_files(&out.join("audio"), &["wav", "mp3", "ogg", "m4a"], 200);
    let wwise = list_rel_files(&out.join("wwise"), &["wav"], 200);

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Cuts Unity HTML5 Kit Preview</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 20px; background: #0f172a; color: #e2e8f0; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 10px 14px; }}
  .tabs button {{ margin-right: 8px; padding: 6px 12px; background: #334155; color: #f8fafc; border: 0; border-radius: 6px; cursor: pointer; }}
  .tabs button.active {{ background: #38bdf8; color: #0f172a; font-weight: 600; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr)); gap: 10px; margin-top: 14px; }}
  .tile {{ background: #1e293b; border-radius: 8px; padding: 8px; text-align: center; font-size: 11px; word-break: break-all; }}
  .tile img {{ max-width: 100%; max-height: 110px; object-fit: contain; background: repeating-conic-gradient(#334155 0% 25%, #1e293b 0% 50%) 50% / 16px 16px; border-radius: 4px; }}
  .hidden {{ display: none; }}
</style>
</head>
<body>
<h1>Unity HTML5 Reference Kit ({ver})</h1>
<div class="stats">
  <div class="card">Textures: <b>{te}/{tf}</b></div>
  <div class="card">Sprites: <b>{se}/{sf}</b></div>
  <div class="card">Audio: <b>{ae}/{af}</b></div>
  <div class="card">Wwise: <b>{we}/{wf}</b></div>
  <div class="card">Spine Baked: <b>{sb}</b></div>
  <div class="card">Scenes: <b>{sc}</b></div>
</div>
<div class="tabs">
  <button class="active" onclick="show('spine')">Spine Baked ({sb_len})</button>
  <button onclick="show('sprites')">Sprites ({sp_len})</button>
  <button onclick="show('textures')">Textures ({tx_len})</button>
  <button onclick="show('audio')">Audio ({au_len})</button>
</div>
<div id="sec-spine" class="grid">{spine_html}</div>
<div id="sec-sprites" class="grid hidden">{sprites_html}</div>
<div id="sec-textures" class="grid hidden">{tex_html}</div>
<div id="sec-audio" class="hidden">{audio_html}</div>
<script>
function show(name) {{
  for (const id of ['spine','sprites','textures','audio']) {{
    document.getElementById('sec-' + id).classList.toggle('hidden', id !== name);
  }}
  document.querySelectorAll('.tabs button').forEach((b, i) => {{
    b.classList.toggle('active', ['spine','sprites','textures','audio'][i] === name);
  }});
}}
</script>
</body>
</html>
"#,
        ver = summary.unity_version,
        te = summary.textures_exported,
        tf = summary.textures_found,
        se = summary.sprites_exported,
        sf = summary.sprites_found,
        ae = summary.audio_exported,
        af = summary.audio_found,
        we = summary.wwise_audio_exported,
        wf = summary.wwise_audio_found,
        sb = summary.spine_baked_count,
        sc = summary.scenes_emitted,
        sb_len = baked.len(),
        sp_len = sprites.len(),
        tx_len = texs.len(),
        au_len = audios.len() + wwise.len(),
        spine_html = baked
            .iter()
            .map(|n| format!("<div class='tile'><img src='../spine_baked/{n}' loading='lazy'><div>{n}</div></div>"))
            .collect::<String>(),
        sprites_html = sprites
            .iter()
            .map(|n| format!("<div class='tile'><img src='../sprites/{n}' loading='lazy'><div>{n}</div></div>"))
            .collect::<String>(),
        tex_html = texs
            .iter()
            .map(|n| format!("<div class='tile'><img src='../textures/{n}' loading='lazy'><div>{n}</div></div>"))
            .collect::<String>(),
        audio_html = audios
            .iter()
            .map(|n| format!("<div class='card'>{n}<br><audio controls preload='none' src='../audio/{n}'></audio></div>"))
            .chain(wwise.iter().map(|n| {
                format!("<div class='card'>wwise/{n}<br><audio controls preload='none' src='../wwise/{n}'></audio></div>")
            }))
            .collect::<String>(),
    );
    let dest = pdir.join("index.html");
    fs::write(&dest, html)?;
    Ok(dest.display().to_string())
}

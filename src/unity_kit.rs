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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scene_hierarchy_path: Option<String>,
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

    // 1. Media assets (Texture2D PNG, Sprite + SpriteAtlas slices, AudioClip, TextAsset,
    //    ScriptableObject JSON, Font, Mesh OBJ+textured GLB) + sibling Addressables `.bundle`s
    let addressable_bundles_scanned = discovered.addressable_bundles.len();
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

    // 2. Scene hierarchy & GameObjects / MonoBehaviours
    let scene_out = output_dir.map(|d| d.join("scenes"));
    let scene_meta = discovered
        .metadata_path
        .as_deref()
        .or(Some(discovered.data_path.as_path()));
    let scene_report = unity_scene::reconstruct_unity_project(
        &discovered.data_path,
        scene_meta,
        scene_out.as_deref(),
        32,
    )
    .ok();

    let scene_hierarchy_path = scene_out.as_ref().and_then(|d| {
        let p = d.join("unity/scene-hierarchy.json");
        p.exists().then(|| p.display().to_string())
    });

    // 3. IL2CPP Metadata + WebGL WASM method mapping + filtered user-assemblies index
    let meta_source = discovered
        .metadata_path
        .as_deref()
        .unwrap_or(&discovered.data_path);
    let raw_meta_opt = unity_webgl::load_il2cpp_metadata_from_path(meta_source).ok();

    let mut parsed_meta_opt = None;
    let mut loaded_wasm_opt: Option<(Vec<u8>, Option<&'static str>)> = None;

    if let Some(ref raw_meta) = raw_meta_opt {
        if let Some(ref wasm_p) = discovered.wasm_path {
            if let Ok((wasm_bytes, comp)) = unity_webgl::load_wasm_file_capped(
                wasm_p,
                (crate::wasm::MAX_MODULE_BYTES as usize) + 1,
            ) {
                if let Ok(recovered) = il2cpp::recover_wasm_method_indices(&wasm_bytes, raw_meta) {
                    parsed_meta_opt = Some(recovered);
                    loaded_wasm_opt = Some((wasm_bytes, comp));
                }
            }
        }
        if parsed_meta_opt.is_none() {
            parsed_meta_opt = il2cpp::parse_metadata(raw_meta).ok();
        }
    }

    let script_index: Option<Il2CppScriptIndex> = parsed_meta_opt
        .as_ref()
        .map(|m| il2cpp::build_assembly_script_index(m, Some(&options.assembly_filter)));

    let mut user_assemblies_path = None;
    if let (Some(out), Some(idx)) = (output_dir, &script_index) {
        let scripts_dir = out.join("scripts");
        fs::create_dir_all(&scripts_dir)?;
        let idx_path = scripts_dir.join("user-assemblies.json");
        fs::write(&idx_path, serde_json::to_string_pretty(idx)?)?;
        user_assemblies_path = Some(idx_path.display().to_string());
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
        scene_hierarchy_path,
        kit_manifest_path: None,
    };

    if let Some(out) = output_dir {
        let manifest_path = out.join("kit-manifest.json");
        summary.kit_manifest_path = Some(manifest_path.display().to_string());
        fs::write(&manifest_path, serde_json::to_string_pretty(&summary)?)?;
    }

    Ok(summary)
}

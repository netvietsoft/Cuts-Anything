//! One-shot mobile/hybrid game HTML5 asset kit orchestrator (`cuts mobile-game-kit`).
//!
//! Mounts split `.xapk`/`.apks`/`.aab`/`.apk`/`.zip`/directory inputs once and emits
//! a clean, categorized HTML5 kit:
//! - `<out>/ui/` (`buttons`, `frames`, `ribbons`, `popups`, `css_hints.json`, `hud-layout.json`, `spritesheet.json`)
//! - `<out>/gameplay/` (match pieces, props, tiles, obstacles)
//! - `<out>/fx/` (sparks, shockwaves, confetti, rays, trails, `particles.json`)
//! - `<out>/audio/` (playable `.ogg`/`.wav`/`.mp3` from Unity AudioClips & FMOD `.bank`/`.fsb`)
//! - `<out>/models/` (`.glb` with dummy `<=8x8` grey albedo stripped, paired `*.device-meta.json`, voxel `.obj`)
//! - `<out>/levels/` (`.blu`, `.csb` JSON, FlatBuffers JSON, level data)
//! - `<out>/kit-manifest.json` (compact summary strictly `< 50 KB`)

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zip::ZipArchive;

use crate::flatbuffers_recover;
use crate::fmod_unpack::{self, AudioOutputFormat, maybe_transcode_audio_file};
use crate::mobile_game_assets::{
    self, ImageExportFlags, decode_png_to_rgba8, encode_rgba8_with_flags,
    strip_glb_dummy_grey_albedo,
};
use crate::split_apk;
use crate::unity_media::{self, ExtractMediaOptions, MediaKindFilter};

#[derive(Debug, Clone)]
pub struct MobileGameKitOptions {
    pub limit: usize,
    pub image_flags: ImageExportFlags,
    pub audio_format: AudioOutputFormat,
}

impl Default for MobileGameKitOptions {
    fn default() -> Self {
        Self {
            limit: 2000,
            image_flags: ImageExportFlags::default(),
            audio_format: AudioOutputFormat::Native,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KitCategorySummary {
    pub count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileGameKitReport {
    pub status: String,
    pub input: String,
    pub output_dir: String,
    pub unity_serialized_files: usize,
    pub unity_sprites_exported: usize,
    pub unity_textures_exported: usize,
    pub unity_audio_exported: usize,
    pub particle_systems_found: usize,
    pub fmod_samples_exported: usize,
    #[serde(default)]
    pub gdx_sprites_sliced: usize,
    #[serde(default)]
    pub cocos_textures_decoded: usize,
    #[serde(default)]
    pub cocos_sprites_sliced: usize,
    #[serde(default)]
    pub spine_skel_decoded: usize,
    #[serde(default)]
    pub card_grid_sprites_sliced: usize,
    #[serde(default)]
    pub standalone_audio_copied: usize,
    pub blk_dds_decoded: usize,
    #[serde(default)]
    pub blk_other_decoded: usize,
    pub bin1_decoded: usize,
    pub fgui_sprites_sliced: usize,
    pub ypm_decoded: usize,
    pub device_meta_paired: usize,
    pub standalone_glb_normalized: usize,
    pub dummy_albedos_stripped: usize,
    pub flatbuffers_decoded: usize,
    pub nine_slice_hints: usize,
    pub blk_v4_encrypted: usize,
    pub plxe_encrypted_xml: usize,
    #[serde(default)]
    pub plxe_encrypted_total: usize,
    pub categories: BTreeMap<String, KitCategorySummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub manifest_path: String,
}

fn is_fx_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    [
        "fx",
        "vfx",
        "spark",
        "ring_shockwave",
        "shockwave",
        "magic_blast",
        "magic_line",
        "blast",
        "lightray",
        "confetti",
        "particle",
        "trail",
        "glow",
        "flare",
        "smoke",
        "explosion",
        "firework",
        "flash",
        "burst",
        "ray_",
        "_ray",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn is_ui_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    [
        "btn", "button", "popup", "panel", "frame", "ribbon", "topbar", "hud", "icon", "badge",
        "dialog", "tab_", "_tab", "coin", "heart", "star", "booster", "bg_", "header", "modal",
        "progress", "bar_", "_bar", "title", "menu", "atlas_ui", "ui_", "/ui",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn copy_image_with_flags(
    src: &Path,
    dst_dir: &Path,
    flags: &ImageExportFlags,
    is_fx: bool,
) -> Option<String> {
    let stem = src.file_stem()?.to_string_lossy().into_owned();
    let ext = src
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| "png".to_owned());
    let needs_reencode = flags.webp
        || flags.trim_fill.is_some()
        || (is_fx && flags.max_dim.is_some())
        || flags.max_dim.is_some();
    if needs_reencode && ext == "png" {
        if let Ok(bytes) = fs::read(src)
            && let Ok((w, h, rgba)) = decode_png_to_rgba8(&bytes)
        {
            let mut local_flags = flags.clone();
            if !is_fx {
                local_flags.max_dim = None;
            }
            if let Ok((oext, enc)) = encode_rgba8_with_flags(w, h, &rgba, &local_flags) {
                let dest = dst_dir.join(format!("{stem}.{oext}"));
                if fs::write(&dest, &enc).is_ok() {
                    return Some(dest.file_name()?.to_string_lossy().into_owned());
                }
            }
        }
    }
    let dest = dst_dir.join(format!("{stem}.{ext}"));
    if fs::copy(src, &dest).is_ok() {
        return Some(dest.file_name()?.to_string_lossy().into_owned());
    }
    None
}

fn collect_standalone_glbs(input: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if input.is_file() {
        if split_apk::is_split_container_path(input) {
            if let Ok(vc) = split_apk::VirtualSplitContainer::open(input)
                && let Ok(batch) =
                    vc.read_entries_batch(|e| e.virtual_path.to_ascii_lowercase().ends_with(".glb"))
            {
                for (_, vp, data) in batch {
                    out.push((vp, data));
                }
            }
        } else if let Some(ext) = input.extension().and_then(|s| s.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "apk" | "zip")
            && let Ok(f) = File::open(input)
            && let Ok(mut z) = ZipArchive::new(f)
        {
            for i in 0..z.len() {
                let Ok(mut e) = z.by_index(i) else { continue };
                let Ok(name) = e.name() else { continue };
                let name_owned = name.into_owned();
                if name_owned.to_ascii_lowercase().ends_with(".glb") && !e.is_dir() {
                    let mut buf = Vec::new();
                    if e.read_to_end(&mut buf).is_ok() {
                        out.push((name_owned, buf));
                    }
                }
            }
        }
    }
    out
}

fn summarize_dir(dir: &Path) -> KitCategorySummary {
    let mut files = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && let Some(name) = p.file_name()
            {
                files.push(name.to_string_lossy().into_owned());
            }
        }
    }
    files.sort();
    let count = files.len();
    files.truncate(25);
    KitCategorySummary {
        count,
        samples: files,
    }
}

fn disambiguated_dest(dst_dir: &Path, vpath: &str, filename: &str) -> PathBuf {
    let direct = dst_dir.join(filename);
    if !direct.exists() {
        return direct;
    }
    let norm = vpath.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let parent = parts
        .iter()
        .rev()
        .skip(1)
        .find(|&&seg| {
            !matches!(
                seg.to_ascii_lowercase().as_str(),
                "assets" | "res" | "sound" | "sounds" | "audio"
            )
        })
        .or_else(|| parts.iter().rev().nth(1))
        .copied()
        .unwrap_or("dup");
    let safe_parent: String = parent
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let pref = dst_dir.join(format!("{safe_parent}_{filename}"));
    if !pref.exists() {
        return pref;
    }
    let (stem, ext) = filename.rsplit_once('.').unwrap_or((filename, ""));
    for idx in 2..=9999usize {
        let cand = if ext.is_empty() {
            dst_dir.join(format!("{safe_parent}_{stem}_{idx}"))
        } else {
            dst_dir.join(format!("{safe_parent}_{stem}_{idx}.{ext}"))
        };
        if !cand.exists() {
            return cand;
        }
    }
    pref
}

fn copy_files_into(src_dir: &Path, dst_dir: &Path) {
    let mut stack = vec![src_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if let Some(name) = p.file_name().map(|s| s.to_string_lossy().into_owned()) {
                let rel = p.to_string_lossy();
                let dst = disambiguated_dest(dst_dir, &rel, &name);
                let _ = fs::copy(&p, dst);
            }
        }
    }
}

/// Build a categorized, browser-ready HTML5 mobile game asset kit in one command.
pub fn build_mobile_game_kit(
    input: &Path,
    output_dir: &Path,
    opts: &MobileGameKitOptions,
) -> Result<MobileGameKitReport> {
    let ui_dir = output_dir.join("ui");
    let gp_dir = output_dir.join("gameplay");
    let fx_dir = output_dir.join("fx");
    let aud_dir = output_dir.join("audio");
    let mod_dir = output_dir.join("models");
    let lvl_dir = output_dir.join("levels");
    for d in [&ui_dir, &gp_dir, &fx_dir, &aud_dir, &mod_dir, &lvl_dir] {
        fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }

    let pid = std::process::id();
    let staging = output_dir.join(format!(".cuts_kit_tmp_{pid}"));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;

    let mut warnings = Vec::new();
    let mut css_hints: Vec<Value> = Vec::new();
    let mut nine_slice_hints = 0usize;

    // 1. Unity split-APK / Addressables extraction (bundles prioritized so game SFX & FX land first)
    let u_stage = staging.join("unity");
    let mut unity_serialized_files = 0usize;
    let mut unity_sprites_exported = 0usize;
    let mut unity_textures_exported = 0usize;
    let mut unity_audio_exported = 0usize;
    let mut particle_systems_found = 0usize;

    if let Ok(urep) = unity_media::extract_unity_media(
        input,
        Some(&u_stage),
        &ExtractMediaOptions {
            kind: MediaKindFilter::All,
            limit: opts.limit.max(1),
            raw_fallback: false,
        },
    ) {
        unity_serialized_files = urep.serialized_files_scanned;
        unity_sprites_exported = urep.sprites_exported;
        unity_textures_exported = urep.textures_exported;
        particle_systems_found = urep.particle_systems_found;

        for sp in &urep.sprites {
            if let Some(ref p) = sp.output_path {
                let src = Path::new(p);
                if src.is_file() {
                    let fx = is_fx_name(&sp.name) || is_fx_name(&sp.atlas_texture);
                    let ui = !fx && (sp.is_nine_slice || is_ui_name(&sp.name));
                    let target = if fx {
                        &fx_dir
                    } else if ui {
                        &ui_dir
                    } else {
                        &gp_dir
                    };
                    let _ = copy_image_with_flags(src, target, &opts.image_flags, fx);
                }
            }
            if let Some(ref css) = sp.border_image_css {
                css_hints.push(json!({
                    "source": "unity_sprite",
                    "name": sp.name,
                    "border_image_css": css,
                }));
                nine_slice_hints += 1;
            }
        }
        for tx in &urep.textures {
            if let Some(ref p) = tx.output_path {
                let src = Path::new(p);
                if src.is_file() {
                    let fx = is_fx_name(&tx.name);
                    let ui = !fx && is_ui_name(&tx.name);
                    let target = if fx {
                        &fx_dir
                    } else if ui {
                        &ui_dir
                    } else {
                        &gp_dir
                    };
                    let _ = copy_image_with_flags(src, target, &opts.image_flags, fx);
                }
            }
        }
        for ac in &urep.audio {
            if let Some(ref p) = ac.output_path {
                let src = Path::new(p);
                if src.is_file()
                    && let Some(fname) = src.file_name()
                {
                    let dst = aud_dir.join(fname);
                    if fs::copy(src, &dst).is_ok() {
                        let ext = src
                            .extension()
                            .map(|s| s.to_string_lossy().to_ascii_lowercase())
                            .unwrap_or_default();
                        let _ = maybe_transcode_audio_file(
                            &dst,
                            &ext,
                            opts.audio_format,
                            &mut warnings,
                        );
                        unity_audio_exported += 1;
                    }
                }
            }
        }
        for m in &urep.meshes {
            if let Some(ref p) = m.glb_path {
                let src = Path::new(p);
                if src.is_file()
                    && let Some(fname) = src.file_name()
                {
                    let _ = fs::copy(src, mod_dir.join(fname));
                }
            }
        }
        if let Some(ref sheet) = urep.spritesheet_path {
            let _ = fs::copy(sheet, ui_dir.join("spritesheet.json"));
        }
        if let Some(ref hud) = urep.hud_layouts_path {
            let _ = fs::copy(hud, ui_dir.join("hud-layout.json"));
        }
        if let Some(ref ps) = urep.particles_path {
            let _ = fs::copy(ps, fx_dir.join("particles.json"));
        }
        if let Some(ref so) = urep.scriptable_objects_path {
            let _ = fs::copy(so, lvl_dir.join("scriptable-objects.json"));
        }
    }

    // 2. FMOD Studio .bank / .fsb extraction -> audio/
    let fmod_rep = fmod_unpack::unpack_fmod_path(
        input,
        Some(&aud_dir),
        opts.audio_format,
        opts.limit.max(1),
        false,
    )?;
    warnings.extend(fmod_rep.warnings);

    // 2b. Wwise .bnk / .pck extraction -> audio/ (PCM/ADPCM -> .wav, Vorbis -> .ogg)
    let _ = crate::wwise::unpack_wwise_path(input, Some(&aud_dir), opts.limit.max(1));

    // 3. Non-Unity / Hybrid game asset decoders
    let m_stage = staging.join("mobile");
    fs::create_dir_all(&m_stage)?;
    let blk_rep = mobile_game_assets::unpack_blk_path_with_flags(
        input,
        Some(&m_stage.join("blk")),
        opts.limit,
        &opts.image_flags,
    )?;
    let bin1_rep = mobile_game_assets::decode_bin1_path_with_flags(
        input,
        Some(&m_stage.join("bin1")),
        opts.limit,
        &opts.image_flags,
    )?;
    let fgui_rep = mobile_game_assets::unpack_fgui_suite_path_with_flags(
        input,
        Some(&m_stage.join("fgui")),
        opts.limit,
        &opts.image_flags,
    )?;
    let ypm_rep = mobile_game_assets::decode_ypm_path_with_flags(
        input,
        Some(&m_stage.join("ypm")),
        opts.limit,
        false,
    )?;
    let gdx_rep = mobile_game_assets::unpack_gdx_atlas_path_with_flags(
        input,
        Some(&m_stage.join("gdx")),
        opts.limit,
        &opts.image_flags,
    )?;
    let cocos_rep = mobile_game_assets::unpack_cocos_path_with_flags(
        input,
        Some(&m_stage.join("cocos")),
        opts.limit,
        &opts.image_flags,
    )?;

    // Route BLK/BIN1/FGUI/LibGDX/Cocos images into ui/, fx/, gameplay/
    for img_root in [
        m_stage.join("blk").join("blk_sprites"),
        m_stage.join("blk").join("blk_textures"),
        m_stage.join("bin1").join("bin1_sprites"),
        m_stage.join("fgui").join("fgui_sprites"),
        m_stage.join("gdx").join("gdx_sprites"),
        m_stage.join("cocos").join("cocos_sprites"),
        m_stage.join("cocos").join("cocos_textures"),
    ] {
        if !img_root.is_dir() {
            continue;
        }
        let mut stack = vec![img_root];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = fs::read_dir(&cur) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if let Some(name) = p.file_name().map(|s| s.to_string_lossy().into_owned()) {
                    let target = if is_fx_name(&name) {
                        &fx_dir
                    } else if is_ui_name(&name) {
                        &ui_dir
                    } else {
                        &gp_dir
                    };
                    let _ = fs::copy(&p, target.join(name));
                }
            }
        }
    }

    // Route unlocked non-DDS BLK v3 files by extension into kit categories
    let blk_files_dir = m_stage.join("blk").join("blk_files");
    if blk_files_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&blk_files_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let Some(name) = p.file_name().map(|s| s.to_string_lossy().into_owned()) else {
                continue;
            };
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let dst_dir = if name.to_ascii_lowercase().ends_with(".skel.json") {
                &mod_dir
            } else {
                match ext.as_str() {
                    "wav" | "ogg" | "mp3" | "au" => &aud_dir,
                    "ttf" | "otf" | "html" | "atlas" => &ui_dir,
                    "skel" | "skel3d" | "anim3d" => &mod_dir,
                    "fsh" | "vsh" | "glsl" | "cginc" | "vso" => &fx_dir,
                    "json" | "swl" | "msk2" | "toml" | "meta" => &lvl_dir,
                    _ => continue,
                }
            };
            let dest = disambiguated_dest(dst_dir, &p.to_string_lossy(), &name);
            if fs::copy(&p, &dest).is_ok()
                && matches!(ext.as_str(), "wav" | "ogg" | "mp3")
                && opts.audio_format != AudioOutputFormat::Native
            {
                let _ = maybe_transcode_audio_file(&dest, &ext, opts.audio_format, &mut warnings);
            }
        }
    }

    // Merge CSS hints from BIN1, FGUI, LibGDX & Cocos
    for hp in [
        m_stage.join("bin1").join("css_hints.json"),
        m_stage.join("fgui").join("css_hints.json"),
        m_stage.join("gdx").join("css_hints.json"),
        m_stage.join("cocos").join("css_hints.json"),
    ] {
        if let Ok(raw) = fs::read(&hp)
            && let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&raw)
        {
            nine_slice_hints += arr.len();
            css_hints.extend(arr);
        }
    }
    if !css_hints.is_empty() {
        fs::write(
            ui_dir.join("css_hints.json"),
            serde_json::to_string_pretty(&css_hints)?,
        )?;
    }

    // Route YPM models + device-meta + BLU voxel models + CSB/levels
    let ypm_models_dir = m_stage.join("ypm").join("ypm_models");
    if ypm_models_dir.is_dir() {
        copy_files_into(&ypm_models_dir, &mod_dir);
    }
    let ypm_meta = m_stage.join("ypm").join("device-meta.json");
    if ypm_meta.is_file() {
        let _ = fs::copy(&ypm_meta, mod_dir.join("device-meta.json"));
    }
    let blu_dir = m_stage.join("fgui").join("blu_models");
    if blu_dir.is_dir() {
        copy_files_into(&blu_dir, &mod_dir);
    }
    let csb_dir = m_stage.join("fgui").join("csb_json");
    if csb_dir.is_dir() {
        copy_files_into(&csb_dir, &lvl_dir);
    }

    // Normalize standalone .glb files (strip <=8x8 solid-grey dummy albedo)
    let mut standalone_glb_normalized = 0usize;
    let mut dummy_albedos_stripped = ypm_rep.dummy_textures_stripped;
    for (vp, bytes) in collect_standalone_glbs(input) {
        let fname = vp.replace('\\', "/");
        let base = fname.rsplit('/').next().unwrap_or("model.glb");
        if let Ok((norm, stripped)) = strip_glb_dummy_grey_albedo(&bytes) {
            let dest = disambiguated_dest(&mod_dir, &vp, base);
            if fs::write(&dest, &norm).is_ok() {
                standalone_glb_normalized += 1;
                dummy_albedos_stripped += stripped;
            }
        }
    }

    // FlatBuffers level recovery (bounded sample)
    let mut flatbuffers_decoded = 0usize;
    if let Ok(fb_rep) = flatbuffers_recover::recover_flatbuffers_path(input, Some(&lvl_dir), 32) {
        flatbuffers_decoded = fb_rep.files_decoded;
    }

    // Harvest standalone non-Unity audio, fonts, Spine skeletons, card grids, and loose images
    let (standalone_audio_copied, standalone_spine_decoded, card_grid_sprites_sliced) =
        harvest_standalone_assets(
            input,
            &gdx_rep.page_entries,
            &gdx_rep.spine_atlas_stems,
            &ui_dir,
            &gp_dir,
            &fx_dir,
            &aud_dir,
            &mod_dir,
            opts,
            &mut warnings,
        );

    // Clean staging scratch inside output directory
    let _ = fs::remove_dir_all(&staging);

    let mut categories = BTreeMap::new();
    categories.insert("ui".into(), summarize_dir(&ui_dir));
    categories.insert("gameplay".into(), summarize_dir(&gp_dir));
    categories.insert("fx".into(), summarize_dir(&fx_dir));
    categories.insert("audio".into(), summarize_dir(&aud_dir));
    categories.insert("models".into(), summarize_dir(&mod_dir));
    categories.insert("levels".into(), summarize_dir(&lvl_dir));

    let manifest_path = output_dir.join("kit-manifest.json");
    let report = MobileGameKitReport {
        status: "complete".into(),
        input: input.display().to_string(),
        output_dir: output_dir.display().to_string(),
        unity_serialized_files,
        unity_sprites_exported,
        unity_textures_exported,
        unity_audio_exported,
        particle_systems_found,
        fmod_samples_exported: fmod_rep.samples_exported,
        gdx_sprites_sliced: gdx_rep.sprites_sliced,
        cocos_textures_decoded: cocos_rep.textures_decoded,
        cocos_sprites_sliced: cocos_rep.sprites_sliced,
        spine_skel_decoded: blk_rep.spine_skel_decoded + standalone_spine_decoded,
        card_grid_sprites_sliced,
        standalone_audio_copied,
        blk_dds_decoded: blk_rep.blk_dds_decoded,
        blk_other_decoded: blk_rep.blk_other_decoded,
        bin1_decoded: bin1_rep.bin1_decoded,
        fgui_sprites_sliced: fgui_rep.fui_sprites_sliced,
        ypm_decoded: ypm_rep.ypm_decoded,
        device_meta_paired: ypm_rep.device_meta_paired,
        standalone_glb_normalized,
        dummy_albedos_stripped,
        flatbuffers_decoded,
        nine_slice_hints,
        blk_v4_encrypted: blk_rep.blk_v4_encrypted,
        plxe_encrypted_xml: blk_rep.plxe_encrypted_xml,
        plxe_encrypted_total: blk_rep.plxe_encrypted_total,
        categories,
        warnings,
        manifest_path: manifest_path.display().to_string(),
    };
    fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn harvest_standalone_assets(
    input: &Path,
    atlas_pages: &[String],
    spine_stems: &[String],
    ui_dir: &Path,
    gp_dir: &Path,
    fx_dir: &Path,
    aud_dir: &Path,
    mod_dir: &Path,
    opts: &MobileGameKitOptions,
    warnings: &mut Vec<String>,
) -> (usize, usize, usize) {
    use std::collections::HashSet;
    let page_set: HashSet<String> = atlas_pages
        .iter()
        .map(|s| s.replace('\\', "/").to_ascii_lowercase())
        .collect();
    let spine_set: HashSet<String> = spine_stems
        .iter()
        .map(|s| s.replace('\\', "/").to_ascii_lowercase())
        .collect();

    let mut copied_audio = 0usize;
    let mut spine_decoded = 0usize;
    let mut card_sliced = 0usize;
    let mut copied_misc = 0usize;
    let cap = opts.limit.max(1);

    let mut route = |vpath: &str, bytes: &[u8]| {
        let norm = vpath.replace('\\', "/");
        let low = norm.to_ascii_lowercase();
        // Skip Android framework res/ files and archive internals.
        if low.starts_with("res/") || low.starts_with("meta-inf/") {
            return;
        }
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        let Some((stem_base, ext_raw)) = base.rsplit_once('.') else {
            return;
        };
        let ext = ext_raw.to_ascii_lowercase();
        match ext.as_str() {
            "mp3" | "ogg" | "wav" => {
                if copied_audio >= cap {
                    return;
                }
                let dest = disambiguated_dest(aud_dir, &norm, base);
                if fs::write(&dest, bytes).is_ok() {
                    copied_audio += 1;
                    if opts.audio_format != AudioOutputFormat::Native {
                        let _ =
                            maybe_transcode_audio_file(&dest, &ext, opts.audio_format, warnings);
                    }
                }
            }
            "ttf" | "otf" | "fnt" => {
                if copied_misc >= cap {
                    return;
                }
                let dest = disambiguated_dest(ui_dir, &norm, base);
                if fs::write(&dest, bytes).is_ok() {
                    copied_misc += 1;
                }
            }
            "skel" => {
                if let Ok(val) = crate::spine_skel::decode_spine_skel_to_json(bytes)
                    && let Ok(txt) = serde_json::to_string_pretty(&val)
                {
                    let dest =
                        disambiguated_dest(mod_dir, &norm, &format!("{stem_base}.skel.json"));
                    if fs::write(&dest, txt).is_ok() {
                        spine_decoded += 1;
                    }
                }
            }
            "json" => {
                if let Some(stem) = low.strip_suffix(".json")
                    && spine_set.contains(stem)
                {
                    let dest = disambiguated_dest(mod_dir, &norm, base);
                    let _ = fs::write(&dest, bytes);
                }
            }
            "atlas" => {
                let dest = disambiguated_dest(mod_dir, &norm, base);
                let _ = fs::write(&dest, bytes);
            }
            "png" | "webp" => {
                if page_set.contains(&low) || copied_misc >= cap {
                    return;
                }
                // Auto-slice 54-card `13x5` playing-card sprite grid sheets (e.g. `cardall.png`).
                if ext == "png"
                    && base.to_ascii_lowercase().contains("card")
                    && bytes.starts_with(b"\x89PNG")
                    && let Ok((w, h, rgba)) = decode_png_to_rgba8(bytes)
                    && w >= 260
                    && h >= 100
                    && w % 13 == 0
                    && h % 5 == 0
                {
                    let cw = (w / 13) as usize;
                    let ch = (h / 5) as usize;
                    let cell_px = cw * ch;
                    for row in 0..5usize {
                        for col in 0..13usize {
                            let idx = row * 13 + col;
                            let mut crop = Vec::with_capacity(cell_px * 4);
                            let mut opaque = 0usize;
                            for py in 0..ch {
                                let sy = row * ch + py;
                                let off = (sy * w as usize + col * cw) * 4;
                                let slice = &rgba[off..off + cw * 4];
                                for px in slice.chunks_exact(4) {
                                    if px[3] > 16 {
                                        opaque += 1;
                                    }
                                }
                                crop.extend_from_slice(slice);
                            }
                            if opaque * 50 >= cell_px
                                && let Ok((oext, enc)) = encode_rgba8_with_flags(
                                    cw as u32,
                                    ch as u32,
                                    &crop,
                                    &opts.image_flags,
                                )
                            {
                                let dst = gp_dir.join(format!("{stem_base}_card_{idx:02}.{oext}"));
                                if fs::write(&dst, &enc).is_ok() {
                                    card_sliced += 1;
                                }
                            }
                        }
                    }
                }
                let is_fx = is_fx_name(base);
                let dst_dir = if is_fx {
                    fx_dir
                } else if is_ui_name(base) {
                    ui_dir
                } else {
                    gp_dir
                };
                let dest = disambiguated_dest(dst_dir, &norm, base);
                if fs::write(&dest, bytes).is_ok() {
                    copied_misc += 1;
                }
            }
            _ => {}
        }
    };

    if input.is_file() {
        if let Some(ext) = input.extension().and_then(|s| s.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "apk" | "zip")
            && let Ok(f) = File::open(input)
            && let Ok(mut z) = ZipArchive::new(f)
        {
            for i in 0..z.len() {
                let Ok(mut e) = z.by_index(i) else { continue };
                if e.is_dir() || e.size() > 32 * 1024 * 1024 {
                    continue;
                }
                let Ok(name) = e.name() else { continue };
                let name_owned = name.into_owned();
                let low = name_owned.to_ascii_lowercase();
                if low.starts_with("res/")
                    || low.starts_with("meta-inf/")
                    || !matches!(
                        low.rsplit_once('.').map(|(_, x)| x),
                        Some(
                            "mp3"
                                | "ogg"
                                | "wav"
                                | "ttf"
                                | "otf"
                                | "fnt"
                                | "skel"
                                | "json"
                                | "atlas"
                                | "png"
                                | "webp"
                        )
                    )
                {
                    continue;
                }
                let mut buf = Vec::new();
                if e.read_to_end(&mut buf).is_ok() {
                    route(&name_owned, &buf);
                }
            }
        }
    } else if input.is_dir() {
        let mut stack = vec![input.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let rel = p
                    .strip_prefix(input)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Ok(meta) = fs::metadata(&p)
                    && meta.len() <= 32 * 1024 * 1024
                    && let Ok(bytes) = fs::read(&p)
                {
                    route(&rel, &bytes);
                }
            }
        }
    }
    (copied_audio, spine_decoded, card_sliced)
}

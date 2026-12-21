//! Unified Multi-Engine Web Game Kit (`cuts game-kit`) & Non-Destructive JS-Engine
//! Asset Extractor / Slimmer (`cuts web-slim`).
//!
//! Automatically detects the engine behind any web game directory or container:
//! - Binary/WASM engines: Unity WebGL, Godot (`.pck`), Defold (`archive/`),
//!   Flash/Ruffle (`.swf`), Emscripten / Custom WASM (ZIP-in-`.data`, `DataRequest`, `FPAK`)
//! - JS/HTML5 engines: Cocos Creator (`.cconb`, `.plist`), Construct 2/3, GameMaker HTML5,
//!   PlayCanvas, GDevelop, Phaser, PixiJS, RPG Maker MV/MZ (`.rpgmvp`/`.png_`), Three.js/Generic
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Never mutates the input directory.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::defold;
use crate::emscripten_pack;
use crate::godot_pck;
use crate::swf;
use crate::unity_kit::{self, UnityHtml5KitOptions};
use crate::unity_webgl;

pub const CCON_MAGIC: &[u8; 4] = b"CCON";
const PNG_HEADER_16: [u8; 16] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
];
const MAX_SCAN_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebGameDetection {
    pub engine: String,
    pub category: String,
    pub input_path: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub wasm_bytes: u64,
    pub image_bytes: u64,
    pub audio_bytes: u64,
    pub js_bytes: u64,
    pub json_bytes: u64,
    pub primary_containers: Vec<String>,
    pub cconb_files: usize,
    pub rpgmaker_encrypted_files: usize,
    pub recommended_pipeline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CconbInspectReport {
    pub status: &'static str,
    pub version: u32,
    pub total_len: u32,
    pub json_len: u32,
    pub binary_chunk_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_preview: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSlimOptions {
    pub extract_data_uris: bool,
    pub min_data_uri_bytes: usize,
    pub decode_cconb: bool,
    pub decrypt_rpgmaker: bool,
    pub strip_sourcemaps: bool,
    pub offline_sdk_stub: bool,
    pub copy_game_files: bool,
}

impl Default for WebSlimOptions {
    fn default() -> Self {
        Self {
            extract_data_uris: true,
            min_data_uri_bytes: 4096,
            decode_cconb: true,
            decrypt_rpgmaker: true,
            strip_sourcemaps: true,
            offline_sdk_stub: true,
            copy_game_files: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSlimReport {
    pub status: &'static str,
    pub engine: String,
    pub input_dir: String,
    pub output_dir: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub files_copied: usize,
    pub sourcemaps_stripped: usize,
    pub cconb_decoded: usize,
    pub rpgmaker_decrypted: usize,
    pub data_uris_extracted: usize,
    pub data_uri_total_bytes: usize,
    pub offline_sdk_patched: bool,
    pub extension_bytes: BTreeMap<String, u64>,
    pub report_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedGameKitReport {
    pub status: &'static str,
    pub detection: WebGameDetection,
    pub pipeline_used: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
    pub detail: serde_json::Value,
}

pub fn has_cconb_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && &bytes[..4] == CCON_MAGIC
}

/// Parse a Cocos Creator `.cconb` (`CCON`) binary asset into its JSON object + binary chunk slices.
pub fn parse_cconb_bytes(bytes: &[u8]) -> Result<(u32, serde_json::Value, Vec<Vec<u8>>)> {
    ensure!(has_cconb_magic(bytes), "missing CCON magic");
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let _total_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let json_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    ensure!(
        16usize
            .checked_add(json_len)
            .is_some_and(|e| e <= bytes.len()),
        "CCON JSON slice exceeds file bounds"
    );
    let json_val: serde_json::Value =
        serde_json::from_slice(&bytes[16..16 + json_len]).context("parsing CCON JSON body")?;
    let mut pos = 16 + json_len;
    let mut chunks = Vec::new();
    while pos + 4 <= bytes.len() && chunks.len() < 1024 {
        let clen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if clen == 0 || pos + clen > bytes.len() {
            break;
        }
        chunks.push(bytes[pos..pos + clen].to_vec());
        pos += clen;
    }
    Ok((version, json_val, chunks))
}

pub fn inspect_cconb_path(path: &Path) -> CconbInspectReport {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            return CconbInspectReport {
                status: "failed",
                version: 0,
                total_len: 0,
                json_len: 0,
                binary_chunk_count: 0,
                json_preview: None,
                message: Some(err.to_string()),
            };
        }
    };
    if !has_cconb_magic(&bytes) {
        return CconbInspectReport {
            status: "failed",
            version: 0,
            total_len: 0,
            json_len: 0,
            binary_chunk_count: 0,
            json_preview: None,
            message: Some("missing CCON magic".to_owned()),
        };
    }
    let total_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let json_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    match parse_cconb_bytes(&bytes) {
        Ok((version, json_val, chunks)) => CconbInspectReport {
            status: "complete",
            version,
            total_len,
            json_len,
            binary_chunk_count: chunks.len(),
            json_preview: Some(json_val),
            message: None,
        },
        Err(err) => CconbInspectReport {
            status: "failed",
            version: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            total_len,
            json_len,
            binary_chunk_count: 0,
            json_preview: None,
            message: Some(err.to_string()),
        },
    }
}

/// Decrypt an RPG Maker MV/MZ XOR-obfuscated `.rpgmvp` / `.png_` image back to a valid PNG.
/// Strips the 16-byte `RPGMV` header and restores the 16-byte PNG header via known-plaintext
/// XOR (works even without `System.json` `encryptionKey`) or with an explicit 16-byte key.
pub fn decrypt_rpgmaker_png(raw: &[u8], key: Option<&[u8; 16]>) -> Result<Vec<u8>> {
    ensure!(raw.len() >= 32, "RPG Maker encrypted image too small");
    ensure!(
        &raw[..5] == b"RPGMV",
        "missing RPGMV 16-byte encryption header"
    );
    let mut out = raw[16..].to_vec();
    if let Some(k) = key {
        for i in 0..16 {
            out[i] ^= k[i];
        }
    } else {
        out[..16].copy_from_slice(&PNG_HEADER_16);
    }
    ensure!(
        out.starts_with(b"\x89PNG\r\n\x1a\n"),
        "decrypted payload does not start with PNG signature"
    );
    Ok(out)
}

fn walk_files(root: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.is_file() {
        out.push(root.to_path_buf());
        return out;
    }
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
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

/// Detect the game engine and asset profile of any web game folder or binary container.
pub fn detect_web_game_engine(input: &Path) -> Result<WebGameDetection> {
    ensure!(
        input.exists(),
        "game input path does not exist: {}",
        input.display()
    );
    let files = walk_files(input, 8);
    let mut total_bytes = 0u64;
    let mut wasm_bytes = 0u64;
    let mut image_bytes = 0u64;
    let mut audio_bytes = 0u64;
    let mut js_bytes = 0u64;
    let mut json_bytes = 0u64;
    let mut cconb_files = 0usize;
    let mut rpgmaker_encrypted_files = 0usize;
    let mut primary_containers = Vec::new();

    let mut has_unity = false;
    let mut has_godot = false;
    let mut has_defold = false;
    let mut has_swf = false;
    let mut has_emscripten_pack = false;
    let mut has_cocos = false;
    let mut has_construct = false;
    let mut has_gamemaker = false;
    let mut has_playcanvas = false;
    let mut has_gdevelop = false;
    let mut has_rpgmaker = false;
    let mut has_phaser = false;
    let mut has_pixi = false;
    let mut has_three = false;

    for p in &files {
        let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        total_bytes = total_bytes.saturating_add(sz);
        let rel_lower = p
            .strip_prefix(input)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let fname = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if matches!(
            ext.as_str(),
            "png" | "webp" | "jpg" | "jpeg" | "gif" | "svg" | "bmp" | "ktx" | "ktx2" | "basis"
        ) {
            image_bytes = image_bytes.saturating_add(sz);
        } else if matches!(
            ext.as_str(),
            "mp3" | "ogg" | "wav" | "m4a" | "webm" | "opus" | "aac" | "bank"
        ) {
            audio_bytes = audio_bytes.saturating_add(sz);
        } else if ext == "js" || ext == "mjs" {
            js_bytes = js_bytes.saturating_add(sz);
        } else if ext == "json" {
            json_bytes = json_bytes.saturating_add(sz);
        } else if ext == "wasm" || fname.contains(".wasm.") {
            wasm_bytes = wasm_bytes.saturating_add(sz);
        }

        if ext == "cconb" {
            cconb_files += 1;
            has_cocos = true;
        }
        if matches!(ext.as_str(), "rpgmvp" | "png_" | "rpgmvo" | "ogg_") {
            rpgmaker_encrypted_files += 1;
            has_rpgmaker = true;
        }
        if fname == "c3runtime.js" || fname == "c2runtime.js" {
            has_construct = true;
        }
        if rel_lower.starts_with("html5game/") && fname.contains("_texture_") {
            has_gamemaker = true;
        }
        if fname == "__start__.js" || fname == "__settings__.js" || fname.contains("playcanvas") {
            has_playcanvas = true;
        }
        if fname == "gd.js" || rel_lower.contains("pixi-renderers/") {
            has_gdevelop = true;
        }
        if fname == "rpg_core.js" || fname == "rmmz_core.js" {
            has_rpgmaker = true;
        }
        if fname.starts_with("phaser") && ext == "js" {
            has_phaser = true;
        }
        if fname.starts_with("pixi") && ext == "js" {
            has_pixi = true;
        }
        if fname.starts_with("three") && ext == "js" {
            has_three = true;
        }
        if rel_lower.contains("cocos-js/") || fname.starts_with("cocos2d") {
            has_cocos = true;
        }

        // Probe binary container magics
        if matches!(
            ext.as_str(),
            "pck" | "swf" | "arci" | "data" | "unityweb" | "br" | "gz" | "unity3d" | "fpak"
        ) || fname.contains(".data")
        {
            if ext == "pck"
                && let Ok(mut f) = File::open(p)
            {
                let mut h = [0u8; 20];
                if f.read(&mut h).is_ok_and(|n| godot_pck::has_magic(&h[..n])) {
                    has_godot = true;
                    primary_containers.push(p.display().to_string());
                }
            } else if ext == "swf"
                && let Ok(mut f) = File::open(p)
            {
                let mut h = [0u8; 8];
                if f.read(&mut h).is_ok_and(|n| swf::has_magic(&h[..n])) {
                    has_swf = true;
                    primary_containers.push(p.display().to_string());
                }
            } else if fname.contains(".arci") || fname == "archive_files.json" {
                has_defold = true;
                primary_containers.push(p.display().to_string());
            } else if !fname.contains("wasm")
                && !fname.contains("framework")
                && matches!(
                    unity_webgl::probe_file(p).ok().flatten(),
                    Some((
                        _,
                        unity_webgl::WebglInnerKind::UnityWebData
                            | unity_webgl::WebglInnerKind::UnityFs
                    ))
                )
            {
                has_unity = true;
                primary_containers.push(p.display().to_string());
            }
        }
    }

    if !has_defold && defold::is_defold_dir(input) {
        has_defold = true;
    }
    if !has_unity && !has_godot && !has_defold && !has_swf {
        if let Some(pack) = emscripten_pack::discover_pack_file(input) {
            has_emscripten_pack = true;
            primary_containers.push(pack.display().to_string());
        }
    }

    // Light `index.html` inspection when filename heuristics didn't catch JS engine
    let html_path = if input.is_dir() {
        input.join("index.html")
    } else {
        PathBuf::new()
    };
    if html_path.is_file()
        && let Ok(html) = fs::read_to_string(&html_path)
    {
        let hl = html.to_ascii_lowercase();
        if hl.contains("createunityinstance") || hl.contains("unityloader") {
            has_unity = true;
        }
        if hl.contains("c3runtime") || hl.contains("c2runtime") {
            has_construct = true;
        }
        if hl.contains("cocos") || hl.contains("cc.game") {
            has_cocos = true;
        }
        if hl.contains("playcanvas") || hl.contains("__start__.js") {
            has_playcanvas = true;
        }
        if hl.contains("phaser") {
            has_phaser = true;
        }
        if hl.contains("pixi") {
            has_pixi = true;
        }
    }

    let (engine, category, recommended_pipeline) = if has_unity {
        ("unity_webgl", "binary_wasm", "unity-html5-kit")
    } else if has_godot {
        ("godot", "binary_wasm", "godot-unpack")
    } else if has_defold {
        ("defold", "binary_wasm", "defold-unpack")
    } else if has_swf {
        ("flash_swf", "binary_wasm", "swf-unpack")
    } else if has_emscripten_pack {
        ("emscripten_wasm", "binary_wasm", "emscripten-unpack")
    } else if has_cocos {
        ("cocos_creator", "js_html5", "web-slim")
    } else if has_construct {
        ("construct", "js_html5", "web-slim")
    } else if has_gamemaker {
        ("gamemaker_html5", "js_html5", "web-slim")
    } else if has_playcanvas {
        ("playcanvas", "js_html5", "web-slim")
    } else if has_gdevelop {
        ("gdevelop", "js_html5", "web-slim")
    } else if has_rpgmaker {
        ("rpgmaker", "js_html5", "web-slim")
    } else if has_phaser {
        ("phaser", "js_html5", "web-slim")
    } else if has_pixi {
        ("pixijs", "js_html5", "web-slim")
    } else if has_three {
        ("threejs", "js_html5", "web-slim")
    } else if wasm_bytes > 0 {
        ("custom_wasm", "binary_wasm", "web-slim")
    } else {
        ("html5_generic", "js_html5", "web-slim")
    };

    Ok(WebGameDetection {
        engine: engine.to_owned(),
        category: category.to_owned(),
        input_path: input.display().to_string(),
        total_files: files.len(),
        total_bytes,
        wasm_bytes,
        image_bytes,
        audio_bytes,
        js_bytes,
        json_bytes,
        primary_containers,
        cconb_files,
        rpgmaker_encrypted_files,
        recommended_pipeline: recommended_pipeline.to_owned(),
    })
}

/// Extract embedded `data:image/*;base64,...` and `data:audio/*;base64,...` URIs from
/// `.json`, `.css`, `.js`, or `.html` files into standalone files for inspection/re-encoding.
fn extract_data_uris_from_text(
    text: &str,
    source_stem: &str,
    out_dir: &Path,
    min_bytes: usize,
    counter: &mut usize,
) -> Result<(usize, usize)> {
    let mut extracted = 0usize;
    let mut total_bytes = 0usize;
    let mut pos = 0usize;
    let prefix = "data:";

    while let Some(rel) = text[pos..].find(prefix) {
        let start = pos + rel + prefix.len();
        pos = start;
        let tail = &text[start..];
        let Some(semi) = tail[..tail.len().min(64)].find(";base64,") else {
            continue;
        };
        let mime = &tail[..semi];
        let ext = match mime.to_ascii_lowercase().as_str() {
            "image/png" => "png",
            "image/webp" => "webp",
            "image/jpeg" | "image/jpg" => "jpg",
            "image/gif" => "gif",
            "image/svg+xml" => "svg",
            "audio/mpeg" | "audio/mp3" => "mp3",
            "audio/ogg" => "ogg",
            "audio/wav" | "audio/wave" | "audio/x-wav" => "wav",
            "audio/mp4" | "audio/m4a" => "m4a",
            _ => continue,
        };
        let b64_start = start + semi + ";base64,".len();
        let b64_tail = &text[b64_start..];
        let b64_len = b64_tail
            .bytes()
            .take_while(|&b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
            })
            .count();
        pos = b64_start + b64_len;
        if b64_len < min_bytes {
            continue;
        }
        let b64_str = &text[b64_start..b64_start + b64_len];
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64_str)
            && decoded.len() >= min_bytes
        {
            fs::create_dir_all(out_dir)?;
            *counter += 1;
            let dest = out_dir.join(format!("{source_stem}_uri_{:04}.{ext}", *counter));
            fs::write(&dest, &decoded)?;
            extracted += 1;
            total_bytes = total_bytes.saturating_add(decoded.len());
        }
    }
    Ok((extracted, total_bytes))
}

const OFFLINE_SDK_STUB_JS: &str = r#"// Offline SDK shim generated by Cuts Anything (cuts web-slim)
(function (w) {
  if (w.__CUTS_OFFLINE_SDK__) return;
  w.__CUTS_OFFLINE_SDK__ = true;
  var noopAsync = function () { return Promise.resolve({}); };
  var adv = {
    showFullscreenAdv: function (opts) {
      var cb = (opts && opts.callbacks) || {};
      if (cb.onOpen) cb.onOpen();
      if (cb.onClose) cb.onClose(true);
    },
    showRewardedVideo: function (opts) {
      var cb = (opts && opts.callbacks) || {};
      if (cb.onOpen) cb.onOpen();
      if (cb.onRewarded) cb.onRewarded();
      if (cb.onClose) cb.onClose();
    },
    showBannerAdv: noopAsync,
    hideBannerAdv: noopAsync
  };
  var player = {
    getName: function () { return "Player"; },
    getUniqueID: function () { return "offline-player"; },
    getData: function () { return Promise.resolve({}); },
    setData: noopAsync,
    getStats: function () { return Promise.resolve({}); },
    setStats: noopAsync
  };
  var ysdkObj = {
    adv: adv,
    environment: { i18n: { lang: "en", tld: "com" }, app: { id: "offline" } },
    deviceInfo: { type: "desktop", isDesktop: function () { return true; }, isMobile: function () { return false; } },
    features: { LoadingAPI: { ready: function () {} }, GameplayAPI: { start: function () {}, stop: function () {} } },
    getPlayer: function () { return Promise.resolve(player); },
    getLeaderboards: function () { return Promise.resolve({ setLeaderboardScore: noopAsync, getLeaderboardEntries: function () { return Promise.resolve({ entries: [] }); } }); },
    getPayments: function () { return Promise.resolve({ getCatalog: function () { return Promise.resolve([]); }, getPurchases: function () { return Promise.resolve([]); } }); },
    feedback: { canReview: function () { return Promise.resolve({ value: false }); } },
    shortcut: { canShowPrompt: function () { return Promise.resolve({ canShow: false }); } },
    on: function () {}
  };
  if (!w.YaGames) {
    w.YaGames = { init: function () { return Promise.resolve(ysdkObj); } };
  }
})(window);
"#;

/// Non-destructively copy, clean, unpack embedded assets (`.cconb`, `.rpgmvp`,
/// inline base64 data-URIs), and patch offline SDK shims for any JS/HTML5 game.
pub fn slim_web_game(
    input_dir: &Path,
    output_dir: &Path,
    options: &WebSlimOptions,
) -> Result<WebSlimReport> {
    ensure!(
        input_dir.is_dir(),
        "web-slim input must be a directory: {}",
        input_dir.display()
    );
    let detection = detect_web_game_engine(input_dir)?;
    fs::create_dir_all(output_dir)?;

    let files = walk_files(input_dir, 10);
    let mut input_bytes = 0u64;
    let mut output_bytes = 0u64;
    let mut files_copied = 0usize;
    let mut sourcemaps_stripped = 0usize;
    let mut cconb_decoded = 0usize;
    let mut rpgmaker_decrypted = 0usize;
    let mut data_uris_extracted = 0usize;
    let mut data_uri_total_bytes = 0usize;
    let mut uri_counter = 0usize;
    let mut extension_bytes: BTreeMap<String, u64> = BTreeMap::new();

    let cconb_out_dir = output_dir.join("extracted").join("cconb");
    let rpg_out_dir = output_dir.join("extracted").join("rpgmaker");
    let uri_out_dir = output_dir.join("extracted").join("data_uris");

    for src in &files {
        let Ok(rel) = src.strip_prefix(input_dir) else {
            continue;
        };
        let sz = fs::metadata(src).map(|m| m.len()).unwrap_or(0);
        input_bytes = input_bytes.saturating_add(sz);

        let fname = src
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let ext = src
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        *extension_bytes
            .entry(if ext.is_empty() {
                "(none)".to_owned()
            } else {
                ext.clone()
            })
            .or_insert(0) += sz;

        if options.strip_sourcemaps
            && (ext == "map" || fname == ".ds_store" || fname == "thumbs.db")
        {
            sourcemaps_stripped += 1;
            continue;
        }

        if options.copy_game_files {
            let dest = output_dir.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(src, &dest).with_context(|| format!("copying {}", src.display()))?;
            files_copied += 1;
            output_bytes = output_bytes.saturating_add(sz);
        }

        // Decode Cocos `.cconb`
        if options.decode_cconb
            && ext == "cconb"
            && sz <= MAX_SCAN_FILE_BYTES
            && let Ok(bytes) = fs::read(src)
            && let Ok((_, jval, _)) = parse_cconb_bytes(&bytes)
        {
            fs::create_dir_all(&cconb_out_dir)?;
            let stem = src
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("cconb_{cconb_decoded}"));
            let dest = cconb_out_dir.join(format!("{stem}.json"));
            fs::write(&dest, serde_json::to_string_pretty(&jval)?)?;
            cconb_decoded += 1;
        }

        // Decrypt RPG Maker `.rpgmvp` / `.png_`
        if options.decrypt_rpgmaker
            && matches!(ext.as_str(), "rpgmvp" | "png_")
            && sz <= MAX_SCAN_FILE_BYTES
            && let Ok(bytes) = fs::read(src)
            && let Ok(png) = decrypt_rpgmaker_png(&bytes, None)
        {
            fs::create_dir_all(&rpg_out_dir)?;
            let stem = src
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("img_{rpgmaker_decrypted}"));
            let dest = rpg_out_dir.join(format!("{stem}.png"));
            fs::write(&dest, &png)?;
            rpgmaker_decrypted += 1;
        }

        // Extract inline base64 data-URIs from `.json`/`.css`/`.js`/`.html`
        if options.extract_data_uris
            && matches!(ext.as_str(), "json" | "css" | "js" | "html")
            && sz <= MAX_SCAN_FILE_BYTES
            && let Ok(txt) = fs::read_to_string(src)
            && txt.contains(";base64,")
        {
            let stem = src
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "inline".to_owned());
            let (cnt, bsz) = extract_data_uris_from_text(
                &txt,
                &stem,
                &uri_out_dir,
                options.min_data_uri_bytes,
                &mut uri_counter,
            )?;
            data_uris_extracted += cnt;
            data_uri_total_bytes = data_uri_total_bytes.saturating_add(bsz);
        }
    }

    // Write offline `sdk-stub.js` and neutralize root `/sdk.js` references in copied `index.html`
    let mut offline_sdk_patched = false;
    if options.offline_sdk_stub && options.copy_game_files {
        let stub_path = output_dir.join("sdk-stub.js");
        fs::write(&stub_path, OFFLINE_SDK_STUB_JS)?;
        let html_path = output_dir.join("index.html");
        if html_path.is_file()
            && let Ok(html) = fs::read_to_string(&html_path)
        {
            let mut patched = html.clone();
            for pat in [
                "src=\"/sdk.js\"",
                "src='/sdk.js'",
                "src=\"https://yandex.ru/games/sdk/v2\"",
                "src=\"https://sdk.games.s3.yandex.net/sdk.js\"",
            ] {
                if patched.contains(pat) {
                    patched = patched.replace(pat, "src=\"./sdk-stub.js\"");
                }
            }
            if !patched.contains("sdk-stub.js") {
                if let Some(head_pos) = patched.find("<head>") {
                    patched.insert_str(head_pos + 6, "\n<script src=\"./sdk-stub.js\"></script>");
                }
            }
            if patched != html {
                fs::write(&html_path, patched)?;
                offline_sdk_patched = true;
            }
        }
    }

    let report_path = output_dir.join("slim-report.json");
    let report = WebSlimReport {
        status: "complete",
        engine: detection.engine,
        input_dir: input_dir.display().to_string(),
        output_dir: output_dir.display().to_string(),
        input_bytes,
        output_bytes,
        files_copied,
        sourcemaps_stripped,
        cconb_decoded,
        rpgmaker_decrypted,
        data_uris_extracted,
        data_uri_total_bytes,
        offline_sdk_patched,
        extension_bytes,
        report_path: report_path.display().to_string(),
    };
    fs::write(&report_path, serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

/// Universal single-command game extractor (`cuts game-kit <input> [--output <dir>]`).
/// Auto-detects the game engine and runs the optimal extractor / kit builder.
pub fn build_web_game_kit(
    input: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<UnifiedGameKitReport> {
    let detection = detect_web_game_engine(input)?;
    let pipeline = detection.recommended_pipeline.clone();

    let detail = match detection.engine.as_str() {
        "unity_webgl" => {
            let opts = UnityHtml5KitOptions {
                asset_limit: limit,
                ..UnityHtml5KitOptions::default()
            };
            serde_json::to_value(unity_kit::build_unity_html5_kit(input, output_dir, &opts)?)?
        }
        "godot" => {
            if let Some(out) = output_dir {
                serde_json::to_value(godot_pck::extract_pck(input, out, limit, true)?)?
            } else if let Some(pck) = godot_pck::discover_pck_file(input) {
                serde_json::to_value(godot_pck::inspect_path(&pck, 0, limit.min(200)))?
            } else {
                json!({"status": "not_found"})
            }
        }
        "defold" => {
            if let Some(out) = output_dir {
                serde_json::to_value(defold::extract_defold(input, out, limit, false)?)?
            } else {
                serde_json::to_value(defold::inspect_path(input, 0, limit.min(200)))?
            }
        }
        "flash_swf" => {
            if let Some(out) = output_dir {
                serde_json::to_value(swf::extract_swf(input, out, limit)?)?
            } else {
                serde_json::to_value(swf::inspect_path(input))?
            }
        }
        "emscripten_wasm" => {
            if let Some(out) = output_dir {
                serde_json::to_value(emscripten_pack::extract_pack(input, out, limit)?)?
            } else {
                serde_json::to_value(emscripten_pack::inspect_path(input, 0, limit.min(200)))?
            }
        }
        _ => {
            if let Some(out) = output_dir
                && input.is_dir()
            {
                serde_json::to_value(slim_web_game(input, out, &WebSlimOptions::default())?)?
            } else {
                json!({
                    "status": "detected",
                    "note": "pass --output <dir> to run web-slim extraction & offline SDK patching"
                })
            }
        }
    };

    let report = UnifiedGameKitReport {
        status: "complete",
        detection,
        pipeline_used: pipeline,
        output_dir: output_dir.map(|p| p.display().to_string()),
        detail,
    };
    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        fs::write(
            out.join("game-kit-summary.json"),
            serde_json::to_string_pretty(&report)?,
        )?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cconb_rpgmaker_and_web_slim_extract_embedded_assets() {
        let root = crate::store::trust::tests::scratch("web-game-kit");
        let staging = crate::store::Materialization::new(&root).unwrap();
        let dir = staging.directory();
        let game_dir = dir.join("cocos_game");
        let out_dir = dir.join("slim_out");
        fs::create_dir_all(&game_dir).unwrap();

        // Synthetic index.html referencing /sdk.js
        fs::write(
            game_dir.join("index.html"),
            "<!doctype html><html><head><script src=\"/sdk.js\"></script></head><body></body></html>",
        )
        .unwrap();

        // Synthetic Cocos .cconb
        let json_body = br#"{"scene":"MainMenu","fps":60}"#;
        let mut cconb = b"CCON".to_vec();
        cconb.extend_from_slice(&1u32.to_le_bytes());
        cconb.extend_from_slice(&((16 + json_body.len()) as u32).to_le_bytes());
        cconb.extend_from_slice(&(json_body.len() as u32).to_le_bytes());
        cconb.extend_from_slice(json_body);
        fs::write(game_dir.join("scene.cconb"), &cconb).unwrap();

        // Synthetic RPG Maker .rpgmvp
        let mut rpg = b"RPGMV\x00\x00\x00\x00\x03\x01\x00\x00\x00\x00\x00".to_vec();
        let key = [0xAAu8; 16];
        for b in PNG_HEADER_16 {
            rpg.push(b ^ 0xAA);
        }
        rpg.extend_from_slice(b"rest_of_png_bytes");
        fs::write(game_dir.join("hero.rpgmvp"), &rpg).unwrap();

        // Synthetic JSON containing a >64B inline base64 PNG data URI
        let fake_png_blob = vec![0x89u8; 256];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&fake_png_blob);
        fs::write(
            game_dir.join("bundle.json"),
            format!(r#"{{"img":"data:image/png;base64,{b64}"}}"#),
        )
        .unwrap();
        fs::write(game_dir.join("app.js.map"), b"sourcemap").unwrap();

        let det = detect_web_game_engine(&game_dir).unwrap();
        assert_eq!(det.engine, "cocos_creator");
        assert_eq!(det.cconb_files, 1);
        assert_eq!(det.rpgmaker_encrypted_files, 1);

        let slim = slim_web_game(
            &game_dir,
            &out_dir,
            &WebSlimOptions {
                min_data_uri_bytes: 64,
                ..WebSlimOptions::default()
            },
        )
        .unwrap();
        assert_eq!(slim.status, "complete");
        assert_eq!(slim.sourcemaps_stripped, 1);
        assert_eq!(slim.cconb_decoded, 1);
        assert_eq!(slim.rpgmaker_decrypted, 1);
        assert_eq!(slim.data_uris_extracted, 1);
        assert!(slim.offline_sdk_patched);
        assert!(out_dir.join("sdk-stub.js").is_file());
        assert!(out_dir.join("extracted/cconb/scene.json").is_file());
        assert!(out_dir.join("extracted/rpgmaker/hero.png").is_file());
        assert!(!out_dir.join("app.js.map").exists());

        // Also test decrypt with explicit key
        let dec_png = decrypt_rpgmaker_png(&rpg, Some(&key)).unwrap();
        assert!(dec_png.starts_with(&PNG_HEADER_16));
    }
}

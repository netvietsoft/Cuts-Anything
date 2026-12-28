//! Pure-Rust Unity asset extractor for:
//! - `Texture2D` (ClassID 28) -> RGBA8 PNG (RGBA/RGB/Alpha/Half/Float, DXT1/DXT5,
//!   BC4/BC5/BC6H/BC7, ETC1/ETC2/EAC, PVRTC, ATC, ASTC 4x4..12x12, Unity Crunch & Crunch)
//! - `Sprite` (ClassID 213) -> cropped RGBA8 PNGs + Phaser/PixiJS `spritesheet.json`
//! - `AudioClip` (ClassID 83) -> `.m4a` / `.ogg` / `.mp3` / `.wav` (incl. FSB5 PCM/MP3/FADPCM) / `.fsb`
//! - `TextAsset` (ClassID 49) -> `.json` / `.xml` / `.csv` / `.txt` / `.bytes`
//! - `Font` (ClassID 128) -> `.ttf` / `.otf` / `.ttc` / `.woff` / `.woff2`
//! - `Mesh` (ClassID 43) -> Wavefront `.obj` + binary glTF 2.0 `.glb`
//!
//! 100% safe Rust (`unsafe_code = "deny"`), zero external C libraries.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, Crc, write::ZlibEncoder};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::unity_fs;
use crate::unity_webgl;

pub const MAX_MEDIA_ASSET_BYTES: usize = 256 * 1024 * 1024;
const MAX_MEDIA_STREAM_BYTES: usize = 512 * 1024 * 1024;
const MAX_SERIALIZED_TYPES: usize = 65_536;
const MAX_SERIALIZED_OBJECTS: usize = 500_000;
const MAX_UNITYFS_NODES: usize = 16_384;
const MAX_TYPETREE_NODES: usize = 32_768;
const MAX_TEXTURE_DIM: u32 = 16_384;
const MAX_RGBA8_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKindFilter {
    All,
    Media,
    Images,
    Textures,
    Sprites,
    Audio,
    Text,
    Fonts,
    Meshes,
}

impl MediaKindFilter {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "all" | "" => Ok(Self::All),
            "media" | "h5" | "2d" => Ok(Self::Media),
            "images" | "image" => Ok(Self::Images),
            "textures" | "texture" | "texture2d" | "png" => Ok(Self::Textures),
            "sprites" | "sprite" | "atlas" => Ok(Self::Sprites),
            "audio" | "audioclip" | "sound" => Ok(Self::Audio),
            "text" | "textasset" | "textassets" | "data" => Ok(Self::Text),
            "fonts" | "font" | "ttf" => Ok(Self::Fonts),
            "meshes" | "mesh" | "3d" | "obj" | "glb" => Ok(Self::Meshes),
            other => bail!(
                "unsupported Unity asset kind '{other}' (expected: all, media, textures, sprites, audio, text, fonts, meshes)"
            ),
        }
    }

    fn want_textures(self) -> bool {
        matches!(
            self,
            Self::All | Self::Media | Self::Images | Self::Textures
        )
    }

    fn want_sprites(self) -> bool {
        matches!(self, Self::All | Self::Media | Self::Images | Self::Sprites)
    }

    fn want_audio(self) -> bool {
        matches!(self, Self::All | Self::Media | Self::Audio)
    }

    fn want_text(self) -> bool {
        matches!(self, Self::All | Self::Text)
    }

    fn want_fonts(self) -> bool {
        matches!(self, Self::All | Self::Fonts)
    }

    fn want_meshes(self) -> bool {
        matches!(self, Self::All | Self::Meshes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedTexture {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub format_id: i32,
    pub format_name: String,
    pub mip_count: i32,
    pub streamed: bool,
    pub byte_size: usize,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedSprite {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub atlas_texture: String,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub pivot: [f32; 2],
    #[serde(default)]
    pub border: [f32; 4],
    #[serde(default)]
    pub is_nine_slice: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub border_image_css: Option<String>,
    pub pixels_per_unit: f32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalMeshLink {
    pub prefab_bundle: String,
    pub prefab_cab: String,
    pub game_object: String,
    pub mesh_cab: String,
    pub mesh_bundle: String,
    pub mesh_path_id: i64,
    pub mesh_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glb_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedUiRectNode {
    pub source_bundle: String,
    pub source_cab: String,
    pub game_object: String,
    pub path_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_go: Option<String>,
    pub anchor_min: [f32; 2],
    pub anchor_max: [f32; 2],
    pub anchored_position: [f32; 2],
    pub size_delta: [f32; 2],
    pub pivot: [f32; 2],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sprite_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nine_slice_border: Option<[f32; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub border_image_css: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub button_sprites: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedParticleSystem {
    pub source_asset: String,
    pub path_id: i64,
    pub game_object_name: String,
    pub length_in_sec: f32,
    pub looping: bool,
    pub prewarm: bool,
    pub max_particles: i32,
    pub start_lifetime: f32,
    pub start_speed: f32,
    pub start_size: f32,
    pub start_color_rgba: [f32; 4],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub texture_sheet_tiles: Option<[i32; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renderer_material: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renderer_sprite: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedAudio {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub channels: i32,
    pub frequency: i32,
    pub bits_per_sample: i32,
    pub length_seconds: f32,
    pub compression_format_id: i32,
    pub compression_format_name: String,
    pub resource_source: String,
    pub byte_size: usize,
    pub detected_format: String,
    pub media_type: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedTextAsset {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub extension: String,
    pub byte_size: usize,
    pub is_utf8: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedFont {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub format: String,
    pub byte_size: usize,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedMesh {
    pub source_asset: String,
    pub path_id: i64,
    pub name: String,
    pub vertex_count: usize,
    pub triangle_count: usize,
    pub submesh_count: usize,
    pub has_normals: bool,
    pub has_uv0: bool,
    #[serde(default)]
    pub has_material: bool,
    #[serde(default)]
    pub has_texture: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obj_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glb_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityMediaReport {
    pub status: String,
    pub source_kind: String,
    #[serde(default)]
    pub source_entries: Vec<UnityMediaSourceEntry>,
    #[serde(default)]
    pub class_format_coverage: Vec<UnityClassFormatCoverage>,
    pub unity_version: String,
    pub serialized_files_scanned: usize,
    pub streams_loaded: usize,
    pub textures_found: usize,
    pub textures_exported: usize,
    pub textures_unsupported: usize,
    pub sprites_found: usize,
    pub sprites_exported: usize,
    pub audio_found: usize,
    pub audio_exported: usize,
    pub text_assets_found: usize,
    pub text_assets_exported: usize,
    pub fonts_found: usize,
    pub fonts_exported: usize,
    pub meshes_found: usize,
    pub meshes_exported: usize,
    #[serde(default)]
    pub scriptable_objects_exported: usize,
    #[serde(default)]
    pub external_mesh_links_resolved: usize,
    #[serde(default)]
    pub ui_rect_nodes_recovered: usize,
    #[serde(default)]
    pub particle_systems_found: usize,
    pub textures: Vec<ExtractedTexture>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sprites: Vec<ExtractedSprite>,
    pub audio: Vec<ExtractedAudio>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_assets: Vec<ExtractedTextAsset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fonts: Vec<ExtractedFont>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meshes: Vec<ExtractedMesh>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_mesh_links: Vec<ExternalMeshLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui_rect_nodes: Vec<ExtractedUiRectNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub particle_systems: Vec<ExtractedParticleSystem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spritesheet_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scriptable_objects_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_cab_links_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui_layouts_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hud_layouts_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub particles_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityMediaSourceEntry {
    pub split_name: String,
    pub virtual_path: String,
    pub byte_size: u64,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnityClassFormatCoverage {
    pub class_id: i32,
    pub format: String,
    pub found: usize,
    pub exported: usize,
    pub unsupported: usize,
}

#[derive(Debug, Clone)]
pub struct ExtractMediaOptions {
    pub kind: MediaKindFilter,
    pub limit: usize,
    pub raw_fallback: bool,
}

impl Default for ExtractMediaOptions {
    fn default() -> Self {
        Self {
            kind: MediaKindFilter::All,
            limit: 1000,
            raw_fallback: false,
        }
    }
}

struct LoadedSerializedBlob {
    cab_key: String,
    bundle_source: String,
    bytes: Vec<u8>,
}

struct LoadedUnityMedia {
    source_kind: String,
    serialized_files: Vec<LoadedSerializedBlob>,
    streams: BTreeMap<String, Vec<u8>>,
    source_entries: Vec<UnityMediaSourceEntry>,
}

struct DecodedTextureCache {
    name: String,
    width: u32,
    height: u32,
    rgba8_top_down: Vec<u8>,
}

fn r_u16(b: &[u8], pos: &mut usize, be: bool) -> Option<u16> {
    let s = b.get(*pos..*pos + 2)?;
    *pos += 2;
    Some(if be {
        u16::from_be_bytes([s[0], s[1]])
    } else {
        u16::from_le_bytes([s[0], s[1]])
    })
}

fn r_i16(b: &[u8], pos: &mut usize, be: bool) -> Option<i16> {
    Some(r_u16(b, pos, be)? as i16)
}

fn r_u32(b: &[u8], pos: &mut usize, be: bool) -> Option<u32> {
    let s = b.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(if be {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn r_i32(b: &[u8], pos: &mut usize, be: bool) -> Option<i32> {
    Some(r_u32(b, pos, be)? as i32)
}

fn r_u64(b: &[u8], pos: &mut usize, be: bool) -> Option<u64> {
    let s = b.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(if be {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn r_i64(b: &[u8], pos: &mut usize, be: bool) -> Option<i64> {
    Some(r_u64(b, pos, be)? as i64)
}

fn r_f32(b: &[u8], pos: &mut usize, be: bool) -> Option<f32> {
    Some(f32::from_bits(r_u32(b, pos, be)?))
}

fn r_cstr(b: &[u8], pos: &mut usize, max_len: usize) -> Option<String> {
    let start = *pos;
    let end = start.saturating_add(max_len).min(b.len());
    let rel = b.get(start..end)?.iter().position(|&c| c == 0)?;
    let s = String::from_utf8_lossy(&b[start..start + rel]).into_owned();
    *pos = start + rel + 1;
    Some(s)
}

fn r_aligned_str(b: &[u8], pos: &mut usize, be: bool) -> Option<String> {
    let len = r_u32(b, pos, be)? as usize;
    if len > 65_536 || *pos + len > b.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&b[*pos..*pos + len]).into_owned();
    *pos += (len + 3) & !3;
    Some(s)
}

fn looks_like_serialized_file(bytes: &[u8]) -> bool {
    if bytes.len() < 48 {
        return false;
    }
    let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if !(9..=25).contains(&version) {
        return false;
    }
    let endian = bytes[16];
    if endian > 1 {
        return false;
    }
    let (file_size, data_off) = if version >= 22 {
        let fsz = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        let doff = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
        (fsz, doff)
    } else {
        let fsz = u64::from(u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]));
        let doff = u64::from(u32::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15],
        ]));
        (fsz, doff)
    };
    file_size > 0 && file_size <= bytes.len() as u64 && data_off <= file_size && data_off >= 20
}

fn normalize_stream_key(name: &str) -> String {
    let cleaned = name.replace('\\', "/");
    let base = cleaned.rsplit('/').next().unwrap_or(&cleaned);
    base.to_ascii_lowercase()
}

fn source_scope(name: &str) -> &str {
    name.split("::").next().unwrap_or(name)
}

fn store_stream(streams: &mut BTreeMap<String, Vec<u8>>, source: &str, key: String, data: Vec<u8>) {
    match streams.get(&key) {
        None => {
            streams.insert(key, data);
        }
        Some(existing) if existing == &data => {}
        Some(_) => {
            // Keep the first basename for cross-file references, and preserve a
            // differing resource with the same basename in another PAD split.
            streams.insert(format!("{}::{key}", source_scope(source)), data);
        }
    }
}

fn find_stream<'a>(
    streams: &'a BTreeMap<String, Vec<u8>>,
    source: &str,
    path: &str,
) -> Option<&'a [u8]> {
    let key = normalize_stream_key(path);
    streams
        .get(&format!("{}::{key}", source_scope(source)))
        .or_else(|| streams.get(&key))
        .map(Vec::as_slice)
}

fn is_stream_resource_name(lower: &str) -> bool {
    lower.ends_with(".ress") || lower.ends_with(".resource")
}

fn is_unity_level_entry(lower: &str) -> bool {
    let norm = lower.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let stem = match base.rsplit_once(".split") {
        Some((prefix, idx_s)) if !idx_s.is_empty() && idx_s.bytes().all(|b| b.is_ascii_digit()) => {
            prefix
        }
        _ => base,
    };
    stem.strip_prefix("level")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_unity_data_hash_entry(lower: &str) -> bool {
    let norm = lower.replace('\\', "/");
    if !norm.contains("/bin/data/") {
        return false;
    }
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    base.len() == 32 && base.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_unity_media_archive_entry(lower: &str) -> bool {
    is_stream_resource_name(lower)
        || lower.ends_with(".assets")
        || lower.ends_with(".unity3d")
        || lower.ends_with(".bundle")
        || lower.ends_with(".data")
        || lower.ends_with(".data.br")
        || lower.ends_with(".data.gz")
        || lower.ends_with(".data.unityweb")
        || lower.contains(".split")
        || lower.ends_with("/globalgamemanagers")
        || lower.ends_with("/resources.assets")
        || is_unity_level_entry(lower)
        || is_unity_data_hash_entry(lower)
}

fn sanitize_filename(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', ' ']);
    if trimmed.is_empty() {
        fallback.to_owned()
    } else if trimmed.len() > 120 {
        trimmed[..120].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_unity_major_minor(unity_version: &str) -> (u32, u32) {
    let mut parts = unity_version.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor)
}

fn texture_format_name(fmt: i32) -> &'static str {
    match fmt {
        1 => "Alpha8",
        2 => "ARGB4444",
        3 => "RGB24",
        4 => "RGBA32",
        5 => "ARGB32",
        7 => "RGB565",
        9 => "R16",
        10 => "DXT1",
        12 => "DXT5",
        13 => "RGBA4444",
        14 => "BGRA32",
        15 => "RHalf",
        16 => "RGHalf",
        17 => "RGBAHalf",
        18 => "RFloat",
        19 => "RGFloat",
        20 => "RGBAFloat",
        22 => "RGB9e5Float",
        24 => "BC6H",
        25 => "BC7",
        26 => "BC4",
        27 => "BC5",
        28 => "DXT1Crunched",
        29 => "DXT5Crunched",
        30 => "PVRTC_RGB2",
        31 => "PVRTC_RGBA2",
        32 => "PVRTC_RGB4",
        33 => "PVRTC_RGBA4",
        34 => "ETC_RGB4",
        35 => "ATC_RGB4",
        36 => "ATC_RGBA8",
        41 => "EAC_R",
        42 => "EAC_R_SIGNED",
        43 => "EAC_RG",
        44 => "EAC_RG_SIGNED",
        45 => "ETC2_RGB",
        46 => "ETC2_RGBA1",
        47 => "ETC2_RGBA8",
        48 => "ASTC_4x4",
        49 => "ASTC_5x5",
        50 => "ASTC_6x6",
        51 => "ASTC_8x8",
        52 => "ASTC_10x10",
        53 => "ASTC_12x12",
        54 => "ASTC_RGBA_4x4",
        55 => "ASTC_RGBA_5x5",
        56 => "ASTC_RGBA_6x6",
        57 => "ASTC_RGBA_8x8",
        58 => "ASTC_RGBA_10x10",
        59 => "ASTC_RGBA_12x12",
        62 => "RG16",
        63 => "R8",
        64 => "ETC_RGB4Crunched",
        65 => "ETC2_RGBA8Crunched",
        66 => "ASTC_HDR_4x4",
        67 => "ASTC_HDR_5x5",
        68 => "ASTC_HDR_6x6",
        69 => "ASTC_HDR_8x8",
        70 => "ASTC_HDR_10x10",
        71 => "ASTC_HDR_12x12",
        _ => "Unknown",
    }
}

fn audio_compression_format_name(fmt: i32) -> &'static str {
    match fmt {
        0 => "PCM",
        1 => "Vorbis",
        2 => "ADPCM",
        3 => "MP3",
        4 => "VAG",
        5 => "HEVAG",
        6 => "XMA",
        7 => "AAC",
        8 => "GCADPCM",
        9 => "ATRAC9",
        _ => "Unknown",
    }
}

fn astc_block_dims(fmt: i32) -> Option<(usize, usize)> {
    match fmt {
        48 | 54 | 66 => Some((4, 4)),
        49 | 55 | 67 => Some((5, 5)),
        50 | 56 | 68 => Some((6, 6)),
        51 | 57 | 69 => Some((8, 8)),
        52 | 58 | 70 => Some((10, 10)),
        53 | 59 | 71 => Some((12, 12)),
        _ => None,
    }
}

fn expected_mip0_bytes(width: u32, height: u32, fmt: i32) -> Option<usize> {
    let w = width as usize;
    let h = height as usize;
    let bx = w.div_ceil(4);
    let by = h.div_ceil(4);
    if let Some((bw, bh)) = astc_block_dims(fmt) {
        return w.div_ceil(bw).checked_mul(h.div_ceil(bh))?.checked_mul(16);
    }
    match fmt {
        1 | 63 => w.checked_mul(h),
        2 | 7 | 9 | 13 | 15 | 62 => w.checked_mul(h)?.checked_mul(2),
        3 => w.checked_mul(h)?.checked_mul(3),
        4 | 5 | 14 | 16 | 18 | 22 => w.checked_mul(h)?.checked_mul(4),
        17 | 19 => w.checked_mul(h)?.checked_mul(8),
        20 => w.checked_mul(h)?.checked_mul(16),
        10 | 26 | 34 | 35 | 41 | 42 | 45 | 46 => bx.checked_mul(by)?.checked_mul(8),
        12 | 24 | 25 | 27 | 36 | 43 | 44 | 47 => bx.checked_mul(by)?.checked_mul(16),
        _ => None,
    }
}

fn unique_cab_key(
    base: &str,
    bytes: &[u8],
    serialized_files: &[LoadedSerializedBlob],
    seen_cabs: &mut HashSet<String>,
) -> Option<String> {
    if !seen_cabs.contains(base) {
        seen_cabs.insert(base.to_owned());
        return Some(base.to_owned());
    }
    if serialized_files
        .iter()
        .any(|blob| blob.cab_key == base && blob.bytes == bytes)
    {
        return None;
    }
    // Different SerializedFiles can share a CAB basename in separate PAD splits.
    // Keep both: fileID=0 resolves to this unique local key, while the original
    // basename remains available for external PPtr references.
    let hash = Sha256::digest(bytes);
    let suffix = hash[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let key = format!("{base}@{suffix}");
    if seen_cabs.insert(key.clone()) {
        Some(key)
    } else {
        None
    }
}

fn ingest_unityfs_bytes(
    bundle_source: &str,
    bytes: &[u8],
    serialized_files: &mut Vec<LoadedSerializedBlob>,
    streams: &mut BTreeMap<String, Vec<u8>>,
    seen_cabs: &mut HashSet<String>,
) {
    let len = bytes.len() as u64;
    let mut cur = Cursor::new(bytes);
    let rep = unity_fs::inspect_reader(&mut cur, len, 0, MAX_UNITYFS_NODES);
    if rep.status != "complete" {
        return;
    }
    let bundle_label = bundle_source.to_owned();
    for node in rep.nodes {
        let lower = node.path.to_ascii_lowercase();
        let key = normalize_stream_key(&node.path);
        let mut extracted = Vec::new();
        let limit = if is_stream_resource_name(&lower) {
            MAX_MEDIA_STREAM_BYTES as u64
        } else {
            MAX_MEDIA_ASSET_BYTES as u64
        };
        if unity_fs::extract_node_to_writer(&mut cur, len, &node.path, limit, &mut extracted)
            .is_err()
        {
            continue;
        }
        if is_stream_resource_name(&lower) {
            store_stream(streams, bundle_source, key, extracted);
        } else if looks_like_serialized_file(&extracted)
            && let Some(cab_key) = unique_cab_key(&key, &extracted, serialized_files, seen_cabs)
        {
            serialized_files.push(LoadedSerializedBlob {
                cab_key,
                bundle_source: format!("{bundle_label}::{}", node.path),
                bytes: extracted,
            });
        }
    }
}

fn ingest_raw_blob(
    name: &str,
    bytes: Vec<u8>,
    serialized_files: &mut Vec<LoadedSerializedBlob>,
    streams: &mut BTreeMap<String, Vec<u8>>,
    seen_cabs: &mut HashSet<String>,
) {
    let lower = name.to_ascii_lowercase();
    let label = normalize_stream_key(name);
    if is_stream_resource_name(&lower) {
        store_stream(streams, name, label, bytes);
        return;
    }
    if unity_webgl::has_unity_web_data_magic(&bytes)
        || matches!(
            unity_webgl::probe_bytes(&bytes),
            Some((_, unity_webgl::WebglInnerKind::UnityWebData))
        )
    {
        if let Ok(parsed) = unity_webgl::parse_unity_web_data_bytes(&bytes) {
            for entry in &parsed.entries {
                let slice = parsed.entry_bytes(entry);
                let elower = entry.name.to_ascii_lowercase();
                let ekey = normalize_stream_key(&entry.name);
                if is_stream_resource_name(&elower) {
                    store_stream(streams, name, ekey, slice.to_vec());
                } else if unity_fs::has_magic(slice) {
                    ingest_unityfs_bytes(
                        &format!("{name}::{}", entry.name),
                        slice,
                        serialized_files,
                        streams,
                        seen_cabs,
                    );
                } else if looks_like_serialized_file(slice)
                    && let Some(cab_key) = unique_cab_key(&ekey, slice, serialized_files, seen_cabs)
                {
                    serialized_files.push(LoadedSerializedBlob {
                        cab_key,
                        bundle_source: format!("{name}::{}", entry.name),
                        bytes: slice.to_vec(),
                    });
                }
            }
        }
        return;
    }
    if unity_fs::has_magic(&bytes) {
        ingest_unityfs_bytes(name, &bytes, serialized_files, streams, seen_cabs);
        return;
    }
    if looks_like_serialized_file(&bytes)
        && let Some(cab_key) = unique_cab_key(&label, &bytes, serialized_files, seen_cabs)
    {
        serialized_files.push(LoadedSerializedBlob {
            cab_key,
            bundle_source: name.to_owned(),
            bytes,
        });
    }
}

/// Extract raw `(name, bytes)` pairs for all `TextAsset` (ClassID 49) objects inside
/// a `UnityFS` bundle or raw `SerializedFile` byte buffer.
pub fn extract_unityfs_text_assets_bytes(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut serialized_files = Vec::new();
    let mut streams = BTreeMap::new();
    let mut seen_cabs = HashSet::new();
    ingest_raw_blob(
        "bundle",
        bytes.to_vec(),
        &mut serialized_files,
        &mut streams,
        &mut seen_cabs,
    );
    let mut out = Vec::new();
    for blob in &serialized_files {
        let Ok(parsed) =
            parse_serialized_media_objects(&blob.cab_key, &blob.bundle_source, &blob.bytes)
        else {
            continue;
        };
        for obj in &parsed.objects {
            if obj.class_id == 49
                && let Some((name, data)) = parse_text_asset(obj.payload, parsed.big_endian)
            {
                out.push((name, data.to_vec()));
            }
        }
    }
    Ok(out)
}

fn load_unity_media_sources(input: &Path) -> Result<LoadedUnityMedia> {
    let mut serialized_files = Vec::new();
    let mut streams = BTreeMap::new();
    let mut seen_cabs = HashSet::new();

    if input.is_file() {
        if crate::split_apk::is_split_container_path(input) {
            let vc = crate::split_apk::VirtualSplitContainer::open(input)?;
            let is_candidate = |e: &crate::split_apk::SplitEntry| {
                let lower = e.virtual_path.to_ascii_lowercase();
                is_unity_media_archive_entry(&lower)
                    || is_stream_resource_name(&lower)
                    || lower.ends_with(".assets")
                    || lower.ends_with(".unity3d")
                    || lower.ends_with(".bundle")
                    || lower.ends_with(".data")
                    || lower.ends_with(".data.br")
                    || lower.ends_with(".data.gz")
                    || lower.ends_with(".data.unityweb")
            };
            let mut source_entries: Vec<UnityMediaSourceEntry> = vc
                .entries
                .iter()
                .filter(|e| is_candidate(e))
                .map(|e| UnityMediaSourceEntry {
                    split_name: e.inner_apk.clone(),
                    virtual_path: e.virtual_path.clone(),
                    byte_size: e.size,
                    status: "indexed".to_owned(),
                    reason: None,
                })
                .collect();
            // The fast batch reader can abort on a corrupt member. Preserve the rest
            // of the PAD corpus by retrying entries individually only on that path.
            let mut read_failures = HashMap::<(String, String), String>::new();
            let mut blobs = match vc.read_entries_batch(&is_candidate) {
                Ok(blobs) => blobs,
                Err(batch_error) => {
                    let mut recovered = Vec::new();
                    for entry in vc.entries.iter().filter(|e| is_candidate(e)) {
                        match vc.read_specific(&entry.inner_apk, &entry.virtual_path) {
                            Ok(bytes) => recovered.push((
                                entry.inner_apk.clone(),
                                entry.virtual_path.clone(),
                                bytes,
                            )),
                            Err(error) => {
                                read_failures.insert(
                                    (entry.inner_apk.clone(), entry.virtual_path.clone()),
                                    format!("{batch_error}; retry: {error}"),
                                );
                            }
                        }
                    }
                    recovered
                }
            };
            let read_ok: HashSet<(String, String)> = blobs
                .iter()
                .map(|(apk, path, _)| (apk.clone(), path.clone()))
                .collect();
            for entry in &mut source_entries {
                let key = (entry.split_name.clone(), entry.virtual_path.clone());
                if read_ok.contains(&key) {
                    entry.status = "read".to_owned();
                } else {
                    entry.status = "read_failed".to_owned();
                    entry.reason = read_failures.remove(&key);
                }
            }
            let bundle_priority = |name: &str| -> u8 {
                let low = name.to_ascii_lowercase();
                if low.contains("globalgamemanagers") || low.contains("sharedassets") {
                    0
                } else if low.contains("scene_scenes_game")
                    || low.contains("scene_scenes_main")
                    || low.contains("labelasset_assets_fx")
                    || low.contains("popupseparate_assets")
                    || low.contains("audio")
                    || low.contains("sound")
                    || low.contains("sfx")
                {
                    1
                } else if low.contains("fx")
                    || low.contains("vfx")
                    || low.contains("_ui")
                    || low.contains("/ui")
                    || low.contains("common")
                    || low.contains("popup")
                {
                    2
                } else if low.contains("levelmesh") || low.contains("level_") {
                    4
                } else {
                    3
                }
            };
            blobs.sort_by(|a, b| {
                bundle_priority(&a.1)
                    .cmp(&bundle_priority(&b.1))
                    .then_with(|| a.0.cmp(&b.0))
                    .then_with(|| a.1.cmp(&b.1))
            });
            let mut split_groups: BTreeMap<(String, String), Vec<(usize, Vec<u8>)>> =
                BTreeMap::new();
            for (apk, ename, buf) in blobs {
                let lower = ename.to_ascii_lowercase();
                if let Some((prefix, idx_s)) = lower.rsplit_once(".split")
                    && let Ok(num) = idx_s.parse::<usize>()
                {
                    split_groups
                        .entry((apk, prefix.to_owned()))
                        .or_default()
                        .push((num, buf));
                } else {
                    ingest_raw_blob(
                        &format!("{apk}::{ename}"),
                        buf,
                        &mut serialized_files,
                        &mut streams,
                        &mut seen_cabs,
                    );
                }
            }
            for ((apk, prefix), mut parts) in split_groups {
                parts.sort_by_key(|(n, _)| *n);
                let mut combined = Vec::new();
                for (_, part) in parts {
                    if combined.len().saturating_add(part.len()) <= MAX_MEDIA_ASSET_BYTES {
                        combined.extend_from_slice(&part);
                    }
                }
                ingest_raw_blob(
                    &format!("{apk}::{prefix}"),
                    combined,
                    &mut serialized_files,
                    &mut streams,
                    &mut seen_cabs,
                );
            }
            return Ok(LoadedUnityMedia {
                source_kind: "split_apk_archive".to_owned(),
                serialized_files,
                streams,
                source_entries,
            });
        }
        let ext = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "apk" || ext == "zip" {
            let file = File::open(input).with_context(|| format!("opening {}", input.display()))?;
            let mut zip = ZipArchive::new(file)
                .with_context(|| format!("reading zip {}", input.display()))?;
            let mut split_groups: BTreeMap<String, Vec<(usize, Vec<u8>)>> = BTreeMap::new();
            for i in 0..zip.len() {
                let Ok(mut entry) = zip.by_index(i) else {
                    continue;
                };
                if entry.is_dir() || entry.size() > MAX_MEDIA_STREAM_BYTES as u64 {
                    continue;
                }
                let Ok(ename_cow) = entry.name() else {
                    continue;
                };
                let ename = ename_cow.into_owned();
                let lower = ename.to_ascii_lowercase();
                let is_candidate = is_unity_media_archive_entry(&lower);
                if !is_candidate {
                    continue;
                }
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_err() {
                    continue;
                }
                if let Some((prefix, idx_s)) = lower.rsplit_once(".split")
                    && let Ok(num) = idx_s.parse::<usize>()
                {
                    split_groups
                        .entry(prefix.to_owned())
                        .or_default()
                        .push((num, buf));
                } else {
                    ingest_raw_blob(
                        &ename,
                        buf,
                        &mut serialized_files,
                        &mut streams,
                        &mut seen_cabs,
                    );
                }
            }
            for (prefix, mut parts) in split_groups {
                parts.sort_by_key(|(n, _)| *n);
                let mut combined = Vec::new();
                for (_, part) in parts {
                    if combined.len() + part.len() <= MAX_MEDIA_ASSET_BYTES {
                        combined.extend_from_slice(&part);
                    }
                }
                ingest_raw_blob(
                    &prefix,
                    combined,
                    &mut serialized_files,
                    &mut streams,
                    &mut seen_cabs,
                );
            }
            return Ok(LoadedUnityMedia {
                source_kind: "zip_archive".to_owned(),
                serialized_files,
                streams,
                source_entries: Vec::new(),
            });
        }

        let bytes = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
        let source_kind = if unity_webgl::has_unity_web_data_magic(&bytes)
            || matches!(
                unity_webgl::probe_bytes(&bytes),
                Some((_, unity_webgl::WebglInnerKind::UnityWebData))
            ) {
            "unity_web_data"
        } else if unity_fs::has_magic(&bytes) {
            "unity_fs"
        } else if looks_like_serialized_file(&bytes) {
            "serialized_file"
        } else {
            "unknown"
        };

        ingest_raw_blob(
            &input.display().to_string(),
            bytes,
            &mut serialized_files,
            &mut streams,
            &mut seen_cabs,
        );

        if let Some(parent) = input.parent()
            && let Ok(rd) = fs::read_dir(parent)
        {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if is_stream_resource_name(&fname)
                    && !streams.contains_key(&fname)
                    && let Ok(meta) = fs::metadata(&p)
                    && meta.len() <= MAX_MEDIA_STREAM_BYTES as u64
                    && let Ok(sbytes) = fs::read(&p)
                {
                    streams.insert(fname, sbytes);
                }
            }
        }

        return Ok(LoadedUnityMedia {
            source_kind: source_kind.to_owned(),
            serialized_files,
            streams,
            source_entries: Vec::new(),
        });
    }

    ensure!(
        input.is_dir(),
        "Unity media input path does not exist: {}",
        input.display()
    );

    let mut stack = vec![input.to_path_buf()];
    let mut split_groups: BTreeMap<String, Vec<(usize, PathBuf)>> = BTreeMap::new();
    let mut candidates = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let lower = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if let Some((prefix, idx_s)) = p
                .to_string_lossy()
                .to_ascii_lowercase()
                .rsplit_once(".split")
                && let Ok(num) = idx_s.parse::<usize>()
            {
                split_groups
                    .entry(prefix.to_owned())
                    .or_default()
                    .push((num, p));
                continue;
            }
            if is_stream_resource_name(&lower)
                || lower.ends_with(".assets")
                || lower.ends_with(".unity3d")
                || lower.ends_with(".bundle")
                || lower.ends_with(".data")
                || lower.ends_with(".data.br")
                || lower.ends_with(".data.gz")
                || lower.ends_with(".data.unityweb")
                || lower.starts_with("level")
                || lower == "globalgamemanagers"
                || lower == "globalgamemanagers.assets"
                || is_unity_data_hash_entry(&p.to_string_lossy().to_ascii_lowercase())
            {
                candidates.push(p);
            }
        }
    }

    for (prefix, mut parts) in split_groups {
        parts.sort_by_key(|(n, _)| *n);
        let mut combined = Vec::new();
        for (_, p) in parts {
            if let Ok(buf) = fs::read(&p)
                && combined.len() + buf.len() <= MAX_MEDIA_ASSET_BYTES
            {
                combined.extend_from_slice(&buf);
            }
        }
        ingest_raw_blob(
            &prefix,
            combined,
            &mut serialized_files,
            &mut streams,
            &mut seen_cabs,
        );
    }

    candidates.sort();
    for p in candidates {
        if let Ok(meta) = fs::metadata(&p)
            && meta.len() <= MAX_MEDIA_STREAM_BYTES as u64
            && let Ok(bytes) = fs::read(&p)
        {
            ingest_raw_blob(
                &p.display().to_string(),
                bytes,
                &mut serialized_files,
                &mut streams,
                &mut seen_cabs,
            );
        }
    }

    Ok(LoadedUnityMedia {
        source_kind: "directory".to_owned(),
        serialized_files,
        streams,
        source_entries: Vec::new(),
    })
}

struct SerializedObjectSlice<'a> {
    path_id: i64,
    class_id: i32,
    type_index: usize,
    payload: &'a [u8],
}

struct ParsedSerializedMediaFile<'a> {
    name: String,
    bundle_source: String,
    version: u32,
    unity_version: String,
    big_endian: bool,
    externals: Vec<String>,
    type_trees: Vec<Vec<crate::unity_scene::TypeTreeField>>,
    objects: Vec<SerializedObjectSlice<'a>>,
}

fn skip_typetree(bytes: &[u8], pos: &mut usize, version: u32, be: bool) -> Option<()> {
    let node_count = r_i32(bytes, pos, be)?;
    let str_len = r_i32(bytes, pos, be)?;
    if !(0..=MAX_TYPETREE_NODES as i32).contains(&node_count)
        || !(0..=16 * 1024 * 1024).contains(&str_len)
    {
        return None;
    }
    let node_stride = if version >= 19 { 32usize } else { 24usize };
    let skip = (node_count as usize)
        .checked_mul(node_stride)?
        .checked_add(str_len as usize)?;
    *pos = pos.checked_add(skip)?;
    if *pos > bytes.len() {
        return None;
    }
    if version >= 21 {
        let dep_count = r_i32(bytes, pos, be)?;
        if !(0..=4096).contains(&dep_count) {
            return None;
        }
        *pos = pos.checked_add((dep_count as usize) * 4)?;
        if *pos > bytes.len() {
            return None;
        }
    }
    Some(())
}

fn parse_serialized_media_objects<'a>(
    name: &str,
    bundle_source: &str,
    bytes: &'a [u8],
) -> Result<ParsedSerializedMediaFile<'a>> {
    ensure!(bytes.len() >= 48, "SerializedFile {name} too small");
    let mut hpos = 0usize;
    let _meta_sz_v1 = r_u32(bytes, &mut hpos, true).context("header meta")?;
    let _file_sz_v1 = r_u32(bytes, &mut hpos, true).context("header file_size")?;
    let version = r_u32(bytes, &mut hpos, true).context("header version")?;
    let data_off_v1 = r_u32(bytes, &mut hpos, true).context("header data_off")?;
    let be = *bytes.get(hpos).context("endian byte")? != 0;

    let (data_offset, mut pos) = if version >= 22 {
        let mut ext = 20usize;
        let _meta_sz = r_u32(bytes, &mut ext, true).context("v22 meta")?;
        let _file_sz = r_u64(bytes, &mut ext, true).context("v22 file_sz")?;
        let data_off = r_u64(bytes, &mut ext, true).context("v22 data_off")?;
        let _unk = r_u64(bytes, &mut ext, true).context("v22 unk")?;
        (usize::try_from(data_off).unwrap_or(usize::MAX), 48usize)
    } else {
        (data_off_v1 as usize, 20usize)
    };
    ensure!(
        data_offset <= bytes.len(),
        "SerializedFile {name} dataOffset exceeds file size"
    );

    let unity_version = r_cstr(bytes, &mut pos, 256).context("unity_version")?;
    let _platform = r_i32(bytes, &mut pos, be).context("platform")?;
    let enable_type_tree = *bytes.get(pos).context("enableTypeTree")? != 0;
    pos += 1;

    let type_count = r_i32(bytes, &mut pos, be).context("type_count")?;
    ensure!(
        (0..=MAX_SERIALIZED_TYPES as i32).contains(&type_count),
        "bad SerializedFile type count {type_count}"
    );
    let mut type_class_ids = Vec::with_capacity(type_count as usize);
    let mut type_trees = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        let class_id = r_i32(bytes, &mut pos, be).context("type class_id")?;
        if version >= 16 {
            pos = pos.checked_add(1).context("is_stripped")?;
        }
        let script_type_index = if version >= 17 {
            r_i16(bytes, &mut pos, be).context("script_type_index")?
        } else {
            -1
        };
        let has_script_id = (version < 16 && class_id < 0)
            || (version >= 16 && (class_id == 114 || script_type_index >= 0));
        if has_script_id {
            ensure!(pos + 16 <= bytes.len(), "truncated script_id");
            pos += 16;
        }
        ensure!(pos + 16 <= bytes.len(), "truncated old_type_hash");
        pos += 16;
        let tt = if enable_type_tree {
            if matches!(class_id, 198 | 199) {
                crate::unity_scene::parse_typetree_blob_full(
                    bytes,
                    &mut pos,
                    version,
                    be,
                    MAX_TYPETREE_NODES,
                )
                .context("parsing particle typetree")?
            } else {
                skip_typetree(bytes, &mut pos, version, be).context("skipping typetree")?;
                Vec::new()
            }
        } else {
            Vec::new()
        };
        type_class_ids.push(class_id);
        type_trees.push(tt);
    }

    let obj_count = r_i32(bytes, &mut pos, be).context("obj_count")?;
    ensure!(
        (0..=MAX_SERIALIZED_OBJECTS as i32).contains(&obj_count),
        "bad SerializedFile object count {obj_count}"
    );
    if version >= 14 {
        pos = (pos + 3) & !3;
    }

    let mut objects = Vec::new();
    for _ in 0..obj_count {
        if version >= 14 {
            pos = (pos + 3) & !3;
        }
        let path_id = if version >= 14 {
            r_i64(bytes, &mut pos, be).context("obj path_id")?
        } else {
            i64::from(r_i32(bytes, &mut pos, be).context("obj path_id32")?)
        };
        let byte_start = if version >= 22 {
            r_u64(bytes, &mut pos, be).context("obj byte_start64")?
        } else {
            u64::from(r_u32(bytes, &mut pos, be).context("obj byte_start32")?)
        };
        let byte_size = r_u32(bytes, &mut pos, be).context("obj byte_size")?;
        let type_idx_raw = r_i32(bytes, &mut pos, be).context("obj type_index")?;
        if version < 16 {
            pos = pos.checked_add(4).context("legacy class_id")?;
        }
        if version == 15 || version == 16 {
            pos = pos.checked_add(1).context("stripped byte")?;
        }
        if type_idx_raw >= 0
            && let Some(&class_id) = type_class_ids.get(type_idx_raw as usize)
            && matches!(
                class_id,
                1 | 4
                    | 21
                    | 23
                    | 28
                    | 33
                    | 43
                    | 49
                    | 83
                    | 114
                    | 128
                    | 198
                    | 199
                    | 212
                    | 213
                    | 223
                    | 224
                    | 687_078_895
            )
            && let Ok(rel) = usize::try_from(byte_start)
            && let Some(abs_start) = data_offset.checked_add(rel)
            && let Some(abs_end) = abs_start.checked_add(byte_size as usize)
            && abs_end <= bytes.len()
        {
            objects.push(SerializedObjectSlice {
                path_id,
                class_id,
                type_index: type_idx_raw as usize,
                payload: &bytes[abs_start..abs_end],
            });
        }
    }

    // Skip script_types and read externals so Sprite cross-file PPtrs resolve cleanly.
    if version >= 11 && pos + 4 <= bytes.len() {
        let sc_cnt = r_i32(bytes, &mut pos, be).unwrap_or(0);
        if (0..=65_536).contains(&sc_cnt) {
            for _ in 0..sc_cnt {
                if r_i32(bytes, &mut pos, be).is_none() {
                    break;
                }
                if version >= 14 {
                    pos = (pos + 3) & !3;
                    if r_i64(bytes, &mut pos, be).is_none() {
                        break;
                    }
                } else if r_i32(bytes, &mut pos, be).is_none() {
                    break;
                }
            }
        }
    }

    let mut externals = Vec::new();
    if pos + 4 <= bytes.len() {
        let ext_cnt = r_i32(bytes, &mut pos, be).unwrap_or(0);
        if (0..=4096).contains(&ext_cnt) {
            for _ in 0..ext_cnt {
                if version >= 6 && r_cstr(bytes, &mut pos, 256).is_none() {
                    break;
                }
                if version >= 5 {
                    if pos + 20 > bytes.len() {
                        break;
                    }
                    pos += 20;
                }
                let Some(path_name) = r_cstr(bytes, &mut pos, 512) else {
                    break;
                };
                externals.push(normalize_stream_key(&path_name));
            }
        }
    }

    Ok(ParsedSerializedMediaFile {
        name: name.to_owned(),
        bundle_source: bundle_source.to_owned(),
        version,
        unity_version,
        big_endian: be,
        externals,
        type_trees,
        objects,
    })
}

// ---------------------------------------------------------------------------
// Texture2D Parser & Decoders -> RGBA8 (top-down PNG)
// ---------------------------------------------------------------------------

struct ParsedTexture2D<'a> {
    name: String,
    width: u32,
    height: u32,
    format_id: i32,
    mip_count: i32,
    streamed: bool,
    raw_bytes: Option<&'a [u8]>,
    stream_path: Option<String>,
    stream_offset: u64,
    stream_size: u32,
}

fn try_parse_texture2d_layout<'a>(
    payload: &'a [u8],
    after_name: usize,
    sf_version: u32,
    unity_major_minor: (u32, u32),
    be: bool,
    prefix_bytes: usize,
    has_mips_stripped: bool,
) -> Option<ParsedTexture2D<'a>> {
    let mut off = after_name.checked_add(prefix_bytes)?;
    let width_i = r_i32(payload, &mut off, be)?;
    let height_i = r_i32(payload, &mut off, be)?;
    if width_i <= 0
        || height_i <= 0
        || width_i as u32 > MAX_TEXTURE_DIM
        || height_i as u32 > MAX_TEXTURE_DIM
    {
        return None;
    }
    let width = width_i as u32;
    let height = height_i as u32;
    let complete_image_size = r_u32(payload, &mut off, be)? as usize;
    if has_mips_stripped {
        let mips_stripped = r_i32(payload, &mut off, be)?;
        if !(0..=16).contains(&mips_stripped) {
            return None;
        }
    }
    let format_id = r_i32(payload, &mut off, be)?;
    if !(1..=80).contains(&format_id) || texture_format_name(format_id) == "Unknown" {
        return None;
    }
    let mip_count = r_i32(payload, &mut off, be)?;
    if !(1..=16).contains(&mip_count) {
        return None;
    }

    if let Some(mip0) = expected_mip0_bytes(width, height, format_id)
        && complete_image_size > 0
        && (complete_image_size < mip0
            || complete_image_size > mip0.saturating_mul(3).saturating_add(4096))
    {
        return None;
    }

    off = off.checked_add(4)?;
    if unity_major_minor >= (2022, 2) {
        let _group_name = r_aligned_str(payload, &mut off, be)?;
        off = off.checked_add(4)?;
    }
    if unity_major_minor >= (2018, 2) {
        let _prio = r_i32(payload, &mut off, be)?;
    }
    let image_count = r_i32(payload, &mut off, be)?;
    let tex_dim = r_i32(payload, &mut off, be)?;
    if !(1..=6).contains(&image_count) || !(1..=6).contains(&tex_dim) {
        let mut found = None;
        let scan_start = after_name + prefix_bytes + 20;
        let scan_end = (scan_start + 96).min(payload.len().saturating_sub(48));
        let mut p = scan_start;
        while p + 40 <= scan_end {
            let mut probe = p;
            let ic = r_i32(payload, &mut probe, be).unwrap_or(-1);
            let td = r_i32(payload, &mut probe, be).unwrap_or(-1);
            if ic == 1 && td == 2 {
                found = Some(probe);
                break;
            }
            p += 4;
        }
        off = found?;
    }

    off = off.checked_add(32)?;
    if unity_major_minor >= (2020, 2) {
        let blob_len = r_u32(payload, &mut off, be)? as usize;
        if blob_len > 1024 * 1024 || off + blob_len > payload.len() {
            return None;
        }
        off += (blob_len + 3) & !3;
    }

    let mut img_len = r_u32(payload, &mut off, be)? as usize;
    let mut img_start = off;

    if img_len != complete_image_size && img_len != 0 {
        let mut recovered = false;
        let probe_lo = off.saturating_sub(24);
        let probe_hi = off.saturating_add(24).min(payload.len().saturating_sub(4));
        let mut p = probe_lo;
        while p + 4 <= probe_hi {
            let mut cur = p;
            let cand = r_u32(payload, &mut cur, be).unwrap_or(u32::MAX) as usize;
            if cand == complete_image_size && cur + cand <= payload.len() {
                img_len = cand;
                img_start = cur;
                recovered = true;
                break;
            }
            p += 4;
        }
        if !recovered {
            return None;
        }
    }

    if img_len > 0 {
        let img_end = img_start.checked_add(img_len)?;
        if img_end > payload.len() {
            return None;
        }
        return Some(ParsedTexture2D {
            name: String::new(),
            width,
            height,
            format_id,
            mip_count,
            streamed: false,
            raw_bytes: Some(&payload[img_start..img_end]),
            stream_path: None,
            stream_offset: 0,
            stream_size: 0,
        });
    }

    let mut soff = img_start;
    let stream_offset = if sf_version >= 22 {
        r_u64(payload, &mut soff, be)?
    } else {
        u64::from(r_u32(payload, &mut soff, be)?)
    };
    let stream_size = r_u32(payload, &mut soff, be)?;
    let stream_path = r_aligned_str(payload, &mut soff, be)?;
    Some(ParsedTexture2D {
        name: String::new(),
        width,
        height,
        format_id,
        mip_count,
        streamed: true,
        raw_bytes: None,
        stream_path: (!stream_path.is_empty()).then_some(stream_path),
        stream_offset,
        stream_size,
    })
}

fn parse_texture2d<'a>(
    payload: &'a [u8],
    sf_version: u32,
    unity_version: &str,
    be: bool,
) -> Option<ParsedTexture2D<'a>> {
    let mut pos = 0usize;
    let name = r_aligned_str(payload, &mut pos, be)?;
    let after_name = pos;
    let mm = parse_unity_major_minor(unity_version);

    let preferred_prefix = if mm.0 == 0 || mm >= (2023, 2) {
        4usize
    } else if mm >= (2017, 3) {
        8usize
    } else {
        0usize
    };
    let preferred_stripped = mm.0 == 0 || mm >= (2020, 1);

    let mut attempts = vec![(preferred_prefix, preferred_stripped)];
    for cand in [(4, true), (8, true), (8, false), (0, false), (4, false)] {
        if !attempts.contains(&cand) {
            attempts.push(cand);
        }
    }

    for (prefix, has_stripped) in attempts {
        if let Some(mut parsed) = try_parse_texture2d_layout(
            payload,
            after_name,
            sf_version,
            mm,
            be,
            prefix,
            has_stripped,
        ) {
            parsed.name = name;
            return Some(parsed);
        }
    }
    None
}

fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits >> 15) << 31;
    let exp = u32::from((bits >> 10) & 0x1f);
    let mant = u32::from(bits & 0x3ff);
    let out_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            let mut m = mant;
            let mut e = 127 - 14;
            while (m & 0x400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x3ff;
            sign | (e << 23) | (m << 13)
        }
    } else if exp == 31 {
        sign | (0xff << 23) | (mant << 13)
    } else {
        sign | ((exp + 127 - 15) << 23) | (mant << 13)
    };
    f32::from_bits(out_bits)
}

fn f32_to_u8(v: f32) -> u8 {
    if !v.is_finite() {
        return 0;
    }
    (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

fn expand_565(c: u16) -> [u8; 3] {
    let r = ((c >> 11) & 0x1f) as u8;
    let g = ((c >> 5) & 0x3f) as u8;
    let b = (c & 0x1f) as u8;
    [
        (r << 3) | (r >> 2),
        (g << 2) | (g >> 4),
        (b << 3) | (b >> 2),
    ]
}

pub(crate) fn bgra_u32_to_rgba8(img: &[u32], w: usize, h: usize, flip_y: bool) -> Vec<u8> {
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        let fy = if flip_y { h - 1 - y } else { y };
        let dst_row = &mut rgba[fy * w * 4..(fy + 1) * w * 4];
        let src_row = &img[y * w..(y + 1) * w];
        for (x, &px) in src_row.iter().enumerate() {
            let [b, g, r, a] = px.to_le_bytes();
            let o = x * 4;
            dst_row[o] = r;
            dst_row[o + 1] = g;
            dst_row[o + 2] = b;
            dst_row[o + 3] = a;
        }
    }
    rgba
}

fn bgra_u32_to_rgba8_top_down(img: &[u32], w: usize, h: usize) -> Vec<u8> {
    bgra_u32_to_rgba8(img, w, h, true)
}

fn decode_via_t2d<F>(w: usize, h: usize, decode_fn: F) -> Result<Vec<u8>>
where
    F: FnOnce(&mut [u32]) -> std::result::Result<(), &'static str>,
{
    let mut img = vec![0u32; w * h];
    decode_fn(&mut img).map_err(|msg| anyhow::anyhow!("texture2ddecoder: {msg}"))?;
    Ok(bgra_u32_to_rgba8_top_down(&img, w, h))
}

fn decode_texture_to_rgba8_top_down(
    raw: &[u8],
    width: u32,
    height: u32,
    format_id: i32,
) -> Result<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    let out_len = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(4))
        .context("texture RGBA8 buffer size overflow")?;
    ensure!(
        out_len <= MAX_RGBA8_BYTES,
        "decoded texture ({width}x{height}) exceeds 128 MiB RGBA8 limit"
    );

    // Block/compressed formats handled by pure-Rust `texture2ddecoder`
    if let Some((bw, bh)) = astc_block_dims(format_id) {
        return decode_via_t2d(w, h, |img| {
            texture2ddecoder::decode_astc(raw, w, h, bw, bh, img)
        });
    }

    match format_id {
        10 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_bc1(raw, w, h, img)),
        12 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_bc3(raw, w, h, img)),
        24 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_bc6_unsigned(raw, w, h, img)
            });
        }
        25 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_bc7(raw, w, h, img)),
        26 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_bc4(raw, w, h, img)),
        27 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_bc5(raw, w, h, img)),
        28 | 29 => {
            let mut img = vec![0u32; w * h];
            if texture2ddecoder::decode_unity_crunch(raw, w, h, &mut img).is_err() {
                texture2ddecoder::decode_crunch(raw, w, h, &mut img)
                    .map_err(|msg| anyhow::anyhow!("crunch decode failed: {msg}"))?;
            }
            return Ok(bgra_u32_to_rgba8_top_down(&img, w, h));
        }
        30 | 31 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_pvrtc_2bpp(raw, w, h, img)
            });
        }
        32 | 33 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_pvrtc_4bpp(raw, w, h, img)
            });
        }
        34 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_etc1(raw, w, h, img)),
        35 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_atc_rgb4(raw, w, h, img)
            });
        }
        36 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_atc_rgba8(raw, w, h, img)
            });
        }
        41 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_eacr(raw, w, h, img)),
        42 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_eacr_signed(raw, w, h, img)
            });
        }
        43 => return decode_via_t2d(w, h, |img| texture2ddecoder::decode_eacrg(raw, w, h, img)),
        44 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_eacrg_signed(raw, w, h, img)
            });
        }
        45 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_etc2_rgb(raw, w, h, img)
            });
        }
        46 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_etc2_rgba1(raw, w, h, img)
            });
        }
        47 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_etc2_rgba8(raw, w, h, img)
            });
        }
        64 | 65 => {
            return decode_via_t2d(w, h, |img| {
                texture2ddecoder::decode_unity_crunch(raw, w, h, img)
            });
        }
        _ => {}
    }

    let mut rgba = vec![0u8; out_len];
    let set_px = |buf: &mut [u8], x: usize, y: usize, px: [u8; 4]| {
        if x < w && y < h {
            let fy = h - 1 - y;
            let idx = (fy * w + x) * 4;
            buf[idx..idx + 4].copy_from_slice(&px);
        }
    };

    match format_id {
        1 => {
            ensure!(raw.len() >= w * h, "truncated Alpha8 texture");
            for y in 0..h {
                for x in 0..w {
                    set_px(&mut rgba, x, y, [255, 255, 255, raw[y * w + x]]);
                }
            }
        }
        63 => {
            ensure!(raw.len() >= w * h, "truncated R8 texture");
            for y in 0..h {
                for x in 0..w {
                    let r = raw[y * w + x];
                    set_px(&mut rgba, x, y, [r, r, r, 255]);
                }
            }
        }
        2 => {
            ensure!(raw.len() >= w * h * 2, "truncated ARGB4444 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 2;
                    let p = u16::from_le_bytes([raw[off], raw[off + 1]]);
                    let b = ((p & 0xf) as u8) * 17;
                    let g = (((p >> 4) & 0xf) as u8) * 17;
                    let r = (((p >> 8) & 0xf) as u8) * 17;
                    let a = (((p >> 12) & 0xf) as u8) * 17;
                    set_px(&mut rgba, x, y, [r, g, b, a]);
                }
            }
        }
        13 => {
            ensure!(raw.len() >= w * h * 2, "truncated RGBA4444 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 2;
                    let p = u16::from_le_bytes([raw[off], raw[off + 1]]);
                    let a = ((p & 0xf) as u8) * 17;
                    let b = (((p >> 4) & 0xf) as u8) * 17;
                    let g = (((p >> 8) & 0xf) as u8) * 17;
                    let r = (((p >> 12) & 0xf) as u8) * 17;
                    set_px(&mut rgba, x, y, [r, g, b, a]);
                }
            }
        }
        7 => {
            ensure!(raw.len() >= w * h * 2, "truncated RGB565 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 2;
                    let rgb = expand_565(u16::from_le_bytes([raw[off], raw[off + 1]]));
                    set_px(&mut rgba, x, y, [rgb[0], rgb[1], rgb[2], 255]);
                }
            }
        }
        9 => {
            ensure!(raw.len() >= w * h * 2, "truncated R16 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 2;
                    let v = raw[off + 1];
                    set_px(&mut rgba, x, y, [v, v, v, 255]);
                }
            }
        }
        62 => {
            ensure!(raw.len() >= w * h * 2, "truncated RG16 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 2;
                    set_px(&mut rgba, x, y, [raw[off], raw[off + 1], 0, 255]);
                }
            }
        }
        3 => {
            ensure!(raw.len() >= w * h * 3, "truncated RGB24 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 3;
                    set_px(&mut rgba, x, y, [raw[off], raw[off + 1], raw[off + 2], 255]);
                }
            }
        }
        4 => {
            ensure!(raw.len() >= w * h * 4, "truncated RGBA32 texture");
            for y in 0..h {
                let src_row = &raw[y * w * 4..(y + 1) * w * 4];
                let dst_y = h - 1 - y;
                rgba[dst_y * w * 4..(dst_y + 1) * w * 4].copy_from_slice(src_row);
            }
        }
        5 => {
            ensure!(raw.len() >= w * h * 4, "truncated ARGB32 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 4;
                    set_px(
                        &mut rgba,
                        x,
                        y,
                        [raw[off + 1], raw[off + 2], raw[off + 3], raw[off]],
                    );
                }
            }
        }
        14 => {
            ensure!(raw.len() >= w * h * 4, "truncated BGRA32 texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 4;
                    set_px(
                        &mut rgba,
                        x,
                        y,
                        [raw[off + 2], raw[off + 1], raw[off], raw[off + 3]],
                    );
                }
            }
        }
        15 => {
            ensure!(raw.len() >= w * h * 2, "truncated RHalf texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 2;
                    let v = f32_to_u8(f16_to_f32(u16::from_le_bytes([raw[off], raw[off + 1]])));
                    set_px(&mut rgba, x, y, [v, v, v, 255]);
                }
            }
        }
        16 => {
            ensure!(raw.len() >= w * h * 4, "truncated RGHalf texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 4;
                    let r = f32_to_u8(f16_to_f32(u16::from_le_bytes([raw[off], raw[off + 1]])));
                    let g = f32_to_u8(f16_to_f32(u16::from_le_bytes([raw[off + 2], raw[off + 3]])));
                    set_px(&mut rgba, x, y, [r, g, 0, 255]);
                }
            }
        }
        17 => {
            ensure!(raw.len() >= w * h * 8, "truncated RGBAHalf texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 8;
                    let r = f32_to_u8(f16_to_f32(u16::from_le_bytes([raw[off], raw[off + 1]])));
                    let g = f32_to_u8(f16_to_f32(u16::from_le_bytes([raw[off + 2], raw[off + 3]])));
                    let b = f32_to_u8(f16_to_f32(u16::from_le_bytes([raw[off + 4], raw[off + 5]])));
                    let a = f32_to_u8(f16_to_f32(u16::from_le_bytes([raw[off + 6], raw[off + 7]])));
                    set_px(&mut rgba, x, y, [r, g, b, a]);
                }
            }
        }
        18 => {
            ensure!(raw.len() >= w * h * 4, "truncated RFloat texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 4;
                    let v = f32_to_u8(f32::from_le_bytes(raw[off..off + 4].try_into().unwrap()));
                    set_px(&mut rgba, x, y, [v, v, v, 255]);
                }
            }
        }
        19 => {
            ensure!(raw.len() >= w * h * 8, "truncated RGFloat texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 8;
                    let r = f32_to_u8(f32::from_le_bytes(raw[off..off + 4].try_into().unwrap()));
                    let g = f32_to_u8(f32::from_le_bytes(
                        raw[off + 4..off + 8].try_into().unwrap(),
                    ));
                    set_px(&mut rgba, x, y, [r, g, 0, 255]);
                }
            }
        }
        20 => {
            ensure!(raw.len() >= w * h * 16, "truncated RGBAFloat texture");
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 16;
                    let r = f32_to_u8(f32::from_le_bytes(raw[off..off + 4].try_into().unwrap()));
                    let g = f32_to_u8(f32::from_le_bytes(
                        raw[off + 4..off + 8].try_into().unwrap(),
                    ));
                    let b = f32_to_u8(f32::from_le_bytes(
                        raw[off + 8..off + 12].try_into().unwrap(),
                    ));
                    let a = f32_to_u8(f32::from_le_bytes(
                        raw[off + 12..off + 16].try_into().unwrap(),
                    ));
                    set_px(&mut rgba, x, y, [r, g, b, a]);
                }
            }
        }
        22 => {
            // RGB9e5Float (shared 5-bit exponent HDR lightmap format, 4 bytes/pixel)
            ensure!(raw.len() >= w * h * 4, "truncated RGB9e5Float texture");
            let hdr_to_u8 = |v: f32| -> u8 {
                if !v.is_finite() || v <= 0.0 {
                    0
                } else {
                    let mapped = (v / (1.0 + v)).powf(1.0 / 2.2);
                    (mapped.clamp(0.0, 1.0) * 255.0).round() as u8
                }
            };
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 4;
                    let packed = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
                    let exp = ((packed >> 27) & 0x1f) as i32 - 24;
                    let scale = 2.0f32.powi(exp);
                    let r = hdr_to_u8(((packed & 0x1ff) as f32) * scale);
                    let g = hdr_to_u8((((packed >> 9) & 0x1ff) as f32) * scale);
                    let b = hdr_to_u8((((packed >> 18) & 0x1ff) as f32) * scale);
                    set_px(&mut rgba, x, y, [r, g, b, 255]);
                }
            }
        }
        other => bail!(
            "unsupported Texture2D format {} ({other})",
            texture_format_name(other)
        ),
    }

    Ok(rgba)
}

pub fn encode_rgba8_png(width: u32, height: u32, rgba8: &[u8]) -> Result<Vec<u8>> {
    let row_bytes = (width as usize)
        .checked_mul(4)
        .context("PNG row stride overflow")?;
    ensure!(
        rgba8.len() == row_bytes * (height as usize),
        "RGBA8 buffer size mismatch for PNG encoding"
    );

    let mut out = Vec::with_capacity(rgba8.len() / 2 + 128);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    write_png_chunk(&mut out, b"IHDR", &ihdr)?;

    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
    for row in rgba8.chunks_exact(row_bytes) {
        zlib.write_all(&[0])?;
        zlib.write_all(row)?;
    }
    let compressed = zlib.finish()?;
    write_png_chunk(&mut out, b"IDAT", &compressed)?;
    write_png_chunk(&mut out, b"IEND", &[])?;
    Ok(out)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Pure-Rust bounded PNG decoder supporting 8-bit non-interlaced Gray/RGB/Indexed/GrayAlpha/RGBA.
pub(crate) fn decode_rgba8_png(png: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    use flate2::read::ZlibDecoder;
    use std::io::Read as _;

    ensure!(
        png.len() >= 33 && &png[..8] == b"\x89PNG\r\n\x1a\n",
        "invalid PNG signature"
    );
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut plte: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();
    const MAX_IDAT_BYTES: usize = 64 * 1024 * 1024;

    while pos.checked_add(12).is_some_and(|e| e <= png.len()) {
        let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
        let kind = &png[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .filter(|&e| e + 4 <= png.len())
            .context("truncated PNG chunk")?;
        let data = &png[data_start..data_end];
        match kind {
            b"IHDR" => {
                ensure!(data.len() == 13, "invalid PNG IHDR length");
                width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                bit_depth = data[8];
                color_type = data[9];
                interlace = data[12];
            }
            b"PLTE" => {
                for rgb in data.chunks_exact(3).take(256) {
                    plte.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns = data.iter().take(256).copied().collect();
            }
            b"IDAT" => {
                ensure!(
                    idat.len().saturating_add(data.len()) <= MAX_IDAT_BYTES,
                    "PNG IDAT exceeds 64 MiB limit"
                );
                idat.extend_from_slice(data);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    ensure!(
        width > 0 && height > 0 && width <= 8192 && height <= 8192,
        "PNG dimensions {width}x{height} out of bounds"
    );
    ensure!(bit_depth == 8, "unsupported PNG bit depth {bit_depth}");
    ensure!(interlace == 0, "interlaced PNG is unsupported");
    let bpp: usize = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        other => bail!("unsupported PNG color type {other}"),
    };
    let stride = (width as usize)
        .checked_mul(bpp)
        .context("PNG stride overflow")?;
    let expected = (stride + 1)
        .checked_mul(height as usize)
        .context("PNG size overflow")?;
    ensure!(
        expected <= MAX_IDAT_BYTES,
        "PNG decoded buffer exceeds limit"
    );

    let mut raw = Vec::new();
    ZlibDecoder::new(idat.as_slice())
        .take((expected + 1) as u64)
        .read_to_end(&mut raw)
        .context("inflating PNG IDAT")?;
    ensure!(raw.len() == expected, "PNG scanline length mismatch");

    let mut prev = vec![0u8; stride];
    let mut cur = vec![0u8; stride];
    let mut rgba = Vec::with_capacity((width as usize) * (height as usize) * 4);
    for y in 0..height as usize {
        let row_start = y * (stride + 1);
        let filter = raw[row_start];
        let src = &raw[row_start + 1..row_start + 1 + stride];
        for i in 0..stride {
            let a = if i >= bpp { cur[i - bpp] } else { 0 };
            let b = prev[i];
            let c = if i >= bpp { prev[i - bpp] } else { 0 };
            cur[i] = match filter {
                0 => src[i],
                1 => src[i].wrapping_add(a),
                2 => src[i].wrapping_add(b),
                3 => src[i].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[i].wrapping_add(paeth_predictor(a, b, c)),
                other => bail!("unknown PNG filter {other}"),
            };
        }
        match color_type {
            6 => rgba.extend_from_slice(&cur),
            2 => {
                for px in cur.chunks_exact(3) {
                    rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
                }
            }
            4 => {
                for px in cur.chunks_exact(2) {
                    rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
                }
            }
            0 => {
                for &g in &cur {
                    rgba.extend_from_slice(&[g, g, g, 255]);
                }
            }
            3 => {
                for &idx in &cur {
                    let rgb = plte.get(idx as usize).copied().unwrap_or([0, 0, 0]);
                    let a = trns.get(idx as usize).copied().unwrap_or(255);
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                }
            }
            _ => {}
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    Ok((width, height, rgba))
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).context("PNG chunk too large")?;
    let mut crc = Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
    Ok(())
}

// ---------------------------------------------------------------------------
// Sprite (ClassID 213) Parser & Atlas Cropper
// ---------------------------------------------------------------------------

struct ParsedSprite {
    name: String,
    rect: [f32; 4],
    border: [f32; 4],
    pixels_to_units: f32,
    pivot: [f32; 2],
    render_data_key: Option<([u8; 16], i64)>,
    tex_file_id: i32,
    tex_path_id: i64,
}

#[derive(Debug, Clone)]
struct SpriteAtlasEntry {
    source_asset: String,
    tex_file_id: i32,
    tex_path_id: i64,
    rect: [f32; 4],
    settings_raw: u32,
}

fn r_pptr(b: &[u8], pos: &mut usize, sf_version: u32, be: bool) -> Option<(i32, i64)> {
    let fid = r_i32(b, pos, be)?;
    let pid = if sf_version >= 14 {
        r_i64(b, pos, be)?
    } else {
        i64::from(r_i32(b, pos, be)?)
    };
    Some((fid, pid))
}

fn resolve_pptr_asset(parsed: &ParsedSerializedMediaFile<'_>, file_id: i32) -> String {
    if file_id == 0 {
        parsed.name.to_ascii_lowercase()
    } else {
        parsed
            .externals
            .get((file_id as usize).saturating_sub(1))
            .cloned()
            .unwrap_or_default()
    }
}

fn parse_sprite_atlas(
    payload: &[u8],
    source_asset: &str,
    sf_version: u32,
    unity_version: &str,
    be: bool,
) -> Vec<(([u8; 16], i64), SpriteAtlasEntry)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let Some(_name) = r_aligned_str(payload, &mut pos, be) else {
        return out;
    };
    let Some(packed_cnt) = r_u32(payload, &mut pos, be) else {
        return out;
    };
    if packed_cnt > 100_000 {
        return out;
    }
    for _ in 0..packed_cnt {
        if r_pptr(payload, &mut pos, sf_version, be).is_none() {
            return out;
        }
    }
    let Some(names_cnt) = r_u32(payload, &mut pos, be) else {
        return out;
    };
    if names_cnt > 100_000 {
        return out;
    }
    for _ in 0..names_cnt {
        if r_aligned_str(payload, &mut pos, be).is_none() {
            return out;
        }
    }
    let Some(map_cnt) = r_u32(payload, &mut pos, be) else {
        return out;
    };
    if map_cnt == 0 || map_cnt > 100_000 {
        return out;
    }
    let mm = parse_unity_major_minor(unity_version);
    let has_atlas_rect_offset = mm.0 == 0 || mm >= (2018, 2);
    let has_secondary_textures = mm.0 == 0 || mm >= (2020, 2);

    for _ in 0..map_cnt {
        let Some(guid_slice) = payload.get(pos..pos + 16) else {
            break;
        };
        let mut guid = [0u8; 16];
        guid.copy_from_slice(guid_slice);
        pos += 16;
        let Some(second) = r_i64(payload, &mut pos, be) else {
            break;
        };
        let Some((tex_fid, tex_pid)) = r_pptr(payload, &mut pos, sf_version, be) else {
            break;
        };
        let Some(_alpha_pptr) = r_pptr(payload, &mut pos, sf_version, be) else {
            break;
        };
        let Some(rx) = r_f32(payload, &mut pos, be) else {
            break;
        };
        let Some(ry) = r_f32(payload, &mut pos, be) else {
            break;
        };
        let Some(rw) = r_f32(payload, &mut pos, be) else {
            break;
        };
        let Some(rh) = r_f32(payload, &mut pos, be) else {
            break;
        };
        // textureRectOffset (8B)
        if pos + 8 > payload.len() {
            break;
        }
        pos += 8;
        if has_atlas_rect_offset {
            if pos + 8 > payload.len() {
                break;
            }
            pos += 8;
        }
        // uvTransform (16B) + downscaleMultiplier (4B)
        if pos + 20 > payload.len() {
            break;
        }
        pos += 20;
        let Some(settings_raw) = r_u32(payload, &mut pos, be) else {
            break;
        };
        if has_secondary_textures {
            let Some(sec_cnt) = r_u32(payload, &mut pos, be) else {
                break;
            };
            if sec_cnt > 128 {
                break;
            }
            for _ in 0..sec_cnt {
                if r_pptr(payload, &mut pos, sf_version, be).is_none()
                    || r_aligned_str(payload, &mut pos, be).is_none()
                {
                    return out;
                }
            }
        }
        if rw > 0.0 && rh > 0.0 && rw.is_finite() && rh.is_finite() && tex_pid != 0 {
            out.push((
                (guid, second),
                SpriteAtlasEntry {
                    source_asset: source_asset.to_ascii_lowercase(),
                    tex_file_id: tex_fid,
                    tex_path_id: tex_pid,
                    rect: [rx, ry, rw, rh],
                    settings_raw,
                },
            ));
        }
    }
    out
}

fn transform_rgba8_packing_rotation(
    w: u32,
    h: u32,
    rgba: Vec<u8>,
    settings_raw: u32,
) -> (u32, u32, Vec<u8>) {
    let rot = (settings_raw >> 2) & 0x0f;
    let wu = w as usize;
    let hu = h as usize;
    match rot {
        1 => {
            // FlipHorizontal
            let mut out = vec![0u8; rgba.len()];
            for y in 0..hu {
                for x in 0..wu {
                    let s = (y * wu + x) * 4;
                    let d = (y * wu + (wu - 1 - x)) * 4;
                    out[d..d + 4].copy_from_slice(&rgba[s..s + 4]);
                }
            }
            (w, h, out)
        }
        2 => {
            // FlipVertical
            let mut out = vec![0u8; rgba.len()];
            for y in 0..hu {
                let s = y * wu * 4;
                let d = (hu - 1 - y) * wu * 4;
                out[d..d + wu * 4].copy_from_slice(&rgba[s..s + wu * 4]);
            }
            (w, h, out)
        }
        3 => {
            // Rotate180
            let mut out = vec![0u8; rgba.len()];
            for y in 0..hu {
                for x in 0..wu {
                    let s = (y * wu + x) * 4;
                    let d = ((hu - 1 - y) * wu + (wu - 1 - x)) * 4;
                    out[d..d + 4].copy_from_slice(&rgba[s..s + 4]);
                }
            }
            (w, h, out)
        }
        4 => {
            // Sprite was rotated 90 deg CW when packed -> rotate 90 deg CCW to restore upright
            let new_w = hu;
            let new_h = wu;
            let mut out = vec![0u8; rgba.len()];
            for y in 0..hu {
                for x in 0..wu {
                    let s = (y * wu + x) * 4;
                    let nx = y;
                    let ny = wu - 1 - x;
                    let d = (ny * new_w + nx) * 4;
                    out[d..d + 4].copy_from_slice(&rgba[s..s + 4]);
                }
            }
            (new_w as u32, new_h as u32, out)
        }
        _ => (w, h, rgba),
    }
}

fn parse_sprite(
    payload: &[u8],
    sf_version: u32,
    unity_version: &str,
    be: bool,
) -> Option<ParsedSprite> {
    let mut pos = 0usize;
    let name = r_aligned_str(payload, &mut pos, be)?;
    let rect = [
        r_f32(payload, &mut pos, be)?,
        r_f32(payload, &mut pos, be)?,
        r_f32(payload, &mut pos, be)?,
        r_f32(payload, &mut pos, be)?,
    ];
    if !rect.iter().all(|v| v.is_finite()) || rect[2] <= 0.0 || rect[3] <= 0.0 {
        return None;
    }
    let _offset_x = r_f32(payload, &mut pos, be)?;
    let _offset_y = r_f32(payload, &mut pos, be)?;
    let border = [
        r_f32(payload, &mut pos, be)?,
        r_f32(payload, &mut pos, be)?,
        r_f32(payload, &mut pos, be)?,
        r_f32(payload, &mut pos, be)?,
    ];
    let pixels_to_units = r_f32(payload, &mut pos, be)?;
    let pivot = [r_f32(payload, &mut pos, be)?, r_f32(payload, &mut pos, be)?];
    let _extrude = r_u32(payload, &mut pos, be)?;
    let _is_polygon_pad = r_u32(payload, &mut pos, be)?;

    let mut render_data_key = None;
    let mm = parse_unity_major_minor(unity_version);
    if mm.0 == 0 || mm >= (2017, 1) {
        // m_RenderDataKey: GUID (16B) + i64 (8B) = 24B
        let guid_slice = payload.get(pos..pos + 16)?;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(guid_slice);
        pos += 16;
        let second = r_i64(payload, &mut pos, be)?;
        render_data_key = Some((guid, second));
        let tags_cnt = r_u32(payload, &mut pos, be)? as usize;
        if tags_cnt > 1024 {
            return None;
        }
        for _ in 0..tags_cnt {
            let _tag = r_aligned_str(payload, &mut pos, be)?;
        }
        // m_SpriteAtlas: PPtr
        let _atlas_pptr = r_pptr(payload, &mut pos, sf_version, be)?;
    }

    // SpriteRenderData.texture: PPtr
    let (tex_file_id, tex_path_id) = r_pptr(payload, &mut pos, sf_version, be)?;

    Some(ParsedSprite {
        name,
        rect,
        border,
        pixels_to_units,
        pivot,
        render_data_key,
        tex_file_id,
        tex_path_id,
    })
}

fn crop_rgba8_unity_rect(
    tex: &DecodedTextureCache,
    rx: f32,
    ry: f32,
    rw: f32,
    rh: f32,
) -> Option<(u32, u32, u32, u32, Vec<u8>)> {
    let x = (rx.round().max(0.0) as u32).min(tex.width.saturating_sub(1));
    let y_bottom = ry.round().max(0.0) as u32;
    let w = (rw.round().max(1.0) as u32).min(tex.width.saturating_sub(x));
    let h = (rh.round().max(1.0) as u32).min(tex.height);
    if w == 0 || h == 0 {
        return None;
    }
    // Unity Sprite m_Rect uses bottom-left origin; convert to top-down PNG y coordinate.
    let top_y = tex.height.saturating_sub(y_bottom.saturating_add(h));
    let actual_h = h.min(tex.height.saturating_sub(top_y));
    if actual_h == 0 {
        return None;
    }

    let tw = tex.width as usize;
    let cw = w as usize;
    let ch = actual_h as usize;
    let mut out = Vec::with_capacity(cw * ch * 4);
    for row in 0..ch {
        let src_y = top_y as usize + row;
        let start = (src_y * tw + x as usize) * 4;
        let end = start + cw * 4;
        out.extend_from_slice(&tex.rgba8_top_down[start..end]);
    }
    Some((x, top_y, w, actual_h, out))
}

// ---------------------------------------------------------------------------
// TextAsset (ClassID 49) & Font (ClassID 128) Parsers
// ---------------------------------------------------------------------------

fn parse_text_asset<'a>(payload: &'a [u8], be: bool) -> Option<(String, &'a [u8])> {
    let mut pos = 0usize;
    let name = r_aligned_str(payload, &mut pos, be)?;
    let len = r_u32(payload, &mut pos, be)? as usize;
    let slice = payload.get(pos..pos.checked_add(len)?)?;
    Some((name, slice))
}

fn detect_text_asset_ext(name: &str, bytes: &[u8]) -> (&'static str, bool) {
    let lower = name.to_ascii_lowercase();
    for ext in [
        "json", "xml", "csv", "yaml", "yml", "ini", "txt", "html", "shader", "lua", "js",
    ] {
        if lower.ends_with(&format!(".{ext}")) {
            return (ext, std::str::from_utf8(bytes).is_ok());
        }
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start_matches('\u{feff}').trim();
        if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
            && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
        {
            return ("json", true);
        }
        if trimmed.starts_with('<') && trimmed.ends_with('>') {
            return ("xml", true);
        }
        let mut lines = trimmed.lines();
        if let (Some(l0), Some(l1)) = (lines.next(), lines.next()) {
            let c0 = l0.matches(',').count();
            let c1 = l1.matches(',').count();
            if c0 >= 2 && c0 == c1 {
                return ("csv", true);
            }
        }
        return ("txt", true);
    }
    ("bytes", false)
}

fn parse_font_asset<'a>(payload: &'a [u8], be: bool) -> Option<(String, &'static str, &'a [u8])> {
    let mut pos = 0usize;
    let name = r_aligned_str(payload, &mut pos, be)?;
    if payload.len() < pos + 20 {
        return None;
    }

    // Locate length-prefixed `m_FontData` vector (`u32 len` + valid sfnt/WOFF magic).
    let mut best: Option<(&'static str, usize, usize)> = None;
    let scan_end = payload.len().saturating_sub(12);
    for idx in (pos.max(4))..scan_end {
        let m = &payload[idx..idx + 4];
        let ext = if m == b"\x00\x01\x00\x00" || m == b"true" {
            let num_tables = u16::from_be_bytes([payload[idx + 4], payload[idx + 5]]);
            if !(4..=64).contains(&num_tables) {
                continue;
            }
            "ttf"
        } else if m == b"OTTO" {
            let num_tables = u16::from_be_bytes([payload[idx + 4], payload[idx + 5]]);
            if !(4..=64).contains(&num_tables) {
                continue;
            }
            "otf"
        } else if m == b"ttcf" {
            "ttc"
        } else if m == b"wOFF" {
            "woff"
        } else if m == b"wOF2" {
            "woff2"
        } else {
            continue;
        };

        let mut lpos = idx - 4;
        let decl_len = r_u32(payload, &mut lpos, be).unwrap_or(0) as usize;
        if decl_len >= 1024
            && idx
                .checked_add(decl_len)
                .is_some_and(|end| end <= payload.len())
        {
            match best {
                None => best = Some((ext, idx, decl_len)),
                Some((_, _, prev_len)) if decl_len > prev_len => best = Some((ext, idx, decl_len)),
                _ => {}
            }
        }
    }

    let (ext, start, len) = best?;
    Some((name, ext, &payload[start..start + len]))
}

// ---------------------------------------------------------------------------
// Mesh (ClassID 43) Parser + Wavefront OBJ & Binary glTF 2.0 (.glb) Exporters
// ---------------------------------------------------------------------------

struct MeshSubMesh {
    first_byte: u32,
    index_count: u32,
    topology: u32,
    base_vertex: u32,
}

struct ParsedMeshData {
    name: String,
    positions: Vec<[f32; 3]>,
    normals: Vec<[f32; 3]>,
    uvs: Vec<[f32; 2]>,
    submesh_triangles: Vec<Vec<[u32; 3]>>,
}

fn vertex_format_elem_size(fmt: u8, modern: bool) -> usize {
    if modern {
        match fmt {
            0 | 10 | 11 => 4,       // Float32 / UInt32 / SInt32
            1 | 4 | 5 | 8 | 9 => 2, // Float16 / UNorm16 / SNorm16 / UInt16 / SInt16
            2 | 3 | 6 | 7 => 1,     // UNorm8 / SNorm8 / UInt8 / SInt8
            _ => 4,
        }
    } else {
        match fmt {
            0 => 4, // Float32
            1 => 2, // Float16
            2 => 1, // Color (4x u8)
            _ => 4,
        }
    }
}

fn read_vertex_component(buf: &[u8], off: usize, fmt: u8, modern: bool, be: bool) -> Option<f32> {
    let u16_at = |o: usize| -> Option<u16> {
        let s = buf.get(o..o + 2)?;
        Some(if be {
            u16::from_be_bytes([s[0], s[1]])
        } else {
            u16::from_le_bytes([s[0], s[1]])
        })
    };
    let u32_at = |o: usize| -> Option<u32> {
        let s = buf.get(o..o + 4)?;
        Some(if be {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        })
    };
    if modern {
        match fmt {
            0 => Some(f32::from_bits(u32_at(off)?)),
            1 => Some(f16_to_f32(u16_at(off)?)),
            2 => Some(f32::from(*buf.get(off)?) / 255.0),
            3 => Some((f32::from(*buf.get(off)? as i8) / 127.0).clamp(-1.0, 1.0)),
            4 => Some(f32::from(u16_at(off)?) / 65535.0),
            5 => Some((f32::from(u16_at(off)? as i16) / 32767.0).clamp(-1.0, 1.0)),
            6 => Some(f32::from(*buf.get(off)?)),
            7 => Some(f32::from(*buf.get(off)? as i8)),
            8 => Some(f32::from(u16_at(off)?)),
            9 => Some(f32::from(u16_at(off)? as i16)),
            10 => Some(u32_at(off)? as f32),
            11 => Some((u32_at(off)? as i32) as f32),
            _ => None,
        }
    } else {
        match fmt {
            0 => Some(f32::from_bits(u32_at(off)?)),
            1 => Some(f16_to_f32(u16_at(off)?)),
            2 => Some(f32::from(*buf.get(off)?) / 255.0),
            _ => None,
        }
    }
}

fn find_mesh_stream_info(
    payload: &[u8],
    from: usize,
    sf_version: u32,
    be: bool,
) -> Option<(u64, u32, String)> {
    // Look for a length-prefixed `.resS` path in the tail of the Mesh payload.
    let needle = b".resS";
    let tail = payload.get(from..)?;
    let rel = tail.windows(needle.len()).rposition(|w| w == needle)?;
    let end_str = from + rel + needle.len();
    for str_len in 5..=256usize {
        if end_str < str_len + 4 {
            break;
        }
        let len_pos = end_str - str_len - 4;
        if len_pos < from + 8 {
            break;
        }
        let mut cur = len_pos;
        if r_u32(payload, &mut cur, be) == Some(str_len as u32) {
            let path = String::from_utf8_lossy(&payload[cur..cur + str_len]).into_owned();
            let info_hdr = if sf_version >= 22 { 12usize } else { 8usize };
            if len_pos >= info_hdr {
                let mut ipos = len_pos - info_hdr;
                let offset = if sf_version >= 22 {
                    r_u64(payload, &mut ipos, be)?
                } else {
                    u64::from(r_u32(payload, &mut ipos, be)?)
                };
                let size = r_u32(payload, &mut ipos, be)?;
                return Some((offset, size, path));
            }
        }
    }
    None
}

fn parse_mesh_asset(
    payload: &[u8],
    sf_version: u32,
    unity_version: &str,
    be: bool,
    streams: &BTreeMap<String, Vec<u8>>,
    source: &str,
) -> Option<ParsedMeshData> {
    let mm = parse_unity_major_minor(unity_version);
    let mut pos = 0usize;
    let name = r_aligned_str(payload, &mut pos, be)?;

    // SubMeshes
    let sm_cnt = r_u32(payload, &mut pos, be)? as usize;
    if sm_cnt == 0 || sm_cnt > 1024 {
        return None;
    }
    let sm_stride = if mm.0 == 0 || mm >= (2017, 3) { 48 } else { 44 };
    let mut submeshes = Vec::with_capacity(sm_cnt);
    for _ in 0..sm_cnt {
        if pos + sm_stride > payload.len() {
            return None;
        }
        let mut p = pos;
        let first_byte = r_u32(payload, &mut p, be)?;
        let index_count = r_u32(payload, &mut p, be)?;
        let topology = r_u32(payload, &mut p, be)?;
        let base_vertex = if sm_stride == 48 {
            r_u32(payload, &mut p, be)?
        } else {
            0
        };
        submeshes.push(MeshSubMesh {
            first_byte,
            index_count,
            topology,
            base_vertex,
        });
        pos += sm_stride;
    }

    // BlendShapeData (`m_Shapes`)
    let bs_verts = r_u32(payload, &mut pos, be)? as usize;
    pos = pos.checked_add(bs_verts.checked_mul(40)?)?;
    let bs_shapes = r_u32(payload, &mut pos, be)? as usize;
    pos = pos.checked_add(bs_shapes.checked_mul(12)?)?;
    let bs_chans = r_u32(payload, &mut pos, be)? as usize;
    if bs_chans > 4096 || pos > payload.len() {
        return None;
    }
    for _ in 0..bs_chans {
        let _ch_name = r_aligned_str(payload, &mut pos, be)?;
        pos = pos.checked_add(12)?; // nameHash + frameIndex + frameCount
    }
    let bs_weights = r_u32(payload, &mut pos, be)? as usize;
    pos = pos.checked_add(bs_weights.checked_mul(4)?)?;

    // m_BindPose (64B each), m_BoneNameHashes (4B each), m_RootBoneNameHash (4B)
    let bind_cnt = r_u32(payload, &mut pos, be)? as usize;
    pos = pos.checked_add(bind_cnt.checked_mul(64)?)?;
    let bone_cnt = r_u32(payload, &mut pos, be)? as usize;
    pos = pos.checked_add(bone_cnt.checked_mul(4)?)?;
    pos = pos.checked_add(4)?; // m_RootBoneNameHash

    // Unity 2019.1+: m_BonesAABB (24B each) + m_VariableBoneCountWeights (4B each)
    if mm.0 == 0 || mm >= (2019, 1) {
        let aabb_cnt = r_u32(payload, &mut pos, be)? as usize;
        pos = pos.checked_add(aabb_cnt.checked_mul(24)?)?;
        let var_cnt = r_u32(payload, &mut pos, be)? as usize;
        pos = pos.checked_add(var_cnt.checked_mul(4)?)?;
    }

    // 4 flag bytes: m_MeshCompression, m_IsReadable, m_KeepVertices, m_KeepIndices
    let mesh_compression = *payload.get(pos)?;
    if mesh_compression != 0 {
        return None;
    }
    pos = pos.checked_add(4)?;

    let index_format = if mm.0 == 0 || mm >= (2017, 3) {
        r_i32(payload, &mut pos, be)?
    } else {
        0
    };
    if index_format != 0 && index_format != 1 {
        return None;
    }

    // m_IndexBuffer
    let ib_len = r_u32(payload, &mut pos, be)? as usize;
    let ib_slice = payload.get(pos..pos.checked_add(ib_len)?)?;
    pos += (ib_len + 3) & !3;

    // m_Skin on Unity < 2018.2
    if mm.0 != 0 && mm < (2018, 2) {
        let skin_cnt = r_u32(payload, &mut pos, be)? as usize;
        pos = pos.checked_add(skin_cnt.checked_mul(32)?)?;
    }

    // m_VertexData
    if mm.0 != 0 && mm < (2018, 1) {
        let _cur_channels = r_u32(payload, &mut pos, be)?;
    }
    let vertex_count = r_u32(payload, &mut pos, be)? as usize;
    if vertex_count == 0 || vertex_count > 1_000_000 {
        return None;
    }
    let ch_cnt = r_u32(payload, &mut pos, be)? as usize;
    if ch_cnt == 0 || ch_cnt > 32 || pos + ch_cnt * 4 > payload.len() {
        return None;
    }
    let mut channels = Vec::with_capacity(ch_cnt);
    for _ in 0..ch_cnt {
        channels.push((
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ));
        pos += 4;
    }
    let data_len = r_u32(payload, &mut pos, be)? as usize;
    let vertex_bytes: &[u8] = if data_len > 0 {
        payload.get(pos..pos.checked_add(data_len)?)?
    } else {
        let (soff, ssz, spath) = find_mesh_stream_info(payload, pos, sf_version, be)?;
        let buf = find_stream(streams, source, &spath)?;
        let start = usize::try_from(soff).ok()?;
        let end = start.checked_add(ssz as usize)?;
        buf.get(start..end)?
    };

    let modern_fmt = mm.0 == 0 || mm >= (2019, 1);
    // Compute stream strides and stream base offsets inside `vertex_bytes`.
    let mut stream_strides = [0usize; 4];
    for &(stream, offset, fmt, raw_dim) in &channels {
        let dim = usize::from(raw_dim & 0x0f);
        if dim == 0 || usize::from(stream) >= 4 {
            continue;
        }
        let end = usize::from(offset) + dim * vertex_format_elem_size(fmt, modern_fmt);
        let s = usize::from(stream);
        if end > stream_strides[s] {
            stream_strides[s] = end;
        }
    }
    let mut stream_offsets = [0usize; 4];
    let mut running = 0usize;
    for s in 0..4 {
        stream_offsets[s] = running;
        if stream_strides[s] > 0 {
            running = (running + vertex_count * stream_strides[s] + 15) & !15;
        }
    }

    // Channel 0 = POSITION (3), Channel 1 = NORMAL (3), Channel 4 (2018+) or 3 (<2018) = TEXCOORD0 (2)
    let pos_ch = channels.first().copied()?;
    if (pos_ch.3 & 0x0f) < 3 {
        return None;
    }
    let norm_ch = channels.get(1).copied().filter(|c| (c.3 & 0x0f) >= 3);
    let uv_ch_idx = if mm.0 == 0 || mm >= (2018, 1) { 4 } else { 3 };
    let uv_ch = channels
        .get(uv_ch_idx)
        .copied()
        .filter(|c| (c.3 & 0x0f) >= 2);

    let read_vec = |ch: (u8, u8, u8, u8), vi: usize, count: usize| -> Option<Vec<f32>> {
        let s = usize::from(ch.0);
        if s >= 4 || stream_strides[s] == 0 {
            return None;
        }
        let esz = vertex_format_elem_size(ch.2, modern_fmt);
        let base = stream_offsets[s] + vi * stream_strides[s] + usize::from(ch.1);
        let mut out = Vec::with_capacity(count);
        for k in 0..count {
            out.push(read_vertex_component(
                vertex_bytes,
                base + k * esz,
                ch.2,
                modern_fmt,
                be,
            )?);
        }
        Some(out)
    };

    let mut positions = Vec::with_capacity(vertex_count);
    for vi in 0..vertex_count {
        let v = read_vec(pos_ch, vi, 3)?;
        if !v.iter().all(|x| x.is_finite()) {
            return None;
        }
        positions.push([v[0], v[1], v[2]]);
    }

    let mut normals = Vec::new();
    if let Some(nch) = norm_ch {
        normals.reserve(vertex_count);
        for vi in 0..vertex_count {
            if let Some(v) = read_vec(nch, vi, 3)
                && v.iter().all(|x| x.is_finite())
            {
                normals.push([v[0], v[1], v[2]]);
            } else {
                normals.clear();
                break;
            }
        }
    }

    let mut uvs = Vec::new();
    if let Some(uch) = uv_ch {
        uvs.reserve(vertex_count);
        for vi in 0..vertex_count {
            if let Some(v) = read_vec(uch, vi, 2)
                && v.iter().all(|x| x.is_finite())
            {
                uvs.push([v[0], v[1]]);
            } else {
                uvs.clear();
                break;
            }
        }
    }

    // Parse triangles per SubMesh
    let idx_stride = if index_format == 0 { 2usize } else { 4usize };
    let mut submesh_triangles = Vec::with_capacity(submeshes.len());
    for sm in &submeshes {
        let start = sm.first_byte as usize;
        let count = sm.index_count as usize;
        let end = start.checked_add(count.checked_mul(idx_stride)?)?;
        let Some(slice) = ib_slice.get(start..end) else {
            continue;
        };
        let mut raw_indices = Vec::with_capacity(count);
        for i in 0..count {
            let idx = if index_format == 0 {
                let s = &slice[i * 2..i * 2 + 2];
                u32::from(if be {
                    u16::from_be_bytes([s[0], s[1]])
                } else {
                    u16::from_le_bytes([s[0], s[1]])
                })
            } else {
                let s = &slice[i * 4..i * 4 + 4];
                if be {
                    u32::from_be_bytes([s[0], s[1], s[2], s[3]])
                } else {
                    u32::from_le_bytes([s[0], s[1], s[2], s[3]])
                }
            };
            let vidx = idx.saturating_add(sm.base_vertex);
            if (vidx as usize) < vertex_count {
                raw_indices.push(vidx);
            }
        }

        let mut tris = Vec::new();
        match sm.topology {
            0 => {
                // Triangles
                for tri in raw_indices.chunks_exact(3) {
                    tris.push([tri[0], tri[1], tri[2]]);
                }
            }
            2 => {
                // Quads -> 2 triangles
                for q in raw_indices.chunks_exact(4) {
                    tris.push([q[0], q[1], q[2]]);
                    tris.push([q[0], q[2], q[3]]);
                }
            }
            3 => {
                // TriangleStrip
                for i in 0..raw_indices.len().saturating_sub(2) {
                    let (a, b, c) = (raw_indices[i], raw_indices[i + 1], raw_indices[i + 2]);
                    if a == b || b == c || a == c {
                        continue;
                    }
                    if i % 2 == 0 {
                        tris.push([a, b, c]);
                    } else {
                        tris.push([a, c, b]);
                    }
                }
            }
            _ => {}
        }
        if !tris.is_empty() {
            submesh_triangles.push(tris);
        }
    }

    if submesh_triangles.is_empty() {
        return None;
    }

    Some(ParsedMeshData {
        name,
        positions,
        normals,
        uvs,
        submesh_triangles,
    })
}

fn export_mesh_obj(mesh: &ParsedMeshData) -> String {
    let mut obj = String::new();
    let _ = writeln!(obj, "# Exported by Cuts Anything");
    let _ = writeln!(obj, "o {}", sanitize_filename(&mesh.name, "mesh"));
    for p in &mesh.positions {
        // Flip X from Unity left-handed to standard right-handed OBJ coordinates.
        let _ = writeln!(obj, "v {} {} {}", -p[0], p[1], p[2]);
    }
    let has_uv = mesh.uvs.len() == mesh.positions.len();
    if has_uv {
        for uv in &mesh.uvs {
            let _ = writeln!(obj, "vt {} {}", uv[0], uv[1]);
        }
    }
    let has_norm = mesh.normals.len() == mesh.positions.len();
    if has_norm {
        for n in &mesh.normals {
            let _ = writeln!(obj, "vn {} {} {}", -n[0], n[1], n[2]);
        }
    }
    for (si, tris) in mesh.submesh_triangles.iter().enumerate() {
        let _ = writeln!(obj, "g submesh_{si}");
        for &[a, b, c] in tris {
            // Reverse winding when mirroring X so front-faces stay outward.
            let (i0, i1, i2) = (a + 1, c + 1, b + 1);
            match (has_uv, has_norm) {
                (true, true) => {
                    let _ = writeln!(obj, "f {i0}/{i0}/{i0} {i1}/{i1}/{i1} {i2}/{i2}/{i2}");
                }
                (true, false) => {
                    let _ = writeln!(obj, "f {i0}/{i0} {i1}/{i1} {i2}/{i2}");
                }
                (false, true) => {
                    let _ = writeln!(obj, "f {i0}//{i0} {i1}//{i1} {i2}//{i2}");
                }
                (false, false) => {
                    let _ = writeln!(obj, "f {i0} {i1} {i2}");
                }
            }
        }
    }
    obj
}

#[derive(Debug, Clone)]
struct ParsedMaterial {
    name: String,
    base_color: [f32; 4],
    tex_pptr: Option<(i32, i64)>,
}

struct BoundGlbMaterial {
    name: String,
    base_color: [f32; 4],
    png_bytes: Option<Vec<u8>>,
}

fn find_aligned_prop_offset(payload: &[u8], prop: &[u8], be: bool) -> Option<usize> {
    let plen = prop.len();
    let aligned = (plen + 3) & !3;
    let mut start = 4usize;
    while start + plen <= payload.len() {
        let rel = payload[start..].windows(plen).position(|w| w == prop)?;
        let hit = start + rel;
        let mut lpos = hit - 4;
        if r_u32(payload, &mut lpos, be) == Some(plen as u32) && hit + aligned <= payload.len() {
            return Some(hit + aligned);
        }
        start = hit + 1;
    }
    None
}

fn parse_material(payload: &[u8], sf_version: u32, be: bool) -> Option<ParsedMaterial> {
    let mut pos = 0usize;
    let name = r_aligned_str(payload, &mut pos, be)?;
    let mut tex_pptr = None;
    for key in [
        b"_BaseMap".as_slice(),
        b"_MainTex".as_slice(),
        b"_AlbedoMap".as_slice(),
        b"_DiffuseMap".as_slice(),
    ] {
        if let Some(after) = find_aligned_prop_offset(payload, key, be) {
            let mut cur = after;
            if let Some((fid, pid)) = r_pptr(payload, &mut cur, sf_version, be)
                && pid != 0
                && (0..=4096).contains(&fid)
            {
                tex_pptr = Some((fid, pid));
                break;
            }
        }
    }
    let mut base_color = [1.0f32, 1.0, 1.0, 1.0];
    for key in [b"_BaseColor".as_slice(), b"_Color".as_slice()] {
        if let Some(after) = find_aligned_prop_offset(payload, key, be) {
            let mut cur = after;
            if let (Some(r), Some(g), Some(b), Some(a)) = (
                r_f32(payload, &mut cur, be),
                r_f32(payload, &mut cur, be),
                r_f32(payload, &mut cur, be),
                r_f32(payload, &mut cur, be),
            ) && [r, g, b, a]
                .iter()
                .all(|v| v.is_finite() && *v >= 0.0 && *v <= 4.0)
            {
                base_color = [
                    r.clamp(0.0, 1.0),
                    g.clamp(0.0, 1.0),
                    b.clamp(0.0, 1.0),
                    a.clamp(0.0, 1.0),
                ];
                break;
            }
        }
    }
    Some(ParsedMaterial {
        name,
        base_color,
        tex_pptr,
    })
}

fn parse_game_object_name(payload: &[u8], sf_version: u32, be: bool) -> Option<String> {
    let mut off = 0usize;
    let count = r_i32(payload, &mut off, be)?;
    if !(0..=1024).contains(&count) {
        return None;
    }
    for _ in 0..count {
        let _ = r_pptr(payload, &mut off, sf_version, be)?;
    }
    let _layer = r_u32(payload, &mut off, be)?;
    r_aligned_str(payload, &mut off, be)
}

#[derive(Debug, Clone)]
struct ParsedRectLayout {
    game_object: (i32, i64),
    father: (i32, i64),
    anchor_min: [f32; 2],
    anchor_max: [f32; 2],
    anchored_position: [f32; 2],
    size_delta: [f32; 2],
    pivot: [f32; 2],
}

fn parse_rect_transform_layout(
    payload: &[u8],
    sf_version: u32,
    unity_version: &str,
    be: bool,
) -> Option<ParsedRectLayout> {
    let mut off = 0usize;
    let game_object = r_pptr(payload, &mut off, sf_version, be)?;
    // localRotation (16B) + localPosition (12B) + localScale (12B) = 40B
    off = off.checked_add(40)?;
    let mm = parse_unity_major_minor(unity_version);
    if mm.0 > 0 && mm < (5, 0) {
        off = off.checked_add(4)?;
    }
    let ccount = r_i32(payload, &mut off, be)?;
    if !(0..=8192).contains(&ccount) {
        return None;
    }
    for _ in 0..ccount {
        let _ = r_pptr(payload, &mut off, sf_version, be)?;
    }
    let father = r_pptr(payload, &mut off, sf_version, be)?;
    let anchor_min = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
    let anchor_max = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
    let anchored_position = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
    let size_delta = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
    let pivot = [r_f32(payload, &mut off, be)?, r_f32(payload, &mut off, be)?];
    let all_finite = anchor_min
        .into_iter()
        .chain(anchor_max)
        .chain(anchored_position)
        .chain(size_delta)
        .chain(pivot)
        .all(f32::is_finite);
    if !all_finite {
        return None;
    }
    Some(ParsedRectLayout {
        game_object,
        father,
        anchor_min,
        anchor_max,
        anchored_position,
        size_delta,
        pivot,
    })
}

fn find_all_known_sprite_pptrs(
    payload: &[u8],
    start_off: usize,
    parsed: &ParsedSerializedMediaFile<'_>,
    sprite_meta: &HashMap<(String, i64), (String, [f32; 4])>,
    max_hits: usize,
) -> Vec<(String, [f32; 4])> {
    let max_fid = parsed.externals.len() as i32;
    let pptr_sz = if parsed.version >= 14 {
        12usize
    } else {
        8usize
    };
    let mut hits = Vec::new();
    let mut seen = HashSet::new();
    let mut off = (start_off + 3) & !3;
    while off + pptr_sz <= payload.len() && hits.len() < max_hits {
        let mut p = off;
        if let Some((fid, pid)) = r_pptr(payload, &mut p, parsed.version, parsed.big_endian)
            && fid >= 0
            && fid <= max_fid
            && pid != 0
        {
            let key = (resolve_pptr_asset(parsed, fid), pid);
            if let Some(hit) = sprite_meta.get(&key)
                && seen.insert(hit.0.clone())
            {
                hits.push(hit.clone());
            }
        }
        off += 4;
    }
    hits
}

fn tt_subtree_end(nodes: &[crate::unity_scene::TypeTreeField], idx: usize) -> usize {
    let d = nodes[idx].depth;
    let mut j = idx + 1;
    while j < nodes.len() && nodes[j].depth > d {
        j += 1;
    }
    j
}

#[allow(clippy::too_many_arguments)]
fn tt_walk_particle_node(
    nodes: &[crate::unity_scene::TypeTreeField],
    idx: usize,
    payload: &[u8],
    pos: &mut usize,
    be: bool,
    path: &str,
    out: &mut ExtractedParticleSystem,
) -> bool {
    let node = &nodes[idx];
    let end = tt_subtree_end(nodes, idx);
    let align_after = (node.meta_flag & 0x4000) != 0;
    let t = node.type_name.as_str();
    let name = node.name.as_str();
    let full_path = if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    };

    let ok = if idx + 1 == end {
        match t {
            "bool" => {
                let Some(&b) = payload.get(*pos) else {
                    return false;
                };
                *pos += 1;
                if full_path.ends_with(".looping") {
                    out.looping = b != 0;
                } else if full_path.ends_with(".prewarm") {
                    out.prewarm = b != 0;
                }
                true
            }
            "SInt8" | "UInt8" | "char" => {
                if *pos + 1 > payload.len() {
                    return false;
                }
                *pos += 1;
                true
            }
            "short" | "SInt16" | "UInt16" | "unsigned short" => {
                if *pos + 2 > payload.len() {
                    return false;
                }
                *pos += 2;
                true
            }
            "int" | "SInt32" | "UInt32" | "unsigned int" => {
                let Some(v) = r_i32(payload, pos, be) else {
                    return false;
                };
                if full_path.ends_with("InitialModule.maxNumParticles") {
                    out.max_particles = v;
                } else if full_path.ends_with("UVModule.tilesX") {
                    let cur = out.texture_sheet_tiles.unwrap_or([1, 1]);
                    out.texture_sheet_tiles = Some([v, cur[1]]);
                } else if full_path.ends_with("UVModule.tilesY") {
                    let cur = out.texture_sheet_tiles.unwrap_or([1, 1]);
                    out.texture_sheet_tiles = Some([cur[0], v]);
                }
                true
            }
            "float" => {
                let Some(v) = r_f32(payload, pos, be) else {
                    return false;
                };
                if full_path.ends_with(".lengthInSec") {
                    out.length_in_sec = v;
                } else if full_path.ends_with("InitialModule.startLifetime.scalar") {
                    out.start_lifetime = v;
                } else if full_path.ends_with("InitialModule.startSpeed.scalar") {
                    out.start_speed = v;
                } else if full_path.ends_with("InitialModule.startSize.scalar") {
                    out.start_size = v;
                } else if full_path.ends_with("InitialModule.startColor.maxColor.r") {
                    out.start_color_rgba[0] = v;
                } else if full_path.ends_with("InitialModule.startColor.maxColor.g") {
                    out.start_color_rgba[1] = v;
                } else if full_path.ends_with("InitialModule.startColor.maxColor.b") {
                    out.start_color_rgba[2] = v;
                } else if full_path.ends_with("InitialModule.startColor.maxColor.a") {
                    out.start_color_rgba[3] = v;
                }
                true
            }
            "SInt64" | "UInt64" | "unsigned long long" | "double" => {
                if *pos + 8 > payload.len() {
                    return false;
                }
                *pos += 8;
                true
            }
            _ => {
                if node.byte_size > 0 {
                    let need = node.byte_size as usize;
                    if *pos + need > payload.len() {
                        return false;
                    }
                    *pos += need;
                    true
                } else {
                    true
                }
            }
        }
    } else if t == "Array" || t == "TypelessData" {
        let mut child = idx + 1;
        let size_end = tt_subtree_end(nodes, child);
        let Some(cnt) = r_i32(payload, pos, be) else {
            return false;
        };
        if !(0..=1_000_000).contains(&cnt) {
            return false;
        }
        let cnt = cnt as usize;
        child = size_end;
        if child >= end {
            return false;
        }
        let elem = &nodes[child];
        if elem.byte_size > 0 && tt_subtree_end(nodes, child) == child + 1 {
            let skip = match cnt.checked_mul(elem.byte_size as usize) {
                Some(s) => s,
                None => return false,
            };
            if *pos + skip > payload.len() {
                return false;
            }
            *pos += skip;
        } else {
            for _ in 0..cnt {
                if !tt_walk_particle_node(nodes, child, payload, pos, be, &full_path, out) {
                    return false;
                }
            }
        }
        true
    } else {
        let mut child = idx + 1;
        while child < end {
            if !tt_walk_particle_node(nodes, child, payload, pos, be, &full_path, out) {
                return false;
            }
            child = tt_subtree_end(nodes, child);
        }
        true
    };
    if align_after {
        *pos = (*pos + 3) & !3;
    }
    ok
}

fn parse_particle_system_object(
    source_asset: &str,
    path_id: i64,
    payload: &[u8],
    tt: &[crate::unity_scene::TypeTreeField],
    sf_version: u32,
    be: bool,
) -> Option<ExtractedParticleSystem> {
    let mut out = ExtractedParticleSystem {
        source_asset: source_asset.to_owned(),
        path_id,
        game_object_name: format!("ps_{path_id}"),
        length_in_sec: 5.0,
        looping: true,
        prewarm: false,
        max_particles: 1000,
        start_lifetime: 5.0,
        start_speed: 5.0,
        start_size: 1.0,
        start_color_rgba: [1.0, 1.0, 1.0, 1.0],
        texture_sheet_tiles: None,
        renderer_material: None,
        renderer_sprite: None,
    };
    if !tt.is_empty() {
        let mut pos = 0usize;
        let _ = tt_walk_particle_node(tt, 0, payload, &mut pos, be, "", &mut out);
        return Some(out);
    }
    // Binary fallback (stripped TypeTree): m_GameObject PPtr, lengthInSec (f32), simulationSpeed (f32), ...
    let mut pos = 0usize;
    let _go = r_pptr(payload, &mut pos, sf_version, be)?;
    if let Some(len_s) = r_f32(payload, &mut pos, be)
        && len_s.is_finite()
        && (0.0..=3600.0).contains(&len_s)
    {
        out.length_in_sec = len_s;
    }
    Some(out)
}

fn find_known_sprite_pptr(
    payload: &[u8],
    start_off: usize,
    parsed: &ParsedSerializedMediaFile<'_>,
    sprite_meta: &HashMap<(String, i64), (String, [f32; 4])>,
) -> Option<(String, [f32; 4])> {
    let max_fid = parsed.externals.len() as i32;
    let step = 4usize;
    let pptr_sz = if parsed.version >= 14 {
        12usize
    } else {
        8usize
    };
    let mut off = (start_off + 3) & !3;
    while off + pptr_sz <= payload.len() {
        let mut p = off;
        if let Some((fid, pid)) = r_pptr(payload, &mut p, parsed.version, parsed.big_endian)
            && fid >= 0
            && fid <= max_fid
            && pid != 0
        {
            let key = (resolve_pptr_asset(parsed, fid), pid);
            if let Some(hit) = sprite_meta.get(&key) {
                return Some(hit.clone());
            }
        }
        off += step;
    }
    None
}

fn parse_mesh_filter(
    payload: &[u8],
    sf_version: u32,
    be: bool,
) -> Option<((i32, i64), (i32, i64))> {
    let mut pos = 0usize;
    let go = r_pptr(payload, &mut pos, sf_version, be)?;
    let mesh = r_pptr(payload, &mut pos, sf_version, be)?;
    if go.1 == 0 || mesh.1 == 0 {
        return None;
    }
    Some((go, mesh))
}

fn parse_mesh_renderer(
    payload: &[u8],
    sf_version: u32,
    be: bool,
) -> Option<((i32, i64), Vec<(i32, i64)>)> {
    let mut pos = 0usize;
    let go = r_pptr(payload, &mut pos, sf_version, be)?;
    if go.1 == 0 {
        return None;
    }
    // Locate `m_Materials` right after the pair of `m_LightmapTilingOffset` +
    // `m_LightmapTilingOffsetDynamic` Vector4s (almost always `[1.0, 1.0, 0.0, 0.0]`
    // preceded by `0xFFFF_FFFF` or lightmap indices).
    let pptr_size = if sf_version >= 14 { 12usize } else { 8usize };
    let mut mat_vec_off = None;
    let scan_start = pos.saturating_add(12);
    let mut cur = scan_start;
    while cur + 36 <= payload.len() {
        let mut p = cur;
        let v0 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let v1 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let v2 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let v3 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let d0 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let d1 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let d2 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let d3 = r_f32(payload, &mut p, be).unwrap_or(f32::NAN);
        let looks_like_tiling = v0.is_finite()
            && v1.is_finite()
            && v2.is_finite()
            && v3.is_finite()
            && v0 > 0.0
            && v0 <= 64.0
            && v1 > 0.0
            && v1 <= 64.0
            && v2.abs() <= 64.0
            && v3.abs() <= 64.0
            && (d0 - 1.0).abs() < 1e-4
            && (d1 - 1.0).abs() < 1e-4
            && d2.is_finite()
            && d3.is_finite()
            && d2.abs() <= 64.0
            && d3.abs() <= 64.0;
        if looks_like_tiling
            && let Some(cnt) = r_u32(payload, &mut p, be)
            && (1..=64).contains(&cnt)
            && p + (cnt as usize) * pptr_size <= payload.len()
        {
            mat_vec_off = Some(cur + 32);
            break;
        }
        cur += 4;
    }
    let mut mpos = mat_vec_off?;
    let cnt = r_u32(payload, &mut mpos, be)? as usize;
    let mut mats = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let (fid, pid) = r_pptr(payload, &mut mpos, sf_version, be)?;
        if (0..=4096).contains(&fid) && pid != 0 {
            mats.push((fid, pid));
        }
    }
    if mats.is_empty() {
        return None;
    }
    Some((go, mats))
}

fn export_mesh_glb(mesh: &ParsedMeshData, materials: &[BoundGlbMaterial]) -> Result<Vec<u8>> {
    let mut bin = Vec::new();
    let mut buffer_views = Vec::new();
    let mut accessors = Vec::new();

    // 1) POSITION buffer view + accessor (mirror X for right-handed glTF 2.0)
    let pos_off = bin.len();
    let mut min_p = [f32::INFINITY; 3];
    let mut max_p = [f32::NEG_INFINITY; 3];
    for p in &mesh.positions {
        let q = [-p[0], p[1], p[2]];
        for k in 0..3 {
            min_p[k] = min_p[k].min(q[k]);
            max_p[k] = max_p[k].max(q[k]);
            bin.extend_from_slice(&q[k].to_le_bytes());
        }
    }
    let pos_len = bin.len() - pos_off;
    let pos_bv = buffer_views.len();
    buffer_views.push(json!({
        "buffer": 0,
        "byteOffset": pos_off,
        "byteLength": pos_len,
        "target": 34962
    }));
    let pos_acc = accessors.len();
    accessors.push(json!({
        "bufferView": pos_bv,
        "componentType": 5126,
        "count": mesh.positions.len(),
        "type": "VEC3",
        "min": min_p,
        "max": max_p
    }));

    let mut attrs = serde_json::Map::new();
    attrs.insert("POSITION".to_owned(), json!(pos_acc));

    // 2) Optional NORMAL
    if mesh.normals.len() == mesh.positions.len() {
        let n_off = bin.len();
        for n in &mesh.normals {
            for c in [-n[0], n[1], n[2]] {
                bin.extend_from_slice(&c.to_le_bytes());
            }
        }
        let n_len = bin.len() - n_off;
        let n_bv = buffer_views.len();
        buffer_views.push(json!({
            "buffer": 0,
            "byteOffset": n_off,
            "byteLength": n_len,
            "target": 34962
        }));
        let n_acc = accessors.len();
        accessors.push(json!({
            "bufferView": n_bv,
            "componentType": 5126,
            "count": mesh.normals.len(),
            "type": "VEC3"
        }));
        attrs.insert("NORMAL".to_owned(), json!(n_acc));
    }

    // 3) Optional TEXCOORD_0 (flip V for glTF top-left UV origin)
    if mesh.uvs.len() == mesh.positions.len() {
        let uv_off = bin.len();
        for uv in &mesh.uvs {
            bin.extend_from_slice(&uv[0].to_le_bytes());
            bin.extend_from_slice(&(1.0 - uv[1]).to_le_bytes());
        }
        let uv_len = bin.len() - uv_off;
        let uv_bv = buffer_views.len();
        buffer_views.push(json!({
            "buffer": 0,
            "byteOffset": uv_off,
            "byteLength": uv_len,
            "target": 34962
        }));
        let uv_acc = accessors.len();
        accessors.push(json!({
            "bufferView": uv_bv,
            "componentType": 5126,
            "count": mesh.uvs.len(),
            "type": "VEC2"
        }));
        attrs.insert("TEXCOORD_0".to_owned(), json!(uv_acc));
    }

    // 4) Optional PBR materials & embedded PNG textures
    let mut gltf_materials = Vec::new();
    let mut gltf_textures = Vec::new();
    let mut gltf_images = Vec::new();
    for mat in materials {
        let mut pbr = serde_json::Map::new();
        pbr.insert("baseColorFactor".to_owned(), json!(mat.base_color));
        pbr.insert("metallicFactor".to_owned(), json!(0.0));
        pbr.insert("roughnessFactor".to_owned(), json!(0.85));
        if let Some(ref png) = mat.png_bytes {
            while bin.len() % 4 != 0 {
                bin.push(0);
            }
            let img_off = bin.len();
            bin.extend_from_slice(png);
            let img_bv = buffer_views.len();
            buffer_views.push(json!({
                "buffer": 0,
                "byteOffset": img_off,
                "byteLength": png.len()
            }));
            let img_idx = gltf_images.len();
            gltf_images.push(json!({
                "bufferView": img_bv,
                "mimeType": "image/png"
            }));
            let tex_idx = gltf_textures.len();
            gltf_textures.push(json!({
                "sampler": 0,
                "source": img_idx
            }));
            pbr.insert("baseColorTexture".to_owned(), json!({ "index": tex_idx }));
        }
        gltf_materials.push(json!({
            "name": mat.name,
            "pbrMetallicRoughness": pbr,
            "doubleSided": true
        }));
    }

    // 5) Submesh index primitives (UNSIGNED_INT, reversed winding for X mirror)
    let mut primitives = Vec::new();
    for (sub_i, tris) in mesh.submesh_triangles.iter().enumerate() {
        while bin.len() % 4 != 0 {
            bin.push(0);
        }
        let i_off = bin.len();
        for &[a, b, c] in tris {
            bin.extend_from_slice(&a.to_le_bytes());
            bin.extend_from_slice(&c.to_le_bytes());
            bin.extend_from_slice(&b.to_le_bytes());
        }
        let i_len = bin.len() - i_off;
        let i_bv = buffer_views.len();
        buffer_views.push(json!({
            "buffer": 0,
            "byteOffset": i_off,
            "byteLength": i_len,
            "target": 34963
        }));
        let i_acc = accessors.len();
        accessors.push(json!({
            "bufferView": i_bv,
            "componentType": 5125,
            "count": tris.len() * 3,
            "type": "SCALAR"
        }));
        let mut prim = json!({
            "attributes": attrs,
            "indices": i_acc,
            "mode": 4
        });
        if !gltf_materials.is_empty() {
            let mat_idx = sub_i.min(gltf_materials.len() - 1);
            prim["material"] = json!(mat_idx);
        }
        primitives.push(prim);
    }

    while bin.len() % 4 != 0 {
        bin.push(0);
    }

    let mut gltf = json!({
        "asset": { "version": "2.0", "generator": "Cuts Anything" },
        "scene": 0,
        "scenes": [{ "nodes": [0] }],
        "nodes": [{ "name": mesh.name, "mesh": 0 }],
        "meshes": [{ "name": mesh.name, "primitives": primitives }],
        "buffers": [{ "byteLength": bin.len() }],
        "bufferViews": buffer_views,
        "accessors": accessors
    });
    if !gltf_materials.is_empty() {
        gltf["materials"] = json!(gltf_materials);
    }
    if !gltf_textures.is_empty() {
        gltf["samplers"] = json!([{
            "magFilter": 9729,
            "minFilter": 9987,
            "wrapS": 10497,
            "wrapT": 10497
        }]);
        gltf["textures"] = json!(gltf_textures);
        gltf["images"] = json!(gltf_images);
    }

    let mut json_bytes = serde_json::to_vec(&gltf)?;
    while json_bytes.len() % 4 != 0 {
        json_bytes.push(b' ');
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(b"glTF");
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    // JSON chunk
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(b"JSON");
    glb.extend_from_slice(&json_bytes);
    // BIN chunk
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(b"BIN\0");
    glb.extend_from_slice(&bin);
    Ok(glb)
}

// ---------------------------------------------------------------------------
// AudioClip Parser & Native Container / WAV / FSB5-FADPCM Exporter
// ---------------------------------------------------------------------------

struct ParsedAudioClip {
    name: String,
    channels: i32,
    frequency: i32,
    bits_per_sample: i32,
    length_seconds: f32,
    resource_source: String,
    resource_offset: u64,
    resource_size: u64,
    compression_format: i32,
    inline_bytes: Option<Vec<u8>>,
}

fn parse_audioclip(payload: &[u8], be: bool) -> Option<ParsedAudioClip> {
    let mut pos = 0usize;
    let name = r_aligned_str(payload, &mut pos, be)?;
    let _load_type = r_i32(payload, &mut pos, be)?;
    let channels = r_i32(payload, &mut pos, be)?;
    let frequency = r_i32(payload, &mut pos, be)?;
    let bits_per_sample = r_i32(payload, &mut pos, be)?;
    let length_seconds = r_f32(payload, &mut pos, be)?;
    if !(0..=16).contains(&channels) || !(0..=384_000).contains(&frequency) {
        return None;
    }
    pos = pos.checked_add(12)?;
    let resource_source = r_aligned_str(payload, &mut pos, be)?;
    let resource_offset = r_u64(payload, &mut pos, be)?;
    let resource_size = r_u64(payload, &mut pos, be)?;
    let compression_format = r_i32(payload, &mut pos, be).unwrap_or(-1);

    let inline_bytes =
        if resource_source.is_empty() && resource_size == 0 && pos + 4 <= payload.len() {
            let mut ipos = pos;
            if let Some(len) = r_u32(payload, &mut ipos, be)
                && (len as usize) > 0
                && ipos + (len as usize) <= payload.len()
            {
                Some(payload[ipos..ipos + len as usize].to_vec())
            } else {
                None
            }
        } else {
            None
        };

    Some(ParsedAudioClip {
        name,
        channels,
        frequency,
        bits_per_sample,
        length_seconds,
        resource_source,
        resource_offset,
        resource_size,
        compression_format,
        inline_bytes,
    })
}

/// Pure-Rust FMOD FSB5 IMA-ADPCM (mode 7) 4-bit ADPCM decoder -> interleaved PCM16LE bytes.
/// Each block is `36 * channels` bytes (4B predictor/index header per channel + 8 interleaved
/// 4B nibble groups per channel), yielding `65` PCM16LE samples per channel per block.
fn decode_fsb5_ima_adpcm_to_pcm16(src: &[u8], channels: usize) -> Option<Vec<u8>> {
    const INDEX_TAB: [i32; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];
    const STEP_TAB: [i32; 89] = [
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60,
        66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371,
        408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878,
        2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845,
        8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086,
        29794, 32767,
    ];
    let ch = channels.clamp(1, 8);
    let block_size = 36 * ch;
    if src.len() < block_size {
        return None;
    }
    let num_blocks = src.len() / block_size;
    let mut pcm = Vec::with_capacity(num_blocks * 65 * ch * 2);
    let step_nibble = |nib: u8, pred: &mut i32, idx: &mut i32| -> i16 {
        let step = STEP_TAB[(*idx).clamp(0, 88) as usize];
        let mut diff = step >> 3;
        if (nib & 1) != 0 {
            diff += step >> 2;
        }
        if (nib & 2) != 0 {
            diff += step >> 1;
        }
        if (nib & 4) != 0 {
            diff += step;
        }
        if (nib & 8) != 0 {
            *pred -= diff;
        } else {
            *pred += diff;
        }
        *pred = (*pred).clamp(-32768, 32767);
        *idx = (*idx + INDEX_TAB[(nib & 0xf) as usize]).clamp(0, 88);
        *pred as i16
    };

    for b in 0..num_blocks {
        let blk = b * block_size;
        let mut pred = [0i32; 8];
        let mut idx = [0i32; 8];
        for c in 0..ch {
            let h = blk + c * 4;
            pred[c] = i32::from(i16::from_le_bytes([src[h], src[h + 1]]));
            idx[c] = i32::from(src[h + 2]).clamp(0, 88);
            pcm.extend_from_slice(&(pred[c] as i16).to_le_bytes());
        }
        let body = blk + ch * 4;
        for group in 0..8usize {
            let g_off = body + group * (ch * 4);
            let mut group_buf = [[0i16; 8]; 8];
            for c in 0..ch {
                let c_off = g_off + c * 4;
                for bi in 0..4usize {
                    let byte = src[c_off + bi];
                    group_buf[c][bi * 2] = step_nibble(byte & 0x0f, &mut pred[c], &mut idx[c]);
                    group_buf[c][bi * 2 + 1] =
                        step_nibble((byte >> 4) & 0x0f, &mut pred[c], &mut idx[c]);
                }
            }
            for s in 0..8usize {
                for ch_row in group_buf.iter().take(ch) {
                    pcm.extend_from_slice(&ch_row[s].to_le_bytes());
                }
            }
        }
    }
    Some(pcm)
}

fn ogg_crc32(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Pure-Rust OggS page framer with standard CRC-32 (`0x04C11DB7`, MSB-first, no final XOR).
pub(crate) fn build_ogg_page(
    serial: u32,
    seq: u32,
    header_type: u8,
    granule_pos: u64,
    segments: &[&[u8]],
) -> Vec<u8> {
    let mut lacing = Vec::new();
    let mut body_len = 0usize;
    for seg in segments {
        let mut rem = seg.len();
        body_len = body_len.saturating_add(rem);
        while rem >= 255 {
            lacing.push(255u8);
            rem -= 255;
        }
        lacing.push(rem as u8);
    }
    let mut page = Vec::with_capacity(27 + lacing.len() + body_len);
    page.extend_from_slice(b"OggS");
    page.push(0); // version
    page.push(header_type);
    page.extend_from_slice(&granule_pos.to_le_bytes());
    page.extend_from_slice(&serial.to_le_bytes());
    page.extend_from_slice(&seq.to_le_bytes());
    page.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
    page.push(lacing.len().min(255) as u8);
    page.extend_from_slice(&lacing[..lacing.len().min(255)]);
    for seg in segments {
        page.extend_from_slice(seg);
    }
    let crc = ogg_crc32(&page);
    page[22..26].copy_from_slice(&crc.to_le_bytes());
    page
}

fn extract_fsb5_vorbis_setup_crc32(fsb: &[u8]) -> Option<u32> {
    if fsb.len() < 60 || &fsb[..4] != b"FSB5" {
        return None;
    }
    let ver = u32::from_le_bytes(fsb[4..8].try_into().ok()?);
    let num_samples = u32::from_le_bytes(fsb[8..12].try_into().ok()?);
    let shdr_size = u32::from_le_bytes(fsb[12..16].try_into().ok()?) as usize;
    let hdr_len = if ver == 0 { 64usize } else { 60usize };
    let shdr_end = hdr_len.checked_add(shdr_size)?.min(fsb.len());
    let mut p = hdr_len;
    for _ in 0..num_samples.min(64) {
        if p + 8 > shdr_end {
            break;
        }
        let val = u64::from_le_bytes(fsb[p..p + 8].try_into().ok()?);
        p += 8;
        let mut has_meta = (val & 1) != 0;
        while has_meta && p + 4 <= shdr_end {
            let chdr = u32::from_le_bytes(fsb[p..p + 4].try_into().ok()?);
            p += 4;
            has_meta = (chdr & 1) != 0;
            let csz = ((chdr >> 1) & 0x00ff_ffff) as usize;
            let ctype = (chdr >> 25) & 0x7f;
            if p.checked_add(csz).is_none_or(|e| e > shdr_end) {
                break;
            }
            if ctype == 11 && csz >= 4 {
                return Some(u32::from_le_bytes(fsb[p..p + 4].try_into().ok()?));
            }
            p += csz;
        }
    }
    None
}

/// Pure-Rust FMOD FADPCM (mode 16 in FSB5) 4-bit ADPCM decoder -> interleaved PCM16LE bytes.
/// Each 140-byte frame decodes 256 samples per channel (12-byte header + 128-byte nibbles).
pub(crate) fn decode_fadpcm_to_pcm16(src: &[u8], channels: usize) -> Option<Vec<u8>> {
    const COEF_TABLE: [[i32; 2]; 7] = [
        [0, 0],
        [60, 0],
        [122, -60],
        [115, -52],
        [98, -55],
        [0, 0],
        [0, 0],
    ];
    let ch = channels.clamp(1, 8);
    let frame_size = 140 * ch;
    if src.len() < frame_size {
        return None;
    }
    let num_frames = src.len() / frame_size;
    let mut pcm = Vec::with_capacity(num_frames * 256 * ch * 2);

    for f in 0..num_frames {
        let mut ch_samples = vec![[0i16; 256]; ch];
        for c in 0..ch {
            let foff = f * frame_size + c * 140;
            let frame = &src[foff..foff + 140];
            let coefs = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let shifts = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
            let mut hist1 = i32::from(i16::from_le_bytes([frame[8], frame[9]]));
            let mut hist2 = i32::from(i16::from_le_bytes([frame[10], frame[11]]));
            let mut out_idx = 0usize;

            for group in 0..8usize {
                let c_idx = ((coefs >> (group * 4)) & 0x07) as usize;
                let shift = 22u32.saturating_sub((shifts >> (group * 4)) & 0x0f);
                let (c1, c2) = (COEF_TABLE[c_idx.min(6)][0], COEF_TABLE[c_idx.min(6)][1]);
                let nibble_base = 12 + group * 16;
                for word_i in 0..4usize {
                    let w = u32::from_le_bytes([
                        frame[nibble_base + word_i * 4],
                        frame[nibble_base + word_i * 4 + 1],
                        frame[nibble_base + word_i * 4 + 2],
                        frame[nibble_base + word_i * 4 + 3],
                    ]);
                    for nib in 0..8usize {
                        let raw = ((w >> (nib * 4)) & 0x0f) as i32;
                        let signed = if raw >= 8 { raw - 16 } else { raw };
                        let sample = ((signed << shift) + hist1 * c1 + hist2 * c2 + 32) >> 6;
                        let clamped = sample.clamp(-32768, 32767);
                        ch_samples[c][out_idx] = clamped as i16;
                        hist2 = hist1;
                        hist1 = clamped;
                        out_idx += 1;
                    }
                }
            }
        }
        for s in 0..256 {
            for channel_buf in &ch_samples {
                pcm.extend_from_slice(&channel_buf[s].to_le_bytes());
            }
        }
    }
    Some(pcm)
}

pub(crate) fn wrap_pcm_as_wav(
    pcm: &[u8],
    channels: u16,
    sample_rate: u32,
    bits_per_sample: u16,
    ieee_float: bool,
) -> Vec<u8> {
    let block_align = channels.saturating_mul(bits_per_sample / 8).max(1);
    let byte_rate = sample_rate.saturating_mul(u32::from(block_align));
    let data_len = u32::try_from(pcm.len()).unwrap_or(u32::MAX);
    let riff_size = data_len.saturating_add(36);
    let audio_format: u16 = if ieee_float { 3 } else { 1 };

    let mut out = Vec::with_capacity(44 + pcm.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&audio_format.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits_per_sample.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(pcm);
    out
}

fn prepare_audio_export(
    clip: &ParsedAudioClip,
    raw: &[u8],
) -> (&'static str, &'static str, &'static str, Vec<u8>) {
    if raw.len() >= 12 && &raw[4..8] == b"ftyp" {
        return ("m4a", "aac_mp4", "audio/mp4", raw.to_vec());
    }
    if raw.starts_with(b"OggS") {
        return ("ogg", "ogg_vorbis", "audio/ogg", raw.to_vec());
    }
    if raw.len() >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WAVE" {
        return ("wav", "wav", "audio/wav", raw.to_vec());
    }
    if raw.starts_with(b"ID3") || (raw.len() >= 2 && raw[0] == 0xff && (raw[1] & 0xe0) == 0xe0) {
        return ("mp3", "mp3", "audio/mpeg", raw.to_vec());
    }
    if raw.len() >= 60 && &raw[..4] == b"FSB5" {
        let ver = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let shdr_size = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
        let name_size = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
        let data_size = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
        let mode = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let hdr_len = if ver == 0 { 64usize } else { 60usize };
        let data_start = hdr_len.saturating_add(shdr_size).saturating_add(name_size);
        let data_end = data_start.saturating_add(data_size).min(raw.len());
        if data_start < data_end {
            let payload = &raw[data_start..data_end];
            let ch = u16::try_from(clip.channels.clamp(1, 8)).unwrap_or(2);
            let freq = u32::try_from(clip.frequency.clamp(4000, 192_000)).unwrap_or(44_100);
            match mode {
                1 => {
                    return (
                        "wav",
                        "fsb5_pcm8",
                        "audio/wav",
                        wrap_pcm_as_wav(payload, ch, freq, 8, false),
                    );
                }
                2 => {
                    return (
                        "wav",
                        "fsb5_pcm16",
                        "audio/wav",
                        wrap_pcm_as_wav(payload, ch, freq, 16, false),
                    );
                }
                3 => {
                    return (
                        "wav",
                        "fsb5_pcm24",
                        "audio/wav",
                        wrap_pcm_as_wav(payload, ch, freq, 24, false),
                    );
                }
                4 => {
                    return (
                        "wav",
                        "fsb5_pcm32",
                        "audio/wav",
                        wrap_pcm_as_wav(payload, ch, freq, 32, false),
                    );
                }
                5 => {
                    return (
                        "wav",
                        "fsb5_pcmfloat",
                        "audio/wav",
                        wrap_pcm_as_wav(payload, ch, freq, 32, true),
                    );
                }
                7 => {
                    if let Some(pcm16) = decode_fsb5_ima_adpcm_to_pcm16(payload, usize::from(ch)) {
                        return (
                            "wav",
                            "fsb5_ima_adpcm_wav",
                            "audio/wav",
                            wrap_pcm_as_wav(&pcm16, ch, freq, 16, false),
                        );
                    }
                    return (
                        "fsb",
                        "fsb5_ima_adpcm",
                        "application/octet-stream",
                        raw.to_vec(),
                    );
                }
                11 => return ("mp3", "fsb5_mp3", "audio/mpeg", payload.to_vec()),
                16 => {
                    if let Some(pcm16) = decode_fadpcm_to_pcm16(payload, usize::from(ch)) {
                        return (
                            "wav",
                            "fsb5_fadpcm_wav",
                            "audio/wav",
                            wrap_pcm_as_wav(&pcm16, ch, freq, 16, false),
                        );
                    }
                    return (
                        "fsb",
                        "fsb5_fadpcm",
                        "application/octet-stream",
                        raw.to_vec(),
                    );
                }
                15 => {
                    let shdr_start = hdr_len;
                    let name_start = shdr_start.saturating_add(shdr_size);
                    if shdr_start + 8 <= raw.len() && name_start <= raw.len() {
                        let val =
                            u64::from_le_bytes(raw[shdr_start..shdr_start + 8].try_into().unwrap());
                        let mut has_meta = (val & 1) != 0;
                        let sample_count = ((val >> 34) & 0x3fff_ffff) as u32;
                        let mut p = shdr_start + 8;
                        let mut vorbis_crc32 = None;
                        while has_meta && p + 4 <= name_start {
                            let chdr = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
                            p += 4;
                            has_meta = (chdr & 1) != 0;
                            let csz = ((chdr >> 1) & 0x00ff_ffff) as usize;
                            let ctype = (chdr >> 25) & 0x7f;
                            if p + csz > name_start {
                                break;
                            }
                            if ctype == 11 && csz >= 4 {
                                vorbis_crc32 =
                                    Some(u32::from_le_bytes(raw[p..p + 4].try_into().unwrap()));
                            }
                            p += csz;
                        }
                        if let Some(crc) = vorbis_crc32
                            && let Ok(ogg) = crate::fmod_unpack::rebuild_fsb5_vorbis_ogg(
                                payload,
                                ch.clamp(1, 8) as u8,
                                freq,
                                sample_count,
                                crc,
                            )
                        {
                            return ("ogg", "fsb5_vorbis_ogg", "audio/ogg", ogg);
                        }
                    }
                    return (
                        "fsb",
                        "fsb5_vorbis",
                        "application/octet-stream",
                        raw.to_vec(),
                    );
                }
                _ => return ("fsb", "fsb5", "application/octet-stream", raw.to_vec()),
            }
        }
        return ("fsb", "fsb5", "application/octet-stream", raw.to_vec());
    }
    if clip.compression_format == 0
        && (1..=8).contains(&clip.channels)
        && (4000..=192_000).contains(&clip.frequency)
        && matches!(clip.bits_per_sample, 8 | 16 | 24 | 32)
    {
        let wav = wrap_pcm_as_wav(
            raw,
            clip.channels as u16,
            clip.frequency as u32,
            clip.bits_per_sample as u16,
            false,
        );
        return ("wav", "pcm_wav", "audio/wav", wav);
    }
    ("bin", "raw_audio", "application/octet-stream", raw.to_vec())
}

fn unique_output_file(
    dir: &Path,
    stem: &str,
    ext: &str,
    used: &mut HashMap<String, usize>,
) -> PathBuf {
    let key = format!("{}.{}", stem.to_ascii_lowercase(), ext.to_ascii_lowercase());
    let count = used.entry(key).or_insert(0);
    *count += 1;
    let fname = if *count == 1 {
        format!("{stem}.{ext}")
    } else {
        format!("{stem}_{}.{ext}", *count)
    };
    dir.join(fname)
}

/// Extract all embedded named audio samples from an FMOD `.bank` (RIFF/FEV
/// containing one or more `FSB5` sound banks) or standalone multi-sample `.fsb`.
/// Decodes PCM8/16/24/32/Float and FMOD FADPCM (mode 16) directly to `.wav`,
/// MP3 (mode 11) directly to `.mp3`, and falls back to raw `.fsb` for Vorbis.
pub fn extract_fmod_bank_audio(
    bank_path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<Vec<ExtractedAudio>> {
    const FREQ_TABLE: [u32; 11] = [
        0, 8000, 11000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 96000,
    ];
    const CH_MAP: [u16; 4] = [1, 2, 6, 8];

    let raw = fs::read(bank_path).with_context(|| format!("reading {}", bank_path.display()))?;
    let bank_name = bank_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bank".to_owned());
    let aud_dir = output_dir.map(|d| d.join("audio"));
    if let Some(ref d) = aud_dir {
        fs::create_dir_all(d)?;
    }

    let mut out = Vec::new();
    let mut used_names = HashMap::new();
    let cap = limit.max(1);
    let mut search = 0usize;

    while search + 60 <= raw.len() && out.len() < cap {
        let Some(rel) = raw[search..].windows(4).position(|w| w == b"FSB5") else {
            break;
        };
        let base = search + rel;
        search = base + 4;
        if base + 60 > raw.len() {
            break;
        }
        let ver = u32::from_le_bytes(raw[base + 4..base + 8].try_into().unwrap());
        let num_samples = u32::from_le_bytes(raw[base + 8..base + 12].try_into().unwrap()) as usize;
        let shdr_size = u32::from_le_bytes(raw[base + 12..base + 16].try_into().unwrap()) as usize;
        let name_size = u32::from_le_bytes(raw[base + 16..base + 20].try_into().unwrap()) as usize;
        let data_size = u32::from_le_bytes(raw[base + 20..base + 24].try_into().unwrap()) as usize;
        let mode = u32::from_le_bytes(raw[base + 24..base + 28].try_into().unwrap());
        if ver > 1 || num_samples == 0 || num_samples > 65_536 {
            continue;
        }
        let hdr_len = if ver == 0 { 64usize } else { 60usize };
        let shdr_base = base + hdr_len;
        let name_base = shdr_base.saturating_add(shdr_size);
        let data_base = name_base.saturating_add(name_size);
        let data_end = data_base.saturating_add(data_size).min(raw.len());
        if data_base >= data_end {
            continue;
        }

        // Parse per-sample packed headers
        struct FsbSample {
            name: String,
            channels: u16,
            freq: u32,
            raw_off: usize,
            sample_count: u32,
            vorbis_crc32: Option<u32>,
        }
        let mut samples = Vec::with_capacity(num_samples);
        let mut max_raw_off = 0usize;
        let mut p = shdr_base;
        for s in 0..num_samples {
            if p + 8 > name_base || p + 8 > raw.len() {
                break;
            }
            let val = u64::from_le_bytes(raw[p..p + 8].try_into().unwrap());
            p += 8;
            let mut has_meta = (val & 1) != 0;
            let freq_idx = ((val >> 1) & 0x0f) as usize;
            let mut ch = CH_MAP[((val >> 5) & 0x03) as usize];
            let raw_off = ((val >> 7) & 0x07ff_ffff) as usize;
            max_raw_off = max_raw_off.max(raw_off);
            let sample_count = ((val >> 34) & 0x3fff_ffff) as u32;
            let mut freq = FREQ_TABLE.get(freq_idx).copied().unwrap_or(44_100);
            if freq == 0 {
                freq = 44_100;
            }
            let mut vorbis_crc32 = None;

            while has_meta && p + 4 <= name_base && p + 4 <= raw.len() {
                let chdr = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
                p += 4;
                has_meta = (chdr & 1) != 0;
                let csz = ((chdr >> 1) & 0x00ff_ffff) as usize;
                let ctype = (chdr >> 25) & 0x7f;
                if p + csz > name_base || p + csz > raw.len() {
                    break;
                }
                if ctype == 1 && csz >= 1 {
                    ch = u16::from(raw[p]).clamp(1, 8);
                } else if ctype == 2 && csz >= 4 {
                    let f = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
                    if (4000..=192_000).contains(&f) {
                        freq = f;
                    }
                } else if ctype == 11 && csz >= 4 {
                    vorbis_crc32 = Some(u32::from_le_bytes(raw[p..p + 4].try_into().unwrap()));
                }
                p += csz;
            }

            let mut sname = String::new();
            if name_size >= num_samples * 4 && name_base + (s + 1) * 4 <= raw.len() {
                let noff = u32::from_le_bytes(
                    raw[name_base + s * 4..name_base + (s + 1) * 4]
                        .try_into()
                        .unwrap(),
                ) as usize;
                if noff < name_size && name_base + noff < data_base {
                    let slice = &raw[name_base + noff..data_base.min(raw.len())];
                    let len = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                    sname = String::from_utf8_lossy(&slice[..len]).into_owned();
                }
            }
            if sname.is_empty() {
                sname = format!("{}_sample_{s:03}", sanitize_filename(&bank_name, "fmod"));
            }
            samples.push(FsbSample {
                name: sname,
                channels: ch,
                freq,
                raw_off,
                sample_count,
                vorbis_crc32,
            });
        }

        let off_unit = crate::fmod_unpack::fsb5_offset_unit(ver, max_raw_off, data_end - data_base);
        for (i, sample) in samples.iter().enumerate() {
            if out.len() >= cap {
                break;
            }
            let start = data_base.saturating_add(sample.raw_off.saturating_mul(off_unit));
            let end = samples
                .get(i + 1)
                .map(|next| {
                    data_base
                        .saturating_add(next.raw_off.saturating_mul(off_unit))
                        .min(data_end)
                })
                .unwrap_or(data_end);
            if start >= end || end > raw.len() {
                continue;
            }
            let payload = &raw[start..end];
            let (ext, dfmt, mtype, encoded) = match mode {
                1 => (
                    "wav",
                    "fmod_fsb5_pcm8",
                    "audio/wav",
                    wrap_pcm_as_wav(payload, sample.channels, sample.freq, 8, false),
                ),
                2 => (
                    "wav",
                    "fmod_fsb5_pcm16",
                    "audio/wav",
                    wrap_pcm_as_wav(payload, sample.channels, sample.freq, 16, false),
                ),
                3 => (
                    "wav",
                    "fmod_fsb5_pcm24",
                    "audio/wav",
                    wrap_pcm_as_wav(payload, sample.channels, sample.freq, 24, false),
                ),
                4 => (
                    "wav",
                    "fmod_fsb5_pcm32",
                    "audio/wav",
                    wrap_pcm_as_wav(payload, sample.channels, sample.freq, 32, false),
                ),
                5 => (
                    "wav",
                    "fmod_fsb5_pcmfloat",
                    "audio/wav",
                    wrap_pcm_as_wav(payload, sample.channels, sample.freq, 32, true),
                ),
                7 => {
                    if let Some(pcm16) =
                        decode_fsb5_ima_adpcm_to_pcm16(payload, usize::from(sample.channels))
                    {
                        (
                            "wav",
                            "fmod_fsb5_ima_adpcm_wav",
                            "audio/wav",
                            wrap_pcm_as_wav(&pcm16, sample.channels, sample.freq, 16, false),
                        )
                    } else {
                        (
                            "fsb",
                            "fmod_fsb5_ima_adpcm_raw",
                            "application/octet-stream",
                            payload.to_vec(),
                        )
                    }
                }
                11 => ("mp3", "fmod_fsb5_mp3", "audio/mpeg", payload.to_vec()),
                15 => {
                    if let Some(crc) = sample.vorbis_crc32
                        && let Ok(ogg) = crate::fmod_unpack::rebuild_fsb5_vorbis_ogg(
                            payload,
                            sample.channels.clamp(1, 8) as u8,
                            sample.freq,
                            sample.sample_count,
                            crc,
                        )
                    {
                        ("ogg", "fmod_fsb5_vorbis_ogg", "audio/ogg", ogg)
                    } else {
                        (
                            "fsb",
                            "fmod_fsb5_vorbis_raw",
                            "application/octet-stream",
                            payload.to_vec(),
                        )
                    }
                }
                16 => {
                    if let Some(pcm16) =
                        decode_fadpcm_to_pcm16(payload, usize::from(sample.channels))
                    {
                        (
                            "wav",
                            "fmod_fsb5_fadpcm_wav",
                            "audio/wav",
                            wrap_pcm_as_wav(&pcm16, sample.channels, sample.freq, 16, false),
                        )
                    } else {
                        (
                            "fsb",
                            "fmod_fsb5_fadpcm_raw",
                            "application/octet-stream",
                            payload.to_vec(),
                        )
                    }
                }
                _ => (
                    "fsb",
                    "fmod_fsb5_raw",
                    "application/octet-stream",
                    payload.to_vec(),
                ),
            };
            let length_seconds = if sample.freq > 0 {
                sample.sample_count as f32 / sample.freq as f32
            } else {
                0.0
            };
            let (status, out_path, out_bytes) = if let Some(ref dir) = aud_dir {
                let stem = sanitize_filename(&sample.name, &format!("fmod_{i}"));
                let dest = unique_output_file(dir, &stem, ext, &mut used_names);
                fs::write(&dest, &encoded)
                    .with_context(|| format!("writing {}", dest.display()))?;
                (
                    "exported".to_owned(),
                    Some(dest.display().to_string()),
                    Some(encoded.len()),
                )
            } else {
                ("available".to_owned(), None, None)
            };
            out.push(ExtractedAudio {
                source_asset: bank_name.clone(),
                path_id: i as i64,
                name: sample.name.clone(),
                channels: i32::from(sample.channels),
                frequency: sample.freq as i32,
                bits_per_sample: 16,
                length_seconds,
                compression_format_id: mode as i32,
                compression_format_name: format!("FMOD_FSB5_MODE_{mode}"),
                resource_source: bank_name.clone(),
                byte_size: payload.len(),
                detected_format: dfmt.to_owned(),
                media_type: mtype.to_owned(),
                status,
                output_path: out_path,
                output_bytes: out_bytes,
                note: if mode == 15 {
                    extract_fsb5_vorbis_setup_crc32(&raw[base..data_end.min(raw.len())]).map(
                        |crc| {
                            format!(
                                "fsb5_vorbis_setup_crc32=0x{crc:08x}; unknown_vorbis_codebook_crc"
                            )
                        },
                    )
                } else {
                    None
                },
            });
        }
        search = data_end;
    }

    Ok(out)
}

/// Extract readable string fields and metadata from standalone Unity `ScriptableObject`
/// assets (ClassID 114 with `m_GameObject == (0, 0)` and a non-empty `m_Name`).
fn parse_scriptable_object_summary(
    source_asset: &str,
    path_id: i64,
    payload: &[u8],
    sf_version: u32,
    be: bool,
) -> Option<serde_json::Value> {
    let mut pos = 0usize;
    let (go_fid, go_pid) = r_pptr(payload, &mut pos, sf_version, be)?;
    if go_fid != 0 || go_pid != 0 {
        return None;
    }
    // m_Enabled (u8 + 3B pad = 4B)
    pos = pos.checked_add(4)?;
    let (script_fid, script_pid) = r_pptr(payload, &mut pos, sf_version, be)?;
    let name = r_aligned_str(payload, &mut pos, be)?;
    if name.trim().is_empty() || payload.len() <= pos {
        return None;
    }

    // Collect aligned length-prefixed printable UTF-8 strings from the custom payload tail.
    let mut strings = Vec::new();
    let mut cur = pos;
    while cur + 4 <= payload.len() && strings.len() < 64 {
        let mut p = cur;
        let slen = r_u32(payload, &mut p, be).unwrap_or(0) as usize;
        if (2..=256).contains(&slen)
            && p + slen <= payload.len()
            && let Ok(s) = std::str::from_utf8(&payload[p..p + slen])
            && s.chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            && s.chars().any(|c| c.is_alphanumeric())
        {
            strings.push(s.to_owned());
            cur = p + ((slen + 3) & !3);
            continue;
        }
        cur += 4;
    }

    Some(json!({
        "source_asset": source_asset,
        "path_id": path_id,
        "name": name,
        "script_pptr": [script_fid, script_pid],
        "payload_bytes": payload.len().saturating_sub(pos),
        "strings": strings
    }))
}

fn build_class_format_coverage(
    parsed_files: &[ParsedSerializedMediaFile<'_>],
    textures: &[ExtractedTexture],
    sprites: &[ExtractedSprite],
    audio: &[ExtractedAudio],
    texts: &[ExtractedTextAsset],
    fonts: &[ExtractedFont],
    meshes: &[ExtractedMesh],
) -> Vec<UnityClassFormatCoverage> {
    let mut counts = BTreeMap::<(i32, String), (usize, usize, usize)>::new();
    for parsed in parsed_files {
        for object in &parsed.objects {
            let format = match object.class_id {
                28 => parse_texture2d(
                    object.payload,
                    parsed.version,
                    &parsed.unity_version,
                    parsed.big_endian,
                )
                .map(|tex| texture_format_name(tex.format_id).to_owned())
                .unwrap_or_else(|| "unparsed".to_owned()),
                83 => parse_audioclip(object.payload, parsed.big_endian)
                    .map(|clip| audio_compression_format_name(clip.compression_format).to_owned())
                    .unwrap_or_else(|| "unparsed".to_owned()),
                213 => "sprite".to_owned(),
                49 => "text_asset".to_owned(),
                128 => "font".to_owned(),
                43 => "mesh".to_owned(),
                114 => "monobehaviour".to_owned(),
                _ => continue,
            };
            counts.entry((object.class_id, format)).or_default().0 += 1;
        }
    }
    let mut add_result = |class_id: i32, format: &str, status: &str| {
        let counts = counts.entry((class_id, format.to_owned())).or_default();
        if status == "exported" {
            counts.1 += 1;
        } else if matches!(
            status,
            "unsupported_format" | "missing_stream" | "encode_failed" | "parse_failed"
        ) {
            counts.2 += 1;
        }
    };
    for item in textures {
        add_result(28, &item.format_name, &item.status);
    }
    for item in sprites {
        add_result(213, "sprite", &item.status);
    }
    for item in audio {
        add_result(83, &item.compression_format_name, &item.status);
    }
    for item in texts {
        add_result(49, "text_asset", &item.status);
    }
    for item in fonts {
        add_result(128, "font", &item.status);
    }
    for item in meshes {
        add_result(43, "mesh", &item.status);
    }
    counts
        .into_iter()
        .map(
            |((class_id, format), (found, exported, unsupported))| UnityClassFormatCoverage {
                class_id,
                format,
                found,
                exported,
                unsupported,
            },
        )
        .collect()
}

/// Inspect or extract `Texture2D`, `Sprite`, `AudioClip`, `TextAsset`, `Font`, and `Mesh`
/// assets from a Unity WebGL `.data`/`.data.br`/`.data.unityweb`, `UnityFS`, raw
/// `SerializedFile`, `.apk`/`.zip`, or Unity build directory.
pub fn extract_unity_media(
    input: &Path,
    output_dir: Option<&Path>,
    options: &ExtractMediaOptions,
) -> Result<UnityMediaReport> {
    extract_unity_media_with_extras(input, &[], output_dir, options)
}

/// Like [`extract_unity_media`], while also ingesting additional UnityFS / Addressables
/// `.bundle` files into the same cross-file SerializedFile & stream pool.
pub fn extract_unity_media_with_extras(
    input: &Path,
    extra_inputs: &[PathBuf],
    output_dir: Option<&Path>,
    options: &ExtractMediaOptions,
) -> Result<UnityMediaReport> {
    let mut loaded = load_unity_media_sources(input)?;
    let mut extra_seen_cabs: HashSet<String> = loaded
        .serialized_files
        .iter()
        .map(|b| b.cab_key.clone())
        .collect();
    for extra in extra_inputs {
        if let Ok(meta) = fs::metadata(extra)
            && meta.is_file()
            && meta.len() <= MAX_MEDIA_STREAM_BYTES as u64
            && let Ok(bytes) = fs::read(extra)
        {
            ingest_raw_blob(
                &extra.display().to_string(),
                bytes,
                &mut loaded.serialized_files,
                &mut loaded.streams,
                &mut extra_seen_cabs,
            );
        }
    }
    if loaded.serialized_files.is_empty() {
        return Ok(UnityMediaReport {
            status: if loaded
                .source_entries
                .iter()
                .any(|entry| entry.status == "read_failed")
            {
                "partial".to_owned()
            } else {
                "no_unity_assets".to_owned()
            },
            source_kind: loaded.source_kind,
            source_entries: loaded.source_entries,
            class_format_coverage: Vec::new(),
            unity_version: String::new(),
            serialized_files_scanned: 0,
            streams_loaded: loaded.streams.len(),
            textures_found: 0,
            textures_exported: 0,
            textures_unsupported: 0,
            sprites_found: 0,
            sprites_exported: 0,
            audio_found: 0,
            audio_exported: 0,
            text_assets_found: 0,
            text_assets_exported: 0,
            fonts_found: 0,
            fonts_exported: 0,
            meshes_found: 0,
            meshes_exported: 0,
            scriptable_objects_exported: 0,
            external_mesh_links_resolved: 0,
            ui_rect_nodes_recovered: 0,
            textures: Vec::new(),
            sprites: Vec::new(),
            audio: Vec::new(),
            text_assets: Vec::new(),
            fonts: Vec::new(),
            meshes: Vec::new(),
            external_mesh_links: Vec::new(),
            ui_rect_nodes: Vec::new(),
            particle_systems: Vec::new(),
            output_dir: output_dir.map(|p| p.display().to_string()),
            spritesheet_path: None,
            scriptable_objects_path: None,
            external_cab_links_path: None,
            ui_layouts_path: None,
            hud_layouts_path: None,
            particles_path: None,
            manifest_path: None,
            particle_systems_found: 0,
        });
    }

    let tex_dir = output_dir.map(|d| d.join("textures"));
    let spr_dir = output_dir.map(|d| d.join("sprites"));
    let aud_dir = output_dir.map(|d| d.join("audio"));
    let data_dir = output_dir.map(|d| d.join("data"));
    let font_dir = output_dir.map(|d| d.join("fonts"));
    let mesh_dir = output_dir.map(|d| d.join("meshes"));

    if let Some(d) = &tex_dir
        && options.kind.want_textures()
    {
        fs::create_dir_all(d)?;
    }
    if let Some(d) = &spr_dir
        && options.kind.want_sprites()
    {
        fs::create_dir_all(d)?;
    }
    if let Some(d) = &aud_dir
        && options.kind.want_audio()
    {
        fs::create_dir_all(d)?;
    }
    if let Some(d) = &data_dir
        && options.kind.want_text()
    {
        fs::create_dir_all(d)?;
    }
    if let Some(d) = &font_dir
        && options.kind.want_fonts()
    {
        fs::create_dir_all(d)?;
    }
    if let Some(d) = &mesh_dir
        && options.kind.want_meshes()
    {
        fs::create_dir_all(d)?;
    }

    let mut parsed_files = Vec::new();
    let mut unity_version = String::new();
    for blob in &loaded.serialized_files {
        if let Ok(parsed) =
            parse_serialized_media_objects(&blob.cab_key, &blob.bundle_source, &blob.bytes)
        {
            if unity_version.is_empty() && !parsed.unity_version.is_empty() {
                unity_version = parsed.unity_version.clone();
            }
            parsed_files.push(parsed);
        }
    }

    let mut textures = Vec::new();
    let mut sprites = Vec::new();
    let mut audio = Vec::new();
    let mut text_assets = Vec::new();
    let mut fonts = Vec::new();
    let mut meshes = Vec::new();

    let mut textures_found = 0usize;
    let mut textures_exported = 0usize;
    let mut textures_unsupported = 0usize;
    let mut sprites_found = 0usize;
    let mut sprites_exported = 0usize;
    let mut audio_found = 0usize;
    let mut audio_exported = 0usize;
    let mut text_assets_found = 0usize;
    let mut text_assets_exported = 0usize;
    let mut fonts_found = 0usize;
    let mut fonts_exported = 0usize;
    let mut meshes_found = 0usize;
    let mut meshes_exported = 0usize;

    let mut tex_names_used = HashMap::new();
    let mut spr_names_used = HashMap::new();
    let mut aud_names_used = HashMap::new();
    let mut data_names_used = HashMap::new();
    let mut font_names_used = HashMap::new();
    let mut mesh_names_used = HashMap::new();

    // Cache decoded RGBA8 textures when Sprites or Meshes are requested so Sprite slicing
    // and 3D Material/GLB texture binding can resolve any same-file or cross-file Texture2D.
    let need_tex_decode =
        options.kind.want_textures() || options.kind.want_sprites() || options.kind.want_meshes();
    let cache_tex_rgba = options.kind.want_sprites() || options.kind.want_meshes();
    let mut tex_cache: HashMap<(String, i64), DecodedTextureCache> = HashMap::new();
    let mut sprite_atlas_map: HashMap<([u8; 16], i64), SpriteAtlasEntry> = HashMap::new();
    let mut parsed_materials: HashMap<(String, i64), (String, ParsedMaterial, Vec<String>)> =
        HashMap::new();
    let mut go_to_mesh: HashMap<(String, i64), (String, i64)> = HashMap::new();
    let mut go_to_mats: HashMap<(String, i64), Vec<(String, i64)>> = HashMap::new();
    let mut go_names: HashMap<(String, i64), String> = HashMap::new();
    let mut go_bundle: HashMap<(String, i64), String> = HashMap::new();
    let mut mesh_meta: HashMap<(String, i64), (String, String)> = HashMap::new();
    let mut sprite_meta: HashMap<(String, i64), (String, [f32; 4])> = HashMap::new();
    let mut rect_to_go: HashMap<(String, i64), (String, i64)> = HashMap::new();
    let mut rect_layouts: Vec<(usize, i64, ParsedRectLayout)> = Vec::new();
    let mut ui_mb_payloads: Vec<(usize, (String, i64), usize)> = Vec::new();
    let mut sr_payloads: Vec<(usize, (String, i64), usize)> = Vec::new();
    let mut ps_payloads: Vec<(usize, usize)> = Vec::new();
    let mut psr_payloads: Vec<(usize, usize)> = Vec::new();
    let mut scriptable_objects: Vec<serde_json::Value> = Vec::new();
    let cap = options.limit.max(1);

    // Pass 1: Texture2D, SpriteAtlas, Material, MeshFilter, MeshRenderer, GameObject,
    // RectTransform, Sprite meta, Mesh names, AudioClip, TextAsset, ScriptableObject, Font
    for (pf_idx, parsed) in parsed_files.iter().enumerate() {
        let cab_low = parsed.name.to_ascii_lowercase();
        for (oi, obj) in parsed.objects.iter().enumerate() {
            match obj.class_id {
                1 => {
                    if let Some(name) =
                        parse_game_object_name(obj.payload, parsed.version, parsed.big_endian)
                    {
                        go_names.insert((cab_low.clone(), obj.path_id), name);
                        go_bundle
                            .insert((cab_low.clone(), obj.path_id), parsed.bundle_source.clone());
                    }
                }
                224 => {
                    if let Some(layout) = parse_rect_transform_layout(
                        obj.payload,
                        parsed.version,
                        &parsed.unity_version,
                        parsed.big_endian,
                    ) {
                        let go_key = (
                            resolve_pptr_asset(parsed, layout.game_object.0),
                            layout.game_object.1,
                        );
                        rect_to_go.insert((cab_low.clone(), obj.path_id), go_key);
                        rect_layouts.push((pf_idx, obj.path_id, layout));
                    }
                }
                213 => {
                    if let Some(sp) = parse_sprite(
                        obj.payload,
                        parsed.version,
                        &parsed.unity_version,
                        parsed.big_endian,
                    ) {
                        sprite_meta.insert((cab_low.clone(), obj.path_id), (sp.name, sp.border));
                    }
                }
                43 => {
                    let mut p = 0usize;
                    if let Some(mname) = r_aligned_str(obj.payload, &mut p, parsed.big_endian) {
                        mesh_meta.insert(
                            (cab_low.clone(), obj.path_id),
                            (mname, parsed.bundle_source.clone()),
                        );
                    }
                }
                212 => {
                    let mut p = 0usize;
                    if let Some(go) = r_pptr(obj.payload, &mut p, parsed.version, parsed.big_endian)
                        && go.1 != 0
                    {
                        sr_payloads.push((pf_idx, (resolve_pptr_asset(parsed, go.0), go.1), oi));
                    }
                }
                687_078_895 if options.kind.want_sprites() => {
                    for (key, entry) in parse_sprite_atlas(
                        obj.payload,
                        &parsed.name,
                        parsed.version,
                        &parsed.unity_version,
                        parsed.big_endian,
                    ) {
                        sprite_atlas_map.entry(key).or_insert(entry);
                    }
                }
                21 if options.kind.want_meshes() || options.kind.want_sprites() => {
                    if let Some(mat) =
                        parse_material(obj.payload, parsed.version, parsed.big_endian)
                    {
                        parsed_materials.insert(
                            (parsed.name.to_ascii_lowercase(), obj.path_id),
                            (
                                parsed.name.to_ascii_lowercase(),
                                mat,
                                parsed.externals.clone(),
                            ),
                        );
                    }
                }
                198 => {
                    ps_payloads.push((pf_idx, oi));
                }
                199 => {
                    psr_payloads.push((pf_idx, oi));
                }
                33 => {
                    if let Some((go, mesh_pptr)) =
                        parse_mesh_filter(obj.payload, parsed.version, parsed.big_endian)
                    {
                        let go_key = (resolve_pptr_asset(parsed, go.0), go.1);
                        let mesh_key = (resolve_pptr_asset(parsed, mesh_pptr.0), mesh_pptr.1);
                        go_to_mesh.insert(go_key, mesh_key);
                    }
                }
                23 if options.kind.want_meshes() => {
                    if let Some((go, mats)) =
                        parse_mesh_renderer(obj.payload, parsed.version, parsed.big_endian)
                    {
                        let go_key = (resolve_pptr_asset(parsed, go.0), go.1);
                        let resolved: Vec<(String, i64)> = mats
                            .into_iter()
                            .map(|(fid, pid)| (resolve_pptr_asset(parsed, fid), pid))
                            .collect();
                        go_to_mats.insert(go_key, resolved);
                    }
                }
                114 => {
                    let mut p = 0usize;
                    if let Some(go) = r_pptr(obj.payload, &mut p, parsed.version, parsed.big_endian)
                        && go.1 != 0
                    {
                        ui_mb_payloads.push((pf_idx, (resolve_pptr_asset(parsed, go.0), go.1), oi));
                    }
                    if options.kind.want_text()
                        && scriptable_objects.len() < cap
                        && let Some(so) = parse_scriptable_object_summary(
                            &parsed.name,
                            obj.path_id,
                            obj.payload,
                            parsed.version,
                            parsed.big_endian,
                        )
                    {
                        scriptable_objects.push(so);
                    }
                }
                28 if need_tex_decode => {
                    let Some(tex) = parse_texture2d(
                        obj.payload,
                        parsed.version,
                        &parsed.unity_version,
                        parsed.big_endian,
                    ) else {
                        continue;
                    };
                    if options.kind.want_textures() {
                        textures_found += 1;
                    }
                    let within_cap = options.kind.want_textures() && textures.len() < cap;
                    if !within_cap && !cache_tex_rgba {
                        continue;
                    }

                    let resolved_raw: Option<&[u8]> = if let Some(inline) = tex.raw_bytes {
                        Some(inline)
                    } else if let Some(ref spath) = tex.stream_path {
                        find_stream(&loaded.streams, &parsed.bundle_source, spath).and_then(|buf| {
                            let start = usize::try_from(tex.stream_offset).ok()?;
                            let end = start.checked_add(tex.stream_size as usize)?;
                            buf.get(start..end)
                        })
                    } else {
                        None
                    };

                    let fmt_name = texture_format_name(tex.format_id).to_owned();
                    let raw_len = resolved_raw.map_or(tex.stream_size as usize, <[u8]>::len);

                    let (status, out_path, out_bytes, note) = match resolved_raw {
                        None => (
                            "missing_stream".to_owned(),
                            None,
                            None,
                            Some(format!(
                                "stream '{}' not found",
                                tex.stream_path.as_deref().unwrap_or("")
                            )),
                        ),
                        Some(raw) => match decode_texture_to_rgba8_top_down(
                            raw,
                            tex.width,
                            tex.height,
                            tex.format_id,
                        ) {
                            Ok(rgba8) => {
                                let res = if within_cap {
                                    if let Some(ref dir) = tex_dir {
                                        match encode_rgba8_png(tex.width, tex.height, &rgba8) {
                                            Ok(png) => {
                                                let stem = sanitize_filename(
                                                    &tex.name,
                                                    &format!("tex_{}", obj.path_id),
                                                );
                                                let dest = unique_output_file(
                                                    dir,
                                                    &stem,
                                                    "png",
                                                    &mut tex_names_used,
                                                );
                                                fs::write(&dest, &png).with_context(|| {
                                                    format!("writing {}", dest.display())
                                                })?;
                                                textures_exported += 1;
                                                (
                                                    "exported".to_owned(),
                                                    Some(dest.display().to_string()),
                                                    Some(png.len()),
                                                    None,
                                                )
                                            }
                                            Err(err) => (
                                                "encode_failed".to_owned(),
                                                None,
                                                None,
                                                Some(err.to_string()),
                                            ),
                                        }
                                    } else {
                                        ("decodable".to_owned(), None, None, None)
                                    }
                                } else {
                                    ("cached".to_owned(), None, None, None)
                                };
                                if cache_tex_rgba && rgba8.len() <= 32 * 1024 * 1024 {
                                    tex_cache.insert(
                                        (parsed.name.to_ascii_lowercase(), obj.path_id),
                                        DecodedTextureCache {
                                            name: tex.name.clone(),
                                            width: tex.width,
                                            height: tex.height,
                                            rgba8_top_down: rgba8,
                                        },
                                    );
                                }
                                res
                            }
                            Err(err) => {
                                if options.kind.want_textures() {
                                    textures_unsupported += 1;
                                }
                                if within_cap
                                    && options.raw_fallback
                                    && let Some(ref dir) = tex_dir
                                {
                                    let stem = sanitize_filename(
                                        &tex.name,
                                        &format!("tex_{}", obj.path_id),
                                    );
                                    let dest = unique_output_file(
                                        dir,
                                        &stem,
                                        &fmt_name.to_ascii_lowercase(),
                                        &mut tex_names_used,
                                    );
                                    fs::write(&dest, raw)?;
                                    (
                                        "raw_fallback".to_owned(),
                                        Some(dest.display().to_string()),
                                        Some(raw.len()),
                                        Some(err.to_string()),
                                    )
                                } else {
                                    (
                                        "unsupported_format".to_owned(),
                                        None,
                                        None,
                                        Some(err.to_string()),
                                    )
                                }
                            }
                        },
                    };

                    if within_cap {
                        textures.push(ExtractedTexture {
                            source_asset: parsed.name.clone(),
                            path_id: obj.path_id,
                            name: tex.name,
                            width: tex.width,
                            height: tex.height,
                            format_id: tex.format_id,
                            format_name: fmt_name,
                            mip_count: tex.mip_count,
                            streamed: tex.streamed,
                            byte_size: raw_len,
                            status,
                            output_path: out_path,
                            output_bytes: out_bytes,
                            note,
                        });
                    }
                }
                83 if options.kind.want_audio() => {
                    let Some(clip) = parse_audioclip(obj.payload, parsed.big_endian) else {
                        continue;
                    };
                    audio_found += 1;
                    if audio.len() >= cap {
                        continue;
                    }
                    let resolved_raw: Option<&[u8]> = if let Some(ref inline) = clip.inline_bytes {
                        Some(inline.as_slice())
                    } else if !clip.resource_source.is_empty() && clip.resource_size > 0 {
                        find_stream(
                            &loaded.streams,
                            &parsed.bundle_source,
                            &clip.resource_source,
                        )
                        .and_then(|buf| {
                            let start = usize::try_from(clip.resource_offset).ok()?;
                            let size = usize::try_from(clip.resource_size).ok()?;
                            let end = start.checked_add(size)?;
                            buf.get(start..end)
                        })
                    } else {
                        None
                    };

                    let comp_name =
                        audio_compression_format_name(clip.compression_format).to_owned();
                    let (detected_fmt, media_type, status, out_path, out_bytes, byte_size, note) =
                        match resolved_raw {
                            None => (
                                "missing".to_owned(),
                                "application/octet-stream".to_owned(),
                                "missing_stream".to_owned(),
                                None,
                                None,
                                usize::try_from(clip.resource_size).unwrap_or(0),
                                Some(format!("audio stream '{}' not found", clip.resource_source)),
                            ),
                            Some(raw) => {
                                let (ext, dfmt, mtype, payload) = prepare_audio_export(&clip, raw);
                                if let Some(ref dir) = aud_dir {
                                    let stem = sanitize_filename(
                                        &clip.name,
                                        &format!("audio_{}", obj.path_id),
                                    );
                                    let dest =
                                        unique_output_file(dir, &stem, ext, &mut aud_names_used);
                                    fs::write(&dest, &payload)
                                        .with_context(|| format!("writing {}", dest.display()))?;
                                    audio_exported += 1;
                                    (
                                        dfmt.to_owned(),
                                        mtype.to_owned(),
                                        "exported".to_owned(),
                                        Some(dest.display().to_string()),
                                        Some(payload.len()),
                                        raw.len(),
                                        None,
                                    )
                                } else {
                                    (
                                        dfmt.to_owned(),
                                        mtype.to_owned(),
                                        "available".to_owned(),
                                        None,
                                        None,
                                        raw.len(),
                                        None,
                                    )
                                }
                            }
                        };

                    audio.push(ExtractedAudio {
                        source_asset: parsed.name.clone(),
                        path_id: obj.path_id,
                        name: clip.name,
                        channels: clip.channels,
                        frequency: clip.frequency,
                        bits_per_sample: clip.bits_per_sample,
                        length_seconds: clip.length_seconds,
                        compression_format_id: clip.compression_format,
                        compression_format_name: comp_name,
                        resource_source: clip.resource_source,
                        byte_size,
                        detected_format: detected_fmt,
                        media_type,
                        status,
                        output_path: out_path,
                        output_bytes: out_bytes,
                        note,
                    });
                }
                49 if options.kind.want_text() => {
                    let Some((name, data)) = parse_text_asset(obj.payload, parsed.big_endian)
                    else {
                        continue;
                    };
                    text_assets_found += 1;
                    if text_assets.len() >= cap {
                        continue;
                    }
                    let (ext, is_utf8) = detect_text_asset_ext(&name, data);
                    let (status, out_path) = if let Some(ref dir) = data_dir {
                        let raw_stem = name.strip_suffix(&format!(".{ext}")).unwrap_or(&name);
                        let stem = sanitize_filename(raw_stem, &format!("text_{}", obj.path_id));
                        let dest = unique_output_file(dir, &stem, ext, &mut data_names_used);
                        fs::write(&dest, data)
                            .with_context(|| format!("writing {}", dest.display()))?;
                        text_assets_exported += 1;
                        ("exported".to_owned(), Some(dest.display().to_string()))
                    } else {
                        ("available".to_owned(), None)
                    };
                    text_assets.push(ExtractedTextAsset {
                        source_asset: parsed.name.clone(),
                        path_id: obj.path_id,
                        name,
                        extension: ext.to_owned(),
                        byte_size: data.len(),
                        is_utf8,
                        status,
                        output_path: out_path,
                    });
                }
                128 if options.kind.want_fonts() => {
                    let Some((name, ext, font_bytes)) =
                        parse_font_asset(obj.payload, parsed.big_endian)
                    else {
                        continue;
                    };
                    fonts_found += 1;
                    if fonts.len() >= cap {
                        continue;
                    }
                    let (status, out_path) = if let Some(ref dir) = font_dir {
                        let stem = sanitize_filename(&name, &format!("font_{}", obj.path_id));
                        let dest = unique_output_file(dir, &stem, ext, &mut font_names_used);
                        fs::write(&dest, font_bytes)
                            .with_context(|| format!("writing {}", dest.display()))?;
                        fonts_exported += 1;
                        ("exported".to_owned(), Some(dest.display().to_string()))
                    } else {
                        ("available".to_owned(), None)
                    };
                    fonts.push(ExtractedFont {
                        source_asset: parsed.name.clone(),
                        path_id: obj.path_id,
                        name,
                        format: ext.to_owned(),
                        byte_size: font_bytes.len(),
                        status,
                        output_path: out_path,
                    });
                }
                _ => {}
            }
        }
    }

    // Build Mesh -> Material bindings from paired (MeshFilter, MeshRenderer) components on each GameObject
    let mut mesh_to_mat_keys: HashMap<(String, i64), Vec<(String, i64)>> = HashMap::new();
    if options.kind.want_meshes() {
        for (go_key, mesh_key) in &go_to_mesh {
            if let Some(mats) = go_to_mats.get(go_key) {
                mesh_to_mat_keys
                    .entry(mesh_key.clone())
                    .or_insert_with(|| mats.clone());
            }
        }
    }

    // Pass 2: Mesh (ClassID 43) export with bound PBR Material colors & PNG textures in `.glb`
    let mut encoded_tex_png_cache: HashMap<(String, i64), Vec<u8>> = HashMap::new();
    let mut glb_path_by_mesh_key: HashMap<(String, i64), String> = HashMap::new();
    if options.kind.want_meshes() {
        for parsed in &parsed_files {
            for obj in &parsed.objects {
                if obj.class_id != 43 {
                    continue;
                }
                let Some(mesh) = parse_mesh_asset(
                    obj.payload,
                    parsed.version,
                    &parsed.unity_version,
                    parsed.big_endian,
                    &loaded.streams,
                    &parsed.bundle_source,
                ) else {
                    continue;
                };
                meshes_found += 1;
                if meshes.len() >= cap {
                    continue;
                }
                let tri_count: usize = mesh.submesh_triangles.iter().map(Vec::len).sum();
                let has_normals = mesh.normals.len() == mesh.positions.len();
                let has_uv0 = mesh.uvs.len() == mesh.positions.len();

                let mut bound_mats = Vec::new();
                let mesh_key = (parsed.name.to_ascii_lowercase(), obj.path_id);
                if let Some(mat_keys) = mesh_to_mat_keys.get(&mesh_key) {
                    for mk in mat_keys {
                        if let Some((mat_sf, pmat, mat_exts)) = parsed_materials.get(mk) {
                            let mut png_bytes = None;
                            if let Some((tfid, tpid)) = pmat.tex_pptr {
                                let tex_sf = if tfid == 0 {
                                    mat_sf.clone()
                                } else {
                                    mat_exts
                                        .get((tfid as usize).saturating_sub(1))
                                        .cloned()
                                        .unwrap_or_default()
                                };
                                let tkey = (tex_sf, tpid);
                                if let Some(cached) = encoded_tex_png_cache.get(&tkey) {
                                    png_bytes = Some(cached.clone());
                                } else if let Some(tcache) = tex_cache.get(&tkey)
                                    && tcache.width <= 2048
                                    && tcache.height <= 2048
                                    && let Ok(png) = encode_rgba8_png(
                                        tcache.width,
                                        tcache.height,
                                        &tcache.rgba8_top_down,
                                    )
                                {
                                    encoded_tex_png_cache.insert(tkey, png.clone());
                                    png_bytes = Some(png);
                                }
                            }
                            bound_mats.push(BoundGlbMaterial {
                                name: pmat.name.clone(),
                                base_color: pmat.base_color,
                                png_bytes,
                            });
                        }
                    }
                }
                let has_material = !bound_mats.is_empty();
                let has_texture = bound_mats.iter().any(|m| m.png_bytes.is_some());

                let (status, obj_path, glb_path, note) = if let Some(ref dir) = mesh_dir {
                    let stem = sanitize_filename(&mesh.name, &format!("mesh_{}", obj.path_id));
                    let obj_dest = unique_output_file(dir, &stem, "obj", &mut mesh_names_used);
                    let glb_dest = unique_output_file(dir, &stem, "glb", &mut mesh_names_used);
                    let obj_txt = export_mesh_obj(&mesh);
                    fs::write(&obj_dest, obj_txt.as_bytes())
                        .with_context(|| format!("writing {}", obj_dest.display()))?;
                    match export_mesh_glb(&mesh, &bound_mats) {
                        Ok(glb_bytes) => {
                            fs::write(&glb_dest, &glb_bytes)
                                .with_context(|| format!("writing {}", glb_dest.display()))?;
                            meshes_exported += 1;
                            glb_path_by_mesh_key
                                .insert(mesh_key.clone(), glb_dest.display().to_string());
                            (
                                "exported".to_owned(),
                                Some(obj_dest.display().to_string()),
                                Some(glb_dest.display().to_string()),
                                None,
                            )
                        }
                        Err(err) => {
                            meshes_exported += 1;
                            (
                                "exported_obj_only".to_owned(),
                                Some(obj_dest.display().to_string()),
                                None,
                                Some(err.to_string()),
                            )
                        }
                    }
                } else {
                    ("available".to_owned(), None, None, None)
                };
                meshes.push(ExtractedMesh {
                    source_asset: parsed.name.clone(),
                    path_id: obj.path_id,
                    name: mesh.name,
                    vertex_count: mesh.positions.len(),
                    triangle_count: tri_count,
                    submesh_count: mesh.submesh_triangles.len(),
                    has_normals,
                    has_uv0,
                    has_material,
                    has_texture,
                    status,
                    obj_path,
                    glb_path,
                    note,
                });
            }
        }
    }

    // Pass 3: Sprite (ClassID 213) slicing using cached RGBA8 Texture2Ds + SpriteAtlas fallback
    let mut externals_by_sf: HashMap<String, Vec<String>> = HashMap::new();
    for parsed in &parsed_files {
        externals_by_sf.insert(parsed.name.to_ascii_lowercase(), parsed.externals.clone());
    }
    let mut spritesheet_frames = serde_json::Map::new();
    if options.kind.want_sprites() {
        for parsed in &parsed_files {
            for obj in &parsed.objects {
                if obj.class_id != 213 {
                    continue;
                }
                let Some(sp) = parse_sprite(
                    obj.payload,
                    parsed.version,
                    &parsed.unity_version,
                    parsed.big_endian,
                ) else {
                    continue;
                };
                sprites_found += 1;
                if sprites.len() >= cap {
                    continue;
                }
                let direct_asset = resolve_pptr_asset(parsed, sp.tex_file_id);
                let mut crop_rect = sp.rect;
                let mut settings_raw = 0u32;
                let mut tex_opt = if sp.tex_path_id != 0 {
                    tex_cache.get(&(direct_asset, sp.tex_path_id))
                } else {
                    None
                };
                if tex_opt.is_none()
                    && let Some(key) = sp.render_data_key
                    && let Some(atlas) = sprite_atlas_map.get(&key)
                {
                    let atlas_tex_asset = if atlas.tex_file_id == 0 {
                        atlas.source_asset.clone()
                    } else {
                        externals_by_sf
                            .get(&atlas.source_asset)
                            .and_then(|exts| {
                                exts.get((atlas.tex_file_id as usize).saturating_sub(1))
                            })
                            .cloned()
                            .unwrap_or_default()
                    };
                    if let Some(found) = tex_cache.get(&(atlas_tex_asset, atlas.tex_path_id)) {
                        tex_opt = Some(found);
                        crop_rect = atlas.rect;
                        settings_raw = atlas.settings_raw;
                    }
                }
                match tex_opt {
                    None => {
                        sprites.push(ExtractedSprite {
                            source_asset: parsed.name.clone(),
                            path_id: obj.path_id,
                            name: sp.name,
                            atlas_texture: String::new(),
                            x: sp.rect[0].max(0.0) as u32,
                            y: sp.rect[1].max(0.0) as u32,
                            width: sp.rect[2].max(0.0) as u32,
                            height: sp.rect[3].max(0.0) as u32,
                            pivot: sp.pivot,
                            border: sp.border,
                            is_nine_slice: sp.border.iter().any(|&v| v > 0.0),
                            border_image_css: None,
                            pixels_per_unit: sp.pixels_to_units,
                            status: "texture_not_found".to_owned(),
                            output_path: None,
                            output_bytes: None,
                            note: Some(format!(
                                "referenced Texture2D (file_id={}, path_id={}) unavailable",
                                sp.tex_file_id, sp.tex_path_id
                            )),
                        });
                    }
                    Some(tex) => {
                        let Some((cx, cy, raw_w, raw_h, raw_cropped)) = crop_rgba8_unity_rect(
                            tex,
                            crop_rect[0],
                            crop_rect[1],
                            crop_rect[2],
                            crop_rect[3],
                        ) else {
                            continue;
                        };
                        let (cw, ch, cropped) = transform_rgba8_packing_rotation(
                            raw_w,
                            raw_h,
                            raw_cropped,
                            settings_raw,
                        );
                        let is_nine = sp.border.iter().any(|&v| v > 0.0);
                        let (status, out_path, out_bytes, border_image_css, note) =
                            if let Some(ref dir) = spr_dir {
                                match encode_rgba8_png(cw, ch, &cropped) {
                                    Ok(png) => {
                                        let stem = sanitize_filename(
                                            &sp.name,
                                            &format!("sprite_{}", obj.path_id),
                                        );
                                        let dest = unique_output_file(
                                            dir,
                                            &stem,
                                            "png",
                                            &mut spr_names_used,
                                        );
                                        fs::write(&dest, &png).with_context(|| {
                                            format!("writing {}", dest.display())
                                        })?;
                                        sprites_exported += 1;
                                        let file_key = dest
                                            .file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| sp.name.clone());
                                        let css_hint = is_nine.then(|| {
                                            let [l, b, r, t] = sp.border;
                                            crate::mobile_game_assets::build_css_border_image_hint(
                                                "unity",
                                                &file_key,
                                                cw as i32,
                                                ch as i32,
                                                t.round().max(0.0) as i32,
                                                r.round().max(0.0) as i32,
                                                b.round().max(0.0) as i32,
                                                l.round().max(0.0) as i32,
                                            )
                                            .border_image_css
                                        });
                                        let mut frame_obj = json!({
                                            "name": sp.name,
                                            "atlas": tex.name,
                                            "frame": { "x": cx, "y": cy, "w": cw, "h": ch },
                                            "sourceSize": { "w": cw, "h": ch },
                                            "pivot": { "x": sp.pivot[0], "y": sp.pivot[1] },
                                            "border": {
                                                "left": sp.border[0],
                                                "bottom": sp.border[1],
                                                "right": sp.border[2],
                                                "top": sp.border[3]
                                            },
                                            "nineSlice": is_nine,
                                            "pixelsPerUnit": sp.pixels_to_units
                                        });
                                        if let Some(ref css) = css_hint {
                                            frame_obj["borderImageCss"] = json!(css);
                                        }
                                        spritesheet_frames.insert(file_key, frame_obj);
                                        (
                                            "exported".to_owned(),
                                            Some(dest.display().to_string()),
                                            Some(png.len()),
                                            css_hint,
                                            None,
                                        )
                                    }
                                    Err(err) => (
                                        "encode_failed".to_owned(),
                                        None,
                                        None,
                                        None,
                                        Some(err.to_string()),
                                    ),
                                }
                            } else {
                                let css_hint = is_nine.then(|| {
                                    let [l, b, r, t] = sp.border;
                                    crate::mobile_game_assets::build_css_border_image_hint(
                                        "unity",
                                        &sp.name,
                                        cw as i32,
                                        ch as i32,
                                        t.round().max(0.0) as i32,
                                        r.round().max(0.0) as i32,
                                        b.round().max(0.0) as i32,
                                        l.round().max(0.0) as i32,
                                    )
                                    .border_image_css
                                });
                                ("available".to_owned(), None, None, css_hint, None)
                            };
                        sprites.push(ExtractedSprite {
                            source_asset: parsed.name.clone(),
                            path_id: obj.path_id,
                            name: sp.name,
                            atlas_texture: tex.name.clone(),
                            x: cx,
                            y: cy,
                            width: cw,
                            height: ch,
                            pivot: sp.pivot,
                            border: sp.border,
                            is_nine_slice: is_nine,
                            border_image_css,
                            pixels_per_unit: sp.pixels_to_units,
                            status,
                            output_path: out_path,
                            output_bytes: out_bytes,
                            note,
                        });
                    }
                }
            }
        }
    }

    let mut spritesheet_path = None;
    if let Some(ref dir) = spr_dir
        && !spritesheet_frames.is_empty()
    {
        let sheet_file = dir.join("spritesheet.json");
        let sheet = json!({
            "meta": {
                "generator": "Cuts Anything",
                "unity_version": unity_version,
                "frame_count": spritesheet_frames.len()
            },
            "frames": spritesheet_frames
        });
        fs::write(&sheet_file, serde_json::to_string_pretty(&sheet)?)?;
        spritesheet_path = Some(sheet_file.display().to_string());
    }

    let mut scriptable_objects_path = None;
    let mut scriptable_objects_exported = 0usize;
    if let Some(ref dir) = data_dir
        && !scriptable_objects.is_empty()
    {
        let so_file = dir.join("scriptable-objects.json");
        scriptable_objects_exported = scriptable_objects.len();
        fs::write(&so_file, serde_json::to_string_pretty(&scriptable_objects)?)?;
        scriptable_objects_path = Some(so_file.display().to_string());
    }

    // Resolve cross-bundle external CAB MeshFilter links & RectTransform UI layout nodes.
    let mut external_mesh_links = Vec::new();
    for (go_key, mesh_key) in &go_to_mesh {
        if go_key.0 != mesh_key.0
            && let Some((mesh_name, mesh_bundle)) = mesh_meta.get(mesh_key)
        {
            external_mesh_links.push(ExternalMeshLink {
                prefab_bundle: go_bundle.get(go_key).cloned().unwrap_or_default(),
                prefab_cab: go_key.0.clone(),
                game_object: go_names
                    .get(go_key)
                    .cloned()
                    .unwrap_or_else(|| format!("go_{}", go_key.1)),
                mesh_cab: mesh_key.0.clone(),
                mesh_bundle: mesh_bundle.clone(),
                mesh_path_id: mesh_key.1,
                mesh_name: mesh_name.clone(),
                glb_path: glb_path_by_mesh_key.get(mesh_key).cloned(),
            });
        }
    }
    external_mesh_links.sort_by(|a, b| {
        a.prefab_bundle
            .cmp(&b.prefab_bundle)
            .then_with(|| a.game_object.cmp(&b.game_object))
            .then_with(|| a.mesh_name.cmp(&b.mesh_name))
    });
    let external_mesh_links_resolved = external_mesh_links.len();
    external_mesh_links.truncate(cap);

    let mut go_to_ui_sprite: HashMap<(String, i64), (String, [f32; 4])> = HashMap::new();
    let mut go_to_btn_sprites: HashMap<(String, i64), Vec<String>> = HashMap::new();
    if !sprite_meta.is_empty() {
        let rect_go_set: HashSet<(String, i64)> = rect_to_go.values().cloned().collect();
        for (pf_idx, go_key, oi) in ui_mb_payloads {
            if !rect_go_set.contains(&go_key) {
                continue;
            }
            let parsed = &parsed_files[pf_idx];
            let obj = &parsed.objects[oi];
            let pptr_sz = if parsed.version >= 14 {
                12usize
            } else {
                8usize
            };
            let mut off = pptr_sz + 4 + pptr_sz; // m_GameObject + m_Enabled + m_Script
            if r_aligned_str(obj.payload, &mut off, parsed.big_endian).is_some() {
                let hits = find_all_known_sprite_pptrs(obj.payload, off, parsed, &sprite_meta, 6);
                if let Some(first) = hits.first() {
                    go_to_ui_sprite
                        .entry(go_key.clone())
                        .or_insert_with(|| first.clone());
                    if hits.len() > 1 {
                        let entry = go_to_btn_sprites.entry(go_key).or_default();
                        for (sname, _) in hits {
                            if !entry.contains(&sname) {
                                entry.push(sname);
                            }
                        }
                    }
                }
            }
        }
        for (pf_idx, go_key, oi) in sr_payloads {
            if go_to_ui_sprite.contains_key(&go_key) {
                continue;
            }
            let parsed = &parsed_files[pf_idx];
            let obj = &parsed.objects[oi];
            let pptr_sz = if parsed.version >= 14 {
                12usize
            } else {
                8usize
            };
            if let Some(hit) = find_known_sprite_pptr(obj.payload, pptr_sz, parsed, &sprite_meta) {
                go_to_ui_sprite.insert(go_key, hit);
            }
        }
    }

    let mut ui_rect_nodes = Vec::new();
    for (pf_idx, rt_pid, layout) in rect_layouts {
        let parsed = &parsed_files[pf_idx];
        let go_key = (
            resolve_pptr_asset(parsed, layout.game_object.0),
            layout.game_object.1,
        );
        let parent_go = if layout.father.1 != 0 {
            let fkey = (resolve_pptr_asset(parsed, layout.father.0), layout.father.1);
            rect_to_go
                .get(&fkey)
                .and_then(|pgo| go_names.get(pgo).cloned())
        } else {
            None
        };
        let (sprite_name, nine_slice_border, border_image_css) = match go_to_ui_sprite.get(&go_key)
        {
            Some((sn, bd)) => {
                let css = bd.iter().any(|&v| v > 0.0).then(|| {
                    crate::mobile_game_assets::build_css_border_image_hint(
                        "unity_hud",
                        sn,
                        layout.size_delta[0].round() as i32,
                        layout.size_delta[1].round() as i32,
                        bd[3].round().max(0.0) as i32,
                        bd[2].round().max(0.0) as i32,
                        bd[1].round().max(0.0) as i32,
                        bd[0].round().max(0.0) as i32,
                    )
                    .border_image_css
                });
                (Some(sn.clone()), Some(*bd), css)
            }
            None => (None, None, None),
        };
        let button_sprites = go_to_btn_sprites.remove(&go_key).unwrap_or_default();
        ui_rect_nodes.push(ExtractedUiRectNode {
            source_bundle: parsed.bundle_source.clone(),
            source_cab: parsed.name.clone(),
            game_object: go_names
                .get(&go_key)
                .cloned()
                .unwrap_or_else(|| format!("go_{}", go_key.1)),
            path_id: rt_pid,
            parent_go,
            anchor_min: layout.anchor_min,
            anchor_max: layout.anchor_max,
            anchored_position: layout.anchored_position,
            size_delta: layout.size_delta,
            pivot: layout.pivot,
            sprite_name,
            nine_slice_border,
            border_image_css,
            button_sprites,
        });
    }
    let ui_rect_nodes_recovered = ui_rect_nodes.len();
    ui_rect_nodes.truncate(cap);

    // Parse ParticleSystemRenderer (199) materials/sprites & ParticleSystem (198) burst params.
    let mut go_to_ps_mat: HashMap<(String, i64), (Option<String>, Option<String>)> = HashMap::new();
    for (pf_idx, oi) in psr_payloads {
        let parsed = &parsed_files[pf_idx];
        let obj = &parsed.objects[oi];
        let mut p = 0usize;
        if let Some(go) = r_pptr(obj.payload, &mut p, parsed.version, parsed.big_endian)
            && go.1 != 0
        {
            let go_key = (resolve_pptr_asset(parsed, go.0), go.1);
            let mut mat_name = None;
            let mut spr_name = None;
            let max_fid = parsed.externals.len() as i32;
            let mut cur = p;
            while cur + 12 <= obj.payload.len() && mat_name.is_none() {
                let mut q = cur;
                if let Some((fid, pid)) =
                    r_pptr(obj.payload, &mut q, parsed.version, parsed.big_endian)
                    && fid >= 0
                    && fid <= max_fid
                    && pid != 0
                {
                    let key = (resolve_pptr_asset(parsed, fid), pid);
                    if let Some((_, mat, mat_exts)) = parsed_materials.get(&key) {
                        mat_name = Some(mat.name.clone());
                        if let Some((tfid, tpid)) = mat.tex_pptr {
                            let tasset = if tfid == 0 {
                                key.0.clone()
                            } else {
                                mat_exts
                                    .get((tfid as usize).saturating_sub(1))
                                    .cloned()
                                    .unwrap_or_default()
                            };
                            if let Some(tc) = tex_cache.get(&(tasset, tpid)) {
                                spr_name = Some(tc.name.clone());
                            }
                        }
                    } else if spr_name.is_none()
                        && let Some((sn, _)) = sprite_meta.get(&key)
                    {
                        spr_name = Some(sn.clone());
                    }
                }
                cur += 4;
            }
            if mat_name.is_some() || spr_name.is_some() {
                go_to_ps_mat.insert(go_key, (mat_name, spr_name));
            }
        }
    }

    let mut particle_systems = Vec::new();
    for (pf_idx, oi) in ps_payloads {
        let parsed = &parsed_files[pf_idx];
        let obj = &parsed.objects[oi];
        let tt = parsed
            .type_trees
            .get(obj.type_index)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if let Some(mut ps) = parse_particle_system_object(
            &parsed.name,
            obj.path_id,
            obj.payload,
            tt,
            parsed.version,
            parsed.big_endian,
        ) {
            let mut p = 0usize;
            if let Some(go) = r_pptr(obj.payload, &mut p, parsed.version, parsed.big_endian) {
                let go_key = (resolve_pptr_asset(parsed, go.0), go.1);
                if let Some(gn) = go_names.get(&go_key) {
                    ps.game_object_name = gn.clone();
                }
                if let Some((m, s)) = go_to_ps_mat.get(&go_key) {
                    ps.renderer_material = m.clone();
                    ps.renderer_sprite = s.clone();
                }
            }
            particle_systems.push(ps);
        }
    }
    let particle_systems_found = particle_systems.len();
    particle_systems.truncate(cap);

    let mut external_cab_links_path = None;
    let mut ui_layouts_path = None;
    let mut hud_layouts_path = None;
    let mut particles_path = None;
    if let Some(out) = output_dir {
        let ddir = out.join("data");
        if !external_mesh_links.is_empty() {
            fs::create_dir_all(&ddir)?;
            let f = ddir.join("external-cab-links.json");
            fs::write(&f, serde_json::to_string_pretty(&external_mesh_links)?)?;
            external_cab_links_path = Some(f.display().to_string());
        }
        if !ui_rect_nodes.is_empty() {
            fs::create_dir_all(&ddir)?;
            let f = ddir.join("ui-layouts.json");
            fs::write(&f, serde_json::to_string_pretty(&ui_rect_nodes)?)?;
            ui_layouts_path = Some(f.display().to_string());

            let hf = out.join("hud-layout.json");
            let hud_doc = json!({
                "unity_version": unity_version,
                "node_count": ui_rect_nodes.len(),
                "nodes": ui_rect_nodes,
            });
            fs::write(&hf, serde_json::to_string_pretty(&hud_doc)?)?;
            hud_layouts_path = Some(hf.display().to_string());
        }
        if !particle_systems.is_empty() {
            let fxdir = out.join("fx");
            fs::create_dir_all(&fxdir)?;
            let pf = fxdir.join("particles.json");
            fs::write(&pf, serde_json::to_string_pretty(&particle_systems)?)?;
            particles_path = Some(pf.display().to_string());
        }
    }

    let mut report = UnityMediaReport {
        status: if loaded
            .source_entries
            .iter()
            .any(|entry| entry.status == "read_failed")
        {
            "partial".to_owned()
        } else {
            "complete".to_owned()
        },
        source_kind: loaded.source_kind,
        source_entries: loaded.source_entries,
        class_format_coverage: build_class_format_coverage(
            &parsed_files,
            &textures,
            &sprites,
            &audio,
            &text_assets,
            &fonts,
            &meshes,
        ),
        unity_version,
        serialized_files_scanned: parsed_files.len(),
        streams_loaded: loaded.streams.len(),
        textures_found,
        textures_exported,
        textures_unsupported,
        sprites_found,
        sprites_exported,
        audio_found,
        audio_exported,
        text_assets_found,
        text_assets_exported,
        fonts_found,
        fonts_exported,
        meshes_found,
        meshes_exported,
        scriptable_objects_exported,
        external_mesh_links_resolved,
        ui_rect_nodes_recovered,
        particle_systems_found,
        textures,
        sprites,
        audio,
        text_assets,
        fonts,
        meshes,
        external_mesh_links,
        ui_rect_nodes,
        particle_systems,
        output_dir: output_dir.map(|p| p.display().to_string()),
        spritesheet_path,
        scriptable_objects_path,
        external_cab_links_path,
        ui_layouts_path,
        hud_layouts_path,
        particles_path,
        manifest_path: None,
    };

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        let manifest = out.join("manifest.json");
        report.manifest_path = Some(manifest.display().to_string());
        fs::write(&manifest, serde_json::to_string_pretty(&report)?)?;
    }

    Ok(report)
}

/// Fuzz entry point for FSB5 IMA ADPCM decoder and Ogg page framing helpers.
pub fn fuzz_probe_fsb5_adpcm_vorbis(bytes: &[u8]) {
    for ch in [1usize, 2, 6, 8] {
        let _ = decode_fsb5_ima_adpcm_to_pcm16(bytes, ch);
    }
    let _ = extract_fsb5_vorbis_setup_crc32(bytes);
    let _ = build_ogg_page(0, 0, 1, 0, &[bytes]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_aligned_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }

    fn build_unity6_texture2d_payload(
        name: &str,
        width: u32,
        height: u32,
        format_id: i32,
        pixels: &[u8],
    ) -> Vec<u8> {
        let mut p = Vec::new();
        push_aligned_str(&mut p, name);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&(width as i32).to_le_bytes());
        p.extend_from_slice(&(height as i32).to_le_bytes());
        p.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
        p.extend_from_slice(&0i32.to_le_bytes());
        p.extend_from_slice(&format_id.to_le_bytes());
        p.extend_from_slice(&1i32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        push_aligned_str(&mut p, "");
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0i32.to_le_bytes());
        p.extend_from_slice(&1i32.to_le_bytes());
        p.extend_from_slice(&2i32.to_le_bytes());
        for v in [1u32, 1, 0, 1, 1, 1, 6, 1] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
        p.extend_from_slice(pixels);
        while p.len() % 4 != 0 {
            p.push(0);
        }
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p
    }

    fn build_sprite_payload(name: &str, tex_path_id: i64, rect: [f32; 4]) -> Vec<u8> {
        let mut p = Vec::new();
        push_aligned_str(&mut p, name);
        for f in rect {
            p.extend_from_slice(&f.to_le_bytes());
        }
        for f in [0.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 100.0, 0.5, 0.5] {
            p.extend_from_slice(&f.to_le_bytes());
        }
        p.extend_from_slice(&1u32.to_le_bytes()); // extrude
        p.extend_from_slice(&0u32.to_le_bytes()); // isPolygon
        p.extend_from_slice(&[0u8; 24]); // m_RenderDataKey
        p.extend_from_slice(&0u32.to_le_bytes()); // m_AtlasTags
        p.extend_from_slice(&0i32.to_le_bytes()); // m_SpriteAtlas.fid
        p.extend_from_slice(&0i64.to_le_bytes()); // m_SpriteAtlas.pid
        p.extend_from_slice(&0i32.to_le_bytes()); // m_RD.texture.fid
        p.extend_from_slice(&tex_path_id.to_le_bytes()); // m_RD.texture.pid
        p
    }

    fn build_text_asset_payload(name: &str, content: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        push_aligned_str(&mut p, name);
        p.extend_from_slice(&(content.len() as u32).to_le_bytes());
        p.extend_from_slice(content);
        while p.len() % 4 != 0 {
            p.push(0);
        }
        p
    }

    fn build_font_payload(name: &str, font_bytes: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        push_aligned_str(&mut p, name);
        p.extend_from_slice(&[0u8; 32]); // header fields before m_FontData
        p.extend_from_slice(&(font_bytes.len() as u32).to_le_bytes());
        p.extend_from_slice(font_bytes);
        while p.len() % 4 != 0 {
            p.push(0);
        }
        p
    }

    fn build_triangle_mesh_payload(name: &str) -> Vec<u8> {
        let mut p = Vec::new();
        push_aligned_str(&mut p, name);
        p.extend_from_slice(&1u32.to_le_bytes()); // 1 submesh
        // SubMesh (48B): firstByte=0, indexCount=3, topology=0, baseVertex=0, firstVertex=0, vertexCount=3, aabb(24B)
        for v in [0u32, 3, 0, 0, 0, 3] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        p.extend_from_slice(&[0u8; 24]);
        // BlendShapeData (4 empty vecs) + BindPose + BoneHashes + RootBone + BonesAABB + VarWeights = 9*4 = 36B
        p.extend_from_slice(&[0u8; 36]);
        p.extend_from_slice(&[0, 1, 0, 0]); // flags: compression=0, readable=1
        p.extend_from_slice(&0i32.to_le_bytes()); // indexFormat = UInt16
        // IndexBuffer: 3 u16s = 6 bytes, padded to 8
        p.extend_from_slice(&6u32.to_le_bytes());
        for idx in [0u16, 1, 2] {
            p.extend_from_slice(&idx.to_le_bytes());
        }
        p.extend_from_slice(&[0u8; 2]);
        // VertexData: 3 verts, 14 channels (ch0=pos f32x3), 36 bytes
        p.extend_from_slice(&3u32.to_le_bytes());
        p.extend_from_slice(&14u32.to_le_bytes());
        p.extend_from_slice(&[0, 0, 0, 3]); // ch0: stream 0, off 0, f32, dim 3
        for _ in 1..14 {
            p.extend_from_slice(&[0, 0, 0, 0]);
        }
        p.extend_from_slice(&36u32.to_le_bytes());
        for pt in [[0.0f32, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]] {
            for c in pt {
                p.extend_from_slice(&c.to_le_bytes());
            }
        }
        p
    }

    fn build_audioclip_payload(
        name: &str,
        resource: &str,
        offset: u64,
        size: u64,
        comp_fmt: i32,
    ) -> Vec<u8> {
        let mut p = Vec::new();
        push_aligned_str(&mut p, name);
        p.extend_from_slice(&0i32.to_le_bytes());
        p.extend_from_slice(&2i32.to_le_bytes());
        p.extend_from_slice(&44100i32.to_le_bytes());
        p.extend_from_slice(&16i32.to_le_bytes());
        p.extend_from_slice(&1.5f32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0i32.to_le_bytes());
        p.extend_from_slice(&[1, 0, 1, 0]);
        push_aligned_str(&mut p, resource);
        p.extend_from_slice(&offset.to_le_bytes());
        p.extend_from_slice(&size.to_le_bytes());
        p.extend_from_slice(&comp_fmt.to_le_bytes());
        p
    }

    fn build_v22_serialized_file(objects: &[(i32, i64, Vec<u8>)]) -> Vec<u8> {
        let mut meta = Vec::new();
        meta.extend_from_slice(b"6000.0.40f1\0");
        meta.extend_from_slice(&20i32.to_le_bytes());
        meta.push(0);

        let mut unique_cids = Vec::new();
        for (cid, _, _) in objects {
            if !unique_cids.contains(cid) {
                unique_cids.push(*cid);
            }
        }
        meta.extend_from_slice(&(unique_cids.len() as i32).to_le_bytes());
        for &cid in &unique_cids {
            meta.extend_from_slice(&cid.to_le_bytes());
            meta.push(0);
            meta.extend_from_slice(&(-1i16).to_le_bytes());
            meta.extend_from_slice(&[0u8; 16]);
        }

        meta.extend_from_slice(&(objects.len() as i32).to_le_bytes());
        while meta.len() % 4 != 0 {
            meta.push(0);
        }

        let mut data_blob = Vec::new();
        for (cid, path_id, payload) in objects {
            while meta.len() % 4 != 0 {
                meta.push(0);
            }
            let type_idx = unique_cids.iter().position(|c| c == cid).unwrap() as i32;
            let byte_start = data_blob.len() as u64;
            meta.extend_from_slice(&path_id.to_le_bytes());
            meta.extend_from_slice(&byte_start.to_le_bytes());
            meta.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            meta.extend_from_slice(&type_idx.to_le_bytes());
            data_blob.extend_from_slice(payload);
            while data_blob.len() % 8 != 0 {
                data_blob.push(0);
            }
        }
        meta.extend_from_slice(&0i32.to_le_bytes());
        meta.extend_from_slice(&0i32.to_le_bytes());

        let data_off = (48 + meta.len() + 15) & !15;
        let total_size = data_off + data_blob.len();
        let mut out = vec![0u8; total_size];
        out[8..12].copy_from_slice(&22u32.to_be_bytes());
        out[16] = 0;
        out[20..24].copy_from_slice(&(meta.len() as u32).to_be_bytes());
        out[24..32].copy_from_slice(&(total_size as u64).to_be_bytes());
        out[32..40].copy_from_slice(&(data_off as u64).to_be_bytes());
        out[48..48 + meta.len()].copy_from_slice(&meta);
        out[data_off..data_off + data_blob.len()].copy_from_slice(&data_blob);
        out
    }

    #[test]
    fn extracts_all_unity_media_types_from_unity_web_data() {
        let mut rgba = Vec::new();
        for y in 0..4u8 {
            for _ in 0..4u8 {
                rgba.extend_from_slice(if y < 2 {
                    &[255, 0, 0, 255]
                } else {
                    &[0, 0, 255, 255]
                });
            }
        }
        let dxt5_block: [u8; 16] = [
            0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x07, 0xe0, 0x07, 0x00, 0x00,
            0x00, 0x00,
        ];
        // Valid 16-byte BC7 mode 6 solid block (bit 6 set = 0x40)
        let bc7_block: [u8; 16] = [
            0x40, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
        ];

        let fake_m4a = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom";
        let fake_pcm = [0u8; 32];
        // Synthetic FSB5 FADPCM container (60B header + 280B stereo frame)
        let mut fake_fsb = vec![0u8; 60 + 280];
        fake_fsb[0..4].copy_from_slice(b"FSB5");
        fake_fsb[4..8].copy_from_slice(&1u32.to_le_bytes()); // ver=1
        fake_fsb[8..12].copy_from_slice(&1u32.to_le_bytes()); // num_samples=1
        fake_fsb[20..24].copy_from_slice(&280u32.to_le_bytes()); // data_size=280
        fake_fsb[24..28].copy_from_slice(&16u32.to_le_bytes()); // mode=FADPCM

        let mut res_stream = Vec::new();
        res_stream.extend_from_slice(fake_m4a);
        let pcm_off = res_stream.len() as u64;
        res_stream.extend_from_slice(&fake_pcm);
        let fsb_off = res_stream.len() as u64;
        res_stream.extend_from_slice(&fake_fsb);

        // Minimal synthetic TTF payload (>= 1024 bytes, 12 tables)
        let mut fake_ttf = vec![0u8; 1200];
        fake_ttf[0..4].copy_from_slice(b"\x00\x01\x00\x00");
        fake_ttf[4..6].copy_from_slice(&12u16.to_be_bytes());

        let sf = build_v22_serialized_file(&[
            (
                28,
                101,
                build_unity6_texture2d_payload("HeroAtlas", 4, 4, 4, &rgba),
            ),
            (
                28,
                102,
                build_unity6_texture2d_payload("GreenBadge", 4, 4, 12, &dxt5_block),
            ),
            (
                28,
                103,
                build_unity6_texture2d_payload("Bc7Tile", 4, 4, 25, &bc7_block),
            ),
            (
                213,
                150,
                build_sprite_payload("HeroIcon", 101, [1.0, 1.0, 2.0, 2.0]),
            ),
            (
                49,
                160,
                build_text_asset_payload("levels", br#"{"level":1,"hp":100}"#),
            ),
            (128, 170, build_font_payload("UiFont", &fake_ttf)),
            (43, 180, build_triangle_mesh_payload("SimpleTri")),
            (
                83,
                201,
                build_audioclip_payload(
                    "ClickSfx",
                    "sharedassets0.resource",
                    0,
                    fake_m4a.len() as u64,
                    7,
                ),
            ),
            (
                83,
                202,
                build_audioclip_payload(
                    "BeepPcm",
                    "sharedassets0.resource",
                    pcm_off,
                    fake_pcm.len() as u64,
                    0,
                ),
            ),
            (
                83,
                203,
                build_audioclip_payload(
                    "FadpcmSfx",
                    "sharedassets0.resource",
                    fsb_off,
                    fake_fsb.len() as u64,
                    2,
                ),
            ),
        ]);

        let webdata = unity_webgl::build_sample_unity_web_data(&[
            ("sharedassets0.assets", &sf),
            ("sharedassets0.resource", &res_stream),
        ]);

        let root = crate::store::trust::tests::scratch("unity-media-v2");
        let staging = crate::store::Materialization::new(&root).unwrap();
        let dir = staging.directory();
        let bundle_path = dir.join("game.data");
        let out_dir = dir.join("exported");
        fs::write(&bundle_path, &webdata).unwrap();

        let report = extract_unity_media(
            &bundle_path,
            Some(&out_dir),
            &ExtractMediaOptions::default(),
        )
        .unwrap();
        assert_eq!(report.status, "complete");
        assert_eq!(report.textures_exported, 3);
        assert_eq!(report.sprites_exported, 1);
        assert!(report.spritesheet_path.is_some());
        assert_eq!(report.text_assets_exported, 1);
        assert_eq!(report.text_assets[0].extension, "json");
        assert_eq!(report.fonts_exported, 1);
        assert_eq!(report.fonts[0].format, "ttf");
        assert_eq!(report.meshes_exported, 1);
        assert_eq!(report.meshes[0].vertex_count, 3);
        assert_eq!(report.meshes[0].triangle_count, 1);
        let glb = fs::read(report.meshes[0].glb_path.as_ref().unwrap()).unwrap();
        assert_eq!(&glb[0..4], b"glTF");
        assert_eq!(report.audio_exported, 3);
        assert!(
            report.audio[2]
                .output_path
                .as_ref()
                .unwrap()
                .ends_with(".wav")
        );
        assert_eq!(report.audio[2].detected_format, "fsb5_fadpcm_wav");
        let rgba_coverage = report
            .class_format_coverage
            .iter()
            .find(|item| item.class_id == 28 && item.format == "RGBA32")
            .unwrap();
        assert_eq!(rgba_coverage.found, 1);
        assert_eq!(rgba_coverage.exported, 1);
        assert_eq!(
            report
                .class_format_coverage
                .iter()
                .filter(|item| item.class_id == 83)
                .map(|item| item.found)
                .sum::<usize>(),
            3
        );
    }

    #[test]
    fn extracts_sprite_atlas_fmod_bank_and_textured_glb() {
        let rgba = vec![200u8; 8 * 4 * 4];
        let mut key_guid = [0u8; 16];
        key_guid[0..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        // Sprite with tex_path_id = 0 relying on SpriteAtlas m_RenderDataKey
        let mut sp = Vec::new();
        push_aligned_str(&mut sp, "PackedIcon");
        for f in [0.0f32, 0.0, 2.0, 4.0] {
            sp.extend_from_slice(&f.to_le_bytes());
        }
        for f in [0.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 100.0, 0.5, 0.5] {
            sp.extend_from_slice(&f.to_le_bytes());
        }
        sp.extend_from_slice(&1u32.to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes());
        sp.extend_from_slice(&key_guid);
        sp.extend_from_slice(&21300000i64.to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes());
        sp.extend_from_slice(&0i32.to_le_bytes());
        sp.extend_from_slice(&0i64.to_le_bytes());
        sp.extend_from_slice(&0i32.to_le_bytes());
        sp.extend_from_slice(&0i64.to_le_bytes()); // tex_path_id == 0!

        // SpriteAtlas mapping key -> Texture2D pid=101, rect=[0,0,4,2], Rot90CW (rot=4 -> settingsRaw=0x13)
        let mut atlas = Vec::new();
        push_aligned_str(&mut atlas, "UiAtlas");
        atlas.extend_from_slice(&0u32.to_le_bytes()); // m_PackedSprites
        atlas.extend_from_slice(&0u32.to_le_bytes()); // m_PackedSpriteNamesToIndex
        atlas.extend_from_slice(&1u32.to_le_bytes()); // m_RenderDataMap count = 1
        atlas.extend_from_slice(&key_guid);
        atlas.extend_from_slice(&21300000i64.to_le_bytes());
        atlas.extend_from_slice(&0i32.to_le_bytes());
        atlas.extend_from_slice(&101i64.to_le_bytes()); // texture pid=101
        atlas.extend_from_slice(&0i32.to_le_bytes());
        atlas.extend_from_slice(&0i64.to_le_bytes()); // alphaTexture
        for f in [0.0f32, 0.0, 4.0, 2.0] {
            atlas.extend_from_slice(&f.to_le_bytes());
        }
        atlas.extend_from_slice(&[0u8; 36]); // texRectOffset(8) + atlasRectOffset(8) + uvTransform(16) + downscale(4)
        atlas.extend_from_slice(&0x13u32.to_le_bytes()); // settingsRaw: rot=4 (Rot90CW)
        atlas.extend_from_slice(&0u32.to_le_bytes()); // secondaryTextures

        // Material pid=301 referencing _MainTex -> pid=101 and _Color -> [0.8, 0.5, 0.2, 1.0]
        let mut mat = Vec::new();
        push_aligned_str(&mut mat, "HeroMat");
        push_aligned_str(&mut mat, "_MainTex");
        mat.extend_from_slice(&0i32.to_le_bytes());
        mat.extend_from_slice(&101i64.to_le_bytes());
        push_aligned_str(&mut mat, "_Color");
        for c in [0.8f32, 0.5, 0.2, 1.0] {
            mat.extend_from_slice(&c.to_le_bytes());
        }

        // MeshFilter pid=401: GO=(0,500), Mesh=(0,180)
        let mut mf = Vec::new();
        mf.extend_from_slice(&0i32.to_le_bytes());
        mf.extend_from_slice(&500i64.to_le_bytes());
        mf.extend_from_slice(&0i32.to_le_bytes());
        mf.extend_from_slice(&180i64.to_le_bytes());

        // MeshRenderer pid=402: GO=(0,500), flags(24B), lightmapTiling(16B)+dyn(16B), m_Materials=[Mat(0,301)]
        let mut mr = Vec::new();
        mr.extend_from_slice(&0i32.to_le_bytes());
        mr.extend_from_slice(&500i64.to_le_bytes());
        mr.extend_from_slice(&[0u8; 24]);
        for f in [1.0f32, 1.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0] {
            mr.extend_from_slice(&f.to_le_bytes());
        }
        mr.extend_from_slice(&1u32.to_le_bytes());
        mr.extend_from_slice(&0i32.to_le_bytes());
        mr.extend_from_slice(&301i64.to_le_bytes());

        let sf = build_v22_serialized_file(&[
            (
                28,
                101,
                build_unity6_texture2d_payload("AtlasTex", 8, 4, 4, &rgba),
            ),
            (687_078_895, 197, atlas),
            (213, 151, sp),
            (21, 301, mat),
            (33, 401, mf),
            (23, 402, mr),
            (43, 180, build_triangle_mesh_payload("TexturedTri")),
        ]);
        let webdata = unity_webgl::build_sample_unity_web_data(&[("sharedassets0.assets", &sf)]);

        let root = crate::store::trust::tests::scratch("unity-atlas-fmod-glb");
        let staging = crate::store::Materialization::new(&root).unwrap();
        let dir = staging.directory();
        let bundle_path = dir.join("game.data");
        let out_dir = dir.join("out");
        fs::write(&bundle_path, &webdata).unwrap();

        let report = extract_unity_media(
            &bundle_path,
            Some(&out_dir),
            &ExtractMediaOptions::default(),
        )
        .unwrap();
        assert_eq!(report.sprites_exported, 1);
        // Rot90CW swaps 4x2 -> 2x4 upright!
        assert_eq!(report.sprites[0].width, 2);
        assert_eq!(report.sprites[0].height, 4);
        assert_eq!(report.sprites[0].atlas_texture, "AtlasTex");

        assert_eq!(report.meshes_exported, 1);
        assert!(report.meshes[0].has_material);
        assert!(report.meshes[0].has_texture);
        let glb = fs::read(report.meshes[0].glb_path.as_ref().unwrap()).unwrap();
        let jlen = u32::from_le_bytes(glb[12..16].try_into().unwrap()) as usize;
        let gltf_json: serde_json::Value = serde_json::from_slice(&glb[20..20 + jlen]).unwrap();
        assert_eq!(gltf_json["materials"][0]["name"], "HeroMat");
        assert!(gltf_json["textures"][0]["source"].as_u64().is_some());
        assert_eq!(gltf_json["images"][0]["mimeType"], "image/png");

        // Synthetic FMOD Master.bank with RIFF wrapper + 2-sample named FADPCM FSB5
        let mut bank = b"RIFF\x00\x00\x00\x00FEV ".to_vec();
        let names_blob = b"\x08\x00\x00\x00\x0e\x00\x00\x00shoot\0boom\0\0";
        let shdr_blob = {
            let mut s = Vec::new();
            // sample 0: freq_idx=6 (24000Hz), ch_code=1 (2ch), off=0, samples=256
            let v0: u64 = (6 << 1) | (1 << 5) | (256u64 << 34);
            // sample 1: freq_idx=8 (44100Hz), ch_code=0 (1ch), off=288/32=9 (FSB5 v1 uses 32B units), samples=256
            let v1: u64 = (8 << 1) | (9u64 << 7) | (256u64 << 34);
            s.extend_from_slice(&v0.to_le_bytes());
            s.extend_from_slice(&v1.to_le_bytes());
            s
        };
        let mut data_blob = vec![0u8; 288 + 144];
        data_blob[0] = 0; // valid silence FADPCM frames
        let mut fsb = vec![0u8; 60];
        fsb[0..4].copy_from_slice(b"FSB5");
        fsb[4..8].copy_from_slice(&1u32.to_le_bytes());
        fsb[8..12].copy_from_slice(&2u32.to_le_bytes());
        fsb[12..16].copy_from_slice(&(shdr_blob.len() as u32).to_le_bytes());
        fsb[16..20].copy_from_slice(&(names_blob.len() as u32).to_le_bytes());
        fsb[20..24].copy_from_slice(&(data_blob.len() as u32).to_le_bytes());
        fsb[24..28].copy_from_slice(&16u32.to_le_bytes()); // FADPCM
        bank.extend_from_slice(&fsb);
        bank.extend_from_slice(&shdr_blob);
        bank.extend_from_slice(names_blob);
        bank.extend_from_slice(&data_blob);

        let bank_path = dir.join("Master.bank");
        fs::write(&bank_path, &bank).unwrap();
        let clips = extract_fmod_bank_audio(&bank_path, Some(&out_dir), 50).unwrap();
        assert_eq!(clips.len(), 2);
        assert_eq!(clips[0].name, "shoot");
        assert_eq!(clips[0].channels, 2);
        assert_eq!(clips[0].frequency, 24000);
        assert_eq!(clips[0].detected_format, "fmod_fsb5_fadpcm_wav");
        assert_eq!(clips[1].name, "boom");
        assert_eq!(clips[1].channels, 1);
        assert_eq!(clips[1].frequency, 44100);
        assert!(clips[1].output_path.as_ref().unwrap().ends_with("boom.wav"));
    }

    #[test]
    fn reassembles_split_entries_and_detects_hash_data_in_xapk() {
        assert!(is_unity_level_entry("assets/bin/data/level0"));
        assert!(is_unity_level_entry("assets/bin/data/level12.split3"));
        assert!(!is_unity_level_entry("assets/textures/level_bg.png"));
        assert!(is_unity_data_hash_entry(
            "assets/bin/data/00000000000000000000000000000000"
        ));
        assert!(!is_unity_data_hash_entry(
            "assets/other/00000000000000000000000000000000"
        ));

        let dir = crate::oss_resolver::create_scoped_temp_dir("unity_media_xapk_split").unwrap();
        let make_zip = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let opts = zip::write::SimpleFileOptions::default();
                for (name, data) in entries {
                    zw.start_file(*name, opts).unwrap();
                    zw.write_all(data).unwrap();
                }
                zw.finish().unwrap();
            }
            cur.into_inner()
        };

        // Build a minimal valid v22 SerializedFile with 0 objects split into 2 halves.
        let mut sf = vec![0u8; 64];
        sf[8..12].copy_from_slice(&22u32.to_be_bytes()); // version = 22
        sf[24..32].copy_from_slice(&64u64.to_be_bytes()); // fileSize = 64
        sf[32..40].copy_from_slice(&64u64.to_be_bytes()); // dataOffset = 64
        sf[48..59].copy_from_slice(b"6000.0.1f1\0");
        let mid = sf.len() / 2;
        let pack_apk = make_zip(&[
            ("assets/bin/Data/sharedassets2.assets.split0", &sf[..mid]),
            ("assets/bin/Data/sharedassets2.assets.split1", &sf[mid..]),
            ("assets/bin/Data/00000000000000000000000000000000", &sf),
        ]);
        let mut sf_other = sf.clone();
        sf_other[48..59].copy_from_slice(b"6000.0.2f1\0");
        let other_apk = make_zip(&[
            (
                "assets/bin/Data/sharedassets2.assets.split0",
                &sf_other[..mid],
            ),
            (
                "assets/bin/Data/sharedassets2.assets.split1",
                &sf_other[mid..],
            ),
        ]);
        let xapk = make_zip(&[
            ("UnityDataAssetPack.apk", &pack_apk),
            ("AddressablesAssetPack.apk", &other_apk),
        ]);
        let xapk_path = dir.path().join("split_test.xapk");
        fs::write(&xapk_path, &xapk).unwrap();

        let loaded = load_unity_media_sources(&xapk_path).unwrap();
        assert_eq!(loaded.source_kind, "split_apk_archive");
        let names: Vec<&str> = loaded
            .serialized_files
            .iter()
            .map(|b| b.cab_key.as_str())
            .collect();
        assert!(names.contains(&"sharedassets2.assets"));
        assert!(names.contains(&"00000000000000000000000000000000"));
        assert!(
            names
                .iter()
                .any(|name| name.starts_with("sharedassets2.assets@"))
        );
        assert!(loaded.serialized_files.iter().any(|blob| {
            blob.bundle_source
                .starts_with("AddressablesAssetPack.apk::assets/bin/data/sharedassets2.assets")
        }));
        assert_eq!(loaded.source_entries.len(), 5);
        assert!(
            loaded
                .source_entries
                .iter()
                .all(|entry| entry.status == "read")
        );
    }

    #[test]
    fn scopes_duplicate_resource_streams_to_asset_pack() {
        let mut streams = BTreeMap::new();
        store_stream(
            &mut streams,
            "UnityDataAssetPack.apk::level.bundle",
            "sharedassets0.resource".to_owned(),
            b"from-data-pack".to_vec(),
        );
        store_stream(
            &mut streams,
            "AddressablesAssetPack.apk::scene.bundle",
            "sharedassets0.resource".to_owned(),
            b"from-addressables".to_vec(),
        );
        assert_eq!(
            find_stream(
                &streams,
                "AddressablesAssetPack.apk::scene.bundle::CAB-test",
                "sharedassets0.resource"
            ),
            Some(b"from-addressables".as_slice())
        );
        assert_eq!(
            find_stream(
                &streams,
                "UnityDataAssetPack.apk::level.bundle::CAB-test",
                "sharedassets0.resource"
            ),
            Some(b"from-data-pack".as_slice())
        );
    }

    #[test]
    fn decodes_fsb5_ima_adpcm_png_roundtrip_and_ogg_page_crc() {
        // 1. FSB5 mode 7 IMA-ADPCM mono & stereo blocks (36 * ch bytes -> 65 * ch * 2 PCM bytes)
        for ch in [1usize, 2usize] {
            let mut blk = vec![0u8; 36 * ch];
            for c in 0..ch {
                blk[c * 4..c * 4 + 2].copy_from_slice(&1000i16.to_le_bytes());
                blk[c * 4 + 2] = 10;
            }
            let pcm = decode_fsb5_ima_adpcm_to_pcm16(&blk, ch).unwrap();
            assert_eq!(pcm.len(), 65 * ch * 2);
            let mut fsb = vec![0u8; 60 + blk.len()];
            fsb[0..4].copy_from_slice(b"FSB5");
            fsb[4..8].copy_from_slice(&1u32.to_le_bytes());
            fsb[8..12].copy_from_slice(&1u32.to_le_bytes());
            fsb[20..24].copy_from_slice(&(blk.len() as u32).to_le_bytes());
            fsb[24..28].copy_from_slice(&7u32.to_le_bytes());
            fsb[60..].copy_from_slice(&blk);
            let clip = ParsedAudioClip {
                name: "sfx".into(),
                channels: ch as i32,
                frequency: 44100,
                bits_per_sample: 16,
                length_seconds: 0.01,
                resource_source: String::new(),
                resource_offset: 0,
                resource_size: 0,
                compression_format: 1,
                inline_bytes: Some(fsb.clone()),
            };
            let (ext, fmt, _, wav) = prepare_audio_export(&clip, &fsb);
            assert_eq!(ext, "wav");
            assert_eq!(fmt, "fsb5_ima_adpcm_wav");
            assert_eq!(&wav[0..4], b"RIFF");
            assert_eq!(&wav[8..12], b"WAVE");
            assert_eq!(wav.len(), 44 + 65 * ch * 2);
        }

        // 2. PNG encode -> decode round-trip (4x4 RGBA)
        let mut rgba = Vec::with_capacity(4 * 4 * 4);
        for i in 0..16u8 {
            rgba.extend_from_slice(&[i * 16, 255 - i * 16, i * 8, 200]);
        }
        let png = encode_rgba8_png(4, 4, &rgba).unwrap();
        let (w, h, decoded) = decode_rgba8_png(&png).unwrap();
        assert_eq!((w, h), (4, 4));
        assert_eq!(decoded, rgba);

        // 3. OggS page framing & CRC verification
        let page = build_ogg_page(0x1122_3344, 0, 2, 0, &[b"\x01vorbis"]);
        assert_eq!(&page[0..4], b"OggS");
        assert_eq!(page[26], 1);
        assert_eq!(page[27], 7);
        let stored_crc = u32::from_le_bytes(page[22..26].try_into().unwrap());
        let mut zeroed = page.clone();
        zeroed[22..26].copy_from_slice(&[0; 4]);
        assert_eq!(stored_crc, ogg_crc32(&zeroed));
    }
}

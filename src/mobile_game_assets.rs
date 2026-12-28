//! Clean-room safe-Rust decoders for common mobile/3D game asset formats:
//! - `BLK\x1a` v3 multi-frame Zstd container + `DDS` (ASTC `as44..ascc`, BC1..BC7,
//!   ETC1/ETC2, DX10, uncompressed) -> RGBA8 PNG + `<Frames>` XML sprite slicer
//!   (plus inventory reporting for `BLK\x1a` v4 encrypted and `PLXE` XML blobs).
//! - `BIN1` NUL-delimited binary XML -> UTF-8 XML + `<TextureAtlas>` manifest +
//!   `<Scene>` / `.prefab` 9-slice `Insets` & half-mirror ribbon detector.
//! - `FGUI` (`.fui` v1..v7+ BE) UI package parser + raw ARM `.astc` (`13 ab a1 5c`)
//!   decoder & sprite slicer + Cocos `.csb` FlatBuffers UI + `.blu` voxel blueprint
//!   -> JSON & Wavefront `.obj`.
//! - `YPM\x07` (gzip -> 11-chunk varint / parallelogram / octahedral / affine-residual)
//!   3D model + embedded Chunk-10 PNG/JPEG texture decoder -> binary glTF 2.0 `.glb`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`), zero new external crates.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use quick_xml::Reader as XmlReader;
use quick_xml::events::{BytesStart, Event};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zip::ZipArchive;

use crate::flatbuffers_recover;
use crate::split_apk;
use crate::unity_media::{bgra_u32_to_rgba8, encode_rgba8_png};

const MAX_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_UNCOMP_BYTES: usize = 128 * 1024 * 1024;
const MAX_TEXTURE_DIM: u32 = 16_384;
const MAX_BIN1_DEPTH: usize = 128;
const MAX_YPM_VERTS: usize = 1_000_000;
const MAX_YPM_INDICES: usize = 6_000_000;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const RAW_ASTC_MAGIC: [u8; 4] = [0x13, 0xab, 0xa1, 0x5c];

fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u16_be(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn i32_be(b: &[u8], off: usize) -> Option<i32> {
    u32_be(b, off).map(|v| v as i32)
}

fn sanitize_stem(raw: &str, fallback: &str) -> String {
    let base = raw
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(raw)
        .to_owned();
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(['.', ' ']);
    if trimmed.is_empty() {
        fallback.to_owned()
    } else if trimmed.len() > 110 {
        trimmed[..110].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn norm_path(p: &str) -> String {
    p.replace('\\', "/").to_ascii_lowercase()
}

fn collect_matching_entries<F>(path: &Path, pred: F) -> Result<Vec<(String, Vec<u8>)>>
where
    F: Fn(&str) -> bool,
{
    let mut out = Vec::new();
    if path.is_file() {
        if split_apk::is_split_container_path(path) {
            let vc = split_apk::VirtualSplitContainer::open(path)?;
            let batch = vc.read_entries_batch(|e| pred(&e.virtual_path.to_ascii_lowercase()))?;
            for (_, vp, data) in batch {
                if data.len() <= MAX_FILE_BYTES {
                    out.push((vp, data));
                }
            }
            return Ok(out);
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "apk" || ext == "zip" {
            let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            let mut z =
                ZipArchive::new(f).with_context(|| format!("reading zip {}", path.display()))?;
            for i in 0..z.len() {
                let Ok(mut e) = z.by_index(i) else {
                    continue;
                };
                if e.is_dir() || e.size() > MAX_FILE_BYTES as u64 {
                    continue;
                }
                let Ok(name) = e.name() else {
                    continue;
                };
                let name_owned = name.into_owned();
                if pred(&name_owned.to_ascii_lowercase()) {
                    let mut buf = Vec::new();
                    if e.read_to_end(&mut buf).is_ok() {
                        out.push((name_owned, buf));
                    }
                }
            }
            return Ok(out);
        }
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        out.push((name, bytes));
        return Ok(out);
    }
    ensure!(path.is_dir(), "input path not found: {}", path.display());
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let rel = p
                .strip_prefix(path)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            if pred(&rel.to_ascii_lowercase())
                && let Ok(meta) = fs::metadata(&p)
                && meta.len() <= MAX_FILE_BYTES as u64
                && let Ok(bytes) = fs::read(&p)
            {
                out.push((rel, bytes));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn crop_rgba8_rect(
    src: &[u8],
    sw: u32,
    sh: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    bottom_left_origin: bool,
    rotated_90_cw: bool,
) -> Option<(u32, u32, Vec<u8>)> {
    if w <= 0 || h <= 0 || sw == 0 || sh == 0 {
        return None;
    }
    let rx = x.max(0) as u32;
    let rw = (w as u32).min(sw.saturating_sub(rx));
    let rh = (h as u32).min(sh);
    if rw == 0 || rh == 0 {
        return None;
    }
    let top_y = if bottom_left_origin {
        let yb = y.max(0) as u32;
        sh.saturating_sub(yb.saturating_add(rh))
    } else {
        (y.max(0) as u32).min(sh.saturating_sub(1))
    };
    let ah = rh.min(sh.saturating_sub(top_y));
    if ah == 0 {
        return None;
    }
    let sw_u = sw as usize;
    let rw_u = rw as usize;
    let ah_u = ah as usize;
    let mut raw = Vec::with_capacity(rw_u * ah_u * 4);
    for row in 0..ah_u {
        let sy = top_y as usize + row;
        let off = (sy * sw_u + rx as usize) * 4;
        raw.extend_from_slice(&src[off..off + rw_u * 4]);
    }
    if !rotated_90_cw {
        return Some((rw, ah, raw));
    }
    let nw = ah_u;
    let nh = rw_u;
    let mut rot = vec![0u8; nw * nh * 4];
    for py in 0..ah_u {
        for px in 0..rw_u {
            let s = (py * rw_u + px) * 4;
            let nx = py;
            let ny = rw_u - 1 - px;
            let d = (ny * nw + nx) * 4;
            rot[d..d + 4].copy_from_slice(&raw[s..s + 4]);
        }
    }
    Some((nw as u32, nh as u32, rot))
}

fn non_transparent_pixels(rgba: &[u8]) -> usize {
    rgba.chunks_exact(4).filter(|p| p[3] > 0).count()
}

// ============================================================================
// Gap 1: BLK\x1a Zstd Multi-Frame Container + DDS (ASTC/BCn/ETC/DX10) + <Frames>
// ============================================================================

#[derive(Debug, Clone)]
pub enum BlkDecodeOutcome {
    Decompressed {
        version: u32,
        flags: u32,
        frames: usize,
        bytes: Vec<u8>,
    },
    EncryptedV4 {
        version: u32,
        flags: u32,
        declared_uncompressed: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageExportFlags {
    pub webp: bool,
    pub webp_quality: u8,
    pub trim_fill: Option<f32>,
    pub max_dim: Option<u32>,
    pub mirror_half_ribbons: bool,
    pub full_json: bool,
}

impl Default for ImageExportFlags {
    fn default() -> Self {
        Self {
            webp: false,
            webp_quality: 90,
            trim_fill: None,
            max_dim: None,
            mirror_half_ribbons: false,
            full_json: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CssNineSliceHint {
    pub source: String,
    pub name: String,
    pub width: i32,
    pub height: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub left: i32,
    pub border_image_css: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlkAtlasFrame {
    pub id: String,
    pub path: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    #[serde(default)]
    pub rotated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub non_transparent_pixels: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlkAtlasRecord {
    pub source_dds: String,
    pub source_xml: String,
    pub coords: String,
    pub width: u32,
    pub height: u32,
    pub format: String,
    pub frame_count: usize,
    pub frames: Vec<BlkAtlasFrame>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlkUnpackReport {
    pub status: String,
    #[serde(default)]
    pub blk_total: usize,
    #[serde(default)]
    pub blk_decoded: usize,
    pub blk_dds_total: usize,
    pub blk_dds_decoded: usize,
    pub blk_dds_png_exported: usize,
    pub blk_dds_unsupported: usize,
    #[serde(default)]
    pub dds_supercompressed_r2: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dds_supercompressed_samples: Vec<String>,
    pub blk_bin_total: usize,
    pub blk_bin_decoded: usize,
    #[serde(default)]
    pub blk_other_total: usize,
    #[serde(default)]
    pub blk_other_decoded: usize,
    #[serde(default)]
    pub blk_other_exported: usize,
    #[serde(default)]
    pub spine_skel_decoded: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub blk_decoded_by_ext: BTreeMap<String, usize>,
    pub blk_v4_encrypted: usize,
    pub plxe_encrypted_xml: usize,
    #[serde(default)]
    pub plxe_encrypted_total: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub plxe_by_ext: BTreeMap<String, usize>,
    pub atlas_xml_matched: usize,
    pub atlas_sprites_sliced: usize,
    #[serde(default)]
    pub ribbons_mirrored: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unsupported_formats: BTreeMap<String, usize>,
    #[serde(default)]
    pub atlases_total: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub atlases: Vec<BlkAtlasRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

pub fn decode_blk_bytes(bytes: &[u8]) -> Result<BlkDecodeOutcome> {
    ensure!(
        bytes.len() >= 36 && &bytes[0..4] == b"BLK\x1a",
        "not a BLK\\x1a container"
    );
    let version = u32_le(bytes, 4).unwrap_or(0);
    let flags = u32_le(bytes, 8).unwrap_or(0);
    let declared = u32_le(bytes, 12).unwrap_or(0) as usize;
    if version == 4 || bytes.get(20) == Some(&b'E') && version != 3 {
        return Ok(BlkDecodeOutcome::EncryptedV4 {
            version,
            flags,
            declared_uncompressed: declared,
        });
    }
    let hlen = u32_le(bytes, 32).unwrap_or(0) as usize;
    if hlen < 40 || hlen > bytes.len() || !(hlen - 36).is_multiple_of(4) {
        if version == 3 {
            let search_hi = bytes.len().min(96);
            if let Some(rel) = bytes
                .get(32..search_hi)
                .and_then(|win| win.windows(4).position(|w| w == ZSTD_MAGIC))
            {
                let zpos = 32 + rel;
                let mut dec = ruzstd::decoding::StreamingDecoder::new(&bytes[zpos..])
                    .map_err(|e| anyhow::anyhow!("ruzstd init single-frame: {e}"))?;
                let mut out = Vec::with_capacity(declared.min(4 * 1024 * 1024));
                let mut limited = (&mut dec).take((MAX_UNCOMP_BYTES as u64).saturating_add(1));
                limited
                    .read_to_end(&mut out)
                    .map_err(|e| anyhow::anyhow!("ruzstd decode single-frame: {e}"))?;
                ensure!(
                    out.len() <= MAX_UNCOMP_BYTES,
                    "BLK\\x1a decompressed output exceeds {MAX_UNCOMP_BYTES} bytes"
                );
                if !out.is_empty() || declared == 0 {
                    return Ok(BlkDecodeOutcome::Decompressed {
                        version,
                        flags,
                        frames: 1,
                        bytes: out,
                    });
                }
            }
            bail!("invalid BLK\\x1a v3 header length {hlen}");
        }
        return Ok(BlkDecodeOutcome::EncryptedV4 {
            version,
            flags,
            declared_uncompressed: declared,
        });
    }
    let n_frames = (hlen - 36) / 4;
    if n_frames == 0 {
        bail!("BLK\\x1a v3 container declares zero Zstd frames");
    }
    let mut end_offsets = Vec::with_capacity(n_frames);
    for i in 0..n_frames {
        let eo = u32_le(bytes, 36 + i * 4).context("BLK frame end offset")? as usize;
        if eo > bytes.len() || eo < hlen {
            bail!(
                "BLK\\x1a frame[{i}] end offset {eo} out of bounds ({})",
                bytes.len()
            );
        }
        end_offsets.push(eo);
    }

    let cap = declared.max(64 * 1024).min(MAX_UNCOMP_BYTES);
    let mut out = Vec::with_capacity(cap.min(4 * 1024 * 1024));
    let mut cur = hlen;
    for (fi, eo) in end_offsets.iter().copied().enumerate() {
        let aligned = (cur + 3) & !3;
        let mut fstart = if aligned < eo && bytes.get(aligned..aligned + 4) == Some(&ZSTD_MAGIC) {
            aligned
        } else if cur < eo && bytes.get(cur..cur + 4) == Some(&ZSTD_MAGIC) {
            cur
        } else {
            let search_hi = eo.min(cur.saturating_add(16));
            bytes[cur..search_hi]
                .windows(4)
                .position(|w| w == ZSTD_MAGIC)
                .map(|rel| cur + rel)
                .with_context(|| format!("BLK\\x1a frame[{fi}] missing Zstd magic near {cur}"))?
        };
        if fstart >= eo {
            fstart = cur;
        }
        let frame_slice = &bytes[fstart..eo];
        let mut dec = ruzstd::decoding::StreamingDecoder::new(frame_slice)
            .map_err(|e| anyhow::anyhow!("ruzstd init frame[{fi}]: {e}"))?;
        let remaining = MAX_UNCOMP_BYTES.saturating_sub(out.len()) as u64;
        let mut limited = (&mut dec).take(remaining.saturating_add(1));
        let before = out.len();
        limited
            .read_to_end(&mut out)
            .map_err(|e| anyhow::anyhow!("ruzstd decode frame[{fi}]: {e}"))?;
        ensure!(
            out.len() <= MAX_UNCOMP_BYTES,
            "BLK\\x1a decompressed output exceeds {MAX_UNCOMP_BYTES} bytes"
        );
        if out.len() == before && declared > 0 {
            bail!("BLK\\x1a frame[{fi}] decompressed to zero bytes");
        }
        cur = eo;
    }

    Ok(BlkDecodeOutcome::Decompressed {
        version,
        flags,
        frames: n_frames,
        bytes: out,
    })
}

fn expand_565_rgba(c: u16) -> [u8; 3] {
    let r = ((c >> 11) & 0x1f) as u8;
    let g = ((c >> 5) & 0x3f) as u8;
    let b = (c & 0x1f) as u8;
    [
        (r << 3) | (r >> 2),
        (g << 2) | (g >> 4),
        (b << 3) | (b >> 2),
    ]
}

fn decode_dxt3_bc2(raw: &[u8], w: usize, h: usize) -> Result<Vec<u8>> {
    let bx = w.div_ceil(4);
    let by = h.div_ceil(4);
    ensure!(raw.len() >= bx * by * 16, "truncated DXT3/BC2 payload");
    let mut rgba = vec![0u8; w * h * 4];
    for ty in 0..by {
        for tx in 0..bx {
            let blk = &raw[(ty * bx + tx) * 16..(ty * bx + tx) * 16 + 16];
            let alpha_bits = u64::from_le_bytes(blk[0..8].try_into().unwrap());
            let c0 = u16::from_le_bytes([blk[8], blk[9]]);
            let c1 = u16::from_le_bytes([blk[10], blk[11]]);
            let idx_bits = u32::from_le_bytes(blk[12..16].try_into().unwrap());
            let p0 = expand_565_rgba(c0);
            let p1 = expand_565_rgba(c1);
            let pal = [
                p0,
                p1,
                [
                    ((2 * u16::from(p0[0]) + u16::from(p1[0])) / 3) as u8,
                    ((2 * u16::from(p0[1]) + u16::from(p1[1])) / 3) as u8,
                    ((2 * u16::from(p0[2]) + u16::from(p1[2])) / 3) as u8,
                ],
                [
                    ((u16::from(p0[0]) + 2 * u16::from(p1[0])) / 3) as u8,
                    ((u16::from(p0[1]) + 2 * u16::from(p1[1])) / 3) as u8,
                    ((u16::from(p0[2]) + 2 * u16::from(p1[2])) / 3) as u8,
                ],
            ];
            for py in 0..4usize {
                for px in 0..4usize {
                    let x = tx * 4 + px;
                    let y = ty * 4 + py;
                    if x >= w || y >= h {
                        continue;
                    }
                    let i = py * 4 + px;
                    let ci = ((idx_bits >> (i * 2)) & 3) as usize;
                    let a4 = ((alpha_bits >> (i * 4)) & 0xf) as u8;
                    let o = (y * w + x) * 4;
                    rgba[o] = pal[ci][0];
                    rgba[o + 1] = pal[ci][1];
                    rgba[o + 2] = pal[ci][2];
                    rgba[o + 3] = (a4 << 4) | a4;
                }
            }
        }
    }
    Ok(rgba)
}

fn channel_from_mask(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 255;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let raw = (pixel & mask) >> shift;
    ((u64::from(raw) * 255 + u64::from(max_val) / 2) / u64::from(max_val)).min(255) as u8
}

fn dxgi_astc_dims(dxgi: u32) -> Option<(usize, usize)> {
    match dxgi {
        133..=135 => Some((4, 4)),
        137..=139 => Some((5, 4)),
        141..=143 => Some((5, 5)),
        145..=147 => Some((6, 5)),
        149..=151 => Some((6, 6)),
        153..=155 => Some((8, 5)),
        157..=159 => Some((8, 6)),
        161..=163 => Some((8, 8)),
        165..=167 => Some((10, 5)),
        169..=171 => Some((10, 6)),
        173..=175 => Some((10, 8)),
        177..=179 => Some((10, 10)),
        181..=183 => Some((12, 10)),
        185..=187 => Some((12, 12)),
        _ => None,
    }
}

fn decode_t2d_top_down<F>(w: usize, h: usize, f: F) -> Result<Vec<u8>>
where
    F: FnOnce(&mut [u32]) -> std::result::Result<(), &'static str>,
{
    let mut img = vec![0u32; w * h];
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut img)))
        .map_err(|_| anyhow::anyhow!("texture2ddecoder panicked on malformed block"))?;
    res.map_err(|m| anyhow::anyhow!("texture2ddecoder: {m}"))?;
    Ok(bgra_u32_to_rgba8(&img, w, h, false))
}

struct SparseMsbBits<'a> {
    data: &'a [u8],
    word_pos: usize,
    acc: u32,
    bits: u32,
}

impl<'a> SparseMsbBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            word_pos: 0,
            acc: 0,
            bits: 0,
        }
    }

    fn ensure16(&mut self) {
        if self.bits < 16 {
            let i = self.word_pos.saturating_mul(2);
            let w = if i + 1 < self.data.len() {
                u16::from_be_bytes([self.data[i], self.data[i + 1]])
            } else if i < self.data.len() {
                u16::from_be_bytes([self.data[i], 0])
            } else {
                0
            };
            self.word_pos += 1;
            self.acc |= u32::from(w) << (16 - self.bits);
            self.bits += 16;
        }
    }

    fn peek(&self, n: u32) -> u32 {
        if n == 0 { 0 } else { self.acc >> (32 - n) }
    }

    fn skip(&mut self, n: u32) {
        self.acc = self.acc.checked_shl(n).unwrap_or(0);
        self.bits = self.bits.saturating_sub(n);
    }

    fn read(&mut self, n: u32) -> u32 {
        self.ensure16();
        if self.bits < n {
            let hi = self.peek(16);
            self.skip(16);
            self.ensure16();
            let rem = n - 16;
            let lo = self.peek(rem);
            self.skip(rem);
            (hi << rem) | lo
        } else {
            let v = self.peek(n);
            self.skip(n);
            v
        }
    }
}

fn unpack_dds_sparse_u64_stream(
    pay: &[u8],
    pos: usize,
    target_items: usize,
) -> Result<(Vec<u8>, usize)> {
    let u0 = u32_le(pay, pos).context("sparse DDS u0")? as usize;
    ensure!(u0 >= 3, "sparse DDS chunk too small");
    let off = pos.checked_add(4).context("sparse DDS off overflow")?;
    let chunk_end = off
        .checked_add(u0.checked_mul(4).context("sparse DDS u0 overflow")?)
        .context("sparse DDS chunk_end overflow")?;
    ensure!(chunk_end <= pay.len(), "sparse DDS chunk out of bounds");
    let u1 = u32_le(pay, off).context("sparse DDS u1")? as usize;
    let u2 = u32_le(pay, off + 4).context("sparse DDS u2")? as usize;
    let u3 = u32_le(pay, off + 8).context("sparse DDS u3")? as usize;
    ensure!(
        u1 > 0 && u2 <= 60,
        "invalid sparse DDS header u1={u1} u2={u2}"
    );
    ensure!(
        3usize
            .saturating_add(u1)
            .saturating_add(u2.saturating_mul(2))
            .saturating_add(u3)
            == u0
            && u3.is_multiple_of(2),
        "sparse DDS section size mismatch"
    );
    ensure!(
        target_items
            .checked_mul(8)
            .is_some_and(|b| b <= MAX_UNCOMP_BYTES),
        "sparse DDS target too large"
    );
    let cmd_off = off + 12;
    let dict_off = cmd_off + u1 * 4;
    let lit_off = dict_off + u2 * 8;

    let mut dict = [[0u8; 8]; 64];
    for (i, slot) in dict.iter_mut().take(u2).enumerate() {
        let s = dict_off + i * 8;
        slot.copy_from_slice(&pay[s..s + 8]);
    }
    let mut lit_pos = lit_off;
    let mut lit_rem = u3 / 2;
    let mut br = SparseMsbBits::new(&pay[cmd_off..dict_off]);
    let mut out: Vec<[u8; 8]> = Vec::with_capacity(target_items);
    let mut run = 1usize;
    let mut last_dist = 1usize;

    while out
        .len()
        .checked_add(run)
        .is_some_and(|n| n <= target_items)
    {
        br.ensure16();
        if br.peek(1) == 0 {
            let sel = br.peek(2) & 1;
            if run != 1 {
                br.skip(2);
            } else {
                let mut k = 0u32;
                while k < 29 && ((br.acc >> (29 - k)) & 1) == 0 {
                    k += 1;
                }
                if k == 29 && (br.acc & 1) == 0 {
                    bail!("invalid unary run in sparse DDS");
                }
                run = (k as usize) + 1;
                br.skip(2 + run as u32);
            }
            ensure!(
                out.len()
                    .checked_add(run)
                    .is_some_and(|n| n <= target_items),
                "sparse DDS run exceeds target"
            );
            if sel == 0 {
                let prev = *out.last().context("sparse DDS repeat before first block")?;
                out.extend(std::iter::repeat_n(prev, run));
            } else {
                ensure!(lit_rem >= run, "sparse DDS literal underflow");
                for _ in 0..run {
                    let mut blk = [0u8; 8];
                    blk.copy_from_slice(&pay[lit_pos..lit_pos + 8]);
                    out.push(blk);
                    lit_pos += 8;
                }
                lit_rem -= run;
            }
            run = 1;
        } else if br.peek(2) == 3 {
            if (br.peek(3) & 1) == 0 {
                let mult = ((br.peek(8) & 0x1f) as usize) + 2;
                br.skip(8);
                run = run.checked_mul(mult).context("sparse DDS run overflow")?;
                continue;
            }
            last_dist = ((br.peek(16) & 0x1fff) as usize) + 33;
            br.skip(16);
            ensure!(!out.is_empty(), "sparse DDS backref on empty");
            out.push(out[out.len().saturating_sub(last_dist)]);
            for _ in 1..run {
                last_dist = (br.read(13) as usize) + 33;
                out.push(out[out.len().saturating_sub(last_dist)]);
            }
            run = 1;
        } else {
            let op = (br.peek(8) & 0x3f) as usize;
            match op {
                0..=59 => {
                    br.skip(8);
                    out.push(dict[op]);
                    for _ in 1..run {
                        let ci = (br.read(6) & 0x3f) as usize;
                        out.push(dict[ci]);
                    }
                }
                60 => {
                    br.skip(8);
                    ensure!(
                        last_dist >= 1 && last_dist <= out.len(),
                        "sparse DDS invalid repeat dist"
                    );
                    for _ in 0..run {
                        let b = out[out.len() - last_dist];
                        out.push(b);
                    }
                }
                61 => {
                    last_dist = ((br.peek(13) & 0x1f) as usize) + 1;
                    br.skip(13);
                    ensure!(!out.is_empty(), "sparse DDS backref61 on empty");
                    out.push(out[out.len().saturating_sub(last_dist)]);
                    for _ in 1..run {
                        last_dist = (br.read(5) as usize) + 1;
                        out.push(out[out.len().saturating_sub(last_dist)]);
                    }
                }
                62 => {
                    br.skip(8);
                    ensure!(!out.is_empty(), "sparse DDS backref62 on empty");
                    for _ in 0..run {
                        last_dist = (br.read(16) as usize) + 0x2021;
                        out.push(out[out.len().saturating_sub(last_dist)]);
                    }
                }
                _ => {
                    br.skip(8);
                    ensure!(!out.is_empty(), "sparse DDS backref63 on empty");
                    for _ in 0..run {
                        last_dist = (br.read(20) as usize) + 0x12021;
                        out.push(out[out.len().saturating_sub(last_dist)]);
                    }
                }
            }
            run = 1;
        }
    }
    ensure!(
        out.len() == target_items && lit_rem == 0,
        "sparse DDS incomplete unpack ({}/{} lit_rem={lit_rem})",
        out.len(),
        target_items
    );
    let mut flat = Vec::with_capacity(target_items * 8);
    for blk in out {
        flat.extend_from_slice(&blk);
    }
    Ok((flat, chunk_end))
}

pub fn decode_dds_to_rgba8(dds: &[u8]) -> Result<(u32, u32, String, Vec<u8>)> {
    ensure!(dds.len() >= 128 && &dds[0..4] == b"DDS ", "not a DDS image");
    ensure!(u32_le(dds, 4) == Some(124), "unexpected DDS header size");
    let height = u32_le(dds, 12).unwrap_or(0);
    let width = u32_le(dds, 16).unwrap_or(0);
    let depth = u32_le(dds, 24).unwrap_or(1).max(1) as usize;
    ensure!(
        width > 0 && height > 0 && width <= MAX_TEXTURE_DIM && height <= MAX_TEXTURE_DIM,
        "invalid DDS dimensions {width}x{height}"
    );
    let w = width as usize;
    let h = height as usize;
    let pf_flags = u32_le(dds, 80).unwrap_or(0);
    let fourcc = &dds[84..88];
    let fourcc_lc = [
        fourcc[0].to_ascii_lowercase(),
        fourcc[1].to_ascii_lowercase(),
        fourcc[2].to_ascii_lowercase(),
        fourcc[3].to_ascii_lowercase(),
    ];
    let reserved2 = u32_le(dds, 124).unwrap_or(0);
    let r2_hi16 = u16_le(dds, 126).unwrap_or(0);
    let is_sparse = (reserved2 & 0x0004_0000) != 0;
    let has_r2_04xx = is_sparse || (r2_hi16 & 0xff00) == 0x0400 || (reserved2 & 0xff00) == 0x0400;
    let has_fourcc = (pf_flags & 0x04) != 0;
    let wrap_r2_err = |e: anyhow::Error| -> anyhow::Error {
        if has_r2_04xx {
            anyhow::anyhow!(
                "supercompressed_r2_04xx (dwReserved2=0x{reserved2:08x}, r2_126=0x{r2_hi16:04x}): {e}"
            )
        } else {
            e
        }
    };

    if has_fourcc {
        let data = &dds[128..];
        let astc = match &fourcc_lc {
            b"as44" => Some((4usize, 4usize)),
            b"as54" => Some((5, 4)),
            b"as55" => Some((5, 5)),
            b"as65" => Some((6, 5)),
            b"as66" => Some((6, 6)),
            b"as85" => Some((8, 5)),
            b"as86" => Some((8, 6)),
            b"as88" => Some((8, 8)),
            b"asaa" | b"as00" => Some((10, 10)),
            b"ascc" => Some((12, 12)),
            _ => None,
        };
        if let Some((bx, by)) = astc {
            let nb = w.div_ceil(bx) * h.div_ceil(by);
            let need = nb * 16;
            let unpacked;
            let blocks: &[u8] = if is_sparse {
                let (buf, _) =
                    unpack_dds_sparse_u64_stream(data, 0, nb * 2).map_err(wrap_r2_err)?;
                unpacked = buf;
                &unpacked
            } else {
                if data.len() < need {
                    return Err(wrap_r2_err(anyhow::anyhow!(
                        "truncated DDS ASTC {bx}x{by} payload: need {need}, have {}",
                        data.len()
                    )));
                }
                &data[..need]
            };
            let rgba = decode_t2d_top_down(w, h, |img| {
                texture2ddecoder::decode_astc(blocks, w, h, bx, by, img)
            })
            .map_err(wrap_r2_err)?;
            return Ok((width, height, format!("ASTC_{bx}x{by}"), rgba));
        }
        let nb4 = w.div_ceil(4) * h.div_ceil(4);
        match &fourcc_lc {
            b"bc7 " => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) =
                        unpack_dds_sparse_u64_stream(data, 0, nb4 * 2).map_err(wrap_r2_err)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    if data.len() < nb4 * 16 {
                        return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS BC7 payload")));
                    }
                    &data[..nb4 * 16]
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc7(blocks, w, h, img)
                })
                .map_err(wrap_r2_err)?;
                return Ok((width, height, "BC7".into(), rgba));
            }
            b"dxt1" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) =
                        unpack_dds_sparse_u64_stream(data, 0, nb4).map_err(wrap_r2_err)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    if data.len() < nb4 * 8 {
                        return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS DXT1 payload")));
                    }
                    &data[..nb4 * 8]
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc1(blocks, w, h, img)
                })
                .map_err(wrap_r2_err)?;
                return Ok((width, height, "DXT1".into(), rgba));
            }
            b"dxt3" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) =
                        unpack_dds_sparse_u64_stream(data, 0, nb4 * 2).map_err(wrap_r2_err)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    if data.len() < nb4 * 16 {
                        return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS DXT3 payload")));
                    }
                    &data[..nb4 * 16]
                };
                let rgba = decode_dxt3_bc2(blocks, w, h).map_err(wrap_r2_err)?;
                return Ok((width, height, "DXT3".into(), rgba));
            }
            b"dxt5" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let first_end = u32_le(data, 0)
                        .map(|u0| 4usize.saturating_add((u0 as usize).saturating_mul(4)));
                    if let Some(fe) = first_end
                        && fe < data.len()
                    {
                        let (p0, pos1) =
                            unpack_dds_sparse_u64_stream(data, 0, nb4).map_err(wrap_r2_err)?;
                        let (p1, _) =
                            unpack_dds_sparse_u64_stream(data, pos1, nb4).map_err(wrap_r2_err)?;
                        let mut inter = Vec::with_capacity(nb4 * 16);
                        for i in 0..nb4 {
                            inter.extend_from_slice(&p1[i * 8..i * 8 + 8]);
                            inter.extend_from_slice(&p0[i * 8..i * 8 + 8]);
                        }
                        unpacked = inter;
                    } else {
                        let (buf, _) =
                            unpack_dds_sparse_u64_stream(data, 0, nb4 * 2).map_err(wrap_r2_err)?;
                        unpacked = buf;
                    }
                    &unpacked
                } else {
                    if data.len() < nb4 * 16 {
                        return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS DXT5 payload")));
                    }
                    &data[..nb4 * 16]
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc3(blocks, w, h, img)
                })
                .map_err(wrap_r2_err)?;
                return Ok((width, height, "DXT5".into(), rgba));
            }
            b"ati1" | b"bc4u" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) =
                        unpack_dds_sparse_u64_stream(data, 0, nb4).map_err(wrap_r2_err)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    if data.len() < nb4 * 8 {
                        return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS BC4 payload")));
                    }
                    &data[..nb4 * 8]
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc4(blocks, w, h, img)
                })
                .map_err(wrap_r2_err)?;
                return Ok((width, height, "BC4".into(), rgba));
            }
            b"ati2" | b"bc5u" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) =
                        unpack_dds_sparse_u64_stream(data, 0, nb4 * 2).map_err(wrap_r2_err)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    if data.len() < nb4 * 16 {
                        return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS BC5 payload")));
                    }
                    &data[..nb4 * 16]
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc5(blocks, w, h, img)
                })
                .map_err(wrap_r2_err)?;
                return Ok((width, height, "BC5".into(), rgba));
            }
            b"etc1" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) =
                        unpack_dds_sparse_u64_stream(data, 0, nb4).map_err(wrap_r2_err)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    if data.len() < nb4 * 8 {
                        return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS ETC1 payload")));
                    }
                    &data[..nb4 * 8]
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_etc1(blocks, w, h, img)
                })
                .map_err(wrap_r2_err)?;
                return Ok((width, height, "ETC1".into(), rgba));
            }
            b"etc2" => {
                if is_sparse {
                    if depth == 1 {
                        let (p0, _) =
                            unpack_dds_sparse_u64_stream(data, 0, nb4).map_err(wrap_r2_err)?;
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_etc2_rgb(&p0, w, h, img)
                        })
                        .map_err(wrap_r2_err)?;
                        return Ok((width, height, "ETC2_RGB".into(), rgba));
                    }
                    let (p0, pos1) =
                        unpack_dds_sparse_u64_stream(data, 0, nb4).map_err(wrap_r2_err)?;
                    let (p1, pos2) =
                        unpack_dds_sparse_u64_stream(data, pos1, nb4).map_err(wrap_r2_err)?;
                    let mut inter = Vec::with_capacity(nb4 * 16);
                    for i in 0..nb4 {
                        inter.extend_from_slice(&p1[i * 8..i * 8 + 8]);
                        inter.extend_from_slice(&p0[i * 8..i * 8 + 8]);
                    }
                    let mut rgba = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_etc2_rgba8(&inter, w, h, img)
                    })
                    .map_err(wrap_r2_err)?;
                    if depth == 2 {
                        return Ok((width, height, "ETC2_RGBA8".into(), rgba));
                    }
                    let (p2, _) =
                        unpack_dds_sparse_u64_stream(data, pos2, nb4).map_err(wrap_r2_err)?;
                    let res_rgb = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_etc2_rgb(&p2, w, h, img)
                    })
                    .map_err(wrap_r2_err)?;
                    for i in 0..(w * h) {
                        for c in 0..3 {
                            let base = i32::from(rgba[i * 4 + c]);
                            let delta = (i32::from(res_rgb[i * 4 + c]) - 128) >> 2;
                            rgba[i * 4 + c] = (base + delta).clamp(0, 255) as u8;
                        }
                    }
                    return Ok((width, height, "ETC2_RGBA8_RES".into(), rgba));
                }
                if data.len() >= nb4 * 16 {
                    let rgba = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_etc2_rgba8(data, w, h, img)
                    })
                    .map_err(wrap_r2_err)?;
                    return Ok((width, height, "ETC2".into(), rgba));
                }
                if data.len() >= nb4 * 8 {
                    let rgba = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_etc2_rgb(data, w, h, img)
                    })
                    .map_err(wrap_r2_err)?;
                    return Ok((width, height, "ETC2_RGB".into(), rgba));
                }
                return Err(wrap_r2_err(anyhow::anyhow!("truncated DDS ETC2 payload")));
            }
            b"dx10" => {
                ensure!(dds.len() >= 148, "truncated DX10 header");
                let dxgi = u32_le(dds, 128).unwrap_or(0);
                let px = &dds[148..];
                if let Some((bx, by)) = dxgi_astc_dims(dxgi) {
                    let need = w.div_ceil(bx) * h.div_ceil(by) * 16;
                    ensure!(px.len() >= need, "truncated DX10 ASTC {bx}x{by}");
                    let rgba = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_astc(&px[..need], w, h, bx, by, img)
                    })?;
                    return Ok((width, height, format!("DX10_ASTC_{bx}x{by}"), rgba));
                }
                match dxgi {
                    28 | 29 => {
                        let need = w * h * 4;
                        ensure!(px.len() >= need, "truncated DX10 RGBA8");
                        return Ok((width, height, "DX10_RGBA8".into(), px[..need].to_vec()));
                    }
                    87 | 91 => {
                        let need = w * h * 4;
                        ensure!(px.len() >= need, "truncated DX10 BGRA8");
                        let mut rgba = px[..need].to_vec();
                        for c in rgba.chunks_exact_mut(4) {
                            c.swap(0, 2);
                        }
                        return Ok((width, height, "DX10_BGRA8".into(), rgba));
                    }
                    70..=72 => {
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_bc1(px, w, h, img)
                        })?;
                        return Ok((width, height, "DX10_BC1".into(), rgba));
                    }
                    73..=75 => {
                        let rgba = decode_dxt3_bc2(px, w, h)?;
                        return Ok((width, height, "DX10_BC2".into(), rgba));
                    }
                    76..=78 => {
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_bc3(px, w, h, img)
                        })?;
                        return Ok((width, height, "DX10_BC3".into(), rgba));
                    }
                    79..=81 => {
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_bc4(px, w, h, img)
                        })?;
                        return Ok((width, height, "DX10_BC4".into(), rgba));
                    }
                    82..=84 => {
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_bc5(px, w, h, img)
                        })?;
                        return Ok((width, height, "DX10_BC5".into(), rgba));
                    }
                    94..=96 => {
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_bc6_unsigned(px, w, h, img)
                        })?;
                        return Ok((width, height, "DX10_BC6H".into(), rgba));
                    }
                    97..=99 => {
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_bc7(px, w, h, img)
                        })?;
                        return Ok((width, height, "DX10_BC7".into(), rgba));
                    }
                    other => bail!("unsupported DX10 DXGI format {other}"),
                }
            }
            other => {
                let cc = String::from_utf8_lossy(other);
                bail!("unsupported DDS FourCC '{cc}'");
            }
        }
    }

    if (pf_flags & 0x40) != 0 {
        let bpp = u32_le(dds, 88).unwrap_or(0) as usize;
        let rm = u32_le(dds, 92).unwrap_or(0);
        let gm = u32_le(dds, 96).unwrap_or(0);
        let bm = u32_le(dds, 100).unwrap_or(0);
        let am = u32_le(dds, 104).unwrap_or(0);
        let data = &dds[128..];
        let mut rgba = vec![0u8; w * h * 4];
        match bpp {
            32 => {
                ensure!(data.len() >= w * h * 4, "truncated 32bpp DDS");
                for i in 0..(w * h) {
                    let px = u32_le(data, i * 4).unwrap_or(0);
                    rgba[i * 4] = channel_from_mask(px, rm);
                    rgba[i * 4 + 1] = channel_from_mask(px, gm);
                    rgba[i * 4 + 2] = channel_from_mask(px, bm);
                    rgba[i * 4 + 3] = if am == 0 {
                        255
                    } else {
                        channel_from_mask(px, am)
                    };
                }
                return Ok((width, height, "RGBA32".into(), rgba));
            }
            24 => {
                ensure!(data.len() >= w * h * 3, "truncated 24bpp DDS");
                for i in 0..(w * h) {
                    let px = u32::from(data[i * 3])
                        | (u32::from(data[i * 3 + 1]) << 8)
                        | (u32::from(data[i * 3 + 2]) << 16);
                    rgba[i * 4] = channel_from_mask(px, rm);
                    rgba[i * 4 + 1] = channel_from_mask(px, gm);
                    rgba[i * 4 + 2] = channel_from_mask(px, bm);
                    rgba[i * 4 + 3] = 255;
                }
                return Ok((width, height, "RGB24".into(), rgba));
            }
            16 => {
                ensure!(data.len() >= w * h * 2, "truncated 16bpp DDS");
                for i in 0..(w * h) {
                    let px = u32::from(u16_le(data, i * 2).unwrap_or(0));
                    rgba[i * 4] = channel_from_mask(px, rm);
                    rgba[i * 4 + 1] = channel_from_mask(px, gm);
                    rgba[i * 4 + 2] = channel_from_mask(px, bm);
                    rgba[i * 4 + 3] = if am == 0 {
                        255
                    } else {
                        channel_from_mask(px, am)
                    };
                }
                return Ok((width, height, "RGB16".into(), rgba));
            }
            _ => bail!("unsupported uncompressed DDS bpp {bpp}"),
        }
    }
    bail!("unsupported DDS pixel format flags=0x{pf_flags:x}")
}

fn xml_attr_map(ev: &BytesStart<'_>) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for a in ev.attributes().flatten() {
        let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
        let v = String::from_utf8_lossy(&a.value).into_owned();
        m.insert(k, v);
    }
    m
}

pub fn parse_frames_atlas_xml(xml_bytes: &[u8]) -> Result<(String, Vec<BlkAtlasFrame>)> {
    let mut reader = XmlReader::from_reader(xml_bytes);
    reader.config_mut().trim_text(true);
    let mut coords = "left-top".to_owned();
    let mut frames = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let attrs = xml_attr_map(&e);
                if tag == "Frames" {
                    if let Some(c) = attrs.get("coords") {
                        coords = c.clone();
                    }
                } else if tag == "frame" {
                    let x = attrs
                        .get("x")
                        .and_then(|s| s.parse::<i32>().ok())
                        .unwrap_or(0);
                    let y = attrs
                        .get("y")
                        .and_then(|s| s.parse::<i32>().ok())
                        .unwrap_or(0);
                    let width = attrs
                        .get("width")
                        .and_then(|s| s.parse::<i32>().ok())
                        .unwrap_or(0);
                    let height = attrs
                        .get("height")
                        .and_then(|s| s.parse::<i32>().ok())
                        .unwrap_or(0);
                    let id = attrs.get("id").cloned().unwrap_or_default();
                    let path = attrs.get("path").cloned().unwrap_or_default();
                    let rotated =
                        attrs
                            .get("rotated")
                            .or_else(|| attrs.get("r"))
                            .is_some_and(|v| {
                                matches!(v.to_ascii_lowercase().as_str(), "true" | "y" | "1")
                            });
                    if width > 0 && height > 0 {
                        frames.push(BlkAtlasFrame {
                            id,
                            path,
                            x,
                            y,
                            width,
                            height,
                            rotated,
                            output_path: None,
                            non_transparent_pixels: 0,
                        });
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("Frames XML parse error: {e}"),
            _ => {}
        }
        buf.clear();
    }
    Ok((coords, frames))
}

pub fn unpack_blk_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<BlkUnpackReport> {
    unpack_blk_path_with_flags(path, output_dir, limit, &ImageExportFlags::default())
}

fn is_heavy_non_blk_ext(low: &str) -> bool {
    [
        ".so", ".dex", ".arsc", ".bank", ".fsb", ".mp4", ".apk", ".obb", ".rsa", ".sf", ".mf",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

fn lowercase_ext_key(name: &str) -> String {
    let norm = norm_path(name);
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    match base.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() => ext.to_owned(),
        _ => "none".to_owned(),
    }
}

fn read_zip_blk_plxe_or_xml<R: Read + std::io::Seek>(
    z: &mut ZipArchive<R>,
    out: &mut Vec<(String, Vec<u8>)>,
) {
    for i in 0..z.len() {
        let Ok(mut e) = z.by_index(i) else {
            continue;
        };
        if e.is_dir() || e.size() > MAX_FILE_BYTES as u64 {
            continue;
        }
        let Ok(name) = e.name() else {
            continue;
        };
        let name_owned = name.into_owned();
        let low = name_owned.to_ascii_lowercase();
        if is_heavy_non_blk_ext(&low) {
            continue;
        }
        let is_xml = low.ends_with(".xml");
        let mut head = [0u8; 4];
        let mut read_head = 0usize;
        while read_head < 4 {
            match e.read(&mut head[read_head..]) {
                Ok(0) => break,
                Ok(n) => read_head += n,
                Err(_) => {
                    read_head = 0;
                    break;
                }
            }
        }
        let magic_match = read_head == 4 && (&head == b"BLK\x1a" || &head == b"PLXE");
        if !is_xml && !magic_match {
            continue;
        }
        let mut buf = Vec::with_capacity((e.size() as usize).min(4 * 1024 * 1024).max(read_head));
        buf.extend_from_slice(&head[..read_head]);
        if e.read_to_end(&mut buf).is_ok() && buf.len() <= MAX_FILE_BYTES {
            out.push((name_owned, buf));
        }
    }
}

fn collect_blk_plxe_and_frames_entries(path: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    if path.is_file() {
        if split_apk::is_split_container_path(path) {
            let vc = split_apk::VirtualSplitContainer::open(path)?;
            if vc.inner_apks.iter().any(|n| n == "<aab>" || n == "<apk>")
                || vc.inner_apks.iter().any(|n| n.contains('!'))
            {
                let batch = vc.read_entries_batch(|e| {
                    !is_heavy_non_blk_ext(&e.virtual_path.to_ascii_lowercase())
                })?;
                for (_, vp, data) in batch {
                    if data.len() <= MAX_FILE_BYTES
                        && (data.starts_with(b"BLK\x1a")
                            || data.starts_with(b"PLXE")
                            || vp.to_ascii_lowercase().ends_with(".xml"))
                    {
                        out.push((vp, data));
                    }
                }
            } else {
                let f = File::open(&vc.outer_path)
                    .with_context(|| format!("opening {}", vc.outer_path.display()))?;
                let mut outer = ZipArchive::new(f)
                    .with_context(|| format!("reading split {}", vc.outer_path.display()))?;
                for apk_name in &vc.inner_apks {
                    let Ok(mut apk_entry) = outer.by_name(apk_name) else {
                        continue;
                    };
                    if apk_entry.size() > split_apk::MAX_INNER_APK_BYTES as u64 {
                        continue;
                    }
                    let mut apk_bytes = Vec::new();
                    if apk_entry.read_to_end(&mut apk_bytes).is_err() {
                        continue;
                    }
                    if let Ok(mut inner) = ZipArchive::new(std::io::Cursor::new(apk_bytes)) {
                        read_zip_blk_plxe_or_xml(&mut inner, &mut out);
                    }
                }
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return Ok(out);
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "apk" || ext == "zip" {
            let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            let mut z =
                ZipArchive::new(f).with_context(|| format!("reading zip {}", path.display()))?;
            read_zip_blk_plxe_or_xml(&mut z, &mut out);
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return Ok(out);
        }
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        out.push((name, bytes));
        return Ok(out);
    }
    ensure!(path.is_dir(), "input path not found: {}", path.display());
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let rel = p
                .strip_prefix(path)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let low = rel.to_ascii_lowercase();
            if is_heavy_non_blk_ext(&low) {
                continue;
            }
            let Ok(meta) = fs::metadata(&p) else {
                continue;
            };
            if meta.len() > MAX_FILE_BYTES as u64 {
                continue;
            }
            let is_xml = low.ends_with(".xml");
            if !is_xml {
                let Ok(mut f) = File::open(&p) else {
                    continue;
                };
                let mut head = [0u8; 4];
                if f.read_exact(&mut head).is_err() || (&head != b"BLK\x1a" && &head != b"PLXE") {
                    continue;
                }
            }
            if let Ok(bytes) = fs::read(&p) {
                out.push((rel, bytes));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub fn unpack_blk_path_with_flags(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
    flags: &ImageExportFlags,
) -> Result<BlkUnpackReport> {
    let entries = collect_blk_plxe_and_frames_entries(path)?;
    let cap = limit.max(1);
    let mut atlas_xmls: HashMap<String, (String, Vec<u8>)> = HashMap::new();
    let mut plxe_encrypted_xml = 0usize;
    let mut plxe_encrypted_total = 0usize;
    let mut plxe_by_ext: BTreeMap<String, usize> = BTreeMap::new();
    for (name, bytes) in &entries {
        let low = norm_path(name);
        if bytes.starts_with(b"PLXE") {
            let ext = lowercase_ext_key(name);
            plxe_encrypted_total += 1;
            *plxe_by_ext.entry(ext.clone()).or_insert(0) += 1;
            if ext == "xml" {
                plxe_encrypted_xml += 1;
            }
        } else if low.ends_with(".xml")
            && bytes.windows(7).any(|w| w == b"<Frames")
            && let Some(stem_key) = low.strip_suffix(".xml")
        {
            atlas_xmls.insert(stem_key.to_owned(), (name.clone(), bytes.clone()));
        }
    }

    let dds_dir = output_dir.map(|d| d.join("blk_textures"));
    let bin_dir = output_dir.map(|d| d.join("blk_bins"));
    let files_dir = output_dir.map(|d| d.join("blk_files"));
    let spr_dir = output_dir.map(|d| d.join("blk_sprites"));
    if let Some(ref d) = dds_dir {
        fs::create_dir_all(d)?;
    }
    if let Some(ref d) = bin_dir {
        fs::create_dir_all(d)?;
    }
    if let Some(ref d) = spr_dir {
        fs::create_dir_all(d)?;
    }

    let mut blk_dds_total = 0usize;
    let mut blk_dds_decoded = 0usize;
    let mut blk_dds_png_exported = 0usize;
    let mut blk_dds_unsupported = 0usize;
    let mut dds_supercompressed_r2 = 0usize;
    let mut dds_supercompressed_samples = Vec::new();
    let mut blk_bin_total = 0usize;
    let mut blk_bin_decoded = 0usize;
    let mut blk_other_total = 0usize;
    let mut blk_other_decoded = 0usize;
    let mut blk_other_exported = 0usize;
    let mut spine_skel_decoded = 0usize;
    let mut blk_decoded_by_ext: BTreeMap<String, usize> = BTreeMap::new();
    let mut blk_v4_encrypted = 0usize;
    let mut atlas_xml_matched = 0usize;
    let mut atlas_sprites_sliced = 0usize;
    let mut ribbons_mirrored = 0usize;
    let mut unsupported_formats: BTreeMap<String, usize> = BTreeMap::new();
    let mut atlases = Vec::new();

    for (name, bytes) in entries {
        if !bytes.starts_with(b"BLK\x1a") {
            continue;
        }
        let low = norm_path(&name);
        let ext = lowercase_ext_key(&name);
        let is_dds = ext == "dds";
        let is_bin = ext == "bin";
        if is_dds {
            blk_dds_total += 1;
        } else if is_bin {
            blk_bin_total += 1;
        } else {
            blk_other_total += 1;
        }
        let outcome = match decode_blk_bytes(&bytes) {
            Ok(o) => o,
            Err(e) => {
                *unsupported_formats.entry(e.to_string()).or_insert(0) += 1;
                if is_dds {
                    blk_dds_unsupported += 1;
                }
                continue;
            }
        };
        let payload = match outcome {
            BlkDecodeOutcome::EncryptedV4 { .. } => {
                blk_v4_encrypted += 1;
                continue;
            }
            BlkDecodeOutcome::Decompressed { bytes, .. } => bytes,
        };

        *blk_decoded_by_ext.entry(ext.clone()).or_insert(0) += 1;

        if is_bin {
            blk_bin_decoded += 1;
            if let Some(ref dir) = bin_dir
                && blk_bin_decoded <= cap
            {
                let stem = sanitize_stem(&name, "blk_bin");
                let out_path = dir.join(format!("{stem}.dec.bin"));
                let _ = fs::write(&out_path, &payload);
            }
            continue;
        }

        if !is_dds {
            blk_other_decoded += 1;
            if let Some(ref dir) = files_dir
                && blk_other_exported < cap
            {
                fs::create_dir_all(dir)?;
                let base_no_ext = if ext == "none" {
                    name.as_str()
                } else {
                    name.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(&name)
                };
                let stem = sanitize_stem(base_no_ext, "blk_file");
                let out_ext = if ext == "au"
                    && payload.len() >= 12
                    && &payload[0..4] == b"RIFF"
                    && &payload[8..12] == b"WAVE"
                {
                    "wav"
                } else if ext == "au" && payload.starts_with(b"OggS") {
                    "ogg"
                } else if ext == "none" {
                    "dec"
                } else {
                    ext.as_str()
                };
                let out_path = dir.join(format!("{stem}.{out_ext}"));
                if fs::write(&out_path, &payload).is_ok() {
                    blk_other_exported += 1;
                    if out_ext == "skel"
                        && let Ok(skel_json) =
                            crate::spine_skel::decode_spine_skel_to_json(&payload)
                        && let Ok(txt) = serde_json::to_string_pretty(&skel_json)
                        && fs::write(dir.join(format!("{stem}.skel.json")), txt).is_ok()
                    {
                        spine_skel_decoded += 1;
                    }
                }
            }
            continue;
        }

        blk_dds_decoded += 1;
        match decode_dds_to_rgba8(&payload) {
            Ok((w, h, fmt, rgba)) => {
                if let Some(ref dir) = dds_dir
                    && blk_dds_png_exported < cap
                {
                    let stem = sanitize_stem(&name.trim_end_matches(".dds"), "tex");
                    let (out_ext, encoded) = encode_rgba8_with_flags(w, h, &rgba, flags)?;
                    let dest = dir.join(format!("{stem}.{out_ext}"));
                    fs::write(&dest, &encoded)?;
                    blk_dds_png_exported += 1;
                }
                if let Some(stem_key) = low.strip_suffix(".dds")
                    && let Some((xml_name, xml_bytes)) = atlas_xmls.get(stem_key)
                    && let Ok((coords, mut frames)) = parse_frames_atlas_xml(xml_bytes)
                {
                    atlas_xml_matched += 1;
                    let bottom_left = coords.to_ascii_lowercase().contains("bottom");
                    let atlas_sub = spr_dir
                        .as_ref()
                        .map(|d| d.join(sanitize_stem(stem_key, "atlas")));
                    if let Some(ref ad) = atlas_sub {
                        fs::create_dir_all(ad)?;
                    }
                    for (fi, fr) in frames.iter_mut().enumerate() {
                        if let Some((cw, ch, crop)) = crop_rgba8_rect(
                            &rgba,
                            w,
                            h,
                            fr.x,
                            fr.y,
                            fr.width,
                            fr.height,
                            bottom_left,
                            fr.rotated,
                        ) {
                            fr.non_transparent_pixels = non_transparent_pixels(&crop);
                            if let Some(ref ad) = atlas_sub
                                && atlas_sprites_sliced < cap
                            {
                                let fstem = sanitize_stem(
                                    if !fr.id.is_empty() { &fr.id } else { &fr.path },
                                    &format!("frame_{fi}"),
                                );
                                let (out_ext, encoded) =
                                    encode_rgba8_with_flags(cw, ch, &crop, flags)?;
                                let dest = ad.join(format!("{fstem}.{out_ext}"));
                                fs::write(&dest, &encoded)?;
                                fr.output_path = Some(dest.display().to_string());
                                atlas_sprites_sliced += 1;
                                if flags.mirror_half_ribbons
                                    && let Some((mw, mh, mrgba)) =
                                        maybe_mirror_half_ribbon(&fstem, false, cw, ch, &crop)
                                {
                                    let (mext, menc) =
                                        encode_rgba8_with_flags(mw, mh, &mrgba, flags)?;
                                    let _ =
                                        fs::write(ad.join(format!("{fstem}_full.{mext}")), &menc);
                                    ribbons_mirrored += 1;
                                }
                            }
                        }
                    }
                    atlases.push(BlkAtlasRecord {
                        source_dds: name.clone(),
                        source_xml: xml_name.clone(),
                        coords,
                        width: w,
                        height: h,
                        format: fmt,
                        frame_count: frames.len(),
                        frames,
                    });
                }
            }
            Err(e) => {
                let es = e.to_string();
                blk_dds_unsupported += 1;
                if es.contains("supercompressed_r2") {
                    dds_supercompressed_r2 += 1;
                    if dds_supercompressed_samples.len() < 10 {
                        dds_supercompressed_samples.push(format!("{name}: {es}"));
                    }
                }
                *unsupported_formats.entry(es).or_insert(0) += 1;
            }
        }
    }

    if let Some(out) = output_dir
        && !atlases.is_empty()
    {
        fs::create_dir_all(out)?;
        fs::write(
            out.join("blk_atlases.json"),
            serde_json::to_string_pretty(&atlases)?,
        )?;
    }

    let status = if blk_dds_total > 0 && blk_dds_decoded == 0 && blk_dds_unsupported > 0 {
        "failed"
    } else if blk_dds_unsupported > 0 {
        "partial"
    } else {
        "complete"
    };
    let atlases_total = atlases.len();
    let mut truncated = false;
    if !flags.full_json {
        let view_cap = limit.clamp(1, 25);
        if atlases.len() > view_cap {
            atlases.truncate(view_cap);
            truncated = true;
        }
        for a in &mut atlases {
            if a.frames.len() > view_cap {
                a.frames.truncate(view_cap);
                truncated = true;
            }
        }
    }

    Ok(BlkUnpackReport {
        status: status.into(),
        blk_total: blk_dds_total + blk_bin_total + blk_other_total,
        blk_decoded: blk_dds_decoded + blk_bin_decoded + blk_other_decoded,
        blk_dds_total,
        blk_dds_decoded,
        blk_dds_png_exported,
        blk_dds_unsupported,
        dds_supercompressed_r2,
        dds_supercompressed_samples,
        blk_bin_total,
        blk_bin_decoded,
        blk_other_total,
        blk_other_decoded,
        blk_other_exported,
        spine_skel_decoded,
        blk_decoded_by_ext,
        blk_v4_encrypted,
        plxe_encrypted_xml,
        plxe_encrypted_total,
        plxe_by_ext,
        atlas_xml_matched,
        atlas_sprites_sliced,
        ribbons_mirrored,
        unsupported_formats,
        atlases_total,
        truncated,
        atlases,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

// ============================================================================
// Gap 2: BIN1 NUL-Delimited Binary XML + Half-Mirror & 9-Slice UI Analyzer
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bin1Element {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<Bin1Element>,
}

impl Bin1Element {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bin1AtlasSprite {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub px: f32,
    pub py: f32,
    #[serde(default)]
    pub rotated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ox: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oy: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ow: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oh: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bin1AtlasManifest {
    pub source_xml: String,
    pub image_path: String,
    pub width: i32,
    pub height: i32,
    pub sprite_count: usize,
    pub sprites: Vec<Bin1AtlasSprite>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bin1UiSpriteRef {
    pub source_file: String,
    pub object_name: String,
    pub filename: String,
    pub mode: String,
    pub nine_slice: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insets: Option<[i32; 4]>,
    pub mirror_x: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pivot_anchor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<[i32; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bin1DecodeReport {
    pub status: String,
    pub bin1_total: usize,
    pub bin1_decoded: usize,
    pub bin1_failed: usize,
    pub xml_exported: usize,
    pub atlases_found: usize,
    #[serde(default)]
    pub bin1_sprites_sliced: usize,
    #[serde(default)]
    pub ribbons_mirrored: usize,
    pub nine_slice_refs: usize,
    pub mirror_x_refs: usize,
    #[serde(default)]
    pub atlases_total: usize,
    #[serde(default)]
    pub ui_sprite_refs_total: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub atlases: Vec<Bin1AtlasManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui_sprite_refs: Vec<Bin1UiSpriteRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

fn read_cstr_bin1(data: &[u8], pos: &mut usize) -> Option<String> {
    let rel = data.get(*pos..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&data[*pos..*pos + rel]).into_owned();
    *pos += rel + 1;
    Some(s)
}

fn parse_bin1_elem(data: &[u8], pos: &mut usize, depth: usize) -> Result<Option<Bin1Element>> {
    ensure!(depth <= MAX_BIN1_DEPTH, "BIN1 nesting depth exceeded");
    let tag = read_cstr_bin1(data, pos).context("BIN1 truncated tag")?;
    if tag.is_empty() {
        return Ok(None);
    }
    let mut attrs = Vec::new();
    loop {
        let k = read_cstr_bin1(data, pos).context("BIN1 truncated attr key")?;
        if k.is_empty() {
            break;
        }
        let v = read_cstr_bin1(data, pos).context("BIN1 truncated attr val")?;
        attrs.push((k, v));
    }
    let text = read_cstr_bin1(data, pos).context("BIN1 truncated text")?;
    let mut children = Vec::new();
    while *pos < data.len() {
        let Some(ch) = parse_bin1_elem(data, pos, depth + 1)? else {
            break;
        };
        children.push(ch);
    }
    Ok(Some(Bin1Element {
        tag,
        attrs,
        text,
        children,
    }))
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_bin1_element(el: &Bin1Element, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    let _ = write!(out, "{pad}<{}", el.tag);
    for (k, v) in &el.attrs {
        let _ = write!(out, " {k}=\"{}\"", xml_escape(v));
    }
    if el.text.is_empty() && el.children.is_empty() {
        out.push_str("/>\n");
        return;
    }
    out.push('>');
    if !el.text.is_empty() {
        out.push_str(&xml_escape(&el.text));
    }
    if !el.children.is_empty() {
        out.push('\n');
        for ch in &el.children {
            render_bin1_element(ch, indent + 1, out);
        }
        out.push_str(&pad);
    }
    let _ = writeln!(out, "</{}>", el.tag);
}

pub fn decode_bin1_to_xml(bytes: &[u8]) -> Result<(Vec<Bin1Element>, String)> {
    ensure!(
        bytes.len() >= 5 && &bytes[0..4] == b"BIN1",
        "not a BIN1 XML file"
    );
    let mut pos = 4usize;
    let mut roots = Vec::new();
    while pos < bytes.len() {
        if bytes[pos] == 0 {
            pos += 1;
            continue;
        }
        let Some(el) = parse_bin1_elem(bytes, &mut pos, 0)? else {
            break;
        };
        roots.push(el);
    }
    ensure!(!roots.is_empty(), "BIN1 decoded zero root elements");
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    for r in &roots {
        render_bin1_element(r, 0, &mut xml);
    }
    Ok((roots, xml))
}

fn parse_plain_xml_to_elements(bytes: &[u8]) -> Result<Vec<Bin1Element>> {
    let mut reader = XmlReader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<Bin1Element> = Vec::new();
    let mut roots = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let attrs = e
                    .attributes()
                    .flatten()
                    .map(|a| {
                        (
                            String::from_utf8_lossy(a.key.as_ref()).into_owned(),
                            String::from_utf8_lossy(&a.value).into_owned(),
                        )
                    })
                    .collect();
                stack.push(Bin1Element {
                    tag,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let attrs = e
                    .attributes()
                    .flatten()
                    .map(|a| {
                        (
                            String::from_utf8_lossy(a.key.as_ref()).into_owned(),
                            String::from_utf8_lossy(&a.value).into_owned(),
                        )
                    })
                    .collect();
                let el = Bin1Element {
                    tag,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(el);
                } else {
                    roots.push(el);
                }
            }
            Ok(Event::Text(t)) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&String::from_utf8_lossy(t.as_ref()));
                }
            }
            Ok(Event::End(_)) => {
                if let Some(el) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(el);
                    } else {
                        roots.push(el);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("XML parse error: {e}"),
            _ => {}
        }
        buf.clear();
    }
    Ok(roots)
}

fn analyze_bin1_scene_node(source_file: &str, el: &Bin1Element, out: &mut Vec<Bin1UiSpriteRef>) {
    let mut sibling_entries: Vec<(usize, String, String, Option<String>)> = Vec::new();
    for ch in &el.children {
        if ch.tag == "SceneObject" {
            let obj_name = ch.attr("name").unwrap_or("").to_owned();
            let neg_scale = ch
                .children
                .iter()
                .find(|c| c.tag == "Scale")
                .and_then(|sc| sc.attr("x"))
                .and_then(|x| x.parse::<f32>().ok())
                .is_some_and(|x| x < 0.0);
            for sp in ch.children.iter().filter(|c| c.tag == "Sprite") {
                let filename = sp.attr("filename").unwrap_or("").to_owned();
                if filename.is_empty() {
                    continue;
                }
                let mode = sp.attr("mode").unwrap_or("").to_owned();
                let flip_x = sp.attr("flipX").is_some_and(|v| v == "true" || v == "1");
                let mut insets = None;
                let mut has_pos_inset = false;
                if let Some(ins) = sp.children.iter().find(|c| c.tag == "Insets") {
                    let l = ins.attr("left").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let r = ins.attr("right").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let t = ins.attr("top").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let b = ins.attr("bottom").and_then(|v| v.parse().ok()).unwrap_or(0);
                    has_pos_inset = l > 0 || r > 0 || t > 0 || b > 0;
                    if has_pos_inset {
                        insets = Some([l, r, t, b]);
                    }
                }
                let pivot_anchor = sp
                    .children
                    .iter()
                    .find(|c| c.tag == "Pivot")
                    .and_then(|p| p.attr("anchor"))
                    .map(str::to_owned);
                let size = sp.children.iter().find(|c| c.tag == "Size").and_then(|sz| {
                    Some([
                        sz.attr("width")?.parse().ok()?,
                        sz.attr("height")?.parse().ok()?,
                    ])
                });
                let idx = out.len();
                out.push(Bin1UiSpriteRef {
                    source_file: source_file.to_owned(),
                    object_name: obj_name.clone(),
                    filename: filename.clone(),
                    nine_slice: mode == "panel_v2" || has_pos_inset,
                    mode,
                    insets,
                    mirror_x: neg_scale || flip_x,
                    pivot_anchor: pivot_anchor.clone(),
                    size,
                });
                sibling_entries.push((idx, obj_name.clone(), filename, pivot_anchor));
            }
        }
        analyze_bin1_scene_node(source_file, ch, out);
    }
    // Detect paired half-mirror sprites sharing the same texture filename inside one parent.
    let mut by_file: HashMap<&str, Vec<&(usize, String, String, Option<String>)>> = HashMap::new();
    for entry in &sibling_entries {
        by_file.entry(entry.2.as_str()).or_default().push(entry);
    }
    for group in by_file.values() {
        if group.len() < 2 {
            continue;
        }
        let has_lr_names = group
            .iter()
            .any(|e| e.1.to_ascii_lowercase().ends_with("_left"))
            && group
                .iter()
                .any(|e| e.1.to_ascii_lowercase().ends_with("_right"));
        let has_opp_pivot = group.iter().any(|e| e.3.as_deref() == Some("left"))
            && group.iter().any(|e| e.3.as_deref() == Some("right"));
        if has_lr_names || has_opp_pivot {
            for e in group {
                out[e.0].mirror_x = true;
            }
        }
    }
}

fn analyze_bin1_roots(
    source_file: &str,
    roots: &[Bin1Element],
    atlases: &mut Vec<Bin1AtlasManifest>,
    ui_refs: &mut Vec<Bin1UiSpriteRef>,
) {
    for r in roots {
        if r.tag == "TextureAtlas" {
            let image_path = r.attr("imagePath").unwrap_or("").to_owned();
            let width = r.attr("width").and_then(|v| v.parse().ok()).unwrap_or(0);
            let height = r.attr("height").and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut sprites = Vec::new();
            for ch in &r.children {
                if ch.tag == "sprite" {
                    let rotated = ch
                        .attr("r")
                        .or_else(|| ch.attr("rotated"))
                        .is_some_and(|v| {
                            matches!(v.to_ascii_lowercase().as_str(), "y" | "true" | "1")
                        });
                    sprites.push(Bin1AtlasSprite {
                        name: ch.attr("n").unwrap_or("").to_owned(),
                        x: ch.attr("x").and_then(|v| v.parse().ok()).unwrap_or(0),
                        y: ch.attr("y").and_then(|v| v.parse().ok()).unwrap_or(0),
                        w: ch.attr("w").and_then(|v| v.parse().ok()).unwrap_or(0),
                        h: ch.attr("h").and_then(|v| v.parse().ok()).unwrap_or(0),
                        px: ch.attr("pX").and_then(|v| v.parse().ok()).unwrap_or(0.5),
                        py: ch.attr("pY").and_then(|v| v.parse().ok()).unwrap_or(0.5),
                        rotated,
                        ox: ch.attr("oX").and_then(|v| v.parse().ok()),
                        oy: ch.attr("oY").and_then(|v| v.parse().ok()),
                        ow: ch.attr("oW").and_then(|v| v.parse().ok()),
                        oh: ch.attr("oH").and_then(|v| v.parse().ok()),
                        output_path: None,
                    });
                }
            }
            atlases.push(Bin1AtlasManifest {
                source_xml: source_file.to_owned(),
                image_path,
                width,
                height,
                sprite_count: sprites.len(),
                sprites,
            });
        } else {
            analyze_bin1_scene_node(source_file, r, ui_refs);
        }
    }
}

pub fn decode_bin1_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<Bin1DecodeReport> {
    decode_bin1_path_with_flags(path, output_dir, limit, &ImageExportFlags::default())
}

pub fn decode_bin1_path_with_flags(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
    flags: &ImageExportFlags,
) -> Result<Bin1DecodeReport> {
    let want_slice = output_dir.is_some();
    let entries = collect_matching_entries(path, |low| {
        low.ends_with(".xml")
            || low.ends_with(".prefab")
            || (want_slice
                && (low.ends_with(".png")
                    || low.ends_with(".webp")
                    || low.ends_with(".astc")
                    || low.ends_with(".dds")))
    })?;
    let cap = limit.max(1);
    let xml_dir = output_dir.map(|d| d.join("bin1_xml"));
    let spr_dir = output_dir.map(|d| d.join("bin1_sprites"));
    if let Some(ref d) = xml_dir {
        fs::create_dir_all(d)?;
    }
    if let Some(ref d) = spr_dir {
        fs::create_dir_all(d)?;
    }
    let mut bin1_total = 0usize;
    let mut bin1_decoded = 0usize;
    let mut bin1_failed = 0usize;
    let mut xml_exported = 0usize;
    let mut atlases = Vec::new();
    let mut ui_sprite_refs = Vec::new();
    let mut atlas_images: HashMap<String, Vec<u8>> = HashMap::new();

    for (name, bytes) in entries {
        let low = norm_path(&name);
        if low.ends_with(".xml") || low.ends_with(".prefab") {
            if bytes.starts_with(b"BIN1") {
                bin1_total += 1;
                match decode_bin1_to_xml(&bytes) {
                    Ok((roots, xml)) => {
                        bin1_decoded += 1;
                        analyze_bin1_roots(&name, &roots, &mut atlases, &mut ui_sprite_refs);
                        if let Some(ref d) = xml_dir
                            && xml_exported < cap
                        {
                            let dest = d.join(format!("{}.xml", sanitize_stem(&name, "doc")));
                            fs::write(&dest, xml.as_bytes())?;
                            xml_exported += 1;
                        }
                    }
                    Err(_) => bin1_failed += 1,
                }
            } else if bytes.starts_with(b"<?xml")
                && let Ok(roots) = parse_plain_xml_to_elements(&bytes)
            {
                analyze_bin1_roots(&name, &roots, &mut atlases, &mut ui_sprite_refs);
            }
        } else if want_slice {
            if let Some(fname) = low.rsplit('/').next() {
                atlas_images.insert(fname.to_owned(), bytes.clone());
                if let Some((stem, _)) = fname.rsplit_once('.') {
                    atlas_images.entry(stem.to_owned()).or_insert(bytes);
                }
            }
        }
    }

    // Slice `<TextureAtlas>` sheets (supports PNG, ASTC, DDS, and WebP via optional ffmpeg)
    let mut bin1_sprites_sliced = 0usize;
    let mut ribbons_mirrored = 0usize;
    let mirror_names: HashSet<String> = ui_sprite_refs
        .iter()
        .filter(|r| r.mirror_x)
        .map(|r| r.filename.to_ascii_lowercase())
        .collect();
    if let Some(ref sdir) = spr_dir {
        let mut decoded_sheets: HashMap<String, (u32, u32, Vec<u8>)> = HashMap::new();
        for atlas in &mut atlases {
            if bin1_sprites_sliced >= cap {
                break;
            }
            let img_low = norm_path(&atlas.image_path);
            let img_base = img_low.rsplit('/').next().unwrap_or(&img_low);
            let stem = img_base.rsplit_once('.').map_or(img_base, |(s, _)| s);
            let raw_opt = atlas_images
                .get(img_base)
                .or_else(|| atlas_images.get(&format!("{stem}.webp")))
                .or_else(|| atlas_images.get(&format!("{stem}.png")))
                .or_else(|| atlas_images.get(&format!("{stem}_hd.webp")))
                .or_else(|| atlas_images.get(&format!("{stem}_hd.png")))
                .or_else(|| atlas_images.get(stem));
            let Some(raw_img) = raw_opt else {
                continue;
            };
            let sheet_key = img_base.to_owned();
            if !decoded_sheets.contains_key(&sheet_key) {
                let dec = if raw_img.starts_with(b"\x89PNG") {
                    decode_png_to_rgba8(raw_img).ok()
                } else if raw_img.starts_with(&RAW_ASTC_MAGIC) {
                    decode_raw_astc_to_rgba8(raw_img)
                        .ok()
                        .map(|(w, h, _, r)| (w, h, r))
                } else if raw_img.starts_with(b"DDS ") {
                    decode_dds_to_rgba8(raw_img)
                        .ok()
                        .map(|(w, h, _, r)| (w, h, r))
                } else if raw_img.len() >= 12
                    && &raw_img[..4] == b"RIFF"
                    && &raw_img[8..12] == b"WEBP"
                {
                    decode_webp_via_ffmpeg_optional(raw_img)
                } else {
                    None
                };
                if let Some(rgba_tuple) = dec {
                    decoded_sheets.insert(sheet_key.clone(), rgba_tuple);
                } else {
                    continue;
                }
            }
            let Some((aw, ah, rgba)) = decoded_sheets.get(&sheet_key) else {
                continue;
            };
            let adir = sdir.join(sanitize_stem(stem, "atlas"));
            fs::create_dir_all(&adir)?;
            for sp in &mut atlas.sprites {
                if bin1_sprites_sliced >= cap {
                    break;
                }
                if let Some((cw, ch, crop)) =
                    crop_rgba8_rect(rgba, *aw, *ah, sp.x, sp.y, sp.w, sp.h, false, sp.rotated)
                {
                    let sp_stem = sanitize_stem(&sp.name, "sprite");
                    let sp_stem_clean = sp_stem
                        .strip_suffix(".png")
                        .or_else(|| sp_stem.strip_suffix(".webp"))
                        .unwrap_or(&sp_stem);
                    let (out_ext, encoded) = encode_rgba8_with_flags(cw, ch, &crop, flags)?;
                    let dest = adir.join(format!("{sp_stem_clean}.{out_ext}"));
                    fs::write(&dest, &encoded)?;
                    sp.output_path = Some(dest.display().to_string());
                    bin1_sprites_sliced += 1;

                    let is_ref_mirror = mirror_names.contains(&sp.name.to_ascii_lowercase())
                        || mirror_names.contains(&sp_stem.to_ascii_lowercase());
                    if (flags.mirror_half_ribbons || is_ref_mirror)
                        && let Some((mw, mh, mrgba)) =
                            maybe_mirror_half_ribbon(&sp_stem_clean, is_ref_mirror, cw, ch, &crop)
                    {
                        let (mext, menc) = encode_rgba8_with_flags(mw, mh, &mrgba, flags)?;
                        let _ = fs::write(adir.join(format!("{sp_stem_clean}_full.{mext}")), &menc);
                        ribbons_mirrored += 1;
                    }
                }
            }
        }
    }

    let nine_slice_refs = ui_sprite_refs.iter().filter(|r| r.nine_slice).count();
    let mirror_x_refs = ui_sprite_refs.iter().filter(|r| r.mirror_x).count();
    let atlases_found = atlases.len();

    let mut css_hints = Vec::new();
    for r in &ui_sprite_refs {
        if r.nine_slice
            && let Some([l, right, t, b]) = r.insets
        {
            let [w, h] = r.size.unwrap_or([0, 0]);
            css_hints.push(build_css_border_image_hint(
                "bin1",
                &r.filename,
                w,
                h,
                t,
                right,
                b,
                l,
            ));
        }
    }

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        if !atlases.is_empty() {
            fs::write(
                out.join("bin1_atlases.json"),
                serde_json::to_string_pretty(&atlases)?,
            )?;
        }
        if !ui_sprite_refs.is_empty() {
            fs::write(
                out.join("bin1_ui_refs.json"),
                serde_json::to_string_pretty(&ui_sprite_refs)?,
            )?;
        }
        if !css_hints.is_empty() {
            fs::write(
                out.join("css_hints.json"),
                serde_json::to_string_pretty(&css_hints)?,
            )?;
        }
    }

    let atlases_total = atlases.len();
    let ui_sprite_refs_total = ui_sprite_refs.len();
    let mut truncated = false;
    if !flags.full_json {
        let view_cap = limit.clamp(1, 25);
        if atlases.len() > view_cap {
            atlases.truncate(view_cap);
            truncated = true;
        }
        for a in &mut atlases {
            if a.sprites.len() > view_cap {
                a.sprites.truncate(view_cap);
                truncated = true;
            }
        }
        if ui_sprite_refs.len() > view_cap {
            ui_sprite_refs.truncate(view_cap);
            truncated = true;
        }
    }

    Ok(Bin1DecodeReport {
        status: if bin1_total > 0 && bin1_decoded == 0 && bin1_failed > 0 {
            "failed"
        } else if bin1_failed > 0 {
            "partial"
        } else {
            "complete"
        }
        .into(),
        bin1_total,
        bin1_decoded,
        bin1_failed,
        xml_exported,
        atlases_found,
        bin1_sprites_sliced,
        ribbons_mirrored,
        nine_slice_refs,
        mirror_x_refs,
        atlases_total,
        ui_sprite_refs_total,
        truncated,
        atlases,
        ui_sprite_refs,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

// ============================================================================
// Gap 3: FairyGUI (.fui), Raw ASTC (13 ab a1 5c), Cocos (.csb), Voxel (.blu)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FguiSprite {
    pub item_id: String,
    pub atlas_id: String,
    pub rect: [i32; 4],
    pub rotated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FguiDisplayChild {
    pub child_type: u8,
    pub src: Option<String>,
    pub pkg_id: Option<String>,
    pub id: Option<String>,
    pub name: Option<String>,
    pub x: i32,
    pub y: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<[i32; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FguiItem {
    pub item_type: u8,
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub width: i32,
    pub height: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale9_grid: Option<[i32; 4]>,
    pub scale_by_tile: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<FguiDisplayChild>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FguiPackage {
    pub source_file: String,
    pub version: u32,
    pub pkg_id: String,
    pub pkg_name: String,
    pub dependencies: Vec<(String, String)>,
    pub items: Vec<FguiItem>,
    pub sprites: Vec<FguiSprite>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BluSummary {
    pub source_file: String,
    pub voxel_count: usize,
    pub bounds_min: [i32; 3],
    pub bounds_max: [i32; 3],
    pub palette_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yoffset: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obj_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FguiSuiteReport {
    pub status: String,
    pub fui_total: usize,
    pub fui_decoded: usize,
    #[serde(default)]
    pub fui_sprites_matched: usize,
    pub fui_sprites_sliced: usize,
    #[serde(default)]
    pub ribbons_mirrored: usize,
    pub raw_astc_total: usize,
    pub raw_astc_decoded: usize,
    pub csb_total: usize,
    pub csb_decoded: usize,
    pub blu_total: usize,
    pub blu_decoded: usize,
    #[serde(default)]
    pub packages_total: usize,
    #[serde(default)]
    pub blu_models_total: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<FguiPackage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blu_models: Vec<BluSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

pub fn decode_raw_astc_to_rgba8(bytes: &[u8]) -> Result<(u32, u32, (u8, u8), Vec<u8>)> {
    ensure!(
        bytes.len() >= 16 && bytes[0..4] == RAW_ASTC_MAGIC,
        "not a raw ARM ASTC file"
    );
    let bx = bytes[4];
    let by = bytes[5];
    let bz = bytes[6];
    ensure!(
        bz == 1 && (4..=12).contains(&bx) && (4..=12).contains(&by),
        "unsupported ASTC block size {bx}x{by}x{bz}"
    );
    let w = u32::from(bytes[7]) | (u32::from(bytes[8]) << 8) | (u32::from(bytes[9]) << 16);
    let h = u32::from(bytes[10]) | (u32::from(bytes[11]) << 8) | (u32::from(bytes[12]) << 16);
    let d = u32::from(bytes[13]) | (u32::from(bytes[14]) << 8) | (u32::from(bytes[15]) << 16);
    ensure!(
        d == 1 && w > 0 && h > 0 && w <= MAX_TEXTURE_DIM && h <= MAX_TEXTURE_DIM,
        "invalid ASTC dimensions {w}x{h}x{d}"
    );
    let need = (w as usize).div_ceil(usize::from(bx)) * (h as usize).div_ceil(usize::from(by)) * 16;
    ensure!(
        bytes.len() - 16 >= need,
        "truncated ASTC payload: need {need}, have {}",
        bytes.len() - 16
    );
    let rgba = decode_t2d_top_down(w as usize, h as usize, |img| {
        texture2ddecoder::decode_astc(
            &bytes[16..16 + need],
            w as usize,
            h as usize,
            usize::from(bx),
            usize::from(by),
            img,
        )
    })?;
    Ok((w, h, (bx, by), rgba))
}

fn fgui_read_utf(b: &[u8], pos: &mut usize) -> Option<String> {
    let len = usize::from(u16_be(b, *pos)?);
    *pos += 2;
    let s = b.get(*pos..(*pos).checked_add(len)?)?;
    *pos += len;
    Some(String::from_utf8_lossy(s).into_owned())
}

fn fgui_read_str(b: &[u8], pos: &mut usize, strs: &[String]) -> Option<Option<String>> {
    let idx = u16_be(b, *pos)?;
    *pos += 2;
    match idx {
        0xfffe => Some(None),
        0xffff => Some(Some(String::new())),
        i => Some(strs.get(usize::from(i)).cloned()),
    }
}

fn fgui_read_seg_table(b: &[u8]) -> Option<Vec<usize>> {
    let seg_cnt = usize::from(*b.first()?);
    let use_short = *b.get(1)? != 0;
    let mut pos = 2usize;
    let mut offs = Vec::with_capacity(seg_cnt);
    for _ in 0..seg_cnt {
        if use_short {
            offs.push(usize::from(u16_be(b, pos)?));
            pos += 2;
        } else {
            offs.push(u32_be(b, pos)? as usize);
            pos += 4;
        }
    }
    Some(offs)
}

pub fn parse_fairygui_fui(source_file: &str, bytes: &[u8]) -> Result<FguiPackage> {
    ensure!(
        bytes.len() >= 32 && &bytes[0..4] == b"FGUI",
        "not an FGUI package"
    );
    let version = u32_be(bytes, 4).unwrap_or(0);
    let compressed = bytes[8] != 0;
    let mut pos = 9usize;
    let pkg_id = fgui_read_utf(bytes, &mut pos).context("FGUI pkg_id")?;
    let pkg_name = fgui_read_utf(bytes, &mut pos).context("FGUI pkg_name")?;
    pos = pos.checked_add(20).context("FGUI skip reserved")?;
    ensure!(pos < bytes.len(), "FGUI truncated header");

    let decompressed;
    let body: &[u8] = if compressed {
        let mut out = Vec::new();
        let ok = DeflateDecoder::new(&bytes[pos..])
            .take(MAX_UNCOMP_BYTES as u64)
            .read_to_end(&mut out)
            .is_ok();
        if !ok || out.is_empty() {
            out.clear();
            ZlibDecoder::new(&bytes[pos..])
                .take(MAX_UNCOMP_BYTES as u64)
                .read_to_end(&mut out)
                .context("FGUI inflate body")?;
        }
        decompressed = out;
        &decompressed
    } else {
        &bytes[pos..]
    };

    let offs = fgui_read_seg_table(body).context("FGUI segment table")?;
    ensure!(offs.len() >= 5, "FGUI missing required segments");

    // Segment 4: string table
    let mut sp = offs[4];
    let str_cnt = u32_be(body, sp).context("FGUI string count")? as usize;
    ensure!(str_cnt <= 250_000, "FGUI string table too large");
    sp += 4;
    let mut strs = Vec::with_capacity(str_cnt);
    for _ in 0..str_cnt {
        let s = fgui_read_utf(body, &mut sp).context("FGUI string entry")?;
        strs.push(s);
    }

    // Segment 0: dependencies
    let mut dependencies = Vec::new();
    let mut dp = offs[0];
    if let Some(dep_cnt) = u16_be(body, dp) {
        dp += 2;
        for _ in 0..dep_cnt {
            let Some(did) = fgui_read_str(body, &mut dp, &strs).flatten() else {
                break;
            };
            let Some(dnm) = fgui_read_str(body, &mut dp, &strs).flatten() else {
                break;
            };
            dependencies.push((did, dnm));
        }
    }

    // Segment 2: atlas sprites
    let mut sprites = Vec::new();
    let mut p2 = offs[2];
    if let Some(scnt) = u16_be(body, p2) {
        p2 += 2;
        for _ in 0..scnt {
            let Some(len) = u16_be(body, p2) else {
                break;
            };
            p2 += 2;
            let ep = (p2 + usize::from(len)).min(body.len());
            if let Some(s) = body.get(p2..ep)
                && s.len() >= 21
            {
                let mut sp2 = 0usize;
                let item_id = fgui_read_str(s, &mut sp2, &strs)
                    .flatten()
                    .unwrap_or_default();
                let atlas_id = fgui_read_str(s, &mut sp2, &strs)
                    .flatten()
                    .unwrap_or_default();
                let rx = i32_be(s, sp2).unwrap_or(0);
                let ry = i32_be(s, sp2 + 4).unwrap_or(0);
                let rw = i32_be(s, sp2 + 8).unwrap_or(0);
                let rh = i32_be(s, sp2 + 12).unwrap_or(0);
                let rotated = s.get(sp2 + 16).copied().unwrap_or(0) != 0;
                sprites.push(FguiSprite {
                    item_id,
                    atlas_id,
                    rect: [rx, ry, rw, rh],
                    rotated,
                    output_path: None,
                });
            }
            p2 = ep;
        }
    }

    // Segment 1: package items (Image scale9Grid + Component displayList)
    let mut items = Vec::new();
    let mut p1 = offs[1];
    if let Some(icnt) = u16_be(body, p1) {
        p1 += 2;
        for _ in 0..icnt {
            let Some(len) = u32_be(body, p1) else {
                break;
            };
            p1 += 4;
            let ep = (p1 + len as usize).min(body.len());
            if let Some(s) = body.get(p1..ep)
                && s.len() >= 18
            {
                let item_type = s[0];
                let mut ip = 1usize;
                let id = fgui_read_str(s, &mut ip, &strs)
                    .flatten()
                    .unwrap_or_default();
                let name = fgui_read_str(s, &mut ip, &strs)
                    .flatten()
                    .unwrap_or_default();
                let path = fgui_read_str(s, &mut ip, &strs)
                    .flatten()
                    .unwrap_or_default();
                let file_opt = fgui_read_str(s, &mut ip, &strs)
                    .flatten()
                    .filter(|v| !v.is_empty());
                let _exp = s.get(ip).copied().unwrap_or(0);
                ip += 1;
                let width = i32_be(s, ip).unwrap_or(0);
                let height = i32_be(s, ip + 4).unwrap_or(0);
                ip += 8;

                let mut scale9_grid = None;
                let mut scale_by_tile = false;
                let mut children = Vec::new();

                if item_type == 0 {
                    let scale_opt = s.get(ip).copied().unwrap_or(0);
                    ip += 1;
                    if scale_opt == 1 && ip + 16 <= s.len() {
                        scale9_grid = Some([
                            i32_be(s, ip).unwrap_or(0),
                            i32_be(s, ip + 4).unwrap_or(0),
                            i32_be(s, ip + 8).unwrap_or(0),
                            i32_be(s, ip + 12).unwrap_or(0),
                        ]);
                    } else if scale_opt == 2 {
                        scale_by_tile = true;
                    }
                } else if item_type == 3 && ip + 5 <= s.len() {
                    let _ext = s[ip];
                    ip += 1;
                    let rlen = u32_be(s, ip).unwrap_or(0) as usize;
                    ip += 4;
                    if let Some(cb) = s.get(ip..ip.saturating_add(rlen).min(s.len()))
                        && let Some(coffs) = fgui_read_seg_table(cb)
                        && coffs.len() >= 3
                    {
                        let mut cdp = coffs[2];
                        if let Some(dcnt) = u16_be(cb, cdp) {
                            cdp += 2;
                            for _ in 0..dcnt {
                                let Some(dl) = u16_be(cb, cdp) else {
                                    break;
                                };
                                cdp += 2;
                                let cep = (cdp + usize::from(dl)).min(cb.len());
                                if let Some(child) = cb.get(cdp..cep)
                                    && let Some(ccoffs) = fgui_read_seg_table(child)
                                    && !ccoffs.is_empty()
                                {
                                    let b0_start = ccoffs[0];
                                    let b0_end = ccoffs
                                        .get(1)
                                        .copied()
                                        .filter(|&e| e > b0_start)
                                        .unwrap_or(child.len())
                                        .min(child.len());
                                    if let Some(b0) = child.get(b0_start..b0_end)
                                        && b0.len() >= 18
                                    {
                                        let child_type = b0[0];
                                        let mut cp = 1usize;
                                        let src = fgui_read_str(b0, &mut cp, &strs).flatten();
                                        let pkg_id = fgui_read_str(b0, &mut cp, &strs).flatten();
                                        let cid = fgui_read_str(b0, &mut cp, &strs).flatten();
                                        let cname = fgui_read_str(b0, &mut cp, &strs).flatten();
                                        let cx = i32_be(b0, cp).unwrap_or(0);
                                        let cy = i32_be(b0, cp + 4).unwrap_or(0);
                                        cp += 8;
                                        let has_sz = b0.get(cp).copied().unwrap_or(0) != 0;
                                        cp += 1;
                                        let size = if has_sz && cp + 8 <= b0.len() {
                                            Some([
                                                i32_be(b0, cp).unwrap_or(0),
                                                i32_be(b0, cp + 4).unwrap_or(0),
                                            ])
                                        } else {
                                            None
                                        };
                                        children.push(FguiDisplayChild {
                                            child_type,
                                            src,
                                            pkg_id,
                                            id: cid,
                                            name: cname,
                                            x: cx,
                                            y: cy,
                                            size,
                                        });
                                    }
                                }
                                cdp = cep;
                            }
                        }
                    }
                }

                items.push(FguiItem {
                    item_type,
                    id,
                    name,
                    path,
                    file: file_opt,
                    width,
                    height,
                    scale9_grid,
                    scale_by_tile,
                    children,
                });
            }
            p1 = ep;
        }
    }

    Ok(FguiPackage {
        source_file: source_file.to_owned(),
        version,
        pkg_id,
        pkg_name,
        dependencies,
        items,
        sprites,
    })
}

pub fn decode_blu_voxel_blueprint(source_file: &str, bytes: &[u8]) -> Result<(BluSummary, String)> {
    let text = std::str::from_utf8(bytes).context("BLU is not UTF-8 text")?;
    let mut yoffset = None;
    let mut voxels: HashSet<(i32, i32, i32)> = HashSet::new();
    let mut voxel_list: Vec<(i32, i32, i32, i32)> = Vec::new();
    let mut palette: HashSet<i32> = HashSet::new();
    let mut bmin = [i32::MAX; 3];
    let mut bmax = [i32::MIN; 3];

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("yoffset") {
                yoffset = v.trim().parse::<i32>().ok();
            }
            continue;
        }
        let mut it = t.split_whitespace();
        let (Some(xs), Some(ys), Some(zs), Some(bs)) = (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let (Ok(x), Ok(y), Ok(z), Ok(bid)) = (
            xs.parse::<i32>(),
            ys.parse::<i32>(),
            zs.parse::<i32>(),
            bs.parse::<i32>(),
        ) else {
            continue;
        };
        bmin[0] = bmin[0].min(x);
        bmin[1] = bmin[1].min(y);
        bmin[2] = bmin[2].min(z);
        bmax[0] = bmax[0].max(x);
        bmax[1] = bmax[1].max(y);
        bmax[2] = bmax[2].max(z);
        palette.insert(bid);
        if voxels.insert((x, y, z)) {
            voxel_list.push((x, y, z, bid));
        }
    }
    ensure!(
        !voxel_list.is_empty(),
        "BLU file contains zero valid voxels"
    );

    // Emit surface-only Wavefront OBJ (culling hidden faces between adjacent voxels).
    const FACES: [([i32; 3], [[i32; 3]; 4]); 6] = [
        ([1, 0, 0], [[1, 0, 0], [1, 1, 0], [1, 1, 1], [1, 0, 1]]),
        ([-1, 0, 0], [[0, 0, 1], [0, 1, 1], [0, 1, 0], [0, 0, 0]]),
        ([0, 1, 0], [[0, 1, 1], [1, 1, 1], [1, 1, 0], [0, 1, 0]]),
        ([0, -1, 0], [[0, 0, 0], [1, 0, 0], [1, 0, 1], [0, 0, 1]]),
        ([0, 0, 1], [[0, 0, 1], [1, 0, 1], [1, 1, 1], [0, 1, 1]]),
        ([0, 0, -1], [[1, 0, 0], [0, 0, 0], [0, 1, 0], [1, 1, 0]]),
    ];
    let mut obj = String::from("# Voxel blueprint OBJ exported by Cuts Anything\n");
    let mut v_idx = 1usize;
    let yoff = yoffset.unwrap_or(0);
    for &(x, y, z, _bid) in &voxel_list {
        for (dir, corners) in &FACES {
            if voxels.contains(&(x + dir[0], y + dir[1], z + dir[2])) {
                continue;
            }
            for c in corners {
                let _ = writeln!(obj, "v {} {} {}", x + c[0], y + yoff + c[1], z + c[2]);
            }
            let _ = writeln!(obj, "f {} {} {} {}", v_idx, v_idx + 1, v_idx + 2, v_idx + 3);
            v_idx += 4;
        }
    }

    Ok((
        BluSummary {
            source_file: source_file.to_owned(),
            voxel_count: voxel_list.len(),
            bounds_min: bmin,
            bounds_max: bmax,
            palette_size: palette.len(),
            yoffset,
            obj_path: None,
        },
        obj,
    ))
}

pub fn unpack_fgui_suite_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<FguiSuiteReport> {
    unpack_fgui_suite_path_with_flags(path, output_dir, limit, &ImageExportFlags::default())
}

pub fn unpack_fgui_suite_path_with_flags(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
    flags: &ImageExportFlags,
) -> Result<FguiSuiteReport> {
    let entries = collect_matching_entries(path, |low| {
        low.ends_with(".fui")
            || low.ends_with(".astc")
            || low.ends_with(".png")
            || low.ends_with(".csb")
            || low.ends_with(".blu")
    })?;
    let cap = limit.max(1);
    let astc_dir = output_dir.map(|d| d.join("astc_textures"));
    let spr_dir = output_dir.map(|d| d.join("fgui_sprites"));
    let csb_dir = output_dir.map(|d| d.join("csb_json"));
    let blu_dir = output_dir.map(|d| d.join("blu_models"));
    if let Some(ref d) = astc_dir {
        fs::create_dir_all(d)?;
    }
    if let Some(ref d) = spr_dir {
        fs::create_dir_all(d)?;
    }
    if let Some(ref d) = csb_dir {
        fs::create_dir_all(d)?;
    }
    if let Some(ref d) = blu_dir {
        fs::create_dir_all(d)?;
    }

    let mut raw_astc_total = 0usize;
    let mut raw_astc_decoded = 0usize;
    let mut decoded_atlases: HashMap<String, (u32, u32, Vec<u8>)> = HashMap::new();
    let mut fui_entries = Vec::new();
    let mut csb_total = 0usize;
    let mut csb_decoded = 0usize;
    let mut blu_total = 0usize;
    let mut blu_decoded = 0usize;
    let mut blu_models = Vec::new();

    for (name, bytes) in entries {
        let low = norm_path(&name);
        if low.ends_with(".fui") {
            fui_entries.push((name, bytes));
        } else if bytes.starts_with(&RAW_ASTC_MAGIC) {
            raw_astc_total += 1;
            if let Ok((w, h, _bs, rgba)) = decode_raw_astc_to_rgba8(&bytes) {
                raw_astc_decoded += 1;
                if let Some(ref d) = astc_dir
                    && raw_astc_decoded <= cap
                    && let Ok((out_ext, encoded)) = encode_rgba8_with_flags(w, h, &rgba, flags)
                {
                    let stem = sanitize_stem(&name, "astc");
                    let stem_clean = stem
                        .strip_suffix(".astc")
                        .or_else(|| stem.strip_suffix(".png"))
                        .unwrap_or(&stem);
                    let _ = fs::write(d.join(format!("{stem_clean}.{out_ext}")), &encoded);
                }
                let base_key = low.rsplit('/').next().unwrap_or(&low).to_owned();
                if rgba.len() <= 128 * 1024 * 1024 {
                    decoded_atlases.insert(base_key, (w, h, rgba));
                }
            }
        } else if low.ends_with(".png")
            && bytes.starts_with(b"\x89PNG")
            && let Ok((w, h, rgba)) = decode_png_to_rgba8(&bytes)
            && rgba.len() <= 128 * 1024 * 1024
        {
            let base_key = low.rsplit('/').next().unwrap_or(&low).to_owned();
            decoded_atlases.entry(base_key).or_insert((w, h, rgba));
        } else if low.ends_with(".csb") {
            csb_total += 1;
            if let Ok((_, val, _)) = flatbuffers_recover::decode_flatbuffer_bytes(&name, &bytes) {
                csb_decoded += 1;
                if let Some(ref d) = csb_dir
                    && csb_decoded <= cap
                    && let Ok(txt) = serde_json::to_string_pretty(&val)
                {
                    let _ = fs::write(d.join(format!("{}.json", sanitize_stem(&name, "csb"))), txt);
                }
            }
        } else if low.ends_with(".blu") {
            blu_total += 1;
            if let Ok((mut summary, obj)) = decode_blu_voxel_blueprint(&name, &bytes) {
                blu_decoded += 1;
                if let Some(ref d) = blu_dir
                    && blu_decoded <= cap
                {
                    let stem = sanitize_stem(&name, "blu");
                    let dest = d.join(format!("{stem}.obj"));
                    fs::write(&dest, obj.as_bytes())?;
                    summary.obj_path = Some(dest.display().to_string());
                }
                blu_models.push(summary);
            }
        }
    }

    let fui_total = fui_entries.len();
    let mut fui_decoded = 0usize;
    let mut fui_sprites_matched = 0usize;
    let mut fui_sprites_sliced = 0usize;
    let mut ribbons_mirrored = 0usize;
    let mut packages = Vec::new();
    let mut css_hints = Vec::new();
    for (name, bytes) in fui_entries {
        let Ok(mut pkg) = parse_fairygui_fui(&name, &bytes) else {
            continue;
        };
        fui_decoded += 1;
        let item_names: HashMap<String, String> = pkg
            .items
            .iter()
            .map(|it| (it.id.clone(), it.name.clone()))
            .collect();
        let atlas_files: HashMap<String, String> = pkg
            .items
            .iter()
            .filter(|it| it.item_type == 4)
            .filter_map(|it| {
                let f = it.file.as_deref()?;
                let base = norm_path(f).rsplit('/').next()?.to_owned();
                Some((it.id.to_ascii_lowercase(), base))
            })
            .collect();
        for it in &pkg.items {
            if let Some([gx, gy, gw, gh]) = it.scale9_grid
                && it.width > 0
                && it.height > 0
            {
                let top = gy.max(0);
                let left = gx.max(0);
                let bottom = (it.height - gy - gh).max(0);
                let right = (it.width - gx - gw).max(0);
                let label = if !it.name.is_empty() {
                    &it.name
                } else {
                    &it.id
                };
                css_hints.push(build_css_border_image_hint(
                    "fgui", label, it.width, it.height, top, right, bottom, left,
                ));
            }
        }
        let pkg_dir = spr_dir
            .as_ref()
            .map(|d| d.join(sanitize_stem(&pkg.pkg_name, "pkg")));
        for sp in &mut pkg.sprites {
            let aid_low = sp.atlas_id.to_ascii_lowercase();
            let atlas_key_png = format!("{}_{aid_low}.png", pkg.pkg_name.to_ascii_lowercase());
            let atlas_key_astc = format!("{}_{aid_low}.astc", pkg.pkg_name.to_ascii_lowercase());
            let explicit_file = atlas_files.get(&aid_low);
            let explicit_alt = explicit_file.and_then(|ef| {
                ef.strip_suffix(".png")
                    .map(|s| format!("{s}.astc"))
                    .or_else(|| ef.strip_suffix(".astc").map(|s| format!("{s}.png")))
            });
            let found = explicit_file
                .and_then(|k| decoded_atlases.get(k))
                .or_else(|| explicit_alt.as_ref().and_then(|k| decoded_atlases.get(k)))
                .or_else(|| decoded_atlases.get(&atlas_key_png))
                .or_else(|| decoded_atlases.get(&atlas_key_astc));
            if let Some((aw, ah, rgba)) = found
                && let Some((cw, ch, crop)) = crop_rgba8_rect(
                    rgba, *aw, *ah, sp.rect[0], sp.rect[1], sp.rect[2], sp.rect[3], false,
                    sp.rotated,
                )
            {
                fui_sprites_matched += 1;
                if let Some(ref pd) = pkg_dir
                    && fui_sprites_sliced < cap
                {
                    fs::create_dir_all(pd)?;
                    let label = item_names
                        .get(&sp.item_id)
                        .filter(|s| !s.is_empty())
                        .map(String::as_str)
                        .unwrap_or(&sp.item_id);
                    let fstem = sanitize_stem(label, &sp.item_id);
                    let (out_ext, encoded) = encode_rgba8_with_flags(cw, ch, &crop, flags)?;
                    let dest = pd.join(format!("{fstem}.{out_ext}"));
                    fs::write(&dest, &encoded)?;
                    sp.output_path = Some(dest.display().to_string());
                    fui_sprites_sliced += 1;
                    if flags.mirror_half_ribbons
                        && let Some((mw, mh, mrgba)) =
                            maybe_mirror_half_ribbon(&fstem, false, cw, ch, &crop)
                    {
                        let (mext, menc) = encode_rgba8_with_flags(mw, mh, &mrgba, flags)?;
                        let _ = fs::write(pd.join(format!("{fstem}_full.{mext}")), &menc);
                        ribbons_mirrored += 1;
                    }
                }
            }
        }
        packages.push(pkg);
    }

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        if !packages.is_empty() {
            fs::write(
                out.join("fgui_packages.json"),
                serde_json::to_string_pretty(&packages)?,
            )?;
        }
        if !blu_models.is_empty() {
            fs::write(
                out.join("blu_models.json"),
                serde_json::to_string_pretty(&blu_models)?,
            )?;
        }
        if !css_hints.is_empty() {
            fs::write(
                out.join("css_hints.json"),
                serde_json::to_string_pretty(&css_hints)?,
            )?;
        }
    }

    let packages_total = packages.len();
    let blu_models_total = blu_models.len();
    let mut truncated = false;
    if !flags.full_json {
        let view_cap = limit.clamp(1, 25);
        if packages.len() > view_cap {
            packages.truncate(view_cap);
            truncated = true;
        }
        for pkg in &mut packages {
            if pkg.items.len() > view_cap {
                pkg.items.truncate(view_cap);
                truncated = true;
            }
            if pkg.sprites.len() > view_cap {
                pkg.sprites.truncate(view_cap);
                truncated = true;
            }
        }
        if blu_models.len() > view_cap {
            blu_models.truncate(view_cap);
            truncated = true;
        }
    }

    Ok(FguiSuiteReport {
        status: "complete".into(),
        fui_total,
        fui_decoded,
        fui_sprites_matched,
        fui_sprites_sliced,
        ribbons_mirrored,
        raw_astc_total,
        raw_astc_decoded,
        csb_total,
        csb_decoded,
        blu_total,
        blu_decoded,
        packages_total,
        blu_models_total,
        truncated,
        packages,
        blu_models,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

// ============================================================================
// Gap 5: YPM\x07 11-Chunk Varint/Parallelogram/Octahedral Mesh -> PBR .glb
// ============================================================================

struct YpmReader<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> YpmReader<'a> {
    fn new(buf: &'a [u8], start: usize, end: usize) -> Self {
        Self {
            buf,
            pos: start,
            end,
        }
    }
    fn at_end(&self) -> bool {
        self.pos == self.end
    }
    fn byte(&mut self) -> Result<u8> {
        ensure!(self.pos < self.end, "YPM stream EOF at {}", self.pos);
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }
    fn var(&mut self) -> Result<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            ensure!(shift < 64, "YPM varint overflow");
            val |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
    }
    fn var_usize(&mut self, max_val: usize) -> Result<usize> {
        let v = self.var()?;
        let u = usize::try_from(v).context("YPM size overflow")?;
        ensure!(u <= max_val, "YPM count {u} exceeds limit {max_val}");
        Ok(u)
    }
    fn zig(&mut self) -> Result<i64> {
        let v = self.var()?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }
    fn f32(&mut self) -> Result<f32> {
        ensure!(self.pos + 4 <= self.end, "YPM stream EOF f32");
        let s = &self.buf[self.pos..self.pos + 4];
        self.pos += 4;
        Ok(f32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn text(&mut self) -> Result<String> {
        let len = self.var_usize(65_536)?;
        ensure!(self.pos + len <= self.end, "YPM stream EOF text");
        let s = String::from_utf8_lossy(&self.buf[self.pos..self.pos + len]).into_owned();
        self.pos += len;
        Ok(s)
    }
    fn bytes_n(&mut self, len: usize) -> Result<Vec<u8>> {
        ensure!(self.pos + len <= self.end, "YPM stream EOF bytes");
        let v = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(v)
    }
}

struct RecentVertices {
    ring: Vec<i32>,
    high: i32,
}

impl RecentVertices {
    fn new() -> Self {
        Self {
            ring: Vec::with_capacity(32),
            high: 0,
        }
    }
    fn touch(&mut self, v: i32) {
        if let Some(i) = self.ring.iter().position(|&x| x == v) {
            self.ring.remove(i);
        } else if self.ring.len() == 32 {
            self.ring.pop();
        }
        self.ring.insert(0, v);
    }
    fn decode(&mut self, code: u64) -> Result<i32> {
        let v = if code == 0 {
            let cur = self.high;
            self.high += 1;
            cur
        } else if code > 32 {
            self.high - (code as i32) + 32
        } else {
            let idx = (code - 1) as usize;
            ensure!(idx < self.ring.len(), "YPM RecentVertices underflow");
            self.ring[idx]
        };
        if v >= 0 {
            self.touch(v);
        }
        Ok(v)
    }
}

fn encode_octahedral(nx: f64, ny: f64, nz: f64, bits: u8) -> (i64, i64) {
    let sum = nx.abs() + ny.abs() + nz.abs();
    let (mut ox, mut oy, oz) = if sum <= 1e-12 {
        (0.0, 0.0, 1.0)
    } else {
        (nx / sum, ny / sum, nz / sum)
    };
    if oz < 0.0 {
        let tx = (1.0 - oy.abs()) * if ox >= 0.0 { 1.0 } else { -1.0 };
        let ty = (1.0 - ox.abs()) * if oy >= 0.0 { 1.0 } else { -1.0 };
        ox = tx;
        oy = ty;
    }
    let max_i = ((1i64 << bits) - 1) as f64;
    let u = ((ox * 0.5 + 0.5) * max_i)
        .round_ties_even()
        .clamp(0.0, max_i) as i64;
    let v = ((oy * 0.5 + 0.5) * max_i)
        .round_ties_even()
        .clamp(0.0, max_i) as i64;
    (u, v)
}

fn decode_octahedral(u: i64, v: i64, bits: u8) -> [f32; 3] {
    let max_f = ((1i64 << bits) - 1) as f64;
    let mut fx = (u as f64 / max_f) * 2.0 - 1.0;
    let mut fy = (v as f64 / max_f) * 2.0 - 1.0;
    let fz = 1.0 - fx.abs() - fy.abs();
    let t = (-fz).max(0.0);
    fx += if fx < 0.0 { t } else { -t };
    fy += if fy < 0.0 { t } else { -t };
    let len = (fx * fx + fy * fy + fz * fz).sqrt();
    if len > 1e-12 {
        [(fx / len) as f32, (fy / len) as f32, (fz / len) as f32]
    } else {
        [fx as f32, fy as f32, fz as f32]
    }
}

fn decode_parallelogram(
    streams: &mut [YpmReader<'_>],
    comp_streams: &[usize],
    corners: &[usize],
    elem_count: usize,
    width: usize,
    shared_pos: Option<&[usize]>,
    pos_count: usize,
) -> Result<Vec<i64>> {
    let mut values = vec![0i64; elem_count.checked_mul(width).context("YPM attr overflow")?];
    let mut known = vec![false; elem_count];
    let mut opp: HashMap<u64, usize> = HashMap::new();
    let mut last_at_pos = shared_pos.map(|_| vec![usize::MAX; pos_count]);
    let mut last_known = usize::MAX;
    let mut pred = vec![0i64; width];

    let ec_u64 = elem_count as u64;
    let edge_key = |a: usize, b: usize| -> u64 { ec_u64 * (a.min(b) as u64) + (a.max(b) as u64) };

    for tri in (0..corners.len().saturating_sub(2)).step_by(3) {
        for c in 0..3usize {
            let e = corners[tri + c];
            if known[e] {
                continue;
            }
            pred.fill(0);
            let mut filled_from_shared = false;
            if let (Some(sp), Some(lap)) = (shared_pos, last_at_pos.as_deref()) {
                let prev = lap[sp[e]];
                if prev != usize::MAX {
                    let b = prev * width;
                    pred.copy_from_slice(&values[b..b + width]);
                    filled_from_shared = true;
                }
            }
            if !filled_from_shared {
                let e1 = corners[tri + (c + 1) % 3];
                let e2 = corners[tri + (c + 2) % 3];
                let k1 = e1 != e && known[e1];
                let k2 = e2 != e && known[e2];
                if k1 && k2 && e1 != e2 {
                    let o = opp.get(&edge_key(e1, e2)).copied().unwrap_or(usize::MAX);
                    let b1 = e1 * width;
                    let b2 = e2 * width;
                    if o != usize::MAX && o != e && known[o] {
                        let bo = o * width;
                        for k in 0..width {
                            pred[k] = values[b1 + k] + values[b2 + k] - values[bo + k];
                        }
                    } else {
                        for k in 0..width {
                            pred[k] = (values[b1 + k] + values[b2 + k]) >> 1;
                        }
                    }
                } else {
                    let src = if k1 {
                        e1
                    } else if k2 {
                        e2
                    } else {
                        last_known
                    };
                    if src != usize::MAX {
                        let b = src * width;
                        pred.copy_from_slice(&values[b..b + width]);
                    }
                }
            }
            let base = e * width;
            for k in 0..width {
                values[base + k] = pred[k] + streams[comp_streams[k]].zig()?;
            }
            known[e] = true;
            last_known = e;
            if let (Some(sp), Some(lap)) = (shared_pos, last_at_pos.as_deref_mut()) {
                lap[sp[e]] = e;
            }
        }
        let (a, b, d) = (corners[tri], corners[tri + 1], corners[tri + 2]);
        if a != b && b != d && a != d {
            opp.insert(edge_key(a, b), d);
            opp.insert(edge_key(b, d), a);
            opp.insert(edge_key(d, a), b);
        }
    }

    for e in 0..elem_count {
        if known[e] {
            continue;
        }
        pred.fill(0);
        let mut filled = false;
        if let (Some(sp), Some(lap)) = (shared_pos, last_at_pos.as_deref()) {
            let prev = lap[sp[e]];
            if prev != usize::MAX {
                let b = prev * width;
                pred.copy_from_slice(&values[b..b + width]);
                filled = true;
            }
        }
        if !filled && last_known != usize::MAX {
            let b = last_known * width;
            pred.copy_from_slice(&values[b..b + width]);
        }
        let base = e * width;
        for k in 0..width {
            values[base + k] = pred[k] + streams[comp_streams[k]].zig()?;
        }
        known[e] = true;
        last_known = e;
        if let (Some(sp), Some(lap)) = (shared_pos, last_at_pos.as_deref_mut()) {
            lap[sp[e]] = e;
        }
    }
    Ok(values)
}

fn predict_welded_normals(
    pos_corners: &[usize],
    positions: &[i64],
    pos_count: usize,
    bits: u8,
) -> Vec<i64> {
    let mut acc = vec![0i128; pos_count * 3];
    for tri in (0..pos_corners.len().saturating_sub(2)).step_by(3) {
        let i0 = pos_corners[tri] * 3;
        let i1 = pos_corners[tri + 1] * 3;
        let i2 = pos_corners[tri + 2] * 3;
        let ux = i128::from(positions[i1] - positions[i0]);
        let uy = i128::from(positions[i1 + 1] - positions[i0 + 1]);
        let uz = i128::from(positions[i1 + 2] - positions[i0 + 2]);
        let vx = i128::from(positions[i2] - positions[i0]);
        let vy = i128::from(positions[i2 + 1] - positions[i0 + 1]);
        let vz = i128::from(positions[i2 + 2] - positions[i0 + 2]);
        let cx = uy * vz - uz * vy;
        let cy = uz * vx - ux * vz;
        let cz = ux * vy - uy * vx;
        for c in 0..3 {
            let p = pos_corners[tri + c] * 3;
            acc[p] += cx;
            acc[p + 1] += cy;
            acc[p + 2] += cz;
        }
    }
    let mut out = vec![0i64; pos_count * 2];
    let mid = 1i64 << (bits.saturating_sub(1));
    for p in 0..pos_count {
        let (nx, ny, nz) = (acc[p * 3], acc[p * 3 + 1], acc[p * 3 + 2]);
        if nx == 0 && ny == 0 && nz == 0 {
            out[p * 2] = mid;
            out[p * 2 + 1] = mid;
        } else {
            let (fx, fy, fz) = (nx as f64, ny as f64, nz as f64);
            let len = (fx * fx + fy * fy + fz * fz).sqrt();
            let (u, v) = encode_octahedral(fx / len, fy / len, fz / len, bits);
            out[p * 2] = u;
            out[p * 2 + 1] = v;
        }
    }
    out
}

#[derive(Clone)]
struct YpmMeshRec {
    step: f32,
    normal_bits: u8,
    vert_count: usize,
    pos_count: usize,
    submeshes: Vec<usize>,
    corners: Vec<usize>,
    vpos: Vec<usize>,
    positions: Vec<i64>,
    normals: Option<Vec<i64>>,
    uv0: Option<Vec<i64>>,
    uv1: Option<Vec<i64>>,
    colors: Option<Vec<i64>>,
}

struct YpmTexture {
    name: String,
    mime: &'static str,
    data: Vec<u8>,
}

struct YpmMaterial {
    name: String,
    alpha_mode: u8,
    cutoff: f32,
    double_sided: bool,
    base_color: [f32; 4],
    metallic: f32,
    roughness: f32,
    emissive: [f32; 3],
    base_tex: Option<usize>,
}

struct YpmNode {
    name: String,
    parent: Option<usize>,
    translation: [f32; 3],
    rotation: [f32; 4],
    scale: [f32; 3],
    mesh_rec_idx: Option<usize>,
    submesh_mats: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YpmDecodeError {
    pub source_file: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YpmModelSummary {
    pub source_file: String,
    pub model_name: String,
    pub textures: usize,
    pub materials: usize,
    pub nodes: usize,
    pub unique_meshes: usize,
    pub total_vertices: usize,
    pub total_triangles: usize,
    pub glb_bytes: usize,
    #[serde(default)]
    pub dummy_textures_stripped: usize,
    #[serde(default)]
    pub has_device_meta: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screw_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_meta_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glb_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YpmDecodeReport {
    pub status: String,
    pub ypm_total: usize,
    pub ypm_decoded: usize,
    pub ypm_failed: usize,
    pub textures_exported: usize,
    #[serde(default)]
    pub device_meta_paired: usize,
    #[serde(default)]
    pub dummy_textures_stripped: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_errors: Vec<YpmDecodeError>,
    #[serde(default)]
    pub models_total: usize,
    #[serde(default)]
    pub truncated: bool,
    pub models: Vec<YpmModelSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

pub struct YpmDecodedModel {
    pub summary: YpmModelSummary,
    pub glb_bytes: Vec<u8>,
    pub textures: Vec<(String, &'static str, Vec<u8>)>,
}

pub fn decode_ypm_to_glb(source_file: &str, bytes: &[u8]) -> Result<YpmDecodedModel> {
    let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut dec = Vec::new();
        GzDecoder::new(bytes)
            .take(MAX_UNCOMP_BYTES as u64)
            .read_to_end(&mut dec)
            .context("YPM gunzip")?;
        dec
    } else {
        bytes.to_vec()
    };
    ensure!(
        raw.len() >= 16 && &raw[0..4] == b"YPM\x07",
        "not a YPM\\x07 model"
    );
    let mut hdr = YpmReader::new(&raw, 4, raw.len());
    let nchunks = hdr.var_usize(32)?;
    ensure!(nchunks == 11, "unexpected YPM chunk count {nchunks}");
    let mut sizes = Vec::with_capacity(11);
    for _ in 0..11 {
        sizes.push(hdr.var_usize(MAX_UNCOMP_BYTES)?);
    }
    let mut cur = hdr.pos;
    let mut ranges = Vec::with_capacity(11);
    for sz in sizes {
        let end = cur.checked_add(sz).context("YPM chunk range overflow")?;
        ensure!(end <= raw.len(), "YPM chunk exceeds file size");
        ranges.push((cur, end));
        cur = end;
    }
    ensure!(cur == raw.len(), "YPM trailing bytes after 11 chunks");

    let mut streams: Vec<YpmReader<'_>> = ranges
        .iter()
        .map(|&(a, b)| YpmReader::new(&raw, a, b))
        .collect();

    let model_name = streams[0].text()?;
    let normal_bits = streams[0].byte()?;
    ensure!(
        (6..=16).contains(&normal_bits),
        "bad YPM normal_bits {normal_bits}"
    );
    let uv_step = streams[0].f32()?;

    let tex_cnt = streams[0].var_usize(4096)?;
    let mut textures = Vec::with_capacity(tex_cnt);
    for _ in 0..tex_cnt {
        let tn = streams[0].text()?;
        let _tfmt = streams[0].byte()?;
        let _tflg = streams[0].byte()?;
        let _wu = streams[0].byte()?;
        let _wv = streams[0].byte()?;
        let _mnf = streams[0].byte()?;
        let _mgf = streams[0].byte()?;
        let _tw = streams[0].var_usize(32_768)?;
        let _th = streams[0].var_usize(32_768)?;
        let tlen = streams[0].var_usize(MAX_UNCOMP_BYTES)?;
        let data = streams[10].bytes_n(tlen)?;
        let mime = if data.starts_with(b"\x89PNG") {
            "image/png"
        } else if data.starts_with(&[0xff, 0xd8, 0xff]) {
            "image/jpeg"
        } else {
            "application/octet-stream"
        };
        textures.push(YpmTexture {
            name: tn,
            mime,
            data,
        });
    }

    let mat_cnt = streams[0].var_usize(4096)?;
    let mut materials = Vec::with_capacity(mat_cnt);
    for _ in 0..mat_cnt {
        let mn = streams[0].text()?;
        let _mshader = streams[0].byte()?;
        let mflags = streams[0].byte()?;
        let malpha = streams[0].byte()?;
        let cutoff = streams[0].f32()?;
        let _mqueue = streams[0].byte()?;
        let base_color = [
            streams[0].f32()?,
            streams[0].f32()?,
            streams[0].f32()?,
            streams[0].f32()?,
        ];
        let metallic = streams[0].f32()?;
        let roughness = streams[0].f32()?;
        let _nscale = streams[0].f32()?;
        let _occlusion = streams[0].f32()?;
        let emissive = [streams[0].f32()?, streams[0].f32()?, streams[0].f32()?];
        let mut base_tex = None;
        if (mflags & 2) != 0 {
            let tidx = streams[0].var_usize(textures.len().max(1))?;
            let _uv_set = streams[0].byte()?;
            let _scale = [streams[0].f32()?, streams[0].f32()?];
            let _offset = [
                streams[0].f32()?,
                streams[0].f32()?,
                streams[0].f32()?,
                streams[0].f32()?,
            ];
            if tidx < textures.len() {
                base_tex = Some(tidx);
            }
        }
        if (mflags & 4) != 0 {
            let _tidx = streams[0].var_usize(textures.len().max(1))?;
            let _uv_set = streams[0].byte()?;
            let _scale = [streams[0].f32()?, streams[0].f32()?];
            let _offset = [
                streams[0].f32()?,
                streams[0].f32()?,
                streams[0].f32()?,
                streams[0].f32()?,
            ];
        }
        materials.push(YpmMaterial {
            name: mn,
            alpha_mode: malpha,
            cutoff,
            double_sided: (mflags & 1) != 0,
            base_color,
            metallic,
            roughness,
            emissive,
            base_tex,
        });
    }

    let node_cnt = streams[0].var_usize(100_000)?;
    let mut library: Vec<YpmMeshRec> = Vec::new();
    let mut nodes: Vec<YpmNode> = Vec::with_capacity(node_cnt);

    for ni in 0..node_cnt {
        let nn = streams[0].text()?;
        let parent_raw = streams[0].var_usize(ni + 1)?;
        let parent = if parent_raw == 0 {
            None
        } else {
            Some(parent_raw - 1)
        };
        let nflg = streams[0].byte()?;
        let translation = if (nflg & 1) != 0 {
            [streams[0].f32()?, streams[0].f32()?, streams[0].f32()?]
        } else {
            [0.0, 0.0, 0.0]
        };
        let rotation = if (nflg & 2) != 0 {
            [
                streams[0].f32()?,
                streams[0].f32()?,
                streams[0].f32()?,
                streams[0].f32()?,
            ]
        } else {
            [0.0, 0.0, 0.0, 1.0]
        };
        let scale = if (nflg & 4) != 0 {
            [streams[0].f32()?, streams[0].f32()?, streams[0].f32()?]
        } else {
            [1.0, 1.0, 1.0]
        };

        let mut mesh_rec_idx = None;
        let mut submesh_mats = Vec::new();

        if (nflg & 0x80) != 0 {
            let back = streams[0].var_usize(ni)?;
            ensure!(
                back >= 1 && back <= ni,
                "YPM invalid node instance back-ref"
            );
            let src_idx = nodes[ni - back]
                .mesh_rec_idx
                .context("YPM instance source has no mesh")?;
            let sm_cnt = library[src_idx].submeshes.len();
            for _ in 0..sm_cnt {
                submesh_mats.push(streams[0].var_usize(materials.len().max(1))?);
            }
            mesh_rec_idx = Some(src_idx);
        } else if (nflg & 0x08) != 0 {
            if (nflg & 0x40) != 0 {
                let _mname = streams[0].text()?;
            }
            let mflags = streams[0].byte()?;
            let mstep = streams[0].f32()?;
            let is_copy = streams[0].byte()?;
            let rec = if is_copy == 1 {
                let back = streams[0].var_usize(library.len())?;
                ensure!(
                    back >= 1 && back <= library.len(),
                    "YPM invalid copy back-ref"
                );
                let src = library[library.len() - back].clone();
                let sm_cnt = src.submeshes.len();
                for _ in 0..sm_cnt {
                    submesh_mats.push(streams[0].var_usize(materials.len().max(1))?);
                }
                let mut aff = [0.0f32; 12];
                for v in &mut aff {
                    *v = streams[0].f32()?;
                }
                let mut positions = vec![0i64; src.pos_count * 3];
                let src_step = f64::from(src.step);
                let tgt_step = f64::from(mstep);
                for i in 0..src.pos_count {
                    let sx = src.positions[i * 3] as f64 * src_step;
                    let sy = src.positions[i * 3 + 1] as f64 * src_step;
                    let sz = src.positions[i * 3 + 2] as f64 * src_step;
                    for r in 0..3 {
                        let pred = ((f64::from(aff[r * 4]) * sx
                            + f64::from(aff[r * 4 + 1]) * sy
                            + f64::from(aff[r * 4 + 2]) * sz
                            + f64::from(aff[r * 4 + 3]))
                            / tgt_step)
                            .round_ties_even() as i64;
                        positions[i * 3 + r] = pred + streams[3 + r].zig()?;
                    }
                }
                let normals = if let Some(ref sn) = src.normals {
                    let (m00, m01, m02) = (f64::from(aff[0]), f64::from(aff[1]), f64::from(aff[2]));
                    let (m10, m11, m12) = (f64::from(aff[4]), f64::from(aff[5]), f64::from(aff[6]));
                    let (m20, m21, m22) =
                        (f64::from(aff[8]), f64::from(aff[9]), f64::from(aff[10]));
                    let c00 = m11 * m22 - m12 * m21;
                    let c01 = m12 * m20 - m10 * m22;
                    let c02 = m10 * m21 - m11 * m20;
                    let det = m00 * c00 + m01 * c01 + m02 * c02;
                    let sgn = if det < 0.0 { -1.0 } else { 1.0 };
                    let c10 = m02 * m21 - m01 * m22;
                    let c11 = m00 * m22 - m02 * m20;
                    let c12 = m01 * m20 - m00 * m21;
                    let c20 = m01 * m12 - m02 * m11;
                    let c21 = m02 * m10 - m00 * m12;
                    let c22 = m00 * m11 - m01 * m10;
                    let mut out_n = vec![0i64; src.vert_count * 2];
                    for i in 0..src.vert_count {
                        let dn = decode_octahedral(sn[i * 2], sn[i * 2 + 1], src.normal_bits);
                        let (nx, ny, nz) = (f64::from(dn[0]), f64::from(dn[1]), f64::from(dn[2]));
                        let tx = (c00 * nx + c01 * ny + c02 * nz) * sgn;
                        let ty = (c10 * nx + c11 * ny + c12 * nz) * sgn;
                        let tz = (c20 * nx + c21 * ny + c22 * nz) * sgn;
                        let (pu, pv) = encode_octahedral(tx, ty, tz, normal_bits);
                        out_n[i * 2] = pu + streams[6].zig()?;
                        out_n[i * 2 + 1] = pv + streams[6].zig()?;
                    }
                    Some(out_n)
                } else {
                    None
                };
                let uv0 = if let Some(ref u) = src.uv0 {
                    let mut o = Vec::with_capacity(u.len());
                    for &p in u {
                        o.push(p + streams[7].zig()?);
                    }
                    Some(o)
                } else {
                    None
                };
                let uv1 = if let Some(ref u) = src.uv1 {
                    let mut o = Vec::with_capacity(u.len());
                    for &p in u {
                        o.push(p + streams[8].zig()?);
                    }
                    Some(o)
                } else {
                    None
                };
                let colors = if let Some(ref c) = src.colors {
                    let mut o = Vec::with_capacity(c.len());
                    for &p in c {
                        o.push(p + streams[9].zig()?);
                    }
                    Some(o)
                } else {
                    None
                };
                YpmMeshRec {
                    step: mstep,
                    normal_bits,
                    vert_count: src.vert_count,
                    pos_count: src.pos_count,
                    submeshes: src.submeshes,
                    corners: src.corners,
                    vpos: src.vpos,
                    positions,
                    normals,
                    uv0,
                    uv1,
                    colors,
                }
            } else {
                ensure!(is_copy == 0, "unsupported YPM mesh mode {is_copy}");
                let vc = streams[0].var_usize(MAX_YPM_VERTS)?;
                let pc = streams[0].var_usize(vc)?;
                let reused = streams[0].var_usize(vc)?;
                let sm_cnt = streams[0].var_usize(1024)?;
                let mut submeshes = Vec::with_capacity(sm_cnt);
                let mut tot_idx = 0usize;
                for _ in 0..sm_cnt {
                    submesh_mats.push(streams[0].var_usize(materials.len().max(1))?);
                    let ic = streams[0].var_usize(MAX_YPM_INDICES)?;
                    submeshes.push(ic);
                    tot_idx = tot_idx
                        .checked_add(ic)
                        .context("YPM index count overflow")?;
                }
                ensure!(tot_idx <= MAX_YPM_INDICES, "YPM total indices too large");
                let mut rv = RecentVertices::new();
                let mut corners = Vec::with_capacity(tot_idx);
                for _ in 0..tot_idx {
                    let idx = rv.decode(streams[1].var()?)?;
                    ensure!(idx >= 0 && (idx as usize) < vc, "YPM corner out of range");
                    corners.push(idx as usize);
                }
                ensure!(
                    rv.high as usize == vc - reused,
                    "YPM RecentVertices highwater mismatch"
                );
                let mut vpos = Vec::with_capacity(vc);
                let mut high_p = 0usize;
                for _ in 0..vc {
                    let d = streams[2].var_usize(high_p)?;
                    let vp = if d == 0 {
                        let c = high_p;
                        high_p += 1;
                        c
                    } else {
                        high_p - d
                    };
                    vpos.push(vp);
                }
                ensure!(high_p == pc, "YPM position count mismatch");
                let pos_corners: Vec<usize> = corners.iter().map(|&c| vpos[c]).collect();
                let positions =
                    decode_parallelogram(&mut streams, &[3, 4, 5], &pos_corners, pc, 3, None, 0)?;
                let normals = if (mflags & 1) != 0 {
                    let welded = predict_welded_normals(&pos_corners, &positions, pc, normal_bits);
                    let mut last_at = vec![usize::MAX; pc];
                    let mut out_n = vec![0i64; vc * 2];
                    for vi in 0..vc {
                        let vp = vpos[vi];
                        let prev = last_at[vp];
                        let (pu, pv) = if prev == usize::MAX {
                            (welded[vp * 2], welded[vp * 2 + 1])
                        } else {
                            (out_n[prev * 2], out_n[prev * 2 + 1])
                        };
                        last_at[vp] = vi;
                        out_n[vi * 2] = pu + streams[6].zig()?;
                        out_n[vi * 2 + 1] = pv + streams[6].zig()?;
                    }
                    Some(out_n)
                } else {
                    None
                };
                let uv0 = if (mflags & 2) != 0 {
                    let mode = streams[0].byte()?;
                    ensure!(mode <= 1, "YPM bad uv0 mode {mode}");
                    let sp = (mode == 1).then_some(vpos.as_slice());
                    Some(decode_parallelogram(
                        &mut streams,
                        &[7, 7],
                        &corners,
                        vc,
                        2,
                        sp,
                        if mode == 1 { pc } else { 0 },
                    )?)
                } else {
                    None
                };
                let uv1 = if (mflags & 4) != 0 {
                    let mode = streams[0].byte()?;
                    ensure!(mode <= 1, "YPM bad uv1 mode {mode}");
                    let sp = (mode == 1).then_some(vpos.as_slice());
                    Some(decode_parallelogram(
                        &mut streams,
                        &[8, 8],
                        &corners,
                        vc,
                        2,
                        sp,
                        if mode == 1 { pc } else { 0 },
                    )?)
                } else {
                    None
                };
                let colors = if (mflags & 8) != 0 {
                    let mode = streams[0].byte()?;
                    ensure!(mode <= 1, "YPM bad color mode {mode}");
                    let sp = (mode == 1).then_some(vpos.as_slice());
                    Some(decode_parallelogram(
                        &mut streams,
                        &[9, 9, 9, 9],
                        &corners,
                        vc,
                        4,
                        sp,
                        if mode == 1 { pc } else { 0 },
                    )?)
                } else {
                    None
                };
                YpmMeshRec {
                    step: mstep,
                    normal_bits,
                    vert_count: vc,
                    pos_count: pc,
                    submeshes,
                    corners,
                    vpos,
                    positions,
                    normals,
                    uv0,
                    uv1,
                    colors,
                }
            };
            let ridx = library.len();
            library.push(rec);
            mesh_rec_idx = Some(ridx);
        }

        nodes.push(YpmNode {
            name: nn,
            parent,
            translation,
            rotation,
            scale,
            mesh_rec_idx,
            submesh_mats,
        });
    }

    for (i, st) in streams.iter().enumerate() {
        ensure!(
            st.at_end(),
            "YPM stream[{i}] not fully consumed ({}/{})",
            st.pos,
            st.end
        );
    }

    // Build binary glTF 2.0 `.glb` containing hierarchy, meshes, PBR materials & embedded images.
    let mut bin: Vec<u8> = Vec::new();
    let mut buffer_views: Vec<Value> = Vec::new();
    let mut accessors: Vec<Value> = Vec::new();
    let mut gltf_images: Vec<Value> = Vec::new();
    let mut gltf_textures: Vec<Value> = Vec::new();
    let mut gltf_materials: Vec<Value> = Vec::new();

    let push_bv =
        |bin: &mut Vec<u8>, bvs: &mut Vec<Value>, data: &[u8], target: Option<u32>| -> usize {
            while !bin.len().is_multiple_of(4) {
                bin.push(0);
            }
            let off = bin.len();
            bin.extend_from_slice(data);
            let mut obj = json!({ "buffer": 0, "byteOffset": off, "byteLength": data.len() });
            if let Some(t) = target {
                obj["target"] = json!(t);
            }
            let idx = bvs.len();
            bvs.push(obj);
            idx
        };

    for tex in &textures {
        let bv = push_bv(&mut bin, &mut buffer_views, &tex.data, None);
        let img_idx = gltf_images.len();
        gltf_images.push(json!({
            "name": tex.name,
            "bufferView": bv,
            "mimeType": tex.mime
        }));
        gltf_textures.push(json!({ "source": img_idx, "sampler": 0 }));
    }

    let mut dummy_textures_stripped = 0usize;
    let dummy_tex_flags: Vec<bool> = textures
        .iter()
        .map(|t| t.mime == "image/png" && is_dummy_solid_grey_png(&t.data))
        .collect();
    for mat in &materials {
        let mut pbr = json!({
            "baseColorFactor": mat.base_color,
            "metallicFactor": mat.metallic,
            "roughnessFactor": mat.roughness,
        });
        let mut stripped_this = false;
        if let Some(ti) = mat.base_tex {
            if dummy_tex_flags.get(ti).copied().unwrap_or(false) {
                stripped_this = true;
                dummy_textures_stripped += 1;
            } else {
                pbr["baseColorTexture"] = json!({ "index": ti });
            }
        }
        let mut m = json!({
            "name": mat.name,
            "pbrMetallicRoughness": pbr,
            "doubleSided": mat.double_sided,
        });
        if stripped_this {
            m["extras"] = json!({ "palette_color_required": true });
        }
        if mat.emissive.iter().any(|&v| v > 0.0) {
            m["emissiveFactor"] = json!(mat.emissive);
        }
        if mat.alpha_mode == 1 {
            m["alphaMode"] = json!("MASK");
            m["alphaCutoff"] = json!(mat.cutoff);
        } else if mat.alpha_mode == 2 {
            m["alphaMode"] = json!("BLEND");
        }
        gltf_materials.push(m);
    }

    // Encode each unique mesh geometry attribute set once (reusing accessors across instances).
    struct RecGlbAttrs {
        pos_acc: usize,
        norm_acc: Option<usize>,
        uv0_acc: Option<usize>,
        uv1_acc: Option<usize>,
        col_acc: Option<usize>,
        submesh_idx_accs: Vec<usize>,
    }
    let mut rec_attrs = Vec::with_capacity(library.len());
    let mut total_vertices = 0usize;
    let mut total_triangles = 0usize;
    for rec in &library {
        total_vertices += rec.vert_count;
        let mut pos_bytes = Vec::with_capacity(rec.vert_count * 12);
        let mut pmin = [f32::INFINITY; 3];
        let mut pmax = [f32::NEG_INFINITY; 3];
        for vi in 0..rec.vert_count {
            let vp = rec.vpos[vi] * 3;
            let px = -(rec.positions[vp] as f32 * rec.step);
            let py = rec.positions[vp + 1] as f32 * rec.step;
            let pz = rec.positions[vp + 2] as f32 * rec.step;
            pmin = [pmin[0].min(px), pmin[1].min(py), pmin[2].min(pz)];
            pmax = [pmax[0].max(px), pmax[1].max(py), pmax[2].max(pz)];
            pos_bytes.extend_from_slice(&px.to_le_bytes());
            pos_bytes.extend_from_slice(&py.to_le_bytes());
            pos_bytes.extend_from_slice(&pz.to_le_bytes());
        }
        if !pmin[0].is_finite() {
            pmin = [0.0; 3];
            pmax = [0.0; 3];
        }
        let pos_bv = push_bv(&mut bin, &mut buffer_views, &pos_bytes, Some(34962));
        let pos_acc = accessors.len();
        accessors.push(json!({
            "bufferView": pos_bv,
            "componentType": 5126,
            "count": rec.vert_count,
            "type": "VEC3",
            "min": pmin,
            "max": pmax
        }));

        let norm_acc = rec.normals.as_ref().map(|ns| {
            let mut nb = Vec::with_capacity(rec.vert_count * 12);
            for vi in 0..rec.vert_count {
                let d = decode_octahedral(ns[vi * 2], ns[vi * 2 + 1], rec.normal_bits);
                nb.extend_from_slice(&(-d[0]).to_le_bytes());
                nb.extend_from_slice(&d[1].to_le_bytes());
                nb.extend_from_slice(&d[2].to_le_bytes());
            }
            let bv = push_bv(&mut bin, &mut buffer_views, &nb, Some(34962));
            let ai = accessors.len();
            accessors.push(json!({
                "bufferView": bv,
                "componentType": 5126,
                "count": rec.vert_count,
                "type": "VEC3"
            }));
            ai
        });

        let encode_uv = |uv_data: &[i64],
                         bin: &mut Vec<u8>,
                         bvs: &mut Vec<Value>,
                         accs: &mut Vec<Value>|
         -> usize {
            let mut ub = Vec::with_capacity(rec.vert_count * 8);
            for vi in 0..rec.vert_count {
                let u = uv_data[vi * 2] as f32 * uv_step;
                let v = 1.0 - (uv_data[vi * 2 + 1] as f32 * uv_step);
                ub.extend_from_slice(&u.to_le_bytes());
                ub.extend_from_slice(&v.to_le_bytes());
            }
            let bv = push_bv(bin, bvs, &ub, Some(34962));
            let ai = accs.len();
            accs.push(json!({
                "bufferView": bv,
                "componentType": 5126,
                "count": rec.vert_count,
                "type": "VEC2"
            }));
            ai
        };
        let uv0_acc = rec
            .uv0
            .as_deref()
            .map(|u| encode_uv(u, &mut bin, &mut buffer_views, &mut accessors));
        let uv1_acc = rec
            .uv1
            .as_deref()
            .map(|u| encode_uv(u, &mut bin, &mut buffer_views, &mut accessors));
        let col_acc = rec.colors.as_ref().map(|cols| {
            let mut cb = Vec::with_capacity(rec.vert_count * 16);
            for vi in 0..rec.vert_count {
                for ch in 0..4 {
                    let f = (cols[vi * 4 + ch].clamp(0, 255) as f32) / 255.0;
                    cb.extend_from_slice(&f.to_le_bytes());
                }
            }
            let bv = push_bv(&mut bin, &mut buffer_views, &cb, Some(34962));
            let ai = accessors.len();
            accessors.push(json!({
                "bufferView": bv,
                "componentType": 5126,
                "count": rec.vert_count,
                "type": "VEC4"
            }));
            ai
        });

        let mut submesh_idx_accs = Vec::with_capacity(rec.submeshes.len());
        let mut cursor = 0usize;
        for &ic in &rec.submeshes {
            let slice = &rec.corners[cursor..cursor + ic];
            cursor += ic;
            let mut ib = Vec::with_capacity(ic * 4);
            for tri in slice.chunks_exact(3) {
                total_triangles += 1;
                ib.extend_from_slice(&(tri[0] as u32).to_le_bytes());
                ib.extend_from_slice(&(tri[2] as u32).to_le_bytes());
                ib.extend_from_slice(&(tri[1] as u32).to_le_bytes());
            }
            let bv = push_bv(&mut bin, &mut buffer_views, &ib, Some(34963));
            let ai = accessors.len();
            accessors.push(json!({
                "bufferView": bv,
                "componentType": 5125,
                "count": (slice.len() / 3) * 3,
                "type": "SCALAR"
            }));
            submesh_idx_accs.push(ai);
        }

        rec_attrs.push(RecGlbAttrs {
            pos_acc,
            norm_acc,
            uv0_acc,
            uv1_acc,
            col_acc,
            submesh_idx_accs,
        });
    }

    let mut gltf_meshes: Vec<Value> = Vec::new();
    let mut children_map: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut root_nodes = Vec::new();
    for (ni, n) in nodes.iter().enumerate() {
        if let Some(p) = n.parent {
            children_map[p].push(ni);
        } else {
            root_nodes.push(ni);
        }
    }
    let mut gltf_nodes: Vec<Value> = Vec::with_capacity(nodes.len());
    for (ni, n) in nodes.iter().enumerate() {
        let mut obj = json!({
            "name": n.name,
            "translation": [-n.translation[0], n.translation[1], n.translation[2]],
            "rotation": [n.rotation[0], -n.rotation[1], -n.rotation[2], n.rotation[3]],
            "scale": n.scale,
        });
        if !children_map[ni].is_empty() {
            obj["children"] = json!(children_map[ni]);
        }
        if let Some(ridx) = n.mesh_rec_idx {
            let attrs = &rec_attrs[ridx];
            let mut prims = Vec::with_capacity(attrs.submesh_idx_accs.len());
            for (si, &iacc) in attrs.submesh_idx_accs.iter().enumerate() {
                let mut amap = json!({ "POSITION": attrs.pos_acc });
                if let Some(na) = attrs.norm_acc {
                    amap["NORMAL"] = json!(na);
                }
                if let Some(ua) = attrs.uv0_acc {
                    amap["TEXCOORD_0"] = json!(ua);
                }
                if let Some(ub) = attrs.uv1_acc {
                    amap["TEXCOORD_1"] = json!(ub);
                }
                if let Some(ca) = attrs.col_acc {
                    amap["COLOR_0"] = json!(ca);
                }
                let mut prim = json!({ "attributes": amap, "indices": iacc });
                if let Some(&mi) = n.submesh_mats.get(si)
                    && mi < gltf_materials.len()
                {
                    prim["material"] = json!(mi);
                }
                prims.push(prim);
            }
            let mesh_idx = gltf_meshes.len();
            gltf_meshes.push(json!({ "name": n.name, "primitives": prims }));
            obj["mesh"] = json!(mesh_idx);
        }
        gltf_nodes.push(obj);
    }

    while !bin.len().is_multiple_of(4) {
        bin.push(0);
    }
    let mut doc = json!({
        "asset": { "version": "2.0", "generator": "Cuts Anything" },
        "scene": 0,
        "scenes": [{ "name": model_name, "nodes": root_nodes }],
        "nodes": gltf_nodes,
        "meshes": gltf_meshes,
        "accessors": accessors,
        "bufferViews": buffer_views,
        "buffers": [{ "byteLength": bin.len() }],
    });
    if !gltf_materials.is_empty() {
        doc["materials"] = json!(gltf_materials);
    }
    if !gltf_textures.is_empty() {
        doc["samplers"] =
            json!([{ "magFilter": 9729, "minFilter": 9987, "wrapS": 10497, "wrapT": 10497 }]);
        doc["images"] = json!(gltf_images);
        doc["textures"] = json!(gltf_textures);
    }

    let mut json_bytes = serde_json::to_vec(&doc)?;
    while !json_bytes.len().is_multiple_of(4) {
        json_bytes.push(0x20);
    }
    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(&0x4654_6c67u32.to_le_bytes()); // glTF
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4e4f_534au32.to_le_bytes()); // JSON
    glb.extend_from_slice(&json_bytes);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004e_4942u32.to_le_bytes()); // BIN\0
    glb.extend_from_slice(&bin);

    let out_textures = textures
        .into_iter()
        .map(|t| (t.name, t.mime, t.data))
        .collect();
    let summary = YpmModelSummary {
        source_file: source_file.to_owned(),
        model_name,
        textures: gltf_images.len(),
        materials: gltf_materials.len(),
        nodes: gltf_nodes.len(),
        unique_meshes: library.len(),
        total_vertices,
        total_triangles,
        glb_bytes: glb.len(),
        dummy_textures_stripped,
        has_device_meta: false,
        part_count: None,
        screw_count: None,
        device_meta_path: None,
        glb_path: None,
    };
    Ok(YpmDecodedModel {
        summary,
        glb_bytes: glb,
        textures: out_textures,
    })
}

pub fn decode_ypm_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<YpmDecodeReport> {
    decode_ypm_path_with_flags(path, output_dir, limit, false)
}

pub fn decode_ypm_path_with_flags(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
    full_json: bool,
) -> Result<YpmDecodeReport> {
    let all_entries =
        collect_matching_entries(path, |low| low.ends_with(".ypm") || low.ends_with(".json"))?;
    let mut entries = Vec::new();
    let mut sibling_jsons: HashMap<String, Vec<u8>> = HashMap::new();
    for (name, bytes) in all_entries {
        let low = norm_path(&name);
        if low.ends_with(".ypm") {
            entries.push((name, bytes));
        } else if low.ends_with(".json")
            && let Some(stem) = low.rsplit('/').next().and_then(|f| f.strip_suffix(".json"))
        {
            sibling_jsons.entry(stem.to_owned()).or_insert(bytes);
        }
    }
    let cap = limit.max(1);
    let model_dir = output_dir.map(|d| d.join("ypm_models"));
    let tex_dir = output_dir.map(|d| d.join("ypm_textures"));
    if let Some(ref d) = model_dir {
        fs::create_dir_all(d)?;
    }
    if let Some(ref d) = tex_dir {
        fs::create_dir_all(d)?;
    }

    let ypm_total = entries.len();
    let mut ypm_decoded = 0usize;
    let mut ypm_failed = 0usize;
    let mut textures_exported = 0usize;
    let mut device_meta_paired = 0usize;
    let mut dummy_textures_stripped = 0usize;
    let mut sample_errors = Vec::new();
    let mut models = Vec::new();
    let mut device_meta_index = BTreeMap::<String, Value>::new();

    for (name, bytes) in entries {
        match decode_ypm_to_glb(&name, &bytes) {
            Ok(mut decoded) => {
                ypm_decoded += 1;
                dummy_textures_stripped += decoded.summary.dummy_textures_stripped;
                let src_stem = norm_path(&name)
                    .rsplit('/')
                    .next()
                    .and_then(|f| f.strip_suffix(".ypm"))
                    .unwrap_or("")
                    .to_owned();
                let model_stem_low = decoded.summary.model_name.to_ascii_lowercase();
                let meta_opt = sibling_jsons
                    .get(&src_stem)
                    .or_else(|| sibling_jsons.get(&model_stem_low))
                    .and_then(|jb| serde_json::from_slice::<Value>(jb).ok());
                let stem = sanitize_stem(&decoded.summary.model_name, "model");
                if let Some(meta_val) = meta_opt {
                    decoded.summary.has_device_meta = true;
                    decoded.summary.part_count = meta_val
                        .get("partCount")
                        .and_then(Value::as_u64)
                        .map(|v| v as usize)
                        .or_else(|| {
                            meta_val
                                .get("parts")
                                .and_then(Value::as_array)
                                .map(Vec::len)
                        });
                    decoded.summary.screw_count = meta_val
                        .get("screwCount")
                        .and_then(Value::as_u64)
                        .map(|v| v as usize);
                    device_meta_paired += 1;
                    if let Some(ref md) = model_dir
                        && ypm_decoded <= cap
                    {
                        let mdest = md.join(format!("{stem}.device-meta.json"));
                        let _ = fs::write(&mdest, serde_json::to_string_pretty(&meta_val)?);
                        decoded.summary.device_meta_path = Some(mdest.display().to_string());
                    }
                    device_meta_index.insert(stem.clone(), meta_val);
                }
                if let Some(ref md) = model_dir
                    && ypm_decoded <= cap
                {
                    let dest = md.join(format!("{stem}.glb"));
                    fs::write(&dest, &decoded.glb_bytes)?;
                    decoded.summary.glb_path = Some(dest.display().to_string());
                    if let Some(ref td) = tex_dir {
                        for (ti, (tname, mime, tdata)) in decoded.textures.iter().enumerate() {
                            let ext = if *mime == "image/png" {
                                "png"
                            } else if *mime == "image/jpeg" {
                                "jpg"
                            } else {
                                "bin"
                            };
                            let fname =
                                format!("{stem}_{ti}_{}.{ext}", sanitize_stem(tname, "tex"));
                            if fs::write(td.join(fname), tdata).is_ok() {
                                textures_exported += 1;
                            }
                        }
                    }
                }
                models.push(decoded.summary);
            }
            Err(e) => {
                ypm_failed += 1;
                if sample_errors.len() < 10 {
                    sample_errors.push(YpmDecodeError {
                        source_file: name,
                        error: e.to_string(),
                    });
                }
            }
        }
    }

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        if !models.is_empty() {
            fs::write(
                out.join("ypm_models.json"),
                serde_json::to_string_pretty(&models)?,
            )?;
        }
        if !device_meta_index.is_empty() {
            fs::write(
                out.join("device-meta.json"),
                serde_json::to_string_pretty(&device_meta_index)?,
            )?;
        }
    }

    let status = if ypm_total > 0 && ypm_decoded == 0 && ypm_failed > 0 {
        "failed"
    } else if ypm_decoded > 0 && ypm_failed > 0 {
        "partial"
    } else {
        "complete"
    };
    let models_total = models.len();
    let mut truncated = false;
    if !full_json {
        let view_cap = limit.clamp(1, 25);
        if models.len() > view_cap {
            models.truncate(view_cap);
            truncated = true;
        }
    }

    Ok(YpmDecodeReport {
        status: status.into(),
        ypm_total,
        ypm_decoded,
        ypm_failed,
        textures_exported,
        device_meta_paired,
        dummy_textures_stripped,
        sample_errors,
        models_total,
        truncated,
        models,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

// ============================================================================
// Unified 1-Touch Scanner across all 4 custom non-Unity asset families
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileAssetsReport {
    pub status: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blk: Option<BlkUnpackReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin1: Option<Bin1DecodeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fgui_suite: Option<FguiSuiteReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ypm: Option<YpmDecodeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

pub fn extract_mobile_assets(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<MobileAssetsReport> {
    let blk = unpack_blk_path(path, output_dir, limit)?;
    let bin1 = decode_bin1_path(path, output_dir, limit)?;
    let fgui = unpack_fgui_suite_path(path, output_dir, limit)?;
    let ypm = decode_ypm_path(path, output_dir, limit)?;

    let report = MobileAssetsReport {
        status: "complete".into(),
        path: path.display().to_string(),
        blk: (blk.blk_dds_total > 0 || blk.blk_bin_total > 0 || blk.plxe_encrypted_xml > 0)
            .then_some(blk),
        bin1: (bin1.bin1_total > 0 || bin1.atlases_found > 0 || bin1.nine_slice_refs > 0)
            .then_some(bin1),
        fgui_suite: (fgui.fui_total > 0
            || fgui.raw_astc_total > 0
            || fgui.csb_total > 0
            || fgui.blu_total > 0)
            .then_some(fgui),
        ypm: (ypm.ypm_total > 0).then_some(ypm),
        output_dir: output_dir.map(|p| p.display().to_string()),
    };

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        fs::write(
            out.join("mobile_assets_manifest.json"),
            serde_json::to_string_pretty(&report)?,
        )?;
    }

    Ok(report)
}

// ============================================================================
// Wave 14 Shared Pure-Rust Image Codecs, Post-Processors & GLB Normalizer
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub fn build_css_border_image_hint(
    source: &str,
    name: &str,
    width: i32,
    height: i32,
    top: i32,
    right: i32,
    bottom: i32,
    left: i32,
) -> CssNineSliceHint {
    let fname = name.replace('\\', "/");
    let border_image_css = format!(
        "border-image: url(\"{fname}\") {top} {right} {bottom} {left} fill / {top}px {right}px {bottom}px {left}px stretch;"
    );
    CssNineSliceHint {
        source: source.to_owned(),
        name: name.to_owned(),
        width,
        height,
        top,
        right,
        bottom,
        left,
        border_image_css,
    }
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ia = i32::from(a);
    let ib = i32::from(b);
    let ic = i32::from(c);
    let p = ia + ib - ic;
    let pa = (p - ia).abs();
    let pb = (p - ib).abs();
    let pc = (p - ic).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Pure-Rust PNG decoder (`bit_depth == 8`, non-interlaced, color types 0/2/3/4/6) -> RGBA8.
pub fn decode_png_to_rgba8(png: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    const SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    ensure!(png.len() >= 33 && png[0..8] == SIG, "not a valid PNG");
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut plte: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();
    let mut saw_ihdr = false;

    while pos + 12 <= png.len() {
        let len = u32_be(png, pos).unwrap_or(0) as usize;
        let ctype = &png[pos + 4..pos + 8];
        let dstart = pos + 8;
        let Some(dend) = dstart.checked_add(len) else {
            bail!("PNG chunk overflow");
        };
        ensure!(dend + 4 <= png.len(), "truncated PNG chunk");
        let chunk = &png[dstart..dend];
        match ctype {
            b"IHDR" => {
                ensure!(chunk.len() == 13, "invalid PNG IHDR");
                width = u32_be(chunk, 0).unwrap_or(0);
                height = u32_be(chunk, 4).unwrap_or(0);
                bit_depth = chunk[8];
                color_type = chunk[9];
                interlace = chunk[12];
                saw_ihdr = true;
            }
            b"PLTE" => {
                for rgb in chunk.chunks_exact(3) {
                    plte.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns.extend_from_slice(chunk);
            }
            b"IDAT" => {
                ensure!(
                    idat.len() + chunk.len() <= MAX_FILE_BYTES,
                    "PNG IDAT exceeds limit"
                );
                idat.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = dend + 4;
    }

    ensure!(
        saw_ihdr
            && width > 0
            && height > 0
            && width <= MAX_TEXTURE_DIM
            && height <= MAX_TEXTURE_DIM,
        "invalid PNG dimensions"
    );
    ensure!(interlace == 0, "interlaced PNG unsupported");
    ensure!(bit_depth == 8, "unsupported PNG bit depth {bit_depth}");
    let bpp = match color_type {
        0 => 1usize,
        2 => 3usize,
        3 => 1usize,
        4 => 2usize,
        6 => 4usize,
        other => bail!("unsupported PNG color type {other}"),
    };
    let row_bytes = (width as usize)
        .checked_mul(bpp)
        .context("PNG row overflow")?;
    let expected = (row_bytes + 1)
        .checked_mul(height as usize)
        .context("PNG image overflow")?;
    ensure!(expected <= MAX_UNCOMP_BYTES, "PNG exceeds memory budget");

    let mut raw = Vec::with_capacity(expected.min(16 * 1024 * 1024));
    ZlibDecoder::new(idat.as_slice())
        .take(expected as u64 + 1)
        .read_to_end(&mut raw)
        .context("PNG inflate IDAT")?;
    ensure!(raw.len() >= expected, "truncated PNG scanline stream");

    let mut recon = vec![0u8; row_bytes * height as usize];
    for y in 0..height as usize {
        let filter = raw[y * (row_bytes + 1)];
        let src = &raw[y * (row_bytes + 1) + 1..(y + 1) * (row_bytes + 1)];
        let dst_off = y * row_bytes;
        for x in 0..row_bytes {
            let left = if x >= bpp {
                recon[dst_off + x - bpp]
            } else {
                0
            };
            let up = if y > 0 {
                recon[dst_off - row_bytes + x]
            } else {
                0
            };
            let up_left = if y > 0 && x >= bpp {
                recon[dst_off - row_bytes + x - bpp]
            } else {
                0
            };
            let val = match filter {
                0 => src[x],
                1 => src[x].wrapping_add(left),
                2 => src[x].wrapping_add(up),
                3 => src[x].wrapping_add(((u16::from(left) + u16::from(up)) >> 1) as u8),
                4 => src[x].wrapping_add(paeth_predictor(left, up, up_left)),
                f => bail!("unsupported PNG filter {f}"),
            };
            recon[dst_off + x] = val;
        }
    }

    let npx = (width as usize) * (height as usize);
    let mut rgba = vec![0u8; npx * 4];
    match color_type {
        6 => rgba.copy_from_slice(&recon[..npx * 4]),
        2 => {
            for i in 0..npx {
                rgba[i * 4] = recon[i * 3];
                rgba[i * 4 + 1] = recon[i * 3 + 1];
                rgba[i * 4 + 2] = recon[i * 3 + 2];
                rgba[i * 4 + 3] = 255;
            }
        }
        0 => {
            for i in 0..npx {
                let g = recon[i];
                rgba[i * 4] = g;
                rgba[i * 4 + 1] = g;
                rgba[i * 4 + 2] = g;
                rgba[i * 4 + 3] = 255;
            }
        }
        4 => {
            for i in 0..npx {
                let g = recon[i * 2];
                rgba[i * 4] = g;
                rgba[i * 4 + 1] = g;
                rgba[i * 4 + 2] = g;
                rgba[i * 4 + 3] = recon[i * 2 + 1];
            }
        }
        3 => {
            for i in 0..npx {
                let idx = usize::from(recon[i]);
                let rgb = plte.get(idx).copied().unwrap_or([0, 0, 0]);
                let a = trns.get(idx).copied().unwrap_or(255);
                rgba[i * 4] = rgb[0];
                rgba[i * 4 + 1] = rgb[1];
                rgba[i * 4 + 2] = rgb[2];
                rgba[i * 4 + 3] = a;
            }
        }
        _ => unreachable!(),
    }
    Ok((width, height, rgba))
}

/// Detect small (`<= 8x8`) uniform solid-grey placeholder PNGs used as dummy albedo maps.
pub fn is_dummy_solid_grey_png(bytes: &[u8]) -> bool {
    let Ok((w, h, rgba)) = decode_png_to_rgba8(bytes) else {
        return false;
    };
    if w > 8 || h > 8 || rgba.len() < 4 {
        return false;
    }
    let (r0, g0, b0) = (rgba[0], rgba[1], rgba[2]);
    if r0.abs_diff(g0) > 1 || g0.abs_diff(b0) > 1 {
        return false;
    }
    rgba.chunks_exact(4)
        .all(|p| p[0] == r0 && p[1] == g0 && p[2] == b0)
}

/// Strip `<= 8x8` solid-grey dummy `baseColorTexture` references from an existing `.glb` buffer,
/// preserving `baseColorFactor` and marking `extras.palette_color_required = true`.
pub fn strip_glb_dummy_grey_albedo(glb_bytes: &[u8]) -> Result<(Vec<u8>, usize)> {
    ensure!(
        glb_bytes.len() >= 20 && u32_le(glb_bytes, 0) == Some(0x4654_6c67),
        "not a binary glTF (.glb)"
    );
    let json_len = u32_le(glb_bytes, 12).context("GLB JSON length")? as usize;
    ensure!(
        u32_le(glb_bytes, 16) == Some(0x4e4f_534a) && 20 + json_len <= glb_bytes.len(),
        "invalid GLB JSON chunk"
    );
    let mut doc: Value = serde_json::from_slice(&glb_bytes[20..20 + json_len])?;
    let bin_start = 20 + json_len;
    let bin_bytes: &[u8] = if bin_start + 8 <= glb_bytes.len()
        && u32_le(glb_bytes, bin_start + 4) == Some(0x004e_4942)
    {
        let blen = u32_le(glb_bytes, bin_start).unwrap_or(0) as usize;
        glb_bytes
            .get(bin_start + 8..bin_start + 8 + blen.min(glb_bytes.len() - bin_start - 8))
            .unwrap_or(&[])
    } else {
        &[]
    };

    let bvs = doc.get("bufferViews").and_then(Value::as_array);
    let imgs = doc.get("images").and_then(Value::as_array);
    let texs = doc.get("textures").and_then(Value::as_array);
    let mut dummy_tex_indices = HashSet::new();
    if let (Some(bvs), Some(imgs), Some(texs)) = (bvs, imgs, texs) {
        for (ti, tval) in texs.iter().enumerate() {
            let Some(img_idx) = tval.get("source").and_then(Value::as_u64) else {
                continue;
            };
            let Some(img) = imgs.get(img_idx as usize) else {
                continue;
            };
            if img.get("mimeType").and_then(Value::as_str) != Some("image/png") {
                continue;
            }
            let Some(bv_idx) = img.get("bufferView").and_then(Value::as_u64) else {
                continue;
            };
            let Some(bv) = bvs.get(bv_idx as usize) else {
                continue;
            };
            let off = bv.get("byteOffset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let len = bv.get("byteLength").and_then(Value::as_u64).unwrap_or(0) as usize;
            if let Some(slice) = bin_bytes.get(off..off.saturating_add(len))
                && is_dummy_solid_grey_png(slice)
            {
                dummy_tex_indices.insert(ti as u64);
            }
        }
    }
    if dummy_tex_indices.is_empty() {
        return Ok((glb_bytes.to_vec(), 0));
    }
    let mut stripped = 0usize;
    if let Some(mats) = doc.get_mut("materials").and_then(Value::as_array_mut) {
        for mat in mats {
            let hit = mat
                .get("pbrMetallicRoughness")
                .and_then(|p| p.get("baseColorTexture"))
                .and_then(|t| t.get("index"))
                .and_then(Value::as_u64)
                .is_some_and(|i| dummy_tex_indices.contains(&i));
            if hit {
                if let Some(pbr) = mat
                    .get_mut("pbrMetallicRoughness")
                    .and_then(Value::as_object_mut)
                {
                    pbr.remove("baseColorTexture");
                }
                let extras = mat.as_object_mut().and_then(|m| {
                    m.entry("extras")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                });
                if let Some(ex) = extras {
                    ex.insert("palette_color_required".into(), json!(true));
                }
                stripped += 1;
            }
        }
    }
    if stripped == 0 {
        return Ok((glb_bytes.to_vec(), 0));
    }
    let mut jbytes = serde_json::to_vec(&doc)?;
    while !jbytes.len().is_multiple_of(4) {
        jbytes.push(0x20);
    }
    let tail = &glb_bytes[bin_start..];
    let total_len = 12 + 8 + jbytes.len() + tail.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&0x4654_6c67u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(total_len as u32).to_le_bytes());
    out.extend_from_slice(&(jbytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&0x4e4f_534au32.to_le_bytes());
    out.extend_from_slice(&jbytes);
    out.extend_from_slice(tail);
    Ok((out, stripped))
}

struct LsbBitWriter {
    bytes: Vec<u8>,
    acc: u64,
    bits: u32,
}

impl LsbBitWriter {
    fn new(cap: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(cap),
            acc: 0,
            bits: 0,
        }
    }
    fn write(&mut self, val: u32, nbits: u32) {
        self.acc |= u64::from(val) << self.bits;
        self.bits += nbits;
        while self.bits >= 8 {
            self.bytes.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.bytes.push((self.acc & 0xff) as u8);
        }
        self.bytes
    }
}

fn reverse_bits_u32(mut code: u32, len: u32) -> u32 {
    let mut r = 0u32;
    for _ in 0..len {
        r = (r << 1) | (code & 1);
        code >>= 1;
    }
    r
}

fn build_limited_huffman_lengths(freqs: &[u64], max_len: u8) -> Vec<u8> {
    let mut active: Vec<(usize, u64)> = freqs
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c > 0)
        .map(|(i, &c)| (i, c))
        .collect();
    let mut lengths = vec![0u8; freqs.len()];
    if active.is_empty() {
        return lengths;
    }
    if active.len() == 1 {
        lengths[active[0].0] = 1;
        return lengths;
    }
    if active.len() == 2 {
        lengths[active[0].0] = 1;
        lengths[active[1].0] = 1;
        return lengths;
    }
    // Build standard binary Huffman tree using simple vector merge (alphabet <= 280).
    let mut nodes: Vec<(u64, Option<usize>, Option<usize>, Option<usize>)> = active
        .iter()
        .map(|&(sym, w)| (w, Some(sym), None, None))
        .collect();
    let mut live: Vec<usize> = (0..nodes.len()).collect();
    while live.len() > 1 {
        live.sort_by_key(|&ni| nodes[ni].0);
        let a = live.remove(0);
        let b = live.remove(0);
        let parent = nodes.len();
        nodes.push((nodes[a].0 + nodes[b].0, None, Some(a), Some(b)));
        live.push(parent);
    }
    let mut stack = vec![(live[0], 0u8)];
    let mut overflow = false;
    while let Some((ni, depth)) = stack.pop() {
        if let Some(sym) = nodes[ni].1 {
            let d = depth.max(1);
            if d > max_len {
                overflow = true;
            }
            lengths[sym] = d.min(max_len);
        } else {
            if let Some(l) = nodes[ni].2 {
                stack.push((l, depth.saturating_add(1)));
            }
            if let Some(r) = nodes[ni].3 {
                stack.push((r, depth.saturating_add(1)));
            }
        }
    }
    if overflow {
        // Rebalance strictly into a Kraft-complete tree with all lengths <= max_len.
        let target = 1i64 << u32::from(max_len);
        active.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut kraft: i64 = lengths
            .iter()
            .filter(|&&l| l > 0)
            .map(|&l| 1i64 << u32::from(max_len - l))
            .sum();
        while kraft > target {
            let mut changed = false;
            for &(sym, _) in active.iter().rev() {
                if lengths[sym] > 0 && lengths[sym] < max_len {
                    let old_c = 1i64 << u32::from(max_len - lengths[sym]);
                    lengths[sym] += 1;
                    let new_c = 1i64 << u32::from(max_len - lengths[sym]);
                    kraft -= old_c - new_c;
                    changed = true;
                    if kraft <= target {
                        break;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        while kraft < target {
            let mut changed = false;
            for &(sym, _) in &active {
                if lengths[sym] > 1 {
                    let old_c = 1i64 << u32::from(max_len - lengths[sym]);
                    let gain = old_c; // halving length doubles Kraft share
                    if kraft + gain <= target {
                        lengths[sym] -= 1;
                        kraft += gain;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }
    let target = 1i64 << u32::from(max_len);
    let kraft_check: i64 = lengths
        .iter()
        .filter(|&&l| l > 0)
        .map(|&l| 1i64 << u32::from(max_len - l))
        .sum();
    if kraft_check != target && lengths.len() >= 256 {
        lengths.fill(0);
        for slot in &mut lengths[..256] {
            *slot = 8;
        }
    }
    lengths
}

fn write_vp8l_prefix_code(bw: &mut LsbBitWriter, freqs: &[u64]) -> Vec<(u32, u32)> {
    let used: Vec<usize> = freqs
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c > 0)
        .map(|(i, _)| i)
        .collect();
    let mut table = vec![(0u32, 0u32); freqs.len()];
    if used.is_empty() {
        // Simple 1-symbol code for symbol 0
        bw.write(1, 1); // is_simple = true
        bw.write(0, 1); // num_symbols - 1 = 0
        bw.write(0, 1); // 1-bit symbol
        bw.write(0, 1); // symbol = 0
        return table;
    }
    if used.len() == 1 {
        let s0 = used[0] as u32;
        bw.write(1, 1); // is_simple = true
        bw.write(0, 1); // num_symbols - 1 = 0
        bw.write(1, 1); // is_first_8bits = true
        bw.write(s0, 8);
        return table;
    }
    if used.len() == 2 && used[0] < 256 && used[1] < 256 {
        let (s0, s1) = (used[0] as u32, used[1] as u32);
        bw.write(1, 1); // is_simple = true
        bw.write(1, 1); // num_symbols - 1 = 1
        bw.write(1, 1); // is_first_8bits = true
        bw.write(s0, 8);
        bw.write(s1, 8);
        table[s0 as usize] = (0, 1);
        table[s1 as usize] = (1, 1);
        return table;
    }

    let lengths = build_limited_huffman_lengths(freqs, 15);
    // Assign canonical codes (ascending len, then ascending symbol) and store bit-reversed.
    let mut bl_count = [0u32; 16];
    for &l in &lengths {
        if l > 0 {
            bl_count[usize::from(l)] += 1;
        }
    }
    let mut next_code = [0u32; 16];
    let mut code = 0u32;
    for bits in 1..=15 {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    for (sym, &l) in lengths.iter().enumerate() {
        if l > 0 {
            let c = next_code[usize::from(l)];
            next_code[usize::from(l)] += 1;
            table[sym] = (reverse_bits_u32(c, u32::from(l)), u32::from(l));
        }
    }

    // Normal prefix code with uniform 4-bit code-length-code over symbols 0..=15.
    // RFC 9649 kCodeLengthCodeOrder = [17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15].
    const ORDER: [u8; 19] = [
        17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ];
    bw.write(0, 1); // is_simple = false
    bw.write(15, 4); // num_code_lengths = 19 (19 - 4 = 15)
    for &sym in &ORDER {
        bw.write(if sym <= 15 { 4 } else { 0 }, 3);
    }
    bw.write(0, 1); // use_max_symbol = false
    for &l in &lengths {
        bw.write(reverse_bits_u32(u32::from(l), 4), 4);
    }
    table
}

/// Pure-Rust lossless WebP (`VP8L` / RFC 9649) encoder for RGBA8 top-down pixels.
pub fn encode_rgba8_webp_lossless(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        width > 0 && height > 0 && width <= MAX_TEXTURE_DIM && height <= MAX_TEXTURE_DIM,
        "invalid WebP dimensions {width}x{height}"
    );
    let npx = (width as usize) * (height as usize);
    ensure!(rgba.len() == npx * 4, "RGBA8 length mismatch for WebP");
    let alpha_used = rgba.chunks_exact(4).any(|p| p[3] != 255);

    let mut fg = [0u64; 280];
    let mut fr = [0u64; 256];
    let mut fb = [0u64; 256];
    let mut fa = [0u64; 256];
    for p in rgba.chunks_exact(4) {
        fr[usize::from(p[0])] += 1;
        fg[usize::from(p[1])] += 1;
        fb[usize::from(p[2])] += 1;
        fa[usize::from(p[3])] += 1;
    }
    let fd = [0u64; 40];

    let mut bw = LsbBitWriter::new(rgba.len().min(4 * 1024 * 1024) + 256);
    bw.write(0x2f, 8); // VP8L signature
    bw.write(width - 1, 14);
    bw.write(height - 1, 14);
    bw.write(u32::from(alpha_used), 1);
    bw.write(0, 3); // version = 0
    bw.write(0, 1); // no transforms
    bw.write(0, 1); // no color cache
    bw.write(0, 1); // no meta prefix codes

    let tg = write_vp8l_prefix_code(&mut bw, &fg);
    let tr = write_vp8l_prefix_code(&mut bw, &fr);
    let tb = write_vp8l_prefix_code(&mut bw, &fb);
    let ta = write_vp8l_prefix_code(&mut bw, &fa);
    let _td = write_vp8l_prefix_code(&mut bw, &fd);

    for p in rgba.chunks_exact(4) {
        let (cg, lg) = tg[usize::from(p[1])];
        if lg > 0 {
            bw.write(cg, lg);
        }
        let (cr, lr) = tr[usize::from(p[0])];
        if lr > 0 {
            bw.write(cr, lr);
        }
        let (cb, lb) = tb[usize::from(p[2])];
        if lb > 0 {
            bw.write(cb, lb);
        }
        let (ca, la) = ta[usize::from(p[3])];
        if la > 0 {
            bw.write(ca, la);
        }
    }
    let vp8l = bw.finish();
    let pad = vp8l.len() & 1;
    let riff_size = (4 + 8 + vp8l.len() + pad) as u32;
    let mut out = Vec::with_capacity(8 + riff_size as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8L");
    out.extend_from_slice(&(vp8l.len() as u32).to_le_bytes());
    out.extend_from_slice(&vp8l);
    if pad == 1 {
        out.push(0);
    }
    Ok(out)
}

/// Trim transparent alpha margins (`alpha <= 4`) and center in a square canvas so
/// the visible artwork fills `fill_ratio` (e.g. `0.88`) of the output dimension.
pub fn trim_and_repack_rgba8(w: u32, h: u32, rgba: &[u8], fill_ratio: f32) -> (u32, u32, Vec<u8>) {
    if w == 0 || h == 0 || rgba.len() != (w as usize) * (h as usize) * 4 {
        return (w, h, rgba.to_vec());
    }
    if !(0.05..=1.0).contains(&fill_ratio) {
        return (w, h, rgba.to_vec());
    }
    let (mut min_x, mut min_y, mut max_x, mut max_y) = (w, h, 0u32, 0u32);
    let mut found = false;
    for y in 0..h {
        for x in 0..w {
            let a = rgba[((y * w + x) * 4 + 3) as usize];
            if a > 4 {
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
                found = true;
            }
        }
    }
    if !found {
        return (w, h, rgba.to_vec());
    }
    let tw = max_x - min_x + 1;
    let th = max_y - min_y + 1;
    let base = tw.max(th);
    let side = ((base as f32) / fill_ratio).round().max(base as f32) as u32;
    if side == w && side == h && min_x == 0 && min_y == 0 {
        return (w, h, rgba.to_vec());
    }
    let dst_x0 = (side - tw) / 2;
    let dst_y0 = (side - th) / 2;
    let mut out = vec![0u8; (side as usize) * (side as usize) * 4];
    for row in 0..th {
        let src_off = (((min_y + row) * w + min_x) * 4) as usize;
        let dst_off = (((dst_y0 + row) * side + dst_x0) * 4) as usize;
        let len = (tw * 4) as usize;
        out[dst_off..dst_off + len].copy_from_slice(&rgba[src_off..src_off + len]);
    }
    (side, side, out)
}

/// Bilinear downscale when `max(w, h) > max_dim`.
pub fn downscale_rgba8_max_dim(w: u32, h: u32, rgba: &[u8], max_dim: u32) -> (u32, u32, Vec<u8>) {
    if max_dim == 0 || w.max(h) <= max_dim || w == 0 || h == 0 {
        return (w, h, rgba.to_vec());
    }
    let scale = (max_dim as f32) / (w.max(h) as f32);
    let nw = ((w as f32) * scale).round().max(1.0) as u32;
    let nh = ((h as f32) * scale).round().max(1.0) as u32;
    let mut out = vec![0u8; (nw as usize) * (nh as usize) * 4];
    for dy in 0..nh {
        let sy = ((dy as f32 + 0.5) * (h as f32) / (nh as f32) - 0.5).clamp(0.0, (h - 1) as f32);
        let y0 = sy.floor() as u32;
        let y1 = (y0 + 1).min(h - 1);
        let fy = sy - y0 as f32;
        for dx in 0..nw {
            let sx =
                ((dx as f32 + 0.5) * (w as f32) / (nw as f32) - 0.5).clamp(0.0, (w - 1) as f32);
            let x0 = sx.floor() as u32;
            let x1 = (x0 + 1).min(w - 1);
            let fx = sx - x0 as f32;
            let p00 = ((y0 * w + x0) * 4) as usize;
            let p10 = ((y0 * w + x1) * 4) as usize;
            let p01 = ((y1 * w + x0) * 4) as usize;
            let p11 = ((y1 * w + x1) * 4) as usize;
            let dst = ((dy * nw + dx) * 4) as usize;
            for c in 0..4 {
                let top = f32::from(rgba[p00 + c]) * (1.0 - fx) + f32::from(rgba[p10 + c]) * fx;
                let bot = f32::from(rgba[p01 + c]) * (1.0 - fx) + f32::from(rgba[p11 + c]) * fx;
                out[dst + c] = (top * (1.0 - fy) + bot * fy).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    (nw, nh, out)
}

/// Detect and symmetrically mirror half-ribbon sprites (`[left|flip(left)]` or `[flip(right)|right]`).
pub fn maybe_mirror_half_ribbon(
    name: &str,
    force_mirror: bool,
    w: u32,
    h: u32,
    rgba: &[u8],
) -> Option<(u32, u32, Vec<u8>)> {
    if w < 4 || h < 4 || rgba.len() != (w as usize) * (h as usize) * 4 {
        return None;
    }
    let low = name.to_ascii_lowercase();
    if !force_mirror && !low.contains("ribbon") && !low.contains("header_revamp") {
        return None;
    }
    let mut left_opaque = 0usize;
    let mut right_opaque = 0usize;
    for y in 0..h as usize {
        if rgba[(y * w as usize) * 4 + 3] > 32 {
            left_opaque += 1;
        }
        if rgba[(y * w as usize + (w as usize - 1)) * 4 + 3] > 32 {
            right_opaque += 1;
        }
    }
    let lr = left_opaque as f32 / h as f32;
    let rr = right_opaque as f32 / h as f32;
    let mirror_on_right = if rr >= 0.30 && lr < rr * 0.35 {
        true
    } else if lr >= 0.30 && rr < lr * 0.35 {
        false
    } else if force_mirror {
        rr >= lr
    } else {
        return None;
    };
    let nw = w as usize * 2;
    let mut out = vec![0u8; nw * h as usize * 4];
    for y in 0..h as usize {
        for x in 0..w as usize {
            let s = (y * w as usize + x) * 4;
            if mirror_on_right {
                let d0 = (y * nw + x) * 4;
                let d1 = (y * nw + (nw - 1 - x)) * 4;
                out[d0..d0 + 4].copy_from_slice(&rgba[s..s + 4]);
                out[d1..d1 + 4].copy_from_slice(&rgba[s..s + 4]);
            } else {
                let d0 = (y * nw + (w as usize - 1 - x)) * 4;
                let d1 = (y * nw + w as usize + x) * 4;
                out[d0..d0 + 4].copy_from_slice(&rgba[s..s + 4]);
                out[d1..d1 + 4].copy_from_slice(&rgba[s..s + 4]);
            }
        }
    }
    Some((w * 2, h, out))
}

/// Optional `ffmpeg`-backed WebP decoder for lossy VP8X/VP8 atlas sheets.
pub fn decode_webp_via_ffmpeg_optional(webp: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let ffmpeg = crate::fmod_unpack::find_ffmpeg_exe()?;
    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_in = std::env::temp_dir().join(format!("cuts_wp_{pid}_{ts}.webp"));
    let tmp_out = std::env::temp_dir().join(format!("cuts_wp_{pid}_{ts}.png"));
    fs::write(&tmp_in, webp).ok()?;
    let ok = std::process::Command::new(ffmpeg)
        .args(["-hide_banner", "-loglevel", "error", "-y", "-i"])
        .arg(&tmp_in)
        .arg(&tmp_out)
        .output()
        .is_ok_and(|o| o.status.success());
    let res = if ok {
        fs::read(&tmp_out)
            .ok()
            .and_then(|png| decode_png_to_rgba8(&png).ok())
    } else {
        None
    };
    let _ = fs::remove_file(&tmp_in);
    let _ = fs::remove_file(&tmp_out);
    res
}

/// Encode RGBA8 applying optional `--trim-fill`, `--max-fx-dim`, and `--webp` / `--webp-quality`.
pub fn encode_rgba8_with_flags(
    w: u32,
    h: u32,
    rgba: &[u8],
    flags: &ImageExportFlags,
) -> Result<(&'static str, Vec<u8>)> {
    let (mut cw, mut ch, mut buf) = if let Some(ratio) = flags.trim_fill {
        trim_and_repack_rgba8(w, h, rgba, ratio)
    } else {
        (w, h, rgba.to_vec())
    };
    if let Some(md) = flags.max_dim
        && md > 0
        && cw.max(ch) > md
    {
        let (dw, dh, dbuf) = downscale_rgba8_max_dim(cw, ch, &buf, md);
        cw = dw;
        ch = dh;
        buf = dbuf;
    }
    if flags.webp {
        if flags.webp_quality < 100
            && let Some(ffmpeg) = crate::fmod_unpack::find_ffmpeg_exe()
            && let Ok(png) = encode_rgba8_png(cw, ch, &buf)
        {
            let pid = std::process::id();
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tmp_in = std::env::temp_dir().join(format!("cuts_we_{pid}_{ts}.png"));
            let tmp_out = std::env::temp_dir().join(format!("cuts_we_{pid}_{ts}.webp"));
            if fs::write(&tmp_in, &png).is_ok() {
                let q = flags.webp_quality.clamp(1, 99).to_string();
                let ok = std::process::Command::new(ffmpeg)
                    .args(["-hide_banner", "-loglevel", "error", "-y", "-i"])
                    .arg(&tmp_in)
                    .args(["-c:v", "libwebp", "-lossless", "0", "-quality", &q])
                    .arg(&tmp_out)
                    .output()
                    .is_ok_and(|o| o.status.success());
                let wp = ok.then(|| fs::read(&tmp_out).ok()).flatten();
                let _ = fs::remove_file(&tmp_in);
                let _ = fs::remove_file(&tmp_out);
                if let Some(bytes) = wp
                    && bytes.len() >= 12
                {
                    return Ok(("webp", bytes));
                }
            }
        }
        return Ok(("webp", encode_rgba8_webp_lossless(cw, ch, &buf)?));
    }
    Ok(("png", encode_rgba8_png(cw, ch, &buf)?))
}

// ============================================================================
// LibGDX / Spine Text TextureAtlas (.atlas) Parser & Sprite Slicer
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GdxAtlasReport {
    pub status: String,
    pub atlas_files: usize,
    pub pages_decoded: usize,
    pub regions_parsed: usize,
    pub sprites_sliced: usize,
    pub nine_slice_hints: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spine_atlas_stems: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

#[derive(Debug, Clone)]
struct GdxRegionSpec {
    page_name: String,
    name: String,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    rotate_deg: i32,
    index: i32,
    splits: Option<[i32; 4]>,
}

fn parse_i32_tuple(val: &str) -> Vec<i32> {
    val.split(',')
        .filter_map(|p| p.trim().parse::<i32>().ok())
        .collect()
}

fn parse_gdx_atlas_text(text: &str) -> Vec<GdxRegionSpec> {
    let mut regions = Vec::new();
    let mut cur_page: Option<String> = None;
    let mut cur_reg: Option<GdxRegionSpec> = None;
    let mut expecting_page = true;

    let flush = |reg: &mut Option<GdxRegionSpec>, out: &mut Vec<GdxRegionSpec>| {
        if let Some(r) = reg.take()
            && r.w > 0
            && r.h > 0
            && !r.page_name.is_empty()
        {
            out.push(r);
        }
    };

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(&mut cur_reg, &mut regions);
            expecting_page = true;
            continue;
        }
        if expecting_page {
            if let Some((k, _)) = trimmed.split_once(':') {
                // Header key-value line on an existing page (e.g. size:, format:, filter:).
                let kl = k.trim().to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "size" | "format" | "filter" | "repeat" | "pma" | "scale"
                ) {
                    continue;
                }
            }
            cur_page = Some(trimmed.replace('\\', "/"));
            expecting_page = false;
            continue;
        }
        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
            let k = k_raw.trim().to_ascii_lowercase();
            let v = v_raw.trim();
            if !is_indented
                && matches!(
                    k.as_str(),
                    "size" | "format" | "filter" | "repeat" | "pma" | "scale"
                )
                && cur_reg.is_none()
            {
                continue;
            }
            if let Some(reg) = cur_reg.as_mut() {
                match k.as_str() {
                    "rotate" => {
                        reg.rotate_deg = match v.to_ascii_lowercase().as_str() {
                            "true" | "90" => 90,
                            "180" => 180,
                            "270" => 270,
                            _ => 0,
                        };
                    }
                    "xy" => {
                        let t = parse_i32_tuple(v);
                        if t.len() >= 2 {
                            reg.x = t[0];
                            reg.y = t[1];
                        }
                    }
                    "size" => {
                        let t = parse_i32_tuple(v);
                        if t.len() >= 2 {
                            reg.w = t[0];
                            reg.h = t[1];
                        }
                    }
                    "bounds" => {
                        let t = parse_i32_tuple(v);
                        if t.len() >= 4 {
                            reg.x = t[0];
                            reg.y = t[1];
                            reg.w = t[2];
                            reg.h = t[3];
                        }
                    }
                    "split" | "splits" => {
                        let t = parse_i32_tuple(v);
                        if t.len() >= 4 {
                            reg.splits = Some([t[0], t[1], t[2], t[3]]);
                        }
                    }
                    "index" => {
                        if let Ok(idx) = v.parse::<i32>() {
                            reg.index = idx;
                        }
                    }
                    _ => {}
                }
                continue;
            }
        }
        // New region header line (either non-indented or no colon).
        flush(&mut cur_reg, &mut regions);
        if let Some(ref page) = cur_page {
            // If this line ends with a page image extension and we saw no region keys, treat as new page.
            let low = trimmed.to_ascii_lowercase();
            if (low.ends_with(".png") || low.ends_with(".webp") || low.ends_with(".jpg"))
                && !is_indented
            {
                cur_page = Some(trimmed.replace('\\', "/"));
                continue;
            }
            cur_reg = Some(GdxRegionSpec {
                page_name: page.clone(),
                name: trimmed.to_owned(),
                x: 0,
                y: 0,
                w: 0,
                h: 0,
                rotate_deg: 0,
                index: -1,
                splits: None,
            });
        }
    }
    flush(&mut cur_reg, &mut regions);
    regions
}

fn crop_gdx_region_rgba8(
    src: &[u8],
    sw: u32,
    sh: u32,
    reg: &GdxRegionSpec,
) -> Option<(u32, u32, Vec<u8>)> {
    if reg.w <= 0 || reg.h <= 0 || reg.x < 0 || reg.y < 0 || sw == 0 || sh == 0 {
        return None;
    }
    let (sheet_w, sheet_h) = match reg.rotate_deg {
        90 | 270 => (reg.h as u32, reg.w as u32),
        _ => (reg.w as u32, reg.h as u32),
    };
    let rx = reg.x as u32;
    let ry = reg.y as u32;
    if rx >= sw || ry >= sh {
        return None;
    }
    let rw = sheet_w.min(sw - rx) as usize;
    let rh = sheet_h.min(sh - ry) as usize;
    if rw == 0 || rh == 0 {
        return None;
    }
    let sw_u = sw as usize;
    let mut raw = Vec::with_capacity(rw * rh * 4);
    for row in 0..rh {
        let sy = ry as usize + row;
        let off = (sy * sw_u + rx as usize) * 4;
        raw.extend_from_slice(&src[off..off + rw * 4]);
    }
    match reg.rotate_deg {
        // LibGDX TextureAtlas stores rotate=true/90 CCW; rotate 90 deg CW to restore upright.
        90 => {
            let nw = rh;
            let nh = rw;
            let mut out = vec![0u8; nw * nh * 4];
            for py in 0..rh {
                for px in 0..rw {
                    let s = (py * rw + px) * 4;
                    let nx = rh - 1 - py;
                    let ny = px;
                    let d = (ny * nw + nx) * 4;
                    out[d..d + 4].copy_from_slice(&raw[s..s + 4]);
                }
            }
            Some((nw as u32, nh as u32, out))
        }
        180 => {
            let mut out = vec![0u8; rw * rh * 4];
            for py in 0..rh {
                for px in 0..rw {
                    let s = (py * rw + px) * 4;
                    let nx = rw - 1 - px;
                    let ny = rh - 1 - py;
                    let d = (ny * rw + nx) * 4;
                    out[d..d + 4].copy_from_slice(&raw[s..s + 4]);
                }
            }
            Some((rw as u32, rh as u32, out))
        }
        270 => {
            let nw = rh;
            let nh = rw;
            let mut out = vec![0u8; nw * nh * 4];
            for py in 0..rh {
                for px in 0..rw {
                    let s = (py * rw + px) * 4;
                    let nx = py;
                    let ny = rw - 1 - px;
                    let d = (ny * nw + nx) * 4;
                    out[d..d + 4].copy_from_slice(&raw[s..s + 4]);
                }
            }
            Some((nw as u32, nh as u32, out))
        }
        _ => Some((rw as u32, rh as u32, raw)),
    }
}

pub fn unpack_gdx_atlas_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<GdxAtlasReport> {
    unpack_gdx_atlas_path_with_flags(path, output_dir, limit, &ImageExportFlags::default())
}

pub fn unpack_gdx_atlas_path_with_flags(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
    flags: &ImageExportFlags,
) -> Result<GdxAtlasReport> {
    let atlas_entries = collect_matching_entries(path, |low| low.ends_with(".atlas"))?;
    if atlas_entries.is_empty() {
        return Ok(GdxAtlasReport {
            status: "complete".into(),
            output_dir: output_dir.map(|p| p.display().to_string()),
            ..Default::default()
        });
    }
    let png_entries = collect_matching_entries(path, |low| low.ends_with(".png"))?;
    let mut png_by_path: HashMap<String, (String, Vec<u8>)> = HashMap::new();
    let mut png_by_base: HashMap<String, String> = HashMap::new();
    for (p, data) in png_entries {
        let low = norm_path(&p);
        let base = low.rsplit('/').next().unwrap_or(&low).to_owned();
        png_by_base.entry(base).or_insert_with(|| low.clone());
        png_by_path.insert(low, (p, data));
    }

    let cap = limit.max(1);
    let spr_root = output_dir.map(|d| d.join("gdx_sprites"));
    let mut decoded_pages: HashMap<String, Option<(u32, u32, Vec<u8>)>> = HashMap::new();
    let mut used_page_entries: HashSet<String> = HashSet::new();
    let mut spine_atlas_stems = Vec::new();
    let mut css_hints: Vec<Value> = Vec::new();
    let mut pages_decoded = 0usize;
    let mut regions_parsed = 0usize;
    let mut sprites_sliced = 0usize;
    let mut nine_slice_hints = 0usize;

    for (atlas_path, atlas_bytes) in &atlas_entries {
        let Ok(text) = std::str::from_utf8(atlas_bytes) else {
            continue;
        };
        let regions = parse_gdx_atlas_text(text);
        if regions.is_empty() {
            continue;
        }
        let norm_atlas = norm_path(atlas_path);
        let atlas_dir = norm_atlas.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let atlas_stem_full = norm_atlas
            .strip_suffix(".atlas")
            .unwrap_or(&norm_atlas)
            .to_owned();
        spine_atlas_stems.push(atlas_stem_full.clone());
        let atlas_folder = sanitize_stem(
            atlas_stem_full.rsplit('/').next().unwrap_or("atlas"),
            "atlas",
        );
        let sub_dir = spr_root.as_ref().map(|r| r.join(&atlas_folder));

        for reg in regions {
            regions_parsed += 1;
            let page_norm = norm_path(&reg.page_name);
            let rel_candidate = if atlas_dir.is_empty() {
                page_norm.clone()
            } else {
                format!("{atlas_dir}/{page_norm}")
            };
            let resolved_key = if png_by_path.contains_key(&rel_candidate) {
                Some(rel_candidate)
            } else if png_by_path.contains_key(&page_norm) {
                Some(page_norm.clone())
            } else {
                let base = page_norm.rsplit('/').next().unwrap_or(&page_norm);
                png_by_base.get(base).cloned()
            };
            let Some(page_key) = resolved_key else {
                continue;
            };
            if let Some((orig_name, _)) = png_by_path.get(&page_key) {
                used_page_entries.insert(norm_path(orig_name));
            }
            if !decoded_pages.contains_key(&page_key) {
                let decoded = png_by_path
                    .get(&page_key)
                    .and_then(|(_, bytes)| decode_png_to_rgba8(bytes).ok());
                if decoded.is_some() {
                    pages_decoded += 1;
                }
                decoded_pages.insert(page_key.clone(), decoded);
            }
            let Some(Some((pw, ph, rgba))) = decoded_pages.get(&page_key) else {
                continue;
            };
            if let Some(splits) = reg.splits {
                nine_slice_hints += 1;
                css_hints.push(json!({
                    "source": atlas_path,
                    "sprite": reg.name,
                    "border_image_slice": [splits[2], splits[1], splits[3], splits[0]],
                    "insets_lr_tb": splits,
                }));
            }
            if let Some(ref sd) = sub_dir
                && sprites_sliced < cap
                && let Some((cw, ch, crop)) = crop_gdx_region_rgba8(rgba, *pw, *ph, &reg)
            {
                let _ = fs::create_dir_all(sd);
                let base_name = if reg.index >= 0 {
                    format!("{}_{}", reg.name, reg.index)
                } else {
                    reg.name.clone()
                };
                let fstem = sanitize_stem(&base_name, &format!("region_{sprites_sliced}"));
                let (out_ext, enc) = encode_rgba8_with_flags(cw, ch, &crop, flags)?;
                let dest = sd.join(format!("{fstem}.{out_ext}"));
                if fs::write(&dest, &enc).is_ok() {
                    sprites_sliced += 1;
                }
            }
        }
    }

    if let Some(out) = output_dir
        && !css_hints.is_empty()
    {
        fs::create_dir_all(out)?;
        fs::write(
            out.join("css_hints.json"),
            serde_json::to_string_pretty(&css_hints)?,
        )?;
    }

    let mut page_entries: Vec<String> = used_page_entries.into_iter().collect();
    page_entries.sort();
    spine_atlas_stems.sort();
    spine_atlas_stems.dedup();

    Ok(GdxAtlasReport {
        status: "complete".into(),
        atlas_files: atlas_entries.len(),
        pages_decoded,
        regions_parsed,
        sprites_sliced,
        nine_slice_hints,
        page_entries,
        spine_atlas_stems,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

// ============================================================================
// Wave 15: Cocos Creator Bundle Unpacker + `.pvr.ccz` / `.pvr` / `.pkm`
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CocosBundleReport {
    pub status: String,
    pub configs_parsed: usize,
    pub uuids_mapped: usize,
    pub textures_decoded: usize,
    pub pvr_ccz_decoded: usize,
    pub pkm_decoded: usize,
    pub sprites_sliced: usize,
    pub nine_slice_hints: usize,
    pub encrypted_cczp_skipped: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

const COCOS_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_idx(ch: u8) -> Option<u8> {
    COCOS_B64.iter().position(|&c| c == ch).map(|i| i as u8)
}

fn format_uuid_32(hex32: &str) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        &hex32[0..8],
        &hex32[8..12],
        &hex32[12..16],
        &hex32[16..20],
        &hex32[20..32]
    )
}

/// Expand a Cocos Creator 22-char or 23-char compressed Base64 UUID into canonical `8-4-4-4-12`.
pub fn decode_cocos_uuid(uuid: &str) -> Option<String> {
    let (base, suffix) = match uuid.split_once('@') {
        Some((b, s)) => (b, Some(s)),
        None => (uuid, None),
    };
    let expanded = if base.len() == 36
        && base.as_bytes()[8] == b'-'
        && base.as_bytes()[13] == b'-'
        && base.as_bytes()[18] == b'-'
        && base.as_bytes()[23] == b'-'
        && base.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        base.to_ascii_lowercase()
    } else if base.len() == 32 && base.bytes().all(|b| b.is_ascii_hexdigit()) {
        format_uuid_32(&base.to_ascii_lowercase())
    } else if base.len() == 22 || base.len() == 23 {
        let prefix_len = if base.len() == 22 { 2 } else { 5 };
        let bytes = base.as_bytes();
        if !bytes[..prefix_len].iter().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut hex = String::with_capacity(32);
        hex.push_str(&base[..prefix_len].to_ascii_lowercase());
        let tail = &bytes[prefix_len..];
        if tail.len() % 2 != 0 {
            return None;
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for pair in tail.chunks_exact(2) {
            let a = b64_idx(pair[0])?;
            let b = b64_idx(pair[1])?;
            hex.push(HEX[((a >> 2) & 0xf) as usize] as char);
            hex.push(HEX[(((a & 0x3) << 2) | (b >> 4)) as usize] as char);
            hex.push(HEX[(b & 0xf) as usize] as char);
        }
        if hex.len() != 32 {
            return None;
        }
        format_uuid_32(&hex)
    } else {
        return None;
    };
    if let Some(suf) = suffix {
        Some(format!("{expanded}@{suf}"))
    } else {
        Some(expanded)
    }
}

/// Decode a Khronos `PKM 10` (ETC1) or `PKM 20` (ETC2/EAC) texture to top-down RGBA8.
pub fn decode_pkm_to_rgba8(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    ensure!(
        bytes.len() >= 16 && &bytes[0..4] == b"PKM ",
        "not a PKM texture"
    );
    let ver = &bytes[4..6];
    ensure!(ver == b"10" || ver == b"20", "unsupported PKM version");
    let dtype = u16::from_be_bytes([bytes[6], bytes[7]]);
    let ext_w = u16::from_be_bytes([bytes[8], bytes[10 - 1]]) as usize;
    let ext_h = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
    let orig_w = u16::from_be_bytes([bytes[12], bytes[13]]) as usize;
    let orig_h = u16::from_be_bytes([bytes[14], bytes[15]]) as usize;
    ensure!(
        (1..=16384).contains(&ext_w)
            && (1..=16384).contains(&ext_h)
            && (1..=ext_w).contains(&orig_w)
            && (1..=ext_h).contains(&orig_h),
        "invalid PKM dimensions"
    );
    let raw = &bytes[16..];
    let rgba_ext = if ver == b"10" || dtype == 0 {
        decode_t2d_top_down(ext_w, ext_h, |img| {
            texture2ddecoder::decode_etc1(raw, ext_w, ext_h, img)
        })?
    } else {
        match dtype {
            1 => decode_t2d_top_down(ext_w, ext_h, |img| {
                texture2ddecoder::decode_etc2_rgb(raw, ext_w, ext_h, img)
            })?,
            2 | 3 => decode_t2d_top_down(ext_w, ext_h, |img| {
                texture2ddecoder::decode_etc2_rgba8(raw, ext_w, ext_h, img)
            })?,
            4 => decode_t2d_top_down(ext_w, ext_h, |img| {
                texture2ddecoder::decode_etc2_rgba1(raw, ext_w, ext_h, img)
            })?,
            5 | 7 => decode_t2d_top_down(ext_w, ext_h, |img| {
                texture2ddecoder::decode_eacr(raw, ext_w, ext_h, img)
            })?,
            6 | 8 => decode_t2d_top_down(ext_w, ext_h, |img| {
                texture2ddecoder::decode_eacrg(raw, ext_w, ext_h, img)
            })?,
            other => bail!("unsupported PKM 20 format type {other}"),
        }
    };
    if orig_w == ext_w && orig_h == ext_h {
        return Ok((orig_w as u32, orig_h as u32, rgba_ext));
    }
    let mut cropped = Vec::with_capacity(orig_w * orig_h * 4);
    for y in 0..orig_h {
        let s = y * ext_w * 4;
        cropped.extend_from_slice(&rgba_ext[s..s + orig_w * 4]);
    }
    Ok((orig_w as u32, orig_h as u32, cropped))
}

fn decode_uncompressed_pvr_channels(
    pix: &[u8],
    w: usize,
    h: usize,
    fmt_u64: u64,
) -> Result<Vec<u8>> {
    let ch = [
        (fmt_u64 & 0xff) as u8,
        ((fmt_u64 >> 8) & 0xff) as u8,
        ((fmt_u64 >> 16) & 0xff) as u8,
        ((fmt_u64 >> 24) & 0xff) as u8,
    ];
    let bits = [
        ((fmt_u64 >> 32) & 0xff) as u8,
        ((fmt_u64 >> 40) & 0xff) as u8,
        ((fmt_u64 >> 48) & 0xff) as u8,
        ((fmt_u64 >> 56) & 0xff) as u8,
    ];
    let total_px = w * h;
    let mut rgba = vec![255u8; total_px * 4];
    match (ch, bits) {
        ([b'r', b'g', b'b', b'a'], [8, 8, 8, 8]) => {
            ensure!(pix.len() >= total_px * 4, "truncated RGBA8888 PVR");
            rgba.copy_from_slice(&pix[..total_px * 4]);
        }
        ([b'b', b'g', b'r', b'a'], [8, 8, 8, 8]) => {
            ensure!(pix.len() >= total_px * 4, "truncated BGRA8888 PVR");
            for i in 0..total_px {
                let s = i * 4;
                rgba[s] = pix[s + 2];
                rgba[s + 1] = pix[s + 1];
                rgba[s + 2] = pix[s];
                rgba[s + 3] = pix[s + 3];
            }
        }
        ([b'r', b'g', b'b', b'a'], [4, 4, 4, 4]) => {
            ensure!(pix.len() >= total_px * 2, "truncated RGBA4444 PVR");
            for i in 0..total_px {
                let v = u16::from_le_bytes([pix[i * 2], pix[i * 2 + 1]]);
                let r = ((v >> 12) & 0xf) as u8;
                let g = ((v >> 8) & 0xf) as u8;
                let b = ((v >> 4) & 0xf) as u8;
                let a = (v & 0xf) as u8;
                rgba[i * 4] = (r << 4) | r;
                rgba[i * 4 + 1] = (g << 4) | g;
                rgba[i * 4 + 2] = (b << 4) | b;
                rgba[i * 4 + 3] = (a << 4) | a;
            }
        }
        ([b'r', b'g', b'b', b'a'], [5, 5, 5, 1]) => {
            ensure!(pix.len() >= total_px * 2, "truncated RGBA5551 PVR");
            for i in 0..total_px {
                let v = u16::from_le_bytes([pix[i * 2], pix[i * 2 + 1]]);
                let r = ((v >> 11) & 0x1f) as u8;
                let g = ((v >> 6) & 0x1f) as u8;
                let b = ((v >> 1) & 0x1f) as u8;
                let a = (v & 1) as u8;
                rgba[i * 4] = (r << 3) | (r >> 2);
                rgba[i * 4 + 1] = (g << 3) | (g >> 2);
                rgba[i * 4 + 2] = (b << 3) | (b >> 2);
                rgba[i * 4 + 3] = if a != 0 { 255 } else { 0 };
            }
        }
        ([b'r', b'g', b'b', 0], [5, 6, 5, 0]) => {
            ensure!(pix.len() >= total_px * 2, "truncated RGB565 PVR");
            for i in 0..total_px {
                let v = u16::from_le_bytes([pix[i * 2], pix[i * 2 + 1]]);
                let rgb = expand_565_rgba(v);
                rgba[i * 4] = rgb[0];
                rgba[i * 4 + 1] = rgb[1];
                rgba[i * 4 + 2] = rgb[2];
                rgba[i * 4 + 3] = 255;
            }
        }
        ([b'r', b'g', b'b', 0], [8, 8, 8, 0]) => {
            ensure!(pix.len() >= total_px * 3, "truncated RGB888 PVR");
            for i in 0..total_px {
                rgba[i * 4] = pix[i * 3];
                rgba[i * 4 + 1] = pix[i * 3 + 1];
                rgba[i * 4 + 2] = pix[i * 3 + 2];
                rgba[i * 4 + 3] = 255;
            }
        }
        ([b'l', b'a', 0, 0], [8, 8, 0, 0]) => {
            ensure!(pix.len() >= total_px * 2, "truncated LA88 PVR");
            for i in 0..total_px {
                let l = pix[i * 2];
                rgba[i * 4] = l;
                rgba[i * 4 + 1] = l;
                rgba[i * 4 + 2] = l;
                rgba[i * 4 + 3] = pix[i * 2 + 1];
            }
        }
        ([b'l', 0, 0, 0], [8, 0, 0, 0]) => {
            ensure!(pix.len() >= total_px, "truncated L8 PVR");
            for i in 0..total_px {
                let l = pix[i];
                rgba[i * 4] = l;
                rgba[i * 4 + 1] = l;
                rgba[i * 4 + 2] = l;
                rgba[i * 4 + 3] = 255;
            }
        }
        ([b'a', 0, 0, 0], [8, 0, 0, 0]) => {
            ensure!(pix.len() >= total_px, "truncated A8 PVR");
            for i in 0..total_px {
                rgba[i * 4] = 255;
                rgba[i * 4 + 1] = 255;
                rgba[i * 4 + 2] = 255;
                rgba[i * 4 + 3] = pix[i];
            }
        }
        _ => bail!("unsupported uncompressed PVRv3 channel layout 0x{fmt_u64:016x}"),
    }
    Ok(rgba)
}

/// Decode a `.pvr`, `.pvr.ccz`, or `.ccz` (`CCZ!` zlib/bzip2/gzip/raw) texture to RGBA8.
/// Encrypted `CCZp` files are rejected cleanly without attempting key recovery.
pub fn decode_pvr_or_ccz_to_rgba8(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    if bytes.starts_with(b"CCZp") {
        bail!("CCZp encrypted container (DRM/key protected; skipped)");
    }
    let pvr_owned: Vec<u8>;
    let pvr: &[u8] = if bytes.starts_with(b"CCZ!") {
        ensure!(bytes.len() >= 16, "truncated CCZ! header");
        let comp = u16::from_be_bytes([bytes[4], bytes[5]]);
        let unpacked = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        ensure!(
            unpacked <= 128 * 1024 * 1024,
            "CCZ! unpacked length exceeds 128 MB"
        );
        let body = &bytes[16..];
        pvr_owned = match comp {
            0 => {
                let mut dec = flate2::read::ZlibDecoder::new(body);
                let mut out = Vec::with_capacity(unpacked.min(16 * 1024 * 1024));
                dec.by_ref().take(128 * 1024 * 1024).read_to_end(&mut out)?;
                out
            }
            1 => crate::game_formats::decode_bzip2(body, 128 * 1024 * 1024)
                .map_err(|e| anyhow::anyhow!("CCZ! bzip2 decode failed: {e}"))?,
            2 => {
                let mut dec = flate2::read::GzDecoder::new(body);
                let mut out = Vec::with_capacity(unpacked.min(16 * 1024 * 1024));
                dec.by_ref().take(128 * 1024 * 1024).read_to_end(&mut out)?;
                out
            }
            3 => body.to_vec(),
            other => bail!("unsupported CCZ! compression type {other}"),
        };
        &pvr_owned
    } else {
        bytes
    };

    // PVRv3 (`PVR\x03` LE or `\x03RVP` BE, 52-byte header).
    if pvr.len() >= 52 && (&pvr[0..4] == b"PVR\x03" || &pvr[0..4] == b"\x03RVP") {
        let be = &pvr[0..4] == b"\x03RVP";
        let r32 = |o: usize| -> u32 {
            if be {
                u32::from_be_bytes([pvr[o], pvr[o + 1], pvr[o + 2], pvr[o + 3]])
            } else {
                u32::from_le_bytes([pvr[o], pvr[o + 1], pvr[o + 2], pvr[o + 3]])
            }
        };
        let fmt_u64 = if be {
            u64::from_be_bytes(pvr[8..16].try_into().unwrap())
        } else {
            u64::from_le_bytes(pvr[8..16].try_into().unwrap())
        };
        let h = r32(24) as usize;
        let w = r32(28) as usize;
        let meta_sz = r32(48) as usize;
        ensure!(
            (1..=16384).contains(&w) && (1..=16384).contains(&h),
            "invalid PVRv3 dimensions {w}x{h}"
        );
        let data_off = 52usize.saturating_add(meta_sz);
        ensure!(data_off < pvr.len(), "truncated PVRv3 pixel payload");
        let pix = &pvr[data_off..];
        let rgba = if (fmt_u64 >> 32) != 0 {
            decode_uncompressed_pvr_channels(pix, w, h, fmt_u64)?
        } else {
            match fmt_u64 {
                0 | 1 => decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_pvrtc_2bpp(pix, w, h, img)
                })?,
                2 | 3 => decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_pvrtc_4bpp(pix, w, h, img)
                })?,
                6 => {
                    decode_t2d_top_down(w, h, |img| texture2ddecoder::decode_etc1(pix, w, h, img))?
                }
                7 => decode_t2d_top_down(w, h, |img| texture2ddecoder::decode_bc1(pix, w, h, img))?,
                9 => decode_dxt3_bc2(pix, w, h)?,
                11 => {
                    decode_t2d_top_down(w, h, |img| texture2ddecoder::decode_bc3(pix, w, h, img))?
                }
                22 => decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_etc2_rgb(pix, w, h, img)
                })?,
                23 => decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_etc2_rgba8(pix, w, h, img)
                })?,
                24 => decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_etc2_rgba1(pix, w, h, img)
                })?,
                25 => {
                    decode_t2d_top_down(w, h, |img| texture2ddecoder::decode_eacr(pix, w, h, img))?
                }
                26 => {
                    decode_t2d_top_down(w, h, |img| texture2ddecoder::decode_eacrg(pix, w, h, img))?
                }
                27..=40 => {
                    const ASTC_DIMS: [(usize, usize); 14] = [
                        (4, 4),
                        (5, 4),
                        (5, 5),
                        (6, 5),
                        (6, 6),
                        (8, 5),
                        (8, 6),
                        (8, 8),
                        (10, 5),
                        (10, 6),
                        (10, 8),
                        (10, 10),
                        (12, 10),
                        (12, 12),
                    ];
                    let (bx, by) = ASTC_DIMS[(fmt_u64 - 27) as usize];
                    decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_astc(pix, w, h, bx, by, img)
                    })?
                }
                other => bail!("unsupported PVRv3 pixel format {other}"),
            }
        };
        return Ok((w as u32, h as u32, rgba));
    }

    // PVRv2 (`PVR!` magic at offset 44, 52-byte header).
    if pvr.len() >= 52 && &pvr[44..48] == b"PVR!" {
        let h = u32::from_le_bytes([pvr[4], pvr[5], pvr[6], pvr[7]]) as usize;
        let w = u32::from_le_bytes([pvr[8], pvr[9], pvr[10], pvr[11]]) as usize;
        let flags = u32::from_le_bytes([pvr[16], pvr[17], pvr[18], pvr[19]]);
        let ptype = flags & 0xff;
        ensure!(
            (1..=16384).contains(&w) && (1..=16384).contains(&h),
            "invalid PVRv2 dimensions {w}x{h}"
        );
        let pix = &pvr[52..];
        let rgba = match ptype {
            0x10 => decode_uncompressed_pvr_channels(
                pix,
                w,
                h,
                u64::from_le_bytes([b'r', b'g', b'b', b'a', 4, 4, 4, 4]),
            )?,
            0x11 => decode_uncompressed_pvr_channels(
                pix,
                w,
                h,
                u64::from_le_bytes([b'r', b'g', b'b', b'a', 5, 5, 5, 1]),
            )?,
            0x12 => decode_uncompressed_pvr_channels(
                pix,
                w,
                h,
                u64::from_le_bytes([b'r', b'g', b'b', b'a', 8, 8, 8, 8]),
            )?,
            0x13 => decode_uncompressed_pvr_channels(
                pix,
                w,
                h,
                u64::from_le_bytes([b'r', b'g', b'b', 0, 5, 6, 5, 0]),
            )?,
            0x15 => decode_uncompressed_pvr_channels(
                pix,
                w,
                h,
                u64::from_le_bytes([b'r', b'g', b'b', 0, 8, 8, 8, 0]),
            )?,
            0x16 => decode_uncompressed_pvr_channels(
                pix,
                w,
                h,
                u64::from_le_bytes([b'l', 0, 0, 0, 8, 0, 0, 0]),
            )?,
            0x17 => decode_uncompressed_pvr_channels(
                pix,
                w,
                h,
                u64::from_le_bytes([b'l', b'a', 0, 0, 8, 8, 0, 0]),
            )?,
            0x18 => decode_t2d_top_down(w, h, |img| {
                texture2ddecoder::decode_pvrtc_2bpp(pix, w, h, img)
            })?,
            0x19 => decode_t2d_top_down(w, h, |img| {
                texture2ddecoder::decode_pvrtc_4bpp(pix, w, h, img)
            })?,
            0x36 => decode_t2d_top_down(w, h, |img| texture2ddecoder::decode_etc1(pix, w, h, img))?,
            other => bail!("unsupported PVRv2 pixel type 0x{other:02x}"),
        };
        return Ok((w as u32, h as u32, rgba));
    }

    bail!("not a recognized PVRv2, PVRv3, or CCZ! texture")
}

fn collect_cocos_sprite_frames(
    val: &Value,
    uuid_map: &HashMap<String, String>,
    out: &mut Vec<(String, String, [i32; 4], bool, Option<[i32; 4]>)>,
) {
    match val {
        Value::Object(map) => {
            if let Some(rect_v) = map.get("rect")
                && let Some(tex_raw) = map.get("texture").and_then(|v| v.as_str())
            {
                let rect = match rect_v {
                    Value::Object(ro) => Some([
                        ro.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0) as i32,
                        ro.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0) as i32,
                        ro.get("width")
                            .or_else(|| ro.get("w"))
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0) as i32,
                        ro.get("height")
                            .or_else(|| ro.get("h"))
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0) as i32,
                    ]),
                    Value::Array(ra) if ra.len() == 4 => Some([
                        ra[0].as_f64().unwrap_or(0.0) as i32,
                        ra[1].as_f64().unwrap_or(0.0) as i32,
                        ra[2].as_f64().unwrap_or(0.0) as i32,
                        ra[3].as_f64().unwrap_or(0.0) as i32,
                    ]),
                    _ => None,
                };
                if let Some(rc) = rect
                    && rc[2] > 0
                    && rc[3] > 0
                {
                    let name = map
                        .get("name")
                        .and_then(|v| v.as_str())
                        .or_else(|| map.get("_name").and_then(|v| v.as_str()))
                        .unwrap_or("sprite")
                        .to_owned();
                    let rotated = map
                        .get("rotated")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let tex_uuid =
                        decode_cocos_uuid(tex_raw).unwrap_or_else(|| tex_raw.to_ascii_lowercase());
                    let base_tex = tex_uuid
                        .split_once('@')
                        .map(|(b, _)| b.to_owned())
                        .unwrap_or(tex_uuid);
                    let cap_insets = if let Some(Value::Array(ci)) = map.get("capInsets")
                        && ci.len() == 4
                    {
                        let l = ci[0].as_f64().unwrap_or(0.0) as i32;
                        let t = ci[1].as_f64().unwrap_or(0.0) as i32;
                        let r = ci[2].as_f64().unwrap_or(0.0) as i32;
                        let b = ci[3].as_f64().unwrap_or(0.0) as i32;
                        (l > 0 || t > 0 || r > 0 || b > 0).then_some([t, r, b, l])
                    } else {
                        let t = map.get("insetTop").and_then(|v| v.as_f64()).unwrap_or(0.0) as i32;
                        let b = map
                            .get("insetBottom")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0) as i32;
                        let l = map.get("insetLeft").and_then(|v| v.as_f64()).unwrap_or(0.0) as i32;
                        let r = map
                            .get("insetRight")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0) as i32;
                        (l > 0 || t > 0 || r > 0 || b > 0).then_some([t, r, b, l])
                    };
                    let _ = uuid_map;
                    out.push((name, base_tex, rc, rotated, cap_insets));
                }
            }
            for child in map.values() {
                collect_cocos_sprite_frames(child, uuid_map, out);
            }
        }
        Value::Array(arr) => {
            for child in arr {
                collect_cocos_sprite_frames(child, uuid_map, out);
            }
        }
        _ => {}
    }
}

/// Unpack Cocos Creator 2.x/3.x bundles (`config*.json` UUID expansion, `import/**/*.json`
/// `cc.SpriteFrame` slicing + 9-slice `css_hints.json`) and `.pvr.ccz` / `.pvr` / `.pkm` textures.
pub fn unpack_cocos_path_with_flags(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
    flags: &ImageExportFlags,
) -> Result<CocosBundleReport> {
    let entries = collect_matching_entries(path, |low| {
        low.ends_with(".json")
            || low.ends_with(".pvr.ccz")
            || low.ends_with(".ccz")
            || low.ends_with(".pvr")
            || low.ends_with(".pkm")
            || low.ends_with(".png")
            || low.ends_with(".webp")
            || low.ends_with(".astc")
    })?;
    let cap = limit.max(1);
    let tex_dir = output_dir.map(|d| d.join("cocos_textures"));
    let spr_dir = output_dir.map(|d| d.join("cocos_sprites"));

    let mut configs_parsed = 0usize;
    let mut uuid_map: BTreeMap<String, String> = BTreeMap::new();
    let mut uuid_map_hash: HashMap<String, String> = HashMap::new();
    let mut textures_by_stem: HashMap<String, (u32, u32, Vec<u8>)> = HashMap::new();
    let mut textures_decoded = 0usize;
    let mut pvr_ccz_decoded = 0usize;
    let mut pkm_decoded = 0usize;
    let mut encrypted_cczp_skipped = 0usize;
    let mut json_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut sample_paths = Vec::new();

    for (name, bytes) in entries {
        let low = norm_path(&name);
        if low.ends_with(".json") {
            let base = low.rsplit('/').next().unwrap_or(&low);
            if base.starts_with("config")
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                && val.get("uuids").is_some()
                && val.get("paths").is_some()
            {
                configs_parsed += 1;
                let uuids: Vec<String> = val
                    .get("uuids")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|u| u.as_str())
                            .map(|u| decode_cocos_uuid(u).unwrap_or_else(|| u.to_owned()))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(paths_obj) = val.get("paths").and_then(|v| v.as_object()) {
                    for (k, v) in paths_obj {
                        let resolved_uuid = k
                            .parse::<usize>()
                            .ok()
                            .and_then(|idx| uuids.get(idx).cloned())
                            .or_else(|| decode_cocos_uuid(k));
                        let human = v
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(|s| s.as_str())
                            .or_else(|| v.as_str());
                        if let (Some(u), Some(hp)) = (resolved_uuid, human) {
                            let base_u = u
                                .split_once('@')
                                .map(|(b, _)| b.to_owned())
                                .unwrap_or(u.clone());
                            if sample_paths.len() < 20 {
                                sample_paths.push(format!("{base_u} -> {hp}"));
                            }
                            uuid_map.insert(base_u.clone(), hp.to_owned());
                            uuid_map_hash.insert(base_u, hp.to_owned());
                        }
                    }
                }
            } else if low.contains("/import/") || base.contains("import") || low.ends_with(".json")
            {
                json_entries.push((name, bytes));
            }
            continue;
        }

        let is_pkm = low.ends_with(".pkm") || bytes.starts_with(b"PKM ");
        let is_pvr = low.ends_with(".pvr.ccz")
            || low.ends_with(".ccz")
            || low.ends_with(".pvr")
            || bytes.starts_with(b"CCZ!")
            || bytes.starts_with(b"CCZp")
            || (bytes.len() >= 4 && (&bytes[0..4] == b"PVR\x03" || &bytes[0..4] == b"\x03RVP"));
        if bytes.starts_with(b"CCZp") {
            encrypted_cczp_skipped += 1;
            continue;
        }
        let decoded = if is_pkm {
            decode_pkm_to_rgba8(&bytes).ok().map(|d| {
                pkm_decoded += 1;
                d
            })
        } else if is_pvr {
            decode_pvr_or_ccz_to_rgba8(&bytes).ok().map(|d| {
                pvr_ccz_decoded += 1;
                d
            })
        } else if low.ends_with(".astc") && bytes.starts_with(&RAW_ASTC_MAGIC) {
            decode_raw_astc_to_rgba8(&bytes)
                .ok()
                .map(|(w, h, _, rgba)| (w, h, rgba))
        } else if low.ends_with(".png") && bytes.starts_with(b"\x89PNG") {
            decode_png_to_rgba8(&bytes).ok()
        } else {
            None
        };
        if let Some((w, h, rgba)) = decoded {
            if is_pkm || is_pvr {
                textures_decoded += 1;
                if let Some(ref td) = tex_dir
                    && textures_decoded <= cap
                {
                    let _ = fs::create_dir_all(td);
                    let fname = low.rsplit('/').next().unwrap_or("tex");
                    let stem_raw = fname
                        .strip_suffix(".pvr.ccz")
                        .or_else(|| fname.strip_suffix(".ccz"))
                        .or_else(|| fname.strip_suffix(".pvr"))
                        .or_else(|| fname.strip_suffix(".pkm"))
                        .unwrap_or(fname);
                    let out_stem = sanitize_stem(
                        uuid_map_hash
                            .get(stem_raw)
                            .map(|s| s.as_str())
                            .unwrap_or(stem_raw),
                        "cocos_tex",
                    );
                    if let Ok((oext, enc)) = encode_rgba8_with_flags(w, h, &rgba, flags) {
                        let _ = fs::write(td.join(format!("{out_stem}.{oext}")), &enc);
                    }
                }
            }
            let base = low.rsplit('/').next().unwrap_or(&low);
            let stem_raw = base
                .strip_suffix(".pvr.ccz")
                .or_else(|| base.strip_suffix(".ccz"))
                .or_else(|| base.strip_suffix(".pvr"))
                .or_else(|| base.strip_suffix(".pkm"))
                .or_else(|| base.strip_suffix(".astc"))
                .or_else(|| base.strip_suffix(".png"))
                .unwrap_or(base)
                .to_owned();
            if let Some(exp) = decode_cocos_uuid(&stem_raw) {
                let bu = exp
                    .split_once('@')
                    .map(|(b, _)| b.to_owned())
                    .unwrap_or(exp);
                textures_by_stem
                    .entry(bu)
                    .or_insert_with(|| (w, h, rgba.clone()));
            }
            textures_by_stem.entry(stem_raw).or_insert((w, h, rgba));
        }
    }

    // Slice cc.SpriteFrame rectangles from `import/**/*.json` when textures are available.
    let mut sprites_sliced = 0usize;
    let mut nine_slice_hints = 0usize;
    let mut css_hints: Vec<Value> = Vec::new();
    for (jname, jbytes) in json_entries {
        if jbytes.len() > 8 * 1024 * 1024 {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(&jbytes) else {
            continue;
        };
        let mut frames = Vec::new();
        collect_cocos_sprite_frames(&val, &uuid_map_hash, &mut frames);
        for (sname, tex_uuid, rc, rotated, cap_insets) in frames {
            if let Some(ci) = cap_insets {
                nine_slice_hints += 1;
                css_hints.push(json!({
                    "source": jname,
                    "sprite": sname,
                    "border_image_slice": ci,
                }));
            }
            if let Some(ref sd) = spr_dir
                && sprites_sliced < cap
                && let Some((tw, th, rgba)) = textures_by_stem.get(&tex_uuid)
                && let Some((cw, ch, crop)) =
                    crop_rgba8_rect(rgba, *tw, *th, rc[0], rc[1], rc[2], rc[3], false, rotated)
            {
                let _ = fs::create_dir_all(sd);
                let out_stem = sanitize_stem(&sname, &format!("sprite_{sprites_sliced}"));
                let (oext, enc) = encode_rgba8_with_flags(cw, ch, &crop, flags)?;
                let mut dst = sd.join(format!("{out_stem}.{oext}"));
                if dst.exists() {
                    dst = sd.join(format!("{out_stem}_{sprites_sliced}.{oext}"));
                }
                if fs::write(&dst, &enc).is_ok() {
                    sprites_sliced += 1;
                }
            }
        }
    }

    if let Some(out) = output_dir {
        if !uuid_map.is_empty() {
            fs::create_dir_all(out)?;
            fs::write(
                out.join("uuid-map.json"),
                serde_json::to_string_pretty(&uuid_map)?,
            )?;
        }
        if !css_hints.is_empty() {
            fs::create_dir_all(out)?;
            fs::write(
                out.join("css_hints.json"),
                serde_json::to_string_pretty(&css_hints)?,
            )?;
        }
    }

    let status = if configs_parsed == 0
        && textures_decoded == 0
        && sprites_sliced == 0
        && encrypted_cczp_skipped > 0
    {
        "partial"
    } else {
        "complete"
    };

    Ok(CocosBundleReport {
        status: status.into(),
        configs_parsed,
        uuids_mapped: uuid_map.len(),
        textures_decoded,
        pvr_ccz_decoded,
        pkm_decoded,
        sprites_sliced,
        nine_slice_hints,
        encrypted_cczp_skipped,
        sample_paths,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

/// Parse Cocos2d-x / TexturePacker XML `.plist` sprite-sheet `<key>frames</key>` definitions.
/// Returns `(frame_name, [x, y, w, h], rotated)`.
pub fn parse_cocos_plist_frames(xml_text: &str) -> Vec<(String, [u32; 4], bool)> {
    let mut frames = Vec::new();
    let Some(f_pos) = xml_text.find("<key>frames</key>") else {
        return frames;
    };
    let rest = &xml_text[f_pos + "<key>frames</key>".len()..];
    let Some(d_start) = rest.find("<dict>") else {
        return frames;
    };
    let body = &rest[d_start + 6..];
    let mut cur = 0usize;
    while let Some(k_rel) = body[cur..].find("<key>") {
        let ks = cur + k_rel + 5;
        let Some(ke_rel) = body[ks..].find("</key>") else {
            break;
        };
        let frame_name = body[ks..ks + ke_rel].trim().to_owned();
        let after_key = ks + ke_rel + 6;
        let Some(sub_open_rel) = body[after_key..].find("<dict>") else {
            break;
        };
        let sub_open = after_key + sub_open_rel + 6;
        let Some(sub_close_rel) = body[sub_open..].find("</dict>") else {
            break;
        };
        let sub = &body[sub_open..sub_open + sub_close_rel];
        cur = sub_open + sub_close_rel + 7;

        let mut rect = [0u32; 4];
        let mut got_rect = false;
        for rect_key in ["<key>frame</key>", "<key>textureRect</key>"] {
            if let Some(rp) = sub.find(rect_key)
                && let Some(ss) = sub[rp..].find("<string>")
                && let Some(se) = sub[rp + ss + 8..].find("</string>")
            {
                let raw = &sub[rp + ss + 8..rp + ss + 8 + se];
                let nums: Vec<u32> = raw
                    .split(|c: char| !c.is_ascii_digit())
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| s.parse::<u32>().ok())
                    .collect();
                if nums.len() >= 4 {
                    rect = [nums[0], nums[1], nums[2], nums[3]];
                    got_rect = true;
                    break;
                }
            }
        }
        let rotated = sub.find("<key>rotated</key>").is_some_and(|rp| {
            let tail = &sub[rp..sub.len().min(rp + 64)];
            tail.contains("<true/>") || tail.contains("<true />")
        });
        if got_rect && !frame_name.is_empty() {
            frames.push((frame_name, rect, rotated));
        }
        if frames.len() >= 4096 {
            break;
        }
    }
    frames
}

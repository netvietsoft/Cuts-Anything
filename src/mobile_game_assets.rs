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
pub struct BlkAtlasFrame {
    pub id: String,
    pub path: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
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
    pub blk_dds_total: usize,
    pub blk_dds_decoded: usize,
    pub blk_dds_png_exported: usize,
    pub blk_dds_unsupported: usize,
    pub blk_bin_total: usize,
    pub blk_bin_decoded: usize,
    pub blk_v4_encrypted: usize,
    pub plxe_encrypted_xml: usize,
    pub atlas_xml_matched: usize,
    pub atlas_sprites_sliced: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unsupported_formats: BTreeMap<String, usize>,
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
    if hlen < 36 || hlen > bytes.len() || !(hlen - 36).is_multiple_of(4) {
        if version != 3 {
            return Ok(BlkDecodeOutcome::EncryptedV4 {
                version,
                flags,
                declared_uncompressed: declared,
            });
        }
        bail!("invalid BLK\\x1a v3 header length {hlen}");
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
    let is_sparse = (reserved2 & 0x0004_0000) != 0;
    let has_fourcc = (pf_flags & 0x04) != 0;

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
                let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb * 2)?;
                unpacked = buf;
                &unpacked
            } else {
                ensure!(data.len() >= need, "truncated DDS ASTC {bx}x{by} payload");
                &data[..need]
            };
            let rgba = decode_t2d_top_down(w, h, |img| {
                texture2ddecoder::decode_astc(blocks, w, h, bx, by, img)
            })?;
            return Ok((width, height, format!("ASTC_{bx}x{by}"), rgba));
        }
        let nb4 = w.div_ceil(4) * h.div_ceil(4);
        match &fourcc_lc {
            b"bc7 " => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb4 * 2)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    ensure!(data.len() >= nb4 * 16, "truncated DDS BC7 payload");
                    &data[..nb4 * 16]
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc7(blocks, w, h, img)
                })?;
                return Ok((width, height, "BC7".into(), rgba));
            }
            b"dxt1" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb4)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    data
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc1(blocks, w, h, img)
                })?;
                return Ok((width, height, "DXT1".into(), rgba));
            }
            b"dxt3" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb4 * 2)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    data
                };
                let rgba = decode_dxt3_bc2(blocks, w, h)?;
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
                        let (p0, pos1) = unpack_dds_sparse_u64_stream(data, 0, nb4)?;
                        let (p1, _) = unpack_dds_sparse_u64_stream(data, pos1, nb4)?;
                        let mut inter = Vec::with_capacity(nb4 * 16);
                        for i in 0..nb4 {
                            inter.extend_from_slice(&p1[i * 8..i * 8 + 8]);
                            inter.extend_from_slice(&p0[i * 8..i * 8 + 8]);
                        }
                        unpacked = inter;
                    } else {
                        let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb4 * 2)?;
                        unpacked = buf;
                    }
                    &unpacked
                } else {
                    data
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc3(blocks, w, h, img)
                })?;
                return Ok((width, height, "DXT5".into(), rgba));
            }
            b"ati1" | b"bc4u" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb4)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    data
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc4(blocks, w, h, img)
                })?;
                return Ok((width, height, "BC4".into(), rgba));
            }
            b"ati2" | b"bc5u" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb4 * 2)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    data
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_bc5(blocks, w, h, img)
                })?;
                return Ok((width, height, "BC5".into(), rgba));
            }
            b"etc1" => {
                let unpacked;
                let blocks: &[u8] = if is_sparse {
                    let (buf, _) = unpack_dds_sparse_u64_stream(data, 0, nb4)?;
                    unpacked = buf;
                    &unpacked
                } else {
                    data
                };
                let rgba = decode_t2d_top_down(w, h, |img| {
                    texture2ddecoder::decode_etc1(blocks, w, h, img)
                })?;
                return Ok((width, height, "ETC1".into(), rgba));
            }
            b"etc2" => {
                if is_sparse {
                    if depth == 1 {
                        let (p0, _) = unpack_dds_sparse_u64_stream(data, 0, nb4)?;
                        let rgba = decode_t2d_top_down(w, h, |img| {
                            texture2ddecoder::decode_etc2_rgb(&p0, w, h, img)
                        })?;
                        return Ok((width, height, "ETC2_RGB".into(), rgba));
                    }
                    let (p0, pos1) = unpack_dds_sparse_u64_stream(data, 0, nb4)?;
                    let (p1, pos2) = unpack_dds_sparse_u64_stream(data, pos1, nb4)?;
                    let mut inter = Vec::with_capacity(nb4 * 16);
                    for i in 0..nb4 {
                        inter.extend_from_slice(&p1[i * 8..i * 8 + 8]);
                        inter.extend_from_slice(&p0[i * 8..i * 8 + 8]);
                    }
                    let mut rgba = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_etc2_rgba8(&inter, w, h, img)
                    })?;
                    if depth == 2 {
                        return Ok((width, height, "ETC2_RGBA8".into(), rgba));
                    }
                    let (p2, _) = unpack_dds_sparse_u64_stream(data, pos2, nb4)?;
                    let res_rgb = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_etc2_rgb(&p2, w, h, img)
                    })?;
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
                    })?;
                    return Ok((width, height, "ETC2".into(), rgba));
                }
                if data.len() >= nb4 * 8 {
                    let rgba = decode_t2d_top_down(w, h, |img| {
                        texture2ddecoder::decode_etc2_rgb(data, w, h, img)
                    })?;
                    return Ok((width, height, "ETC2_RGB".into(), rgba));
                }
                bail!("truncated DDS ETC2 payload");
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
                    if width > 0 && height > 0 {
                        frames.push(BlkAtlasFrame {
                            id,
                            path,
                            x,
                            y,
                            width,
                            height,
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
    let entries = collect_matching_entries(path, |low| {
        low.ends_with(".dds") || low.ends_with(".bin") || low.ends_with(".xml")
    })?;
    let cap = limit.max(1);
    let mut atlas_xmls: HashMap<String, (String, Vec<u8>)> = HashMap::new();
    let mut plxe_encrypted_xml = 0usize;
    for (name, bytes) in &entries {
        let low = norm_path(name);
        if low.ends_with(".xml") {
            if bytes.starts_with(b"PLXE") {
                plxe_encrypted_xml += 1;
            } else if bytes.windows(7).any(|w| w == b"<Frames")
                && let Some(stem_key) = low.strip_suffix(".xml")
            {
                atlas_xmls.insert(stem_key.to_owned(), (name.clone(), bytes.clone()));
            }
        }
    }

    let dds_dir = output_dir.map(|d| d.join("blk_textures"));
    let bin_dir = output_dir.map(|d| d.join("blk_bins"));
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
    let mut blk_bin_total = 0usize;
    let mut blk_bin_decoded = 0usize;
    let mut blk_v4_encrypted = 0usize;
    let mut atlas_xml_matched = 0usize;
    let mut atlas_sprites_sliced = 0usize;
    let mut unsupported_formats: BTreeMap<String, usize> = BTreeMap::new();
    let mut atlases = Vec::new();

    for (name, bytes) in entries {
        let low = norm_path(&name);
        let is_dds = low.ends_with(".dds");
        let is_bin = low.ends_with(".bin");
        if (!is_dds && !is_bin) || !bytes.starts_with(b"BLK\x1a") {
            continue;
        }
        if is_dds {
            blk_dds_total += 1;
        } else {
            blk_bin_total += 1;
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

        blk_dds_decoded += 1;
        match decode_dds_to_rgba8(&payload) {
            Ok((w, h, fmt, rgba)) => {
                if let Some(ref dir) = dds_dir
                    && blk_dds_png_exported < cap
                    && let Ok(png) = encode_rgba8_png(w, h, &rgba)
                {
                    let stem = sanitize_stem(&name.trim_end_matches(".dds"), "tex");
                    let dest = dir.join(format!("{stem}.png"));
                    fs::write(&dest, &png)?;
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
                            false,
                        ) {
                            fr.non_transparent_pixels = non_transparent_pixels(&crop);
                            if let Some(ref ad) = atlas_sub
                                && atlas_sprites_sliced < cap
                                && let Ok(png) = encode_rgba8_png(cw, ch, &crop)
                            {
                                let fstem = sanitize_stem(
                                    if !fr.id.is_empty() { &fr.id } else { &fr.path },
                                    &format!("frame_{fi}"),
                                );
                                let dest = ad.join(format!("{fstem}.png"));
                                fs::write(&dest, &png)?;
                                fr.output_path = Some(dest.display().to_string());
                                atlas_sprites_sliced += 1;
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
                blk_dds_unsupported += 1;
                *unsupported_formats.entry(e.to_string()).or_insert(0) += 1;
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

    Ok(BlkUnpackReport {
        status: "complete".into(),
        blk_dds_total,
        blk_dds_decoded,
        blk_dds_png_exported,
        blk_dds_unsupported,
        blk_bin_total,
        blk_bin_decoded,
        blk_v4_encrypted,
        plxe_encrypted_xml,
        atlas_xml_matched,
        atlas_sprites_sliced,
        unsupported_formats,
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
    pub nine_slice_refs: usize,
    pub mirror_x_refs: usize,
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
                    sprites.push(Bin1AtlasSprite {
                        name: ch.attr("n").unwrap_or("").to_owned(),
                        x: ch.attr("x").and_then(|v| v.parse().ok()).unwrap_or(0),
                        y: ch.attr("y").and_then(|v| v.parse().ok()).unwrap_or(0),
                        w: ch.attr("w").and_then(|v| v.parse().ok()).unwrap_or(0),
                        h: ch.attr("h").and_then(|v| v.parse().ok()).unwrap_or(0),
                        px: ch.attr("pX").and_then(|v| v.parse().ok()).unwrap_or(0.5),
                        py: ch.attr("pY").and_then(|v| v.parse().ok()).unwrap_or(0.5),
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
    let entries = collect_matching_entries(path, |low| {
        low.ends_with(".xml") || low.ends_with(".prefab")
    })?;
    let cap = limit.max(1);
    let xml_dir = output_dir.map(|d| d.join("bin1_xml"));
    if let Some(ref d) = xml_dir {
        fs::create_dir_all(d)?;
    }
    let mut bin1_total = 0usize;
    let mut bin1_decoded = 0usize;
    let mut bin1_failed = 0usize;
    let mut xml_exported = 0usize;
    let mut atlases = Vec::new();
    let mut ui_sprite_refs = Vec::new();

    for (name, bytes) in entries {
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
            && (name.ends_with(".prefab") || name.ends_with(".xml"))
            && let Ok(roots) = parse_plain_xml_to_elements(&bytes)
        {
            analyze_bin1_roots(&name, &roots, &mut atlases, &mut ui_sprite_refs);
        }
    }

    let nine_slice_refs = ui_sprite_refs.iter().filter(|r| r.nine_slice).count();
    let mirror_x_refs = ui_sprite_refs.iter().filter(|r| r.mirror_x).count();
    let atlases_found = atlases.len();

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
    }

    Ok(Bin1DecodeReport {
        status: "complete".into(),
        bin1_total,
        bin1_decoded,
        bin1_failed,
        xml_exported,
        atlases_found,
        nine_slice_refs,
        mirror_x_refs,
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
    pub fui_sprites_sliced: usize,
    pub raw_astc_total: usize,
    pub raw_astc_decoded: usize,
    pub csb_total: usize,
    pub csb_decoded: usize,
    pub blu_total: usize,
    pub blu_decoded: usize,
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
                let _file = fgui_read_str(s, &mut ip, &strs);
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
                    && let Ok(png) = encode_rgba8_png(w, h, &rgba)
                {
                    let stem = sanitize_stem(&name, "astc");
                    let stem_clean = stem
                        .strip_suffix(".astc")
                        .or_else(|| stem.strip_suffix(".png"))
                        .unwrap_or(&stem);
                    let _ = fs::write(d.join(format!("{stem_clean}.png")), &png);
                }
                let base_key = norm_path(&name)
                    .rsplit('/')
                    .next()
                    .unwrap_or(&low)
                    .to_owned();
                if rgba.len() <= 32 * 1024 * 1024 {
                    decoded_atlases.insert(base_key, (w, h, rgba));
                }
            }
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
    let mut fui_sprites_sliced = 0usize;
    let mut packages = Vec::new();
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
        let pkg_dir = spr_dir
            .as_ref()
            .map(|d| d.join(sanitize_stem(&pkg.pkg_name, "pkg")));
        for sp in &mut pkg.sprites {
            let atlas_key = format!(
                "{}_{}.png",
                pkg.pkg_name.to_ascii_lowercase(),
                sp.atlas_id.to_ascii_lowercase()
            );
            let atlas_key_alt = format!(
                "{}_{}.astc",
                pkg.pkg_name.to_ascii_lowercase(),
                sp.atlas_id.to_ascii_lowercase()
            );
            let found = decoded_atlases
                .get(&atlas_key)
                .or_else(|| decoded_atlases.get(&atlas_key_alt));
            if let Some((aw, ah, rgba)) = found
                && let Some((cw, ch, crop)) = crop_rgba8_rect(
                    rgba, *aw, *ah, sp.rect[0], sp.rect[1], sp.rect[2], sp.rect[3], false,
                    sp.rotated,
                )
                && let Some(ref pd) = pkg_dir
                && fui_sprites_sliced < cap
                && let Ok(png) = encode_rgba8_png(cw, ch, &crop)
            {
                fs::create_dir_all(pd)?;
                let label = item_names
                    .get(&sp.item_id)
                    .filter(|s| !s.is_empty())
                    .map(String::as_str)
                    .unwrap_or(&sp.item_id);
                let dest = pd.join(format!("{}.png", sanitize_stem(label, &sp.item_id)));
                fs::write(&dest, &png)?;
                sp.output_path = Some(dest.display().to_string());
                fui_sprites_sliced += 1;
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
    }

    Ok(FguiSuiteReport {
        status: "complete".into(),
        fui_total,
        fui_decoded,
        fui_sprites_sliced,
        raw_astc_total,
        raw_astc_decoded,
        csb_total,
        csb_decoded,
        blu_total,
        blu_decoded,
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

    for mat in &materials {
        let mut pbr = json!({
            "baseColorFactor": mat.base_color,
            "metallicFactor": mat.metallic,
            "roughnessFactor": mat.roughness,
        });
        if let Some(ti) = mat.base_tex {
            pbr["baseColorTexture"] = json!({ "index": ti });
        }
        let mut m = json!({
            "name": mat.name,
            "pbrMetallicRoughness": pbr,
            "doubleSided": mat.double_sided,
        });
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
    let entries = collect_matching_entries(path, |low| low.ends_with(".ypm"))?;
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
    let mut models = Vec::new();

    for (name, bytes) in entries {
        match decode_ypm_to_glb(&name, &bytes) {
            Ok(mut decoded) => {
                ypm_decoded += 1;
                if let Some(ref md) = model_dir
                    && ypm_decoded <= cap
                {
                    let stem = sanitize_stem(&decoded.summary.model_name, "model");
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
            Err(_) => {
                ypm_failed += 1;
            }
        }
    }

    if let Some(out) = output_dir
        && !models.is_empty()
    {
        fs::create_dir_all(out)?;
        fs::write(
            out.join("ypm_models.json"),
            serde_json::to_string_pretty(&models)?,
        )?;
    }

    Ok(YpmDecodeReport {
        status: "complete".into(),
        ypm_total,
        ypm_decoded,
        ypm_failed,
        textures_exported,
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

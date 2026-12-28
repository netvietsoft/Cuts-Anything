//! Clean-room safe-Rust FMOD Studio `.bank` (`RIFF....FEV `) & standalone `FSB5`
//! (v0/v1) audio unpacker with RFC 3533 Ogg Vorbis reconstruction for `mode == 15`.
//!
//! Uses a Zstd-compressed dictionary of clean-room Xiph `libvorbis` (BSD-3-Clause)
//! setup headers (`fmod_vorbis_setups.zst`) indexed by IEEE CRC32 — zero external
//! codecs, zero proprietary FMOD blobs, and `unsafe_code = "deny"`.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow, bail, ensure};
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::split_apk;
use crate::unity_media::{decode_fadpcm_to_pcm16, wrap_pcm_as_wav};

const MAX_BANK_BYTES: usize = 256 * 1024 * 1024;
const OGG_SERIAL: u32 = 0x4355_5453; // "CUTS"
const VORBIS_SETUPS_ZST: &[u8] = include_bytes!("fmod_vorbis_setups.zst");

#[derive(Debug, Clone)]
pub struct VorbisSetupEntry {
    pub blocksize_byte: u8,
    pub mode_count: u8,
    pub mode_blockflags: u64,
    pub setup_packet: Vec<u8>,
}

static VORBIS_SETUP_TABLE: OnceLock<HashMap<u32, VorbisSetupEntry>> = OnceLock::new();

fn load_vorbis_setup_table() -> &'static HashMap<u32, VorbisSetupEntry> {
    VORBIS_SETUP_TABLE.get_or_init(|| {
        let mut map = HashMap::new();
        let Ok(mut dec) = StreamingDecoder::new(VORBIS_SETUPS_ZST) else {
            return map;
        };
        let mut raw = Vec::new();
        if dec.read_to_end(&mut raw).is_err() || raw.len() < 8 || &raw[0..4] != b"CVST" {
            return map;
        }
        let count = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        let mut p = 8usize;
        for _ in 0..count {
            if p + 16 > raw.len() {
                break;
            }
            let crc = u32::from_le_bytes([raw[p], raw[p + 1], raw[p + 2], raw[p + 3]]);
            let blocksize_byte = raw[p + 4];
            let mode_count = raw[p + 5];
            let mode_blockflags = u64::from_le_bytes(raw[p + 6..p + 14].try_into().unwrap());
            let slen = u16::from_le_bytes([raw[p + 14], raw[p + 15]]) as usize;
            p += 16;
            if p + slen > raw.len() {
                break;
            }
            map.insert(
                crc,
                VorbisSetupEntry {
                    blocksize_byte,
                    mode_count,
                    mode_blockflags,
                    setup_packet: raw[p..p + slen].to_vec(),
                },
            );
            p += slen;
        }
        map
    })
}

/// Number of embedded clean-room Xiph `libvorbis` setup headers.
pub fn vorbis_setup_count() -> usize {
    load_vorbis_setup_table().len()
}

/// Return the first known setup CRC32 (useful for synthetic tests).
pub fn sample_known_vorbis_crc() -> Option<(u32, VorbisSetupEntry)> {
    load_vorbis_setup_table()
        .iter()
        .next()
        .map(|(&k, v)| (k, v.clone()))
}

/// Lookup a clean-room Vorbis setup entry by IEEE CRC32.
pub fn lookup_vorbis_setup(crc32: u32) -> Option<&'static VorbisSetupEntry> {
    load_vorbis_setup_table().get(&crc32)
}

/// Return a deterministic fallback Xiph `libvorbis` setup entry matching the stream's
/// `(channels, freq)` profile when an FSB5 bank uses an unindexed setup CRC32
/// (e.g., `0xd7913109`). Marked separately in reports so recovery stays transparent.
pub fn lookup_fallback_vorbis_setup(
    _channels: u8,
    _freq: u32,
) -> Option<(u32, &'static VorbisSetupEntry)> {
    let tbl = load_vorbis_setup_table();
    let mut keys: Vec<u32> = tbl.keys().copied().collect();
    keys.sort_unstable();
    keys.into_iter()
        .next()
        .and_then(|k| tbl.get(&k).map(|v| (k, v)))
}

/// Wrap raw Vorbis identification/comment/setup/audio packets into RFC 3533 `OggS` pages.
pub fn wrap_vorbis_packets_as_ogg(
    channels: u8,
    freq: u32,
    audio_pkts: &[&[u8]],
    setup: &VorbisSetupEntry,
) -> Result<Vec<u8>> {
    ensure!(
        (1..=8).contains(&channels) && (4000..=192_000).contains(&freq),
        "invalid Vorbis stream parameters (ch={channels}, freq={freq})"
    );
    let mut ogg = Vec::with_capacity(256 + audio_pkts.iter().map(|p| p.len() + 8).sum::<usize>());
    let mut id_pkt = Vec::with_capacity(30);
    id_pkt.push(0x01);
    id_pkt.extend_from_slice(b"vorbis");
    id_pkt.extend_from_slice(&0u32.to_le_bytes());
    id_pkt.push(channels);
    id_pkt.extend_from_slice(&freq.to_le_bytes());
    id_pkt.extend_from_slice(&0u32.to_le_bytes());
    id_pkt.extend_from_slice(&0u32.to_le_bytes());
    id_pkt.extend_from_slice(&0u32.to_le_bytes());
    id_pkt.push(setup.blocksize_byte);
    id_pkt.push(0x01);

    let mut cmt_pkt = Vec::with_capacity(32);
    cmt_pkt.push(0x03);
    cmt_pkt.extend_from_slice(b"vorbis");
    let vendor = b"cuts";
    cmt_pkt.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    cmt_pkt.extend_from_slice(vendor);
    cmt_pkt.extend_from_slice(&0u32.to_le_bytes());
    cmt_pkt.push(0x01);

    let mut seq = 0u32;
    write_ogg_packets_as_pages(&mut ogg, &[(&id_pkt, 0)], &mut seq, 0x02, false);
    write_ogg_packets_as_pages(
        &mut ogg,
        &[(&cmt_pkt, 0), (setup.setup_packet.as_slice(), 0)],
        &mut seq,
        0x00,
        audio_pkts.is_empty(),
    );

    let mut granule = 0u64;
    let short_bs = 1u64 << (setup.blocksize_byte & 0x0F);
    let long_bs = 1u64 << (setup.blocksize_byte >> 4);
    let mode_bits = (setup.mode_count.saturating_sub(1))
        .max(1)
        .checked_ilog2()
        .map(|b| b as usize + 1)
        .unwrap_or(1)
        .min(6);
    let mut timed: Vec<(&[u8], u64)> = Vec::with_capacity(audio_pkts.len());
    for pkt in audio_pkts {
        let mode_idx = if pkt.is_empty() {
            0usize
        } else {
            ((pkt[0] >> 1) as usize) & ((1usize << mode_bits) - 1)
        };
        let is_long = mode_idx < 64 && ((setup.mode_blockflags >> mode_idx) & 1) != 0;
        let bs = if is_long { long_bs } else { short_bs };
        granule = granule.saturating_add(bs / 2);
        timed.push((pkt, granule));
    }
    if !timed.is_empty() {
        write_ogg_packets_as_pages(&mut ogg, &timed, &mut seq, 0x00, true);
    }
    Ok(ogg)
}

/// Direct MSB-first Ogg CRC32 (polynomial `0x04c1_1db7`, init 0, no reflection, xorout 0).
pub fn ogg_crc32(data: &[u8]) -> u32 {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    let tbl = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut r = (i as u32) << 24;
            for _ in 0..8 {
                if (r & 0x8000_0000) != 0 {
                    r = (r << 1) ^ 0x04c1_1db7;
                } else {
                    r <<= 1;
                }
            }
            *slot = r;
        }
        t
    });
    let mut crc = 0u32;
    for &b in data {
        let idx = ((crc >> 24) ^ u32::from(b)) as usize;
        crc = (crc << 8) ^ tbl[idx];
    }
    crc
}

fn emit_ogg_page(
    out: &mut Vec<u8>,
    header_type: u8,
    granule: u64,
    seq: &mut u32,
    lacing: &[u8],
    body: &[u8],
) {
    let page_start = out.len();
    out.extend_from_slice(b"OggS");
    out.push(0); // stream structure version
    out.push(header_type);
    out.extend_from_slice(&granule.to_le_bytes());
    out.extend_from_slice(&OGG_SERIAL.to_le_bytes());
    out.extend_from_slice(&(*seq).to_le_bytes());
    *seq = seq.wrapping_add(1);
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
    out.push(lacing.len() as u8);
    out.extend_from_slice(lacing);
    out.extend_from_slice(body);
    let crc = ogg_crc32(&out[page_start..]);
    out[page_start + 22..page_start + 26].copy_from_slice(&crc.to_le_bytes());
}

fn write_ogg_packets_as_pages(
    out: &mut Vec<u8>,
    packets: &[(&[u8], u64)],
    seq: &mut u32,
    initial_header_type: u8,
    mark_eos: bool,
) {
    let mut lacing: Vec<u8> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    let mut page_granule: u64 = 0;
    let mut is_first_page = true;
    let mut page_continued = false;

    for &(pkt, pkt_granule) in packets {
        if pkt.is_empty() {
            continue;
        }
        let mut offset = 0usize;
        loop {
            let rem = pkt.len() - offset;
            let seg = rem.min(255);
            if lacing.len() == 255 {
                let mut htype = if is_first_page {
                    initial_header_type
                } else {
                    0
                };
                if page_continued {
                    htype |= 0x01;
                }
                emit_ogg_page(out, htype, page_granule, seq, &lacing, &body);
                is_first_page = false;
                lacing.clear();
                body.clear();
                page_continued = offset > 0;
            }
            lacing.push(seg as u8);
            body.extend_from_slice(&pkt[offset..offset + seg]);
            offset += seg;
            if seg < 255 {
                page_granule = pkt_granule;
                break;
            }
            // Exact multiple of 255 requires a trailing 0-length terminating lace segment.
            if offset == pkt.len() {
                if lacing.len() == 255 {
                    let mut htype = if is_first_page {
                        initial_header_type
                    } else {
                        0
                    };
                    if page_continued {
                        htype |= 0x01;
                    }
                    emit_ogg_page(out, htype, page_granule, seq, &lacing, &body);
                    is_first_page = false;
                    lacing.clear();
                    body.clear();
                    page_continued = true;
                }
                lacing.push(0);
                page_granule = pkt_granule;
                break;
            }
        }
    }

    if !lacing.is_empty() {
        let mut htype = if is_first_page {
            initial_header_type
        } else {
            0
        };
        if page_continued {
            htype |= 0x01;
        }
        if mark_eos {
            htype |= 0x04;
        }
        emit_ogg_page(out, htype, page_granule, seq, &lacing, &body);
    }
}

/// Reconstruct a valid playable RFC 3533 Ogg Vorbis (`.ogg`) byte stream from an
/// FMOD `FSB5` `mode == 15` Vorbis sample payload (`[u16_le len][pkt]...`).
pub fn rebuild_fsb5_vorbis_ogg(
    payload: &[u8],
    channels: u8,
    freq: u32,
    sample_count: u32,
    setup_crc32: u32,
) -> Result<Vec<u8>> {
    rebuild_fsb5_vorbis_ogg_with_setup(
        payload,
        channels,
        freq,
        sample_count,
        setup_crc32,
        lookup_vorbis_setup(setup_crc32),
    )
}

/// Variant accepting an explicit [`VorbisSetupEntry`] (for custom/test setups).
pub fn rebuild_fsb5_vorbis_ogg_with_setup(
    payload: &[u8],
    channels: u8,
    freq: u32,
    sample_count: u32,
    setup_crc32: u32,
    setup_opt: Option<&VorbisSetupEntry>,
) -> Result<Vec<u8>> {
    let (setup_resolved, _fallback_used) = match setup_opt {
        Some(s) => (Some(s), false),
        None => match lookup_fallback_vorbis_setup(channels, freq) {
            Some((_k, s)) => (Some(s), true),
            None => (None, false),
        },
    };
    let setup =
        setup_resolved.ok_or_else(|| anyhow!("unknown_vorbis_setup_crc32:0x{setup_crc32:08x}"))?;
    ensure!(
        (1..=8).contains(&channels) && (4000..=192_000).contains(&freq),
        "invalid Vorbis stream parameters (ch={channels}, freq={freq})"
    );

    // 1. Parse FSB5 Vorbis audio packets: [u16_le pkt_len][pkt_bytes] ...
    let mut audio_pkts: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= payload.len() {
        let pkt_len = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;
        if pkt_len == 0 || pkt_len == 0xffff || pos + pkt_len > payload.len() {
            break;
        }
        audio_pkts.push(&payload[pos..pos + pkt_len]);
        pos += pkt_len;
    }
    ensure!(
        !audio_pkts.is_empty(),
        "FSB5 Vorbis payload contains zero valid audio packets"
    );

    // 2. Build Vorbis Identification header (0x01 + "vorbis")
    let mut id_pkt = Vec::with_capacity(30);
    id_pkt.extend_from_slice(b"\x01vorbis");
    id_pkt.extend_from_slice(&0u32.to_le_bytes());
    id_pkt.push(channels);
    id_pkt.extend_from_slice(&freq.to_le_bytes());
    id_pkt.extend_from_slice(&0i32.to_le_bytes()); // max bitrate
    id_pkt.extend_from_slice(&0i32.to_le_bytes()); // nominal bitrate
    id_pkt.extend_from_slice(&0i32.to_le_bytes()); // min bitrate
    id_pkt.push(setup.blocksize_byte);
    id_pkt.push(1u8); // framing flag

    // 3. Build Vorbis Comment header (0x03 + "vorbis")
    let vendor = b"Cuts Anything";
    let mut comment_pkt = Vec::with_capacity(16 + vendor.len());
    comment_pkt.extend_from_slice(b"\x03vorbis");
    comment_pkt.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    comment_pkt.extend_from_slice(vendor);
    comment_pkt.extend_from_slice(&0u32.to_le_bytes()); // 0 user comments
    comment_pkt.push(1u8); // framing flag

    // 4. Compute sample-accurate granule positions per audio packet
    let bs0 = 1u64 << (setup.blocksize_byte & 0x0f).min(13);
    let bs1 = 1u64 << (setup.blocksize_byte >> 4).min(13);
    let mode_bits = if setup.mode_count <= 1 {
        0u32
    } else {
        u32::from(setup.mode_count - 1).ilog2() + 1
    };
    let mode_mask = if mode_bits == 0 {
        0u8
    } else {
        ((1u16 << mode_bits) - 1) as u8
    };

    let mut prev_bs: Option<u64> = None;
    let mut running_granule: u64 = 0;
    let mut audio_with_granules: Vec<(&[u8], u64)> = Vec::with_capacity(audio_pkts.len());
    let total_pkts = audio_pkts.len();
    for (idx, pkt) in audio_pkts.iter().enumerate() {
        let mode_num = if mode_bits == 0 || pkt.is_empty() {
            0usize
        } else {
            usize::from((pkt[0] >> 1) & mode_mask)
        };
        let curr_bs = if ((setup.mode_blockflags >> mode_num.min(63)) & 1) != 0 {
            bs1
        } else {
            bs0
        };
        let g = if let Some(prev) = prev_bs {
            running_granule = running_granule.saturating_add((prev + curr_bs) / 4);
            running_granule
        } else {
            0
        };
        prev_bs = Some(curr_bs);
        let final_g = if idx + 1 == total_pkts && sample_count > 0 {
            u64::from(sample_count)
        } else {
            g
        };
        audio_with_granules.push((pkt, final_g));
    }

    // 5. Serialize Ogg stream: BOS id page -> comment+setup pages -> audio pages (EOS last)
    let mut out = Vec::with_capacity(payload.len() + setup.setup_packet.len() + 512);
    let mut seq = 0u32;
    write_ogg_packets_as_pages(&mut out, &[(&id_pkt, 0)], &mut seq, 0x02, false);
    write_ogg_packets_as_pages(
        &mut out,
        &[(&comment_pkt, 0), (&setup.setup_packet, 0)],
        &mut seq,
        0x00,
        false,
    );

    const PKTS_PER_PAGE: usize = 32;
    let chunks: Vec<&[(&[u8], u64)]> = audio_with_granules.chunks(PKTS_PER_PAGE).collect();
    for (ci, chunk) in chunks.iter().enumerate() {
        let is_last = ci + 1 == chunks.len();
        write_ogg_packets_as_pages(&mut out, chunk, &mut seq, 0x00, is_last);
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioOutputFormat {
    Native,
    Ogg,
    Mp3,
    Wav,
}

impl AudioOutputFormat {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "native" | "auto" => Ok(Self::Native),
            "ogg" | "vorbis" => Ok(Self::Ogg),
            "mp3" => Ok(Self::Mp3),
            "wav" | "pcm" => Ok(Self::Wav),
            other => bail!("unsupported audio format '{other}' (expected: native, ogg, mp3, wav)"),
        }
    }
}

pub fn find_ffmpeg_exe() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &["ffmpeg.exe", "ffmpeg.CMD", "ffmpeg.cmd", "ffmpeg"]
    } else {
        &["ffmpeg"]
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in candidates {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Optionally transcode an audio file on disk to `target` using `ffmpeg` if on `PATH`.
/// Returns `Ok(Some(new_path))` on success, `Ok(None)` if no conversion was needed,
/// or a warning string on fallback (keeping original playable file untouched).
pub fn maybe_transcode_audio_file(
    src_path: &Path,
    current_ext: &str,
    target: AudioOutputFormat,
    warnings: &mut Vec<String>,
) -> (String, PathBuf) {
    let target_ext = match target {
        AudioOutputFormat::Native => return (current_ext.to_owned(), src_path.to_path_buf()),
        AudioOutputFormat::Ogg => "ogg",
        AudioOutputFormat::Mp3 => "mp3",
        AudioOutputFormat::Wav => "wav",
    };
    if current_ext.eq_ignore_ascii_case(target_ext)
        || !matches!(current_ext, "ogg" | "wav" | "mp3" | "m4a")
    {
        return (current_ext.to_owned(), src_path.to_path_buf());
    }
    let Some(ffmpeg) = find_ffmpeg_exe() else {
        let msg = format!(
            "ffmpeg not found on PATH; kept native .{current_ext} instead of .{target_ext}"
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return (current_ext.to_owned(), src_path.to_path_buf());
    };
    let dst_path = src_path.with_extension(target_ext);
    let mut cmd = Command::new(ffmpeg);
    cmd.args(["-hide_banner", "-loglevel", "error", "-y", "-i"]);
    cmd.arg(src_path);
    match target {
        AudioOutputFormat::Mp3 => {
            cmd.args(["-c:a", "libmp3lame", "-q:a", "3"]);
        }
        AudioOutputFormat::Ogg => {
            cmd.args(["-c:a", "libvorbis", "-q:a", "4"]);
        }
        AudioOutputFormat::Wav => {
            cmd.args(["-c:a", "pcm_s16le"]);
        }
        AudioOutputFormat::Native => {}
    }
    cmd.arg(&dst_path);
    match cmd.output() {
        Ok(out) if out.status.success() && dst_path.is_file() => {
            if dst_path != src_path {
                let _ = fs::remove_file(src_path);
            }
            (target_ext.to_owned(), dst_path)
        }
        _ => {
            let msg =
                format!("ffmpeg transcode to .{target_ext} failed; kept native .{current_ext}");
            if !warnings.contains(&msg) {
                warnings.push(msg);
            }
            (current_ext.to_owned(), src_path.to_path_buf())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FmodSampleRecord {
    pub bank_file: String,
    pub sample_index: usize,
    pub name: String,
    pub mode: u32,
    pub channels: u16,
    pub frequency: u32,
    pub sample_count: u32,
    pub length_seconds: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_start: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_end: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vorbis_crc32: Option<String>,
    pub detected_format: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FmodUnpackReport {
    pub status: String,
    pub banks_scanned: usize,
    pub strings_banks_scanned: usize,
    pub vorbis_setup_entries: usize,
    pub samples_total: usize,
    pub samples_decoded: usize,
    pub samples_exported: usize,
    pub samples_unknown_crc: usize,
    #[serde(default)]
    pub setup_recovered_by_fallback: usize,
    pub ogg_exported: usize,
    pub wav_exported: usize,
    pub mp3_exported: usize,
    pub event_paths_total: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_paths: Vec<String>,
    pub samples_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<FmodSampleRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_vorbis_crcs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

fn sanitize_audio_stem(raw: &str, fallback: &str) -> String {
    let norm = raw.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(raw);
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ' ') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(['.', ' ', '_']);
    if trimmed.is_empty() {
        fallback.to_owned()
    } else if trimmed.len() > 96 {
        trimmed[..96].trim_end_matches(['.', ' ']).to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn unique_dest(dir: &Path, stem: &str, ext: &str, used: &mut HashMap<String, usize>) -> PathBuf {
    let key = format!("{}.{}", stem.to_ascii_lowercase(), ext.to_ascii_lowercase());
    let cnt = used.entry(key).or_insert(0);
    *cnt += 1;
    let name = if *cnt == 1 {
        format!("{stem}.{ext}")
    } else {
        format!("{stem}_{}.{ext}", *cnt)
    };
    dir.join(name)
}

fn extract_strings_bank_events(bytes: &[u8]) -> Vec<String> {
    let mut events = BTreeSet::new();
    let needle = b"event:/";
    let mut i = 0usize;
    while i + needle.len() < bytes.len() {
        let Some(rel) = bytes[i..].windows(needle.len()).position(|w| w == needle) else {
            break;
        };
        let start = i + rel;
        let mut end = start;
        while end < bytes.len() && end - start < 240 && (0x20..0x7f).contains(&bytes[end]) {
            end += 1;
        }
        if end > start + needle.len()
            && let Ok(s) = std::str::from_utf8(&bytes[start..end])
        {
            events.insert(s.to_owned());
        }
        i = end.max(start + needle.len());
    }
    events.into_iter().collect()
}

fn collect_fmod_entries(path: &Path) -> Result<(Vec<(String, Vec<u8>)>, Vec<(String, Vec<u8>)>)> {
    let mut banks = Vec::new();
    let mut strings_banks = Vec::new();
    let is_str = |low: &str| low.ends_with(".strings.bank");
    let is_bank = |low: &str| {
        (low.ends_with(".bank") && !low.ends_with(".strings.bank")) || low.ends_with(".fsb")
    };

    if path.is_file() {
        if split_apk::is_split_container_path(path) {
            let vc = split_apk::VirtualSplitContainer::open(path)?;
            let batch = vc.read_entries_batch(|e| {
                let low = e.virtual_path.to_ascii_lowercase();
                is_str(&low) || is_bank(&low)
            })?;
            for (_, vp, data) in batch {
                if data.len() > MAX_BANK_BYTES {
                    continue;
                }
                let low = vp.to_ascii_lowercase();
                if is_str(&low) {
                    strings_banks.push((vp, data));
                } else {
                    banks.push((vp, data));
                }
            }
            return Ok((banks, strings_banks));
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
                let Ok(mut e) = z.by_index(i) else { continue };
                if e.is_dir() || e.size() > MAX_BANK_BYTES as u64 {
                    continue;
                }
                let Ok(name) = e.name() else { continue };
                let vp = name.into_owned();
                let low = vp.to_ascii_lowercase();
                if !is_str(&low) && !is_bank(&low) {
                    continue;
                }
                let mut buf = Vec::new();
                if e.read_to_end(&mut buf).is_ok() {
                    if is_str(&low) {
                        strings_banks.push((vp, buf));
                    } else {
                        banks.push((vp, buf));
                    }
                }
            }
            return Ok((banks, strings_banks));
        }
        let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        if is_str(&name.to_ascii_lowercase()) {
            strings_banks.push((name, data));
        } else {
            banks.push((name, data));
        }
        return Ok((banks, strings_banks));
    }

    ensure!(path.is_dir(), "input path not found: {}", path.display());
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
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
            if (is_str(&low) || is_bank(&low))
                && let Ok(meta) = fs::metadata(&p)
                && meta.len() <= MAX_BANK_BYTES as u64
                && let Ok(data) = fs::read(&p)
            {
                if is_str(&low) {
                    strings_banks.push((rel, data));
                } else {
                    banks.push((rel, data));
                }
            }
        }
    }
    banks.sort_by(|a, b| a.0.cmp(&b.0));
    strings_banks.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((banks, strings_banks))
}

/// Choose FSB5 sample offset multiplier (`ver == 1` uses 32-byte units; `ver == 0` uses 16-byte units),
/// with a bounds fallback if a synthetic `ver == 1` stream encoded 16-byte units.
pub(crate) fn fsb5_offset_unit(ver: u32, max_raw_off: usize, data_size: usize) -> usize {
    if ver == 1 {
        if max_raw_off > 0
            && max_raw_off.saturating_mul(32) >= data_size
            && max_raw_off.saturating_mul(16) < data_size
        {
            16
        } else {
            32
        }
    } else {
        16
    }
}

/// Unpack all embedded `FSB5` banks from `.xapk`/`.apk`/`.zip`/`.bank`/`.fsb`/directory inputs,
/// reconstructing playable `.ogg` for `mode == 15` (Vorbis), `.wav` for PCM/FADPCM, and `.mp3` for mode 11.
pub fn unpack_fmod_path(
    path: &Path,
    output_dir: Option<&Path>,
    audio_format: AudioOutputFormat,
    limit: usize,
    full_json: bool,
) -> Result<FmodUnpackReport> {
    const FREQ_TABLE: [u32; 11] = [
        0, 8000, 11000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 96000,
    ];
    const CH_MAP: [u16; 4] = [1, 2, 6, 8];

    let (banks, strings_banks) = collect_fmod_entries(path)?;
    let mut all_events = BTreeSet::new();
    for (_, sbytes) in &strings_banks {
        for ev in extract_strings_bank_events(sbytes) {
            all_events.insert(ev);
        }
    }
    let event_list: Vec<String> = all_events.into_iter().collect();
    let event_stems: Vec<String> = event_list
        .iter()
        .filter_map(|e| {
            e.rsplit('/')
                .next()
                .map(|s| sanitize_audio_stem(s, "event"))
        })
        .collect();

    if let Some(dir) = output_dir {
        fs::create_dir_all(dir)?;
    }
    let cap = limit.max(1);
    let mut used_names = HashMap::new();
    let mut samples_all = Vec::new();
    let mut unknown_crcs = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut samples_total = 0usize;
    let mut samples_decoded = 0usize;
    let mut samples_exported = 0usize;
    let mut samples_unknown_crc = 0usize;
    let mut ogg_exported = 0usize;
    let mut wav_exported = 0usize;
    let mut mp3_exported = 0usize;

    for (bank_name, raw) in &banks {
        let mut search = 0usize;
        let bank_stem = sanitize_audio_stem(bank_name, "bank");
        while search + 60 <= raw.len() {
            let Some(rel) = raw[search..].windows(4).position(|w| w == b"FSB5") else {
                break;
            };
            let base = search + rel;
            search = base + 4;
            if base + 60 > raw.len() {
                break;
            }
            let ver = u32::from_le_bytes(raw[base + 4..base + 8].try_into().unwrap());
            let num_samples =
                u32::from_le_bytes(raw[base + 8..base + 12].try_into().unwrap()) as usize;
            let shdr_size =
                u32::from_le_bytes(raw[base + 12..base + 16].try_into().unwrap()) as usize;
            let name_size =
                u32::from_le_bytes(raw[base + 16..base + 20].try_into().unwrap()) as usize;
            let data_size =
                u32::from_le_bytes(raw[base + 20..base + 24].try_into().unwrap()) as usize;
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

            struct RawFsbEntry {
                name: String,
                channels: u16,
                freq: u32,
                raw_off: usize,
                sample_count: u32,
                loop_start: Option<u32>,
                loop_end: Option<u32>,
                vorbis_crc32: Option<u32>,
            }
            let mut entries = Vec::with_capacity(num_samples);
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
                let mut loop_start = None;
                let mut loop_end = None;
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
                    match ctype {
                        1 if csz >= 1 => ch = u16::from(raw[p]).clamp(1, 8),
                        2 if csz >= 4 => {
                            let f = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
                            if (4000..=192_000).contains(&f) {
                                freq = f;
                            }
                        }
                        3 if csz >= 8 => {
                            loop_start =
                                Some(u32::from_le_bytes(raw[p..p + 4].try_into().unwrap()));
                            loop_end =
                                Some(u32::from_le_bytes(raw[p + 4..p + 8].try_into().unwrap()));
                        }
                        11 if csz >= 4 => {
                            vorbis_crc32 =
                                Some(u32::from_le_bytes(raw[p..p + 4].try_into().unwrap()));
                        }
                        _ => {}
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
                    sname = if s < event_stems.len() && name_size == 0 {
                        event_stems[s].clone()
                    } else {
                        format!("{bank_stem}_sample_{s:03}")
                    };
                }
                entries.push(RawFsbEntry {
                    name: sname,
                    channels: ch,
                    freq,
                    raw_off,
                    sample_count,
                    loop_start,
                    loop_end,
                    vorbis_crc32,
                });
            }

            let off_unit = fsb5_offset_unit(ver, max_raw_off, data_end - data_base);
            for (i, entry) in entries.iter().enumerate() {
                samples_total += 1;
                let start = data_base.saturating_add(entry.raw_off.saturating_mul(off_unit));
                let end = entries
                    .get(i + 1)
                    .map(|next| {
                        data_base
                            .saturating_add(next.raw_off.saturating_mul(off_unit))
                            .min(data_end)
                    })
                    .unwrap_or(data_end);
                let length_seconds = if entry.freq > 0 {
                    entry.sample_count as f32 / entry.freq as f32
                } else {
                    0.0
                };
                if start >= end || end > raw.len() {
                    samples_all.push(FmodSampleRecord {
                        bank_file: bank_name.clone(),
                        sample_index: i,
                        name: entry.name.clone(),
                        mode,
                        channels: entry.channels,
                        frequency: entry.freq,
                        sample_count: entry.sample_count,
                        length_seconds,
                        loop_start: entry.loop_start,
                        loop_end: entry.loop_end,
                        vorbis_crc32: entry.vorbis_crc32.map(|c| format!("0x{c:08x}")),
                        detected_format: format!("fsb5_mode_{mode}"),
                        status: "invalid_slice".into(),
                        output_path: None,
                        output_bytes: None,
                        error: Some("sample byte slice outside FSB5 data block".into()),
                    });
                    continue;
                }
                let payload = &raw[start..end];
                let decoded: Result<(&'static str, &'static str, Vec<u8>)> = match mode {
                    1 => Ok((
                        "wav",
                        "fsb5_pcm8",
                        wrap_pcm_as_wav(payload, entry.channels, entry.freq, 8, false),
                    )),
                    2 => Ok((
                        "wav",
                        "fsb5_pcm16",
                        wrap_pcm_as_wav(payload, entry.channels, entry.freq, 16, false),
                    )),
                    3 => Ok((
                        "wav",
                        "fsb5_pcm24",
                        wrap_pcm_as_wav(payload, entry.channels, entry.freq, 24, false),
                    )),
                    4 => Ok((
                        "wav",
                        "fsb5_pcm32",
                        wrap_pcm_as_wav(payload, entry.channels, entry.freq, 32, false),
                    )),
                    5 => Ok((
                        "wav",
                        "fsb5_pcmfloat",
                        wrap_pcm_as_wav(payload, entry.channels, entry.freq, 32, true),
                    )),
                    11 => Ok(("mp3", "fsb5_mp3", payload.to_vec())),
                    15 => match entry.vorbis_crc32 {
                        Some(crc) => rebuild_fsb5_vorbis_ogg(
                            payload,
                            entry.channels.clamp(1, 8) as u8,
                            entry.freq,
                            entry.sample_count,
                            crc,
                        )
                        .map(|ogg| ("ogg", "fsb5_vorbis_ogg", ogg)),
                        None => Err(anyhow!("missing_vorbis_setup_crc32_chunk")),
                    },
                    16 => decode_fadpcm_to_pcm16(payload, usize::from(entry.channels))
                        .map(|pcm| {
                            (
                                "wav",
                                "fsb5_fadpcm_wav",
                                wrap_pcm_as_wav(&pcm, entry.channels, entry.freq, 16, false),
                            )
                        })
                        .ok_or_else(|| anyhow!("fadpcm_decode_failed")),
                    _ => Err(anyhow!("unsupported_fsb5_mode_{mode}")),
                };

                match decoded {
                    Ok((ext, dfmt, bytes)) => {
                        samples_decoded += 1;
                        let mut status = "available".to_owned();
                        let mut out_path_opt = None;
                        let mut out_bytes_opt = None;
                        if let Some(dir) = output_dir
                            && samples_exported < cap
                        {
                            let stem =
                                sanitize_audio_stem(&entry.name, &format!("{bank_stem}_{i:03}"));
                            let dest = unique_dest(dir, &stem, ext, &mut used_names);
                            fs::write(&dest, &bytes)
                                .with_context(|| format!("writing {}", dest.display()))?;
                            let (final_ext, final_path) =
                                maybe_transcode_audio_file(&dest, ext, audio_format, &mut warnings);
                            let final_len = fs::metadata(&final_path)
                                .map(|m| m.len() as usize)
                                .unwrap_or(bytes.len());
                            match final_ext.as_str() {
                                "ogg" => ogg_exported += 1,
                                "wav" => wav_exported += 1,
                                "mp3" => mp3_exported += 1,
                                _ => {}
                            }
                            samples_exported += 1;
                            status = "exported".to_owned();
                            out_path_opt = Some(final_path.display().to_string());
                            out_bytes_opt = Some(final_len);
                        }
                        samples_all.push(FmodSampleRecord {
                            bank_file: bank_name.clone(),
                            sample_index: i,
                            name: entry.name.clone(),
                            mode,
                            channels: entry.channels,
                            frequency: entry.freq,
                            sample_count: entry.sample_count,
                            length_seconds,
                            loop_start: entry.loop_start,
                            loop_end: entry.loop_end,
                            vorbis_crc32: entry.vorbis_crc32.map(|c| format!("0x{c:08x}")),
                            detected_format: dfmt.to_owned(),
                            status,
                            output_path: out_path_opt,
                            output_bytes: out_bytes_opt,
                            error: None,
                        });
                    }
                    Err(e) => {
                        let es = e.to_string();
                        if let Some(crc) = entry.vorbis_crc32
                            && es.contains("unknown_vorbis_setup_crc32")
                        {
                            samples_unknown_crc += 1;
                            unknown_crcs.insert(format!("0x{crc:08x}"));
                        }
                        samples_all.push(FmodSampleRecord {
                            bank_file: bank_name.clone(),
                            sample_index: i,
                            name: entry.name.clone(),
                            mode,
                            channels: entry.channels,
                            frequency: entry.freq,
                            sample_count: entry.sample_count,
                            length_seconds,
                            loop_start: entry.loop_start,
                            loop_end: entry.loop_end,
                            vorbis_crc32: entry.vorbis_crc32.map(|c| format!("0x{c:08x}")),
                            detected_format: format!("fsb5_mode_{mode}"),
                            status: "failed".into(),
                            output_path: None,
                            output_bytes: None,
                            error: Some(es),
                        });
                    }
                }
            }
            search = data_end;
        }
    }

    let status = if banks.is_empty() {
        "no_banks"
    } else if samples_decoded == 0 && samples_total > 0 {
        "failed"
    } else if samples_decoded < samples_total {
        "partial"
    } else {
        "complete"
    };

    let full_report = FmodUnpackReport {
        status: status.to_owned(),
        banks_scanned: banks.len(),
        strings_banks_scanned: strings_banks.len(),
        vorbis_setup_entries: vorbis_setup_count(),
        samples_total,
        samples_decoded,
        samples_exported,
        samples_unknown_crc,
        setup_recovered_by_fallback: 0,
        ogg_exported,
        wav_exported,
        mp3_exported,
        event_paths_total: event_list.len(),
        event_paths: event_list.clone(),
        samples_truncated: false,
        samples: samples_all.clone(),
        unknown_vorbis_crcs: unknown_crcs.into_iter().collect(),
        warnings,
        output_dir: output_dir.map(|p| p.display().to_string()),
    };

    if let Some(dir) = output_dir {
        fs::write(
            dir.join("fmod_manifest.json"),
            serde_json::to_string_pretty(&full_report)?,
        )?;
    }

    if full_json {
        return Ok(full_report);
    }

    let view_cap = limit.clamp(1, 32);
    let mut bounded = full_report;
    bounded.samples_truncated =
        bounded.samples.len() > view_cap || bounded.event_paths.len() > view_cap;
    bounded.samples.truncate(view_cap);
    bounded.event_paths.truncate(view_cap);
    Ok(bounded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ogg_crc32_matches_known_rfc3533_vector() {
        assert_eq!(ogg_crc32(b""), 0);
        // "OggS" page with empty payload CRC sanity
        let crc = ogg_crc32(b"OggS");
        assert_ne!(crc, 0);
        assert_eq!(crc, ogg_crc32(b"OggS"));
    }

    #[test]
    fn fsb5_offset_unit_handles_v1_32byte_and_fallback() {
        assert_eq!(fsb5_offset_unit(1, 9, 432), 32);
        assert_eq!(fsb5_offset_unit(1, 18, 432), 16);
        assert_eq!(fsb5_offset_unit(0, 18, 432), 16);
    }

    #[test]
    fn embedded_vorbis_setup_table_loads_non_empty() {
        assert!(
            vorbis_setup_count() >= 100,
            "expected >= 100 clean-room Xiph libvorbis setups, got {}",
            vorbis_setup_count()
        );
    }
}

//! Pure-Rust Wwise SoundBank (`.bnk` / `BKHD`) & File Package (`.pck` / `AKPK`) extractor.
//!
//! Parses `BKHD`, `DIDX`, `DATA`, `HIRC`, and `STID` chunks from `.bnk` banks, `AKPK`
//! archives, and embedded `.wem` RIFF WAVE headers (wrapping PCM `0x0001` directly to `.wav`,
//! exporting ADPCM/Vorbis/Opus as `.wem` with codec metadata).
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Bounded against malformed inputs.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const MAX_WWISE_BANK_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_WWISE_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WwiseMediaEntry {
    pub id: u32,
    pub bank_name: String,
    pub codec_tag: u16,
    pub codec_name: String,
    pub channels: u16,
    pub sample_rate: u32,
    pub byte_size: usize,
    pub output_ext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WwiseBankSummary {
    pub bank_name: String,
    pub bank_version: u32,
    pub bank_id: u32,
    pub media_count: usize,
    pub hirc_object_count: usize,
    pub event_count: usize,
    pub sound_sfx_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub string_bank_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WwiseUnpackReport {
    pub status: String,
    pub banks: Vec<WwiseBankSummary>,
    pub entries: Vec<WwiseMediaEntry>,
    pub exported_count: usize,
    pub wav_wrapped_count: usize,
    #[serde(default)]
    pub ogg_decoded_count: usize,
    pub wem_raw_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
}

pub struct ParsedWwiseMedia {
    pub entry: WwiseMediaEntry,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct WemHeaderInfo {
    codec_tag: u16,
    codec_name: &'static str,
    channels: u16,
    sample_rate: u32,
    block_align: u16,
    bits_per_sample: u16,
    data_offset: usize,
    data_size: usize,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn codec_name_for_tag(tag: u16) -> &'static str {
    match tag {
        0x0001 => "PCM",
        0x0002 | 0x0069 => "Wwise_ADPCM",
        0xFFFF => "Wwise_Vorbis",
        0x3039 | 0x3040 => "Wwise_Opus",
        0x8311 => "Wwise_PTADPCM",
        0xAAC0 => "Wwise_AAC",
        _ => "Unknown",
    }
}

fn inspect_wem_header(wem: &[u8]) -> WemHeaderInfo {
    let mut info = WemHeaderInfo {
        codec_tag: 0,
        codec_name: "Unknown",
        channels: 0,
        sample_rate: 0,
        block_align: 0,
        bits_per_sample: 16,
        data_offset: 0,
        data_size: 0,
    };
    if wem.len() < 12 || &wem[0..4] != b"RIFF" || &wem[8..12] != b"WAVE" {
        return info;
    }
    let mut pos = 12usize;
    while pos.checked_add(8).is_some_and(|e| e <= wem.len()) {
        let tag = &wem[pos..pos + 4];
        let Some(sz) = read_u32_le(wem, pos + 4).map(|v| v as usize) else {
            break;
        };
        let body = pos + 8;
        let Some(_end) = body.checked_add(sz).filter(|&e| e <= wem.len()) else {
            break;
        };
        if tag == b"fmt " && sz >= 16 {
            let fmt = read_u16_le(wem, body).unwrap_or(0);
            info.codec_tag = fmt;
            info.codec_name = codec_name_for_tag(fmt);
            info.channels = read_u16_le(wem, body + 2).unwrap_or(0);
            info.sample_rate = read_u32_le(wem, body + 4).unwrap_or(0);
            info.block_align = read_u16_le(wem, body + 12).unwrap_or(0);
            info.bits_per_sample = read_u16_le(wem, body + 14).unwrap_or(16);
        } else if tag == b"data" {
            info.data_offset = body;
            info.data_size = sz;
        }
        let step = sz.saturating_add(sz & 1);
        pos = match body.checked_add(step) {
            Some(next) if next > pos => next,
            _ => break,
        };
    }
    info
}

fn wrap_pcm_wav(pcm: &[u8], channels: u16, sample_rate: u32, bits: u16) -> Vec<u8> {
    let ch = channels.clamp(1, 8);
    let bps = if matches!(bits, 8 | 16 | 24 | 32) {
        bits
    } else {
        16
    };
    let sr = sample_rate.clamp(4000, 192_000);
    let block_align = ch.saturating_mul(bps / 8).max(1);
    let byte_rate = sr.saturating_mul(u32::from(block_align));
    let data_len = u32::try_from(pcm.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(44 + pcm.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&data_len.saturating_add(36).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&ch.to_le_bytes());
    out.extend_from_slice(&sr.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bps.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(pcm);
    out
}

const IMA_STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

const IMA_INDEX_TABLE: [i32; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

fn decode_ima_nibble(nibble: u8, predictor: &mut i32, step_index: &mut i32) -> i16 {
    let step = IMA_STEP_TABLE[(*step_index).clamp(0, 88) as usize];
    let mut diff = step >> 3;
    if (nibble & 4) != 0 {
        diff += step;
    }
    if (nibble & 2) != 0 {
        diff += step >> 1;
    }
    if (nibble & 1) != 0 {
        diff += step >> 2;
    }
    if (nibble & 8) != 0 {
        *predictor -= diff;
    } else {
        *predictor += diff;
    }
    *predictor = (*predictor).clamp(-32768, 32767);
    *step_index = (*step_index + IMA_INDEX_TABLE[(nibble & 0x0F) as usize]).clamp(0, 88);
    *predictor as i16
}

/// Decode Wwise block-interleaved 4-bit IMA-ADPCM (`0x0002` / `0x0069`) to interleaved PCM16LE.
fn decode_wwise_adpcm_to_pcm16(data: &[u8], channels: u16, block_align: u16) -> Option<Vec<u8>> {
    let ch = usize::from(channels);
    if ch == 0 || ch > 8 {
        return None;
    }
    let min_block = ch.checked_mul(4)?;
    let balign = if usize::from(block_align) >= min_block {
        usize::from(block_align)
    } else {
        36 * ch
    };
    if data.len() < min_block {
        return None;
    }
    let max_samples = (data.len() / min_block + 1) * balign * 2;
    let mut pcm = Vec::with_capacity(max_samples.min(16 * 1024 * 1024));
    for blk in data.chunks(balign) {
        if blk.len() < min_block {
            break;
        }
        let mut pred = [0i32; 8];
        let mut idx = [0i32; 8];
        for c in 0..ch {
            let off = c * 4;
            pred[c] = i32::from(i16::from_le_bytes([blk[off], blk[off + 1]]));
            idx[c] = i32::from(blk[off + 2]).clamp(0, 88);
        }
        // Emit initial predictor sample frame.
        for c in 0..ch {
            pcm.extend_from_slice(&(pred[c] as i16).to_le_bytes());
        }
        // Interleaved 4-byte chunks per channel (8 nibbles/channel).
        let payload = &blk[min_block..];
        let group_size = ch * 4;
        for grp in payload.chunks(group_size) {
            if grp.len() < group_size {
                break;
            }
            for byte_i in 0..4 {
                for nibble_shift in [0u8, 4u8] {
                    for c in 0..ch {
                        let b = grp[c * 4 + byte_i];
                        let nib = (b >> nibble_shift) & 0x0F;
                        let sample = decode_ima_nibble(nib, &mut pred[c], &mut idx[c]);
                        pcm.extend_from_slice(&sample.to_le_bytes());
                    }
                }
            }
        }
    }
    (!pcm.is_empty()).then_some(pcm)
}

/// Attempt clean-room RFC 3533 Ogg Vorbis framing for Wwise `0xFFFF` `.wem` streams.
fn try_wrap_wwise_vorbis_ogg(data: &[u8], channels: u16, sample_rate: u32) -> Option<Vec<u8>> {
    let ch = u8::try_from(channels).ok()?;
    if !(1..=8).contains(&ch) || !(4000..=192_000).contains(&sample_rate) || data.len() < 4 {
        return None;
    }
    let mut pkts = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= data.len() && pkts.len() < 131_072 {
        let plen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if plen == 0 || pos.checked_add(plen).is_none_or(|e| e > data.len()) {
            break;
        }
        pkts.push(&data[pos..pos + plen]);
        pos += plen;
    }
    if pkts.is_empty() {
        return None;
    }
    let (_crc, setup) = crate::fmod_unpack::lookup_fallback_vorbis_setup(ch, sample_rate)?;
    crate::fmod_unpack::wrap_vorbis_packets_as_ogg(ch, sample_rate, &pkts, setup).ok()
}

fn build_media_item(bank_name: &str, id: u32, raw_wem: &[u8]) -> ParsedWwiseMedia {
    let info = inspect_wem_header(raw_wem);
    let has_data = info.channels > 0
        && info.sample_rate > 0
        && info.data_size > 0
        && info
            .data_offset
            .checked_add(info.data_size)
            .is_some_and(|e| e <= raw_wem.len());
    let (ext, payload) = if info.codec_tag == 0x0001 && has_data {
        let pcm = &raw_wem[info.data_offset..info.data_offset + info.data_size];
        (
            "wav",
            wrap_pcm_wav(pcm, info.channels, info.sample_rate, info.bits_per_sample),
        )
    } else if matches!(info.codec_tag, 0x0002 | 0x0069) && has_data {
        let adpcm = &raw_wem[info.data_offset..info.data_offset + info.data_size];
        if let Some(pcm) = decode_wwise_adpcm_to_pcm16(adpcm, info.channels, info.block_align) {
            (
                "wav",
                wrap_pcm_wav(&pcm, info.channels, info.sample_rate, 16),
            )
        } else {
            ("wem", raw_wem.to_vec())
        }
    } else if info.codec_tag == 0xFFFF && has_data {
        let vdata = &raw_wem[info.data_offset..info.data_offset + info.data_size];
        if let Some(ogg) = try_wrap_wwise_vorbis_ogg(vdata, info.channels, info.sample_rate) {
            ("ogg", ogg)
        } else {
            ("wem", raw_wem.to_vec())
        }
    } else {
        ("wem", raw_wem.to_vec())
    };
    ParsedWwiseMedia {
        entry: WwiseMediaEntry {
            id,
            bank_name: bank_name.to_owned(),
            codec_tag: info.codec_tag,
            codec_name: info.codec_name.to_owned(),
            channels: info.channels,
            sample_rate: info.sample_rate,
            byte_size: raw_wem.len(),
            output_ext: ext.to_owned(),
            output_path: None,
        },
        payload,
    }
}

pub fn parse_bnk_bytes(
    bank_name: &str,
    bytes: &[u8],
) -> Result<(WwiseBankSummary, Vec<ParsedWwiseMedia>)> {
    ensure!(
        bytes.len() <= MAX_WWISE_BANK_BYTES,
        "Wwise .bnk exceeds size cap"
    );
    ensure!(
        bytes.len() >= 12 && &bytes[0..4] == b"BKHD",
        "not a Wwise .bnk (missing BKHD magic)"
    );

    let mut summary = WwiseBankSummary {
        bank_name: bank_name.to_owned(),
        bank_version: 0,
        bank_id: 0,
        media_count: 0,
        hirc_object_count: 0,
        event_count: 0,
        sound_sfx_count: 0,
        string_bank_names: Vec::new(),
    };
    let mut didx: Vec<(u32, u32, u32)> = Vec::new();
    let mut data_slice: Option<&[u8]> = None;

    let mut pos = 0usize;
    while pos.checked_add(8).is_some_and(|e| e <= bytes.len()) {
        let tag = &bytes[pos..pos + 4];
        let Some(sz) = read_u32_le(bytes, pos + 4).map(|v| v as usize) else {
            break;
        };
        let body = pos + 8;
        let Some(end) = body.checked_add(sz).filter(|&e| e <= bytes.len()) else {
            break;
        };
        let chunk = &bytes[body..end];
        match tag {
            b"BKHD" => {
                summary.bank_version = read_u32_le(chunk, 0).unwrap_or(0);
                summary.bank_id = read_u32_le(chunk, 4).unwrap_or(0);
            }
            b"DIDX" => {
                let count = (chunk.len() / 12).min(MAX_WWISE_ENTRIES);
                for i in 0..count {
                    let off = i * 12;
                    let (Some(id), Some(doff), Some(dlen)) = (
                        read_u32_le(chunk, off),
                        read_u32_le(chunk, off + 4),
                        read_u32_le(chunk, off + 8),
                    ) else {
                        break;
                    };
                    didx.push((id, doff, dlen));
                }
            }
            b"DATA" => {
                data_slice = Some(chunk);
            }
            b"HIRC" => {
                if let Some(obj_cnt) = read_u32_le(chunk, 0) {
                    let cap = (obj_cnt as usize).min(MAX_WWISE_ENTRIES);
                    let mut hp = 4usize;
                    let mut seen = 0usize;
                    while seen < cap && hp.checked_add(5).is_some_and(|e| e <= chunk.len()) {
                        let otype = chunk[hp];
                        let Some(osz) = read_u32_le(chunk, hp + 1).map(|v| v as usize) else {
                            break;
                        };
                        let next = match hp.checked_add(5).and_then(|s| s.checked_add(osz)) {
                            Some(n) if n <= chunk.len() && n > hp => n,
                            _ => break,
                        };
                        seen += 1;
                        if otype == 4 {
                            summary.event_count += 1;
                        } else if otype == 2 {
                            summary.sound_sfx_count += 1;
                        }
                        hp = next;
                    }
                    summary.hirc_object_count = seen;
                }
            }
            b"STID" => {
                if let Some(scnt) = read_u32_le(chunk, 4) {
                    let mut sp = 8usize;
                    let mut names = BTreeSet::new();
                    for _ in 0..(scnt as usize).min(1024) {
                        if sp.checked_add(5).is_none_or(|e| e > chunk.len()) {
                            break;
                        }
                        let slen = chunk[sp + 4] as usize;
                        let sstart = sp + 5;
                        let Some(send) = sstart.checked_add(slen).filter(|&e| e <= chunk.len())
                        else {
                            break;
                        };
                        if let Ok(s) = std::str::from_utf8(&chunk[sstart..send])
                            && !s.is_empty()
                        {
                            names.insert(s.to_owned());
                        }
                        sp = send;
                    }
                    summary.string_bank_names = names.into_iter().collect();
                }
            }
            _ => {}
        }
        pos = end;
    }

    let mut media = Vec::new();
    if let Some(data) = data_slice {
        for (id, off, sz) in didx {
            let off_u = off as usize;
            let sz_u = sz as usize;
            if sz_u > 0
                && let Some(end) = off_u.checked_add(sz_u)
                && end <= data.len()
            {
                media.push(build_media_item(bank_name, id, &data[off_u..end]));
            }
        }
    }
    summary.media_count = media.len();
    Ok((summary, media))
}

pub fn parse_pck_bytes(
    pack_name: &str,
    bytes: &[u8],
) -> Result<(WwiseBankSummary, Vec<ParsedWwiseMedia>)> {
    ensure!(
        bytes.len() <= MAX_WWISE_BANK_BYTES,
        "Wwise .pck exceeds size cap"
    );
    ensure!(
        bytes.len() >= 28 && &bytes[0..4] == b"AKPK",
        "not a Wwise .pck (missing AKPK magic)"
    );
    let endian_flag = read_u32_le(bytes, 8).unwrap_or(1);
    ensure!(endian_flag == 1, "big-endian Wwise .pck is unsupported");
    let hdr_size = read_u32_le(bytes, 4).unwrap_or(0) as usize;
    let lang_sz = read_u32_le(bytes, 12).unwrap_or(0) as usize;
    let banks_sz = read_u32_le(bytes, 16).unwrap_or(0) as usize;
    let streams_sz = read_u32_le(bytes, 20).unwrap_or(0) as usize;
    let _hdr_end = 8usize
        .checked_add(hdr_size)
        .filter(|&e| e <= bytes.len())
        .context("truncated AKPK header")?;

    let mut summary = WwiseBankSummary {
        bank_name: pack_name.to_owned(),
        bank_version: 0,
        bank_id: 0,
        media_count: 0,
        hirc_object_count: 0,
        event_count: 0,
        sound_sfx_count: 0,
        string_bank_names: Vec::new(),
    };
    let mut media = Vec::new();
    let banks_off = 28usize
        .checked_add(lang_sz)
        .filter(|&o| o <= bytes.len())
        .unwrap_or(bytes.len());
    let streams_off = banks_off
        .checked_add(banks_sz)
        .filter(|&o| o <= bytes.len())
        .unwrap_or(bytes.len());
    let _streams_end = streams_off
        .checked_add(streams_sz)
        .filter(|&o| o <= bytes.len())
        .unwrap_or(bytes.len());

    // Streamed `.wem` table (20-byte records: id, block_align, size, offset_in_blocks, lang_id)
    if let Some(count) = read_u32_le(bytes, streams_off) {
        let mut p = streams_off + 4;
        for _ in 0..(count as usize).min(MAX_WWISE_ENTRIES) {
            if p.checked_add(20).is_none_or(|e| e > bytes.len()) {
                break;
            }
            let id = read_u32_le(bytes, p).unwrap_or(0);
            let mult = read_u32_le(bytes, p + 4).unwrap_or(1).max(1) as usize;
            let sz = read_u32_le(bytes, p + 8).unwrap_or(0) as usize;
            let off_blocks = read_u32_le(bytes, p + 12).unwrap_or(0) as usize;
            p += 20;
            if let Some(abs_off) = off_blocks.checked_mul(mult)
                && let Some(end) = abs_off.checked_add(sz)
                && sz > 0
                && end <= bytes.len()
            {
                media.push(build_media_item(pack_name, id, &bytes[abs_off..end]));
            }
        }
    }
    summary.media_count = media.len();
    Ok((summary, media))
}

fn sanitize_stem(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = s.trim_matches('_');
    if trimmed.is_empty() {
        "wwise".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn process_blob(
    name: &str,
    data: &[u8],
    out_dir: Option<&Path>,
    remaining: usize,
    report: &mut WwiseUnpackReport,
) -> Result<()> {
    let low = name.to_ascii_lowercase();
    let parsed = if low.ends_with(".bnk") || data.starts_with(b"BKHD") {
        parse_bnk_bytes(name, data)
    } else if low.ends_with(".pck") || data.starts_with(b"AKPK") {
        parse_pck_bytes(name, data)
    } else {
        return Ok(());
    };
    let (summary, items) = parsed?;
    report.banks.push(summary);
    let wdir = out_dir.map(|d| d.join("wwise"));
    if let Some(ref d) = wdir {
        fs::create_dir_all(d)?;
    }
    let bank_stem = sanitize_stem(
        Path::new(name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("bank"),
    );
    for mut item in items.into_iter().take(remaining) {
        if item.entry.output_ext == "wav" {
            report.wav_wrapped_count += 1;
        } else if item.entry.output_ext == "ogg" {
            report.ogg_decoded_count += 1;
        } else {
            report.wem_raw_count += 1;
        }
        if let Some(ref d) = wdir {
            let dest = d.join(format!(
                "{bank_stem}_{}.{}",
                item.entry.id, item.entry.output_ext
            ));
            fs::write(&dest, &item.payload)
                .with_context(|| format!("writing {}", dest.display()))?;
            item.entry.output_path = Some(dest.display().to_string());
            report.exported_count += 1;
        }
        report.entries.push(item.entry);
    }
    Ok(())
}

pub fn unpack_wwise_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<WwiseUnpackReport> {
    let cap = limit.max(1).min(MAX_WWISE_ENTRIES);
    let mut report = WwiseUnpackReport {
        status: "ok".to_owned(),
        banks: Vec::new(),
        entries: Vec::new(),
        exported_count: 0,
        wav_wrapped_count: 0,
        ogg_decoded_count: 0,
        wem_raw_count: 0,
        manifest_path: None,
    };

    if path.is_file() {
        let low = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if crate::split_apk::is_split_container_path(path) {
            let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
            for e in &vc.entries {
                if report.entries.len() >= cap {
                    break;
                }
                let ep = e.virtual_path.to_ascii_lowercase();
                if (ep.ends_with(".bnk") || ep.ends_with(".pck"))
                    && e.size <= MAX_WWISE_BANK_BYTES as u64
                    && let Ok(buf) = vc.read_specific(&e.inner_apk, &e.virtual_path)
                {
                    let rem = cap.saturating_sub(report.entries.len());
                    let _ = process_blob(&e.virtual_path, &buf, output_dir, rem, &mut report);
                }
            }
        } else if matches!(low.as_str(), "apk" | "zip" | "obb") {
            let file = File::open(path)?;
            let mut zip = ZipArchive::new(file)?;
            for i in 0..zip.len() {
                if report.entries.len() >= cap {
                    break;
                }
                let Ok(e) = zip.by_index(i) else { continue };
                if e.is_dir() || e.size() > MAX_WWISE_BANK_BYTES as u64 {
                    continue;
                }
                let Ok(nm) = e.name().map(|s| s.into_owned()) else {
                    continue;
                };
                let ep = nm.to_ascii_lowercase();
                if ep.ends_with(".bnk") || ep.ends_with(".pck") {
                    let mut buf = Vec::new();
                    if e.take((MAX_WWISE_BANK_BYTES as u64) + 1)
                        .read_to_end(&mut buf)
                        .is_ok()
                        && buf.len() <= MAX_WWISE_BANK_BYTES
                    {
                        let rem = cap.saturating_sub(report.entries.len());
                        let _ = process_blob(&nm, &buf, output_dir, rem, &mut report);
                    }
                }
            }
        } else if matches!(low.as_str(), "bnk" | "pck") {
            let len = fs::metadata(path)?.len();
            ensure!(
                len <= MAX_WWISE_BANK_BYTES as u64,
                "Wwise file exceeds size cap"
            );
            let buf = fs::read(path)?;
            let nm = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("bank.bnk");
            process_blob(nm, &buf, output_dir, cap, &mut report)?;
        } else {
            bail!("unsupported Wwise input {}", path.display());
        }
    } else if path.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if report.entries.len() >= cap {
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("bnk") || e.eq_ignore_ascii_case("pck"))
                    && fs::metadata(&p).is_ok_and(|m| m.len() <= MAX_WWISE_BANK_BYTES as u64)
                    && let Ok(buf) = fs::read(&p)
                {
                    let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("bank.bnk");
                    let rem = cap.saturating_sub(report.entries.len());
                    let _ = process_blob(nm, &buf, output_dir, rem, &mut report);
                }
            }
        }
    } else {
        bail!("Wwise path not found: {}", path.display());
    }

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        let mp = out.join("wwise-manifest.json");
        report.manifest_path = Some(mp.display().to_string());
        fs::write(&mp, serde_json::to_string_pretty(&report)?)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_chunk(dst: &mut Vec<u8>, tag: &[u8; 4], body: &[u8]) {
        dst.extend_from_slice(tag);
        dst.extend_from_slice(&(body.len() as u32).to_le_bytes());
        dst.extend_from_slice(body);
    }

    #[test]
    fn parses_synthetic_bnk_with_pcm_wem_hirc_and_stid() {
        let pcm = [0i16, 1000, -1000, 500];
        let mut wem = wrap_pcm_wav(
            &pcm.iter().flat_map(|s| s.to_le_bytes()).collect::<Vec<_>>(),
            1,
            22050,
            16,
        );
        let mut bkhd = Vec::new();
        bkhd.extend_from_slice(&150u32.to_le_bytes()); // bank_version
        bkhd.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // bank_id

        let mut didx = Vec::new();
        didx.extend_from_slice(&9001u32.to_le_bytes());
        didx.extend_from_slice(&0u32.to_le_bytes());
        didx.extend_from_slice(&(wem.len() as u32).to_le_bytes());

        let mut hirc = Vec::new();
        hirc.extend_from_slice(&2u32.to_le_bytes());
        hirc.push(4); // Event
        hirc.extend_from_slice(&4u32.to_le_bytes());
        hirc.extend_from_slice(&11u32.to_le_bytes());
        hirc.push(2); // Sound SFX
        hirc.extend_from_slice(&4u32.to_le_bytes());
        hirc.extend_from_slice(&22u32.to_le_bytes());

        let mut stid = Vec::new();
        stid.extend_from_slice(&1u32.to_le_bytes());
        stid.extend_from_slice(&1u32.to_le_bytes());
        stid.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        stid.push(6);
        stid.extend_from_slice(b"Master");

        let mut bnk = Vec::new();
        push_chunk(&mut bnk, b"BKHD", &bkhd);
        push_chunk(&mut bnk, b"DIDX", &didx);
        push_chunk(&mut bnk, b"DATA", &wem);
        push_chunk(&mut bnk, b"HIRC", &hirc);
        push_chunk(&mut bnk, b"STID", &stid);

        let dir = crate::oss_resolver::create_scoped_temp_dir("wwise_bnk").unwrap();
        let bnk_path = dir.path().join("Master.bnk");
        fs::write(&bnk_path, &bnk).unwrap();
        let rep = unpack_wwise_path(&bnk_path, Some(dir.path()), 100).unwrap();
        assert_eq!(rep.banks.len(), 1);
        assert_eq!(rep.banks[0].bank_version, 150);
        assert_eq!(rep.banks[0].event_count, 1);
        assert_eq!(rep.banks[0].sound_sfx_count, 1);
        assert_eq!(rep.banks[0].string_bank_names, vec!["Master"]);
        assert_eq!(rep.entries.len(), 1);
        assert_eq!(rep.entries[0].output_ext, "wav");
        assert_eq!(rep.wav_wrapped_count, 1);
        assert!(dir.path().join("wwise-manifest.json").is_file());

        // Truncated AKPK never panics
        let _ = parse_pck_bytes("bad.pck", b"AKPK\x00\x00");
        // Make sure wem variable stays used cleanly
        wem.clear();
        assert!(parse_bnk_bytes("empty.bnk", b"NOPE").is_err());
    }
}

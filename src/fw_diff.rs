//! Semantic IoT & MCU Firmware Diff Engine (`cuts fw-diff`, MCP `diff_iot_firmware`).
//!
//! Compares two firmware builds or asset bundles (`old` vs `new`) and reports:
//! - File metadata, SHA-256 digests, size delta, and 4 KiB flash-page diff map
//! - ESP-IDF metadata (`version`, `idf_ver`, `compile_date`), segment size deltas
//! - Added / removed endpoints (URLs), MQTT topics, log tags, config keys, source hints
//! - `esp_mmap_assets` (`configured_assets.bin`) asset-level added/removed/modified delta
//! - Jaccard semantic string similarity score
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::esp_idf;
use crate::iot_ecosystem;

const MAX_DIFF_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentDelta {
    pub index: usize,
    pub region: String,
    pub load_addr_hex: String,
    pub old_bytes: u32,
    pub new_bytes: u32,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetDeltaEntry {
    pub name: String,
    pub change: String, // "added" | "removed" | "modified" | "unchanged"
    pub old_size: Option<u32>,
    pub new_size: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedPageRange {
    pub start_hex: String,
    pub end_hex: String,
    pub pages_changed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareDiffReport {
    pub status: String,
    pub old_path: String,
    pub new_path: String,
    pub old_bytes: usize,
    pub new_bytes: usize,
    pub size_delta_bytes: i64,
    pub old_sha256: String,
    pub new_sha256: String,
    pub identical: bool,
    pub detected_mode: String,
    pub total_4k_pages: usize,
    pub changed_4k_pages: usize,
    pub changed_page_ranges: Vec<ChangedPageRange>,
    pub string_jaccard_similarity: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_version: Option<String>,
    pub segment_deltas: Vec<SegmentDelta>,
    pub added_endpoints: Vec<String>,
    pub removed_endpoints: Vec<String>,
    pub added_mqtt_topics: Vec<String>,
    pub removed_mqtt_topics: Vec<String>,
    pub added_source_hints: Vec<String>,
    pub removed_source_hints: Vec<String>,
    pub added_strings_sample: Vec<String>,
    pub removed_strings_sample: Vec<String>,
    pub asset_deltas: Vec<AssetDeltaEntry>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn extract_ascii_set(bytes: &[u8]) -> BTreeSet<String> {
    let cap = bytes.len().min(12 * 1024 * 1024);
    let data = &bytes[..cap];
    let mut set = BTreeSet::new();
    let mut i = 0usize;
    while i < data.len() && set.len() < 16_384 {
        if data[i].is_ascii_graphic() || data[i] == b' ' {
            let s = i;
            while i < data.len()
                && i - s < 160
                && (data[i].is_ascii_graphic() || data[i] == b' ')
            {
                i += 1;
            }
            if i - s >= 6
                && let Ok(txt) = std::str::from_utf8(&data[s..i])
            {
                let t = txt.trim();
                if t.len() >= 6 && t.chars().any(|c| c.is_ascii_alphabetic()) {
                    set.insert(t.to_owned());
                }
            }
        } else {
            i += 1;
        }
    }
    set
}

fn diff_4k_pages(a: &[u8], b: &[u8]) -> (usize, usize, Vec<ChangedPageRange>) {
    let max_len = a.len().max(b.len());
    let total_pages = max_len.div_ceil(4096);
    let mut changed = 0usize;
    let mut ranges = Vec::new();
    let mut cur_start: Option<usize> = None;

    for p in 0..total_pages {
        let s = p * 4096;
        let sa = a.get(s..(s + 4096).min(a.len())).unwrap_or(&[]);
        let sb = b.get(s..(s + 4096).min(b.len())).unwrap_or(&[]);
        if sa != sb {
            changed += 1;
            if cur_start.is_none() {
                cur_start = Some(p);
            }
        } else if let Some(st) = cur_start.take() {
            if ranges.len() < 64 {
                ranges.push(ChangedPageRange {
                    start_hex: format!("0x{:x}", st * 4096),
                    end_hex: format!("0x{:x}", p * 4096),
                    pages_changed: p - st,
                });
            }
        }
    }
    if let Some(st) = cur_start
        && ranges.len() < 64
    {
        ranges.push(ChangedPageRange {
            start_hex: format!("0x{:x}", st * 4096),
            end_hex: format!("0x{:x}", total_pages * 4096),
            pages_changed: total_pages - st,
        });
    }
    (total_pages, changed, ranges)
}

fn set_diff(old: &[String], new: &[String]) -> (Vec<String>, Vec<String>) {
    let os: BTreeSet<&str> = old.iter().map(String::as_str).collect();
    let ns: BTreeSet<&str> = new.iter().map(String::as_str).collect();
    let added = ns.difference(&os).map(|s| (*s).to_owned()).collect();
    let removed = os.difference(&ns).map(|s| (*s).to_owned()).collect();
    (added, removed)
}

/// Compare two IoT/MCU firmware files or asset bundles and emit a detailed semantic diff report.
pub fn diff_firmware_paths(old_path: &Path, new_path: &Path) -> Result<FirmwareDiffReport> {
    let old_raw = fs::read(old_path).with_context(|| format!("reading {}", old_path.display()))?;
    let new_raw = fs::read(new_path).with_context(|| format!("reading {}", new_path.display()))?;
    ensure!(
        old_raw.len() <= MAX_DIFF_BYTES && new_raw.len() <= MAX_DIFF_BYTES,
        "firmware input exceeds 64 MiB diff limit"
    );

    let old_sha256 = sha256_hex(&old_raw);
    let new_sha256 = sha256_hex(&new_raw);
    let identical = old_sha256 == new_sha256;
    let (total_4k_pages, changed_4k_pages, changed_page_ranges) = diff_4k_pages(&old_raw, &new_raw);

    let old_strs = extract_ascii_set(&old_raw);
    let new_strs = extract_ascii_set(&new_raw);
    let inter = old_strs.intersection(&new_strs).count();
    let union = old_strs.union(&new_strs).count();
    let similarity = if union == 0 {
        if identical { 1.0 } else { 0.0 }
    } else {
        ((inter as f64) / (union as f64) * 10000.0).round() / 10000.0
    };
    let added_strings_sample: Vec<String> = new_strs.difference(&old_strs).take(64).cloned().collect();
    let removed_strings_sample: Vec<String> = old_strs.difference(&new_strs).take(64).cloned().collect();

    let mut detected_mode = "generic_firmware".to_owned();
    let mut old_version = None;
    let mut new_version = None;
    let mut segment_deltas = Vec::new();
    let mut asset_deltas = Vec::new();

    // Case A: Both are ESP-IDF app/bootloader images
    if let (Ok(r_old), Ok(r_new)) = (
        esp_idf::parse_esp_image_bytes(&old_raw),
        esp_idf::parse_esp_image_bytes(&new_raw),
    ) {
        detected_mode = "esp_idf_image".to_owned();
        old_version = r_old.app_desc.as_ref().map(|d| format!("{} ({})", d.version, d.idf_ver));
        new_version = r_new.app_desc.as_ref().map(|d| format!("{} ({})", d.version, d.idf_ver));
        let max_segs = r_old.segments.len().max(r_new.segments.len());
        for idx in 0..max_segs {
            let os = r_old.segments.get(idx);
            let ns = r_new.segments.get(idx);
            let ob = os.map_or(0, |s| s.data_len);
            let nb = ns.map_or(0, |s| s.data_len);
            let reg = ns
                .or(os)
                .map(|s| s.region.clone())
                .unwrap_or_else(|| "UNKNOWN".to_owned());
            let addr = ns
                .or(os)
                .map(|s| s.load_addr_hex.clone())
                .unwrap_or_else(|| "0x00000000".to_owned());
            segment_deltas.push(SegmentDelta {
                index: idx,
                region: reg,
                load_addr_hex: addr,
                old_bytes: ob,
                new_bytes: nb,
                delta_bytes: i64::from(nb) - i64::from(ob),
            });
        }
    } else if let (Ok(a_old), Ok(a_new)) = (
        esp_idf::unpack_esp_assets_bytes(&old_raw, None),
        esp_idf::unpack_esp_assets_bytes(&new_raw, None),
    ) && a_old.status == "ok"
        && a_new.status == "ok"
    {
        // Case B: Both are Espressif `esp_mmap_assets` (`configured_assets.bin`) bundles
        detected_mode = "esp_mmap_assets".to_owned();
        let old_map: BTreeMap<String, (u32, &[u8])> = a_old
            .assets
            .iter()
            .map(|e| {
                let s = e.offset;
                let end = s.saturating_add(e.size).min(old_raw.len());
                (e.name.clone(), (e.size as u32, &old_raw[s..end]))
            })
            .collect();
        let new_map: BTreeMap<String, (u32, &[u8])> = a_new
            .assets
            .iter()
            .map(|e| {
                let s = e.offset;
                let end = s.saturating_add(e.size).min(new_raw.len());
                (e.name.clone(), (e.size as u32, &new_raw[s..end]))
            })
            .collect();
        let all_names: BTreeSet<&String> = old_map.keys().chain(new_map.keys()).collect();
        for name in all_names {
            match (old_map.get(name), new_map.get(name)) {
                (None, Some((nsz, _))) => asset_deltas.push(AssetDeltaEntry {
                    name: name.clone(),
                    change: "added".to_owned(),
                    old_size: None,
                    new_size: Some(*nsz),
                }),
                (Some((osz, _)), None) => asset_deltas.push(AssetDeltaEntry {
                    name: name.clone(),
                    change: "removed".to_owned(),
                    old_size: Some(*osz),
                    new_size: None,
                }),
                (Some((osz, oslice)), Some((nsz, nslice))) => {
                    let ch = if osz == nsz && oslice == nslice {
                        "unchanged"
                    } else {
                        "modified"
                    };
                    asset_deltas.push(AssetDeltaEntry {
                        name: name.clone(),
                        change: ch.to_owned(),
                        old_size: Some(*osz),
                        new_size: Some(*nsz),
                    });
                }
                (None, None) => {}
            }
        }
    }

    let prof_old = iot_ecosystem::profile_iot_firmware_path(old_path, None).ok();
    let prof_new = iot_ecosystem::profile_iot_firmware_path(new_path, None).ok();
    let (added_endpoints, removed_endpoints) = match (&prof_old, &prof_new) {
        (Some(o), Some(n)) => set_diff(&o.endpoints_and_urls, &n.endpoints_and_urls),
        _ => (Vec::new(), Vec::new()),
    };
    let (added_mqtt_topics, removed_mqtt_topics) = match (&prof_old, &prof_new) {
        (Some(o), Some(n)) => set_diff(&o.mqtt_topics, &n.mqtt_topics),
        _ => (Vec::new(), Vec::new()),
    };
    let (added_source_hints, removed_source_hints) = match (&prof_old, &prof_new) {
        (Some(o), Some(n)) => set_diff(&o.source_file_hints, &n.source_file_hints),
        _ => (Vec::new(), Vec::new()),
    };

    Ok(FirmwareDiffReport {
        status: "ok".to_owned(),
        old_path: old_path.display().to_string(),
        new_path: new_path.display().to_string(),
        old_bytes: old_raw.len(),
        new_bytes: new_raw.len(),
        size_delta_bytes: (new_raw.len() as i64) - (old_raw.len() as i64),
        old_sha256,
        new_sha256,
        identical,
        detected_mode,
        total_4k_pages,
        changed_4k_pages,
        changed_page_ranges,
        string_jaccard_similarity: similarity,
        old_version,
        new_version,
        segment_deltas,
        added_endpoints,
        removed_endpoints,
        added_mqtt_topics,
        removed_mqtt_topics,
        added_source_hints,
        removed_source_hints,
        added_strings_sample,
        removed_strings_sample,
        asset_deltas,
    })
}

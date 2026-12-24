//! Unity Addressables `catalog.json` Binary Locator & Key Decoder.
//!
//! Decodes `m_KeyDataString`, `m_BucketDataString`, `m_EntryDataString`, and
//! `m_InternalIds` (with `m_InternalIdPrefixes` expansion) from `catalog.json`
//! directly, inside an `.apk`, or inside a split `.xapk`/`.apks` container.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero external crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_CATALOG_BYTES: usize = 64 * 1024 * 1024;
const MAX_CATALOG_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressableEntry {
    pub key: String,
    pub internal_id: String,
    pub provider: String,
    pub resource_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressablesCatalogReport {
    pub status: &'static str,
    pub locator_id: String,
    pub internal_ids_count: usize,
    pub keys_decoded: usize,
    pub entries_decoded: usize,
    pub bundles: Vec<String>,
    pub entries: Vec<AddressableEntry>,
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => continue,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_i32(b: &[u8], off: usize) -> Option<i32> {
    r_u32(b, off).map(|v| v as i32)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Decode one typed object from Unity Addressables `m_KeyDataString`.
fn decode_key_at(kd: &[u8], off: usize) -> Option<String> {
    let tag = *kd.get(off)?;
    match tag {
        // 0 = AsciiString
        0 => {
            let len = r_u32(kd, off + 1)? as usize;
            let s = kd.get(off + 5..off + 5 + len)?;
            Some(String::from_utf8_lossy(s).into_owned())
        }
        // 1 = UnicodeString (UTF-16LE)
        1 => {
            let blen = r_u32(kd, off + 1)? as usize;
            let s = kd.get(off + 5..off + 5 + blen)?;
            Some(decode_utf16le(s))
        }
        // 4 = Int32
        4 => Some(r_u32(kd, off + 1)?.to_string()),
        // 5 = UInt32 / 6 = Hash128 / 7 = JsonObject
        7 => {
            let asm_len = usize::from(*kd.get(off + 1)?);
            let cls_off = off.checked_add(2)?.checked_add(asm_len)?;
            let cls_len = usize::from(*kd.get(cls_off)?);
            let json_len_off = cls_off.checked_add(1)?.checked_add(cls_len)?;
            let jlen = r_u32(kd, json_len_off)? as usize;
            let jbytes = kd.get(json_len_off + 4..json_len_off + 4 + jlen)?;
            Some(decode_utf16le(jbytes))
        }
        _ => None,
    }
}

fn expand_internal_id(raw: &str, prefixes: &[String]) -> String {
    if let Some(rest) = raw.strip_prefix('#')
        && let Some((idx_s, tail)) = rest.split_once('#')
        && let Ok(idx) = idx_s.parse::<usize>()
        && let Some(pref) = prefixes.get(idx)
    {
        return format!("{pref}{tail}");
    }
    raw.to_owned()
}

/// Parse Unity Addressables `catalog.json` bytes and reconstruct key -> bundle/entry mappings.
pub fn parse_addressables_catalog_bytes(
    bytes: &[u8],
    max_entries: usize,
) -> Result<AddressablesCatalogReport> {
    ensure!(
        bytes.len() <= MAX_CATALOG_BYTES,
        "catalog.json exceeds {MAX_CATALOG_BYTES} B limit"
    );
    let root: Value = serde_json::from_slice(bytes).context("parse Addressables catalog.json")?;
    let locator_id = root
        .get("m_LocatorId")
        .and_then(|v| v.as_str())
        .unwrap_or("AddressablesMainContentCatalog")
        .to_owned();
    let prefixes: Vec<String> = root
        .get("m_InternalIdPrefixes")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let internal_ids: Vec<String> = root
        .get("m_InternalIds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| expand_internal_id(s, &prefixes)))
                .collect()
        })
        .unwrap_or_default();
    let providers: Vec<String> = root
        .get("m_ProviderIds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let res_types: Vec<String> = root
        .get("m_resourceTypes")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.get("m_ClassName")
                        .and_then(|c| c.as_str())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();

    let kd = root
        .get("m_KeyDataString")
        .and_then(|v| v.as_str())
        .map(decode_base64)
        .transpose()?
        .unwrap_or_default();
    let bd = root
        .get("m_BucketDataString")
        .and_then(|v| v.as_str())
        .map(decode_base64)
        .transpose()?
        .unwrap_or_default();
    let ed = root
        .get("m_EntryDataString")
        .and_then(|v| v.as_str())
        .map(decode_base64)
        .transpose()?
        .unwrap_or_default();

    // Decode buckets: [u32 bucket_count] then { u32 key_off, u32 entry_count, u32 entry_idx[entry_count] }.
    let mut keys_decoded = 0usize;
    let mut entry_key_map: BTreeMap<usize, String> = BTreeMap::new();
    let mut bucket_keys: Vec<String> = Vec::new();
    if let Some(bcnt) = r_u32(&bd, 0).map(|v| (v as usize).min(MAX_CATALOG_ENTRIES)) {
        let mut pos = 4usize;
        for _ in 0..bcnt {
            let Some(koff) = r_u32(&bd, pos).map(|v| v as usize) else {
                break;
            };
            let Some(ecnt) = r_u32(&bd, pos + 4).map(|v| v as usize) else {
                break;
            };
            pos += 8;
            let kstr = decode_key_at(&kd, koff).unwrap_or_default();
            if !kstr.is_empty() {
                keys_decoded += 1;
            }
            bucket_keys.push(kstr.clone());
            for _ in 0..ecnt.min(1024) {
                if let Some(ei) = r_u32(&bd, pos).map(|v| v as usize)
                    && !kstr.is_empty()
                {
                    entry_key_map.entry(ei).or_insert_with(|| kstr.clone());
                }
                pos = pos.saturating_add(4);
                if pos > bd.len() {
                    break;
                }
            }
        }
    }

    // Decode 28-byte entries: [u32 count] then 7 * i32.
    let mut entries_decoded = 0usize;
    let mut entries = Vec::new();
    let cap = if max_entries == 0 {
        128
    } else {
        max_entries.min(2_000)
    };
    if let Some(ecnt) = r_u32(&ed, 0).map(|v| (v as usize).min(MAX_CATALOG_ENTRIES)) {
        for i in 0..ecnt {
            let off = 4 + i * 28;
            if off + 28 > ed.len() {
                break;
            }
            let iid_idx = r_i32(&ed, off).unwrap_or(-1);
            let prov_idx = r_i32(&ed, off + 4).unwrap_or(-1);
            let pkey_idx = r_i32(&ed, off + 20).unwrap_or(-1);
            let rtype_idx = r_i32(&ed, off + 24).unwrap_or(-1);
            let internal_id = usize::try_from(iid_idx)
                .ok()
                .and_then(|x| internal_ids.get(x))
                .cloned()
                .unwrap_or_default();
            if internal_id.is_empty() {
                continue;
            }
            let provider = usize::try_from(prov_idx)
                .ok()
                .and_then(|x| providers.get(x))
                .cloned()
                .unwrap_or_default();
            let resource_type = usize::try_from(rtype_idx)
                .ok()
                .and_then(|x| res_types.get(x))
                .cloned()
                .unwrap_or_default();
            let key = entry_key_map
                .get(&i)
                .cloned()
                .or_else(|| {
                    usize::try_from(pkey_idx)
                        .ok()
                        .and_then(|x| bucket_keys.get(x))
                        .cloned()
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| internal_id.clone());
            entries_decoded += 1;
            if entries.len() < cap {
                entries.push(AddressableEntry {
                    key,
                    internal_id,
                    provider,
                    resource_type,
                });
            }
        }
    }

    let mut bundles_set = BTreeSet::new();
    for id in &internal_ids {
        if id.to_ascii_lowercase().ends_with(".bundle") {
            bundles_set.insert(id.clone());
        }
    }

    Ok(AddressablesCatalogReport {
        status: "complete",
        locator_id,
        internal_ids_count: internal_ids.len(),
        keys_decoded,
        entries_decoded,
        bundles: bundles_set.into_iter().take(256).collect(),
        entries,
    })
}

/// Inspect `catalog.json` directly, inside a directory, `.apk`, or split `.xapk`/`.apks`.
pub fn inspect_addressables_path(
    path: &Path,
    max_entries: usize,
) -> Result<AddressablesCatalogReport> {
    if path.is_dir() {
        let cand = path.join("assets/aa/catalog.json");
        let p = if cand.is_file() {
            cand
        } else {
            path.join("catalog.json")
        };
        return parse_addressables_catalog_bytes(&fs::read(p)?, max_entries);
    }
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let hit = vc
            .find_by_suffix("aa/catalog.json")
            .into_iter()
            .next()
            .context("assets/aa/catalog.json not found in split container")?;
        let bytes = vc.read_specific(&hit.inner_apk, &hit.virtual_path)?;
        return parse_addressables_catalog_bytes(&bytes, max_entries);
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(ext.as_str(), "apk" | "zip") {
        let file = fs::File::open(path)?;
        let mut z = zip::ZipArchive::new(file)?;
        let mut entry = z.by_name("assets/aa/catalog.json")?;
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut buf)?;
        return parse_addressables_catalog_bytes(&buf, max_entries);
    }
    parse_addressables_catalog_bytes(&fs::read(path)?, max_entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64_encode(data: &[u8]) -> String {
        const TBL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i];
            let b1 = data.get(i + 1).copied().unwrap_or(0);
            let b2 = data.get(i + 2).copied().unwrap_or(0);
            let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(if i + 1 < data.len() {
                TBL[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if i + 2 < data.len() {
                TBL[(n & 63) as usize] as char
            } else {
                '='
            });
            i += 3;
        }
        out
    }

    #[test]
    fn decodes_unity_addressables_catalog_keys_buckets_and_entries() {
        let mut kd = Vec::new();
        kd.extend_from_slice(&1u32.to_le_bytes()); // count=1
        kd.push(0); // tag ASCII
        kd.extend_from_slice(&8u32.to_le_bytes());
        kd.extend_from_slice(b"level_01");

        let mut bd = Vec::new();
        bd.extend_from_slice(&1u32.to_le_bytes()); // 1 bucket
        bd.extend_from_slice(&4u32.to_le_bytes()); // key_off = 4
        bd.extend_from_slice(&1u32.to_le_bytes()); // 1 entry idx
        bd.extend_from_slice(&0u32.to_le_bytes()); // entry 0

        let mut ed = Vec::new();
        ed.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
        for v in [0i32, 0, -1, 0, -1, 0, 0] {
            ed.extend_from_slice(&v.to_le_bytes());
        }

        let cat = serde_json::json!({
            "m_LocatorId": "DemoCatalog",
            "m_InternalIdPrefixes": ["assets/aa/"],
            "m_InternalIds": ["#0#levels.bundle"],
            "m_ProviderIds": ["AssetBundleProvider"],
            "m_resourceTypes": [{"m_ClassName": "UnityEngine.TextAsset"}],
            "m_KeyDataString": b64_encode(&kd),
            "m_BucketDataString": b64_encode(&bd),
            "m_EntryDataString": b64_encode(&ed),
        });
        let rep = parse_addressables_catalog_bytes(&serde_json::to_vec(&cat).unwrap(), 16).unwrap();
        assert_eq!(rep.internal_ids_count, 1);
        assert_eq!(rep.keys_decoded, 1);
        assert_eq!(rep.entries_decoded, 1);
        assert_eq!(rep.entries[0].key, "level_01");
        assert_eq!(rep.entries[0].internal_id, "assets/aa/levels.bundle");
    }
}

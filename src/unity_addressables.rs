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
const CATALOG_BIN_MAGIC: u32 = 0x0DE3_8942;
const BIN_UNICODE_BIT: u32 = 0x8000_0000;
const BIN_DYNAMIC_BIT: u32 = 0x4000_0000;
const BIN_OFFSET_MASK: u32 = 0x3FFF_FFFF;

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

fn read_bin_basic_str(bytes: &[u8], id: u32) -> String {
    if id == u32::MAX {
        return String::new();
    }
    let real = (id & BIN_OFFSET_MASK) as usize;
    if real < 4 || real > bytes.len() {
        return String::new();
    }
    let Some(slen) = r_u32(bytes, real - 4).map(|v| v as usize) else {
        return String::new();
    };
    let Some(end) = real.checked_add(slen) else {
        return String::new();
    };
    let Some(raw) = bytes.get(real..end) else {
        return String::new();
    };
    if (id & BIN_UNICODE_BIT) != 0 {
        decode_utf16le(raw)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

fn read_bin_str(bytes: &[u8], id: u32, sep: char) -> String {
    if id == u32::MAX {
        return String::new();
    }
    if (id & BIN_DYNAMIC_BIT) == 0 {
        return read_bin_basic_str(bytes, id);
    }
    let mut parts: Vec<String> = Vec::new();
    let mut visited: Vec<usize> = Vec::new();
    let mut cur = (id & BIN_OFFSET_MASK) as usize;
    for _ in 0..64 {
        if cur == BIN_OFFSET_MASK as usize || visited.contains(&cur) {
            break;
        }
        visited.push(cur);
        let (Some(part_id), Some(next_id)) = (r_u32(bytes, cur), r_u32(bytes, cur + 4)) else {
            break;
        };
        parts.push(read_bin_basic_str(bytes, part_id));
        if next_id == u32::MAX {
            break;
        }
        cur = (next_id & BIN_OFFSET_MASK) as usize;
    }
    parts.reverse();
    let mut out = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(sep);
        }
        out.push_str(part);
    }
    out
}

fn read_bin_serialized_type_class(bytes: &[u8], off: u32) -> String {
    if off == u32::MAX {
        return String::new();
    }
    let Some(cls_off) = (off as usize).checked_add(4).and_then(|p| r_u32(bytes, p)) else {
        return String::new();
    };
    read_bin_str(bytes, cls_off, '.')
}

/// Parse Unity Addressables 2.x binary `catalog.bin` (`BinaryStorageBuffer`, magic `0x0DE38942`).
pub fn parse_addressables_catalog_bin_bytes(
    bytes: &[u8],
    max_entries: usize,
) -> Result<AddressablesCatalogReport> {
    ensure!(
        bytes.len() <= MAX_CATALOG_BYTES,
        "catalog.bin exceeds {MAX_CATALOG_BYTES} B limit"
    );
    ensure!(bytes.len() >= 32, "catalog.bin header truncated");
    let magic = r_u32(bytes, 0).context("catalog.bin magic")?;
    ensure!(
        magic == CATALOG_BIN_MAGIC,
        "unexpected catalog.bin magic 0x{magic:08x}"
    );
    let version = r_u32(bytes, 4).context("catalog.bin version")?;
    ensure!(
        (1..=4).contains(&version),
        "unsupported catalog.bin version {version}"
    );
    let keys_off = r_u32(bytes, 8).context("catalog.bin keys_offset")? as usize;
    let id_off = r_u32(bytes, 12).context("catalog.bin id_offset")?;
    let _instance_prov_off = r_u32(bytes, 16);
    let _scene_prov_off = r_u32(bytes, 20);
    let _init_objs_off = r_u32(bytes, 24);
    let _build_hash_off = r_u32(bytes, 28);

    let locator_id = {
        let s = read_bin_str(bytes, id_off, '/');
        if s.is_empty() {
            "AddressablesMainContentCatalog".to_owned()
        } else {
            s
        }
    };

    ensure!(
        keys_off >= 4 && keys_off <= bytes.len(),
        "catalog.bin keys_offset out of bounds"
    );
    let keys_blen = r_u32(bytes, keys_off - 4).context("catalog.bin keys byte len")? as usize;
    let pair_count = (keys_blen / 8).min(MAX_CATALOG_ENTRIES);

    let cap = if max_entries == 0 {
        128
    } else {
        max_entries.min(2_000)
    };
    let mut keys_decoded = 0usize;
    let mut entries_decoded = 0usize;
    let mut internal_ids_set = BTreeSet::new();
    let mut bundles_set = BTreeSet::new();
    let mut entries = Vec::new();

    for i in 0..pair_count {
        let Some(pair_off) = keys_off.checked_add(i.saturating_mul(8)) else {
            break;
        };
        let (Some(k_off), Some(e_off)) = (r_u32(bytes, pair_off), r_u32(bytes, pair_off + 4))
        else {
            break;
        };

        let key_str = if let (Some(type_off), Some(obj_off)) = (
            r_u32(bytes, k_off as usize),
            r_u32(bytes, (k_off as usize).saturating_add(4)),
        ) {
            let kcls = read_bin_serialized_type_class(bytes, type_off);
            match kcls.as_str() {
                "System.String" => {
                    if let (Some(str_id), Some(sep_u32)) = (
                        r_u32(bytes, obj_off as usize),
                        r_u32(bytes, (obj_off as usize).saturating_add(4)),
                    ) {
                        let sep = char::from_u32(sep_u32)
                            .filter(|c| *c != '\0')
                            .unwrap_or('/');
                        read_bin_str(bytes, str_id, sep)
                    } else {
                        String::new()
                    }
                }
                "System.Int32" => r_i32(bytes, obj_off as usize)
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                "System.UInt32" => r_u32(bytes, obj_off as usize)
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                "System.Int64" => bytes
                    .get(obj_off as usize..(obj_off as usize).saturating_add(8))
                    .and_then(|s| s.try_into().ok())
                    .map(|a: [u8; 8]| i64::from_le_bytes(a).to_string())
                    .unwrap_or_default(),
                "" => String::new(),
                other => format!("<{other}>"),
            }
        } else {
            String::new()
        };
        if !key_str.is_empty() {
            keys_decoded += 1;
        }

        let e_pos = e_off as usize;
        if e_pos < 4 || e_pos > bytes.len() {
            continue;
        }
        let Some(elen) = r_u32(bytes, e_pos - 4).map(|v| v as usize) else {
            continue;
        };
        let ecnt = (elen / 4).min(1024);
        for j in 0..ecnt {
            let Some(ep_slot) = e_pos.checked_add(j.saturating_mul(4)) else {
                break;
            };
            let Some(ep) = r_u32(bytes, ep_slot).map(|v| v as usize) else {
                break;
            };
            if ep.saturating_add(28) > bytes.len() {
                continue;
            }
            let pkey_off = r_u32(bytes, ep).unwrap_or(u32::MAX);
            let iid_off = r_u32(bytes, ep + 4).unwrap_or(u32::MAX);
            let prov_off = r_u32(bytes, ep + 8).unwrap_or(u32::MAX);
            let _deps_off = r_u32(bytes, ep + 12);
            let _dep_hash = r_u32(bytes, ep + 16);
            let _data_off = r_u32(bytes, ep + 20);
            let rtype_off = r_u32(bytes, ep + 24).unwrap_or(u32::MAX);

            let internal_id = read_bin_str(bytes, iid_off, '/');
            if internal_id.is_empty() {
                continue;
            }
            let pkey = read_bin_str(bytes, pkey_off, '/');
            let provider = read_bin_str(bytes, prov_off, '.');
            let resource_type = read_bin_serialized_type_class(bytes, rtype_off);
            let entry_key = if !key_str.is_empty() {
                key_str.clone()
            } else if !pkey.is_empty() {
                pkey
            } else {
                internal_id.clone()
            };

            if internal_id.to_ascii_lowercase().ends_with(".bundle") {
                bundles_set.insert(internal_id.clone());
            }
            internal_ids_set.insert(internal_id.clone());
            entries_decoded += 1;
            if entries.len() < cap {
                entries.push(AddressableEntry {
                    key: entry_key,
                    internal_id,
                    provider,
                    resource_type,
                });
            }
        }
    }

    Ok(AddressablesCatalogReport {
        status: "complete",
        locator_id,
        internal_ids_count: internal_ids_set.len(),
        keys_decoded,
        entries_decoded,
        bundles: bundles_set.into_iter().take(256).collect(),
        entries,
    })
}

/// Parse Unity Addressables `catalog.json` or binary `catalog.bin` bytes and reconstruct
/// key -> bundle/entry mappings.
pub fn parse_addressables_catalog_bytes(
    bytes: &[u8],
    max_entries: usize,
) -> Result<AddressablesCatalogReport> {
    if bytes.len() >= 32 && r_u32(bytes, 0) == Some(CATALOG_BIN_MAGIC) {
        return parse_addressables_catalog_bin_bytes(bytes, max_entries);
    }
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

/// Inspect `catalog.json` or binary `catalog.bin` directly, inside a directory, `.apk`, or split `.xapk`/`.apks`.
pub fn inspect_addressables_path(
    path: &Path,
    max_entries: usize,
) -> Result<AddressablesCatalogReport> {
    if path.is_dir() {
        let p = [
            "assets/aa/catalog.json",
            "assets/aa/catalog.bin",
            "catalog.json",
            "catalog.bin",
        ]
        .into_iter()
        .map(|rel| path.join(rel))
        .find(|cand| cand.is_file())
        .context("assets/aa/catalog.json or assets/aa/catalog.bin not found in directory")?;
        return parse_addressables_catalog_bytes(&fs::read(p)?, max_entries);
    }
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
        let hit = vc
            .find_by_suffix("aa/catalog.json")
            .into_iter()
            .next()
            .or_else(|| vc.find_by_suffix("aa/catalog.bin").into_iter().next())
            .context(
                "assets/aa/catalog.json or assets/aa/catalog.bin not found in split container",
            )?;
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
        let mut buf = Vec::new();
        let found = if let Ok(mut entry) = z.by_name("assets/aa/catalog.json") {
            std::io::Read::read_to_end(&mut entry, &mut buf)?;
            true
        } else if let Ok(mut entry) = z.by_name("assets/aa/catalog.bin") {
            std::io::Read::read_to_end(&mut entry, &mut buf)?;
            true
        } else {
            false
        };
        ensure!(
            found,
            "assets/aa/catalog.json or assets/aa/catalog.bin not found in archive"
        );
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

    #[test]
    fn decodes_unity_addressables_catalog_bin_dynamic_strings_and_entries() {
        let mut buf = vec![0u8; 32]; // header placeholder
        let push_str = |b: &mut Vec<u8>, s: &str| -> u32 {
            b.extend_from_slice(&(s.len() as u32).to_le_bytes());
            let off = b.len() as u32;
            b.extend_from_slice(s.as_bytes());
            off
        };
        let push_dyn = |b: &mut Vec<u8>, part: u32, next: u32| -> u32 {
            let off = b.len() as u32;
            b.extend_from_slice(&part.to_le_bytes());
            b.extend_from_slice(&next.to_le_bytes());
            off
        };
        let push_type = |b: &mut Vec<u8>, asm_off: u32, cls_off: u32| -> u32 {
            let off = b.len() as u32;
            b.extend_from_slice(&asm_off.to_le_bytes());
            b.extend_from_slice(&cls_off.to_le_bytes());
            off
        };

        let loc_id = push_str(&mut buf, "AddressablesMainContentCatalog");
        let asm_mscorlib = push_str(&mut buf, "mscorlib");
        let cls_string = push_str(&mut buf, "System.String");
        let str_type_off = push_type(&mut buf, asm_mscorlib, cls_string);

        let asm_rm = push_str(&mut buf, "Unity.ResourceManager");
        let cls_res = push_str(&mut buf, "IAssetBundleResource");
        let res_type_off = push_type(&mut buf, asm_rm, cls_res);

        // Dynamic key: "lvl" + "_" + "01" (list stored leaf -> parent)
        let k_pfx = push_str(&mut buf, "lvl");
        let k_leaf = push_str(&mut buf, "01");
        let k_node0 = push_dyn(&mut buf, k_pfx, u32::MAX);
        let k_node1 = push_dyn(&mut buf, k_leaf, k_node0);
        let k_obj_off = buf.len() as u32;
        buf.extend_from_slice(&(k_node1 | BIN_DYNAMIC_BIT).to_le_bytes());
        buf.extend_from_slice(&(u32::from(b'_')).to_le_bytes());
        let k_enc_off = buf.len() as u32;
        buf.extend_from_slice(&str_type_off.to_le_bytes());
        buf.extend_from_slice(&k_obj_off.to_le_bytes());

        // Dynamic internalId: "{RuntimePath}/Android" + "/" + "ships.bundle"
        let id_pfx = push_str(&mut buf, "{RuntimePath}/Android");
        let id_leaf = push_str(&mut buf, "ships.bundle");
        let id_node0 = push_dyn(&mut buf, id_pfx, u32::MAX);
        let id_node1 = push_dyn(&mut buf, id_leaf, id_node0);
        let pkey_off = push_str(&mut buf, "ships.bundle");
        let prov_off = push_str(&mut buf, "AssetBundleProvider");

        // ResourceLocationEntry (7 * u32)
        let entry_off = buf.len() as u32;
        for v in [
            pkey_off,
            id_node1 | BIN_DYNAMIC_BIT,
            prov_off,
            u32::MAX,
            0,
            u32::MAX,
            res_type_off,
        ] {
            buf.extend_from_slice(&v.to_le_bytes());
        }

        // Entry offset array (u32 byte_len prefix + 1 * u32 entry_off)
        buf.extend_from_slice(&4u32.to_le_bytes());
        let entries_arr_off = buf.len() as u32;
        buf.extend_from_slice(&entry_off.to_le_bytes());

        // Keys table (u32 byte_len prefix + 1 pair)
        buf.extend_from_slice(&8u32.to_le_bytes());
        let keys_off = buf.len() as u32;
        buf.extend_from_slice(&k_enc_off.to_le_bytes());
        buf.extend_from_slice(&entries_arr_off.to_le_bytes());

        // Header
        for (i, v) in [
            CATALOG_BIN_MAGIC,
            2,
            keys_off,
            loc_id,
            u32::MAX,
            u32::MAX,
            u32::MAX,
            u32::MAX,
        ]
        .into_iter()
        .enumerate()
        {
            buf[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }

        let rep = parse_addressables_catalog_bytes(&buf, 16).unwrap();
        assert_eq!(rep.status, "complete");
        assert_eq!(rep.locator_id, "AddressablesMainContentCatalog");
        assert_eq!(rep.internal_ids_count, 1);
        assert_eq!(rep.keys_decoded, 1);
        assert_eq!(rep.entries_decoded, 1);
        assert_eq!(rep.bundles, vec!["{RuntimePath}/Android/ships.bundle"]);
        assert_eq!(rep.entries[0].key, "lvl_01");
        assert_eq!(
            rep.entries[0].internal_id,
            "{RuntimePath}/Android/ships.bundle"
        );
        assert_eq!(rep.entries[0].provider, "AssetBundleProvider");
        assert_eq!(rep.entries[0].resource_type, "IAssetBundleResource");
    }
}

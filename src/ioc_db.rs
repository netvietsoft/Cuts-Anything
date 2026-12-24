//! Offline Threat Intelligence IOC Database (`cuts ioc-db-build`).
//!
//! Compiles Infoblox (`infobloxopen/threat-intelligence`, **CC BY 4.0**) or custom
//! CSV/JSON indicator feeds into a sorted binary `.cuts-ioc` pack for `O(log N)`
//! zero-network binary search without SQLite or `unsafe` mmap.
//! Preserves mandatory CC BY 4.0 `attribution` in both the `.cuts-ioc` header and
//! every returned `OfflineIocMatch`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const IOC_DB_MAGIC: &[u8; 8] = b"CUTSIOC1";
pub const DEFAULT_ATTRIBUTION: &str =
    "Threat intelligence indicators sourced from infobloxopen/threat-intelligence (CC BY 4.0)";
pub const MAX_IOC_DB_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_INDICATORS: usize = 2_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocDbHeader {
    pub format_version: u32,
    pub source_name: String,
    pub license: String,
    pub attribution: String,
    pub built_at_unix: u64,
    pub indicator_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfflineIocMatch {
    pub indicator: String,
    pub kind: String,
    pub severity: String,
    pub source_feed: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign_tag: Option<String>,
    pub attribution: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredIocEntry {
    key: String,
    kind: String,
    severity: String,
    source_feed: String,
    campaign_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredIocDb {
    header: IocDbHeader,
    entries: Vec<StoredIocEntry>,
}

/// Normalize and refang an indicator (`hxxp://` -> `http://`, `[.]` -> `.`, lowercase).
pub fn normalize_indicator(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("hxxp://", "http://")
        .replace("hxxps://", "https://")
}

fn infer_indicator_kind(s: &str) -> &'static str {
    if s.starts_with("http://") || s.starts_with("https://") || s.starts_with("ftp://") {
        "url"
    } else if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        "sha256"
    } else if s.parse::<std::net::Ipv4Addr>().is_ok() || s.parse::<std::net::Ipv6Addr>().is_ok() {
        "ipv4"
    } else {
        "domain"
    }
}

fn parse_indicator_file(path: &Path, feed_name: &str, out: &mut Vec<StoredIocEntry>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "json" {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
            let items = val
                .as_array()
                .cloned()
                .or_else(|| val.get("indicators").and_then(|x| x.as_array()).cloned())
                .unwrap_or_default();
            for item in items {
                if out.len() >= MAX_INDICATORS {
                    break;
                }
                let raw_key = item
                    .get("indicator")
                    .or_else(|| item.get("value"))
                    .and_then(|v| v.as_str())
                    .or_else(|| item.as_str());
                let Some(rk) = raw_key else { continue };
                let key = normalize_indicator(rk);
                if key.is_empty() {
                    continue;
                }
                let kind = item
                    .get("type")
                    .or_else(|| item.get("kind"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
                    .unwrap_or_else(|| infer_indicator_kind(&key).to_owned());
                let severity = item
                    .get("severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("suspicious")
                    .to_owned();
                let campaign_tag = item
                    .get("campaign")
                    .or_else(|| item.get("threat"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                out.push(StoredIocEntry {
                    key,
                    kind,
                    severity,
                    source_feed: feed_name.to_owned(),
                    campaign_tag,
                });
            }
        }
        return;
    }
    // CSV / TSV / line-delimited indicator list.
    for (line_no, line) in text.lines().enumerate() {
        if out.len() >= MAX_INDICATORS {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .split(',')
            .map(|c| c.trim().trim_matches('"'))
            .collect();
        if line_no == 0 && cols[0].eq_ignore_ascii_case("indicator") {
            continue;
        }
        let key = normalize_indicator(cols[0]);
        if key.is_empty() || key.len() > 512 {
            continue;
        }
        let kind = cols
            .get(1)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| infer_indicator_kind(&key).to_owned());
        let severity = cols
            .get(2)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "malicious".to_owned());
        let campaign_tag = cols
            .get(3)
            .filter(|s| !s.is_empty())
            .map(|s| (*s).to_owned());
        out.push(StoredIocEntry {
            key,
            kind,
            severity,
            source_feed: feed_name.to_owned(),
            campaign_tag,
        });
    }
}

/// Build a sorted offline `.cuts-ioc` database from a directory or single CSV/JSON file.
pub fn build_ioc_db(
    input_path: &Path,
    output_path: &Path,
    attribution_override: Option<&str>,
) -> Result<IocDbHeader> {
    let mut entries = Vec::new();
    if input_path.is_dir() {
        let mut stack = vec![input_path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for ent in fs::read_dir(&dir)? {
                let p = ent?.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    let feed = p
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "feed".to_owned());
                    parse_indicator_file(&p, &feed, &mut entries);
                }
            }
        }
    } else {
        let feed = input_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "feed".to_owned());
        parse_indicator_file(input_path, &feed, &mut entries);
    }

    entries.sort_by(|a, b| a.key.cmp(&b.key));
    entries.dedup_by(|a, b| a.key == b.key && a.kind == b.kind);

    let built_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let header = IocDbHeader {
        format_version: 1,
        source_name: "infobloxopen/threat-intelligence".to_owned(),
        license: "CC BY 4.0".to_owned(),
        attribution: attribution_override
            .unwrap_or(DEFAULT_ATTRIBUTION)
            .to_owned(),
        built_at_unix,
        indicator_count: entries.len() as u64,
    };
    let db = StoredIocDb {
        header: header.clone(),
        entries,
    };
    let mut raw = Vec::from(*IOC_DB_MAGIC);
    let payload = serde_json::to_vec(&db)?;
    raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    raw.extend_from_slice(&payload);
    if let Some(par) = output_path.parent()
        && !par.as_os_str().is_empty()
    {
        fs::create_dir_all(par)?;
    }
    fs::write(output_path, raw)?;
    Ok(header)
}

/// Load a `.cuts-ioc` pack and perform `O(log N)` binary search across candidate indicators.
pub fn lookup_iocs_offline(db_path: &Path, candidates: &[String]) -> Result<Vec<OfflineIocMatch>> {
    let raw = fs::read(db_path)?;
    ensure!(raw.len() <= MAX_IOC_DB_BYTES, "IOC DB exceeds size limit");
    ensure!(
        raw.len() >= 12 && &raw[..8] == IOC_DB_MAGIC,
        "invalid .cuts-ioc header"
    );
    let plen = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    ensure!(12 + plen <= raw.len(), "truncated .cuts-ioc payload");
    let db: StoredIocDb = serde_json::from_slice(&raw[12..12 + plen])?;

    let mut matches = Vec::new();
    for cand in candidates {
        let norm = normalize_indicator(cand);
        if let Ok(idx) = db.entries.binary_search_by(|e| e.key.cmp(&norm)) {
            let e = &db.entries[idx];
            matches.push(OfflineIocMatch {
                indicator: e.key.clone(),
                kind: e.kind.clone(),
                severity: e.severity.clone(),
                source_feed: e.source_feed.clone(),
                campaign_tag: e.campaign_tag.clone(),
                attribution: db.header.attribution.clone(),
            });
        }
    }
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_queries_sorted_ioc_db_with_cc_by_attribution() {
        let root = crate::store::trust::tests::scratch("ioc-db");
        let mat = crate::store::Materialization::new(&root).unwrap();
        let csv_p = mat.directory().join("infoblox_sample.csv");
        let db_p = mat.directory().join("infoblox.cuts-ioc");
        fs::write(
            &csv_p,
            "indicator,type,severity,campaign\nc2[.]example[.]test,domain,malicious,SimCamp\n192.0.2.42,ipv4,suspicious,\n",
        )
        .unwrap();
        let hdr = build_ioc_db(&csv_p, &db_p, None).unwrap();
        assert_eq!(hdr.license, "CC BY 4.0");
        assert_eq!(hdr.indicator_count, 2);

        let hits = lookup_iocs_offline(
            &db_p,
            &[
                "C2.EXAMPLE.TEST".to_owned(),
                "192.0.2.42".to_owned(),
                "clean.example.invalid".to_owned(),
            ],
        )
        .unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits[0].attribution.contains("CC BY 4.0"));
        assert_eq!(hits[0].campaign_tag.as_deref(), Some("SimCamp"));
    }
}

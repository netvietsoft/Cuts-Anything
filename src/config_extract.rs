//! Automated Config Extractor (`cuts config-extract`).
//!
//! Recovers structured C2/runtime configurations statically from binary buffers
//! using pure-Rust heuristics (no dynamic host execution, no hardcoded family keys):
//! - Embedded JSON / key=value / INI configuration blocks
//! - High-signal Base64 + XOR(1-byte) + RC4-keyed candidate blobs
//! - Structured C2 URLs, RFC 5737/IPv4/IPv6 endpoints, ports, mutexes, user-agents,
//!   and campaign/version tags.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::malware_triage;
use crate::quarantine_zip::load_input_bytes_maybe_zip;
use crate::string_decode;

pub const MAX_CONFIG_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedConfigBlob {
    pub method: &'static str,
    pub offset: usize,
    pub key_hint: Option<String>,
    pub raw_preview: String,
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigExtractReport {
    pub status: &'static str,
    pub sample_name: String,
    pub c2_urls: Vec<String>,
    pub c2_hosts: Vec<String>,
    pub mutexes: Vec<String>,
    pub user_agents: Vec<String>,
    pub blobs: Vec<ExtractedConfigBlob>,
    pub message: Option<String>,
}

fn parse_kv_pairs(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let sep = t.find('=').or_else(|| t.find(':'));
        let Some(idx) = sep else {
            continue;
        };
        let key = t[..idx].trim().trim_matches('"').trim_matches('\'');
        let val = t[idx + 1..]
            .trim()
            .trim_end_matches(',')
            .trim_matches('"')
            .trim_matches('\'');
        if (2..=48).contains(&key.len())
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            && !val.is_empty()
            && val.len() <= 256
        {
            let lower = key.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "c2" | "host"
                    | "hosts"
                    | "url"
                    | "endpoint"
                    | "port"
                    | "mutex"
                    | "campaign"
                    | "tag"
                    | "version"
                    | "user_agent"
                    | "user-agent"
                    | "ua"
                    | "sleep"
                    | "interval"
                    | "jitter"
                    | "key"
                    | "rc4_key"
                    | "aes_key"
                    | "beacon"
            ) {
                map.insert(lower, val.to_owned());
            }
        }
    }
    map
}

fn rc4_apply(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return Vec::new();
    }
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut k) = (0u8, 0u8);
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = i.wrapping_add(1);
        k = k.wrapping_add(s[i as usize]);
        s.swap(i as usize, k as usize);
        let rnd = s[s[i as usize].wrapping_add(s[k as usize]) as usize];
        out.push(b ^ rnd);
    }
    out
}

fn extract_json_candidates(bytes: &[u8]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 32 {
        if bytes[i] == b'{' {
            let max_end = (i + 4096).min(bytes.len());
            let mut depth = 0i32;
            let mut in_str = false;
            let mut esc = false;
            for (rel, &b) in bytes[i..max_end].iter().enumerate() {
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                    continue;
                }
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            if rel >= 10
                                && let Ok(s) = std::str::from_utf8(&bytes[i..=i + rel])
                                && s.contains(':')
                            {
                                out.push((i, s.to_owned()));
                            }
                            i += rel;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    out
}

pub fn extract_config_bytes(
    sample_name: &str,
    bytes: &[u8],
    rc4_key_hint: Option<&[u8]>,
) -> Result<ConfigExtractReport> {
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "sample exceeds config-extract limit"
    );

    let mut c2_urls = BTreeSet::new();
    let mut c2_hosts = BTreeSet::new();
    let mut mutexes = BTreeSet::new();
    let mut user_agents = BTreeSet::new();
    let mut blobs = Vec::new();

    // 1. Reuse triage IOC extraction on raw bytes.
    if let Ok(triage) = malware_triage::triage_bytes(bytes, sample_name, None) {
        c2_urls.extend(triage.iocs.urls);
        c2_hosts.extend(triage.iocs.domains);
        c2_hosts.extend(triage.iocs.ipv4);
        mutexes.extend(triage.iocs.mutexes);
    }

    // 2. Scan embedded JSON objects and INI/kv lines.
    for (off, raw_json) in extract_json_candidates(bytes) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_json)
            && let Some(obj) = val.as_object()
        {
            let mut fields = BTreeMap::new();
            for (k, v) in obj {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "c2" | "host"
                        | "hosts"
                        | "url"
                        | "urls"
                        | "port"
                        | "mutex"
                        | "campaign"
                        | "version"
                        | "user_agent"
                        | "sleep"
                        | "interval"
                        | "beacon"
                ) {
                    let vs = match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    if kl.contains("url") {
                        c2_urls.insert(vs.clone());
                    } else if kl.contains("host") || kl == "c2" {
                        c2_hosts.insert(vs.clone());
                    } else if kl == "mutex" {
                        mutexes.insert(vs.clone());
                    } else if kl == "user_agent" {
                        user_agents.insert(vs.clone());
                    }
                    fields.insert(kl, vs);
                }
            }
            if !fields.is_empty() {
                blobs.push(ExtractedConfigBlob {
                    method: "embedded_json",
                    offset: off,
                    key_hint: None,
                    raw_preview: raw_json.chars().take(320).collect(),
                    fields,
                });
            }
        }
    }

    let raw_text = String::from_utf8_lossy(bytes);
    let kv = parse_kv_pairs(&raw_text);
    if !kv.is_empty() {
        if let Some(u) = kv.get("url").or_else(|| kv.get("endpoint")) {
            c2_urls.insert(u.clone());
        }
        if let Some(h) = kv.get("host").or_else(|| kv.get("c2")) {
            c2_hosts.insert(h.clone());
        }
        if let Some(m) = kv.get("mutex") {
            mutexes.insert(m.clone());
        }
        if let Some(ua) = kv
            .get("user_agent")
            .or_else(|| kv.get("user-agent"))
            .or_else(|| kv.get("ua"))
        {
            user_agents.insert(ua.clone());
        }
        blobs.push(ExtractedConfigBlob {
            method: "kv_plaintext",
            offset: 0,
            key_hint: None,
            raw_preview: kv
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ")
                .chars()
                .take(320)
                .collect(),
            fields: kv,
        });
    }

    // 3. Leverage string-decode (stack strings, XOR, Base64, UTF-16LE).
    if let Ok(dec) = string_decode::decode_strings_bytes(bytes, sample_name) {
        for s in dec.decoded {
            let fields = parse_kv_pairs(&s.value);
            let has_url = s.value.contains("http://") || s.value.contains("https://");
            if has_url {
                c2_urls.insert(s.value.clone());
            }
            if !fields.is_empty() || has_url {
                blobs.push(ExtractedConfigBlob {
                    method: "decoded_string",
                    offset: usize::try_from(s.offset).unwrap_or(0),
                    key_hint: (!s.key_info.is_empty()).then_some(s.key_info),
                    raw_preview: s.value.chars().take(320).collect(),
                    fields,
                });
            }
        }
    }

    // 4. Optional explicit RC4 key recovery pass over bounded sliding slices.
    if let Some(key) = rc4_key_hint
        && !key.is_empty()
        && bytes.len() <= 2 * 1024 * 1024
    {
        let full = rc4_apply(key, bytes);
        if let Ok(txt) = std::str::from_utf8(&full) {
            let fields = parse_kv_pairs(txt);
            if !fields.is_empty() || txt.contains("http://") || txt.contains("https://") {
                if let Some(u) = fields.get("url") {
                    c2_urls.insert(u.clone());
                }
                blobs.push(ExtractedConfigBlob {
                    method: "rc4_explicit_key",
                    offset: 0,
                    key_hint: Some(String::from_utf8_lossy(key).into_owned()),
                    raw_preview: txt.chars().take(320).collect(),
                    fields,
                });
            }
        }
    }

    Ok(ConfigExtractReport {
        status: if blobs.is_empty() && c2_urls.is_empty() && c2_hosts.is_empty() {
            "none_found"
        } else {
            "complete"
        },
        sample_name: sample_name.to_owned(),
        c2_urls: c2_urls.into_iter().collect(),
        c2_hosts: c2_hosts.into_iter().collect(),
        mutexes: mutexes.into_iter().collect(),
        user_agents: user_agents.into_iter().collect(),
        blobs,
        message: None,
    })
}

pub fn extract_config_path(
    path: &Path,
    zip_password: Option<&str>,
    rc4_key: Option<&[u8]>,
) -> Result<ConfigExtractReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, None)?;
    extract_config_bytes(&name, &bytes, rc4_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_embedded_json_and_rc4_config_safely() {
        let payload = br#"{"c2":"192.0.2.42","url":"http://192.0.2.42:8080/cfg","mutex":"Global\\CutsSim","sleep":30}"#;
        let mut blob = b"PADDING0000".to_vec();
        blob.extend_from_slice(payload);
        let rep = extract_config_bytes("sim_cfg.bin", &blob, None).unwrap();
        assert_eq!(rep.status, "complete");
        assert!(
            rep.c2_urls
                .iter()
                .any(|u| u.contains("192.0.2.42:8080/cfg"))
        );
        assert!(rep.mutexes.iter().any(|m| m == r"Global\CutsSim"));
        assert!(rep.blobs.iter().any(|b| b.method == "embedded_json"));

        let key = b"CUTSKEY";
        let secret = b"host=192.0.2.99\nurl=http://192.0.2.99/ok\nmutex=M1\n";
        let ct = rc4_apply(key, secret);
        let rep2 = extract_config_bytes("rc4_cfg.bin", &ct, Some(key)).unwrap();
        assert!(rep2.c2_urls.iter().any(|u| u.contains("192.0.2.99/ok")));
        assert!(rep2.blobs.iter().any(|b| b.method == "rc4_explicit_key"));
    }
}

//! OASIS **STIX 2.1 Bundle** Exporter (`--export-stix2 <PATH>`).
//!
//! - Uses deterministic, idempotent **UUIDv5** (SHA-1 under OASIS STIX namespace
//!   `00abedb4-aa42-466c-9c01-fed23315a943`) so OpenCTI never duplicates objects
//!   across repeated scans of the same sample.
//! - Formats RFC 3339 timestamps purely via `std::time::SystemTime` (**zero `chrono`**,
//!   complying with `deny.toml` `RUSTSEC-2026-0543` ban).
//! - Emits `file`, `malware`, `ipv4-addr`, `domain-name`, `url`, `indicator`
//!   (`stix` & `yara`), `attack-pattern` (`mitre-attack`), and `relationship`
//!   objects carrying mandatory Infoblox **CC BY 4.0** `attribution`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde_json::{Value, json};

use crate::quarantine_zip::sha1_digest;

/// Official OASIS STIX 2.1 UUIDv5 namespace (`00abedb4-aa42-466c-9c01-fed23315a943`).
pub const STIX_NAMESPACE_UUID: [u8; 16] = [
    0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c, 0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0x43,
];

/// Compute a deterministic RFC 4122 UUIDv5 string from `(object_type, canonical_key)`.
pub fn stix_uuidv5(object_type: &str, canonical_key: &str) -> String {
    let mut input = Vec::with_capacity(16 + object_type.len() + 1 + canonical_key.len());
    input.extend_from_slice(&STIX_NAMESPACE_UUID);
    input.extend_from_slice(object_type.as_bytes());
    input.push(b':');
    input.extend_from_slice(canonical_key.as_bytes());
    let mut digest = sha1_digest(&input);
    // Set version = 5 (0101) and RFC 4122 variant (10xx).
    digest[6] = (digest[6] & 0x0F) | 0x50;
    digest[8] = (digest[8] & 0x3F) | 0x80;
    format!(
        "{object_type}--{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0],
        digest[1],
        digest[2],
        digest[3],
        digest[4],
        digest[5],
        digest[6],
        digest[7],
        digest[8],
        digest[9],
        digest[10],
        digest[11],
        digest[12],
        digest[13],
        digest[14],
        digest[15],
    )
}

/// Convert Unix epoch seconds to RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.000Z`)
/// using Howard Hinnant's civil-from-days algorithm (pure `std`, **no `chrono`**).
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_rfc3339_utc(secs)
}

/// Inputs to assemble a complete OASIS STIX 2.1 Bundle.
#[derive(Debug, Clone, Default)]
pub struct StixExportInput {
    pub sample_name: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub imphash: Option<String>,
    pub tlsh: Option<String>,
    pub ipv4s: Vec<String>,
    pub domains: Vec<String>,
    pub urls: Vec<String>,
    pub yara_rules: Vec<(String, String)>, // (rule_name, rule_text)
    pub attack_techniques: Vec<(String, String)>, // (external_id e.g. T1055, name)
    pub offline_attributions: Vec<(String, String)>, // (indicator, attribution)
}

/// Build an OASIS STIX 2.1 Bundle JSON document.
pub fn build_stix2_bundle(input: &StixExportInput) -> Value {
    let ts = now_rfc3339();
    let mut objects = Vec::new();
    let bundle_id = stix_uuidv5("bundle", &input.sha256);

    let file_id = stix_uuidv5("file", &input.sha256);
    let mut file_obj = json!({
        "type": "file",
        "spec_version": "2.1",
        "id": file_id,
        "name": input.sample_name,
        "hashes": {
            "MD5": input.md5,
            "SHA-1": input.sha1,
            "SHA-256": input.sha256,
        }
    });
    if let Some(ref ih) = input.imphash {
        file_obj["x_cuts_imphash"] = json!(ih);
    }
    if let Some(ref tl) = input.tlsh {
        file_obj["x_cuts_tlsh"] = json!(tl);
    }
    objects.push(file_obj);

    let malware_id = stix_uuidv5("malware", &input.sha256);
    objects.push(json!({
        "type": "malware",
        "spec_version": "2.1",
        "id": malware_id,
        "created": ts,
        "modified": ts,
        "name": input.sample_name,
        "is_family": false,
        "labels": ["cuts-triage"]
    }));

    let add_rel = |objs: &mut Vec<Value>, src: &str, rtype: &str, dst: &str, desc: Option<&str>| {
        let rid = stix_uuidv5("relationship", &format!("{src}|{rtype}|{dst}"));
        let mut r = json!({
            "type": "relationship",
            "spec_version": "2.1",
            "id": rid,
            "created": ts,
            "modified": ts,
            "relationship_type": rtype,
            "source_ref": src,
            "target_ref": dst,
        });
        if let Some(d) = desc {
            r["description"] = json!(d);
        }
        objs.push(r);
    };

    let find_attr = |key: &str| -> Option<&str> {
        input
            .offline_attributions
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, a)| a.as_str())
    };

    for ip in &input.ipv4s {
        let oid = stix_uuidv5("ipv4-addr", ip);
        objects.push(json!({
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": oid,
            "value": ip
        }));
        let ind_id = stix_uuidv5("indicator", &format!("ipv4:{ip}"));
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": ts,
            "modified": ts,
            "name": format!("Observed IPv4 {ip}"),
            "pattern_type": "stix",
            "pattern": format!("[ipv4-addr:value = '{ip}']"),
            "valid_from": ts
        }));
        add_rel(
            &mut objects,
            &malware_id,
            "communicates-with",
            &oid,
            find_attr(ip),
        );
        add_rel(
            &mut objects,
            &ind_id,
            "indicates",
            &malware_id,
            find_attr(ip),
        );
    }

    for dom in &input.domains {
        let oid = stix_uuidv5("domain-name", dom);
        objects.push(json!({
            "type": "domain-name",
            "spec_version": "2.1",
            "id": oid,
            "value": dom
        }));
        let ind_id = stix_uuidv5("indicator", &format!("domain:{dom}"));
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": ts,
            "modified": ts,
            "name": format!("Observed Domain {dom}"),
            "pattern_type": "stix",
            "pattern": format!("[domain-name:value = '{dom}']"),
            "valid_from": ts
        }));
        add_rel(
            &mut objects,
            &malware_id,
            "communicates-with",
            &oid,
            find_attr(dom),
        );
        add_rel(
            &mut objects,
            &ind_id,
            "indicates",
            &malware_id,
            find_attr(dom),
        );
    }

    for url in &input.urls {
        let oid = stix_uuidv5("url", url);
        objects.push(json!({
            "type": "url",
            "spec_version": "2.1",
            "id": oid,
            "value": url
        }));
        let ind_id = stix_uuidv5("indicator", &format!("url:{url}"));
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": ts,
            "modified": ts,
            "name": format!("Observed URL {url}"),
            "pattern_type": "stix",
            "pattern": format!("[url:value = '{}']", url.replace('\'', "\\'")),
            "valid_from": ts
        }));
        add_rel(
            &mut objects,
            &ind_id,
            "indicates",
            &malware_id,
            find_attr(url),
        );
    }

    for (rname, rtext) in &input.yara_rules {
        let ind_id = stix_uuidv5("indicator", &format!("yara:{rname}"));
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": ts,
            "modified": ts,
            "name": rname,
            "pattern_type": "yara",
            "pattern": rtext,
            "valid_from": ts
        }));
        add_rel(&mut objects, &ind_id, "indicates", &malware_id, None);
    }

    for (tid, tname) in &input.attack_techniques {
        let ap_id = stix_uuidv5("attack-pattern", tid);
        objects.push(json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": ts,
            "modified": ts,
            "name": tname,
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": tid
            }]
        }));
        add_rel(&mut objects, &malware_id, "uses", &ap_id, None);
    }

    json!({
        "type": "bundle",
        "id": bundle_id,
        "objects": objects
    })
}

pub fn write_stix2_bundle(input: &StixExportInput, output_path: &Path) -> Result<Value> {
    let bundle = build_stix2_bundle(input);
    if let Some(par) = output_path.parent()
        && !par.as_os_str().is_empty()
    {
        fs::create_dir_all(par)?;
    }
    fs::write(output_path, serde_json::to_string_pretty(&bundle)?)?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stix2_bundle_uses_deterministic_uuidv5_and_pure_std_rfc3339() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_rfc3339_utc(1_700_000_000),
            "2023-11-14T22:13:20.000Z"
        );
        let id1 = stix_uuidv5("malware", "deadbeef");
        let id2 = stix_uuidv5("malware", "deadbeef");
        assert_eq!(id1, id2);
        assert!(id1.starts_with("malware--"));

        let b = build_stix2_bundle(&StixExportInput {
            sample_name: "sim.bin".to_owned(),
            md5: "00000000000000000000000000000000".to_owned(),
            sha1: "0000000000000000000000000000000000000000".to_owned(),
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            imphash: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
            tlsh: None,
            ipv4s: vec!["192.0.2.1".to_owned()],
            domains: vec!["c2.example.test".to_owned()],
            urls: vec!["http://192.0.2.1/beacon".to_owned()],
            yara_rules: vec![(
                "SimPacker".to_owned(),
                "rule SimPacker { condition: true }".to_owned(),
            )],
            attack_techniques: vec![("T1055".to_owned(), "Process Injection".to_owned())],
            offline_attributions: vec![(
                "c2.example.test".to_owned(),
                "Infoblox CC BY 4.0".to_owned(),
            )],
        });
        assert_eq!(b["type"], "bundle");
        let objs = b["objects"].as_array().unwrap();
        assert!(objs.len() >= 10);
    }
}

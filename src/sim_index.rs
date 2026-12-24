//! Binary & Function Similarity Index (`cuts sim-index` / `cuts sim-match`).
//!
//! Uses a clean-room 128-lane MinHash signature over byte/opcode 4-grams paired with
//! 16-band × 8-row LSH bucketing saved as a compact `.cuts-sim` JSON/binary index.
//! Allows fast offline duplicate/variant/library triage with zero network calls.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::sha256_hex;

pub const MINHASH_LANES: usize = 128;
pub const LSH_BANDS: usize = 16;
pub const LSH_ROWS: usize = 8; // 16 * 8 == 128
const SIM_INDEX_MAGIC: &str = "CUTS-SIM-1";
const MAX_SAMPLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SHINGLES: usize = 200_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimEntry {
    pub id: String,
    pub sha256: String,
    pub size: u64,
    pub signature: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimIndex {
    pub magic: String,
    pub lanes: usize,
    pub bands: usize,
    pub entries: Vec<SimEntry>,
    /// band_idx -> band_hash_hex -> list of entry indices
    pub lsh: Vec<BTreeMap<String, Vec<usize>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimMatch {
    pub id: String,
    pub sha256: String,
    pub size: u64,
    pub jaccard_estimate: f64,
    pub shared_bands: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimMatchReport {
    pub status: &'static str,
    pub query_id: String,
    pub query_sha256: String,
    pub indexed_count: usize,
    pub matches: Vec<SimMatch>,
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}

/// Compute a 128-lane MinHash signature over sliding 4-byte shingles.
pub fn compute_minhash(bytes: &[u8]) -> Vec<u64> {
    let mut sig = vec![u64::MAX; MINHASH_LANES];
    if bytes.is_empty() {
        return sig;
    }
    let seeds: Vec<u64> = (0..MINHASH_LANES)
        .map(|i| splitmix64(0xC075_0000_0000_0000u64 ^ (i as u64)))
        .collect();
    if bytes.len() < 4 {
        let base = fnv1a_64(bytes);
        for (slot, &seed) in sig.iter_mut().zip(&seeds) {
            *slot = splitmix64(base ^ seed);
        }
        return sig;
    }
    let step = (bytes.len() / MAX_SHINGLES).max(1);
    let mut idx = 0usize;
    let mut seen = 0usize;
    while idx + 4 <= bytes.len() && seen < MAX_SHINGLES {
        let base = fnv1a_64(&bytes[idx..idx + 4]);
        for (slot, &seed) in sig.iter_mut().zip(&seeds) {
            let h = splitmix64(base ^ seed);
            if h < *slot {
                *slot = h;
            }
        }
        idx += step;
        seen += 1;
    }
    sig
}

fn band_hash(sig: &[u64], band: usize) -> String {
    let start = band * LSH_ROWS;
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &lane in &sig[start..start + LSH_ROWS] {
        for b in lane.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
    }
    format!("{h:016x}")
}

impl SimIndex {
    pub fn new() -> Self {
        Self {
            magic: SIM_INDEX_MAGIC.to_owned(),
            lanes: MINHASH_LANES,
            bands: LSH_BANDS,
            entries: Vec::new(),
            lsh: (0..LSH_BANDS).map(|_| BTreeMap::new()).collect(),
        }
    }

    pub fn insert(&mut self, id: String, bytes: &[u8]) {
        let idx = self.entries.len();
        let signature = compute_minhash(bytes);
        let sha256 = sha256_hex(bytes);
        for b in 0..LSH_BANDS {
            let key = band_hash(&signature, b);
            self.lsh[b].entry(key).or_default().push(idx);
        }
        self.entries.push(SimEntry {
            id,
            sha256,
            size: bytes.len() as u64,
            signature,
        });
    }

    pub fn query(
        &self,
        query_id: &str,
        bytes: &[u8],
        min_score: f64,
        top_k: usize,
    ) -> SimMatchReport {
        let qsig = compute_minhash(bytes);
        let qsha = sha256_hex(bytes);
        let mut candidate_bands: BTreeMap<usize, usize> = BTreeMap::new();
        for b in 0..LSH_BANDS {
            let key = band_hash(&qsig, b);
            if let Some(list) = self.lsh.get(b).and_then(|m| m.get(&key)) {
                for &ei in list {
                    *candidate_bands.entry(ei).or_insert(0) += 1;
                }
            }
        }
        // Fallback linear check for small indexes (< 1024 entries) so near-threshold pairs appear too.
        let mut eval_ids: BTreeSet<usize> = candidate_bands.keys().copied().collect();
        if self.entries.len() < 1024 {
            eval_ids.extend(0..self.entries.len());
        }
        let mut matches = Vec::new();
        for ei in eval_ids {
            let Some(e) = self.entries.get(ei) else {
                continue;
            };
            let equal_lanes = qsig
                .iter()
                .zip(&e.signature)
                .filter(|(a, b)| a == b)
                .count();
            let jaccard = (equal_lanes as f64) / (MINHASH_LANES as f64);
            if jaccard >= min_score {
                matches.push(SimMatch {
                    id: e.id.clone(),
                    sha256: e.sha256.clone(),
                    size: e.size,
                    jaccard_estimate: (jaccard * 10_000.0).round() / 10_000.0,
                    shared_bands: candidate_bands.get(&ei).copied().unwrap_or(0),
                });
            }
        }
        matches.sort_by(|a, b| {
            b.jaccard_estimate
                .partial_cmp(&a.jaccard_estimate)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        matches.truncate(top_k.max(1));
        SimMatchReport {
            status: "complete",
            query_id: query_id.to_owned(),
            query_sha256: qsha,
            indexed_count: self.entries.len(),
            matches,
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_vec(self).context("serialize .cuts-sim index")?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, json).with_context(|| format!("write {}", path.display()))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let idx: Self = serde_json::from_slice(&raw).context("parse .cuts-sim index")?;
        ensure!(idx.magic == SIM_INDEX_MAGIC, "invalid .cuts-sim magic");
        ensure!(
            idx.lanes == MINHASH_LANES && idx.bands == LSH_BANDS,
            "incompatible .cuts-sim parameters"
        );
        Ok(idx)
    }
}

impl Default for SimIndex {
    fn default() -> Self {
        Self::new()
    }
}

pub fn build_index_from_dir(dir: &Path, out_path: &Path) -> Result<usize> {
    let mut index = SimIndex::new();
    let entries = fs::read_dir(dir).with_context(|| format!("read_dir {}", dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let meta = match p.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() == 0 || meta.len() > MAX_SAMPLE_BYTES as u64 {
            continue;
        }
        if let Ok(bytes) = fs::read(&p) {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "sample".to_owned());
            index.insert(name, &bytes);
        }
    }
    let count = index.entries.len();
    index.save(out_path)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minhash_lsh_distinguishes_similar_variant_from_unrelated_blob() {
        let base =
            b"function verify(x) { return (x * 1337) ^ 0x5A5A5A5A; } // CUTS_SIM_CORE_BLOCK_A";
        let mut variant = base.to_vec();
        variant.extend_from_slice(b" // tiny trailing edit");
        let unrelated =
            b"zzzzqqqqxxxxwwwwvvvvuuuuttttssssrrrrppppoooonnnnmmmmllllkkkkjjjjiiii1234567890";

        let mut idx = SimIndex::new();
        idx.insert("sample_a.bin".to_owned(), base);
        idx.insert("sample_b.bin".to_owned(), unrelated);
        let rep = idx.query("sample_a_var.bin", &variant, 0.2, 5);
        assert_eq!(
            rep.matches.first().map(|m| m.id.as_str()),
            Some("sample_a.bin")
        );
        assert!(rep.matches[0].jaccard_estimate > 0.6);
        assert!(rep.matches[0].shared_bands >= 1);
    }
}

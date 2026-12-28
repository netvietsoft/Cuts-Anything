//! Inspection and output validation for Playrix `PLXE` envelopes.
//!
//! Two variants occur in the local Homescapes corpus. Flags `0x00040004`
//! wrap an ordinary Zstd frame and decode without a key. The `0x00050005`
//! manifest variant still has an unverified encryption algorithm/key. Keeping
//! these paths separate prevents compressed assets from being mislabeled as
//! encrypted and prevents random bytes from being exported as a manifest.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const PLXE_HEADER_LEN: usize = 12;
pub const ZSTD_FLAGS: u32 = 0x0004_0004;
pub const OBSERVED_FLAGS: u32 = 0x0005_0005;
const ZSTD_MAGIC: &[u8; 4] = b"\x28\xb5\x2f\xfd";
const MAX_INPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_PLAINTEXT_BYTES: usize = 256 * 1024 * 1024;
const ENTROPY_SAMPLE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PlxeHeader {
    /// The 32-bit value at offsets 4..8. `0x00040004` wraps Zstd; the
    /// `0x00050005` manifest variant remains encrypted/unresolved.
    pub flags: u32,
    /// The size at offsets 8..12. It matches the decompressed size in all
    /// eleven local `0x00040004` samples. The meaning for other flags is not
    /// independently established.
    pub declared_plaintext_size: u32,
}

impl PlxeHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() >= PLXE_HEADER_LEN, "truncated PLXE header");
        ensure!(&bytes[..4] == b"PLXE", "input is not PLXE");
        let flags = u32::from_le_bytes(bytes[4..8].try_into()?);
        let declared_plaintext_size = u32::from_le_bytes(bytes[8..12].try_into()?);
        Ok(Self {
            flags,
            declared_plaintext_size,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PlxeInspection {
    /// `zstd` for validated `0x00040004`, `encrypted` for `0x00050005`,
    /// or an unsupported status for other/malformed variants.
    pub status: &'static str,
    pub header: PlxeHeader,
    pub ciphertext_size: usize,
    pub ciphertext_sha256: String,
    /// Shannon entropy over at most the first 64 KiB of ciphertext.
    pub sample_entropy_bits_per_byte: f64,
    pub entropy_sample_size: usize,
    pub reason: &'static str,
}

/// Inspect an envelope without interpreting ciphertext as a compression
/// stream or plaintext. No output files are created.
pub fn inspect_plxe_bytes(bytes: &[u8]) -> Result<PlxeInspection> {
    ensure!(
        bytes.len() <= MAX_INPUT_BYTES,
        "PLXE input exceeds 128 MiB cap"
    );
    let header = PlxeHeader::parse(bytes)?;
    let payload = &bytes[PLXE_HEADER_LEN..];
    ensure!(!payload.is_empty(), "PLXE has no ciphertext payload");
    let sample = &payload[..payload.len().min(ENTROPY_SAMPLE_BYTES)];
    let entropy = shannon_entropy(sample);
    let (status, reason) = match header.flags {
        ZSTD_FLAGS if payload.starts_with(ZSTD_MAGIC) => (
            "zstd",
            "PLXE 0x00040004 payload is a Zstd frame; use decode_plxe_bytes",
        ),
        ZSTD_FLAGS => (
            "unsupported_variant",
            "PLXE 0x00040004 payload lacks Zstd frame magic",
        ),
        OBSERVED_FLAGS => (
            "encrypted",
            "PLXE 0x00050005 manifest payload has no verified decoder/key derivation",
        ),
        _ => ("unsupported_version", "unrecognized PLXE flags"),
    };
    Ok(PlxeInspection {
        status,
        header,
        ciphertext_size: payload.len(),
        ciphertext_sha256: format!("{:x}", Sha256::digest(payload)),
        sample_entropy_bits_per_byte: entropy,
        entropy_sample_size: sample.len(),
        reason,
    })
}

pub fn inspect_plxe_path(path: &Path) -> Result<PlxeInspection> {
    let len = fs::metadata(path)
        .with_context(|| format!("cannot stat PLXE input {}", path.display()))?
        .len();
    ensure!(
        len <= MAX_INPUT_BYTES as u64,
        "PLXE input exceeds 128 MiB cap"
    );
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    inspect_plxe_bytes(&bytes)
}

/// Decode the independently verified `0x00040004` Zstd variant. Other flags,
/// especially encrypted `0x00050005`, are rejected without writing output.
pub fn decode_plxe_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        bytes.len() <= MAX_INPUT_BYTES,
        "PLXE input exceeds 128 MiB cap"
    );
    let header = PlxeHeader::parse(bytes)?;
    ensure!(
        header.flags == ZSTD_FLAGS,
        "unsupported PLXE decode flags 0x{:08x}",
        header.flags
    );
    ensure!(
        header.declared_plaintext_size as usize <= MAX_PLAINTEXT_BYTES,
        "PLXE decoded size exceeds 256 MiB cap"
    );
    let payload = &bytes[PLXE_HEADER_LEN..];
    ensure!(
        payload.starts_with(ZSTD_MAGIC),
        "PLXE 0x00040004 payload is not a Zstd frame"
    );
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(payload)
        .map_err(|e| anyhow::anyhow!("PLXE Zstd init failed: {e}"))?;
    let mut output = Vec::with_capacity((header.declared_plaintext_size as usize).min(1 << 20));
    decoder
        .by_ref()
        .take(header.declared_plaintext_size as u64 + 1)
        .read_to_end(&mut output)
        .context("PLXE Zstd decode failed")?;
    ensure!(
        output.len() == header.declared_plaintext_size as usize,
        "PLXE decoded size mismatch: expected {}, got {}",
        header.declared_plaintext_size,
        output.len()
    );
    Ok(output)
}

/// Decode a Zstd PLXE file to `output_path` only after the size check passes.
/// The original file is never modified. The encrypted variant returns an
/// error and creates no output.
pub fn decode_plxe_path(input_path: &Path, output_path: &Path) -> Result<PlxeInspection> {
    let bytes =
        fs::read(input_path).with_context(|| format!("cannot read {}", input_path.display()))?;
    let report = inspect_plxe_bytes(&bytes)?;
    let plaintext = decode_plxe_bytes(&bytes)?;
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)
        .with_context(|| {
            format!(
                "cannot create {} (output must not already exist)",
                output_path.display()
            )
        })?;
    if let Err(error) = output.write_all(&plaintext) {
        drop(output);
        let _ = fs::remove_file(output_path);
        return Err(error).with_context(|| format!("cannot write {}", output_path.display()));
    }
    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestFormat {
    Xml,
    Json,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidatedPlaintext {
    pub format: &'static str,
    pub size: usize,
    pub sha256: String,
    /// XML root tag, or the JSON top-level type (`object`/`array`).
    pub root: String,
}

/// Validate a decoder candidate before writing it to disk. The format is
/// explicit because `PLXE` itself does not identify XML versus JSON.
/// This cannot prove that a decryption key is correct, but rejects size and
/// syntax mismatches that would otherwise appear as successful output.
pub fn validate_plaintext(
    header: PlxeHeader,
    plaintext: &[u8],
    format: ManifestFormat,
) -> Result<ValidatedPlaintext> {
    ensure!(
        matches!(header.flags, ZSTD_FLAGS | OBSERVED_FLAGS),
        "unsupported PLXE flags 0x{:08x}",
        header.flags
    );
    ensure!(
        plaintext.len() <= MAX_PLAINTEXT_BYTES,
        "PLXE plaintext exceeds 256 MiB cap"
    );
    ensure!(
        plaintext.len() == header.declared_plaintext_size as usize,
        "PLXE plaintext size mismatch: expected {}, got {}",
        header.declared_plaintext_size,
        plaintext.len()
    );
    let (name, root) = match format {
        ManifestFormat::Json => {
            let value: serde_json::Value =
                serde_json::from_slice(plaintext).context("PLXE candidate is not valid JSON")?;
            let root = match value {
                serde_json::Value::Object(_) => "object",
                serde_json::Value::Array(_) => "array",
                _ => bail!("PLXE JSON candidate must have an object or array root"),
            };
            ("json", root.to_owned())
        }
        ManifestFormat::Xml => ("xml", validate_xml_root(plaintext)?),
    };
    Ok(ValidatedPlaintext {
        format: name,
        size: plaintext.len(),
        sha256: format!("{:x}", Sha256::digest(plaintext)),
        root,
    })
}

fn validate_xml_root(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes).context("PLXE XML candidate is not UTF-8")?;
    let mut reader = Reader::from_reader(bytes);
    let mut depth = 0usize;
    let mut root = None;
    loop {
        match reader
            .read_event()
            .context("PLXE XML candidate is malformed")?
        {
            Event::Start(e) => {
                if depth == 0 {
                    ensure!(root.is_none(), "PLXE XML candidate has multiple roots");
                    root = Some(String::from_utf8_lossy(e.name().as_ref()).into_owned());
                }
                depth = depth.saturating_add(1);
            }
            Event::Empty(e) => {
                if depth == 0 {
                    ensure!(root.is_none(), "PLXE XML candidate has multiple roots");
                    root = Some(String::from_utf8_lossy(e.name().as_ref()).into_owned());
                }
            }
            Event::End(_) => {
                ensure!(depth != 0, "PLXE XML candidate has unmatched closing tag");
                depth -= 1;
            }
            Event::Text(e) if depth == 0 => {
                let text: &[u8] = e.as_ref();
                ensure!(
                    text.iter().all(u8::is_ascii_whitespace),
                    "PLXE XML candidate has text outside the root"
                );
            }
            Event::CData(_) if depth == 0 => {
                bail!("PLXE XML candidate has CDATA outside the root");
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(depth == 0, "PLXE XML candidate has unclosed tags");
    root.context("PLXE XML candidate has no root element")
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    let total = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(flags: u32, declared: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = b"PLXE".to_vec();
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&declared.to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn inspect_observed_and_unknown_variants() {
        let bytes = envelope(OBSERVED_FLAGS, 4863, b"ciphertext");
        let inspected = inspect_plxe_bytes(&bytes).unwrap();
        assert_eq!(inspected.status, "encrypted");
        assert_eq!(inspected.ciphertext_size, 10);
        assert_eq!(inspected.header.declared_plaintext_size, 4863);
        assert_eq!(inspected.entropy_sample_size, 10);
        assert_eq!(
            inspect_plxe_bytes(&envelope(0x1234, 20, b"x"))
                .unwrap()
                .status,
            "unsupported_version"
        );
        assert_eq!(
            inspect_plxe_bytes(&envelope(ZSTD_FLAGS, 10, ZSTD_MAGIC))
                .unwrap()
                .status,
            "zstd"
        );
    }

    #[test]
    fn reject_malformed_and_empty_envelopes() {
        assert!(inspect_plxe_bytes(b"PLXE").is_err());
        assert!(inspect_plxe_bytes(b"NOPE\x05\0\x05\0\x01\0\0\0x").is_err());
        assert!(inspect_plxe_bytes(&envelope(OBSERVED_FLAGS, 1, b"")).is_err());
    }

    #[test]
    fn decode_verified_zstd_variant_and_reject_encrypted_variant() {
        // Zstd level 1, single frame, plaintext `<CdsPack/>`.
        let frame = [
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x0a, 0x51, 0x00, 0x00, 0x3c, 0x43, 0x64, 0x73, 0x50,
            0x61, 0x63, 0x6b, 0x2f, 0x3e,
        ];
        let bytes = envelope(ZSTD_FLAGS, 10, &frame);
        assert_eq!(decode_plxe_bytes(&bytes).unwrap(), b"<CdsPack/>");
        let wrong_size = envelope(ZSTD_FLAGS, 9, &frame);
        assert!(decode_plxe_bytes(&wrong_size).is_err());
        let encrypted = envelope(OBSERVED_FLAGS, 10, &frame);
        assert!(decode_plxe_bytes(&encrypted).is_err());
        let corrupt = envelope(ZSTD_FLAGS, 10, b"not-zstd");
        assert!(decode_plxe_bytes(&corrupt).is_err());
    }

    #[test]
    fn validate_candidate_size_and_syntax() {
        let json = br#"{"packs":[]}"#;
        let header = PlxeHeader {
            flags: OBSERVED_FLAGS,
            declared_plaintext_size: json.len() as u32,
        };
        let report = validate_plaintext(header, json, ManifestFormat::Json).unwrap();
        assert_eq!(report.root, "object");
        assert!(validate_plaintext(header, b"[]", ManifestFormat::Json).is_err());
        assert!(validate_plaintext(header, b"not-json-123", ManifestFormat::Json).is_err());

        let xml = b"<CdsPack><Pack/></CdsPack>";
        let xml_header = PlxeHeader {
            flags: OBSERVED_FLAGS,
            declared_plaintext_size: xml.len() as u32,
        };
        assert_eq!(
            validate_plaintext(xml_header, xml, ManifestFormat::Xml)
                .unwrap()
                .root,
            "CdsPack"
        );
        let invalid = b"<CdsPack><Pack></CdsPack>";
        let invalid_header = PlxeHeader {
            flags: OBSERVED_FLAGS,
            declared_plaintext_size: invalid.len() as u32,
        };
        assert!(validate_plaintext(invalid_header, invalid, ManifestFormat::Xml).is_err());
        let multiple = b"<CdsPack/><Other/>";
        let multiple_header = PlxeHeader {
            flags: OBSERVED_FLAGS,
            declared_plaintext_size: multiple.len() as u32,
        };
        assert!(validate_plaintext(multiple_header, multiple, ManifestFormat::Xml).is_err());
    }
}

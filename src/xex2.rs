//! Xbox 360 `XEX2` big-endian PowerPC executable loader & optional-header inspector.
//!
//! Distilled clean-room from `mrtitanic777/CodeBreaker` (`Apache-2.0`).
//! Transparently reports `status: "encrypted"` for DRM-encrypted retail images
//! (zero key guessing or circumvention) and extracts the inner PowerPC PE image
//! for unencrypted / basic-compressed development images.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const XEX2_MAGIC: &[u8; 4] = b"XEX2";
const MAX_XEX2_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XexOptionalHeader {
    pub id: String,
    pub value_or_offset: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Xex2Report {
    pub status: &'static str,
    pub module_flags: u32,
    pub pe_data_offset: u32,
    pub security_info_offset: u32,
    pub entry_point: Option<String>,
    pub image_base: Option<String>,
    pub title_id: Option<String>,
    pub encryption_type: u16,
    pub compression_type: u16,
    pub optional_headers: Vec<XexOptionalHeader>,
    pub extracted_pe_bytes: Option<usize>,
}

fn r_be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_be16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

pub fn parse_xex2_bytes(bytes: &[u8], pe_out: Option<&Path>) -> Result<Xex2Report> {
    ensure!(bytes.len() <= MAX_XEX2_BYTES, "XEX2 exceeds 256 MiB cap");
    ensure!(
        bytes.len() >= 24 && &bytes[0..4] == XEX2_MAGIC,
        "not an XEX2 executable"
    );
    let module_flags = r_be32(bytes, 4).unwrap_or(0);
    let pe_data_offset = r_be32(bytes, 8).unwrap_or(0);
    let security_info_offset = r_be32(bytes, 16).unwrap_or(0);
    let header_count = r_be32(bytes, 20).unwrap_or(0) as usize;
    ensure!(header_count <= 4096, "XEX2 header_count out of bounds");

    let mut optional_headers = Vec::new();
    let mut entry_point = None;
    let mut image_base = None;
    let mut title_id = None;
    let mut encryption_type = 0u16;
    let mut compression_type = 0u16;

    for i in 0..header_count {
        let off = 24 + i * 8;
        let Some(id) = r_be32(bytes, off) else { break };
        let Some(val) = r_be32(bytes, off + 4) else {
            break;
        };
        optional_headers.push(XexOptionalHeader {
            id: format!("0x{id:08x}"),
            value_or_offset: format!("0x{val:08x}"),
        });
        match id {
            0x0001_0100 => entry_point = Some(format!("0x{val:08x}")),
            0x0001_0201 => image_base = Some(format!("0x{val:08x}")),
            0x0000_03FF => {
                let p = val as usize;
                if p + 8 <= bytes.len() {
                    encryption_type = r_be16(bytes, p + 4).unwrap_or(0);
                    compression_type = r_be16(bytes, p + 6).unwrap_or(0);
                }
            }
            0x0004_0406 => {
                let p = val as usize;
                if p + 16 <= bytes.len() {
                    let tid = r_be32(bytes, p + 12).unwrap_or(0);
                    title_id = Some(format!("0x{tid:08x}"));
                }
            }
            _ => {}
        }
    }

    let mut extracted_pe_bytes = None;
    let status = if encryption_type != 0 {
        "encrypted"
    } else if compression_type == 0
        && (pe_data_offset as usize) < bytes.len()
        && bytes.len() - pe_data_offset as usize >= 64
    {
        let pe = &bytes[pe_data_offset as usize..];
        if let Some(out) = pe_out {
            fs::write(out, pe)?;
        }
        extracted_pe_bytes = Some(pe.len());
        "complete"
    } else {
        "partial"
    };

    Ok(Xex2Report {
        status,
        module_flags,
        pe_data_offset,
        security_info_offset,
        entry_point,
        image_base,
        title_id,
        encryption_type,
        compression_type,
        optional_headers,
        extracted_pe_bytes,
    })
}

pub fn inspect_xex2_path(path: &Path, pe_out: Option<&Path>) -> Result<Xex2Report> {
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    parse_xex2_bytes(&raw, pe_out)
}

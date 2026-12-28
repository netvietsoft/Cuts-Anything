//! Pure Safe-Rust PE Authenticode Inspect, Verify & Developer Signing (`src/authenticode.rs`).
//!
//! Zero OpenSSL C, zero network calls (no CRL/OCSP), zero new external crates beyond
//! existing `Cargo.lock` dependencies (`p256`, `sha2`, `base64`, `pkcs8`).
//!
//! - Exact **Microsoft PE Authenticode Image Digest**: hashes the entire PE file
//!   excluding strictly 3 regions:
//!   1. `OptionalHeader.CheckSum` (4 bytes)
//!   2. `DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]` (8 bytes)
//!   3. Trailing `WIN_CERTIFICATE` table (`cert_off .. cert_off + cert_sz`)
//!   **PE Overlay bytes before `cert_off` remain hashed.**
//! - Pure-Rust ASN.1 DER encoder/decoder for `ContentInfo` (`SignedData`),
//!   `SpcIndirectDataContent`, X.509 v3 certificates (subject, issuer, serial, validity,
//!   SHA-256 thumbprint, CodeSigning EKU `1.3.6.1.5.5.7.3.3`, self-signed flag, SPKI),
//!   and `RFC 3161` timestamp detection.
//! - Verifies **ECDSA P-256** (`p256::ecdsa`) and **RSA PKCS#1 v1.5 SHA-256** (clean-room
//!   bounded safe-Rust `BigUint::mod_pow`) over `0x31`-retagged `SignedAttrs`.
//! - Signs **only** with explicit caller-supplied developer cert/key PEM (never forges
//!   third-party certificates). Includes `generate_ephemeral_dev_p256_cert_pem()` for
//!   hermetic unit/E2E testing without committing static private keys.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use hmac::{Hmac, Mac as _};
use p256::elliptic_curve::bigint::U256;
use p256::elliptic_curve::group::ff::PrimeField as _;
use p256::elliptic_curve::scalar::IsHigh as _;
use p256::elliptic_curve::{Field as _, Group as _};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use p256::{
    ProjectivePoint, PublicKey as P256PublicKey, Scalar as P256Scalar, Sec1Point,
    SecretKey as P256SecretKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn bytes_to_p256_field_be(raw: &[u8]) -> Option<p256::FieldBytes> {
    let trimmed = raw.strip_prefix(&[0]).unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    let mut buf = [0u8; 32];
    buf[32 - trimmed.len()..].copy_from_slice(trimmed);
    Some(buf.into())
}

fn p256_reduce_hash(msg: &[u8]) -> P256Scalar {
    let digest = Sha256::digest(msg);
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&digest);
    <P256Scalar as p256::elliptic_curve::ops::Reduce<U256>>::reduce(&U256::from_be_slice(&buf))
}

/// Pure safe-Rust deterministic ECDSA P-256 SHA-256 signer (DER `SEQUENCE { r, s }`),
/// using `p256` curve arithmetic directly (no `ecdsa` crate feature required in `Cargo.toml`).
fn p256_sign_der(sk: &P256SecretKey, msg: &[u8]) -> Result<Vec<u8>> {
    let z = p256_reduce_hash(msg);
    let d: P256Scalar = *sk.to_nonzero_scalar();
    let d_bytes = d.to_bytes();
    let z_bytes = z.to_bytes();

    for ctr in 0u32..64 {
        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&d_bytes)
            .context("HMAC-SHA256 init for deterministic nonce")?;
        mac.update(&z_bytes);
        mac.update(&ctr.to_be_bytes());
        let tag = mac.finalize().into_bytes();
        let mut k_buf = [0u8; 32];
        k_buf.copy_from_slice(&tag);
        let k = <P256Scalar as p256::elliptic_curve::ops::Reduce<U256>>::reduce(
            &U256::from_be_slice(&k_buf),
        );
        if bool::from(k.is_zero()) {
            continue;
        }
        let r_pt = (ProjectivePoint::GENERATOR * k).to_affine();
        let r_sec1 = Sec1Point::from(r_pt);
        let Some(x_bytes) = r_sec1.x() else {
            continue;
        };
        let mut x_buf = [0u8; 32];
        x_buf.copy_from_slice(x_bytes.as_slice());
        let r = <P256Scalar as p256::elliptic_curve::ops::Reduce<U256>>::reduce(
            &U256::from_be_slice(&x_buf),
        );
        if bool::from(r.is_zero()) {
            continue;
        }
        let k_inv_opt = k.invert();
        if bool::from(k_inv_opt.is_none()) {
            continue;
        }
        let k_inv = k_inv_opt.unwrap();
        let mut s = k_inv * (z + r * d);
        if bool::from(s.is_zero()) {
            continue;
        }
        if bool::from(s.is_high()) {
            s = -s;
        }
        return Ok(der_seq(&[
            der_int(r.to_bytes().as_slice()),
            der_int(s.to_bytes().as_slice()),
        ]));
    }
    bail!("failed to derive valid ECDSA P-256 nonce")
}

/// Pure safe-Rust ECDSA P-256 SHA-256 verifier (DER `SEQUENCE { r, s }`).
fn p256_verify_der(pk_sec1: &[u8], msg: &[u8], sig_der: &[u8]) -> bool {
    let Ok(pk) = P256PublicKey::from_sec1_bytes(pk_sec1) else {
        return false;
    };
    let Some(seq) = parse_der_node(sig_der, 0) else {
        return false;
    };
    if seq.tag != 0x30 {
        return false;
    }
    let kids = parse_der_children(seq.value);
    if kids.len() != 2 || kids[0].tag != 0x02 || kids[1].tag != 0x02 {
        return false;
    }
    let (Some(rb), Some(sb)) = (
        bytes_to_p256_field_be(kids[0].value),
        bytes_to_p256_field_be(kids[1].value),
    ) else {
        return false;
    };
    let (r_opt, s_opt) = (P256Scalar::from_repr(rb), P256Scalar::from_repr(sb));
    if bool::from(r_opt.is_none()) || bool::from(s_opt.is_none()) {
        return false;
    }
    let (r, s) = (r_opt.unwrap(), s_opt.unwrap());
    if bool::from(r.is_zero()) || bool::from(s.is_zero()) {
        return false;
    }
    let s_inv_opt = s.invert();
    if bool::from(s_inv_opt.is_none()) {
        return false;
    }
    let w = s_inv_opt.unwrap();
    let z = p256_reduce_hash(msg);
    let u1 = z * w;
    let u2 = r * w;
    let pt = ProjectivePoint::GENERATOR * u1 + ProjectivePoint::from(*pk.as_affine()) * u2;
    if bool::from(pt.is_identity()) {
        return false;
    }
    let aff_sec1 = Sec1Point::from(pt.to_affine());
    let Some(x_bytes) = aff_sec1.x() else {
        return false;
    };
    let mut x_buf = [0u8; 32];
    x_buf.copy_from_slice(x_bytes.as_slice());
    let v = <P256Scalar as p256::elliptic_curve::ops::Reduce<U256>>::reduce(&U256::from_be_slice(
        &x_buf,
    ));
    v == r
}

use crate::malware_triage::md5_digest;
use crate::patch::layout::pe_checksum;
use crate::quarantine_zip::{hex_lower, sha1_digest};

pub const MAX_AUTH_PE_BYTES: usize = 256 * 1024 * 1024;
const MAX_CERT_TABLE_BYTES: usize = 16 * 1024 * 1024;

// Standard DER OID byte encodings (value bytes only, without tag/length).
const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_SPC_INDIRECT_DATA: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const OID_SPC_PE_IMAGE_DATA: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
const OID_MD5: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05];
const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const OID_SIGNING_TIME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05];
const OID_RFC3161_TS: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E,
];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_SECP256R1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_MD5_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04];
const OID_SHA1_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDigestAlgo {
    Md5,
    Sha1,
    Sha256,
}

impl AuthDigestAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA256 || oid == OID_SHA256_WITH_RSA {
            Some(Self::Sha256)
        } else if oid == OID_SHA1 || oid == OID_SHA1_WITH_RSA {
            Some(Self::Sha1)
        } else if oid == OID_MD5 || oid == OID_MD5_WITH_RSA {
            Some(Self::Md5)
        } else {
            None
        }
    }

    fn digest_bytes(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => md5_digest(data).to_vec(),
            Self::Sha1 => sha1_digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
        }
    }
}
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_EKU_CODE_SIGNING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X509CertSummary {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub sha256_thumbprint: String,
    pub has_code_signing_eku: bool,
    pub is_self_signed: bool,
    pub spki_algorithm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticodeInspectReport {
    pub status: &'static str,
    pub present: bool,
    pub cert_table_offset: u64,
    pub cert_size: u64,
    pub revision: u16,
    pub cert_type: u16,
    pub spc_digest_algo: Option<String>,
    pub spc_digest_hex: Option<String>,
    pub has_rfc3161_timestamp: bool,
    pub certificates: Vec<X509CertSummary>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticodeVerifyReport {
    pub status: &'static str,
    pub present: bool,
    pub cert_table_offset: u64,
    pub digest_algorithm: String,
    pub computed_pe_digest: String,
    pub embedded_spc_digest: Option<String>,
    pub valid_pe_digest: bool,
    pub valid_message_digest_attr: bool,
    pub valid_signature: bool,
    pub trust_root: &'static str,
    pub overall_valid: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticodeSignReport {
    pub status: &'static str,
    pub cert_table_offset: u64,
    pub cert_size: u64,
    pub digest_algorithm: &'static str,
    pub pe_digest_hex: String,
    pub checksum: u32,
    pub signer_subject: String,
}

// ============================================================================
// Minimal Pure-Rust DER Encoder & Reader (zero unsafe, strictly bounded)
// ============================================================================

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(tag);
    der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_oid(val: &[u8]) -> Vec<u8> {
    der_tlv(0x06, val)
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    let trimmed = {
        let mut s = bytes;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    };
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_some_and(|&b| (b & 0x80) != 0) {
        body.push(0);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

#[derive(Debug, Clone, Copy)]
struct DerNode<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
    end: usize,
}

fn parse_der_node(data: &[u8], off: usize) -> Option<DerNode<'_>> {
    let &tag = data.get(off)?;
    let &l0 = data.get(off + 1)?;
    let (hdr_len, val_len) = if (l0 & 0x80) == 0 {
        (2usize, usize::from(l0))
    } else {
        let n = usize::from(l0 & 0x7F);
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = v
                .checked_shl(8)?
                .checked_add(usize::from(*data.get(off + 2 + i)?))?;
        }
        (2 + n, v)
    };
    let val_start = off.checked_add(hdr_len)?;
    let end = val_start.checked_add(val_len)?;
    if end > data.len() {
        return None;
    }
    Some(DerNode {
        tag,
        raw: &data[off..end],
        value: &data[val_start..end],
        end,
    })
}

fn parse_der_children(value: &[u8]) -> Vec<DerNode<'_>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < value.len() && out.len() < 128 {
        let Some(n) = parse_der_node(value, pos) else {
            break;
        };
        pos = n.end;
        out.push(n);
    }
    out
}

fn decode_pem_block(pem: &[u8]) -> Result<Vec<u8>> {
    let txt = std::str::from_utf8(pem).context("PEM is not UTF-8")?;
    let mut in_body = false;
    let mut b64 = String::new();
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") {
            in_body = true;
            continue;
        }
        if t.starts_with("-----END ") {
            break;
        }
        if in_body && !t.is_empty() {
            b64.push_str(t);
        }
    }
    ensure!(!b64.is_empty(), "PEM block contains no base64 body");
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .context("decoding PEM base64")
}

// ============================================================================
// Pure Safe-Rust Bounded BigUint for RSA PKCS#1 v1.5 Verification
// ============================================================================

fn bu_trim(a: &mut Vec<u8>) {
    while a.len() > 1 && a.last() == Some(&0) {
        a.pop();
    }
}

fn bu_from_be(be: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = be.iter().rev().copied().collect();
    if v.is_empty() {
        v.push(0);
    }
    bu_trim(&mut v);
    v
}

fn bu_to_be(le: &[u8], width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    for (i, &b) in le.iter().enumerate() {
        if i < width {
            out[width - 1 - i] = b;
        }
    }
    out
}

fn bu_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let la = a.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
    let lb = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
    if la != lb {
        return la.cmp(&lb);
    }
    for i in (0..la).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

fn bu_sub_in_place(a: &mut Vec<u8>, b: &[u8]) {
    let mut borrow = 0i16;
    for i in 0..a.len() {
        let av = i16::from(a[i]);
        let bv = i16::from(b.get(i).copied().unwrap_or(0));
        let mut d = av - bv - borrow;
        if d < 0 {
            d += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        a[i] = d as u8;
    }
    bu_trim(a);
}

fn bu_mod(mut a: Vec<u8>, m: &[u8]) -> Vec<u8> {
    if bu_cmp(&a, m) == std::cmp::Ordering::Less {
        return a;
    }
    let m_bits = {
        let top = m.iter().rposition(|&x| x != 0).unwrap_or(0);
        top * 8 + (8 - m[top].leading_zeros() as usize)
    };
    let a_bits = {
        let top = a.iter().rposition(|&x| x != 0).unwrap_or(0);
        top * 8 + (8 - a[top].leading_zeros() as usize)
    };
    if m_bits == 0 || a_bits < m_bits {
        return a;
    }
    let shift_max = a_bits - m_bits;
    for s in (0..=shift_max).rev() {
        let byte_sh = s / 8;
        let bit_sh = s % 8;
        let mut ms = vec![0u8; byte_sh];
        let mut carry = 0u16;
        for &mb in m {
            let v = (u16::from(mb) << bit_sh) | carry;
            ms.push(v as u8);
            carry = v >> 8;
        }
        if carry > 0 {
            ms.push(carry as u8);
        }
        bu_trim(&mut ms);
        if bu_cmp(&a, &ms) != std::cmp::Ordering::Less {
            bu_sub_in_place(&mut a, &ms);
        }
    }
    a
}

fn bu_mul_mod(a: &[u8], b: &[u8], m: &[u8]) -> Vec<u8> {
    let mut prod = vec![0u8; a.len() + b.len()];
    for (i, &ai) in a.iter().enumerate() {
        if ai == 0 {
            continue;
        }
        let mut carry = 0u16;
        for (j, &bj) in b.iter().enumerate() {
            let cur = u16::from(prod[i + j]) + u16::from(ai) * u16::from(bj) + carry;
            prod[i + j] = cur as u8;
            carry = cur >> 8;
        }
        if carry > 0 {
            prod[i + b.len()] = prod[i + b.len()].wrapping_add(carry as u8);
        }
    }
    bu_trim(&mut prod);
    bu_mod(prod, m)
}

fn bu_mod_pow(base: &[u8], exp_be: &[u8], modulus: &[u8]) -> Vec<u8> {
    let mut result = vec![1u8];
    let b = bu_mod(base.to_vec(), modulus);
    for &eb in exp_be {
        for bit in (0..8).rev() {
            result = bu_mul_mod(&result, &result, modulus);
            if ((eb >> bit) & 1) != 0 {
                result = bu_mul_mod(&result, &b, modulus);
            }
        }
    }
    result
}

fn verify_rsa_pkcs1_v15(
    n_be: &[u8],
    e_be: &[u8],
    sig: &[u8],
    msg: &[u8],
    algo: AuthDigestAlgo,
) -> bool {
    let k = n_be.len();
    if k < 64 || k > 1024 || sig.len() != k || e_be.is_empty() {
        return false;
    }
    let m = bu_from_be(n_be);
    let s = bu_from_be(sig);
    if bu_cmp(&s, &m) != std::cmp::Ordering::Less {
        return false;
    }
    let em = bu_to_be(&bu_mod_pow(&s, e_be, &m), k);
    // DigestInfo prefix (with and without optional ASN.1 NULL parameter) for SHA-256, SHA-1, and MD5.
    const DIGEST_INFO_SHA256: &[u8] = &[
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    const DIGEST_INFO_SHA256_NONULL: &[u8] = &[
        0x30, 0x2F, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x04, 0x20,
    ];
    const DIGEST_INFO_SHA1: &[u8] = &[
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
    ];
    const DIGEST_INFO_SHA1_NONULL: &[u8] = &[
        0x30, 0x1F, 0x30, 0x07, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x04, 0x14,
    ];
    const DIGEST_INFO_MD5: &[u8] = &[
        0x30, 0x20, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05, 0x05,
        0x00, 0x04, 0x10,
    ];
    const DIGEST_INFO_MD5_NONULL: &[u8] = &[
        0x30, 0x1E, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05, 0x04,
        0x10,
    ];
    let (prefixes, h): (&[&[u8]], Vec<u8>) = match algo {
        AuthDigestAlgo::Md5 => (
            &[DIGEST_INFO_MD5, DIGEST_INFO_MD5_NONULL],
            md5_digest(msg).to_vec(),
        ),
        AuthDigestAlgo::Sha1 => (
            &[DIGEST_INFO_SHA1, DIGEST_INFO_SHA1_NONULL],
            sha1_digest(msg).to_vec(),
        ),
        AuthDigestAlgo::Sha256 => (
            &[DIGEST_INFO_SHA256, DIGEST_INFO_SHA256_NONULL],
            Sha256::digest(msg).to_vec(),
        ),
    };
    if em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    prefixes.iter().any(|prefix| {
        let t_len = prefix.len() + h.len();
        if k < t_len + 11 {
            return false;
        }
        let sep = k - t_len - 1;
        em[2..sep].iter().all(|&b| b == 0xFF)
            && em[sep] == 0x00
            && &em[sep + 1..sep + 1 + prefix.len()] == *prefix
            && &em[sep + 1 + prefix.len()..] == h.as_slice()
    })
}

// ============================================================================
// PE Authenticode Digest Layout Helpers
// ============================================================================

struct PeDigestLayout {
    checksum_off: usize,
    sec_dd_off: usize,
    cert_off: usize,
    cert_sz: usize,
}

fn parse_pe_digest_layout(bytes: &[u8]) -> Result<PeDigestLayout> {
    ensure!(
        bytes.len() <= MAX_AUTH_PE_BYTES,
        "PE exceeds Authenticode size cap"
    );
    ensure!(
        bytes.len() >= 0x40 && &bytes[0..2] == b"MZ",
        "missing MZ header"
    );
    let e_lfanew = u32::from_le_bytes(bytes[0x3C..0x40].try_into()?) as usize;
    ensure!(
        e_lfanew + 24 <= bytes.len() && &bytes[e_lfanew..e_lfanew + 4] == b"PE\0\0",
        "invalid PE header"
    );
    let opt_sz = usize::from(u16::from_le_bytes(
        bytes[e_lfanew + 20..e_lfanew + 22].try_into()?,
    ));
    let opt_off = e_lfanew + 24;
    ensure!(
        opt_off + opt_sz <= bytes.len() && opt_sz >= 96,
        "truncated PE optional header"
    );
    let magic = u16::from_le_bytes(bytes[opt_off..opt_off + 2].try_into()?);
    let is_pe32_plus = match magic {
        0x10B => false,
        0x20B => true,
        other => bail!("unsupported PE magic {other:#x}"),
    };
    let checksum_off = opt_off + 64;
    let dd_off = opt_off + if is_pe32_plus { 112 } else { 96 };
    let sec_dd_off = dd_off + 4 * 8;
    ensure!(
        sec_dd_off + 8 <= bytes.len(),
        "missing Security DataDirectory"
    );
    let cert_off = u32::from_le_bytes(bytes[sec_dd_off..sec_dd_off + 4].try_into()?) as usize;
    let cert_sz = u32::from_le_bytes(bytes[sec_dd_off + 4..sec_dd_off + 8].try_into()?) as usize;
    Ok(PeDigestLayout {
        checksum_off,
        sec_dd_off,
        cert_off,
        cert_sz,
    })
}

/// Exact Microsoft PE Authenticode Digest (MD5, SHA-1, or SHA-256):
/// hashes the entire file **excluding** `CheckSum` (4B), `DataDirectory[4]` (8B),
/// and trailing `WIN_CERTIFICATE` (`cert_off..cert_off+cert_sz`), **including** PE Overlay.
pub fn compute_authenticode_digest_with_algo(
    bytes: &[u8],
    algo: AuthDigestAlgo,
) -> Result<Vec<u8>> {
    let lay = parse_pe_digest_layout(bytes)?;
    let hash_end = if lay.cert_off > 0 && lay.cert_off <= bytes.len() {
        lay.cert_off
    } else {
        bytes.len()
    };
    ensure!(
        lay.checksum_off + 4 <= lay.sec_dd_off && lay.sec_dd_off + 8 <= hash_end,
        "corrupt PE digest ranges"
    );
    let ranges = [
        &bytes[..lay.checksum_off],
        &bytes[lay.checksum_off + 4..lay.sec_dd_off],
        &bytes[lay.sec_dd_off + 8..hash_end],
    ];
    match algo {
        AuthDigestAlgo::Md5 | AuthDigestAlgo::Sha1 => {
            let mut buf = Vec::with_capacity(hash_end);
            for r in ranges {
                buf.extend_from_slice(r);
            }
            Ok(algo.digest_bytes(&buf))
        }
        AuthDigestAlgo::Sha256 => {
            let mut h = Sha256::new();
            for r in ranges {
                h.update(r);
            }
            Ok(h.finalize().to_vec())
        }
    }
}

pub fn compute_authenticode_digest(bytes: &[u8], sha1: bool) -> Result<Vec<u8>> {
    compute_authenticode_digest_with_algo(
        bytes,
        if sha1 {
            AuthDigestAlgo::Sha1
        } else {
            AuthDigestAlgo::Sha256
        },
    )
}

// ============================================================================
// X.509 & PKCS#7 Inspection / Verification
// ============================================================================

fn extract_cn(name_node: DerNode<'_>) -> String {
    let mut parts = Vec::new();
    for rdn in parse_der_children(name_node.value) {
        for atv in parse_der_children(rdn.value) {
            let kids = parse_der_children(atv.value);
            if kids.len() >= 2
                && kids[0].tag == 0x06
                && kids[0].value == OID_COMMON_NAME
                && let Ok(s) = std::str::from_utf8(kids[1].value)
            {
                parts.push(s.to_owned());
            }
        }
    }
    if parts.is_empty() {
        "unknown".to_owned()
    } else {
        parts.join(", ")
    }
}

fn parse_x509_summary(cert_der: &[u8]) -> Option<(X509CertSummary, DerNode<'_>)> {
    let root = parse_der_node(cert_der, 0)?;
    if root.tag != 0x30 {
        return None;
    }
    let kids = parse_der_children(root.value);
    if kids.len() < 3 {
        return None;
    }
    let tbs = kids[0];
    let tkids = parse_der_children(tbs.value);
    let idx_base = if tkids.first().is_some_and(|n| n.tag == 0xA0) {
        1
    } else {
        0
    };
    if tkids.len() < idx_base + 6 {
        return None;
    }
    let serial = hex_lower(tkids[idx_base].value);
    let issuer = extract_cn(tkids[idx_base + 2]);
    let validity_kids = parse_der_children(tkids[idx_base + 3].value);
    let not_before = validity_kids
        .first()
        .and_then(|n| std::str::from_utf8(n.value).ok())
        .unwrap_or("")
        .to_owned();
    let not_after = validity_kids
        .get(1)
        .and_then(|n| std::str::from_utf8(n.value).ok())
        .unwrap_or("")
        .to_owned();
    let subject = extract_cn(tkids[idx_base + 4]);
    let spki = tkids[idx_base + 5];
    let spki_kids = parse_der_children(spki.value);
    let spki_alg = spki_kids
        .first()
        .and_then(|a| parse_der_children(a.value).first().copied())
        .map(|o| {
            if o.value == OID_EC_PUBLIC_KEY {
                "ecdsa-p256"
            } else if o.value == OID_RSA_ENCRYPTION {
                "rsa"
            } else {
                "other"
            }
        })
        .unwrap_or("unknown")
        .to_owned();
    let has_code_signing_eku = tbs
        .value
        .windows(OID_EXT_KEY_USAGE.len())
        .any(|w| w == OID_EXT_KEY_USAGE)
        && tbs
            .value
            .windows(OID_EKU_CODE_SIGNING.len())
            .any(|w| w == OID_EKU_CODE_SIGNING);
    let thumb = hex_lower(&Sha256::digest(root.raw));
    let is_self_signed = subject == issuer;
    Some((
        X509CertSummary {
            subject,
            issuer,
            serial_hex: serial,
            not_before,
            not_after,
            sha256_thumbprint: thumb,
            has_code_signing_eku,
            is_self_signed,
            spki_algorithm: spki_alg,
        },
        spki,
    ))
}

pub(crate) fn parse_x509_cert_summary(cert_der: &[u8]) -> Option<X509CertSummary> {
    parse_x509_summary(cert_der).map(|(sum, _)| sum)
}

struct ParsedPkcs7<'a> {
    spc_algo: Option<&'static str>,
    spc_digest: Option<Vec<u8>>,
    signer_digest_algo: Option<AuthDigestAlgo>,
    certs_raw: Vec<&'a [u8]>,
    signed_attrs_raw: Option<&'a [u8]>,
    message_digest_attr: Option<Vec<u8>>,
    signature: Option<&'a [u8]>,
    has_ts: bool,
}

fn parse_pkcs7(cms: &[u8]) -> Option<ParsedPkcs7<'_>> {
    let ci = parse_der_node(cms, 0)?;
    if ci.tag != 0x30 {
        return None;
    }
    let ci_kids = parse_der_children(ci.value);
    if ci_kids.len() < 2 || ci_kids[0].value != OID_SIGNED_DATA || ci_kids[1].tag != 0xA0 {
        return None;
    }
    let sd = parse_der_node(ci_kids[1].value, 0)?;
    let sd_kids = parse_der_children(sd.value);
    if sd_kids.len() < 4 {
        return None;
    }
    let has_ts = cms
        .windows(OID_SIGNING_TIME.len())
        .any(|w| w == OID_SIGNING_TIME)
        || cms
            .windows(OID_RFC3161_TS.len())
            .any(|w| w == OID_RFC3161_TS);

    // Extract SpcIndirectDataContent digest.
    let mut spc_algo = None;
    let mut spc_digest = None;
    let eci = sd_kids[2];
    let eci_kids = parse_der_children(eci.value);
    if eci_kids.len() >= 2
        && eci_kids[0].value == OID_SPC_INDIRECT_DATA
        && eci_kids[1].tag == 0xA0
        && let Some(spc) = parse_der_node(eci_kids[1].value, 0)
    {
        let spc_kids = parse_der_children(spc.value);
        if let Some(mi) = spc_kids.get(1) {
            let mi_kids = parse_der_children(mi.value);
            if mi_kids.len() >= 2 {
                if let Some(alg_oid) = parse_der_children(mi_kids[0].value).first() {
                    spc_algo = AuthDigestAlgo::from_oid(alg_oid.value)
                        .map(AuthDigestAlgo::as_str)
                        .or(Some("other"));
                }
                if mi_kids[1].tag == 0x04 {
                    spc_digest = Some(mi_kids[1].value.to_vec());
                }
            }
        }
    }

    // Collect certificates ([0] IMPLICIT) and signerInfos (last SET).
    let mut certs_raw = Vec::new();
    for k in &sd_kids[3..] {
        if k.tag == 0xA0 {
            for c in parse_der_children(k.value) {
                if c.tag == 0x30 {
                    certs_raw.push(c.raw);
                }
            }
        }
    }
    let mut signed_attrs_raw = None;
    let mut message_digest_attr = None;
    let mut signature = None;
    let mut signer_digest_algo = None;
    if let Some(si_set) = sd_kids.last().filter(|n| n.tag == 0x31)
        && let Some(si) = parse_der_children(si_set.value).first()
    {
        let sk = parse_der_children(si.value);
        if let Some(digest_alg) = sk.get(2).filter(|n| n.tag == 0x30)
            && let Some(alg_oid) = parse_der_children(digest_alg.value).first()
        {
            signer_digest_algo = AuthDigestAlgo::from_oid(alg_oid.value);
        }
        for item in &sk {
            if item.tag == 0xA0 {
                signed_attrs_raw = Some(item.raw);
                for attr in parse_der_children(item.value) {
                    let ak = parse_der_children(attr.value);
                    if ak.len() >= 2
                        && ak[0].value == OID_MESSAGE_DIGEST
                        && ak[1].tag == 0x31
                        && let Some(ov) = parse_der_children(ak[1].value).first()
                        && ov.tag == 0x04
                    {
                        message_digest_attr = Some(ov.value.to_vec());
                    }
                }
            }
        }
        // SignerInfo signature OCTET STRING precedes optional `[1] IMPLICIT unsignedAttrs` (tag 0xA1).
        if let Some(sig_oct) = sk.iter().rfind(|n| n.tag == 0x04) {
            signature = Some(sig_oct.value);
        }
    }

    Some(ParsedPkcs7 {
        spc_algo,
        spc_digest,
        signer_digest_algo,
        certs_raw,
        signed_attrs_raw,
        message_digest_attr,
        signature,
        has_ts,
    })
}

fn verify_signature_with_spki(
    spki: DerNode<'_>,
    msg: &[u8],
    sig: &[u8],
    algo: AuthDigestAlgo,
) -> bool {
    let kids = parse_der_children(spki.value);
    if kids.len() < 2 || kids[1].tag != 0x03 || kids[1].value.is_empty() {
        return false;
    }
    let pub_bits = &kids[1].value[1..];
    let alg_oid = parse_der_children(kids[0].value).first().map(|n| n.value);
    if alg_oid == Some(OID_EC_PUBLIC_KEY) {
        p256_verify_der(pub_bits, msg, sig)
    } else if alg_oid == Some(OID_RSA_ENCRYPTION)
        || alg_oid == Some(OID_SHA256_WITH_RSA)
        || alg_oid == Some(OID_SHA1_WITH_RSA)
        || alg_oid == Some(OID_MD5_WITH_RSA)
    {
        let Some(rsa_seq) = parse_der_node(pub_bits, 0) else {
            return false;
        };
        let rk = parse_der_children(rsa_seq.value);
        if rk.len() < 2 {
            return false;
        }
        let n = rk[0].value.strip_prefix(&[0]).unwrap_or(rk[0].value);
        let e = rk[1].value.strip_prefix(&[0]).unwrap_or(rk[1].value);
        verify_rsa_pkcs1_v15(n, e, sig, msg, algo)
    } else {
        false
    }
}

pub fn authenticode_inspect(bytes: &[u8]) -> Result<AuthenticodeInspectReport> {
    let lay = parse_pe_digest_layout(bytes)?;
    if lay.cert_off == 0
        || lay.cert_sz < 8
        || lay.cert_sz > MAX_CERT_TABLE_BYTES
        || lay
            .cert_off
            .checked_add(lay.cert_sz)
            .is_none_or(|e| e > bytes.len())
    {
        return Ok(AuthenticodeInspectReport {
            status: "unsigned",
            present: false,
            cert_table_offset: 0,
            cert_size: 0,
            revision: 0,
            cert_type: 0,
            spc_digest_algo: None,
            spc_digest_hex: None,
            has_rfc3161_timestamp: false,
            certificates: Vec::new(),
            message: Some("PE contains no WIN_CERTIFICATE Authenticode table".to_owned()),
        });
    }
    let wincert = &bytes[lay.cert_off..lay.cert_off + lay.cert_sz];
    let revision = u16::from_le_bytes([wincert[4], wincert[5]]);
    let cert_type = u16::from_le_bytes([wincert[6], wincert[7]]);
    let cms = &wincert[8..];
    let Some(parsed) = parse_pkcs7(cms) else {
        return Ok(AuthenticodeInspectReport {
            status: "malformed",
            present: true,
            cert_table_offset: lay.cert_off as u64,
            cert_size: lay.cert_sz as u64,
            revision,
            cert_type,
            spc_digest_algo: None,
            spc_digest_hex: None,
            has_rfc3161_timestamp: false,
            certificates: Vec::new(),
            message: Some("Unable to decode PKCS#7 SignedData payload".to_owned()),
        });
    };
    let mut certificates = Vec::new();
    for raw in parsed.certs_raw {
        if let Some((sum, _)) = parse_x509_summary(raw) {
            certificates.push(sum);
        }
    }
    Ok(AuthenticodeInspectReport {
        status: "complete",
        present: true,
        cert_table_offset: lay.cert_off as u64,
        cert_size: lay.cert_sz as u64,
        revision,
        cert_type,
        spc_digest_algo: parsed.spc_algo.map(str::to_owned),
        spc_digest_hex: parsed.spc_digest.as_deref().map(hex_lower),
        has_rfc3161_timestamp: parsed.has_ts,
        certificates,
        message: None,
    })
}

pub fn authenticode_verify(
    bytes: &[u8],
    trust_pem: Option<&[u8]>,
) -> Result<AuthenticodeVerifyReport> {
    let lay = parse_pe_digest_layout(bytes)?;
    if lay.cert_off == 0
        || lay.cert_sz < 8
        || lay
            .cert_off
            .checked_add(lay.cert_sz)
            .is_none_or(|e| e > bytes.len())
    {
        let computed = hex_lower(&compute_authenticode_digest(bytes, false)?);
        return Ok(AuthenticodeVerifyReport {
            status: "unsigned",
            present: false,
            cert_table_offset: 0,
            digest_algorithm: "sha256".to_owned(),
            computed_pe_digest: computed,
            embedded_spc_digest: None,
            valid_pe_digest: false,
            valid_message_digest_attr: false,
            valid_signature: false,
            trust_root: "unverified_no_os_store",
            overall_valid: false,
            message: Some("PE is unsigned".to_owned()),
        });
    }
    let cms = &bytes[lay.cert_off + 8..lay.cert_off + lay.cert_sz];
    let Some(parsed) = parse_pkcs7(cms) else {
        let computed = hex_lower(&compute_authenticode_digest(bytes, false)?);
        return Ok(AuthenticodeVerifyReport {
            status: "invalid",
            present: true,
            cert_table_offset: lay.cert_off as u64,
            digest_algorithm: "sha256".to_owned(),
            computed_pe_digest: computed,
            embedded_spc_digest: None,
            valid_pe_digest: false,
            valid_message_digest_attr: false,
            valid_signature: false,
            trust_root: "unverified_no_os_store",
            overall_valid: false,
            message: Some("Invalid PKCS#7 SignedData structure".to_owned()),
        });
    };
    let spc_algo_enum = match parsed.spc_algo {
        Some("md5") => AuthDigestAlgo::Md5,
        Some("sha1") => AuthDigestAlgo::Sha1,
        Some("sha256") => AuthDigestAlgo::Sha256,
        _ => match parsed.spc_digest.as_deref().map(<[u8]>::len) {
            Some(16) => AuthDigestAlgo::Md5,
            Some(20) => AuthDigestAlgo::Sha1,
            _ => AuthDigestAlgo::Sha256,
        },
    };
    let signer_algo = parsed.signer_digest_algo.unwrap_or(spc_algo_enum);
    let computed = compute_authenticode_digest_with_algo(bytes, spc_algo_enum)?;
    let valid_pe_digest = parsed.spc_digest.as_deref() == Some(computed.as_slice());

    // Recompute messageDigest over SpcIndirectDataContent value (inner bytes of ContentInfo[1][0]).
    let mut valid_md_attr = false;
    let mut valid_sig = false;
    if let Some(ci) = parse_der_node(cms, 0)
        && let Some(ci_ctx) = parse_der_children(ci.value).get(1)
        && let Some(sd) = parse_der_node(ci_ctx.value, 0)
        && let Some(eci) = parse_der_children(sd.value).get(2)
        && let Some(spc_ctx) = parse_der_children(eci.value).get(1)
        && let Some(spc) = parse_der_node(spc_ctx.value, 0)
    {
        let eci_hash = signer_algo.digest_bytes(spc.value);
        valid_md_attr = parsed.message_digest_attr.as_deref() == Some(eci_hash.as_slice());
    }

    if let (Some(attrs), Some(sig)) = (parsed.signed_attrs_raw, parsed.signature) {
        // RFC 5652 §5.4: re-tag IMPLICIT [0] (0xA0) as SET OF (0x31) before verifying.
        let mut retagged = attrs.to_vec();
        retagged[0] = 0x31;
        valid_sig = parsed.certs_raw.iter().any(|cert_raw| {
            parse_x509_summary(cert_raw).is_some_and(|(_, spki)| {
                verify_signature_with_spki(spki, &retagged, sig, signer_algo)
            })
        });
    }

    let trust_root = if let Some(tp) = trust_pem {
        let trust_der = decode_pem_block(tp)?;
        let trust_fp = Sha256::digest(&trust_der);
        let matched = parsed
            .certs_raw
            .iter()
            .any(|c| Sha256::digest(c).as_slice() == trust_fp.as_slice());
        if matched {
            "custom_pem_verified"
        } else {
            "custom_pem_mismatch"
        }
    } else {
        "unverified_no_os_store"
    };

    let overall_valid =
        valid_pe_digest && valid_md_attr && valid_sig && trust_root != "custom_pem_mismatch";
    Ok(AuthenticodeVerifyReport {
        status: if overall_valid { "valid" } else { "invalid" },
        present: true,
        cert_table_offset: lay.cert_off as u64,
        digest_algorithm: spc_algo_enum.as_str().to_owned(),
        computed_pe_digest: hex_lower(&computed),
        embedded_spc_digest: parsed.spc_digest.as_deref().map(hex_lower),
        valid_pe_digest,
        valid_message_digest_attr: valid_md_attr,
        valid_signature: valid_sig,
        trust_root,
        overall_valid,
        message: if trust_root == "unverified_no_os_store" && overall_valid {
            Some(
                "Cryptographic digest and signature valid; OS trust store not queried offline"
                    .to_owned(),
            )
        } else {
            None
        },
    })
}

/// Sign a PE executable using an explicit caller-supplied developer ECDSA P-256 certificate
/// and PKCS#8 private key PEM (no third-party forgery, zero OpenSSL, zero network).
pub fn authenticode_sign(
    pe_bytes: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<u8>, AuthenticodeSignReport)> {
    let cert_der = decode_pem_block(cert_pem)?;
    let (cert_sum, cert_spki) =
        parse_x509_summary(&cert_der).context("parse signer X.509 certificate")?;
    let key_str = std::str::from_utf8(key_pem).context("private key PEM must be UTF-8")?;
    let signing_key = P256SecretKey::from_pkcs8_pem(key_str)
        .context("expected developer ECDSA P-256 PKCS#8 private key PEM")?;

    // Verify private key matches certificate SPKI.
    let vk_sec1 = Sec1Point::from(signing_key.public_key());
    let spki_kids = parse_der_children(cert_spki.value);
    ensure!(
        spki_kids.len() >= 2 && spki_kids[1].value.get(1..) == Some(vk_sec1.as_bytes()),
        "private key does not match certificate public key"
    );

    // Strip any existing trailing WIN_CERTIFICATE table before signing.
    let mut out = pe_bytes.to_vec();
    let mut lay = parse_pe_digest_layout(&out)?;
    if lay.cert_off > 0 && lay.cert_sz > 0 && lay.cert_off + lay.cert_sz == out.len() {
        out.truncate(lay.cert_off);
        out[lay.sec_dd_off..lay.sec_dd_off + 8].copy_from_slice(&[0u8; 8]);
        lay.cert_off = 0;
        lay.cert_sz = 0;
    }

    // Pad PE to 8-byte boundary BEFORE computing the Authenticode digest so the
    // alignment bytes before `cert_table_offset` are covered per Microsoft spec.
    let pad = (8 - (out.len() % 8)) % 8;
    out.resize(out.len() + pad, 0);

    let pe_digest = compute_authenticode_digest(&out, false)?;
    let alg_sha256 = der_seq(&[der_oid(OID_SHA256), der_tlv(0x05, &[])]);
    let spc_pe_data = der_seq(&[
        der_oid(OID_SPC_PE_IMAGE_DATA),
        der_seq(&[
            der_tlv(0x03, &[0x00]),
            der_tlv(0xA0, &der_tlv(0xA2, &der_tlv(0x80, &[]))),
        ]),
    ]);
    let digest_info = der_seq(&[alg_sha256.clone(), der_tlv(0x04, &pe_digest)]);
    let spc_indirect = der_seq(&[spc_pe_data, digest_info]);
    let spc_inner_bytes = parse_der_node(&spc_indirect, 0)
        .context("reparse SpcIndirectDataContent")?
        .value
        .to_vec();
    let md_hash = Sha256::digest(&spc_inner_bytes);

    let attr_ct = der_seq(&[
        der_oid(OID_CONTENT_TYPE),
        der_set(&[der_oid(OID_SPC_INDIRECT_DATA)]),
    ]);
    let attr_md = der_seq(&[
        der_oid(OID_MESSAGE_DIGEST),
        der_set(&[der_tlv(0x04, &md_hash)]),
    ]);
    let signed_attrs_set = der_set(&[attr_ct.clone(), attr_md.clone()]);
    let sig_der = p256_sign_der(&signing_key, &signed_attrs_set)?;

    let signed_attrs_implicit = der_tlv(0xA0, &signed_attrs_set[1..]);
    let mut signed_attrs_raw_fix = signed_attrs_set.clone();
    signed_attrs_raw_fix[0] = 0xA0;
    let _ = signed_attrs_implicit;

    let cert_node = parse_der_node(&cert_der, 0).context("parse cert node")?;
    let tbs_kids = parse_der_children(parse_der_children(cert_node.value)[0].value);
    let idx_base = if tbs_kids.first().is_some_and(|n| n.tag == 0xA0) {
        1
    } else {
        0
    };
    let issuer_and_serial = der_seq(&[
        tbs_kids[idx_base + 2].raw.to_vec(),
        tbs_kids[idx_base].raw.to_vec(),
    ]);
    let signer_info = der_seq(&[
        der_int(&[1]),
        issuer_and_serial,
        alg_sha256.clone(),
        signed_attrs_raw_fix,
        der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)]),
        der_tlv(0x04, &sig_der),
    ]);
    let encap = der_seq(&[der_oid(OID_SPC_INDIRECT_DATA), der_tlv(0xA0, &spc_indirect)]);
    let signed_data = der_seq(&[
        der_int(&[1]),
        der_set(&[alg_sha256]),
        encap,
        der_tlv(0xA0, &cert_der),
        der_set(&[signer_info]),
    ]);
    let content_info = der_seq(&[der_oid(OID_SIGNED_DATA), der_tlv(0xA0, &signed_data)]);

    // Wrap PKCS#7 in 8-byte aligned WIN_CERTIFICATE header (`wRevision=0x0200`, `wCertificateType=0x0002`).
    let cert_table_offset = out.len();
    let mut wincert = Vec::with_capacity(8 + content_info.len() + 8);
    let raw_len = 8 + content_info.len();
    let aligned_len = (raw_len + 7) & !7;
    wincert.extend_from_slice(&(aligned_len as u32).to_le_bytes());
    wincert.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
    wincert.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
    wincert.extend_from_slice(&content_info);
    wincert.resize(aligned_len, 0);
    out.extend_from_slice(&wincert);

    out[lay.sec_dd_off..lay.sec_dd_off + 4]
        .copy_from_slice(&(cert_table_offset as u32).to_le_bytes());
    out[lay.sec_dd_off + 4..lay.sec_dd_off + 8]
        .copy_from_slice(&(aligned_len as u32).to_le_bytes());
    let checksum = pe_checksum(&out, lay.checksum_off as u64);
    out[lay.checksum_off..lay.checksum_off + 4].copy_from_slice(&checksum.to_le_bytes());

    Ok((
        out,
        AuthenticodeSignReport {
            status: "signed",
            cert_table_offset: cert_table_offset as u64,
            cert_size: aligned_len as u64,
            digest_algorithm: "sha256",
            pe_digest_hex: hex_lower(&pe_digest),
            checksum,
            signer_subject: cert_sum.subject,
        },
    ))
}

/// Generate a self-signed ephemeral developer ECDSA P-256 certificate + PKCS#8 private key PEM
/// (with CodeSigning EKU `1.3.6.1.5.5.7.3.3`) for hermetic testing — zero static keys committed.
pub fn generate_ephemeral_dev_p256_cert_pem(cn: &str) -> Result<(String, String)> {
    let seed = Sha256::digest(format!("cuts-dev-ephemeral-cert:{cn}").as_bytes());
    let mut seed_buf = [0u8; 32];
    seed_buf.copy_from_slice(&seed);
    let signing_key =
        P256SecretKey::from_bytes(&seed_buf.into()).context("derive ephemeral P-256 key")?;
    let key_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .context("encode PKCS#8 PEM")?
        .to_string();
    let pub_sec1 = Sec1Point::from(signing_key.public_key());

    let rdn_name = der_seq(&[der_set(&[der_seq(&[
        der_oid(OID_COMMON_NAME),
        der_tlv(0x0C, cn.as_bytes()),
    ])])]);
    let validity = der_seq(&[
        der_tlv(0x17, b"260101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]);
    let spki = der_seq(&[
        der_seq(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_SECP256R1)]),
        der_bit_string(pub_sec1.as_bytes()),
    ]);
    let eku_ext = der_seq(&[
        der_oid(OID_EXT_KEY_USAGE),
        der_tlv(0x04, &der_seq(&[der_oid(OID_EKU_CODE_SIGNING)])),
    ]);
    let tbs = der_seq(&[
        der_tlv(0xA0, &der_int(&[2])), // v3
        der_int(&[1]),
        der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)]),
        rdn_name.clone(),
        validity,
        rdn_name,
        spki,
        der_tlv(0xA3, &der_seq(&[eku_ext])),
    ]);
    let sig_der = p256_sign_der(&signing_key, &tbs)?;
    let cert_der = der_seq(&[
        tbs,
        der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)]),
        der_bit_string(&sig_der),
    ]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);
    let mut cert_pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        cert_pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        cert_pem.push('\n');
    }
    cert_pem.push_str("-----END CERTIFICATE-----\n");
    Ok((cert_pem, key_pem))
}

pub fn authenticode_inspect_path(path: &Path) -> Result<AuthenticodeInspectReport> {
    authenticode_inspect(&fs::read(path)?)
}

pub fn authenticode_verify_path(
    path: &Path,
    trust_pem_path: Option<&Path>,
) -> Result<AuthenticodeVerifyReport> {
    let raw = fs::read(path)?;
    let tp = if let Some(p) = trust_pem_path {
        Some(fs::read(p)?)
    } else {
        None
    };
    authenticode_verify(&raw, tp.as_deref())
}

pub fn authenticode_sign_path(
    in_path: &Path,
    cert_pem_path: &Path,
    key_pem_path: &Path,
    out_path: &Path,
) -> Result<AuthenticodeSignReport> {
    let pe = fs::read(in_path)?;
    let cert = fs::read(cert_pem_path)?;
    let key = fs::read(key_pem_path)?;
    let (signed, rep) = authenticode_sign(&pe, &cert, &key)?;
    if let Some(p) = out_path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(out_path, signed)?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_inspect_verify_and_tamper_detection_code_and_overlay() {
        let pe = crate::pe_builder::synthetic_pe64(false, b"MY_OVERLAY_DATA");
        let (cert_pem, key_pem) = generate_ephemeral_dev_p256_cert_pem("Cuts Dev Test").unwrap();
        let (signed, srep) =
            authenticode_sign(&pe, cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        assert_eq!(srep.status, "signed");

        let insp = authenticode_inspect(&signed).unwrap();
        assert!(insp.present);
        assert_eq!(insp.certificates.len(), 1);
        assert_eq!(insp.certificates[0].subject, "Cuts Dev Test");
        assert!(insp.certificates[0].has_code_signing_eku);
        assert!(insp.certificates[0].is_self_signed);

        let ver_ok = authenticode_verify(&signed, Some(cert_pem.as_bytes())).unwrap();
        assert!(ver_ok.overall_valid, "{ver_ok:?}");
        assert!(ver_ok.valid_pe_digest);
        assert!(ver_ok.valid_message_digest_attr);
        assert!(ver_ok.valid_signature);
        assert_eq!(ver_ok.trust_root, "custom_pem_verified");

        // Tamper 1 byte in `.text` (0x400).
        let mut bad_code = signed.clone();
        bad_code[0x400] ^= 0x01;
        let ver_bad_code = authenticode_verify(&bad_code, None).unwrap();
        assert!(!ver_bad_code.valid_pe_digest);
        assert!(!ver_bad_code.overall_valid);

        // Tamper 1 byte in PE Overlay (0x600).
        let mut bad_ov = signed.clone();
        bad_ov[0x600] ^= 0x01;
        let ver_bad_ov = authenticode_verify(&bad_ov, None).unwrap();
        assert!(!ver_bad_ov.valid_pe_digest);
        assert!(!ver_bad_ov.overall_valid);
    }
}

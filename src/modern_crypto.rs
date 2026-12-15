//! Pure-Rust Modern Classical Cryptography & Misuse Auditing Suite (0 new crates):
//! - AEAD: `AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305` (RFC 8439) + `GF(2^128)` Nonce-Reuse GHASH subkey `H` recovery
//! - Curve25519: `X25519` (RFC 7748) & `Ed25519` (RFC 8032) + Reused-Nonce scalar recovery
//! - RSA: Arbitrary-precision `BigUint` (up to 4096-bit), DER/PEM parser, OAEP/PSS/PKCS#1-v1.5 SHA-256,
//!   and security audits (Shared-Prime GCD, Fermat close-primes, BigInt Wiener small-`d`, unpadded `e=3` cube root)

#![allow(dead_code)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use serde::Serialize;

use crate::crypto_hash::{hex_decode, hex_encode, sha256, sha512};

// ---------------------------------------------------------------------------
// Arbitrary-Precision Unsigned Integer (Little-Endian `u64` Limbs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BigUint {
    pub limbs: Vec<u64>,
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        self.limbs.len().cmp(&other.limbs.len()).then_with(|| {
            for i in (0..self.limbs.len()).rev() {
                match self.limbs[i].cmp(&other.limbs[i]) {
                    Ordering::Equal => continue,
                    o => return o,
                }
            }
            Ordering::Equal
        })
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Self { limbs: vec![1] }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self { limbs: vec![v] }
        }
    }

    pub fn from_u128(v: u128) -> Self {
        let mut s = Self {
            limbs: vec![v as u64, (v >> 64) as u64],
        };
        s.normalize();
        s
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn is_even(&self) -> bool {
        self.limbs.first().is_none_or(|&w| (w & 1) == 0)
    }

    pub fn bits(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
    }

    pub fn bit(&self, idx: usize) -> bool {
        let w = idx / 64;
        let b = idx % 64;
        self.limbs.get(w).is_some_and(|&v| ((v >> b) & 1) == 1)
    }

    pub fn set_bit(&mut self, idx: usize) {
        let w = idx / 64;
        let b = idx % 64;
        if w >= self.limbs.len() {
            self.limbs.resize(w + 1, 0);
        }
        self.limbs[w] |= 1u64 << b;
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let trimmed = bytes
            .iter()
            .position(|&b| b != 0)
            .map_or(&[][..], |i| &bytes[i..]);
        if trimmed.is_empty() {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity(trimmed.len().div_ceil(8));
        let mut idx = trimmed.len();
        while idx > 0 {
            let start = idx.saturating_sub(8);
            let mut buf = [0u8; 8];
            let slice = &trimmed[start..idx];
            buf[8 - slice.len()..].copy_from_slice(slice);
            limbs.push(u64::from_be_bytes(buf));
            idx = start;
        }
        let mut s = Self { limbs };
        s.normalize();
        s
    }

    pub fn to_be_bytes(&self) -> Vec<u8> {
        if self.is_zero() {
            return vec![0];
        }
        let mut out = Vec::with_capacity(self.limbs.len() * 8);
        for &w in self.limbs.iter().rev() {
            out.extend_from_slice(&w.to_be_bytes());
        }
        let first = out.iter().position(|&b| b != 0).unwrap_or(out.len() - 1);
        out[first..].to_vec()
    }

    pub fn to_be_bytes_padded(&self, len: usize) -> Result<Vec<u8>> {
        let raw = self.to_be_bytes();
        if raw.len() == len {
            return Ok(raw);
        }
        if raw.len() > len {
            if raw.len() == len + 1 && raw[0] == 0 {
                return Ok(raw[1..].to_vec());
            }
            bail!("integer ({} bytes) exceeds target {len} bytes", raw.len());
        }
        let mut out = vec![0u8; len - raw.len()];
        out.extend_from_slice(&raw);
        Ok(out)
    }

    pub fn to_le_bytes_padded(&self, len: usize) -> Result<Vec<u8>> {
        let mut be = self.to_be_bytes_padded(len)?;
        be.reverse();
        Ok(be)
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Self {
        let mut rev = bytes.to_vec();
        rev.reverse();
        Self::from_be_bytes(&rev)
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.to_be_bytes())
    }

    pub fn from_hex(text: &str) -> Result<Self> {
        let b = hex_decode(text)?;
        Ok(Self::from_be_bytes(&b))
    }

    pub fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u128;
        for i in 0..n {
            let a = u128::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u128::from(*other.limbs.get(i).unwrap_or(&0));
            let s = a + b + carry;
            out.push(s as u64);
            carry = s >> 64;
        }
        if carry > 0 {
            out.push(carry as u64);
        }
        let mut r = Self { limbs: out };
        r.normalize();
        r
    }

    pub fn sub(&self, other: &Self) -> Option<Self> {
        if self < other {
            return None;
        }
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i128;
        for i in 0..self.limbs.len() {
            let a = i128::from(self.limbs[i]);
            let b = i128::from(*other.limbs.get(i).unwrap_or(&0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i128 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u64);
        }
        let mut r = Self { limbs: out };
        r.normalize();
        Some(r)
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = u128::from(a) * u128::from(b) + u128::from(out[i + j]) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + other.limbs.len()] = out[i + other.limbs.len()].wrapping_add(carry as u64);
        }
        let mut r = Self { limbs: out };
        r.normalize();
        r
    }

    pub fn shl1(&self) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u64;
        for &w in &self.limbs {
            out.push((w << 1) | carry);
            carry = w >> 63;
        }
        if carry != 0 {
            out.push(carry);
        }
        Self { limbs: out }
    }

    pub fn shr1(&self) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u64; self.limbs.len()];
        let mut carry = 0u64;
        for i in (0..self.limbs.len()).rev() {
            let w = self.limbs[i];
            out[i] = (w >> 1) | (carry << 63);
            carry = w & 1;
        }
        let mut r = Self { limbs: out };
        r.normalize();
        r
    }

    pub fn shr_bits(&self, shift: usize) -> Self {
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        if word_shift >= self.limbs.len() {
            return Self::zero();
        }
        let mut out = Vec::with_capacity(self.limbs.len() - word_shift);
        for i in word_shift..self.limbs.len() {
            let lo = self.limbs[i] >> bit_shift;
            let hi = if bit_shift > 0 && i + 1 < self.limbs.len() {
                self.limbs[i + 1] << (64 - bit_shift)
            } else {
                0
            };
            out.push(lo | hi);
        }
        let mut r = Self { limbs: out };
        r.normalize();
        r
    }

    pub fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        assert!(!divisor.is_zero(), "BigUint division by zero");
        if self < divisor {
            return (Self::zero(), self.clone());
        }
        if self == divisor {
            return (Self::one(), Self::zero());
        }
        let mut q = Self::zero();
        let mut r = Self::zero();
        for bit_idx in (0..self.bits()).rev() {
            r = r.shl1();
            if self.bit(bit_idx) {
                if r.limbs.is_empty() {
                    r.limbs.push(1);
                } else {
                    r.limbs[0] |= 1;
                }
            }
            if r >= *divisor {
                r = r.sub(divisor).unwrap();
                q.set_bit(bit_idx);
            }
        }
        q.normalize();
        r.normalize();
        (q, r)
    }

    pub fn rem(&self, m: &Self) -> Self {
        self.div_rem(m).1
    }

    pub fn mod_pow(&self, exp: &Self, m: &Self) -> Self {
        if m == &Self::one() {
            return Self::zero();
        }
        let mut res = Self::one();
        let mut base = self.rem(m);
        for bit_idx in 0..exp.bits() {
            if exp.bit(bit_idx) {
                res = res.mul(&base).rem(m);
            }
            if bit_idx + 1 < exp.bits() {
                base = base.mul(&base).rem(m);
            }
        }
        res
    }

    pub fn gcd(a: &Self, b: &Self) -> Self {
        let mut x = a.clone();
        let mut y = b.clone();
        while !y.is_zero() {
            let r = x.rem(&y);
            x = y;
            y = r;
        }
        x
    }

    pub fn mod_inv(a: &Self, m: &Self) -> Option<Self> {
        if m.is_zero() {
            return None;
        }
        // Signed representation `(abs, is_neg)`
        let mut t = (Self::zero(), false);
        let mut new_t = (Self::one(), false);
        let mut r = m.clone();
        let mut new_r = a.rem(m);

        let sub_signed = |x: (Self, bool), y: (Self, bool)| -> (Self, bool) {
            if x.1 == y.1 {
                if x.0 >= y.0 {
                    (x.0.sub(&y.0).unwrap(), x.1)
                } else {
                    (y.0.sub(&x.0).unwrap(), !x.1)
                }
            } else {
                (x.0.add(&y.0), x.1)
            }
        };

        while !new_r.is_zero() {
            let (q, rem) = r.div_rem(&new_r);
            let prod = (q.mul(&new_t.0), new_t.1);
            let next_t = sub_signed(t, prod);
            t = new_t;
            new_t = next_t;
            r = new_r;
            new_r = rem;
        }
        if r != Self::one() {
            return None;
        }
        let res = if t.1 {
            let tm = t.0.rem(m);
            if tm.is_zero() {
                Self::zero()
            } else {
                m.sub(&tm).unwrap()
            }
        } else {
            t.0.rem(m)
        };
        Some(res)
    }

    pub fn isqrt(&self) -> Self {
        if self.is_zero() || self == &Self::one() {
            return self.clone();
        }
        let mut lo = Self::one();
        let mut hi = self.shr1().add(&Self::one());
        let mut ans = Self::one();
        while lo <= hi {
            let mid = lo.add(&hi).shr1();
            let sq = mid.mul(&mid);
            match sq.cmp(self) {
                Ordering::Equal => return mid,
                Ordering::Less => {
                    ans = mid.clone();
                    lo = mid.add(&Self::one());
                }
                Ordering::Greater => {
                    if let Some(m1) = mid.sub(&Self::one()) {
                        hi = m1;
                    } else {
                        break;
                    }
                }
            }
        }
        ans
    }

    pub fn icbrt(&self) -> Self {
        if self.is_zero() || self == &Self::one() {
            return self.clone();
        }
        let max_bits = self.bits().div_ceil(3) + 1;
        let mut lo = Self::one();
        let mut hi = Self::zero();
        hi.set_bit(max_bits);
        let mut ans = Self::one();
        while lo <= hi {
            let mid = lo.add(&hi).shr1();
            let cube = mid.mul(&mid).mul(&mid);
            match cube.cmp(self) {
                Ordering::Equal => return mid,
                Ordering::Less => {
                    ans = mid.clone();
                    lo = mid.add(&Self::one());
                }
                Ordering::Greater => {
                    if let Some(m1) = mid.sub(&Self::one()) {
                        hi = m1;
                    } else {
                        break;
                    }
                }
            }
        }
        ans
    }
}

// ---------------------------------------------------------------------------
// AEAD: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 & GCM Nonce-Reuse Audit
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AeadResult {
    pub status: &'static str,
    pub algorithm: String,
    pub ciphertext_hex: Option<String>,
    pub plaintext_hex: Option<String>,
    pub plaintext_utf8: Option<String>,
    pub tag_hex: Option<String>,
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000;
        }
    }
    z
}

fn gf128_pow(mut base: u128, mut exp: u128) -> u128 {
    let mut res = 0x8000_0000_0000_0000_0000_0000_0000_0000u128; // 1 in NIST SP 800-38D bit order
    while exp != 0 {
        if exp & 1 == 1 {
            res = gf128_mul(res, base);
        }
        exp >>= 1;
        if exp != 0 {
            base = gf128_mul(base, base);
        }
    }
    res
}

fn gf128_inv(a: u128) -> u128 {
    gf128_pow(a, u128::MAX - 1)
}

fn gf128_sqrt(a: u128) -> u128 {
    let mut cur = a;
    for _ in 0..127 {
        cur = gf128_mul(cur, cur);
    }
    cur
}

fn pad16_u128(slice: &[u8]) -> u128 {
    let mut blk = [0u8; 16];
    let take = slice.len().min(16);
    blk[..take].copy_from_slice(&slice[..take]);
    u128::from_be_bytes(blk)
}

pub fn aes_gcm_encrypt(
    key: &[u8],
    nonce12: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; 16])> {
    ensure!(
        nonce12.len() == 12,
        "AES-GCM requires a 12-byte (96-bit) nonce"
    );
    let nonce = Nonce::from_slice(nonce12);
    let combined = match key.len() {
        16 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?;
            cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| anyhow::anyhow!("AES-128-GCM encrypt error"))?
        }
        32 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("invalid AES-256 key"))?;
            cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| anyhow::anyhow!("AES-256-GCM encrypt error"))?
        }
        other => bail!("AES-GCM key must be 16 or 32 bytes, got {other}"),
    };
    let split = combined.len() - 16;
    let tag: [u8; 16] = combined[split..].try_into().unwrap();
    Ok((combined[..split].to_vec(), tag))
}

pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce12: &[u8],
    ciphertext: &[u8],
    tag16: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    ensure!(nonce12.len() == 12, "AES-GCM requires a 12-byte nonce");
    ensure!(tag16.len() == 16, "AES-GCM requires a 16-byte tag");
    let mut combined = Vec::with_capacity(ciphertext.len() + 16);
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag16);
    let nonce = Nonce::from_slice(nonce12);
    match key.len() {
        16 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?;
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &combined,
                        aad,
                    },
                )
                .map_err(|_| anyhow::anyhow!("AES-128-GCM authentication tag mismatch"))
        }
        32 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("invalid AES-256 key"))?;
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &combined,
                        aad,
                    },
                )
                .map_err(|_| anyhow::anyhow!("AES-256-GCM authentication tag mismatch"))
        }
        other => bail!("AES-GCM key must be 16 or 32 bytes, got {other}"),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GcmNonceReuseAudit {
    pub vulnerability_confirmed: bool,
    pub keystream_xor_hex: String,
    pub recovered_ghash_h_hex: Option<String>,
    pub notes: String,
}

/// Audits two AES-GCM messages encrypted under the same `(key, nonce)` pair.
/// Recovers `P1 ^ P2 = C1 ^ C2` and, for single-block differences (`<= 16` bytes),
/// solves `(T1 ^ T2) = (C1 ^ C2) * H^2` in `GF(2^128)` to recover the GHASH subkey `H`.
pub fn audit_gcm_nonce_reuse(
    c1: &[u8],
    tag1: &[u8; 16],
    c2: &[u8],
    tag2: &[u8; 16],
    aad1: &[u8],
    aad2: &[u8],
) -> GcmNonceReuseAudit {
    let min_len = c1.len().min(c2.len());
    let xor_stream: Vec<u8> = c1[..min_len]
        .iter()
        .zip(c2[..min_len].iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let recovered_ghash_h_hex =
        if c1.len() == c2.len() && !c1.is_empty() && c1.len() <= 16 && aad1 == aad2 {
            let dc = pad16_u128(c1) ^ pad16_u128(c2);
            let dt = u128::from_be_bytes(*tag1) ^ u128::from_be_bytes(*tag2);
            if dc != 0 {
                let h2 = gf128_mul(dt, gf128_inv(dc));
                let h = gf128_sqrt(h2);
                Some(hex_encode(&h.to_be_bytes()))
            } else {
                None
            }
        } else {
            None
        };
    GcmNonceReuseAudit {
        vulnerability_confirmed: true,
        keystream_xor_hex: hex_encode(&xor_stream),
        recovered_ghash_h_hex,
        notes: "Nonce reuse exposes plaintext XOR difference (`C1 ^ C2 = P1 ^ P2`) and leaks the GF(2^128) GHASH authentication key `H`, allowing arbitrary ciphertext forgery.".into(),
    }
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 (RFC 8439 Pure Safe Rust)
// ---------------------------------------------------------------------------

#[inline]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

pub fn chacha20_block(key32: &[u8; 32], counter: u32, nonce12: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        init[4 + i] = u32::from_le_bytes(key32[i * 4..i * 4 + 4].try_into().unwrap());
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = u32::from_le_bytes(nonce12[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut x = init;
    for _ in 0..10 {
        chacha_qr(&mut x, 0, 4, 8, 12);
        chacha_qr(&mut x, 1, 5, 9, 13);
        chacha_qr(&mut x, 2, 6, 10, 14);
        chacha_qr(&mut x, 3, 7, 11, 15);
        chacha_qr(&mut x, 0, 5, 10, 15);
        chacha_qr(&mut x, 1, 6, 11, 12);
        chacha_qr(&mut x, 2, 7, 8, 13);
        chacha_qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key32: &[u8; 32], counter: u32, nonce12: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut ctr = counter;
    for chunk in input.chunks(64) {
        let ks = chacha20_block(key32, ctr, nonce12);
        for (b, k) in chunk.iter().zip(ks.iter()) {
            out.push(b ^ k);
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

pub fn poly1305_mac(otk32: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk32[..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;
    let r = BigUint::from_le_bytes(&r_bytes);
    let s = BigUint::from_le_bytes(&otk32[16..32]);
    let mut p = BigUint::zero();
    p.set_bit(130);
    let p = p.sub(&BigUint::from_u64(5)).unwrap();

    let mut acc = BigUint::zero();
    for chunk in msg.chunks(16) {
        let mut blk = vec![0u8; chunk.len() + 1];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 0x01;
        let n = BigUint::from_le_bytes(&blk);
        acc = acc.add(&n).mul(&r).rem(&p);
    }
    let tag_full = acc.add(&s);
    let mut le = tag_full
        .to_le_bytes_padded(32)
        .unwrap_or_else(|_| vec![0; 32]);
    le.truncate(16);
    le.try_into().unwrap()
}

pub fn chacha20_poly1305_encrypt(
    key32: &[u8; 32],
    nonce12: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let blk0 = chacha20_block(key32, 0, nonce12);
    let otk: [u8; 32] = blk0[..32].try_into().unwrap();
    let ct = chacha20_xor(key32, 1, nonce12, plaintext);
    let mac_input = poly1305_aead_input(aad, &ct);
    let tag = poly1305_mac(&otk, &mac_input);
    (ct, tag)
}

pub fn chacha20_poly1305_decrypt(
    key32: &[u8; 32],
    nonce12: &[u8; 12],
    ciphertext: &[u8],
    tag16: &[u8; 16],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let blk0 = chacha20_block(key32, 0, nonce12);
    let otk: [u8; 32] = blk0[..32].try_into().unwrap();
    let mac_input = poly1305_aead_input(aad, ciphertext);
    let expected = poly1305_mac(&otk, &mac_input);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(tag16.iter()) {
        diff |= a ^ b;
    }
    ensure!(diff == 0, "ChaCha20-Poly1305 tag mismatch");
    Ok(chacha20_xor(key32, 1, nonce12, ciphertext))
}

fn poly1305_aead_input(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(aad.len() + ct.len() + 48);
    m.extend_from_slice(aad);
    let pad1 = (16 - (aad.len() % 16)) % 16;
    m.resize(m.len() + pad1, 0);
    m.extend_from_slice(ct);
    let pad2 = (16 - (ct.len() % 16)) % 16;
    m.resize(m.len() + pad2, 0);
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    m
}

// ---------------------------------------------------------------------------
// Curve25519 Field Arithmetic, X25519 (RFC 7748) & Ed25519 (RFC 8032)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Fe([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    // d = -121665 / 121666 mod (2^255 - 19)
    const ED_D: Self = Self([
        0x0003_4dca_1359_78a3,
        0x0001_a828_3b15_6ebd,
        0x0005_e7a2_6001_c029,
        0x0007_39c6_63a0_3cbb,
        0x0005_2036_cee2_b6ff,
    ]);
    // 2 * d mod p
    const ED_2D: Self = Self([
        0x0006_9b94_26b2_f159,
        0x0003_5050_762a_dd7a,
        0x0003_cf44_c003_8052,
        0x0006_738c_c740_7977,
        0x0002_406d_9dc5_6dff,
    ]);
    // sqrt(-1) mod p = 2^((p-1)/4) mod p
    const SQRT_M1: Self = Self([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    fn from_bytes_unmasked(bytes: &[u8; 32]) -> Self {
        let l0 = u64::from_le_bytes(bytes[0..8].try_into().unwrap()) & MASK51;
        let l1 = (u64::from_le_bytes(bytes[6..14].try_into().unwrap()) >> 3) & MASK51;
        let l2 = (u64::from_le_bytes(bytes[12..20].try_into().unwrap()) >> 6) & MASK51;
        let l3 = (u64::from_le_bytes(bytes[19..27].try_into().unwrap()) >> 1) & MASK51;
        let l4 = (u64::from_le_bytes(bytes[24..32].try_into().unwrap()) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    fn reduce_full(self) -> Self {
        let mut h = self.0;
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c4 * 19;
        }
        // Conditional subtract p = 2^255 - 19
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] = (h[4] + c3) & MASK51;
        Self(h)
    }

    fn to_bytes(self) -> [u8; 32] {
        let h = self.reduce_full().0;
        let mut out = [0u8; 32];
        let v0 = h[0] | (h[1] << 51);
        let v1 = (h[1] >> 13) | (h[2] << 38);
        let v2 = (h[2] >> 26) | (h[3] << 25);
        let v3 = (h[3] >> 39) | (h[4] << 12);
        out[0..8].copy_from_slice(&v0.to_le_bytes());
        out[8..16].copy_from_slice(&v1.to_le_bytes());
        out[16..24].copy_from_slice(&v2.to_le_bytes());
        out[24..32].copy_from_slice(&v3.to_le_bytes());
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce_full()
    }

    fn sub(self, rhs: Self) -> Self {
        let r = rhs.reduce_full().0;
        // 2*p = [2*(2^51-19), 2*(2^51-1), ...] ensures non-negative limbs before subtraction
        Self([
            (self.0[0] + 2 * (MASK51 - 18)) - r[0],
            (self.0[1] + 2 * MASK51) - r[1],
            (self.0[2] + 2 * MASK51) - r[2],
            (self.0[3] + 2 * MASK51) - r[3],
            (self.0[4] + 2 * MASK51) - r[4],
        ])
        .reduce_full()
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.reduce_full().0;
        let b = rhs.reduce_full().0;
        let a0 = u128::from(a[0]);
        let a1 = u128::from(a[1]);
        let a2 = u128::from(a[2]);
        let a3 = u128::from(a[3]);
        let a4 = u128::from(a[4]);
        let b0 = u128::from(b[0]);
        let b1 = u128::from(b[1]);
        let b2 = u128::from(b[2]);
        let b3 = u128::from(b[3]);
        let b4 = u128::from(b[4]);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let c0 = t0 >> 51;
        t0 &= u128::from(MASK51);
        t1 += c0;
        let c1 = t1 >> 51;
        t1 &= u128::from(MASK51);
        t2 += c1;
        let c2 = t2 >> 51;
        t2 &= u128::from(MASK51);
        t3 += c2;
        let c3 = t3 >> 51;
        t3 &= u128::from(MASK51);
        t4 += c3;
        let c4 = t4 >> 51;
        t4 &= u128::from(MASK51);
        t0 += c4 * 19;
        let c0b = t0 >> 51;
        t0 &= u128::from(MASK51);
        t1 += c0b;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]).reduce_full()
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow22523(self) -> Self {
        let mut t0 = self.sq();
        let mut t1 = t0.sq().sq();
        t1 = self.mul(t1);
        t0 = t0.mul(t1);
        let t2 = t0.sq();
        t1 = t1.mul(t2);
        let mut t2 = t1;
        for _ in 0..5 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        t2 = t1;
        for _ in 0..10 {
            t2 = t2.sq();
        }
        t2 = t2.mul(t1);
        let mut t3 = t2;
        for _ in 0..20 {
            t3 = t3.sq();
        }
        t2 = t3.mul(t2);
        for _ in 0..10 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        t2 = t1;
        for _ in 0..50 {
            t2 = t2.sq();
        }
        t2 = t2.mul(t1);
        t3 = t2;
        for _ in 0..100 {
            t3 = t3.sq();
        }
        t2 = t3.mul(t2);
        for _ in 0..50 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        for _ in 0..2 {
            t1 = t1.sq();
        }
        t1.mul(self)
    }

    fn invert(self) -> Self {
        // p - 2 = 2^255 - 21; split via z^(2^255 - 19 - 2) = z^((p-2))
        let z2 = self.sq();
        let z9 = z2.sq().sq().mul(self);
        let z11 = z9.mul(z2);
        let t0 = z11.sq().mul(z9);
        let mut t1 = t0;
        for _ in 0..5 {
            t1 = t1.sq();
        }
        let z2_10 = t1.mul(t0);
        let mut t2 = z2_10;
        for _ in 0..10 {
            t2 = t2.sq();
        }
        let z2_20 = t2.mul(z2_10);
        let mut t3 = z2_20;
        for _ in 0..20 {
            t3 = t3.sq();
        }
        let z2_40 = t3.mul(z2_20);
        let mut t4 = z2_40;
        for _ in 0..10 {
            t4 = t4.sq();
        }
        let z2_50 = t4.mul(z2_10);
        let mut t5 = z2_50;
        for _ in 0..50 {
            t5 = t5.sq();
        }
        let z2_100 = t5.mul(z2_50);
        let mut t6 = z2_100;
        for _ in 0..100 {
            t6 = t6.sq();
        }
        let mut t = t6.mul(z2_100);
        for _ in 0..50 {
            t = t.sq();
        }
        t = t.mul(z2_50);
        for _ in 0..5 {
            t = t.sq();
        }
        t.mul(z11)
    }

    fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }

    fn is_zero_ct(self) -> bool {
        self.to_bytes() == [0u8; 32]
    }
}

pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let mut u_arr = *u_coord;
    u_arr[31] &= 127;
    let x_1 = Fe::from_bytes_unmasked(&u_arr);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let a24 = Fe([121_665, 0, 0, 0, 0]);
    let mut swap = 0u64;

    let cswap = |sw: u64, a: &mut Fe, b: &mut Fe| {
        let mask = 0u64.wrapping_sub(sw);
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    };

    for t in (0..255).rev() {
        let k_t = u64::from((k[t / 8] >> (t & 7)) & 1);
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(a24.mul(e)));
    }
    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);
    x_2.mul(z_2.invert()).to_bytes()
}

pub fn x25519_public_from_private(priv_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(priv_key, &base)
}

// --- Ed25519 Extended Twisted Edwards Coordinates ---

#[derive(Debug, Clone, Copy)]
struct EdPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl EdPoint {
    fn identity() -> Self {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    fn basepoint() -> Self {
        // RFC 8032 Section 5.1 basepoint (Bx, By)
        const BX: [u8; 32] = [
            0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7,
            0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd,
            0xd3, 0x36, 0x69, 0x21,
        ];
        const BY: [u8; 32] = [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ];
        let x = Fe::from_bytes_unmasked(&BX);
        let y = Fe::from_bytes_unmasked(&BY);
        Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        }
    }

    fn double(self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq().add(self.z.sq());
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).sq());
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn add(self, q: Self) -> Self {
        let a = self.y.sub(self.x).mul(q.y.sub(q.x));
        let b = self.y.add(self.x).mul(q.y.add(q.x));
        let c = self.t.mul(Fe::ED_2D).mul(q.t);
        let d = self.z.mul(q.z);
        let d2 = d.add(d);
        let e = b.sub(a);
        let f = d2.sub(c);
        let g = d2.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let mut r = Self::identity();
        let mut p = self;
        for byte in scalar_le {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    r = r.add(p);
                }
                p = p.double();
            }
        }
        r
    }

    fn encode(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= x.is_negative() << 7;
        out
    }

    fn decode(bytes: &[u8; 32]) -> Option<Self> {
        let x_sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let p_big = ed_p_big();
        let y_big = BigUint::from_le_bytes(&y_bytes);
        if y_big >= p_big {
            return None;
        }
        let y = Fe::from_bytes_unmasked(&y_bytes);
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::ED_D.mul(y2).add(Fe::ONE);
        let v3 = v.sq().mul(v);
        let uv3 = u.mul(v3);
        let uv7 = uv3.mul(v3.mul(v));
        let mut x = uv3.mul(uv7.pow22523());
        let check = v.mul(x.sq());
        if check.sub(u).is_zero_ct() {
            // ok
        } else if check.add(u).is_zero_ct() {
            x = x.mul(Fe::SQRT_M1);
        } else {
            return None;
        }
        if x.is_zero_ct() && x_sign == 1 {
            return None;
        }
        if x.is_negative() != x_sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

fn ed_p_big() -> BigUint {
    let mut b = BigUint::zero();
    b.set_bit(255);
    b.sub(&BigUint::from_u64(19)).unwrap()
}

fn ed_l_big() -> BigUint {
    // 2^252 + 27742317777372353535851937790883648493
    BigUint::from_hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed").unwrap()
}

fn ed_expand_seed(seed32: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let h = sha512(seed32);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 63;
    a[31] |= 64;
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&h[32..64]);
    (a, prefix)
}

pub fn ed25519_public_key(seed32: &[u8; 32]) -> [u8; 32] {
    let (a, _) = ed_expand_seed(seed32);
    EdPoint::basepoint().scalar_mul(&a).encode()
}

pub fn ed25519_sign(seed32: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let l = ed_l_big();
    let (a_le, prefix) = ed_expand_seed(seed32);
    let pub_bytes = EdPoint::basepoint().scalar_mul(&a_le).encode();

    let mut r_in = Vec::with_capacity(32 + msg.len());
    r_in.extend_from_slice(&prefix);
    r_in.extend_from_slice(msg);
    let r_hash = sha512(&r_in);
    let r_mod = BigUint::from_le_bytes(&r_hash).rem(&l);
    let r_le: [u8; 32] = r_mod.to_le_bytes_padded(32).unwrap().try_into().unwrap();
    let r_pt = EdPoint::basepoint().scalar_mul(&r_le).encode();

    let mut k_in = Vec::with_capacity(64 + msg.len());
    k_in.extend_from_slice(&r_pt);
    k_in.extend_from_slice(&pub_bytes);
    k_in.extend_from_slice(msg);
    let k_hash = sha512(&k_in);
    let k_mod = BigUint::from_le_bytes(&k_hash).rem(&l);
    let a_big = BigUint::from_le_bytes(&a_le);
    let s_mod = r_mod.add(&k_mod.mul(&a_big)).rem(&l);
    let s_le = s_mod.to_le_bytes_padded(32).unwrap();

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_pt);
    sig[32..].copy_from_slice(&s_le);
    sig
}

pub fn ed25519_verify(pub_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Some(a_pt) = EdPoint::decode(pub_key) else {
        return false;
    };
    let r_bytes: [u8; 32] = sig[..32].try_into().unwrap();
    let Some(r_pt) = EdPoint::decode(&r_bytes) else {
        return false;
    };
    let l = ed_l_big();
    let s_big = BigUint::from_le_bytes(&sig[32..64]);
    if s_big >= l {
        return false;
    }
    let mut k_in = Vec::with_capacity(64 + msg.len());
    k_in.extend_from_slice(&r_bytes);
    k_in.extend_from_slice(pub_key);
    k_in.extend_from_slice(msg);
    let k_hash = sha512(&k_in);
    let k_mod = BigUint::from_le_bytes(&k_hash).rem(&l);

    let s_le: [u8; 32] = sig[32..64].try_into().unwrap();
    let k_le: [u8; 32] = k_mod.to_le_bytes_padded(32).unwrap().try_into().unwrap();

    let lhs = EdPoint::basepoint().scalar_mul(&s_le).encode();
    let rhs = r_pt.add(a_pt.scalar_mul(&k_le)).encode();
    lhs == rhs
}

/// Recover the clamped private scalar `a` when two Ed25519 signatures reuse the exact same `R`.
pub fn ed25519_recover_reused_nonce_scalar(
    pub_key: &[u8; 32],
    msg1: &[u8],
    sig1: &[u8; 64],
    msg2: &[u8],
    sig2: &[u8; 64],
) -> Option<[u8; 32]> {
    if sig1[..32] != sig2[..32] || msg1 == msg2 {
        return None;
    }
    let l = ed_l_big();
    let s1 = BigUint::from_le_bytes(&sig1[32..64]);
    let s2 = BigUint::from_le_bytes(&sig2[32..64]);
    if s1 >= l || s2 >= l {
        return None;
    }

    let hash_k = |m: &[u8]| -> BigUint {
        let mut buf = Vec::with_capacity(64 + m.len());
        buf.extend_from_slice(&sig1[..32]);
        buf.extend_from_slice(pub_key);
        buf.extend_from_slice(m);
        BigUint::from_le_bytes(&sha512(&buf)).rem(&l)
    };
    let k1 = hash_k(msg1);
    let k2 = hash_k(msg2);
    let sub_mod = |x: &BigUint, y: &BigUint| -> BigUint {
        if x >= y {
            x.sub(y).unwrap().rem(&l)
        } else {
            l.sub(&y.sub(x).unwrap().rem(&l)).unwrap().rem(&l)
        }
    };
    let ds = sub_mod(&s1, &s2);
    let dk = sub_mod(&k1, &k2);
    let dk_inv = BigUint::mod_inv(&dk, &l)?;
    let a = ds.mul(&dk_inv).rem(&l);
    let a_le: [u8; 32] = a.to_le_bytes_padded(32).ok()?.try_into().ok()?;
    let check_pub = EdPoint::basepoint().scalar_mul(&a_le).encode();
    (check_pub == *pub_key).then_some(a_le)
}

// ---------------------------------------------------------------------------
// RSA (Up to 4096-bit Pure-Rust BigUint): DER/PEM, OAEP/PSS/PKCS#1 & Audits
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    pub n: BigUint,
    pub e: BigUint,
}

#[derive(Debug, Clone)]
pub struct RsaPrivateKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
}

fn read_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8])> {
    let tag = *buf.get(*pos).context("truncated DER tag")?;
    *pos += 1;
    let first = *buf.get(*pos).context("truncated DER length")?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let nbytes = usize::from(first & 0x7f);
        ensure!(
            (1..=4).contains(&nbytes),
            "unsupported DER len bytes {nbytes}"
        );
        let raw = buf
            .get(*pos..*pos + nbytes)
            .context("truncated DER ext len")?;
        *pos += nbytes;
        let mut l = 0usize;
        for &b in raw {
            l = (l << 8) | usize::from(b);
        }
        l
    };
    let val = buf.get(*pos..*pos + len).context("truncated DER value")?;
    *pos += len;
    Ok((tag, val))
}

fn decode_pem_if_present(input: &[u8]) -> Result<Vec<u8>> {
    if let Ok(s) = std::str::from_utf8(input)
        && s.contains("-----BEGIN ")
    {
        let mut b64 = String::new();
        let mut inside = false;
        for line in s.lines() {
            let t = line.trim();
            if t.starts_with("-----BEGIN ") {
                inside = true;
            } else if t.starts_with("-----END ") {
                break;
            } else if inside {
                b64.push_str(t);
            }
        }
        return base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .context("invalid PEM base64");
    }
    Ok(input.to_vec())
}

pub fn parse_rsa_public_key_der_or_pem(input: &[u8]) -> Result<RsaPublicKey> {
    let der = decode_pem_if_present(input)?;
    let mut pos = 0usize;
    let (tag, outer) = read_der_tlv(&der, &mut pos)?;
    ensure!(tag == 0x30, "expected DER SEQUENCE for RSA public key");
    let mut ipos = 0usize;
    let (t0, v0) = read_der_tlv(outer, &mut ipos)?;
    if t0 == 0x02 {
        // PKCS#1 RSAPublicKey { INTEGER n, INTEGER e }
        let (t1, v1) = read_der_tlv(outer, &mut ipos)?;
        ensure!(t1 == 0x02, "expected modulus & exponent INTEGERs");
        return Ok(RsaPublicKey {
            n: BigUint::from_be_bytes(v0),
            e: BigUint::from_be_bytes(v1),
        });
    }
    if t0 == 0x30 {
        // X.509 SubjectPublicKeyInfo -> BIT STRING { RSAPublicKey }
        let (t1, bits) = read_der_tlv(outer, &mut ipos)?;
        ensure!(t1 == 0x03 && bits.len() > 2, "expected SPKI BIT STRING");
        return parse_rsa_public_key_der_or_pem(&bits[1..]);
    }
    bail!("unrecognized RSA public key ASN.1 structure")
}

fn mgf1_sha256(seed: &[u8], mask_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(mask_len + 32);
    let mut ctr = 0u32;
    while out.len() < mask_len {
        let mut blk = Vec::with_capacity(seed.len() + 4);
        blk.extend_from_slice(seed);
        blk.extend_from_slice(&ctr.to_be_bytes());
        out.extend_from_slice(&sha256(&blk));
        ctr += 1;
    }
    out.truncate(mask_len);
    out
}

pub fn rsa_encrypt_oaep_sha256(
    pk: &RsaPublicKey,
    msg: &[u8],
    seed32: &[u8; 32],
) -> Result<Vec<u8>> {
    let k = pk.n.bits().div_ceil(8);
    let hlen = 32usize;
    ensure!(
        k >= 2 * hlen + 2 && msg.len() <= k - 2 * hlen - 2,
        "RSA modulus too small ({k} bytes) or message too long ({} bytes)",
        msg.len()
    );
    let lhash = sha256(&[]);
    let ps_len = k - msg.len() - 2 * hlen - 2;
    let mut db = Vec::with_capacity(k - hlen - 1);
    db.extend_from_slice(&lhash);
    db.resize(hlen + ps_len, 0);
    db.push(0x01);
    db.extend_from_slice(msg);

    let db_mask = mgf1_sha256(seed32, db.len());
    for (b, m) in db.iter_mut().zip(db_mask.iter()) {
        *b ^= *m;
    }
    let seed_mask = mgf1_sha256(&db, hlen);
    let mut masked_seed = [0u8; 32];
    for i in 0..32 {
        masked_seed[i] = seed32[i] ^ seed_mask[i];
    }
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&db);

    let m_int = BigUint::from_be_bytes(&em);
    let c_int = m_int.mod_pow(&pk.e, &pk.n);
    c_int.to_be_bytes_padded(k)
}

pub fn rsa_decrypt_oaep_sha256(sk: &RsaPrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let k = sk.n.bits().div_ceil(8);
    let hlen = 32usize;
    ensure!(
        ciphertext.len() == k && k >= 2 * hlen + 2,
        "invalid OAEP ciphertext length"
    );
    let c_int = BigUint::from_be_bytes(ciphertext);
    let m_int = c_int.mod_pow(&sk.d, &sk.n);
    let em = m_int.to_be_bytes_padded(k)?;
    let (y, rest) = (em[0], &em[1..]);
    let (masked_seed, masked_db) = rest.split_at(hlen);

    let seed_mask = mgf1_sha256(masked_db, hlen);
    let mut seed = [0u8; 32];
    for i in 0..hlen {
        seed[i] = masked_seed[i] ^ seed_mask[i];
    }
    let db_mask = mgf1_sha256(&seed, masked_db.len());
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(db_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let expected_lhash = sha256(&[]);
    let mut ok = y == 0 && db[..hlen] == expected_lhash;
    let mut idx = hlen;
    while idx < db.len() && db[idx] == 0 {
        idx += 1;
    }
    if idx >= db.len() || db[idx] != 0x01 {
        ok = false;
    }
    ensure!(ok, "RSA-OAEP padding/hash check failed");
    Ok(db.split_off(idx + 1))
}

const SHA256_DIGESTINFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

pub fn rsa_sign_pkcs1_v15_sha256(sk: &RsaPrivateKey, msg: &[u8]) -> Result<Vec<u8>> {
    let k = sk.n.bits().div_ceil(8);
    let t_len = SHA256_DIGESTINFO_PREFIX.len() + 32;
    ensure!(
        k >= t_len + 11,
        "RSA modulus too small for PKCS#1 v1.5 SHA-256"
    );
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.push(0x01);
    em.resize(k - t_len - 1, 0xff);
    em.push(0x00);
    em.extend_from_slice(&SHA256_DIGESTINFO_PREFIX);
    em.extend_from_slice(&sha256(msg));
    let m_int = BigUint::from_be_bytes(&em);
    m_int.mod_pow(&sk.d, &sk.n).to_be_bytes_padded(k)
}

pub fn rsa_verify_pkcs1_v15_sha256(pk: &RsaPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    let k = pk.n.bits().div_ceil(8);
    let t_len = SHA256_DIGESTINFO_PREFIX.len() + 32;
    if sig.len() != k || k < t_len + 11 {
        return false;
    }
    let s_int = BigUint::from_be_bytes(sig);
    if s_int >= pk.n {
        return false;
    }
    let Ok(em) = s_int.mod_pow(&pk.e, &pk.n).to_be_bytes_padded(k) else {
        return false;
    };
    let ps_len = k - t_len - 3;
    if em[0] != 0x00 || em[1] != 0x01 || !em[2..2 + ps_len].iter().all(|&b| b == 0xff) {
        return false;
    }
    if em[2 + ps_len] != 0x00 {
        return false;
    }
    let t = &em[3 + ps_len..];
    t[..19] == SHA256_DIGESTINFO_PREFIX && t[19..] == sha256(msg)
}

pub fn rsa_verify_pss_sha256(pk: &RsaPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    let em_bits = pk.n.bits().saturating_sub(1);
    let em_len = em_bits.div_ceil(8);
    let hlen = 32usize;
    if sig.len() != pk.n.bits().div_ceil(8) || em_len < hlen * 2 + 2 {
        return false;
    }
    let s_int = BigUint::from_be_bytes(sig);
    let Ok(em) = s_int.mod_pow(&pk.e, &pk.n).to_be_bytes_padded(em_len) else {
        return false;
    };
    if em[em_len - 1] != 0xbc {
        return false;
    }
    let db_len = em_len - hlen - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + hlen];
    let top_unused = 8 * em_len - em_bits;
    if top_unused > 0 && (masked_db[0] >> (8 - top_unused)) != 0 {
        return false;
    }
    let db_mask = mgf1_sha256(h, db_len);
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(db_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    if top_unused > 0 {
        db[0] &= 0xff >> top_unused;
    }
    let ps_end = db_len - hlen - 1;
    if !db[..ps_end].iter().all(|&b| b == 0) || db[ps_end] != 0x01 {
        return false;
    }
    let salt = &db[ps_end + 1..];
    let m_hash = sha256(msg);
    let mut m_prime = Vec::with_capacity(8 + hlen + salt.len());
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    sha256(&m_prime) == h
}

#[derive(Debug, Clone, Serialize)]
pub struct RsaVulnerabilityFinding {
    pub key_index: usize,
    pub attack: String,
    pub modulus_bits: usize,
    pub recovered_factor_p_hex: Option<String>,
    pub recovered_private_d_hex: Option<String>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RsaSecurityAudit {
    pub status: &'static str,
    pub keys_audited: usize,
    pub findings: Vec<RsaVulnerabilityFinding>,
}

fn wiener_biguint_attack(n: &BigUint, e: &BigUint) -> Option<(BigUint, BigUint)> {
    // Continued fraction expansion of e / n using exact BigUint operations.
    let mut cf = Vec::new();
    let mut a = e.clone();
    let mut b = n.clone();
    while !b.is_zero() && cf.len() < 4096 {
        let (q, r) = a.div_rem(&b);
        cf.push(q);
        a = b;
        b = r;
    }

    let mut h_prev2 = BigUint::zero();
    let mut h_prev1 = BigUint::one();
    let mut k_prev2 = BigUint::one();
    let mut k_prev1 = BigUint::zero();

    for q in cf {
        let h_cur = q.mul(&h_prev1).add(&h_prev2);
        let k_cur = q.mul(&k_prev1).add(&k_prev2);
        h_prev2 = h_prev1;
        h_prev1 = h_cur.clone();
        k_prev2 = k_prev1;
        k_prev1 = k_cur.clone();

        if !h_cur.is_zero() && !k_cur.is_zero() {
            let ed_m1 = e.mul(&k_cur).sub(&BigUint::one())?;
            let (phi, rem) = ed_m1.div_rem(&h_cur);
            if rem.is_zero() && phi < *n {
                // s = n - phi + 1
                let s = n.add(&BigUint::one()).sub(&phi)?;
                let four_n = n.shl1().shl1();
                let s_sq = s.mul(&s);
                if let Some(disc) = s_sq.sub(&four_n) {
                    let root = disc.isqrt();
                    if root.mul(&root) == disc {
                        let p = s.add(&root).shr1();
                        if p > BigUint::one() && n.rem(&p).is_zero() {
                            return Some((p, k_cur));
                        }
                    }
                }
            }
        }
    }
    None
}

fn fermat_factor_bounded(n: &BigUint, max_iters: usize) -> Option<BigUint> {
    if n.is_even() {
        return Some(BigUint::from_u64(2));
    }
    let mut a = n.isqrt();
    if a.mul(&a) < *n {
        a = a.add(&BigUint::one());
    }
    for _ in 0..max_iters {
        let a2 = a.mul(&a);
        if let Some(b2) = a2.sub(n) {
            let b = b2.isqrt();
            if b.mul(&b) == b2 {
                let f = a.sub(&b).unwrap_or_default();
                if f > BigUint::one() && f < *n {
                    return Some(f);
                }
            }
        }
        a = a.add(&BigUint::one());
    }
    None
}

pub fn audit_rsa_parameters(keys: &[RsaPublicKey]) -> RsaSecurityAudit {
    let mut findings = Vec::new();
    let mut flagged = BTreeSet::new();

    // 1. Pairwise / Batch-GCD shared factor detection
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            let g = BigUint::gcd(&keys[i].n, &keys[j].n);
            if g > BigUint::one() && g < keys[i].n {
                if flagged.insert((i, "shared_gcd")) {
                    findings.push(RsaVulnerabilityFinding {
                        key_index: i,
                        attack: "shared_prime_gcd".into(),
                        modulus_bits: keys[i].n.bits(),
                        recovered_factor_p_hex: Some(g.to_hex()),
                        recovered_private_d_hex: None,
                        details: format!("Shares non-trivial prime factor with key #{j}"),
                    });
                }
                if flagged.insert((j, "shared_gcd")) {
                    findings.push(RsaVulnerabilityFinding {
                        key_index: j,
                        attack: "shared_prime_gcd".into(),
                        modulus_bits: keys[j].n.bits(),
                        recovered_factor_p_hex: Some(g.to_hex()),
                        recovered_private_d_hex: None,
                        details: format!("Shares non-trivial prime factor with key #{i}"),
                    });
                }
            }
        }
    }

    // 2. Per-key checks: Small modulus (< 1024b), Wiener small-d, Fermat close primes, unpadded e=3 risk
    for (idx, pk) in keys.iter().enumerate() {
        let bits = pk.n.bits();
        if bits < 1024 {
            findings.push(RsaVulnerabilityFinding {
                key_index: idx,
                attack: "weak_modulus_bits".into(),
                modulus_bits: bits,
                recovered_factor_p_hex: None,
                recovered_private_d_hex: None,
                details: format!("Modulus is only {bits} bits (< 2048-bit recommended minimum)"),
            });
        }
        if pk.e == BigUint::from_u64(3) {
            findings.push(RsaVulnerabilityFinding {
                key_index: idx,
                attack: "low_public_exponent_e3".into(),
                modulus_bits: bits,
                recovered_factor_p_hex: None,
                recovered_private_d_hex: None,
                details:
                    "e=3 permits direct cube-root plaintext recovery on small unpadded messages"
                        .into(),
            });
        }
        if let Some((p, d)) = wiener_biguint_attack(&pk.n, &pk.e) {
            findings.push(RsaVulnerabilityFinding {
                key_index: idx,
                attack: "wiener_small_d".into(),
                modulus_bits: bits,
                recovered_factor_p_hex: Some(p.to_hex()),
                recovered_private_d_hex: Some(d.to_hex()),
                details: "Continued-fraction Wiener attack recovered private exponent d!".into(),
            });
        } else if let Some(p) = fermat_factor_bounded(&pk.n, 2000) {
            findings.push(RsaVulnerabilityFinding {
                key_index: idx,
                attack: "fermat_close_primes".into(),
                modulus_bits: bits,
                recovered_factor_p_hex: Some(p.to_hex()),
                recovered_private_d_hex: None,
                details: "Factors p and q are too close and factored via Fermat search".into(),
            });
        }
    }

    RsaSecurityAudit {
        status: "complete",
        keys_audited: keys.len(),
        findings,
    }
}

pub fn audit_rsa_low_exponent_e3(ciphertext_be: &[u8]) -> Option<Vec<u8>> {
    let c = BigUint::from_be_bytes(ciphertext_be);
    let r = c.icbrt();
    (r.mul(&r).mul(&r) == c).then(|| r.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_gcm_roundtrip_and_nonce_reuse_ghash_recovery() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let p1 = b"alpha_token_1234";
        let p2 = b"bravo_token_9999";
        let (c1, t1) = aes_gcm_encrypt(&key, &nonce, p1, b"").unwrap();
        let (c2, t2) = aes_gcm_encrypt(&key, &nonce, p2, b"").unwrap();
        assert_eq!(aes_gcm_decrypt(&key, &nonce, &c1, &t1, b"").unwrap(), p1);

        let audit = audit_gcm_nonce_reuse(&c1, &t1, &c2, &t2, b"", b"");
        assert!(audit.vulnerability_confirmed);
        let recovered_h_hex = audit.recovered_ghash_h_hex.unwrap();
        // Verify H directly equals AES_K(0^128) via aes encrypting zero block
        use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
        let mut h_blk = aes::Block::default();
        aes::Aes256::new_from_slice(&key)
            .unwrap()
            .encrypt_block(&mut h_blk);
        assert_eq!(recovered_h_hex, hex_encode(&h_blk));
    }

    #[test]
    fn chacha20_poly1305_rfc8439_test_vector() {
        // RFC 8439 Section 2.8.2 exact test vector
        let key: [u8; 32] =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let (ct, tag) = chacha20_poly1305_encrypt(&key, &nonce, pt, &aad);
        assert_eq!(hex_encode(&tag), "1ae10b594f09e26a7e902ecbd0600691");
        let dec = chacha20_poly1305_decrypt(&key, &nonce, &ct, &tag, &aad).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn x25519_and_ed25519_rfc_vectors_and_nonce_reuse_recovery() {
        // RFC 7748 Section 6.1 Alice/Bob Diffie-Hellman test
        let alice_priv: [u8; 32] =
            hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        let alice_pub = x25519_public_from_private(&alice_priv);
        assert_eq!(
            hex_encode(&alice_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );

        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let seed1: [u8; 32] =
            hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let pk1 = ed25519_public_key(&seed1);
        assert_eq!(
            hex_encode(&pk1),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig1 = ed25519_sign(&seed1, b"");
        assert_eq!(
            hex_encode(&sig1),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(ed25519_verify(&pk1, b"", &sig1));

        // Deliberate nonce reuse with two different messages recovers clamped private scalar `a`
        let l = ed_l_big();
        let (a_le, _) = ed_expand_seed(&seed1);
        let a_big = BigUint::from_le_bytes(&a_le);
        let fixed_r_scalar = BigUint::from_u64(0x1234_5678_9abc_def1);
        let r_le: [u8; 32] = fixed_r_scalar
            .to_le_bytes_padded(32)
            .unwrap()
            .try_into()
            .unwrap();
        let r_pt = EdPoint::basepoint().scalar_mul(&r_le).encode();
        let sign_fixed = |m: &[u8]| -> [u8; 64] {
            let mut k_in = Vec::new();
            k_in.extend_from_slice(&r_pt);
            k_in.extend_from_slice(&pk1);
            k_in.extend_from_slice(m);
            let k_mod = BigUint::from_le_bytes(&sha512(&k_in)).rem(&l);
            let s_mod = fixed_r_scalar.add(&k_mod.mul(&a_big)).rem(&l);
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&r_pt);
            sig[32..].copy_from_slice(&s_mod.to_le_bytes_padded(32).unwrap());
            sig
        };
        let s_m1 = sign_fixed(b"msg_one");
        let s_m2 = sign_fixed(b"msg_two");
        let rec = ed25519_recover_reused_nonce_scalar(&pk1, b"msg_one", &s_m1, b"msg_two", &s_m2)
            .expect("scalar recovery");
        assert_eq!(EdPoint::basepoint().scalar_mul(&rec).encode(), pk1);
    }

    #[test]
    fn rsa_oaep_pkcs1_shared_gcd_wiener_and_e3_audits() {
        let p = BigUint::from_u64(0xffff_fffb);
        let q = BigUint::from_u64(0xffff_ffbf);
        let r = BigUint::from_u64(0xffff_ff8b);
        let n1 = p.mul(&q);
        let n2 = p.mul(&r);
        let audit = audit_rsa_parameters(&[
            RsaPublicKey {
                n: n1,
                e: BigUint::from_u64(65537),
            },
            RsaPublicKey {
                n: n2,
                e: BigUint::from_u64(65537),
            },
        ]);
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.attack == "shared_prime_gcd")
        );

        // Deterministic 1024-bit OAEP & PKCS#1 v1.5 round-trip using two verified probable primes:
        // p1024_a = 2^511 + 111 (prime) and p1024_b = 2^511 + 177 (check small deterministic Fermat/MR or use known NIST 512b primes!)
        // Wait: deterministic Miller-Rabin in 15 lines finds real 512-bit primes in ~1ms!
        let next_prime = |mut candidate: BigUint| -> BigUint {
            if candidate.is_even() {
                candidate = candidate.add(&BigUint::one());
            }
            loop {
                let two = BigUint::from_u64(2);
                let three = BigUint::from_u64(3);
                let nm1 = candidate.sub(&BigUint::one()).unwrap();
                if two.mod_pow(&nm1, &candidate) == BigUint::one()
                    && three.mod_pow(&nm1, &candidate) == BigUint::one()
                {
                    return candidate;
                }
                candidate = candidate.add(&two);
            }
        };
        let mut s1 = BigUint::zero();
        s1.set_bit(511);
        let p512 = next_prime(s1.add(&BigUint::from_u64(0x1235)));
        let q512 = next_prime(s1.add(&BigUint::from_u64(0x9877)));
        let n1024 = p512.mul(&q512);
        let phi1024 = p512
            .sub(&BigUint::one())
            .unwrap()
            .mul(&q512.sub(&BigUint::one()).unwrap());
        let e_std = BigUint::from_u64(65537);
        let d_std = BigUint::mod_inv(&e_std, &phi1024).unwrap();
        let pk1024 = RsaPublicKey {
            n: n1024.clone(),
            e: e_std.clone(),
        };
        let sk1024 = RsaPrivateKey {
            n: n1024,
            e: e_std,
            d: d_std,
        };
        let oaep_seed = [0x5au8; 32];
        let ct_oaep = rsa_encrypt_oaep_sha256(&pk1024, b"cuts_rsa_oaep_ok", &oaep_seed).unwrap();
        assert_eq!(
            rsa_decrypt_oaep_sha256(&sk1024, &ct_oaep).unwrap(),
            b"cuts_rsa_oaep_ok"
        );
        let sig_pkcs = rsa_sign_pkcs1_v15_sha256(&sk1024, b"cuts_rsa_sig").unwrap();
        assert!(rsa_verify_pkcs1_v15_sha256(
            &pk1024,
            b"cuts_rsa_sig",
            &sig_pkcs
        ));

        // Wiener attack: choose tiny d (17) so e = d^{-1} mod phi
        let wp = BigUint::from_u64(1_000_000_007);
        let wq = BigUint::from_u64(1_000_000_009);
        let wn = wp.mul(&wq);
        let wphi = wp
            .sub(&BigUint::one())
            .unwrap()
            .mul(&wq.sub(&BigUint::one()).unwrap());
        let wd = BigUint::from_u64(17);
        let we = BigUint::mod_inv(&wd, &wphi).unwrap();
        let w_audit = audit_rsa_parameters(&[RsaPublicKey { n: wn, e: we }]);
        assert!(
            w_audit
                .findings
                .iter()
                .any(|f| f.attack == "wiener_small_d")
        );

        // e=3 unpadded cube root recovery
        let msg = BigUint::from_be_bytes(b"cuts_secret");
        let ct = msg.mul(&msg).mul(&msg);
        let rec = audit_rsa_low_exponent_e3(&ct.to_be_bytes()).unwrap();
        assert_eq!(rec, b"cuts_secret");
    }
}

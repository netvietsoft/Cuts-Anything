//! Exact 256-bit `secp256k1` arithmetic, ECDSA signature inspection (`ecrecover`,
//! Low-S, ASN.1 DER & Compact `(r, s, v)`, reused-nonce private-key recovery),
//! fast single-pass binary crypto constant detection, and bounded emulator I/O oracle.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use object::{Object, ObjectSymbol, SymbolKind};
use serde::Serialize;

use crate::crypto_hash::{
    DigestOracleHit, hex_decode, hex_encode, keccak256_raw, match_known_digest, sha256,
};
use crate::emulate::{self, ArgSpec, Limits, Render, Request, UnknownCalls, View};
use crate::image::Image;

/// 256-bit unsigned integer stored in little-endian 64-bit limbs (`[l0, l1, l2, l3]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

/// secp256k1 field prime: p = 2^256 - 2^32 - 977.
pub const SECP_P: U256 = U256([
    0xffff_fffe_ffff_fc2f,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);

/// secp256k1 curve order n.
pub const SECP_N: U256 = U256([
    0xbfd2_5e8c_d036_4141,
    0xbaae_dce6_af48_a03b,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
]);

/// (SECP_N - 1) / 2 (Low-S boundary per BIP-62 / EIP-2).
pub const SECP_HALF_N: U256 = U256([
    0xdfe9_2f46_681b_20a0,
    0x5d57_6e73_57a4_501d,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);

pub const SECP_GX: U256 = U256([
    0x59f2_815b_16f8_1798,
    0x029b_fcdb_2dce_28d9,
    0x55a0_6295_ce87_0b07,
    0x79be_667e_f9dc_bbac,
]);

pub const SECP_GY: U256 = U256([
    0x9c47_d08f_fb10_d4b8,
    0xfd17_b448_a685_5419,
    0x5da4_fbfc_0e11_08a8,
    0x483a_da77_26a3_c465,
]);

/// (SECP_P + 1) / 4 for square root mod p (since p == 3 mod 4).
const SECP_SQRT_EXP: U256 = U256([
    0xffff_ffff_bfff_ff0c,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    pub fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let off = (3 - i) * 8;
            limbs[i] = u64::from_be_bytes(bytes[off..off + 8].try_into().expect("8 bytes"));
        }
        Self(limbs)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let off = (3 - i) * 8;
            out[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.to_be_bytes())
    }

    pub fn from_hex(text: &str) -> Result<Self> {
        let raw = hex_decode(text)?;
        ensure!(raw.len() <= 32, "256-bit integer exceeds 32 bytes");
        let mut padded = [0u8; 32];
        padded[32 - raw.len()..].copy_from_slice(&raw);
        Ok(Self::from_be_bytes(&padded))
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn is_even(&self) -> bool {
        self.0[0] & 1 == 0
    }

    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        (self.0[idx / 64] >> (idx % 64)) & 1 == 1
    }

    pub fn bit_len(&self) -> usize {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return i * 64 + (64 - self.0[i].leading_zeros() as usize);
            }
        }
        0
    }

    pub fn add_raw(&self, rhs: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, limb) in out.iter_mut().enumerate() {
            let t = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            *limb = t as u64;
            carry = t >> 64;
        }
        (Self(out), carry != 0)
    }

    pub fn sub_raw(&self, rhs: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for (i, limb) in out.iter_mut().enumerate() {
            let t = i128::from(self.0[i]) - i128::from(rhs.0[i]) - borrow;
            if t < 0 {
                *limb = (t + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                *limb = t as u64;
                borrow = 0;
            }
        }
        (Self(out), borrow != 0)
    }

    pub fn shl1(&self) -> (Self, bool) {
        let top = (self.0[3] >> 63) != 0;
        let out = [
            self.0[0] << 1,
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ];
        (Self(out), top)
    }
}

pub fn mod_add(a: &U256, b: &U256, m: &U256) -> U256 {
    let (sum, carry) = a.add_raw(b);
    if carry || sum >= *m {
        sum.sub_raw(m).0
    } else {
        sum
    }
}

pub fn mod_sub(a: &U256, b: &U256, m: &U256) -> U256 {
    let (diff, borrow) = a.sub_raw(b);
    if borrow { diff.add_raw(m).0 } else { diff }
}

/// Reduces `a` modulo `m` via exact bit shift-and-subtract (used for general 256-bit modulus).
pub fn mod_mul(a: &U256, b: &U256, m: &U256) -> U256 {
    if m.is_zero() || a.is_zero() || b.is_zero() {
        return U256::ZERO;
    }
    let mut res = U256::ZERO;
    let b_mod = mod_sub(b, &U256::ZERO, m);
    let b_norm = if b_mod >= *m {
        b_mod.sub_raw(m).0
    } else {
        b_mod
    };
    for idx in (0..a.bit_len()).rev() {
        res = mod_add(&res, &res, m);
        if a.bit(idx) {
            res = mod_add(&res, &b_norm, m);
        }
    }
    res
}

fn mul_wide(a: &U256, b: &U256) -> [u64; 8] {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let t = u128::from(prod[i + j]) + u128::from(a.0[i]) * u128::from(b.0[j]) + carry;
            prod[i + j] = t as u64;
            carry = t >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    prod
}

/// Fast exact Solinas multiplication modulo `SECP_P` (`2^256 == 2^32 + 977 mod p`).
pub fn fp_mul(a: &U256, b: &U256) -> U256 {
    const C: u128 = (1u128 << 32) + 977;
    let prod = mul_wide(a, b);
    let mut acc = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..4 {
        let t = u128::from(prod[i]) + u128::from(prod[i + 4]) * C + carry;
        acc[i] = t as u64;
        carry = t >> 64;
    }
    acc[4] = carry as u64;

    let mut carry2 = u128::from(acc[4]) * C;
    let mut out = [0u64; 4];
    for i in 0..4 {
        let t = u128::from(acc[i]) + carry2;
        out[i] = t as u64;
        carry2 = t >> 64;
    }
    if carry2 > 0 {
        let mut c = carry2 * C;
        for limb in &mut out {
            let t = u128::from(*limb) + c;
            *limb = t as u64;
            c = t >> 64;
        }
        if c > 0 {
            let mut c2 = c * C;
            for limb in &mut out {
                let t = u128::from(*limb) + c2;
                *limb = t as u64;
                c2 = t >> 64;
            }
        }
    }
    let mut res = U256(out);
    while res >= SECP_P {
        res = res.sub_raw(&SECP_P).0;
    }
    res
}

#[inline]
pub fn fp_add(a: &U256, b: &U256) -> U256 {
    mod_add(a, b, &SECP_P)
}

#[inline]
pub fn fp_sub(a: &U256, b: &U256) -> U256 {
    mod_sub(a, b, &SECP_P)
}

#[inline]
pub fn fp_sqr(a: &U256) -> U256 {
    fp_mul(a, a)
}

pub fn fp_pow(base: &U256, exp: &U256) -> U256 {
    let mut res = U256::ONE;
    let mut cur = *base;
    let bits = exp.bit_len();
    for i in 0..bits {
        if exp.bit(i) {
            res = fp_mul(&res, &cur);
        }
        if i + 1 < bits {
            cur = fp_sqr(&cur);
        }
    }
    res
}

pub fn fp_inv(a: &U256) -> Option<U256> {
    if a.is_zero() {
        return None;
    }
    let p_minus_2 = SECP_P.sub_raw(&U256::from_u128(2)).0;
    Some(fp_pow(a, &p_minus_2))
}

pub fn fp_sqrt(a: &U256) -> Option<U256> {
    let root = fp_pow(a, &SECP_SQRT_EXP);
    (fp_sqr(&root) == *a).then_some(root)
}

#[inline]
pub fn fn_add(a: &U256, b: &U256) -> U256 {
    mod_add(a, b, &SECP_N)
}

#[inline]
pub fn fn_sub(a: &U256, b: &U256) -> U256 {
    mod_sub(a, b, &SECP_N)
}

#[inline]
pub fn fn_mul(a: &U256, b: &U256) -> U256 {
    mod_mul(a, b, &SECP_N)
}

pub fn fn_inv(a: &U256) -> Option<U256> {
    if a.is_zero() {
        return None;
    }
    let exp = SECP_N.sub_raw(&U256::from_u128(2)).0;
    let mut res = U256::ONE;
    let mut cur = *a;
    let bits = exp.bit_len();
    for i in 0..bits {
        if exp.bit(i) {
            res = fn_mul(&res, &cur);
        }
        if i + 1 < bits {
            cur = fn_mul(&cur, &cur);
        }
    }
    Some(res)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecpPoint {
    pub x: U256,
    pub y: U256,
    pub infinity: bool,
}

impl SecpPoint {
    pub const INFINITY: Self = Self {
        x: U256::ZERO,
        y: U256::ZERO,
        infinity: true,
    };

    pub const GENERATOR: Self = Self {
        x: SECP_GX,
        y: SECP_GY,
        infinity: false,
    };

    pub fn is_on_curve(&self) -> bool {
        if self.infinity {
            return true;
        }
        if self.x >= SECP_P || self.y >= SECP_P {
            return false;
        }
        let y2 = fp_sqr(&self.y);
        let x3 = fp_mul(&fp_sqr(&self.x), &self.x);
        let rhs = fp_add(&x3, &U256::from_u128(7));
        y2 == rhs
    }

    pub fn to_compressed(&self) -> Option<[u8; 33]> {
        if self.infinity {
            return None;
        }
        let mut out = [0u8; 33];
        out[0] = if self.y.is_even() { 0x02 } else { 0x03 };
        out[1..33].copy_from_slice(&self.x.to_be_bytes());
        Some(out)
    }

    pub fn to_uncompressed(&self) -> Option<[u8; 65]> {
        if self.infinity {
            return None;
        }
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&self.x.to_be_bytes());
        out[33..65].copy_from_slice(&self.y.to_be_bytes());
        Some(out)
    }

    pub fn eth_address_hex(&self) -> Option<String> {
        let uncompressed = self.to_uncompressed()?;
        let hash = keccak256_raw(&uncompressed[1..]);
        Some(format!("0x{}", hex_encode(&hash[12..32])))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            33 if bytes[0] == 0x02 || bytes[0] == 0x03 => {
                let x = U256::from_be_bytes(bytes[1..33].try_into().expect("32 bytes"));
                ensure!(x < SECP_P, "pubkey x out of range");
                let x3_7 = fp_add(&fp_mul(&fp_sqr(&x), &x), &U256::from_u128(7));
                let mut y = fp_sqrt(&x3_7)
                    .ok_or_else(|| anyhow::anyhow!("compressed pubkey x not on secp256k1"))?;
                let want_odd = bytes[0] == 0x03;
                if y.is_even() == want_odd {
                    y = fp_sub(&SECP_P, &y);
                }
                Ok(Self {
                    x,
                    y,
                    infinity: false,
                })
            }
            65 if bytes[0] == 0x04 => {
                let x = U256::from_be_bytes(bytes[1..33].try_into().expect("32 bytes"));
                let y = U256::from_be_bytes(bytes[33..65].try_into().expect("32 bytes"));
                let pt = Self {
                    x,
                    y,
                    infinity: false,
                };
                ensure!(pt.is_on_curve(), "uncompressed pubkey not on secp256k1");
                Ok(pt)
            }
            _ => bail!(
                "expected 33-byte compressed (02/03) or 65-byte uncompressed (04) secp256k1 public key"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct JacPoint {
    x: U256,
    y: U256,
    z: U256,
    infinity: bool,
}

impl JacPoint {
    const INFINITY: Self = Self {
        x: U256::ONE,
        y: U256::ONE,
        z: U256::ZERO,
        infinity: true,
    };

    fn from_affine(p: &SecpPoint) -> Self {
        if p.infinity {
            Self::INFINITY
        } else {
            Self {
                x: p.x,
                y: p.y,
                z: U256::ONE,
                infinity: false,
            }
        }
    }

    fn to_affine(self) -> SecpPoint {
        if self.infinity || self.z.is_zero() {
            return SecpPoint::INFINITY;
        }
        let Some(z_inv) = fp_inv(&self.z) else {
            return SecpPoint::INFINITY;
        };
        let z2 = fp_sqr(&z_inv);
        let z3 = fp_mul(&z2, &z_inv);
        SecpPoint {
            x: fp_mul(&self.x, &z2),
            y: fp_mul(&self.y, &z3),
            infinity: false,
        }
    }
}

fn jac_double(p: &JacPoint) -> JacPoint {
    if p.infinity || p.y.is_zero() {
        return JacPoint::INFINITY;
    }
    // a = 0 on secp256k1: M = 3*X^2, S = 4*X*Y^2, X' = M^2 - 2*S, Y' = M*(S - X') - 8*Y^4, Z' = 2*Y*Z
    let y2 = fp_sqr(&p.y);
    let xy2 = fp_mul(&p.x, &y2);
    let xy2_2 = fp_add(&xy2, &xy2);
    let s = fp_add(&xy2_2, &xy2_2);

    let x2 = fp_sqr(&p.x);
    let m = fp_add(&fp_add(&x2, &x2), &x2);

    let x3 = fp_sub(&fp_sqr(&m), &fp_add(&s, &s));

    let y4 = fp_sqr(&y2);
    let y4_2 = fp_add(&y4, &y4);
    let y4_4 = fp_add(&y4_2, &y4_2);
    let y4_8 = fp_add(&y4_4, &y4_4);
    let y3 = fp_sub(&fp_mul(&m, &fp_sub(&s, &x3)), &y4_8);

    let yz = fp_mul(&p.y, &p.z);
    let z3 = fp_add(&yz, &yz);

    JacPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn jac_add(p: &JacPoint, q: &JacPoint) -> JacPoint {
    if p.infinity {
        return *q;
    }
    if q.infinity {
        return *p;
    }
    let z1z1 = fp_sqr(&p.z);
    let z2z2 = fp_sqr(&q.z);
    let u1 = fp_mul(&p.x, &z2z2);
    let u2 = fp_mul(&q.x, &z1z1);
    let s1 = fp_mul(&p.y, &fp_mul(&q.z, &z2z2));
    let s2 = fp_mul(&q.y, &fp_mul(&p.z, &z1z1));

    if u1 == u2 {
        if s1 != s2 {
            return JacPoint::INFINITY;
        }
        return jac_double(p);
    }

    let h = fp_sub(&u2, &u1);
    let i_val = fp_sqr(&fp_add(&h, &h));
    let j = fp_mul(&h, &i_val);
    let s_diff = fp_sub(&s2, &s1);
    let r = fp_add(&s_diff, &s_diff);
    let v = fp_mul(&u1, &i_val);

    let x3 = fp_sub(&fp_sub(&fp_sqr(&r), &j), &fp_add(&v, &v));
    let s1j = fp_mul(&s1, &j);
    let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_add(&s1j, &s1j));
    let z12 = fp_add(&p.z, &q.z);
    let z3 = fp_mul(&fp_sub(&fp_sub(&fp_sqr(&z12), &z1z1), &z2z2), &h);

    JacPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

/// Scalar multiplication `Q = k * P` on `secp256k1`.
pub fn scalar_mul(k: &U256, p: &SecpPoint) -> SecpPoint {
    if k.is_zero() || p.infinity {
        return SecpPoint::INFINITY;
    }
    let base = JacPoint::from_affine(p);
    let mut acc = JacPoint::INFINITY;
    for i in (0..k.bit_len()).rev() {
        acc = jac_double(&acc);
        if k.bit(i) {
            acc = jac_add(&acc, &base);
        }
    }
    acc.to_affine()
}

pub fn point_add_affine(p: &SecpPoint, q: &SecpPoint) -> SecpPoint {
    jac_add(&JacPoint::from_affine(p), &JacPoint::from_affine(q)).to_affine()
}

#[derive(Debug, Clone)]
pub struct ParsedSignature {
    pub r: U256,
    pub s: U256,
    pub recid: Option<u8>,
    pub encoding: &'static str,
    pub strict_der: bool,
}

fn parse_der_int(bytes: &[u8], pos: &mut usize) -> Result<([u8; 32], bool)> {
    ensure!(*pos + 2 <= bytes.len(), "truncated DER integer header");
    ensure!(bytes[*pos] == 0x02, "expected DER INTEGER tag 0x02");
    *pos += 1;
    let len = usize::from(bytes[*pos]);
    *pos += 1;
    ensure!(
        len >= 1 && *pos + len <= bytes.len(),
        "invalid DER integer length"
    );
    let raw = &bytes[*pos..*pos + len];
    *pos += len;

    let mut strict = true;
    if raw[0] & 0x80 != 0 {
        strict = false;
    }
    if len > 1 && raw[0] == 0x00 && raw[1] & 0x80 == 0 {
        strict = false;
    }
    let stripped = if raw.len() > 1 && raw[0] == 0x00 {
        &raw[1..]
    } else {
        raw
    };
    ensure!(stripped.len() <= 32, "DER integer exceeds 32 bytes");
    let mut padded = [0u8; 32];
    padded[32 - stripped.len()..].copy_from_slice(stripped);
    Ok((padded, strict))
}

pub fn parse_signature_hex(sig_hex: &str) -> Result<ParsedSignature> {
    let raw = hex_decode(sig_hex)?;
    if raw.len() == 64 || raw.len() == 65 {
        let r = U256::from_be_bytes(raw[0..32].try_into().expect("32 bytes"));
        let s = U256::from_be_bytes(raw[32..64].try_into().expect("32 bytes"));
        let recid = raw.get(64).map(|&v| if v >= 27 { v - 27 } else { v });
        return Ok(ParsedSignature {
            r,
            s,
            recid,
            encoding: if raw.len() == 65 {
                "compact65"
            } else {
                "compact64"
            },
            strict_der: false,
        });
    }
    ensure!(
        raw.len() >= 8 && raw[0] == 0x30,
        "signature must be 64/65-byte compact hex or ASN.1 DER (0x30)"
    );
    let seq_len = usize::from(raw[1]);
    let strict_len = seq_len + 2 == raw.len();
    ensure!(seq_len + 2 <= raw.len(), "truncated ASN.1 DER sequence");
    let mut pos = 2usize;
    let (rb, r_strict) = parse_der_int(&raw[..2 + seq_len], &mut pos)?;
    let (sb, s_strict) = parse_der_int(&raw[..2 + seq_len], &mut pos)?;
    let exact_end = pos == 2 + seq_len && strict_len;
    Ok(ParsedSignature {
        r: U256::from_be_bytes(&rb),
        s: U256::from_be_bytes(&sb),
        recid: None,
        encoding: "der",
        strict_der: r_strict && s_strict && exact_end,
    })
}

pub fn parse_msg_hash_hex(hex_str: &str) -> Result<[u8; 32]> {
    let raw = hex_decode(hex_str)?;
    ensure!(
        raw.len() == 32,
        "message hash must be exactly 32 bytes (64 hex chars)"
    );
    Ok(raw.try_into().expect("32 bytes"))
}

pub fn ecdsa_verify(pubkey: &SecpPoint, msg_hash: &[u8; 32], r: &U256, s: &U256) -> bool {
    if !pubkey.is_on_curve()
        || pubkey.infinity
        || r.is_zero()
        || *r >= SECP_N
        || s.is_zero()
        || *s >= SECP_N
    {
        return false;
    }
    let Some(w) = fn_inv(s) else {
        return false;
    };
    let z = U256::from_be_bytes(msg_hash);
    let u1 = fn_mul(&z, &w);
    let u2 = fn_mul(r, &w);
    let pt = point_add_affine(
        &scalar_mul(&u1, &SecpPoint::GENERATOR),
        &scalar_mul(&u2, pubkey),
    );
    if pt.infinity {
        return false;
    }
    let rx = if pt.x >= SECP_N {
        pt.x.sub_raw(&SECP_N).0
    } else {
        pt.x
    };
    rx == *r
}

pub fn ecdsa_recover(msg_hash: &[u8; 32], r: &U256, s: &U256, recid: u8) -> Option<SecpPoint> {
    let rec = if recid >= 27 { recid - 27 } else { recid };
    if rec > 3 || r.is_zero() || *r >= SECP_N || s.is_zero() || *s >= SECP_N {
        return None;
    }
    let x = if rec & 2 != 0 {
        let cand = r.add_raw(&SECP_N);
        if cand.1 || cand.0 >= SECP_P {
            return None;
        }
        cand.0
    } else {
        *r
    };
    let rhs = fp_add(&fp_mul(&fp_sqr(&x), &x), &U256::from_u128(7));
    let mut y = fp_sqrt(&rhs)?;
    let want_odd = rec & 1 != 0;
    if y.is_even() == want_odd {
        y = fp_sub(&SECP_P, &y);
    }
    let r_pt = SecpPoint {
        x,
        y,
        infinity: false,
    };
    let r_inv = fn_inv(r)?;
    let z = U256::from_be_bytes(msg_hash);
    let neg_z = if z.is_zero() {
        U256::ZERO
    } else {
        let zm = if z >= SECP_N { z.sub_raw(&SECP_N).0 } else { z };
        if zm.is_zero() {
            U256::ZERO
        } else {
            SECP_N.sub_raw(&zm).0
        }
    };
    let u1 = fn_mul(&neg_z, &r_inv);
    let u2 = fn_mul(s, &r_inv);
    let q = point_add_affine(
        &scalar_mul(&u1, &SecpPoint::GENERATOR),
        &scalar_mul(&u2, &r_pt),
    );
    (!q.infinity && ecdsa_verify(&q, msg_hash, r, s)).then_some(q)
}

#[derive(Debug, Clone, Serialize)]
pub struct NonceReuseRecovery {
    pub nonce_k: String,
    pub private_key: String,
    pub public_key_compressed: String,
    pub public_key_uncompressed: String,
    pub eth_address: String,
    pub flipped_low_s_pair: bool,
}

/// Recovers the ECDSA private key `d` and nonce `k` when two signatures share the same `r`.
/// Checks both `s1 - s2` and `s1 + s2` in case one signature underwent Low-S normalization.
pub fn recover_privkey_from_reused_nonce(
    z1_bytes: &[u8; 32],
    r: &U256,
    s1: &U256,
    z2_bytes: &[u8; 32],
    s2: &U256,
) -> Option<NonceReuseRecovery> {
    if r.is_zero() || *r >= SECP_N || s1.is_zero() || *s1 >= SECP_N || s2.is_zero() || *s2 >= SECP_N
    {
        return None;
    }
    let z1 = {
        let v = U256::from_be_bytes(z1_bytes);
        if v >= SECP_N { v.sub_raw(&SECP_N).0 } else { v }
    };
    let z2 = {
        let v = U256::from_be_bytes(z2_bytes);
        if v >= SECP_N { v.sub_raw(&SECP_N).0 } else { v }
    };
    let z_diff = fn_sub(&z1, &z2);
    if z_diff.is_zero() {
        return None;
    }
    let r_inv = fn_inv(r)?;

    for (flipped, s_cand) in [(false, *s2), (true, fn_sub(&SECP_N, s2))] {
        let s_diff = fn_sub(s1, &s_cand);
        let Some(s_diff_inv) = fn_inv(&s_diff) else {
            continue;
        };
        let k = fn_mul(&z_diff, &s_diff_inv);
        let k_pt = scalar_mul(&k, &SecpPoint::GENERATOR);
        let rx = if k_pt.x >= SECP_N {
            k_pt.x.sub_raw(&SECP_N).0
        } else {
            k_pt.x
        };
        if rx != *r {
            continue;
        }
        let d = fn_mul(&fn_sub(&fn_mul(s1, &k), &z1), &r_inv);
        if d.is_zero() {
            continue;
        }
        let pub_pt = scalar_mul(&d, &SecpPoint::GENERATOR);
        if !ecdsa_verify(&pub_pt, z1_bytes, r, s1) {
            continue;
        }
        return Some(NonceReuseRecovery {
            nonce_k: k.to_hex(),
            private_key: d.to_hex(),
            public_key_compressed: hex_encode(&pub_pt.to_compressed()?),
            public_key_uncompressed: hex_encode(&pub_pt.to_uncompressed()?),
            eth_address: pub_pt.eth_address_hex()?,
            flipped_low_s_pair: flipped,
        });
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct Secp256k1CheckReport {
    pub status: &'static str,
    pub encoding: &'static str,
    pub strict_der: bool,
    pub r: String,
    pub s: String,
    pub in_valid_range: bool,
    pub is_low_s: bool,
    pub normalized_low_s: String,
    pub signature_valid: Option<bool>,
    pub recovered_pubkey_compressed: Option<String>,
    pub recovered_pubkey_uncompressed: Option<String>,
    pub eth_address: Option<String>,
    pub pubkey_sha256: Option<String>,
    pub nonce_reuse_recovery: Option<NonceReuseRecovery>,
}

pub fn check_secp256k1_signature(
    msg_hash_hex: &str,
    sig_hex: &str,
    pubkey_hex: Option<&str>,
    recid_opt: Option<u8>,
    second_msg_hash_hex: Option<&str>,
    second_sig_hex: Option<&str>,
) -> Result<Secp256k1CheckReport> {
    let msg_hash = parse_msg_hash_hex(msg_hash_hex)?;
    let parsed = parse_signature_hex(sig_hex)?;
    let in_valid_range =
        !parsed.r.is_zero() && parsed.r < SECP_N && !parsed.s.is_zero() && parsed.s < SECP_N;
    let is_low_s = in_valid_range && parsed.s <= SECP_HALF_N;
    let normalized_s = if !in_valid_range {
        parsed.s
    } else if parsed.s <= SECP_HALF_N {
        parsed.s
    } else {
        SECP_N.sub_raw(&parsed.s).0
    };

    let mut signature_valid = None;
    let mut recovered_pt = None;
    if let Some(pk_hex) = pubkey_hex {
        let pk_bytes = hex_decode(pk_hex)?;
        let pk = SecpPoint::from_bytes(&pk_bytes)?;
        signature_valid = Some(ecdsa_verify(&pk, &msg_hash, &parsed.r, &parsed.s));
        recovered_pt = Some(pk);
    } else if let Some(recid) = recid_opt.or(parsed.recid) {
        recovered_pt = ecdsa_recover(&msg_hash, &parsed.r, &parsed.s, recid);
        signature_valid = Some(recovered_pt.is_some());
    }

    let nonce_reuse_recovery =
        if let (Some(h2_hex), Some(s2_hex)) = (second_msg_hash_hex, second_sig_hex) {
            let h2 = parse_msg_hash_hex(h2_hex)?;
            let p2 = parse_signature_hex(s2_hex)?;
            if p2.r == parsed.r {
                recover_privkey_from_reused_nonce(&msg_hash, &parsed.r, &parsed.s, &h2, &p2.s)
            } else {
                None
            }
        } else {
            None
        };

    Ok(Secp256k1CheckReport {
        status: "complete",
        encoding: parsed.encoding,
        strict_der: parsed.strict_der,
        r: parsed.r.to_hex(),
        s: parsed.s.to_hex(),
        in_valid_range,
        is_low_s,
        normalized_low_s: normalized_s.to_hex(),
        signature_valid,
        recovered_pubkey_compressed: recovered_pt
            .and_then(|p| p.to_compressed())
            .map(|b| hex_encode(&b)),
        recovered_pubkey_uncompressed: recovered_pt
            .and_then(|p| p.to_uncompressed())
            .map(|b| hex_encode(&b)),
        eth_address: recovered_pt.and_then(|p| p.eth_address_hex()),
        pubkey_sha256: recovered_pt
            .and_then(|p| p.to_compressed())
            .map(|b| hex_encode(&sha256(&b))),
        nonce_reuse_recovery,
    })
}

// ---------------------------------------------------------------------------
// Fast single-pass binary crypto constant scanner & bounded emulator oracle
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct CryptoHit {
    pub algorithm: &'static str,
    pub label: &'static str,
    pub file_offset: String,
    pub virtual_address: Option<String>,
    pub function: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmulatedCryptoMatch {
    pub function: String,
    pub address: String,
    pub hit: DigestOracleHit,
}

#[derive(Debug, Clone, Serialize)]
pub struct CryptoScanReport {
    pub status: &'static str,
    pub file_size: u64,
    pub format: String,
    pub architecture: String,
    pub summary_algorithms: Vec<&'static str>,
    pub hits: Vec<CryptoHit>,
    pub emulated_matches: Vec<EmulatedCryptoMatch>,
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pqc_hits: Vec<crate::pqc_crypto::PqcSignatureHit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantum_readiness: Option<crate::pqc_crypto::QuantumReadinessMatrix>,
}

struct ConstSignature {
    algorithm: &'static str,
    label: &'static str,
    bytes: Vec<u8>,
}

fn known_crypto_signatures() -> Vec<ConstSignature> {
    let mut sigs = Vec::new();
    let mut add_be_and_le = |algorithm: &'static str, label: &'static str, be: [u8; 32]| {
        sigs.push(ConstSignature {
            algorithm,
            label,
            bytes: be.to_vec(),
        });
        let mut le = be;
        le.reverse();
        sigs.push(ConstSignature {
            algorithm,
            label,
            bytes: le.to_vec(),
        });
    };

    // secp256k1 constants (BE & LE)
    add_be_and_le("secp256k1", "field_prime_p", SECP_P.to_be_bytes());
    add_be_and_le("secp256k1", "curve_order_n", SECP_N.to_be_bytes());
    add_be_and_le("secp256k1", "generator_Gx", SECP_GX.to_be_bytes());
    add_be_and_le("secp256k1", "generator_Gy", SECP_GY.to_be_bytes());

    // NIST P-256 prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
    let p256_p = hex_decode("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
        .expect("valid hex")
        .try_into()
        .expect("32 bytes");
    add_be_and_le("p256", "field_prime_p", p256_p);

    // Curve25519 prime p = 2^255 - 19
    let c25519_p = hex_decode("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
        .expect("valid hex")
        .try_into()
        .expect("32 bytes");
    add_be_and_le("curve25519", "field_prime_p", c25519_p);

    // AES forward S-box prefix (16 bytes)
    sigs.push(ConstSignature {
        algorithm: "aes",
        label: "sbox_fwd",
        bytes: vec![
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ],
    });
    // AES inverse S-box prefix (16 bytes)
    sigs.push(ConstSignature {
        algorithm: "aes",
        label: "sbox_inv",
        bytes: vec![
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3,
            0xd7, 0xfb,
        ],
    });
    // ChaCha20 constant
    sigs.push(ConstSignature {
        algorithm: "chacha20",
        label: "sigma_expand_32_byte_k",
        bytes: b"expand 32-byte k".to_vec(),
    });

    // SHA-256 round constants K[0..4] in LE and BE
    let sha256_k: [u32; 4] = [0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5];
    let sha256_le: Vec<u8> = sha256_k.iter().flat_map(|w| w.to_le_bytes()).collect();
    let sha256_be: Vec<u8> = sha256_k.iter().flat_map(|w| w.to_be_bytes()).collect();
    sigs.push(ConstSignature {
        algorithm: "sha256",
        label: "K256_table_le",
        bytes: sha256_le,
    });
    sigs.push(ConstSignature {
        algorithm: "sha256",
        label: "K256_table_be",
        bytes: sha256_be,
    });

    // SHA-512 K[0..2]
    let sha512_k: [u64; 2] = [0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd];
    sigs.push(ConstSignature {
        algorithm: "sha512",
        label: "K512_table_le",
        bytes: sha512_k.iter().flat_map(|w| w.to_le_bytes()).collect(),
    });
    sigs.push(ConstSignature {
        algorithm: "sha512",
        label: "K512_table_be",
        bytes: sha512_k.iter().flat_map(|w| w.to_be_bytes()).collect(),
    });

    // BLAKE2b IV[0..2]
    let blake2_iv: [u64; 2] = [0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b];
    sigs.push(ConstSignature {
        algorithm: "blake2b",
        label: "IV_table_le",
        bytes: blake2_iv.iter().flat_map(|w| w.to_le_bytes()).collect(),
    });

    // Keccak-f[1600] RC[1..3]
    let keccak_rc: [u64; 2] = [0x0000_0000_0000_8082, 0x8000_0000_0000_808a];
    sigs.push(ConstSignature {
        algorithm: "keccak-sha3",
        label: "RC_table_le",
        bytes: keccak_rc.iter().flat_map(|w| w.to_le_bytes()).collect(),
    });

    // MD5 T[0..4] LE
    let md5_t: [u32; 4] = [0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee];
    sigs.push(ConstSignature {
        algorithm: "md5",
        label: "T_table_le",
        bytes: md5_t.iter().flat_map(|w| w.to_le_bytes()).collect(),
    });

    sigs
}

pub fn scan_crypto_bytes(bytes: &[u8]) -> Vec<(&'static str, &'static str, usize)> {
    const MAX_HITS: usize = 512;
    let sigs = known_crypto_signatures();
    // Build a tiny 256-entry bucket index on first byte of each signature so a 100 MB
    // binary completes in one fast linear pass without checking unrelated signatures.
    let mut by_first: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (idx, sig) in sigs.iter().enumerate() {
        if let Some(&b0) = sig.bytes.first() {
            by_first[usize::from(b0)].push(idx);
        }
    }

    let mut found = Vec::new();
    let len = bytes.len();
    for pos in 0..len {
        let bucket = &by_first[usize::from(bytes[pos])];
        if bucket.is_empty() {
            continue;
        }
        for &idx in bucket {
            let sig = &sigs[idx];
            if pos + sig.bytes.len() <= len
                && &bytes[pos..pos + sig.bytes.len()] == sig.bytes.as_slice()
            {
                found.push((sig.algorithm, sig.label, pos));
                if found.len() >= MAX_HITS {
                    return found;
                }
            }
        }
    }
    found
}

fn file_offset_to_va(image: &Image, offset: u64) -> Option<u64> {
    image.info.segments.iter().find_map(|seg| {
        (offset >= seg.file_offset && offset < seg.file_offset.saturating_add(seg.file_size))
            .then(|| seg.address + (offset - seg.file_offset))
    })
}

fn enclosing_symbol_name(symbols: &[(u64, u64, String)], va: u64) -> Option<String> {
    let pos = symbols.partition_point(|&(start, _, _)| start <= va);
    if pos == 0 {
        return None;
    }
    let (start, size, ref name) = symbols[pos - 1];
    let limit = if size > 0 { size } else { 0x4000 };
    (va < start.saturating_add(limit)).then(|| name.clone())
}

fn probe_emulated_crypto(image: &Image, candidates: &[(u64, String)]) -> Vec<EmulatedCryptoMatch> {
    if emulate::Convention::for_image(&image.info.format, &image.info.architecture).is_none() {
        return Vec::new();
    }
    let env = emulate::Environment {
        image,
        callee_name: &|_| None,
        function_start: &|va| candidates.iter().any(|&(a, _)| a == va),
        slot_name: &|_| None,
        import_stub: &|_| false,
        defined: &|_| None,
    };
    let mut matches = Vec::new();
    let Ok(v1) = View::parse("arg:1:64") else {
        return matches;
    };
    let Ok(v3) = View::parse("arg:3:64") else {
        return matches;
    };
    for (va, name) in candidates.iter().take(8) {
        let mut req1 = Request {
            entry: *va,
            args: vec![
                ArgSpec::Buffer {
                    bytes: b"abc".to_vec(),
                    kind: "bytes",
                },
                ArgSpec::Int(3),
                ArgSpec::Buffer {
                    bytes: vec![0u8; 64],
                    kind: "bytes",
                },
            ],
            builtin_stubs: true,
            unknown_calls: Some(UnknownCalls::Return(0)),
            limits: Limits {
                max_instructions: 60_000,
                max_depth: 8,
                max_written: 128 * 1024,
                ..Limits::default()
            },
            views: vec![v3.clone()],
            ..Request::default()
        };
        let mut req2 = Request {
            entry: *va,
            args: vec![
                ArgSpec::Buffer {
                    bytes: vec![0u8; 64],
                    kind: "bytes",
                },
                ArgSpec::Buffer {
                    bytes: b"abc".to_vec(),
                    kind: "bytes",
                },
                ArgSpec::Int(3),
            ],
            builtin_stubs: true,
            unknown_calls: Some(UnknownCalls::Return(0)),
            limits: req1.limits,
            views: vec![v1.clone()],
            ..Request::default()
        };
        for req in [&mut req1, &mut req2] {
            let Ok(Ok(rep)) = emulate::run(
                &env,
                req,
                Render {
                    full: true,
                    offset: 0,
                    limit: 32,
                    include_stack: false,
                },
            ) else {
                continue;
            };
            if let Some(views) = rep.body.get("views").and_then(|v| v.as_array()) {
                for view in views {
                    if let Some(hex_str) = view.get("hex").and_then(|h| h.as_str())
                        && let Ok(bytes) = hex_decode(hex_str)
                        && let Some(hit) = match_known_digest(&bytes)
                    {
                        matches.push(EmulatedCryptoMatch {
                            function: name.clone(),
                            address: format!("0x{va:x}"),
                            hit,
                        });
                        break;
                    }
                }
            }
            if !matches
                .last()
                .is_some_and(|m| m.address == format!("0x{va:x}"))
                && let Some(ranges) = rep
                    .body
                    .get("memory_written")
                    .and_then(|mw| mw.get("ranges"))
                    .and_then(|r| r.as_array())
            {
                for range in ranges {
                    if let Some(hex_str) = range.get("bytes").and_then(|b| b.as_str())
                        && let Ok(bytes) = hex_decode(hex_str)
                        && let Some(hit) = match_known_digest(&bytes)
                    {
                        matches.push(EmulatedCryptoMatch {
                            function: name.clone(),
                            address: format!("0x{va:x}"),
                            hit,
                        });
                        break;
                    }
                }
            }
            if matches
                .last()
                .is_some_and(|m| m.address == format!("0x{va:x}"))
            {
                break;
            }
        }
    }
    matches
}

pub fn scan_crypto_path(path: &Path, verify_emulate: bool) -> Result<CryptoScanReport> {
    let bytes = std::fs::read(path)?;
    let raw_hits = scan_crypto_bytes(&bytes);
    let mut format = "raw".to_owned();
    let mut architecture = "unknown".to_owned();
    let mut notes = Vec::new();
    let mut func_syms: Vec<(u64, u64, String)> = Vec::new();
    let mut crypto_named_candidates: Vec<(u64, String)> = Vec::new();
    let mut seen_cand_va = BTreeSet::new();

    let opened_img = Image::open(path).ok();
    if let Some(ref img) = opened_img {
        format = img.info.format.clone();
        architecture = img.info.architecture.clone();
        if let Ok(obj) = object::File::parse(&*bytes) {
            for sym in obj.symbols().chain(obj.dynamic_symbols()) {
                let addr = sym.address();
                if addr == 0 || !img.is_executable_address(addr) {
                    continue;
                }
                if !matches!(sym.kind(), SymbolKind::Text | SymbolKind::Unknown) {
                    continue;
                }
                let Ok(name) = sym.name() else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                let lower = name.to_ascii_lowercase();
                if [
                    "md5",
                    "sha1",
                    "sha256",
                    "sha512",
                    "sha3",
                    "keccak",
                    "blake2",
                    "secp256k1",
                    "aes_",
                    "chacha",
                ]
                .iter()
                .any(|kw| lower.contains(kw))
                    && seen_cand_va.insert(addr)
                {
                    crypto_named_candidates.push((addr, name.to_owned()));
                }
                func_syms.push((addr, sym.size(), name.to_owned()));
            }
        }
        if let Ok(syms) = img.function_symbols(200_000) {
            for (&addr, sym) in &syms.entries {
                if let Some(ref name) = sym.name
                    && img.is_executable_address(addr)
                {
                    let lower = name.to_ascii_lowercase();
                    if [
                        "md5",
                        "sha1",
                        "sha256",
                        "sha512",
                        "sha3",
                        "keccak",
                        "blake2",
                        "secp256k1",
                        "aes_",
                        "chacha",
                    ]
                    .iter()
                    .any(|kw| lower.contains(kw))
                        && seen_cand_va.insert(addr)
                    {
                        crypto_named_candidates.push((addr, name.clone()));
                    }
                    func_syms.push((addr, sym.size.unwrap_or(0), name.clone()));
                }
            }
        }
        func_syms.sort_by_key(|r| r.0);
        func_syms.dedup_by_key(|r| r.0);
    }

    let mut summary_set = BTreeSet::new();
    let mut hits = Vec::with_capacity(raw_hits.len());
    for (algorithm, label, off) in raw_hits {
        summary_set.insert(algorithm);
        let va = opened_img
            .as_ref()
            .and_then(|img| file_offset_to_va(img, off as u64));
        let func = va.and_then(|v| enclosing_symbol_name(&func_syms, v));
        if let (Some(v), Some(f)) = (va, &func)
            && seen_cand_va.insert(v)
        {
            crypto_named_candidates.push((v, f.clone()));
        }
        hits.push(CryptoHit {
            algorithm,
            label,
            file_offset: format!("0x{off:x}"),
            virtual_address: va.map(|v| format!("0x{v:x}")),
            function: func,
        });
    }

    // Also count XXTEA constant occurrences as corroborating note when found >= 2 times.
    let xxtea_hits = bytes
        .windows(4)
        .filter(|w| *w == [0xb9, 0x79, 0x37, 0x9e] || *w == [0x9e, 0x37, 0x79, 0xb9])
        .count();
    if xxtea_hits >= 2 {
        summary_set.insert("tea-xxtea");
        notes.push(format!(
            "Observed {xxtea_hits} occurrences of TEA/XXTEA delta 0x9e3779b9"
        ));
    }

    let emulated_matches = if verify_emulate {
        if let Some(ref img) = opened_img {
            probe_emulated_crypto(img, &crypto_named_candidates)
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Map summary algorithms per binary deterministically.
    let summary_algorithms: Vec<&'static str> = summary_set.into_iter().collect();
    let pqc_rep = crate::pqc_crypto::scan_modern_and_pqc_bytes(&bytes, &[]);

    Ok(CryptoScanReport {
        status: "complete",
        file_size: bytes.len() as u64,
        format,
        architecture,
        summary_algorithms,
        hits,
        emulated_matches,
        notes,
        pqc_hits: pqc_rep.hits,
        quantum_readiness: Some(pqc_rep.quantum_readiness),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secp256k1_arithmetic_ecrecover_and_nonce_reuse_work() {
        assert!(SecpPoint::GENERATOR.is_on_curve());
        let g2 = scalar_mul(&U256::from_u128(2), &SecpPoint::GENERATOR);
        assert!(g2.is_on_curve());
        // Known 2*G on secp256k1
        assert_eq!(
            g2.x.to_hex(),
            "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        );
        // n*G == Infinity
        assert!(scalar_mul(&SECP_N, &SecpPoint::GENERATOR).infinity);

        // Private key d = 0x42, nonce k = 0x1337 signing two distinct messages -> recover d!
        let d = U256::from_u128(0x42_dead_beef);
        let pub_pt = scalar_mul(&d, &SecpPoint::GENERATOR);
        let pub_hex = hex_encode(&pub_pt.to_compressed().unwrap());

        let k = U256::from_u128(0x1337_cafe_babe);
        let r_pt = scalar_mul(&k, &SecpPoint::GENERATOR);
        let r = if r_pt.x >= SECP_N {
            r_pt.x.sub_raw(&SECP_N).0
        } else {
            r_pt.x
        };
        let k_inv = fn_inv(&k).unwrap();

        let h1 = sha256(b"message-one");
        let h2 = sha256(b"message-two");
        let z1 = U256::from_be_bytes(&h1);
        let z2 = U256::from_be_bytes(&h2);
        let s1 = fn_mul(&k_inv, &fn_add(&z1, &fn_mul(&r, &d)));
        let s2 = fn_mul(&k_inv, &fn_add(&z2, &fn_mul(&r, &d)));

        // Force one signature to Low-S flip if needed to exercise flipped recovery too
        let s2_flipped = SECP_N.sub_raw(&s2).0;

        let recid =
            (if r_pt.y.is_even() { 0u8 } else { 1u8 }) | (if r_pt.x >= SECP_N { 2u8 } else { 0u8 });

        let mut compact = Vec::with_capacity(65);
        compact.extend_from_slice(&r.to_be_bytes());
        compact.extend_from_slice(&s1.to_be_bytes());
        compact.push(recid + 27);

        let mut compact2 = Vec::with_capacity(64);
        compact2.extend_from_slice(&r.to_be_bytes());
        compact2.extend_from_slice(&s2_flipped.to_be_bytes());

        let report = check_secp256k1_signature(
            &hex_encode(&h1),
            &hex_encode(&compact),
            None,
            None,
            Some(&hex_encode(&h2)),
            Some(&hex_encode(&compact2)),
        )
        .unwrap();

        assert_eq!(report.signature_valid, Some(true));
        assert_eq!(
            report.recovered_pubkey_compressed.as_deref(),
            Some(pub_hex.as_str())
        );
        let rec = report
            .nonce_reuse_recovery
            .expect("must recover private key");
        assert_eq!(rec.private_key, d.to_hex());
        assert_eq!(rec.nonce_k, k.to_hex());
        assert_eq!(rec.public_key_compressed, pub_hex);
    }

    #[test]
    fn binary_crypto_scanner_finds_secp256k1_aes_and_sha256() {
        let mut blob = vec![0x90u8; 64];
        blob.extend_from_slice(&SECP_P.to_be_bytes());
        blob.extend_from_slice(&[0u8; 16]);
        blob.extend_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]);
        for w in [0x428a_2f98u32, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5] {
            blob.extend_from_slice(&w.to_le_bytes());
        }
        let hits = scan_crypto_bytes(&blob);
        assert!(hits.iter().any(|h| h.0 == "secp256k1"));
        assert!(hits.iter().any(|h| h.0 == "aes"));
        assert!(hits.iter().any(|h| h.0 == "sha256"));
    }
}

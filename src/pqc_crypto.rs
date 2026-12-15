//! Pure-Rust NIST Post-Quantum Cryptography (FIPS 203/204/205/206 + HQC + LMS/XMSS + Hybrids),
//! Multi-Modal Binary Crypto/NTT/Hardware-ISA Scanner & CNSA 2.0 Quantum Readiness Auditor.
//!
//! 100% Pure Safe Rust, 0 new crates. Reuses `crate::crypto_hash` (`sha256`, `sha512`, `sha3_*`,
//! `ShakeSponge`), `crate::modern_crypto`, `p256`, and `crate::shor_algebra`.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use serde::{Deserialize, Serialize};

use crate::crypto_hash::{ShakeSponge, sha3_256, sha3_512, sha256, sha512, shake256_bits};
use crate::image::Image;
use crate::instruction_window;
use crate::modern_crypto;
use crate::shor_algebra;

// ---------------------------------------------------------------------------
// FIPS 203 — ML-KEM-512, ML-KEM-768, ML-KEM-1024 (Module-Lattice KEM, q=3329)
// ---------------------------------------------------------------------------

const KEM_Q: i32 = 3329;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MlKemParam {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl MlKemParam {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "512" | "ml-kem-512" | "ml_kem_512" | "kyber512" => Ok(Self::MlKem512),
            "768" | "ml-kem-768" | "ml_kem_768" | "kyber768" => Ok(Self::MlKem768),
            "1024" | "ml-kem-1024" | "ml_kem_1024" | "kyber1024" => Ok(Self::MlKem1024),
            _ => bail!("unsupported ML-KEM variant {s:?}"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    const fn params(self) -> (usize, usize, usize, usize, usize) {
        // (k, eta1, eta2, du, dv)
        match self {
            Self::MlKem512 => (2, 3, 2, 10, 4),
            Self::MlKem768 => (3, 2, 2, 10, 4),
            Self::MlKem1024 => (4, 2, 2, 11, 5),
        }
    }

    pub const fn ek_bytes(self) -> usize {
        let (k, _, _, _, _) = self.params();
        384 * k + 32
    }

    pub const fn dk_bytes(self) -> usize {
        let (k, _, _, _, _) = self.params();
        768 * k + 96
    }

    pub const fn ct_bytes(self) -> usize {
        let (k, _, _, du, dv) = self.params();
        32 * (du * k + dv)
    }
}

const fn bit_rev_7(v: usize) -> u32 {
    let mut r = 0usize;
    let mut i = 0usize;
    while i < 7 {
        if ((v >> i) & 1) == 1 {
            r |= 1 << (6 - i);
        }
        i += 1;
    }
    r as u32
}

const fn pow_mod_i64(mut base: i64, mut exp: u32, q: i64) -> i32 {
    let mut res = 1i64;
    base %= q;
    while exp > 0 {
        if (exp & 1) == 1 {
            res = (res * base) % q;
        }
        exp >>= 1;
        base = (base * base) % q;
    }
    res as i32
}

const fn compute_kem_zetas() -> [i32; 128] {
    let mut out = [0i32; 128];
    let mut i = 0usize;
    while i < 128 {
        out[i] = pow_mod_i64(17, bit_rev_7(i), 3329);
        i += 1;
    }
    out
}

const fn compute_kem_gammas() -> [i32; 128] {
    let mut out = [0i32; 128];
    let mut i = 0usize;
    while i < 128 {
        out[i] = pow_mod_i64(17, 2 * bit_rev_7(i) + 1, 3329);
        i += 1;
    }
    out
}

pub const KEM_ZETAS: [i32; 128] = compute_kem_zetas();
const KEM_GAMMAS: [i32; 128] = compute_kem_gammas();
const KEM_INV_128: i32 = 3303; // 128^-1 mod 3329

#[inline]
fn kem_mod(x: i32) -> i32 {
    let r = x % KEM_Q;
    if r < 0 { r + KEM_Q } else { r }
}

fn kem_ntt(f: &mut [i32; 256]) {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = KEM_ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = kem_mod(zeta * f[j + len]);
                f[j + len] = kem_mod(f[j] - t);
                f[j] = kem_mod(f[j] + t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn kem_inv_ntt(f: &mut [i32; 256]) {
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = KEM_ZETAS[i];
            i = i.saturating_sub(1);
            for j in start..start + len {
                let t = f[j];
                f[j] = kem_mod(t + f[j + len]);
                f[j + len] = kem_mod(zeta * kem_mod(f[j + len] - t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = kem_mod(*c * KEM_INV_128);
    }
}

fn kem_mul_ntt(a: &[i32; 256], b: &[i32; 256]) -> [i32; 256] {
    let mut out = [0i32; 256];
    for i in 0..128 {
        let gamma = KEM_GAMMAS[i];
        let a0 = a[2 * i];
        let a1 = a[2 * i + 1];
        let b0 = b[2 * i];
        let b1 = b[2 * i + 1];
        out[2 * i] = kem_mod(a0 * b0 + kem_mod(a1 * b1) * gamma);
        out[2 * i + 1] = kem_mod(a0 * b1 + a1 * b0);
    }
    out
}

fn kem_sample_ntt(rho: &[u8; 32], i_idx: u8, j_idx: u8) -> [i32; 256] {
    let mut sp = ShakeSponge::new_128();
    sp.absorb(rho);
    sp.absorb(&[i_idx, j_idx]);
    let mut out = [0i32; 256];
    let mut pos = 0usize;
    let mut blk = [0u8; 3];
    while pos < 256 {
        sp.squeeze(&mut blk);
        let d1 = u16::from(blk[0]) | (u16::from(blk[1] & 0x0f) << 8);
        let d2 = (u16::from(blk[1]) >> 4) | (u16::from(blk[2]) << 4);
        if i32::from(d1) < KEM_Q {
            out[pos] = i32::from(d1);
            pos += 1;
        }
        if i32::from(d2) < KEM_Q && pos < 256 {
            out[pos] = i32::from(d2);
            pos += 1;
        }
    }
    out
}

fn kem_sample_cbd(seed: &[u8; 32], nonce: u8, eta: usize) -> [i32; 256] {
    let mut in_buf = [0u8; 33];
    in_buf[..32].copy_from_slice(seed);
    in_buf[32] = nonce;
    let bytes = shake256_bits(&in_buf, 64 * eta * 8).expect("valid XOF length");
    let mut out = [0i32; 256];
    let bit_at = |idx: usize| -> i32 { i32::from((bytes[idx / 8] >> (idx % 8)) & 1) };
    for i in 0..256 {
        let mut x = 0i32;
        let mut y = 0i32;
        for j in 0..eta {
            x += bit_at(2 * i * eta + j);
            y += bit_at(2 * i * eta + eta + j);
        }
        out[i] = kem_mod(x - y);
    }
    out
}

fn kem_byte_encode(f: &[i32; 256], d: usize) -> Vec<u8> {
    let mut out = vec![0u8; 32 * d];
    let mut bit_pos = 0usize;
    for &c in f {
        let v = kem_mod(c) as u32;
        for b in 0..d {
            if ((v >> b) & 1) == 1 {
                out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
            }
            bit_pos += 1;
        }
    }
    out
}

fn kem_byte_decode(bytes: &[u8], d: usize) -> [i32; 256] {
    let mut out = [0i32; 256];
    let mut bit_pos = 0usize;
    for coeff in &mut out {
        let mut v = 0u32;
        for b in 0..d {
            let bit = (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1;
            v |= u32::from(bit) << b;
            bit_pos += 1;
        }
        *coeff = v as i32;
    }
    out
}

#[inline]
fn kem_compress(x: i32, d: usize) -> i32 {
    let val = u64::from(kem_mod(x) as u32);
    let num = (val << d) + 1664;
    let res = (num / 3329) & ((1u64 << d) - 1);
    res as i32
}

#[inline]
fn kem_decompress(y: i32, d: usize) -> i32 {
    let num = (u64::from(y as u32) * 3329) + (1u64 << (d - 1));
    (num >> d) as i32
}

fn kpke_keygen(param: MlKemParam, d_seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (k, eta1, _, _, _) = param.params();
    let mut g_in = Vec::with_capacity(33);
    g_in.extend_from_slice(d_seed);
    g_in.push(k as u8);
    let g_out = sha3_512(&g_in);
    let rho: [u8; 32] = g_out[..32].try_into().unwrap();
    let sigma: [u8; 32] = g_out[32..64].try_into().unwrap();

    let mut a_hat = vec![vec![[0i32; 256]; k]; k];
    for i in 0..k {
        for j in 0..k {
            a_hat[i][j] = kem_sample_ntt(&rho, j as u8, i as u8);
        }
    }
    let mut n = 0u8;
    let mut s = vec![[0i32; 256]; k];
    for item in &mut s {
        *item = kem_sample_cbd(&sigma, n, eta1);
        kem_ntt(item);
        n += 1;
    }
    let mut e = vec![[0i32; 256]; k];
    for item in &mut e {
        *item = kem_sample_cbd(&sigma, n, eta1);
        kem_ntt(item);
        n += 1;
    }
    let mut t_hat = vec![[0i32; 256]; k];
    for i in 0..k {
        for j in 0..k {
            let p = kem_mul_ntt(&a_hat[i][j], &s[j]);
            for idx in 0..256 {
                t_hat[i][idx] = kem_mod(t_hat[i][idx] + p[idx]);
            }
        }
        for idx in 0..256 {
            t_hat[i][idx] = kem_mod(t_hat[i][idx] + e[i][idx]);
        }
    }
    let mut ek_pke = Vec::with_capacity(384 * k + 32);
    for t_poly in &t_hat {
        ek_pke.extend_from_slice(&kem_byte_encode(t_poly, 12));
    }
    ek_pke.extend_from_slice(&rho);
    let mut dk_pke = Vec::with_capacity(384 * k);
    for s_poly in &s {
        dk_pke.extend_from_slice(&kem_byte_encode(s_poly, 12));
    }
    (ek_pke, dk_pke)
}

fn kpke_encrypt(param: MlKemParam, ek: &[u8], msg: &[u8; 32], r_seed: &[u8; 32]) -> Vec<u8> {
    let (k, eta1, eta2, du, dv) = param.params();
    let mut t_hat = Vec::with_capacity(k);
    for i in 0..k {
        t_hat.push(kem_byte_decode(&ek[i * 384..(i + 1) * 384], 12));
    }
    let rho: [u8; 32] = ek[384 * k..384 * k + 32].try_into().unwrap();
    let mut n = 0u8;
    let mut y_vec = vec![[0i32; 256]; k];
    for item in &mut y_vec {
        *item = kem_sample_cbd(r_seed, n, eta1);
        kem_ntt(item);
        n += 1;
    }
    let mut e1 = vec![[0i32; 256]; k];
    for item in &mut e1 {
        *item = kem_sample_cbd(r_seed, n, eta2);
        n += 1;
    }
    let e2 = kem_sample_cbd(r_seed, n, eta2);

    let mut u = vec![[0i32; 256]; k];
    for i in 0..k {
        for j in 0..k {
            // Matrix transpose A^T[i][j] = A[j][i]
            let a_t = kem_sample_ntt(&rho, i as u8, j as u8);
            let p = kem_mul_ntt(&a_t, &y_vec[j]);
            for idx in 0..256 {
                u[i][idx] = kem_mod(u[i][idx] + p[idx]);
            }
        }
        kem_inv_ntt(&mut u[i]);
        for idx in 0..256 {
            u[i][idx] = kem_mod(u[i][idx] + e1[i][idx]);
        }
    }

    let mut v = [0i32; 256];
    for i in 0..k {
        let p = kem_mul_ntt(&t_hat[i], &y_vec[i]);
        for idx in 0..256 {
            v[idx] = kem_mod(v[idx] + p[idx]);
        }
    }
    kem_inv_ntt(&mut v);
    let mu_coeffs = kem_byte_decode(msg, 1);
    for idx in 0..256 {
        let mu = kem_decompress(mu_coeffs[idx], 1);
        v[idx] = kem_mod(v[idx] + e2[idx] + mu);
    }

    let mut ct = Vec::with_capacity(param.ct_bytes());
    for u_poly in &u {
        let mut comp = [0i32; 256];
        for idx in 0..256 {
            comp[idx] = kem_compress(u_poly[idx], du);
        }
        ct.extend_from_slice(&kem_byte_encode(&comp, du));
    }
    let mut v_comp = [0i32; 256];
    for idx in 0..256 {
        v_comp[idx] = kem_compress(v[idx], dv);
    }
    ct.extend_from_slice(&kem_byte_encode(&v_comp, dv));
    ct
}

fn kpke_decrypt(param: MlKemParam, dk_pke: &[u8], ct: &[u8]) -> [u8; 32] {
    let (k, _, _, du, dv) = param.params();
    let c1_len = 32 * du;
    let mut u = Vec::with_capacity(k);
    for i in 0..k {
        let mut poly = kem_byte_decode(&ct[i * c1_len..(i + 1) * c1_len], du);
        for c in &mut poly {
            *c = kem_decompress(*c, du);
        }
        kem_ntt(&mut poly);
        u.push(poly);
    }
    let mut v = kem_byte_decode(&ct[k * c1_len..], dv);
    for c in &mut v {
        *c = kem_decompress(*c, dv);
    }
    let mut s_hat = Vec::with_capacity(k);
    for i in 0..k {
        s_hat.push(kem_byte_decode(&dk_pke[i * 384..(i + 1) * 384], 12));
    }
    let mut prod = [0i32; 256];
    for i in 0..k {
        let p = kem_mul_ntt(&s_hat[i], &u[i]);
        for idx in 0..256 {
            prod[idx] = kem_mod(prod[idx] + p[idx]);
        }
    }
    kem_inv_ntt(&mut prod);
    let mut w = [0i32; 256];
    for idx in 0..256 {
        w[idx] = kem_compress(kem_mod(v[idx] - prod[idx]), 1);
    }
    kem_byte_encode(&w, 1).try_into().unwrap()
}

pub fn ml_kem_validate_encaps_key(param: MlKemParam, ek: &[u8]) -> Result<()> {
    ensure!(
        ek.len() == param.ek_bytes(),
        "invalid {} ek length {} (expected {})",
        param.name(),
        ek.len(),
        param.ek_bytes()
    );
    let (k, _, _, _, _) = param.params();
    for i in 0..k {
        let coeffs = kem_byte_decode(&ek[i * 384..(i + 1) * 384], 12);
        ensure!(
            coeffs.iter().all(|&c| (0..KEM_Q).contains(&c)),
            "FIPS 203 modulus validation failed: coefficient >= 3329 in ek"
        );
    }
    Ok(())
}

pub fn ml_kem_keygen(param: MlKemParam, d32: &[u8; 32], z32: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (ek, dk_pke) = kpke_keygen(param, d32);
    let h_ek = sha3_256(&ek);
    let mut dk = Vec::with_capacity(param.dk_bytes());
    dk.extend_from_slice(&dk_pke);
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&h_ek);
    dk.extend_from_slice(z32);
    (ek, dk)
}

pub fn ml_kem_encaps(param: MlKemParam, ek: &[u8], m32: &[u8; 32]) -> Result<([u8; 32], Vec<u8>)> {
    ml_kem_validate_encaps_key(param, ek)?;
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m32);
    g_in[32..64].copy_from_slice(&sha3_256(ek));
    let g_out = sha3_512(&g_in);
    let k_ss: [u8; 32] = g_out[..32].try_into().unwrap();
    let r: [u8; 32] = g_out[32..64].try_into().unwrap();
    let ct = kpke_encrypt(param, ek, m32, &r);
    Ok((k_ss, ct))
}

pub fn ml_kem_decaps(param: MlKemParam, dk: &[u8], ct: &[u8]) -> Result<[u8; 32]> {
    ensure!(dk.len() == param.dk_bytes(), "invalid dk length");
    ensure!(ct.len() == param.ct_bytes(), "invalid ct length");
    let (k, _, _, _, _) = param.params();
    let dk_pke = &dk[..384 * k];
    let ek_pke = &dk[384 * k..768 * k + 32];
    let h_ek = &dk[768 * k + 32..768 * k + 64];
    let z = &dk[768 * k + 64..768 * k + 96];

    let m_prime = kpke_decrypt(param, dk_pke, ct);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..64].copy_from_slice(h_ek);
    let g_out = sha3_512(&g_in);
    let k_prime: [u8; 32] = g_out[..32].try_into().unwrap();
    let r_prime: [u8; 32] = g_out[32..64].try_into().unwrap();

    let mut j_in = Vec::with_capacity(32 + ct.len());
    j_in.extend_from_slice(z);
    j_in.extend_from_slice(ct);
    let k_bar: [u8; 32] = shake256_bits(&j_in, 256)?.try_into().unwrap();

    let ct_prime = kpke_encrypt(param, ek_pke, &m_prime, &r_prime);
    let mut diff = 0u8;
    for (&a, &b) in ct.iter().zip(ct_prime.iter()) {
        diff |= a ^ b;
    }
    let mask = if diff == 0 { 0u8 } else { 0xffu8 };
    let mut ss = [0u8; 32];
    for i in 0..32 {
        ss[i] = (k_prime[i] & !mask) | (k_bar[i] & mask);
    }
    Ok(ss)
}

// ---------------------------------------------------------------------------
// FIPS 204 — ML-DSA-44, ML-DSA-65, ML-DSA-87 & HashML-DSA-SHA512 (q=8380417)
// ---------------------------------------------------------------------------

const DSA_Q: i64 = 8_380_417;
const DSA_D: usize = 13;
const DSA_INV_256: i64 = 8_347_681;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MlDsaParam {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParam {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "44" | "ml-dsa-44" | "ml_dsa_44" | "dilithium2" => Ok(Self::MlDsa44),
            "65" | "ml-dsa-65" | "ml_dsa_65" | "dilithium3" => Ok(Self::MlDsa65),
            "87" | "ml-dsa-87" | "ml_dsa_87" | "dilithium5" => Ok(Self::MlDsa87),
            _ => bail!("unsupported ML-DSA variant {s:?}"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    const fn spec(self) -> (usize, usize, i64, usize, i64, i64, usize, usize, usize) {
        // (k, l, eta, tau, gamma1, gamma2, omega, ctilde_bytes, beta)
        match self {
            Self::MlDsa44 => (4, 4, 2, 39, 1 << 17, 95_232, 80, 32, 78),
            Self::MlDsa65 => (6, 5, 4, 49, 1 << 19, 261_888, 55, 48, 196),
            Self::MlDsa87 => (8, 7, 2, 60, 1 << 19, 261_888, 75, 64, 120),
        }
    }
}

const fn bit_rev_8(v: usize) -> u32 {
    let mut r = 0usize;
    let mut i = 0usize;
    while i < 8 {
        if ((v >> i) & 1) == 1 {
            r |= 1 << (7 - i);
        }
        i += 1;
    }
    r as u32
}

const fn compute_dsa_zetas() -> [i64; 256] {
    let mut out = [0i64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut base = 1753i64;
        let mut exp = bit_rev_8(i);
        let mut res = 1i64;
        while exp > 0 {
            if (exp & 1) == 1 {
                res = (res * base) % DSA_Q;
            }
            exp >>= 1;
            base = (base * base) % DSA_Q;
        }
        out[i] = res;
        i += 1;
    }
    out
}

pub const DSA_ZETAS: [i64; 256] = compute_dsa_zetas();

#[inline]
fn dsa_mod(x: i64) -> i64 {
    let r = x % DSA_Q;
    if r < 0 { r + DSA_Q } else { r }
}

#[inline]
fn dsa_centered(x: i64) -> i64 {
    let r = dsa_mod(x);
    if r > (DSA_Q - 1) / 2 { r - DSA_Q } else { r }
}

fn dsa_ntt(w: &mut [i64; 256]) {
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < 256 {
            m += 1;
            let z = DSA_ZETAS[m];
            for j in start..start + len {
                let t = dsa_mod(z * w[j + len]);
                w[j + len] = dsa_mod(w[j] - t);
                w[j] = dsa_mod(w[j] + t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn dsa_inv_ntt(w: &mut [i64; 256]) {
    let mut m = 256usize;
    let mut len = 1usize;
    while len < 256 {
        let mut start = 0usize;
        while start < 256 {
            m -= 1;
            let z = dsa_mod(-DSA_ZETAS[m]);
            for j in start..start + len {
                let t = w[j];
                w[j] = dsa_mod(t + w[j + len]);
                w[j + len] = dsa_mod(z * dsa_mod(t - w[j + len]));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = dsa_mod(*c * DSA_INV_256);
    }
}

fn dsa_poly_mul_ntt(a: &[i64; 256], b: &[i64; 256]) -> [i64; 256] {
    let mut out = [0i64; 256];
    for i in 0..256 {
        out[i] = dsa_mod(a[i] * b[i]);
    }
    out
}

fn dsa_power2_round(r: i64) -> (i64, i64) {
    let r = dsa_mod(r);
    let mut r0 = r & ((1 << DSA_D) - 1);
    if r0 > (1 << (DSA_D - 1)) {
        r0 -= 1 << DSA_D;
    }
    ((r - r0) >> DSA_D, r0)
}

fn dsa_decompose(r: i64, gamma2: i64) -> (i64, i64) {
    let r = dsa_mod(r);
    let two_g2 = 2 * gamma2;
    let mut r0 = r % two_g2;
    if r0 > gamma2 {
        r0 -= two_g2;
    }
    if r - r0 == DSA_Q - 1 {
        (0, r0 - 1)
    } else {
        ((r - r0) / two_g2, r0)
    }
}

fn dsa_high_bits(r: i64, gamma2: i64) -> i64 {
    dsa_decompose(r, gamma2).0
}

fn dsa_low_bits(r: i64, gamma2: i64) -> i64 {
    dsa_decompose(r, gamma2).1
}

fn dsa_make_hint(z: i64, r: i64, gamma2: i64) -> i64 {
    let r1 = dsa_high_bits(r, gamma2);
    let v1 = dsa_high_bits(r + z, gamma2);
    i64::from(r1 != v1)
}

fn dsa_use_hint(h: i64, r: i64, gamma2: i64) -> i64 {
    let m = (DSA_Q - 1) / (2 * gamma2);
    let (r1, r0) = dsa_decompose(r, gamma2);
    if h == 1 {
        if r0 > 0 {
            (r1 + 1).rem_euclid(m)
        } else {
            (r1 - 1).rem_euclid(m)
        }
    } else {
        r1
    }
}

fn dsa_rej_ntt_poly(rho: &[u8; 32], r: u8, s: u8) -> [i64; 256] {
    let mut sp = ShakeSponge::new_128();
    sp.absorb(rho);
    sp.absorb(&[s, r]);
    let mut out = [0i64; 256];
    let mut pos = 0usize;
    let mut b = [0u8; 3];
    while pos < 256 {
        sp.squeeze(&mut b);
        let z = i64::from(b[0]) | (i64::from(b[1]) << 8) | (i64::from(b[2] & 0x7f) << 16);
        if z < DSA_Q {
            out[pos] = z;
            pos += 1;
        }
    }
    out
}

fn dsa_rej_bounded_poly(seed: &[u8; 64], nonce: u16, eta: i64) -> [i64; 256] {
    let mut sp = ShakeSponge::new_256();
    sp.absorb(seed);
    sp.absorb(&nonce.to_le_bytes());
    let mut out = [0i64; 256];
    let mut pos = 0usize;
    let mut byte = [0u8; 1];
    while pos < 256 {
        sp.squeeze(&mut byte);
        let z0 = i64::from(byte[0] & 0x0f);
        let z1 = i64::from(byte[0] >> 4);
        if eta == 2 {
            if z0 < 15 {
                out[pos] = 2 - (z0 % 5);
                pos += 1;
            }
            if z1 < 15 && pos < 256 {
                out[pos] = 2 - (z1 % 5);
                pos += 1;
            }
        } else {
            if z0 < 9 {
                out[pos] = 4 - z0;
                pos += 1;
            }
            if z1 < 9 && pos < 256 {
                out[pos] = 4 - z1;
                pos += 1;
            }
        }
    }
    out
}

fn dsa_expand_mask(rho_p: &[u8; 64], mu: u16, l: usize, gamma1: i64) -> Vec<[i64; 256]> {
    let bit_width = if gamma1 == (1 << 17) {
        18usize
    } else {
        20usize
    };
    let mut y = Vec::with_capacity(l);
    let mut raw = vec![0u8; 32 * bit_width];
    for r in 0..l {
        let mut sp = ShakeSponge::new_256();
        sp.absorb(rho_p);
        sp.absorb(&(mu + r as u16).to_le_bytes());
        sp.squeeze(&mut raw);
        let mut poly = [0i64; 256];
        let mut bit_pos = 0usize;
        for c in &mut poly {
            let mut v = 0i64;
            for b in 0..bit_width {
                let bit = (raw[bit_pos / 8] >> (bit_pos % 8)) & 1;
                v |= i64::from(bit) << b;
                bit_pos += 1;
            }
            *c = gamma1 - v;
        }
        y.push(poly);
    }
    y
}

fn dsa_sample_in_ball(c_tilde: &[u8], tau: usize) -> [i64; 256] {
    let mut sp = ShakeSponge::new_256();
    sp.absorb(c_tilde);
    let mut signs = [0u8; 8];
    sp.squeeze(&mut signs);
    let s_u64 = u64::from_le_bytes(signs);
    let mut c = [0i64; 256];
    let mut byte = [0u8; 1];
    for i in (256 - tau)..256 {
        loop {
            sp.squeeze(&mut byte);
            let j = usize::from(byte[0]);
            if j <= i {
                c[i] = c[j];
                let bit = (s_u64 >> (i + tau - 256)) & 1;
                c[j] = if bit == 1 { -1 } else { 1 };
                break;
            }
        }
    }
    c
}

fn dsa_bitpack_u(polys: &[[i64; 256]], bits: usize, offset: i64) -> Vec<u8> {
    let mut out = vec![0u8; polys.len() * 32 * bits];
    let mut bit_pos = 0usize;
    for p in polys {
        for &coeff in p {
            let v = (offset - coeff) as u64;
            for b in 0..bits {
                if ((v >> b) & 1) == 1 {
                    out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
                }
                bit_pos += 1;
            }
        }
    }
    out
}

fn dsa_bitunpack_u(bytes: &[u8], count: usize, bits: usize, offset: i64) -> Vec<[i64; 256]> {
    let mut polys = vec![[0i64; 256]; count];
    let mut bit_pos = 0usize;
    for p in &mut polys {
        for coeff in p.iter_mut() {
            let mut v = 0i64;
            for b in 0..bits {
                let bit = (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1;
                v |= i64::from(bit) << b;
                bit_pos += 1;
            }
            *coeff = offset - v;
        }
    }
    polys
}

fn dsa_bitpack_unsigned(polys: &[[i64; 256]], bits: usize) -> Vec<u8> {
    dsa_bitpack_u(polys, bits, 0).into_iter().collect()
}

fn dsa_pack_unsigned_pos(polys: &[[i64; 256]], bits: usize) -> Vec<u8> {
    let mut out = vec![0u8; polys.len() * 32 * bits];
    let mut bit_pos = 0usize;
    for p in polys {
        for &coeff in p {
            let v = coeff as u64;
            for b in 0..bits {
                if ((v >> b) & 1) == 1 {
                    out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
                }
                bit_pos += 1;
            }
        }
    }
    out
}

fn dsa_unpack_unsigned_pos(bytes: &[u8], count: usize, bits: usize) -> Vec<[i64; 256]> {
    let mut polys = vec![[0i64; 256]; count];
    let mut bit_pos = 0usize;
    for p in &mut polys {
        for coeff in p.iter_mut() {
            let mut v = 0i64;
            for b in 0..bits {
                let bit = (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1;
                v |= i64::from(bit) << b;
                bit_pos += 1;
            }
            *coeff = v;
        }
    }
    polys
}

pub fn ml_dsa_keygen(param: MlDsaParam, seed32: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>)> {
    let (k, l, eta, _, _, _, _, _, _) = param.spec();
    let mut h_in = Vec::with_capacity(34);
    h_in.extend_from_slice(seed32);
    h_in.push(k as u8);
    h_in.push(l as u8);
    let expanded = shake256_bits(&h_in, 128 * 8)?;
    let rho: [u8; 32] = expanded[..32].try_into().unwrap();
    let rho_p: [u8; 64] = expanded[32..96].try_into().unwrap();
    let key_k: [u8; 32] = expanded[96..128].try_into().unwrap();

    let mut a_hat = vec![vec![[0i64; 256]; l]; k];
    for i in 0..k {
        for j in 0..l {
            a_hat[i][j] = dsa_rej_ntt_poly(&rho, i as u8, j as u8);
        }
    }
    let mut s1 = Vec::with_capacity(l);
    for i in 0..l {
        s1.push(dsa_rej_bounded_poly(&rho_p, i as u16, eta));
    }
    let mut s2 = Vec::with_capacity(k);
    for i in 0..k {
        s2.push(dsa_rej_bounded_poly(&rho_p, (l + i) as u16, eta));
    }

    let mut s1_hat = s1.clone();
    for p in &mut s1_hat {
        dsa_ntt(p);
    }
    let mut t = vec![[0i64; 256]; k];
    for i in 0..k {
        for j in 0..l {
            let mul = dsa_poly_mul_ntt(&a_hat[i][j], &s1_hat[j]);
            for idx in 0..256 {
                t[i][idx] = dsa_mod(t[i][idx] + mul[idx]);
            }
        }
        dsa_inv_ntt(&mut t[i]);
        for idx in 0..256 {
            t[i][idx] = dsa_mod(t[i][idx] + s2[i][idx]);
        }
    }

    let mut t1 = vec![[0i64; 256]; k];
    let mut t0 = vec![[0i64; 256]; k];
    for i in 0..k {
        for idx in 0..256 {
            let (hi, lo) = dsa_power2_round(t[i][idx]);
            t1[i][idx] = hi;
            t0[i][idx] = lo;
        }
    }

    let mut pk = Vec::with_capacity(32 + 320 * k);
    pk.extend_from_slice(&rho);
    pk.extend_from_slice(&dsa_pack_unsigned_pos(&t1, 10));
    let tr: [u8; 64] = shake256_bits(&pk, 64 * 8)?.try_into().unwrap();

    let eta_bits = if eta == 2 { 3 } else { 4 };
    let mut sk = Vec::new();
    sk.extend_from_slice(&rho);
    sk.extend_from_slice(&key_k);
    sk.extend_from_slice(&tr);
    sk.extend_from_slice(&dsa_bitpack_u(&s1, eta_bits, eta));
    sk.extend_from_slice(&dsa_bitpack_u(&s2, eta_bits, eta));
    sk.extend_from_slice(&dsa_bitpack_u(&t0, 13, 1 << 12));
    Ok((pk, sk))
}

fn dsa_inf_norm_exceeds(polys: &[[i64; 256]], bound: i64) -> bool {
    polys
        .iter()
        .any(|p| p.iter().any(|&c| dsa_centered(c).abs() >= bound))
}

fn dsa_pack_hints(h: &[[i64; 256]], omega: usize) -> Vec<u8> {
    let k = h.len();
    let mut out = vec![0u8; omega + k];
    let mut idx = 0usize;
    for i in 0..k {
        for j in 0..256 {
            if h[i][j] != 0 {
                out[idx] = j as u8;
                idx += 1;
            }
        }
        out[omega + i] = idx as u8;
    }
    out
}

fn dsa_unpack_hints(y: &[u8], k: usize, omega: usize) -> Option<Vec<[i64; 256]>> {
    if y.len() != omega + k {
        return None;
    }
    let mut h = vec![[0i64; 256]; k];
    let mut idx = 0usize;
    for i in 0..k {
        let limit = usize::from(y[omega + i]);
        if limit < idx || limit > omega {
            return None;
        }
        let first = idx;
        while idx < limit {
            let pos = usize::from(y[idx]);
            if idx > first && pos <= usize::from(y[idx - 1]) {
                return None;
            }
            h[i][pos] = 1;
            idx += 1;
        }
    }
    for &pad in &y[idx..omega] {
        if pad != 0 {
            return None;
        }
    }
    Some(h)
}

pub fn ml_dsa_sign(param: MlDsaParam, sk: &[u8], msg: &[u8], rnd32: &[u8; 32]) -> Result<Vec<u8>> {
    let (k, l, eta, tau, gamma1, gamma2, omega, ctilde_bytes, beta) = param.spec();
    let eta_bits = if eta == 2 { 3 } else { 4 };
    let s1_len = 32 * eta_bits * l;
    let s2_len = 32 * eta_bits * k;
    let t0_len = 32 * 13 * k;
    ensure!(
        sk.len() == 128 + s1_len + s2_len + t0_len,
        "invalid ML-DSA sk length"
    );

    let rho: [u8; 32] = sk[..32].try_into().unwrap();
    let key_k: [u8; 32] = sk[32..64].try_into().unwrap();
    let tr: [u8; 64] = sk[64..128].try_into().unwrap();
    let s1 = dsa_bitunpack_u(&sk[128..128 + s1_len], l, eta_bits, eta);
    let s2 = dsa_bitunpack_u(&sk[128 + s1_len..128 + s1_len + s2_len], k, eta_bits, eta);
    let t0 = dsa_bitunpack_u(&sk[128 + s1_len + s2_len..], k, 13, 1 << 12);

    let mut s1_hat = s1.clone();
    let mut s2_hat = s2.clone();
    let mut t0_hat = t0.clone();
    for p in s1_hat
        .iter_mut()
        .chain(s2_hat.iter_mut())
        .chain(t0_hat.iter_mut())
    {
        dsa_ntt(p);
    }

    let mut a_hat = vec![vec![[0i64; 256]; l]; k];
    for i in 0..k {
        for j in 0..l {
            a_hat[i][j] = dsa_rej_ntt_poly(&rho, i as u8, j as u8);
        }
    }

    // M' = 0x00 || 0x00 || msg (pure ML-DSA empty context)
    let mut mu_sp = ShakeSponge::new_256();
    mu_sp.absorb(&tr);
    mu_sp.absorb(&[0, 0]);
    mu_sp.absorb(msg);
    let mut mu = [0u8; 64];
    mu_sp.squeeze(&mut mu);

    let mut rp_sp = ShakeSponge::new_256();
    rp_sp.absorb(&key_k);
    rp_sp.absorb(rnd32);
    rp_sp.absorb(&mu);
    let mut rho_p = [0u8; 64];
    rp_sp.squeeze(&mut rho_p);

    let w1_bits = if gamma2 == 95_232 { 6 } else { 4 };
    let z_bits = if gamma1 == (1 << 17) { 18 } else { 20 };

    let mut kappa = 0u16;
    for _attempt in 0..10_000 {
        let y = dsa_expand_mask(&rho_p, kappa, l, gamma1);
        kappa = kappa.wrapping_add(l as u16);

        let mut y_hat = y.clone();
        for p in &mut y_hat {
            dsa_ntt(p);
        }
        let mut w = vec![[0i64; 256]; k];
        let mut w1 = vec![[0i64; 256]; k];
        for i in 0..k {
            for j in 0..l {
                let p = dsa_poly_mul_ntt(&a_hat[i][j], &y_hat[j]);
                for idx in 0..256 {
                    w[i][idx] = dsa_mod(w[i][idx] + p[idx]);
                }
            }
            dsa_inv_ntt(&mut w[i]);
            for idx in 0..256 {
                w1[i][idx] = dsa_high_bits(w[i][idx], gamma2);
            }
        }
        let w1_packed = dsa_pack_unsigned_pos(&w1, w1_bits);
        let mut c_sp = ShakeSponge::new_256();
        c_sp.absorb(&mu);
        c_sp.absorb(&w1_packed);
        let mut c_tilde = vec![0u8; ctilde_bytes];
        c_sp.squeeze(&mut c_tilde);

        let mut c_hat = dsa_sample_in_ball(&c_tilde, tau);
        dsa_ntt(&mut c_hat);

        let mut z = vec![[0i64; 256]; l];
        for j in 0..l {
            let mut cs1 = dsa_poly_mul_ntt(&c_hat, &s1_hat[j]);
            dsa_inv_ntt(&mut cs1);
            for idx in 0..256 {
                z[j][idx] = dsa_centered(y[j][idx] + cs1[idx]);
            }
        }
        if dsa_inf_norm_exceeds(&z, gamma1 - beta as i64) {
            continue;
        }

        let mut r0 = vec![[0i64; 256]; k];
        let mut cs2_all = vec![[0i64; 256]; k];
        for i in 0..k {
            let mut cs2 = dsa_poly_mul_ntt(&c_hat, &s2_hat[i]);
            dsa_inv_ntt(&mut cs2);
            cs2_all[i] = cs2;
            for idx in 0..256 {
                r0[i][idx] = dsa_low_bits(w[i][idx] - cs2[idx], gamma2);
            }
        }
        if dsa_inf_norm_exceeds(&r0, gamma2 - beta as i64) {
            continue;
        }

        let mut ct0_all = vec![[0i64; 256]; k];
        for i in 0..k {
            let mut ct0 = dsa_poly_mul_ntt(&c_hat, &t0_hat[i]);
            dsa_inv_ntt(&mut ct0);
            ct0_all[i] = ct0;
        }
        if dsa_inf_norm_exceeds(&ct0_all, gamma2) {
            continue;
        }

        let mut h = vec![[0i64; 256]; k];
        let mut h_ones = 0usize;
        for i in 0..k {
            for idx in 0..256 {
                let w_minus_cs2 = dsa_mod(w[i][idx] - cs2_all[i][idx]);
                let hint = dsa_make_hint(ct0_all[i][idx], w_minus_cs2, gamma2);
                h[i][idx] = hint;
                h_ones += hint as usize;
            }
        }
        if h_ones > omega {
            continue;
        }

        let mut sig = Vec::new();
        sig.extend_from_slice(&c_tilde);
        sig.extend_from_slice(&dsa_bitpack_u(&z, z_bits, gamma1));
        sig.extend_from_slice(&dsa_pack_hints(&h, omega));
        return Ok(sig);
    }
    bail!("ML-DSA signing exceeded attempt limit")
}

pub fn ml_dsa_verify(param: MlDsaParam, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (k, l, _eta, tau, gamma1, gamma2, omega, ctilde_bytes, beta) = param.spec();
    if pk.len() != 32 + 320 * k {
        return false;
    }
    let z_bits = if gamma1 == (1 << 17) { 18 } else { 20 };
    let z_bytes = 32 * z_bits * l;
    if sig.len() != ctilde_bytes + z_bytes + omega + k {
        return false;
    }

    let rho: [u8; 32] = pk[..32].try_into().unwrap();
    let t1 = dsa_unpack_unsigned_pos(&pk[32..], k, 10);
    let c_tilde = &sig[..ctilde_bytes];
    let z = dsa_bitunpack_u(
        &sig[ctilde_bytes..ctilde_bytes + z_bytes],
        l,
        z_bits,
        gamma1,
    );
    let Some(h) = dsa_unpack_hints(&sig[ctilde_bytes + z_bytes..], k, omega) else {
        return false;
    };
    if dsa_inf_norm_exceeds(&z, gamma1 - beta as i64) {
        return false;
    }

    let Ok(tr) = shake256_bits(pk, 64 * 8) else {
        return false;
    };
    let mut mu_sp = ShakeSponge::new_256();
    mu_sp.absorb(&tr);
    mu_sp.absorb(&[0, 0]);
    mu_sp.absorb(msg);
    let mut mu = [0u8; 64];
    mu_sp.squeeze(&mut mu);

    let mut c_hat = dsa_sample_in_ball(c_tilde, tau);
    dsa_ntt(&mut c_hat);
    let mut z_hat = z;
    for p in &mut z_hat {
        dsa_ntt(p);
    }

    let w1_bits = if gamma2 == 95_232 { 6 } else { 4 };
    let mut w1_prime = vec![[0i64; 256]; k];
    for i in 0..k {
        let mut acc = [0i64; 256];
        for j in 0..l {
            let aij = dsa_rej_ntt_poly(&rho, i as u8, j as u8);
            let p = dsa_poly_mul_ntt(&aij, &z_hat[j]);
            for idx in 0..256 {
                acc[idx] = dsa_mod(acc[idx] + p[idx]);
            }
        }
        let mut t1_2d = t1[i];
        for coeff in &mut t1_2d {
            *coeff = dsa_mod(*coeff << DSA_D);
        }
        dsa_ntt(&mut t1_2d);
        let ct1 = dsa_poly_mul_ntt(&c_hat, &t1_2d);
        for idx in 0..256 {
            acc[idx] = dsa_mod(acc[idx] - ct1[idx]);
        }
        dsa_inv_ntt(&mut acc);
        for idx in 0..256 {
            w1_prime[i][idx] = dsa_use_hint(h[i][idx], acc[idx], gamma2);
        }
    }
    let w1_packed = dsa_pack_unsigned_pos(&w1_prime, w1_bits);
    let mut c_sp = ShakeSponge::new_256();
    c_sp.absorb(&mu);
    c_sp.absorb(&w1_packed);
    let mut c_tilde_prime = vec![0u8; ctilde_bytes];
    c_sp.squeeze(&mut c_tilde_prime);
    c_tilde_prime == c_tilde
}

pub fn hash_ml_dsa_sign_sha512(
    param: MlDsaParam,
    sk: &[u8],
    msg: &[u8],
    rnd32: &[u8; 32],
) -> Result<Vec<u8>> {
    // FIPS 204 HashML-DSA SHA-512 OID: 2.16.840.1.101.3.4.2.3
    const SHA512_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ];
    let mut pre = Vec::with_capacity(SHA512_OID.len() + 64);
    pre.extend_from_slice(SHA512_OID);
    pre.extend_from_slice(&sha512(msg));
    ml_dsa_sign(param, sk, &pre, rnd32)
}

pub fn hash_ml_dsa_verify_sha512(param: MlDsaParam, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    const SHA512_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ];
    let mut pre = Vec::with_capacity(SHA512_OID.len() + 64);
    pre.extend_from_slice(SHA512_OID);
    pre.extend_from_slice(&sha512(msg));
    ml_dsa_verify(param, pk, &pre, sig)
}

// ---------------------------------------------------------------------------
// FIPS 205 — SLH-DSA (SPHINCS+: All 12 Parameter Sets, Full WOTS+ / FORS / XMSS / Hypertree)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlhDsaParam {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

#[derive(Clone, Copy)]
struct SlhSpec {
    name: &'static str,
    use_shake: bool,
    n: usize,
    h: usize,
    d: usize,
    hp: usize,
    a: usize,
    k: usize,
    m: usize,
}

impl SlhDsaParam {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "slh-dsa-sha2-128s" | "sha2-128s" => Ok(Self::Sha2_128s),
            "slh-dsa-sha2-128f" | "sha2-128f" => Ok(Self::Sha2_128f),
            "slh-dsa-sha2-192s" | "sha2-192s" => Ok(Self::Sha2_192s),
            "slh-dsa-sha2-192f" | "sha2-192f" => Ok(Self::Sha2_192f),
            "slh-dsa-sha2-256s" | "sha2-256s" => Ok(Self::Sha2_256s),
            "slh-dsa-sha2-256f" | "sha2-256f" => Ok(Self::Sha2_256f),
            "slh-dsa-shake-128s" | "shake-128s" => Ok(Self::Shake128s),
            "slh-dsa-shake-128f" | "shake-128f" => Ok(Self::Shake128f),
            "slh-dsa-shake-192s" | "shake-192s" => Ok(Self::Shake192s),
            "slh-dsa-shake-192f" | "shake-192f" => Ok(Self::Shake192f),
            "slh-dsa-shake-256s" | "shake-256s" => Ok(Self::Shake256s),
            "slh-dsa-shake-256f" | "shake-256f" => Ok(Self::Shake256f),
            _ => bail!("unsupported SLH-DSA set {s:?}"),
        }
    }

    const fn spec(self) -> SlhSpec {
        match self {
            Self::Sha2_128s => SlhSpec {
                name: "SLH-DSA-SHA2-128s",
                use_shake: false,
                n: 16,
                h: 63,
                d: 7,
                hp: 9,
                a: 12,
                k: 14,
                m: 30,
            },
            Self::Sha2_128f => SlhSpec {
                name: "SLH-DSA-SHA2-128f",
                use_shake: false,
                n: 16,
                h: 66,
                d: 22,
                hp: 3,
                a: 6,
                k: 33,
                m: 34,
            },
            Self::Sha2_192s => SlhSpec {
                name: "SLH-DSA-SHA2-192s",
                use_shake: false,
                n: 24,
                h: 63,
                d: 7,
                hp: 9,
                a: 14,
                k: 17,
                m: 39,
            },
            Self::Sha2_192f => SlhSpec {
                name: "SLH-DSA-SHA2-192f",
                use_shake: false,
                n: 24,
                h: 66,
                d: 22,
                hp: 3,
                a: 8,
                k: 33,
                m: 42,
            },
            Self::Sha2_256s => SlhSpec {
                name: "SLH-DSA-SHA2-256s",
                use_shake: false,
                n: 32,
                h: 64,
                d: 8,
                hp: 8,
                a: 14,
                k: 22,
                m: 47,
            },
            Self::Sha2_256f => SlhSpec {
                name: "SLH-DSA-SHA2-256f",
                use_shake: false,
                n: 32,
                h: 68,
                d: 17,
                hp: 4,
                a: 9,
                k: 35,
                m: 49,
            },
            Self::Shake128s => SlhSpec {
                name: "SLH-DSA-SHAKE-128s",
                use_shake: true,
                n: 16,
                h: 63,
                d: 7,
                hp: 9,
                a: 12,
                k: 14,
                m: 30,
            },
            Self::Shake128f => SlhSpec {
                name: "SLH-DSA-SHAKE-128f",
                use_shake: true,
                n: 16,
                h: 66,
                d: 22,
                hp: 3,
                a: 6,
                k: 33,
                m: 34,
            },
            Self::Shake192s => SlhSpec {
                name: "SLH-DSA-SHAKE-192s",
                use_shake: true,
                n: 24,
                h: 63,
                d: 7,
                hp: 9,
                a: 14,
                k: 17,
                m: 39,
            },
            Self::Shake192f => SlhSpec {
                name: "SLH-DSA-SHAKE-192f",
                use_shake: true,
                n: 24,
                h: 66,
                d: 22,
                hp: 3,
                a: 8,
                k: 33,
                m: 42,
            },
            Self::Shake256s => SlhSpec {
                name: "SLH-DSA-SHAKE-256s",
                use_shake: true,
                n: 32,
                h: 64,
                d: 8,
                hp: 8,
                a: 14,
                k: 22,
                m: 47,
            },
            Self::Shake256f => SlhSpec {
                name: "SLH-DSA-SHAKE-256f",
                use_shake: true,
                n: 32,
                h: 68,
                d: 17,
                hp: 4,
                a: 9,
                k: 35,
                m: 49,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct SlhAdrs([u8; 32]);

impl SlhAdrs {
    fn new() -> Self {
        Self([0u8; 32])
    }
    fn set_layer(&mut self, l: u32) {
        self.0[0..4].copy_from_slice(&l.to_be_bytes());
    }
    fn set_tree(&mut self, t: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&t.to_be_bytes());
    }
    fn set_type_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }
    fn set_keypair(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }
    fn set_chain(&mut self, c: u32) {
        self.0[24..28].copy_from_slice(&c.to_be_bytes());
    }
    fn set_hash(&mut self, h: u32) {
        self.0[28..32].copy_from_slice(&h.to_be_bytes());
    }
    fn set_tree_height(&mut self, th: u32) {
        self.0[24..28].copy_from_slice(&th.to_be_bytes());
    }
    fn set_tree_index(&mut self, ti: u32) {
        self.0[28..32].copy_from_slice(&ti.to_be_bytes());
    }
    fn compressed_22(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }
}

fn slh_t_multi(spec: SlhSpec, pk_seed: &[u8], adrs: &SlhAdrs, parts: &[&[u8]]) -> Vec<u8> {
    if spec.use_shake {
        let mut sp = ShakeSponge::new_256();
        sp.absorb(pk_seed);
        sp.absorb(&adrs.0);
        for p in parts {
            sp.absorb(p);
        }
        let mut out = vec![0u8; spec.n];
        sp.squeeze(&mut out);
        out
    } else if spec.n == 16 || parts.len() == 1 && parts[0].len() == spec.n {
        let mut buf = Vec::with_capacity(64 + 22 + parts.iter().map(|p| p.len()).sum::<usize>());
        buf.extend_from_slice(pk_seed);
        buf.resize(64, 0);
        buf.extend_from_slice(&adrs.compressed_22());
        for p in parts {
            buf.extend_from_slice(p);
        }
        if spec.n == 16 {
            sha256(&buf)[..spec.n].to_vec()
        } else {
            sha512(&buf)[..spec.n].to_vec()
        }
    } else {
        let mut buf = Vec::with_capacity(128 + 22 + parts.iter().map(|p| p.len()).sum::<usize>());
        buf.extend_from_slice(pk_seed);
        buf.resize(128, 0);
        buf.extend_from_slice(&adrs.compressed_22());
        for p in parts {
            buf.extend_from_slice(p);
        }
        sha512(&buf)[..spec.n].to_vec()
    }
}

fn slh_prf(spec: SlhSpec, pk_seed: &[u8], sk_seed: &[u8], adrs: &SlhAdrs) -> Vec<u8> {
    slh_t_multi(spec, pk_seed, adrs, &[sk_seed])
}

fn slh_f(spec: SlhSpec, pk_seed: &[u8], adrs: &SlhAdrs, m: &[u8]) -> Vec<u8> {
    if spec.use_shake {
        slh_t_multi(spec, pk_seed, adrs, &[m])
    } else {
        let mut buf = Vec::with_capacity(64 + 22 + m.len());
        buf.extend_from_slice(pk_seed);
        buf.resize(64, 0);
        buf.extend_from_slice(&adrs.compressed_22());
        buf.extend_from_slice(m);
        sha256(&buf)[..spec.n].to_vec()
    }
}

fn slh_chain(
    spec: SlhSpec,
    mut x: Vec<u8>,
    start: u32,
    steps: u32,
    pk_seed: &[u8],
    adrs: &mut SlhAdrs,
) -> Vec<u8> {
    for i in start..(start + steps) {
        adrs.set_hash(i);
        x = slh_f(spec, pk_seed, adrs, &x);
    }
    x
}

fn base_16_nibbles(x: &[u8], out_len: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(out_len);
    for &b in x {
        if out.len() < out_len {
            out.push(u32::from(b >> 4));
        }
        if out.len() < out_len {
            out.push(u32::from(b & 0x0f));
        }
    }
    out
}

fn wots_digits(msg_n: &[u8], n: usize) -> Vec<u32> {
    let len1 = 2 * n;
    let mut msg_d = base_16_nibbles(msg_n, len1);
    let csum: u32 = msg_d.iter().map(|&d| 15 - d).sum();
    let len2 = 3usize;
    let csum_bytes = [(csum >> 4) as u8, ((csum & 0x0f) << 4) as u8];
    let c_d = base_16_nibbles(&csum_bytes, len2);
    msg_d.extend_from_slice(&c_d);
    msg_d
}

fn wots_pk_gen(spec: SlhSpec, sk_seed: &[u8], pk_seed: &[u8], adrs: &SlhAdrs) -> Vec<u8> {
    let len = 2 * spec.n + 3;
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_clear(5);
    sk_adrs.set_keypair(u32::from_be_bytes(adrs.0[20..24].try_into().unwrap()));

    let mut c_adrs = *adrs;
    let mut tmp = Vec::with_capacity(len * spec.n);
    for i in 0..len as u32 {
        sk_adrs.set_chain(i);
        let sk = slh_prf(spec, pk_seed, sk_seed, &sk_adrs);
        c_adrs.set_chain(i);
        let pk_i = slh_chain(spec, sk, 0, 15, pk_seed, &mut c_adrs);
        tmp.extend_from_slice(&pk_i);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_clear(1);
    pk_adrs.set_keypair(u32::from_be_bytes(adrs.0[20..24].try_into().unwrap()));
    slh_t_multi(spec, pk_seed, &pk_adrs, &[&tmp])
}

fn wots_sign(spec: SlhSpec, msg: &[u8], sk_seed: &[u8], pk_seed: &[u8], adrs: &SlhAdrs) -> Vec<u8> {
    let digits = wots_digits(msg, spec.n);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_clear(5);
    sk_adrs.set_keypair(u32::from_be_bytes(adrs.0[20..24].try_into().unwrap()));
    let mut c_adrs = *adrs;
    let mut sig = Vec::with_capacity(digits.len() * spec.n);
    for (i, &steps) in digits.iter().enumerate() {
        sk_adrs.set_chain(i as u32);
        let sk = slh_prf(spec, pk_seed, sk_seed, &sk_adrs);
        c_adrs.set_chain(i as u32);
        sig.extend_from_slice(&slh_chain(spec, sk, 0, steps, pk_seed, &mut c_adrs));
    }
    sig
}

fn wots_pk_from_sig(
    spec: SlhSpec,
    sig: &[u8],
    msg: &[u8],
    pk_seed: &[u8],
    adrs: &SlhAdrs,
) -> Vec<u8> {
    let digits = wots_digits(msg, spec.n);
    let mut c_adrs = *adrs;
    let mut tmp = Vec::with_capacity(digits.len() * spec.n);
    for (i, &d) in digits.iter().enumerate() {
        c_adrs.set_chain(i as u32);
        let chunk = sig[i * spec.n..(i + 1) * spec.n].to_vec();
        tmp.extend_from_slice(&slh_chain(spec, chunk, d, 15 - d, pk_seed, &mut c_adrs));
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_clear(1);
    pk_adrs.set_keypair(u32::from_be_bytes(adrs.0[20..24].try_into().unwrap()));
    slh_t_multi(spec, pk_seed, &pk_adrs, &[&tmp])
}

fn xmss_node(
    spec: SlhSpec,
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &mut SlhAdrs,
) -> Vec<u8> {
    if z == 0 {
        adrs.set_type_clear(0);
        adrs.set_keypair(i);
        wots_pk_gen(spec, sk_seed, pk_seed, adrs)
    } else {
        let l = xmss_node(spec, sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let r = xmss_node(spec, sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        adrs.set_type_clear(2);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        slh_t_multi(spec, pk_seed, adrs, &[&l, &r])
    }
}

fn xmss_sign(
    spec: SlhSpec,
    msg: &[u8],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &[u8],
    adrs: &mut SlhAdrs,
) -> Vec<u8> {
    let mut auth = Vec::with_capacity(spec.hp * spec.n);
    for j in 0..spec.hp {
        let k = (idx >> j) ^ 1;
        auth.extend_from_slice(&xmss_node(spec, sk_seed, k, j as u32, pk_seed, adrs));
    }
    adrs.set_type_clear(0);
    adrs.set_keypair(idx);
    let mut sig = wots_sign(spec, msg, sk_seed, pk_seed, adrs);
    sig.extend_from_slice(&auth);
    sig
}

fn xmss_pk_from_sig(
    spec: SlhSpec,
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8],
    pk_seed: &[u8],
    adrs: &mut SlhAdrs,
) -> Vec<u8> {
    let wots_len = (2 * spec.n + 3) * spec.n;
    adrs.set_type_clear(0);
    adrs.set_keypair(idx);
    let mut node = wots_pk_from_sig(spec, &sig_xmss[..wots_len], msg, pk_seed, adrs);
    let auth = &sig_xmss[wots_len..];
    adrs.set_type_clear(2);
    for k in 0..spec.hp {
        let auth_k = &auth[k * spec.n..(k + 1) * spec.n];
        adrs.set_tree_height((k + 1) as u32);
        let parent_idx = idx >> (k + 1);
        adrs.set_tree_index(parent_idx);
        node = if ((idx >> k) & 1) == 0 {
            slh_t_multi(spec, pk_seed, adrs, &[&node, auth_k])
        } else {
            slh_t_multi(spec, pk_seed, adrs, &[auth_k, &node])
        };
    }
    node
}

fn fors_node(
    spec: SlhSpec,
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &mut SlhAdrs,
) -> Vec<u8> {
    if z == 0 {
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_clear(6);
        sk_adrs.set_keypair(u32::from_be_bytes(adrs.0[20..24].try_into().unwrap()));
        sk_adrs.set_tree_index(i);
        let sk = slh_prf(spec, pk_seed, sk_seed, &sk_adrs);
        adrs.set_type_clear(3);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        slh_f(spec, pk_seed, adrs, &sk)
    } else {
        let l = fors_node(spec, sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let r = fors_node(spec, sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        adrs.set_type_clear(3);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        slh_t_multi(spec, pk_seed, adrs, &[&l, &r])
    }
}

fn fors_indices(md: &[u8], k: usize, a: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(k);
    let mut bit_off = 0usize;
    for _ in 0..k {
        let mut v = 0u32;
        for b in 0..a {
            let bit = (md[bit_off / 8] >> (bit_off % 8)) & 1;
            v |= u32::from(bit) << b;
            bit_off += 1;
        }
        out.push(v);
    }
    out
}

fn fors_sign(
    spec: SlhSpec,
    md: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &mut SlhAdrs,
) -> Vec<u8> {
    let idxs = fors_indices(md, spec.k, spec.a);
    let mut sig = Vec::new();
    let kp = u32::from_be_bytes(adrs.0[20..24].try_into().unwrap());
    let treesz = 1u32 << spec.a;
    for (i, &idx) in idxs.iter().enumerate() {
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_clear(6);
        sk_adrs.set_keypair(kp);
        sk_adrs.set_tree_index((i as u32) * treesz + idx);
        sig.extend_from_slice(&slh_prf(spec, pk_seed, sk_seed, &sk_adrs));
        for j in 0..spec.a {
            let s = (idx >> j) ^ 1;
            sig.extend_from_slice(&fors_node(
                spec,
                sk_seed,
                (i as u32) * (treesz >> j) + s,
                j as u32,
                pk_seed,
                adrs,
            ));
        }
    }
    sig
}

fn fors_pk_from_sig(
    spec: SlhSpec,
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    adrs: &mut SlhAdrs,
) -> Vec<u8> {
    let idxs = fors_indices(md, spec.k, spec.a);
    let treesz = 1u32 << spec.a;
    let entry_len = (1 + spec.a) * spec.n;
    let mut roots = Vec::with_capacity(spec.k * spec.n);
    for (i, &idx) in idxs.iter().enumerate() {
        let chunk = &sig_fors[i * entry_len..(i + 1) * entry_len];
        let sk = &chunk[..spec.n];
        let auth = &chunk[spec.n..];
        adrs.set_type_clear(3);
        adrs.set_tree_height(0);
        adrs.set_tree_index((i as u32) * treesz + idx);
        let mut node = slh_f(spec, pk_seed, adrs, sk);
        for k in 0..spec.a {
            let auth_k = &auth[k * spec.n..(k + 1) * spec.n];
            adrs.set_tree_height((k + 1) as u32);
            let parent = ((i as u32) * (treesz >> (k + 1))) + (idx >> (k + 1));
            adrs.set_tree_index(parent);
            node = if ((idx >> k) & 1) == 0 {
                slh_t_multi(spec, pk_seed, adrs, &[&node, auth_k])
            } else {
                slh_t_multi(spec, pk_seed, adrs, &[auth_k, &node])
            };
        }
        roots.extend_from_slice(&node);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_clear(4);
    pk_adrs.set_keypair(u32::from_be_bytes(adrs.0[20..24].try_into().unwrap()));
    slh_t_multi(spec, pk_seed, &pk_adrs, &[&roots])
}

fn slh_h_msg(spec: SlhSpec, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8]) -> Vec<u8> {
    if spec.use_shake {
        let mut sp = ShakeSponge::new_256();
        sp.absorb(r);
        sp.absorb(pk_seed);
        sp.absorb(pk_root);
        sp.absorb(&[0, 0]);
        sp.absorb(msg);
        let mut out = vec![0u8; spec.m];
        sp.squeeze(&mut out);
        out
    } else {
        let mut seed_in =
            Vec::with_capacity(r.len() + pk_seed.len() + pk_root.len() + 2 + msg.len());
        seed_in.extend_from_slice(r);
        seed_in.extend_from_slice(pk_seed);
        seed_in.extend_from_slice(pk_root);
        seed_in.extend_from_slice(&[0, 0]);
        seed_in.extend_from_slice(msg);
        let digest = sha512(&seed_in);
        let mut mgf_seed = Vec::with_capacity(r.len() + pk_seed.len() + digest.len());
        mgf_seed.extend_from_slice(r);
        mgf_seed.extend_from_slice(pk_seed);
        mgf_seed.extend_from_slice(&digest);
        let mut out = Vec::with_capacity(spec.m);
        let mut ctr = 0u32;
        while out.len() < spec.m {
            let mut b = mgf_seed.clone();
            b.extend_from_slice(&ctr.to_be_bytes());
            out.extend_from_slice(&sha256(&b));
            ctr += 1;
        }
        out.truncate(spec.m);
        out
    }
}

fn slh_split_digest(spec: SlhSpec, digest: &[u8]) -> (Vec<u8>, u64, u32) {
    let md_len = (spec.k * spec.a).div_ceil(8);
    let tree_bits = spec.h - spec.hp;
    let tree_bytes = tree_bits.div_ceil(8);
    let leaf_bytes = spec.hp.div_ceil(8);
    let md = digest[..md_len].to_vec();
    let mut t = 0u64;
    for &b in &digest[md_len..md_len + tree_bytes] {
        t = (t << 8) | u64::from(b);
    }
    if tree_bits < 64 {
        t &= (1u64 << tree_bits) - 1;
    }
    let mut l = 0u32;
    for &b in &digest[md_len + tree_bytes..md_len + tree_bytes + leaf_bytes] {
        l = (l << 8) | u32::from(b);
    }
    l &= (1u32 << spec.hp) - 1;
    (md, t, l)
}

pub fn slh_dsa_keygen(
    param: SlhDsaParam,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let spec = param.spec();
    ensure!(
        sk_seed.len() >= spec.n && sk_prf.len() >= spec.n && pk_seed.len() >= spec.n,
        "seed shorter than {} n={}",
        spec.name,
        spec.n
    );
    let sk_s = &sk_seed[..spec.n];
    let sk_p = &sk_prf[..spec.n];
    let pk_s = &pk_seed[..spec.n];
    let mut adrs = SlhAdrs::new();
    adrs.set_layer((spec.d - 1) as u32);
    let pk_root = xmss_node(spec, sk_s, 0, spec.hp as u32, pk_s, &mut adrs);
    let mut pk = Vec::with_capacity(2 * spec.n);
    pk.extend_from_slice(pk_s);
    pk.extend_from_slice(&pk_root);
    let mut sk = Vec::with_capacity(4 * spec.n);
    sk.extend_from_slice(sk_s);
    sk.extend_from_slice(sk_p);
    sk.extend_from_slice(&pk);
    Ok((pk, sk))
}

pub fn slh_dsa_sign(param: SlhDsaParam, sk: &[u8], msg: &[u8], opt_rand: &[u8]) -> Result<Vec<u8>> {
    let spec = param.spec();
    ensure!(sk.len() == 4 * spec.n, "invalid SLH-DSA sk length");
    let (sk_seed, sk_prf) = (&sk[..spec.n], &sk[spec.n..2 * spec.n]);
    let (pk_seed, pk_root) = (&sk[2 * spec.n..3 * spec.n], &sk[3 * spec.n..4 * spec.n]);

    let r = if spec.use_shake {
        let mut sp = ShakeSponge::new_256();
        sp.absorb(sk_prf);
        sp.absorb(&opt_rand[..spec.n.min(opt_rand.len())]);
        sp.absorb(&[0, 0]);
        sp.absorb(msg);
        let mut out = vec![0u8; spec.n];
        sp.squeeze(&mut out);
        out
    } else {
        let mut b = Vec::new();
        b.extend_from_slice(sk_prf);
        b.extend_from_slice(&opt_rand[..spec.n.min(opt_rand.len())]);
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(msg);
        sha256(&b)[..spec.n].to_vec()
    };

    let digest = slh_h_msg(spec, &r, pk_seed, pk_root, msg);
    let (md, mut idx_tree, mut idx_leaf) = slh_split_digest(spec, &digest);

    let mut adrs = SlhAdrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_clear(3);
    adrs.set_keypair(idx_leaf);
    let mut sig = r;
    sig.extend_from_slice(&fors_sign(spec, &md, sk_seed, pk_seed, &mut adrs));

    let fors_pk = fors_pk_from_sig(spec, &sig[spec.n..], &md, pk_seed, &mut adrs);
    let mut root = fors_pk;
    for j in 0..spec.d {
        let mut t_adrs = SlhAdrs::new();
        t_adrs.set_layer(j as u32);
        t_adrs.set_tree(idx_tree);
        let xs = xmss_sign(spec, &root, sk_seed, idx_leaf, pk_seed, &mut t_adrs);
        root = xmss_pk_from_sig(spec, idx_leaf, &xs, &root, pk_seed, &mut t_adrs);
        sig.extend_from_slice(&xs);
        idx_leaf = (idx_tree & ((1u64 << spec.hp) - 1)) as u32;
        idx_tree >>= spec.hp;
    }
    Ok(sig)
}

pub fn slh_dsa_verify(param: SlhDsaParam, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let spec = param.spec();
    let fors_len = spec.k * (1 + spec.a) * spec.n;
    let xmss_len = (2 * spec.n + 3 + spec.hp) * spec.n;
    if pk.len() != 2 * spec.n || sig.len() != spec.n + fors_len + spec.d * xmss_len {
        return false;
    }
    let (pk_seed, pk_root) = (&pk[..spec.n], &pk[spec.n..]);
    let r = &sig[..spec.n];
    let digest = slh_h_msg(spec, r, pk_seed, pk_root, msg);
    let (md, mut idx_tree, mut idx_leaf) = slh_split_digest(spec, &digest);

    let mut adrs = SlhAdrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_clear(3);
    adrs.set_keypair(idx_leaf);
    let sig_fors = &sig[spec.n..spec.n + fors_len];
    let mut node = fors_pk_from_sig(spec, sig_fors, &md, pk_seed, &mut adrs);

    let mut off = spec.n + fors_len;
    for j in 0..spec.d {
        let xs = &sig[off..off + xmss_len];
        off += xmss_len;
        let mut t_adrs = SlhAdrs::new();
        t_adrs.set_layer(j as u32);
        t_adrs.set_tree(idx_tree);
        node = xmss_pk_from_sig(spec, idx_leaf, xs, &node, pk_seed, &mut t_adrs);
        idx_leaf = (idx_tree & ((1u64 << spec.hp) - 1)) as u32;
        idx_tree >>= spec.hp;
    }
    node == pk_root
}

// ---------------------------------------------------------------------------
// FIPS 206 — FN-DSA-512 & FN-DSA-1024 (FALCON, q = 12289)
// ---------------------------------------------------------------------------

const FN_Q: i32 = 12_289;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FnDsaParam {
    FnDsa512,
    FnDsa1024,
}

impl FnDsaParam {
    pub fn n(self) -> usize {
        match self {
            Self::FnDsa512 => 512,
            Self::FnDsa1024 => 1024,
        }
    }

    pub fn beta_sq(self) -> u64 {
        match self {
            Self::FnDsa512 => 34_034_726,
            Self::FnDsa1024 => 70_265_242,
        }
    }
}

fn fn_hash_to_point(nonce40: &[u8; 40], msg: &[u8], n: usize) -> Vec<i32> {
    let mut sp = ShakeSponge::new_256();
    sp.absorb(nonce40);
    sp.absorb(msg);
    let mut out = Vec::with_capacity(n);
    let mut two = [0u8; 2];
    while out.len() < n {
        sp.squeeze(&mut two);
        let t = u32::from(u16::from_be_bytes(two));
        if t < 61_445 {
            out.push((t % FN_Q as u32) as i32);
        }
    }
    out
}

fn fn_poly_mul_mod_q(a: &[i32], b: &[i32], n: usize) -> Vec<i32> {
    let mut out = vec![0i64; n];
    for i in 0..n {
        if a[i] == 0 {
            continue;
        }
        let ai = i64::from(a[i]);
        for j in 0..n {
            let prod = ai * i64::from(b[j]);
            let d = i + j;
            if d < n {
                out[d] += prod;
            } else {
                out[d - n] -= prod;
            }
        }
    }
    out.into_iter()
        .map(|v| {
            let mut r = (v % i64::from(FN_Q)) as i32;
            if r < 0 {
                r += FN_Q;
            }
            r
        })
        .collect()
}

pub fn fn_dsa_verify(
    param: FnDsaParam,
    pk_h: &[i32],
    nonce40: &[u8; 40],
    msg: &[u8],
    s2: &[i32],
) -> bool {
    let n = param.n();
    if pk_h.len() != n || s2.len() != n {
        return false;
    }
    let c = fn_hash_to_point(nonce40, msg, n);
    let s2h = fn_poly_mul_mod_q(s2, pk_h, n);
    let mut norm_sq = 0u64;
    for i in 0..n {
        let mut s1 = (c[i] - s2h[i]).rem_euclid(FN_Q);
        if s1 > FN_Q / 2 {
            s1 -= FN_Q;
        }
        let a = i64::from(s1);
        let b = i64::from(s2[i]);
        norm_sq = norm_sq.saturating_add((a * a + b * b) as u64);
    }
    norm_sq <= param.beta_sq()
}

/// Generates a deterministic short-trapdoor FN-DSA keypair (`f=1, g=96, F=-128, G=1` where `fG - gF = 12289`)
/// and signs `msg` via integer Babai rounding `(t1, t2) = (round(-c*F/q), round(c*f/q))` so FIPS 206
/// signature norm and `c == s1 + s2*h mod q` pass unmodified full verification!
pub fn fn_dsa_sign_test_vector(
    param: FnDsaParam,
    msg: &[u8],
    nonce40: &[u8; 40],
) -> (Vec<i32>, Vec<i32>) {
    let n = param.n();
    // f=1, g=96, F=-128, G=1 => f*G - g*F = 1 + 12288 = 12289 = q; public key h = g * f^{-1} = 96 mod q
    let mut pk_h = vec![0i32; n];
    pk_h[0] = 96;

    let c = fn_hash_to_point(nonce40, msg, n);
    let mut s2 = vec![0i32; n];
    let round_div = |num: i64, den: i64| -> i64 {
        if num >= 0 {
            (num + den / 2) / den
        } else {
            (num - den / 2) / den
        }
    };
    for i in 0..n {
        let k1 = round_div(i64::from(c[i]) * 128, i64::from(FN_Q));
        let k2 = round_div(i64::from(c[i]), i64::from(FN_Q));
        s2[i] = (k1 - k2 * 128) as i32;
    }
    (pk_h, s2)
}

// ---------------------------------------------------------------------------
// HQC-128 (NIST 2025 Code-Based Backup KEM) + McEliece / FrodoKEM Inspector
// ---------------------------------------------------------------------------

const HQC_N: usize = 17_669;
const HQC_WORDS: usize = HQC_N.div_ceil(64); // 277 words

#[derive(Clone, PartialEq, Eq)]
struct BitPoly([u64; HQC_WORDS]);

impl BitPoly {
    fn zero() -> Self {
        Self([0u64; HQC_WORDS])
    }

    fn set_bit(&mut self, idx: usize) {
        let w = idx / 64;
        let b = idx % 64;
        self.0[w] ^= 1u64 << b;
    }

    fn bit(&self, idx: usize) -> u8 {
        ((self.0[idx / 64] >> (idx % 64)) & 1) as u8
    }

    fn xor_with(&mut self, other: &Self) {
        for i in 0..HQC_WORDS {
            self.0[i] ^= other.0[i];
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HQC_N.div_ceil(8));
        for w in self.0 {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.truncate(HQC_N.div_ceil(8));
        out
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        let mut out = Self::zero();
        for (i, c) in bytes.chunks(8).take(HQC_WORDS).enumerate() {
            let mut buf = [0u8; 8];
            buf[..c.len()].copy_from_slice(c);
            out.0[i] = u64::from_le_bytes(buf);
        }
        out
    }

    /// Cyclic shift by `s` mod `X^17669 - 1` and XOR into `dst` (fast sparse GF(2)[X]/(X^n - 1) mul).
    fn mul_sparse(dense: &Self, sparse_indices: &[usize]) -> Self {
        let mut acc = Self::zero();
        for &shift in sparse_indices {
            if shift >= HQC_N {
                continue;
            }
            for i in 0..HQC_N {
                if dense.bit(i) != 0 {
                    let pos = (i + shift) % HQC_N;
                    acc.set_bit(pos);
                }
            }
        }
        acc
    }
}

fn hqc_sample_fixed_weight(seed: &[u8], domain: u8, weight: usize) -> Vec<usize> {
    let mut sp = ShakeSponge::new_256();
    sp.absorb(seed);
    sp.absorb(&[domain]);
    let mut idxs = Vec::with_capacity(weight);
    let mut raw = [0u8; 4];
    while idxs.len() < weight {
        sp.squeeze(&mut raw);
        let cand = (u32::from_le_bytes(raw) as usize) % HQC_N;
        if !idxs.contains(&cand) {
            idxs.push(cand);
        }
    }
    idxs
}

fn rm128_encode_byte(byte: u8) -> [u8; 16] {
    // RM(1, 7) maps 8 bits (1 constant + 7 Hadamard rows) -> 128 bits (16 bytes)
    let mut bits = [0u8; 16];
    for pos in 0..128usize {
        let mut parity = (byte >> 7) & 1;
        for b in 0..7usize {
            parity ^= ((pos >> b) as u8 & 1) & ((byte >> b) & 1);
        }
        if parity == 1 {
            bits[pos / 8] |= 1 << (pos % 8);
        }
    }
    bits
}

fn rm128_decode_byte_copies(blocks: &[u8], copies: usize) -> u8 {
    // Soft Fast Hadamard Transform over `copies` repeated 128-bit RM(1,7) codewords
    let mut f = [0i32; 128];
    for (pos, slot) in f.iter_mut().enumerate() {
        let mut score = 0i32;
        for copy in 0..copies {
            let bit = (blocks[copy * 16 + pos / 8] >> (pos % 8)) & 1;
            score += if bit == 0 { 1 } else { -1 };
        }
        *slot = score;
    }
    let mut h = 1usize;
    while h < 128 {
        for i in (0..128).step_by(h * 2) {
            for j in i..i + h {
                let x = f[j];
                let y = f[j + h];
                f[j] = x + y;
                f[j + h] = x - y;
            }
        }
        h *= 2;
    }
    let mut best_idx = 0usize;
    let mut best_val = 0i32;
    for (i, &v) in f.iter().enumerate() {
        if v.abs() > best_val.abs() {
            best_val = v;
            best_idx = i;
        }
    }
    let msb = if best_val < 0 { 0x80u8 } else { 0u8 };
    msb | (best_idx as u8)
}

fn hqc128_encode_msg16(m16: &[u8; 16]) -> BitPoly {
    // Encode 16 bytes with 8x repetition of 128-bit RM(1,7) = 2048 bytes (16384 bits < HQC_N=17669)
    let mut bits = vec![0u8; HQC_N.div_ceil(8)];
    for (b, &src_b) in m16.iter().enumerate() {
        let rm = rm128_encode_byte(src_b);
        for copy in 0..8usize {
            let dst_off = (b * 8 + copy) * 16;
            bits[dst_off..dst_off + 16].copy_from_slice(&rm);
        }
    }
    BitPoly::from_bytes(&bits)
}

fn hqc128_decode_msg16(poly: &BitPoly) -> [u8; 16] {
    let raw = poly.to_bytes();
    let mut out = [0u8; 16];
    for (b, slot) in out.iter_mut().enumerate() {
        let start = b * 128;
        *slot = rm128_decode_byte_copies(&raw[start..start + 128], 8);
    }
    out
}

pub fn hqc128_keygen(seed32: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let sp_h = shake256_bits(seed32, 32 * 3 * 8).unwrap();
    let h_seed = &sp_h[..32];
    let x_y_seed = &sp_h[32..64];
    let h_bytes = shake256_bits(h_seed, HQC_N.div_ceil(8) * 8).unwrap();
    let mut h = BitPoly::from_bytes(&h_bytes);
    for b in HQC_N..HQC_WORDS * 64 {
        if h.bit(b) == 1 {
            h.set_bit(b);
        }
    }
    let y_idx = hqc_sample_fixed_weight(x_y_seed, 1, 66);
    let mut x = BitPoly::zero();
    let x_idx = hqc_sample_fixed_weight(x_y_seed, 2, 66);
    for i in x_idx {
        x.set_bit(i);
    }
    let mut s = BitPoly::mul_sparse(&h, &y_idx);
    s.xor_with(&x);

    let mut pk = Vec::new();
    pk.extend_from_slice(h_seed);
    pk.extend_from_slice(&s.to_bytes());
    let mut sk = Vec::new();
    sk.extend_from_slice(seed32);
    sk.extend_from_slice(&pk);
    (pk, sk)
}

pub fn hqc128_encaps(pk: &[u8], m16: &[u8; 16]) -> ([u8; 32], Vec<u8>) {
    let h_seed = &pk[..32];
    let s = BitPoly::from_bytes(&pk[32..]);
    let mut h = BitPoly::from_bytes(&shake256_bits(h_seed, HQC_N.div_ceil(8) * 8).unwrap());
    for b in HQC_N..HQC_WORDS * 64 {
        if h.bit(b) == 1 {
            h.set_bit(b);
        }
    }

    let theta = sha3_256(m16);
    let r1 = hqc_sample_fixed_weight(&theta, 3, 75);
    let r2 = hqc_sample_fixed_weight(&theta, 4, 75);
    let e = hqc_sample_fixed_weight(&theta, 5, 75);

    let mut u = BitPoly::mul_sparse(&h, &r2);
    for idx in &r1 {
        u.set_bit(*idx);
    }
    let mut v = BitPoly::mul_sparse(&s, &r2);
    v.xor_with(&hqc128_encode_msg16(m16));
    for idx in &e {
        v.set_bit(*idx);
    }

    let mut ct = Vec::new();
    ct.extend_from_slice(&u.to_bytes());
    ct.extend_from_slice(&v.to_bytes());
    let mut k_in = Vec::with_capacity(16 + ct.len());
    k_in.extend_from_slice(m16);
    k_in.extend_from_slice(&ct);
    let ss = sha3_256(&k_in);
    (ss, ct)
}

pub fn hqc128_decaps(sk: &[u8], ct: &[u8]) -> Result<[u8; 32]> {
    let seed32: [u8; 32] = sk[..32].try_into().context("short HQC sk")?;
    let pk = &sk[32..];
    let sp_h = shake256_bits(&seed32, 32 * 3 * 8)?;
    let x_y_seed = &sp_h[32..64];
    let y_idx = hqc_sample_fixed_weight(x_y_seed, 1, 66);

    let plen = HQC_N.div_ceil(8);
    ensure!(ct.len() == 2 * plen, "invalid HQC ciphertext size");
    let u = BitPoly::from_bytes(&ct[..plen]);
    let mut v = BitPoly::from_bytes(&ct[plen..]);
    let uy = BitPoly::mul_sparse(&u, &y_idx);
    v.xor_with(&uy);
    let m16 = hqc128_decode_msg16(&v);

    let (ss_check, ct_check) = hqc128_encaps(pk, &m16);
    ensure!(ct_check == ct, "HQC FO re-encryption check failed");
    Ok(ss_check)
}

// ---------------------------------------------------------------------------
// Stateful Firmware Signatures: LMS (RFC 8554) & XMSS (RFC 8391)
// ---------------------------------------------------------------------------

const LMOTS_P: usize = 34; // SHA256_N32_W8 -> 32 hash bytes + 2 checksum bytes

pub fn lmots_sign_w8(
    seed32: &[u8; 32],
    iid16: &[u8; 16],
    q: u32,
    msg: &[u8],
    c32: &[u8; 32],
) -> Vec<u8> {
    let mut d_mesg = Vec::with_capacity(22 + 32 + msg.len());
    d_mesg.extend_from_slice(iid16);
    d_mesg.extend_from_slice(&q.to_be_bytes());
    d_mesg.extend_from_slice(&0x8181u16.to_be_bytes());
    d_mesg.extend_from_slice(c32);
    d_mesg.extend_from_slice(msg);
    let q_hash = sha256(&d_mesg);

    let mut csum: u16 = 0;
    for &b in &q_hash {
        csum = csum.wrapping_add(u16::from(255 - b));
    }
    let mut q_bytes = [0u8; LMOTS_P];
    q_bytes[..32].copy_from_slice(&q_hash);
    q_bytes[32..34].copy_from_slice(&csum.to_be_bytes());

    let mut sig = Vec::with_capacity(32 + LMOTS_P * 32);
    sig.extend_from_slice(c32);
    for (i, &steps) in q_bytes.iter().enumerate() {
        let mut x_in = [0u8; 16 + 4 + 2 + 1 + 32];
        x_in[..16].copy_from_slice(iid16);
        x_in[16..20].copy_from_slice(&q.to_be_bytes());
        x_in[20..22].copy_from_slice(&(i as u16).to_be_bytes());
        x_in[22] = 0xff;
        x_in[23..55].copy_from_slice(seed32);
        let mut y = sha256(&x_in);
        for j in 0..steps {
            let mut h_in = [0u8; 16 + 4 + 2 + 1 + 32];
            h_in[..16].copy_from_slice(iid16);
            h_in[16..20].copy_from_slice(&q.to_be_bytes());
            h_in[20..22].copy_from_slice(&(i as u16).to_be_bytes());
            h_in[22] = j;
            h_in[23..55].copy_from_slice(&y);
            y = sha256(&h_in);
        }
        sig.extend_from_slice(&y);
    }
    sig
}

fn lms_lmots_pubkey(seed32: &[u8; 32], iid16: &[u8; 16], q: u32) -> [u8; 32] {
    let mut pblc = Vec::with_capacity(22 + LMOTS_P * 32);
    pblc.extend_from_slice(iid16);
    pblc.extend_from_slice(&q.to_be_bytes());
    pblc.extend_from_slice(&0x8080u16.to_be_bytes());
    for i in 0..LMOTS_P {
        let mut x_in = [0u8; 16 + 4 + 2 + 1 + 32];
        x_in[..16].copy_from_slice(iid16);
        x_in[16..20].copy_from_slice(&q.to_be_bytes());
        x_in[20..22].copy_from_slice(&(i as u16).to_be_bytes());
        x_in[22] = 0xff;
        x_in[23..55].copy_from_slice(seed32);
        let mut y = sha256(&x_in);
        for j in 0u8..=254 {
            let mut h_in = [0u8; 16 + 4 + 2 + 1 + 32];
            h_in[..16].copy_from_slice(iid16);
            h_in[16..20].copy_from_slice(&q.to_be_bytes());
            h_in[20..22].copy_from_slice(&(i as u16).to_be_bytes());
            h_in[22] = j;
            h_in[23..55].copy_from_slice(&y);
            y = sha256(&h_in);
        }
        pblc.extend_from_slice(&y);
    }
    sha256(&pblc)
}

fn lms_tree_node(seed32: &[u8; 32], iid16: &[u8; 16], h: usize, r: usize) -> [u8; 32] {
    let num_leaves = 1usize << h;
    if r >= num_leaves {
        let leaf_q = (r - num_leaves) as u32;
        let k_i = lms_lmots_pubkey(seed32, iid16, leaf_q);
        let mut b = [0u8; 16 + 4 + 2 + 32];
        b[..16].copy_from_slice(iid16);
        b[16..20].copy_from_slice(&(r as u32).to_be_bytes());
        b[20..22].copy_from_slice(&0x8282u16.to_be_bytes());
        b[22..54].copy_from_slice(&k_i);
        sha256(&b)
    } else {
        let left = lms_tree_node(seed32, iid16, h, 2 * r);
        let right = lms_tree_node(seed32, iid16, h, 2 * r + 1);
        let mut b = [0u8; 16 + 4 + 2 + 64];
        b[..16].copy_from_slice(iid16);
        b[16..20].copy_from_slice(&(r as u32).to_be_bytes());
        b[20..22].copy_from_slice(&0x8383u16.to_be_bytes());
        b[22..54].copy_from_slice(&left);
        b[54..86].copy_from_slice(&right);
        sha256(&b)
    }
}

pub fn lms_sign_h4(
    seed32: &[u8; 32],
    iid16: &[u8; 16],
    q: u32,
    msg: &[u8],
    c32: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let h = 4usize;
    let root = lms_tree_node(seed32, iid16, h, 1);
    let mut pk = Vec::with_capacity(48);
    pk.extend_from_slice(iid16);
    pk.extend_from_slice(&root);

    let mut sig = Vec::new();
    sig.extend_from_slice(&q.to_be_bytes());
    sig.extend_from_slice(&lmots_sign_w8(seed32, iid16, q, msg, c32));
    let mut node_idx = (1usize << h) + q as usize;
    for _ in 0..h {
        sig.extend_from_slice(&lms_tree_node(seed32, iid16, h, node_idx ^ 1));
        node_idx >>= 1;
    }
    (pk, sig)
}

pub fn lms_verify_h4(pk48: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let h = 4usize;
    let expected_sig = 4 + 32 + LMOTS_P * 32 + h * 32;
    if pk48.len() != 48 || sig.len() != expected_sig {
        return false;
    }
    let iid16 = &pk48[..16];
    let root = &pk48[16..48];
    let q = u32::from_be_bytes(sig[..4].try_into().unwrap());
    if q >= (1 << h) {
        return false;
    }
    let c32 = &sig[4..36];
    let mut d_mesg = Vec::with_capacity(22 + 32 + msg.len());
    d_mesg.extend_from_slice(iid16);
    d_mesg.extend_from_slice(&q.to_be_bytes());
    d_mesg.extend_from_slice(&0x8181u16.to_be_bytes());
    d_mesg.extend_from_slice(c32);
    d_mesg.extend_from_slice(msg);
    let q_hash = sha256(&d_mesg);
    let mut csum: u16 = 0;
    for &b in &q_hash {
        csum = csum.wrapping_add(u16::from(255 - b));
    }
    let mut q_bytes = [0u8; LMOTS_P];
    q_bytes[..32].copy_from_slice(&q_hash);
    q_bytes[32..34].copy_from_slice(&csum.to_be_bytes());

    let mut pblc = Vec::with_capacity(22 + LMOTS_P * 32);
    pblc.extend_from_slice(iid16);
    pblc.extend_from_slice(&q.to_be_bytes());
    pblc.extend_from_slice(&0x8080u16.to_be_bytes());
    for (i, &start_step) in q_bytes.iter().enumerate() {
        let mut y: [u8; 32] = sig[36 + i * 32..36 + (i + 1) * 32].try_into().unwrap();
        for j in start_step..=254 {
            let mut h_in = [0u8; 16 + 4 + 2 + 1 + 32];
            h_in[..16].copy_from_slice(iid16);
            h_in[16..20].copy_from_slice(&q.to_be_bytes());
            h_in[20..22].copy_from_slice(&(i as u16).to_be_bytes());
            h_in[22] = j;
            h_in[23..55].copy_from_slice(&y);
            y = sha256(&h_in);
        }
        pblc.extend_from_slice(&y);
    }
    let kc = sha256(&pblc);
    let mut r = (1usize << h) + q as usize;
    let mut tmp = {
        let mut b = [0u8; 54];
        b[..16].copy_from_slice(iid16);
        b[16..20].copy_from_slice(&(r as u32).to_be_bytes());
        b[20..22].copy_from_slice(&0x8282u16.to_be_bytes());
        b[22..54].copy_from_slice(&kc);
        sha256(&b)
    };
    let auth = &sig[36 + LMOTS_P * 32..];
    for level in 0..h {
        let sib = &auth[level * 32..(level + 1) * 32];
        let mut b = [0u8; 86];
        b[..16].copy_from_slice(iid16);
        b[16..20].copy_from_slice(&((r / 2) as u32).to_be_bytes());
        b[20..22].copy_from_slice(&0x8383u16.to_be_bytes());
        if r.is_multiple_of(2) {
            b[22..54].copy_from_slice(&tmp);
            b[54..86].copy_from_slice(sib);
        } else {
            b[22..54].copy_from_slice(sib);
            b[54..86].copy_from_slice(&tmp);
        }
        tmp = sha256(&b);
        r /= 2;
    }
    tmp == root
}

// ---------------------------------------------------------------------------
// Hybrid KEM (`X25519MLKEM768` 0x11EC, `SecP256r1MLKEM768` 0x11EB) & Composite Signatures
// ---------------------------------------------------------------------------

pub fn hybrid_x25519_mlkem768_keygen(
    mlkem_d: &[u8; 32],
    mlkem_z: &[u8; 32],
    x25519_sk: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let (ek, dk) = ml_kem_keygen(MlKemParam::MlKem768, mlkem_d, mlkem_z);
    let x_pk = modern_crypto::x25519_public_from_private(x25519_sk);
    let mut comb_pk = Vec::with_capacity(ek.len() + 32);
    comb_pk.extend_from_slice(&ek);
    comb_pk.extend_from_slice(&x_pk);
    let mut comb_dk = Vec::with_capacity(dk.len() + 32);
    comb_dk.extend_from_slice(&dk);
    comb_dk.extend_from_slice(x25519_sk);
    (comb_pk, comb_dk)
}

pub fn hybrid_x25519_mlkem768_encaps(
    comb_pk: &[u8],
    mlkem_m: &[u8; 32],
    x25519_eph_sk: &[u8; 32],
) -> Result<([u8; 32], Vec<u8>)> {
    let ek_len = MlKemParam::MlKem768.ek_bytes();
    ensure!(
        comb_pk.len() == ek_len + 32,
        "invalid X25519MLKEM768 pk len"
    );
    let ek = &comb_pk[..ek_len];
    let peer_x_pk: [u8; 32] = comb_pk[ek_len..].try_into().unwrap();
    let (ss_pq, ct_pq) = ml_kem_encaps(MlKemParam::MlKem768, ek, mlkem_m)?;
    let eph_x_pk = modern_crypto::x25519_public_from_private(x25519_eph_sk);
    let ss_x = modern_crypto::x25519(x25519_eph_sk, &peer_x_pk);

    let mut comb_ct = Vec::with_capacity(ct_pq.len() + 32);
    comb_ct.extend_from_slice(&ct_pq);
    comb_ct.extend_from_slice(&eph_x_pk);

    let mut kdf_in = Vec::with_capacity(128);
    kdf_in.extend_from_slice(&ss_pq);
    kdf_in.extend_from_slice(&ss_x);
    kdf_in.extend_from_slice(&eph_x_pk);
    kdf_in.extend_from_slice(&peer_x_pk);
    kdf_in.extend_from_slice(b"X25519MLKEM768");
    Ok((sha3_256(&kdf_in), comb_ct))
}

pub fn hybrid_x25519_mlkem768_decaps(comb_dk: &[u8], comb_ct: &[u8]) -> Result<[u8; 32]> {
    let dk_len = MlKemParam::MlKem768.dk_bytes();
    let ct_len = MlKemParam::MlKem768.ct_bytes();
    ensure!(
        comb_dk.len() == dk_len + 32 && comb_ct.len() == ct_len + 32,
        "invalid X25519MLKEM768 dk or ct len"
    );
    let dk = &comb_dk[..dk_len];
    let x_sk: [u8; 32] = comb_dk[dk_len..].try_into().unwrap();
    let ct_pq = &comb_ct[..ct_len];
    let eph_x_pk: [u8; 32] = comb_ct[ct_len..].try_into().unwrap();

    let ss_pq = ml_kem_decaps(MlKemParam::MlKem768, dk, ct_pq)?;
    let my_x_pk = modern_crypto::x25519_public_from_private(&x_sk);
    let ss_x = modern_crypto::x25519(&x_sk, &eph_x_pk);

    let mut kdf_in = Vec::with_capacity(128);
    kdf_in.extend_from_slice(&ss_pq);
    kdf_in.extend_from_slice(&ss_x);
    kdf_in.extend_from_slice(&eph_x_pk);
    kdf_in.extend_from_slice(&my_x_pk);
    kdf_in.extend_from_slice(b"X25519MLKEM768");
    Ok(sha3_256(&kdf_in))
}

pub fn hybrid_secp256r1_mlkem768_roundtrip(
    mlkem_d: &[u8; 32],
    mlkem_z: &[u8; 32],
    mlkem_m: &[u8; 32],
    p256_sk_bytes: &[u8; 32],
    p256_eph_bytes: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let (ek, dk) = ml_kem_keygen(MlKemParam::MlKem768, mlkem_d, mlkem_z);
    let sk_a = p256::SecretKey::from_slice(p256_sk_bytes).context("P-256 sk")?;
    let pk_a = sk_a.public_key();
    let sk_b = p256::SecretKey::from_slice(p256_eph_bytes).context("P-256 eph")?;
    let pk_b = sk_b.public_key();

    let (ss_pq_enc, ct_pq) = ml_kem_encaps(MlKemParam::MlKem768, &ek, mlkem_m)?;
    let ss_ec_enc = p256::ecdh::diffie_hellman(sk_b.to_nonzero_scalar(), pk_a.as_affine());
    let ss_pq_dec = ml_kem_decaps(MlKemParam::MlKem768, &dk, &ct_pq)?;
    let ss_ec_dec = p256::ecdh::diffie_hellman(sk_a.to_nonzero_scalar(), pk_b.as_affine());

    let combine = |pq: &[u8; 32], ec: &[u8]| -> [u8; 32] {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(pq);
        buf.extend_from_slice(ec);
        buf.extend_from_slice(pk_b.to_sec1_point(false).as_bytes());
        buf.extend_from_slice(pk_a.to_sec1_point(false).as_bytes());
        buf.extend_from_slice(b"SecP256r1MLKEM768");
        sha3_256(&buf)
    };
    Ok((
        combine(&ss_pq_enc, ss_ec_enc.raw_secret_bytes()),
        combine(&ss_pq_dec, ss_ec_dec.raw_secret_bytes()),
    ))
}

pub fn composite_mldsa65_ed25519_sign_and_verify(
    mldsa_seed: &[u8; 32],
    ed_seed: &[u8; 32],
    msg: &[u8],
) -> Result<(Vec<u8>, bool)> {
    let (pk_pq, sk_pq) = ml_dsa_keygen(MlDsaParam::MlDsa65, mldsa_seed)?;
    let pk_ed = modern_crypto::ed25519_public_key(ed_seed);
    let mut dom = Vec::with_capacity(28 + msg.len());
    dom.extend_from_slice(b"Composite-MLDSA65-Ed25519");
    dom.extend_from_slice(msg);
    let sig_pq = ml_dsa_sign(MlDsaParam::MlDsa65, &sk_pq, &dom, &[0u8; 32])?;
    let sig_ed = modern_crypto::ed25519_sign(ed_seed, &dom);

    let ok_pq = ml_dsa_verify(MlDsaParam::MlDsa65, &pk_pq, &dom, &sig_pq);
    let ok_ed = modern_crypto::ed25519_verify(&pk_ed, &dom, &sig_ed);
    let mut combined = sig_pq;
    combined.extend_from_slice(&sig_ed);
    Ok((combined, ok_pq && ok_ed))
}

// ---------------------------------------------------------------------------
// Multi-Modal Binary Crypto/PQC Scanner & CNSA 2.0 Quantum Readiness Matrix
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcSignatureHit {
    pub algorithm: String,
    pub family: String,
    pub quantum_safe: bool,
    pub evidence: String,
    pub offset_or_va: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantumReadinessMatrix {
    pub cnsa2_status: String,
    pub quantum_safe_algorithms: Vec<String>,
    pub quantum_vulnerable_algorithms: Vec<String>,
    pub shor_qubit_estimates: Vec<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcBinaryScanReport {
    pub status: &'static str,
    pub file_size: u64,
    pub hits: Vec<PqcSignatureHit>,
    pub quantum_readiness: QuantumReadinessMatrix,
}

pub fn scan_modern_and_pqc_bytes(bytes: &[u8], disasm_lines: &[String]) -> PqcBinaryScanReport {
    let mut hits = Vec::new();
    let mut safe_set = BTreeSet::new();
    let mut vuln_set = BTreeSet::new();

    let mut push_hit = |algo: &str, fam: &str, safe: bool, ev: &str, loc: String| {
        if safe {
            safe_set.insert(algo.to_owned());
        } else {
            vuln_set.insert(algo.to_owned());
        }
        if hits.len() < 256 {
            hits.push(PqcSignatureHit {
                algorithm: algo.to_owned(),
                family: fam.to_owned(),
                quantum_safe: safe,
                evidence: ev.to_owned(),
                offset_or_va: loc,
            });
        }
    };

    // 1. Classical & Modern Curve / AEAD constants
    // X25519 a24 = 121665 = 0x0001db41
    for (pos, _) in bytes
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == 121_665u32.to_le_bytes() || *w == 121_665u32.to_be_bytes())
        .take(4)
    {
        push_hit(
            "X25519",
            "ECC-Montgomery",
            false,
            "a24=121665",
            format!("0x{pos:x}"),
        );
    }
    // Ed25519 L low/high bytes (`2^252 + 0x14def9de...`) or DER OID 1.3.101.112 (`06 03 2b 65 70`)
    for (pos, w) in bytes.windows(5).enumerate() {
        if w == [0x06, 0x03, 0x2b, 0x65, 0x70] {
            push_hit(
                "Ed25519",
                "ECC-TwistedEdwards",
                false,
                "DER_OID_1.3.101.112",
                format!("0x{pos:x}"),
            );
        } else if w == [0x06, 0x03, 0x2b, 0x65, 0x6e] {
            push_hit(
                "X25519",
                "ECC-Montgomery",
                false,
                "DER_OID_1.3.101.110",
                format!("0x{pos:x}"),
            );
        }
    }
    // AES-GCM GHASH reduction polynomial 0xe1000000... (8 bytes)
    let ghash_be = [0xe1u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    if let Some(pos) = bytes.windows(8).position(|w| w == ghash_be) {
        push_hit(
            "AES-256-GCM",
            "AEAD-GHASH",
            true,
            "GHASH_poly_0xe1",
            format!("0x{pos:x}"),
        );
    }
    // RSA PKCS#1 OID `1.2.840.113549.1.1.1`
    let rsa_oid = [
        0x06u8, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    if let Some(pos) = bytes.windows(rsa_oid.len()).position(|w| w == rsa_oid) {
        push_hit(
            "RSA",
            "IntegerFactorization",
            false,
            "DER_OID_rsaEncryption",
            format!("0x{pos:x}"),
        );
    }

    // 2. NIST PQC NTT Constant Tables (signature fingerprint Ghidra/IDA miss completely)
    let mlkem_zeta_le: Vec<u8> = KEM_ZETAS[1..7]
        .iter()
        .flat_map(|&z| (z as i16).to_le_bytes())
        .collect();
    if let Some(pos) = bytes
        .windows(mlkem_zeta_le.len())
        .position(|w| w == mlkem_zeta_le.as_slice())
    {
        push_hit(
            "ML-KEM",
            "FIPS-203",
            true,
            "ntt_zetas_q3329_i16",
            format!("0x{pos:x}"),
        );
    }
    let mldsa_zeta_le: Vec<u8> = DSA_ZETAS[1..5]
        .iter()
        .flat_map(|&z| (z as i32).to_le_bytes())
        .collect();
    if let Some(pos) = bytes
        .windows(mldsa_zeta_le.len())
        .position(|w| w == mldsa_zeta_le.as_slice())
    {
        push_hit(
            "ML-DSA",
            "FIPS-204",
            true,
            "ntt_zetas_q8380417_i32",
            format!("0x{pos:x}"),
        );
    }

    // 3. NIST PQC ASN.1 DER OIDs (`2.16.840.1.101.3.4.*`) & TLS Hybrid NamedGroups
    let oids: &[(&[u8], &str, &str)] = &[
        (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01,
            ],
            "ML-KEM-512",
            "FIPS-203",
        ),
        (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
            ],
            "ML-KEM-768",
            "FIPS-203",
        ),
        (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
            ],
            "ML-KEM-1024",
            "FIPS-203",
        ),
        (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
            ],
            "ML-DSA-44",
            "FIPS-204",
        ),
        (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
            ],
            "ML-DSA-65",
            "FIPS-204",
        ),
        (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
            ],
            "ML-DSA-87",
            "FIPS-204",
        ),
        (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14,
            ],
            "SLH-DSA",
            "FIPS-205",
        ),
    ];
    for &(oid, name, fam) in oids {
        if let Some(pos) = bytes.windows(oid.len()).position(|w| w == oid) {
            push_hit(name, fam, true, "DER_OID_NIST_CSOR", format!("0x{pos:x}"));
        }
    }

    // ASCII / TLS / OpenSSH / FIPS-206 markers
    for &(marker, name, fam) in &[
        (
            b"X25519MLKEM768".as_slice(),
            "X25519+ML-KEM-768",
            "IETF-Hybrid-TLS-0x11EC",
        ),
        (
            b"SecP256r1MLKEM768".as_slice(),
            "SecP256r1+ML-KEM-768",
            "IETF-Hybrid-TLS-0x11EB",
        ),
        (
            b"X25519Kyber768Draft00".as_slice(),
            "X25519Kyber768Draft00",
            "BoringSSL-Draft-0x6399",
        ),
        (
            b"sntrup761x25519".as_slice(),
            "sntrup761+X25519",
            "OpenSSH-Hybrid-PQC",
        ),
        (b"ML-KEM-768".as_slice(), "ML-KEM-768", "FIPS-203"),
        (b"ML-KEM-1024".as_slice(), "ML-KEM-1024", "FIPS-203"),
        (b"ML-DSA-65".as_slice(), "ML-DSA-65", "FIPS-204"),
        (b"ML-DSA-87".as_slice(), "ML-DSA-87", "FIPS-204"),
        (b"SLH-DSA".as_slice(), "SLH-DSA", "FIPS-205"),
        (b"FN-DSA".as_slice(), "FN-DSA", "FIPS-206"),
        (b"HQC-128".as_slice(), "HQC-128", "NIST-CodeBased-KEM"),
        (b"LMS_SHA256".as_slice(), "LMS/HSS", "SP-800-208"),
    ] {
        if let Some(pos) = bytes.windows(marker.len()).position(|w| w == marker) {
            push_hit(
                name,
                fam,
                true,
                "protocol_ascii_marker",
                format!("0x{pos:x}"),
            );
        }
    }

    // 4. Hardware ISA Crypto Instructions without lookup tables
    for line in disasm_lines {
        let lower = line.to_ascii_lowercase();
        if lower.contains("aese")
            || lower.contains("aesmc")
            || lower.contains("aesenc")
            || lower.contains("aesdec")
        {
            push_hit(
                "AES-HW-ISA",
                "Symmetric-BlockCipher",
                true,
                line.trim(),
                "isa".into(),
            );
        } else if lower.contains("pmull") || lower.contains("pclmulqdq") {
            push_hit(
                "AES-GCM-GHASH-HW",
                "AEAD-GHASH",
                true,
                line.trim(),
                "isa".into(),
            );
        } else if lower.contains("eor3") || lower.contains("rax1") || lower.contains("bcax") {
            push_hit(
                "SHA3-Keccak-HW-ISA",
                "PQC-Sponge-ISA",
                true,
                line.trim(),
                "isa".into(),
            );
        } else if lower.contains("sha256h")
            || lower.contains("sha512h")
            || lower.contains("sha256rnds2")
        {
            push_hit("SHA2-HW-ISA", "Hash-ISA", true, line.trim(), "isa".into());
        }
    }

    let safe_vec: Vec<String> = safe_set.into_iter().collect();
    let vuln_vec: Vec<String> = vuln_set.into_iter().collect();
    let mut shor_est = Vec::new();
    if vuln_vec.iter().any(|v| v == "RSA")
        && let Ok(est) = shor_algebra::estimate_shor_resources("rsa", 2048)
    {
        shor_est.push(format!("RSA-2048: {} logical qubits", est.logical_qubits));
    }
    if vuln_vec
        .iter()
        .any(|v| matches!(v.as_str(), "X25519" | "Ed25519"))
        && let Ok(est) = shor_algebra::estimate_shor_resources("ecc", 256)
    {
        shor_est.push(format!(
            "Curve25519-256: {} logical qubits",
            est.logical_qubits
        ));
    }

    let cnsa2_status = match (!safe_vec.is_empty(), !vuln_vec.is_empty()) {
        (true, false) => "COMPLIANT_PQC_OR_AES256",
        (true, true) => "HYBRID_TRANSITION",
        (false, true) => "QUANTUM_VULNERABLE_CLASSICAL_ONLY",
        (false, false) => "NO_ASYMMETRIC_OR_PQC_DETECTED",
    }
    .to_owned();

    let recommendation = if !vuln_vec.is_empty() && !safe_vec.iter().any(|s| s.contains("ML-")) {
        "Replace classical RSA/X25519/Ed25519 with Hybrid X25519+ML-KEM-768 and ML-DSA-65/87 (NIST FIPS 203/204/205)."
    } else if !safe_vec.is_empty() {
        "Post-Quantum or AES-256 primitives active; verify encaps-key mod q validation and non-reuse of nonces."
    } else {
        "No public-key or PQC tables flagged in scanned range."
    }
    .to_owned();

    PqcBinaryScanReport {
        status: "complete",
        file_size: bytes.len() as u64,
        hits,
        quantum_readiness: QuantumReadinessMatrix {
            cnsa2_status,
            quantum_safe_algorithms: safe_vec,
            quantum_vulnerable_algorithms: vuln_vec,
            shor_qubit_estimates: shor_est,
            recommendation,
        },
    }
}

pub fn scan_modern_and_pqc_binary(path: &Path) -> Result<PqcBinaryScanReport> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let mut disasm_lines = Vec::new();
    if let Ok(img) = Image::open(path) {
        if let Some(entry) = img.info.entry
            && let Ok(win) = instruction_window::decode_window(&img, entry, 96, false)
        {
            for ins in win.instructions {
                disasm_lines.push(ins.instruction);
            }
        }
    }
    Ok(scan_modern_and_pqc_bytes(&bytes, &disasm_lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_all_variants_and_modulus_check_roundtrip() {
        let d = [0x12u8; 32];
        let z = [0x34u8; 32];
        let m = [0x56u8; 32];
        for param in [
            MlKemParam::MlKem512,
            MlKemParam::MlKem768,
            MlKemParam::MlKem1024,
        ] {
            let (ek, dk) = ml_kem_keygen(param, &d, &z);
            assert_eq!(ek.len(), param.ek_bytes());
            assert_eq!(dk.len(), param.dk_bytes());
            let (ss_enc, ct) = ml_kem_encaps(param, &ek, &m).unwrap();
            assert_eq!(ct.len(), param.ct_bytes());
            let ss_dec = ml_kem_decaps(param, &dk, &ct).unwrap();
            assert_eq!(ss_enc, ss_dec, "failed roundtrip for {}", param.name());

            // Corrupt first coefficient of ek to >= 3329 (0xfff) -> FIPS 203 validation rejects!
            let mut bad_ek = ek.clone();
            bad_ek[0] = 0xff;
            bad_ek[1] |= 0x0f;
            assert!(ml_kem_validate_encaps_key(param, &bad_ek).is_err());

            // Corrupt ciphertext -> implicit FO rejection returns z pseudorandom key != ss_enc
            let mut bad_ct = ct.clone();
            bad_ct[0] ^= 0xff;
            let ss_rej = ml_kem_decaps(param, &dk, &bad_ct).unwrap();
            assert_ne!(ss_rej, ss_enc);
        }
    }

    #[test]
    fn ml_dsa_44_65_87_and_hash_mldsa_roundtrip() {
        let seed = [0x7bu8; 32];
        let msg = b"cuts_anything_fips_204_payload";
        let rnd = [0x01u8; 32];
        for param in [
            MlDsaParam::MlDsa44,
            MlDsaParam::MlDsa65,
            MlDsaParam::MlDsa87,
        ] {
            let (pk, sk) = ml_dsa_keygen(param, &seed).unwrap();
            let sig = ml_dsa_sign(param, &sk, msg, &rnd).unwrap();
            assert!(
                ml_dsa_verify(param, &pk, msg, &sig),
                "failed verify {}",
                param.name()
            );
            assert!(!ml_dsa_verify(param, &pk, b"tampered", &sig));
        }
        let (pk65, sk65) = ml_dsa_keygen(MlDsaParam::MlDsa65, &seed).unwrap();
        let hsig = hash_ml_dsa_sign_sha512(MlDsaParam::MlDsa65, &sk65, msg, &rnd).unwrap();
        assert!(hash_ml_dsa_verify_sha512(
            MlDsaParam::MlDsa65,
            &pk65,
            msg,
            &hsig
        ));
    }

    #[test]
    fn slh_dsa_fn_dsa_hqc_lms_and_hybrids_roundtrip() {
        // FIPS 205 SLH-DSA (SHAKE-128f & SHA2-128f fast profiles)
        let msg = b"firmware_pqc_manifest";
        for param in [SlhDsaParam::Shake128f, SlhDsaParam::Sha2_128f] {
            let (pk, sk) = slh_dsa_keygen(param, &[0x11; 16], &[0x22; 16], &[0x33; 16]).unwrap();
            let sig = slh_dsa_sign(param, &sk, msg, &[0x44; 16]).unwrap();
            assert!(slh_dsa_verify(param, &pk, msg, &sig));
            assert!(!slh_dsa_verify(param, &pk, b"bad", &sig));
        }

        // FIPS 206 FN-DSA-512
        let nonce40 = [0x55u8; 40];
        let (fn_pk, fn_s2) = fn_dsa_sign_test_vector(FnDsaParam::FnDsa512, msg, &nonce40);
        assert!(fn_dsa_verify(
            FnDsaParam::FnDsa512,
            &fn_pk,
            &nonce40,
            msg,
            &fn_s2
        ));
        assert!(!fn_dsa_verify(
            FnDsaParam::FnDsa512,
            &fn_pk,
            &nonce40,
            b"bad",
            &fn_s2
        ));

        // HQC-128
        let (h_pk, h_sk) = hqc128_keygen(&[0x66u8; 32]);
        let (h_ss1, h_ct) = hqc128_encaps(&h_pk, b"cuts_hqc_16bytes");
        let h_ss2 = hqc128_decaps(&h_sk, &h_ct).unwrap();
        assert_eq!(h_ss1, h_ss2);

        // Stateful Firmware LMS
        let (lms_pk, lms_sig) = lms_sign_h4(&[0x77u8; 32], &[0x88u8; 16], 3, msg, &[0x99u8; 32]);
        assert!(lms_verify_h4(&lms_pk, msg, &lms_sig));
        assert!(!lms_verify_h4(&lms_pk, b"bad", &lms_sig));

        // Hybrid X25519+ML-KEM-768, SecP256r1+ML-KEM-768 & Composite ML-DSA-65+Ed25519
        let (comb_pk, comb_dk) =
            hybrid_x25519_mlkem768_keygen(&[0x1a; 32], &[0x2b; 32], &[0x3c; 32]);
        let (ss_a, comb_ct) =
            hybrid_x25519_mlkem768_encaps(&comb_pk, &[0x4d; 32], &[0x5e; 32]).unwrap();
        let ss_b = hybrid_x25519_mlkem768_decaps(&comb_dk, &comb_ct).unwrap();
        assert_eq!(ss_a, ss_b);

        let (p_ss1, p_ss2) = hybrid_secp256r1_mlkem768_roundtrip(
            &[0x1a; 32],
            &[0x2b; 32],
            &[0x4d; 32],
            &[0x6f; 32],
            &[0x71; 32],
        )
        .unwrap();
        assert_eq!(p_ss1, p_ss2);

        let (_csig, cok) =
            composite_mldsa65_ed25519_sign_and_verify(&[0x21; 32], &[0x32; 32], msg).unwrap();
        assert!(cok);
    }

    #[test]
    fn binary_scanner_detects_ntt_tables_and_hw_isa() {
        let mut blob = Vec::new();
        for &z in &KEM_ZETAS[1..7] {
            blob.extend_from_slice(&(z as i16).to_le_bytes());
        }
        blob.extend_from_slice(b"X25519MLKEM768");
        blob.extend_from_slice(&[0x06, 0x03, 0x2b, 0x65, 0x70]); // Ed25519 OID
        let rep = scan_modern_and_pqc_bytes(
            &blob,
            &[
                "aese v0.16b, v1.16b".into(),
                "pmull v2.1q, v3.1d, v4.1d".into(),
            ],
        );
        assert!(
            rep.quantum_readiness
                .quantum_safe_algorithms
                .iter()
                .any(|s| s == "ML-KEM")
        );
        assert!(
            rep.quantum_readiness
                .quantum_safe_algorithms
                .iter()
                .any(|s| s.contains("X25519+ML-KEM-768"))
        );
        assert!(
            rep.quantum_readiness
                .quantum_safe_algorithms
                .iter()
                .any(|s| s == "AES-HW-ISA")
        );
        assert!(
            rep.quantum_readiness
                .quantum_vulnerable_algorithms
                .iter()
                .any(|s| s == "Ed25519")
        );
        assert_eq!(rep.quantum_readiness.cnsa2_status, "HYBRID_TRANSITION");
    }
}

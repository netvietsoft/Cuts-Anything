//! Pure-Rust multi-length cryptographic hashing, Keccak/SHAKE XOF, HMAC, and digest oracle.
//!
//! Covers classical 128-bit (MD5, SHAKE128-128), 160-bit (SHA-1), 256-bit
//! (SHA-256, SHA3-256, Keccak-256), 512-bit (SHA-512, SHA3-512, BLAKE2b-512,
//! SHAKE256-512), 1024-bit, 1028-bit, and arbitrary custom bit lengths (`1..=65536`)
//! without external crates.

use std::sync::OnceLock;

use anyhow::{Result, bail, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};

pub const MAX_XOF_BITS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Sha3_256,
    Sha3_512,
    Keccak256,
    Blake2b512,
    Shake128,
    Shake256,
}

impl HashAlgo {
    pub fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_512 => "sha3-512",
            Self::Keccak256 => "keccak256",
            Self::Blake2b512 => "blake2b-512",
            Self::Shake128 => "shake128",
            Self::Shake256 => "shake256",
        }
    }

    pub fn block_size(self) -> Option<usize> {
        match self {
            Self::Md5 | Self::Sha1 | Self::Sha256 => Some(64),
            Self::Sha512 | Self::Blake2b512 => Some(128),
            Self::Sha3_256 | Self::Keccak256 => Some(136),
            Self::Sha3_512 => Some(72),
            Self::Shake128 | Self::Shake256 => None,
        }
    }

    pub fn default_bits(self) -> usize {
        match self {
            Self::Md5 | Self::Shake128 => 128,
            Self::Sha1 => 160,
            Self::Sha256 | Self::Sha3_256 | Self::Keccak256 => 256,
            Self::Sha512 | Self::Sha3_512 | Self::Blake2b512 | Self::Shake256 => 512,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HashDigestEntry {
    pub algorithm: String,
    pub bits: usize,
    pub byte_len: usize,
    pub hmac: bool,
    pub hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HashReport {
    pub status: &'static str,
    pub input_bytes: usize,
    pub input_sha256: String,
    pub digests: Vec<HashDigestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DigestOracleHit {
    pub algorithm: &'static str,
    pub bits: usize,
    pub probe_label: &'static str,
    pub word_swapped_u32: bool,
    pub byte_offset: usize,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(nibble_char(b >> 4));
        out.push(nibble_char(b & 0xf));
    }
    out
}

fn nibble_char(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        _ => (b'a' + (n - 10)) as char,
    }
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let clean: String = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))
        .unwrap_or(text.trim())
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
        .collect();
    ensure!(
        clean.len().is_multiple_of(2),
        "hex string has odd length ({})",
        clean.len()
    );
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair)?;
        let byte =
            u8::from_str_radix(s, 16).map_err(|_| anyhow::anyhow!("invalid hex byte {s:?}"))?;
        out.push(byte);
    }
    Ok(out)
}

/// Computes RFC 1321 MD5 (128-bit).
pub fn md5(data: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut h = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in block.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(SHIFTS[i]));
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    }

    let mut out = [0u8; 16];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Computes FIPS 180-4 SHA-1 (160-bit).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// Keccak-f[1600] 24-round permutation (FIPS 202 / Keccak-256).
pub fn keccak_f1600(state: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];

    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                let dst = y + 5 * ((2 * x + 3 * y) % 5);
                b[dst] = state[idx].rotate_left(ROT[idx]);
            }
        }
        for y in 0..5 {
            let row = y * 5;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + (x + 1) % 5]) & b[row + (x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak_sponge_bits(
    data: &[u8],
    rate_bytes: usize,
    domain_pad: u8,
    bits: usize,
) -> Result<Vec<u8>> {
    ensure!(
        (1..=MAX_XOF_BITS).contains(&bits),
        "output bits must be 1..={MAX_XOF_BITS}"
    );
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + rate_bytes <= data.len() {
        for (i, chunk) in data[offset..offset + rate_bytes]
            .chunks_exact(8)
            .enumerate()
        {
            state[i] ^= u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
        }
        keccak_f1600(&mut state);
        offset += rate_bytes;
    }

    let mut block = vec![0u8; rate_bytes];
    let rem = &data[offset..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= domain_pad;
    block[rate_bytes - 1] ^= 0x80;
    for (i, chunk) in block.chunks_exact(8).enumerate() {
        state[i] ^= u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
    }
    keccak_f1600(&mut state);

    let byte_len = bits.div_ceil(8);
    let mut out = Vec::with_capacity(byte_len);
    while out.len() < byte_len {
        let mut lane_bytes = Vec::with_capacity(rate_bytes);
        for lane in &state[..(rate_bytes / 8)] {
            lane_bytes.extend_from_slice(&lane.to_le_bytes());
        }
        let take = (byte_len - out.len()).min(rate_bytes);
        out.extend_from_slice(&lane_bytes[..take]);
        if out.len() < byte_len {
            keccak_f1600(&mut state);
        }
    }
    let rem_bits = bits % 8;
    if rem_bits != 0
        && let Some(last) = out.last_mut()
    {
        *last &= (1u8 << rem_bits) - 1;
    }
    Ok(out)
}

/// Streaming FIPS 202 `SHAKE128` / `SHAKE256` XOF sponge for arbitrary-length squeezes.
#[derive(Debug, Clone)]
pub struct ShakeSponge {
    state: [u64; 25],
    rate_bytes: usize,
    pos: usize,
    finalized: bool,
    buf: [u8; 168],
}

impl ShakeSponge {
    pub fn new_128() -> Self {
        Self {
            state: [0u64; 25],
            rate_bytes: 168,
            pos: 0,
            finalized: false,
            buf: [0u8; 168],
        }
    }

    pub fn new_256() -> Self {
        Self {
            state: [0u64; 25],
            rate_bytes: 136,
            pos: 0,
            finalized: false,
            buf: [0u8; 168],
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        assert!(!self.finalized, "cannot absorb after squeeze");
        for &b in data {
            self.buf[self.pos] ^= b;
            self.pos += 1;
            if self.pos == self.rate_bytes {
                self.xor_buf_into_state();
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn xor_buf_into_state(&mut self) {
        for (i, chunk) in self.buf[..self.rate_bytes].chunks_exact(8).enumerate() {
            self.state[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
        self.buf[..self.rate_bytes].fill(0);
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.buf[self.pos] ^= 0x1f;
            self.buf[self.rate_bytes - 1] ^= 0x80;
            self.xor_buf_into_state();
            self.pos = self.rate_bytes;
            self.finalized = true;
        }
        let mut written = 0usize;
        while written < out.len() {
            if self.pos == self.rate_bytes {
                keccak_f1600(&mut self.state);
                for (i, lane) in self.state[..(self.rate_bytes / 8)].iter().enumerate() {
                    self.buf[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
                }
                self.pos = 0;
            }
            let take = (self.rate_bytes - self.pos).min(out.len() - written);
            out[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    keccak_sponge_bits(data, 136, 0x06, 256)
        .expect("fixed 256-bit output")
        .try_into()
        .expect("32 bytes")
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    keccak_sponge_bits(data, 72, 0x06, 512)
        .expect("fixed 512-bit output")
        .try_into()
        .expect("64 bytes")
}

pub fn keccak256_raw(data: &[u8]) -> [u8; 32] {
    keccak_sponge_bits(data, 136, 0x01, 256)
        .expect("fixed 256-bit output")
        .try_into()
        .expect("32 bytes")
}

pub fn shake128_bits(data: &[u8], bits: usize) -> Result<Vec<u8>> {
    keccak_sponge_bits(data, 168, 0x1f, bits)
}

pub fn shake256_bits(data: &[u8], bits: usize) -> Result<Vec<u8>> {
    keccak_sponge_bits(data, 136, 0x1f, bits)
}

/// Computes RFC 7693 BLAKE2b (`1..=64` output bytes; default 64 = 512-bit).
pub fn blake2b_var(data: &[u8], out_len: usize) -> Result<Vec<u8>> {
    blake2b_keyed(&[], data, out_len)
}

pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    blake2b_var(data, 64)
        .expect("64 bytes")
        .try_into()
        .expect("64 bytes")
}

pub fn blake2b_keyed(key: &[u8], data: &[u8], out_len: usize) -> Result<Vec<u8>> {
    const IV: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];

    ensure!(
        (1..=64).contains(&out_len),
        "BLAKE2b out_len must be 1..=64"
    );
    ensure!(key.len() <= 64, "BLAKE2b key exceeds 64 bytes");

    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ (out_len as u64);

    let compress = |h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool| {
        let mut m = [0u64; 16];
        for (i, w) in block.chunks_exact(8).enumerate() {
            m[i] = u64::from_le_bytes(w.try_into().expect("8 bytes"));
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        let g = |v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        };
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };

    let mut t: u128 = 0;
    if !key.is_empty() {
        let mut key_block = [0u8; 128];
        key_block[..key.len()].copy_from_slice(key);
        t += 128;
        compress(&mut h, &key_block, t, data.is_empty());
        if data.is_empty() {
            let mut raw = Vec::with_capacity(64);
            for lane in &h {
                raw.extend_from_slice(&lane.to_le_bytes());
            }
            raw.truncate(out_len);
            return Ok(raw);
        }
    }

    let mut offset = 0usize;
    while data.len().saturating_sub(offset) > 128 {
        let block: &[u8; 128] = data[offset..offset + 128].try_into().expect("128 bytes");
        t += 128;
        compress(&mut h, block, t, false);
        offset += 128;
    }
    let rem = &data[offset..];
    t += rem.len() as u128;
    let mut final_block = [0u8; 128];
    final_block[..rem.len()].copy_from_slice(rem);
    compress(&mut h, &final_block, t, true);

    let mut raw = Vec::with_capacity(64);
    for lane in &h {
        raw.extend_from_slice(&lane.to_le_bytes());
    }
    raw.truncate(out_len);
    Ok(raw)
}

fn digest_fixed(algo: HashAlgo, data: &[u8]) -> Result<Vec<u8>> {
    match algo {
        HashAlgo::Md5 => Ok(md5(data).to_vec()),
        HashAlgo::Sha1 => Ok(sha1(data).to_vec()),
        HashAlgo::Sha256 => Ok(sha256(data).to_vec()),
        HashAlgo::Sha512 => Ok(sha512(data).to_vec()),
        HashAlgo::Sha3_256 => Ok(sha3_256(data).to_vec()),
        HashAlgo::Sha3_512 => Ok(sha3_512(data).to_vec()),
        HashAlgo::Keccak256 => Ok(keccak256_raw(data).to_vec()),
        HashAlgo::Blake2b512 => Ok(blake2b_512(data).to_vec()),
        HashAlgo::Shake128 | HashAlgo::Shake256 => {
            bail!(
                "{} is an XOF and does not use block HMAC padding",
                algo.name()
            )
        }
    }
}

pub fn hmac(algo: HashAlgo, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if algo == HashAlgo::Blake2b512 {
        return blake2b_keyed(key, data, 64);
    }
    let block_size = algo
        .block_size()
        .ok_or_else(|| anyhow::anyhow!("{} does not support HMAC", algo.name()))?;
    let mut normalized_key = vec![0u8; block_size];
    if key.len() > block_size {
        let hashed = digest_fixed(algo, key)?;
        normalized_key[..hashed.len()].copy_from_slice(&hashed);
    } else {
        normalized_key[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(block_size + data.len());
    for &b in &normalized_key {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = digest_fixed(algo, &inner)?;

    let mut outer = Vec::with_capacity(block_size + inner_hash.len());
    for &b in &normalized_key {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    digest_fixed(algo, &outer)
}

fn push_digest(
    out: &mut Vec<HashDigestEntry>,
    name: String,
    bits: usize,
    is_hmac: bool,
    bytes: Vec<u8>,
) {
    out.push(HashDigestEntry {
        algorithm: name,
        bits,
        byte_len: bytes.len(),
        hmac: is_hmac,
        hex: hex_encode(&bytes),
    });
}

/// Computes single, length-class (`128`, `512`, `1024`, `1028`), XOF custom bit-length,
/// or `all` digests over `data`.
pub fn compute_hashes(
    data: &[u8],
    algo: &str,
    custom_bits: Option<usize>,
    hmac_key: Option<&[u8]>,
) -> Result<HashReport> {
    if let Some(bits) = custom_bits {
        ensure!(
            (1..=MAX_XOF_BITS).contains(&bits),
            "custom bit length must be 1..={MAX_XOF_BITS}"
        );
    }
    let normalized = algo.trim().to_ascii_lowercase();
    let input_sha256 = hex_encode(&sha256(data));
    let mut digests = Vec::new();
    let is_hmac = hmac_key.is_some();

    let eval_fixed = |a: HashAlgo| -> Result<Vec<u8>> {
        if let Some(key) = hmac_key {
            hmac(a, key, data)
        } else {
            digest_fixed(a, data)
        }
    };

    match normalized.as_str() {
        "all" => {
            for a in [
                HashAlgo::Md5,
                HashAlgo::Sha1,
                HashAlgo::Sha256,
                HashAlgo::Sha512,
                HashAlgo::Sha3_256,
                HashAlgo::Sha3_512,
                HashAlgo::Keccak256,
                HashAlgo::Blake2b512,
            ] {
                let bytes = eval_fixed(a)?;
                push_digest(
                    &mut digests,
                    a.name().to_owned(),
                    a.default_bits(),
                    is_hmac,
                    bytes,
                );
            }
            if !is_hmac {
                push_digest(
                    &mut digests,
                    "shake128-128".to_owned(),
                    128,
                    false,
                    shake128_bits(data, 128)?,
                );
                for bits in [512usize, 1024, 1028] {
                    push_digest(
                        &mut digests,
                        format!("shake256-{bits}"),
                        bits,
                        false,
                        shake256_bits(data, bits)?,
                    );
                }
                if let Some(bits) = custom_bits
                    && !matches!(bits, 512 | 1024 | 1028)
                {
                    push_digest(
                        &mut digests,
                        format!("shake256-{bits}"),
                        bits,
                        false,
                        shake256_bits(data, bits)?,
                    );
                }
            }
        }
        "128" | "128b" | "128-bit" => {
            push_digest(
                &mut digests,
                "md5".to_owned(),
                128,
                is_hmac,
                eval_fixed(HashAlgo::Md5)?,
            );
            if !is_hmac {
                push_digest(
                    &mut digests,
                    "shake128-128".to_owned(),
                    128,
                    false,
                    shake128_bits(data, 128)?,
                );
            }
        }
        "512" | "512b" | "512-bit" => {
            for a in [HashAlgo::Sha512, HashAlgo::Sha3_512, HashAlgo::Blake2b512] {
                push_digest(
                    &mut digests,
                    a.name().to_owned(),
                    512,
                    is_hmac,
                    eval_fixed(a)?,
                );
            }
            if !is_hmac {
                push_digest(
                    &mut digests,
                    "shake256-512".to_owned(),
                    512,
                    false,
                    shake256_bits(data, 512)?,
                );
            }
        }
        "1024" | "1024b" | "1024-bit" => {
            ensure!(
                hmac_key.is_none(),
                "XOF 1024-bit output does not support --hmac-key"
            );
            let bits = custom_bits.unwrap_or(1024);
            push_digest(
                &mut digests,
                format!("shake256-{bits}"),
                bits,
                false,
                shake256_bits(data, bits)?,
            );
        }
        "1028" | "1028b" | "1028-bit" => {
            ensure!(
                hmac_key.is_none(),
                "XOF 1028-bit output does not support --hmac-key"
            );
            let bits = custom_bits.unwrap_or(1028);
            push_digest(
                &mut digests,
                format!("shake256-{bits}"),
                bits,
                false,
                shake256_bits(data, bits)?,
            );
        }
        "md5" => {
            push_digest(
                &mut digests,
                "md5".to_owned(),
                128,
                is_hmac,
                eval_fixed(HashAlgo::Md5)?,
            );
        }
        "sha1" | "sha-1" => {
            push_digest(
                &mut digests,
                "sha1".to_owned(),
                160,
                is_hmac,
                eval_fixed(HashAlgo::Sha1)?,
            );
        }
        "sha256" | "sha-256" => {
            push_digest(
                &mut digests,
                "sha256".to_owned(),
                256,
                is_hmac,
                eval_fixed(HashAlgo::Sha256)?,
            );
        }
        "sha512" | "sha-512" => {
            push_digest(
                &mut digests,
                "sha512".to_owned(),
                512,
                is_hmac,
                eval_fixed(HashAlgo::Sha512)?,
            );
        }
        "sha3-256" | "sha3_256" => {
            push_digest(
                &mut digests,
                "sha3-256".to_owned(),
                256,
                is_hmac,
                eval_fixed(HashAlgo::Sha3_256)?,
            );
        }
        "sha3-512" | "sha3_512" => {
            push_digest(
                &mut digests,
                "sha3-512".to_owned(),
                512,
                is_hmac,
                eval_fixed(HashAlgo::Sha3_512)?,
            );
        }
        "keccak256" | "keccak-256" => {
            push_digest(
                &mut digests,
                "keccak256".to_owned(),
                256,
                is_hmac,
                eval_fixed(HashAlgo::Keccak256)?,
            );
        }
        "blake2b" | "blake2b-512" | "blake2b_512" => {
            let bits = custom_bits.unwrap_or(512);
            ensure!(
                bits % 8 == 0 && (8..=512).contains(&bits),
                "BLAKE2b output bits must be byte-aligned 8..=512"
            );
            let out_len = bits / 8;
            let bytes = match hmac_key {
                Some(key) => blake2b_keyed(key, data, out_len)?,
                None => blake2b_var(data, out_len)?,
            };
            push_digest(
                &mut digests,
                format!("blake2b-{bits}"),
                bits,
                is_hmac,
                bytes,
            );
        }
        "shake128" | "shake-128" => {
            ensure!(hmac_key.is_none(), "SHAKE128 does not support --hmac-key");
            let bits = custom_bits.unwrap_or(128);
            push_digest(
                &mut digests,
                format!("shake128-{bits}"),
                bits,
                false,
                shake128_bits(data, bits)?,
            );
        }
        "shake256" | "shake-256" => {
            ensure!(hmac_key.is_none(), "SHAKE256 does not support --hmac-key");
            let bits = custom_bits.unwrap_or(512);
            push_digest(
                &mut digests,
                format!("shake256-{bits}"),
                bits,
                false,
                shake256_bits(data, bits)?,
            );
        }
        other => bail!(
            "unsupported hash algorithm {other:?}; expected all|128|512|1024|1028|md5|sha1|sha256|sha512|sha3-256|sha3-512|keccak256|blake2b-512|shake128|shake256"
        ),
    }

    Ok(HashReport {
        status: "complete",
        input_bytes: data.len(),
        input_sha256,
        digests,
    })
}

struct OraclePattern {
    algorithm: &'static str,
    bits: usize,
    probe_label: &'static str,
    word_swapped_u32: bool,
    bytes: Vec<u8>,
}

fn swap_u32_words(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.chunks_exact(4) {
        out.extend_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
    out
}

fn oracle_patterns() -> &'static [OraclePattern] {
    static PATTERNS: OnceLock<Vec<OraclePattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        const PROBES: &[(&str, &[u8])] = &[
            ("empty", b""),
            ("abc", b"abc"),
            ("test", b"test"),
            ("0123456789abcdef", b"0123456789abcdef"),
        ];
        let mut out = Vec::new();
        for &(label, probe) in PROBES {
            let candidates: Vec<(&'static str, usize, Vec<u8>)> = vec![
                ("md5", 128, md5(probe).to_vec()),
                ("sha1", 160, sha1(probe).to_vec()),
                ("sha256", 256, sha256(probe).to_vec()),
                ("sha512", 512, sha512(probe).to_vec()),
                ("sha3-256", 256, sha3_256(probe).to_vec()),
                ("sha3-512", 512, sha3_512(probe).to_vec()),
                ("keccak256", 256, keccak256_raw(probe).to_vec()),
                ("blake2b-512", 512, blake2b_512(probe).to_vec()),
                (
                    "shake128-128",
                    128,
                    shake128_bits(probe, 128).unwrap_or_default(),
                ),
                (
                    "shake256-256",
                    256,
                    shake256_bits(probe, 256).unwrap_or_default(),
                ),
            ];
            for (algorithm, bits, digest) in candidates {
                let swapped = swap_u32_words(&digest);
                out.push(OraclePattern {
                    algorithm,
                    bits,
                    probe_label: label,
                    word_swapped_u32: false,
                    bytes: digest,
                });
                out.push(OraclePattern {
                    algorithm,
                    bits,
                    probe_label: label,
                    word_swapped_u32: true,
                    bytes: swapped,
                });
            }
        }
        out
    })
}

/// Checks whether `haystack` (e.g., emulated memory written by a target function
/// given a standard test vector) matches a known canonical digest.
pub fn match_known_digest(haystack: &[u8]) -> Option<DigestOracleHit> {
    for pat in oracle_patterns() {
        if pat.bytes.len() > haystack.len() {
            continue;
        }
        if let Some(pos) = haystack
            .windows(pat.bytes.len())
            .position(|win| win == pat.bytes.as_slice())
        {
            return Some(DigestOracleHit {
                algorithm: pat.algorithm,
                bits: pat.bits,
                probe_label: pat.probe_label,
                word_swapped_u32: pat.word_swapped_u32,
                byte_offset: pos,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_and_fips_vectors_match_exactly() {
        assert_eq!(hex_encode(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_encode(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex_encode(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex_encode(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex_encode(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        assert_eq!(
            hex_encode(&blake2b_512(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex_encode(&shake128_bits(b"", 256).unwrap()),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        assert_eq!(
            &hex_encode(&shake256_bits(b"abc", 512).unwrap())[..32],
            "483366601360a8771c6863080cc4114d"
        );
    }

    #[test]
    fn xof_1024_and_1028_bit_and_hmac_work() {
        let s1024 = shake256_bits(b"abc", 1024).unwrap();
        let s1028 = shake256_bits(b"abc", 1028).unwrap();
        let s1032 = shake256_bits(b"abc", 1032).unwrap();
        assert_eq!(s1024.len(), 128);
        assert_eq!(s1028.len(), 129);
        assert_eq!(&s1028[..128], s1024.as_slice());
        assert_eq!(s1028[128], s1032[128] & 0x0f);

        let key = vec![0x0bu8; 20];
        let mac = hmac(HashAlgo::Sha256, &key, b"Hi There").unwrap();
        assert_eq!(
            hex_encode(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        let rep = compute_hashes(b"abc", "all", None, None).unwrap();
        assert!(rep.digests.iter().any(|d| d.bits == 128));
        assert!(rep.digests.iter().any(|d| d.bits == 512));
        assert!(rep.digests.iter().any(|d| d.bits == 1024));
        assert!(
            rep.digests
                .iter()
                .any(|d| d.bits == 1028 && d.byte_len == 129)
        );
    }

    #[test]
    fn digest_oracle_matches_standard_and_word_swapped_buffers() {
        let raw = sha256(b"abc");
        let hit = match_known_digest(&raw).unwrap();
        assert_eq!(hit.algorithm, "sha256");
        assert_eq!(hit.probe_label, "abc");
        assert!(!hit.word_swapped_u32);

        let mut buf = vec![0u8; 8];
        buf.extend_from_slice(&swap_u32_words(&md5(b"abc")));
        let hit2 = match_known_digest(&buf).unwrap();
        assert_eq!(hit2.algorithm, "md5");
        assert!(hit2.word_swapped_u32);
        assert_eq!(hit2.byte_offset, 8);
    }
}

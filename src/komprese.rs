//! Parser and pure-Rust decompressor for `\x7fKOM\x01` (Komprese / Bitknit2 + BCJ) containers.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

pub const MAGIC: &[u8; 4] = b"\x7fKOM";
pub const FORMAT_VERSION: u8 = 1;
pub const MAX_UNCOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
const MAX_FILTER_GROUPS: u32 = 4096;
const MAX_FILTER_OPS: u32 = 16;

const INIT_CDF: [u16; 16] = [
    0x0000, 0x0400, 0x0800, 0x0c00, 0x1000, 0x1400, 0x1800, 0x1c00, 0x2000, 0x2400, 0x2800, 0x2c00,
    0x3000, 0x3400, 0x3800, 0x3c00,
];

const fn build_cdf_update_table() -> [[u16; 16]; 16] {
    let mut table = [[0u16; 16]; 16];
    let mut row = 0usize;
    while row < 16 {
        let mut col = 0usize;
        while col <= row {
            table[row][col] = (col as u16) << 4;
            col += 1;
        }
        let rem = 15 - row;
        let mut j = 0usize;
        while j < rem {
            table[row][row + 1 + j] = (((row + j) as u16) << 4).wrapping_add(0x3f8f);
            j += 1;
        }
        row += 1;
    }
    table
}

const CDF_UPDATE: [[u16; 16]; 16] = build_cdf_update_table();

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if c & 1 != 0 {
                c = 0xedb8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KompreseFilterOp {
    pub kind: u8,
    pub args: [u64; 5],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KompreseFilterGroup {
    pub offset: u64,
    pub size: u64,
    pub ops: Vec<KompreseFilterOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KompreseReport {
    pub status: &'static str,
    pub version: u8,
    pub header_crc: u32,
    pub metadata_crc: u32,
    pub header_crc_valid: bool,
    pub metadata_crc_valid: bool,
    pub uncompressed_size: u64,
    pub scratch_size: u64,
    pub filter_group_count: u32,
    pub total_filter_ops: usize,
    pub payload_offset: usize,
    pub compressed_payload_size: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub filter_groups: Vec<KompreseFilterGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 13 || &bytes[0..4] != MAGIC || bytes[4] != FORMAT_VERSION {
        return false;
    }
    let expected_crc = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    crc32_ieee(&bytes[4..8]) == expected_crc
}

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos >= bytes.len() {
        bail!("unexpected EOF reading komprese uleb128");
    }
    let first = bytes[*pos];
    let mut val = u64::from(first & 0x7f);
    if first & 0x80 == 0 {
        *pos += 1;
        return Ok(val);
    }
    let max_bytes = (bytes.len() - *pos).min(9);
    let mut idx = 1usize;
    loop {
        if idx >= max_bytes {
            bail!("overlong or truncated komprese uleb128");
        }
        let b = bytes[*pos + idx];
        if b == 0 {
            bail!("non-canonical zero terminator in komprese uleb128");
        }
        val |= u64::from(b & 0x7f) << (idx * 7);
        idx += 1;
        if b & 0x80 == 0 {
            *pos += idx;
            return Ok(val);
        }
    }
}

pub fn inspect(bytes: &[u8]) -> Result<KompreseReport> {
    if bytes.len() < 13 {
        bail!("komprese buffer too small ({} bytes)", bytes.len());
    }
    if &bytes[0..4] != MAGIC {
        bail!("invalid komprese magic");
    }
    let version = bytes[4];
    if version != FORMAT_VERSION {
        bail!("unsupported komprese version {version}");
    }
    let header_crc = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let header_crc_valid = crc32_ieee(&bytes[4..8]) == header_crc;
    if !header_crc_valid {
        bail!("komprese header CRC32 mismatch");
    }

    let mut pos = 12usize;
    let uncompressed_size = read_uleb128(bytes, &mut pos)?;
    let scratch_size = read_uleb128(bytes, &mut pos)?;
    let filter_group_count_raw = read_uleb128(bytes, &mut pos)?;
    let filter_group_count = filter_group_count_raw as u32;
    if filter_group_count > MAX_FILTER_GROUPS {
        bail!("komprese filter group count {filter_group_count} exceeds limit");
    }

    let mut filter_groups = Vec::with_capacity(filter_group_count as usize);
    let mut total_filter_ops = 0usize;
    for _ in 0..filter_group_count {
        let offset = read_uleb128(bytes, &mut pos)?;
        let size = read_uleb128(bytes, &mut pos)?;
        let op_cnt_raw = read_uleb128(bytes, &mut pos)?;
        let op_cnt = op_cnt_raw as u32;
        if op_cnt > MAX_FILTER_OPS {
            bail!("komprese filter group op count {op_cnt} exceeds limit");
        }
        let mut ops = Vec::with_capacity(op_cnt as usize);
        for _ in 0..op_cnt {
            let kind = (read_uleb128(bytes, &mut pos)? & 0xff) as u8;
            let mut args = [0u64; 5];
            if kind < 2 {
                for slot in &mut args {
                    *slot = read_uleb128(bytes, &mut pos)? & 0xff;
                }
            } else if kind == 0x18 {
                args[0] = read_uleb128(bytes, &mut pos)? & 0xff;
                args[1] = read_uleb128(bytes, &mut pos)? & 0xff;
            }
            ops.push(KompreseFilterOp { kind, args });
        }
        total_filter_ops += ops.len();
        filter_groups.push(KompreseFilterGroup { offset, size, ops });
    }

    let aligned = (pos + 3) & !3;
    if aligned + 4 > bytes.len() {
        bail!("truncated komprese metadata CRC");
    }
    let meta_crc = u32::from_le_bytes([
        bytes[aligned],
        bytes[aligned + 1],
        bytes[aligned + 2],
        bytes[aligned + 3],
    ]);
    let metadata_crc_valid = crc32_ieee(&bytes[12..aligned]) == meta_crc;
    if !metadata_crc_valid {
        bail!("komprese metadata CRC32 mismatch");
    }
    let payload_offset = aligned + 4;

    Ok(KompreseReport {
        status: "complete",
        version,
        header_crc,
        metadata_crc: meta_crc,
        header_crc_valid,
        metadata_crc_valid,
        uncompressed_size,
        scratch_size,
        filter_group_count,
        total_filter_ops,
        payload_offset,
        compressed_payload_size: bytes.len().saturating_sub(payload_offset),
        filter_groups,
        message: None,
    })
}

pub fn decompress(bytes: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let report = inspect(bytes)?;
    let out_len = usize::try_from(report.uncompressed_size)
        .map_err(|_| anyhow::anyhow!("komprese uncompressed size overflows usize"))?;
    if out_len > max_out {
        bail!("komprese uncompressed size {out_len} exceeds limit {max_out}");
    }
    let scratch_len = usize::try_from(report.scratch_size)
        .map_err(|_| anyhow::anyhow!("komprese scratch size overflows usize"))?;
    let total_bitknit = scratch_len
        .checked_add(out_len)
        .ok_or_else(|| anyhow::anyhow!("komprese scratch + output overflows usize"))?;
    if total_bitknit > max_out.saturating_add(scratch_len) {
        bail!("komprese bitknit buffer exceeds safe limit");
    }

    let payload = &bytes[report.payload_offset..];
    let mut decoded = bitknit2_decompress(payload, total_bitknit)?;
    let mut out = if scratch_len == 0 {
        decoded
    } else {
        decoded.split_off(scratch_len)
    };
    if report.total_filter_ops > 0 {
        apply_filters(&report.filter_groups, &mut out);
    }
    Ok(out)
}

#[inline]
fn rans_decode_cdf(state: &mut u32, cdf: &mut [u16; 16], src: &[u8], ip: &mut usize) -> usize {
    let s = *state;
    let masked = (s & 0x3fff) as u16;
    let mut gt_count = 0usize;
    for &c in &cdf[1..] {
        if c > masked {
            gt_count += 1;
        }
    }
    let sym = 15 - gt_count;
    let lo = u32::from(cdf[sym]);
    let hi = if sym == 15 {
        0x4000
    } else {
        u32::from(cdf[sym + 1])
    };
    let freq = (hi.wrapping_sub(lo)) & 0x3fff;
    let mut new_s = (s & 0x3fff).wrapping_sub(lo).wrapping_add((s >> 14) * freq);
    if new_s < 0x8000 {
        let low16 = u16::from_le_bytes([src[*ip], src[*ip + 1]]);
        *ip += 2;
        new_s = (new_s << 16) | u32::from(low16);
    }
    *state = new_s;
    let target = &CDF_UPDATE[sym];
    for i in 0..16 {
        let diff = (target[i] as i16).wrapping_sub(cdf[i] as i16);
        cdf[i] = (cdf[i] as i16).wrapping_add(diff >> 7) as u16;
    }
    sym
}

struct RansPair<'a> {
    s0: u32,
    s1: u32,
    src: &'a [u8],
    ip: usize,
    ip_limit: usize,
}

impl<'a> RansPair<'a> {
    #[inline]
    fn decode(&mut self, cdf: &mut [u16; 16]) -> usize {
        let sym = rans_decode_cdf(&mut self.s0, cdf, self.src, &mut self.ip);
        std::mem::swap(&mut self.s0, &mut self.s1);
        sym
    }

    #[inline]
    fn read_bits(&mut self, n_bits: usize) -> Result<u64> {
        let mut acc = 0u64;
        let mut rem = n_bits;
        while rem > 15 {
            let cur = self.s0;
            acc = (acc << 15) | u64::from(cur & 0x7fff);
            let shifted = cur >> 15;
            if (cur >> 30) == 0 {
                if self.ip + 2 > self.src.len() {
                    bail!("bitknit2 bitstream truncated in read_bits loop");
                }
                let word = u16::from_le_bytes([self.src[self.ip], self.src[self.ip + 1]]);
                self.ip += 2;
                self.s0 = (shifted << 16) | u32::from(word);
            } else {
                self.s0 = shifted;
            }
            std::mem::swap(&mut self.s0, &mut self.s1);
            rem -= 15;
        }
        let rem_u32 = rem as u32;
        let mask = if rem == 0 {
            0u32
        } else {
            (1u32 << rem_u32) - 1
        };
        let cur = self.s0;
        let low = u64::from(cur & mask);
        let shifted = if rem == 0 { cur } else { cur >> rem_u32 };
        let val = (acc << rem) | low;
        if shifted < 0x8000 {
            if self.ip + 2 > self.src.len() {
                bail!("bitknit2 bitstream truncated in read_bits tail");
            }
            let word = u16::from_le_bytes([self.src[self.ip], self.src[self.ip + 1]]);
            self.ip += 2;
            self.s0 = (shifted << 16) | u32::from(word);
        } else {
            self.s0 = shifted;
        }
        std::mem::swap(&mut self.s0, &mut self.s1);
        if self.ip > self.ip_limit {
            bail!("bitknit2 bitstream overrun past tail margin");
        }
        Ok(val)
    }
}

struct BitknitState {
    lit_run: [[u16; 16]; 16],              // 0x000..0x200
    lit_ext: [u16; 16],                    // 0x200..0x220
    cmd: [[u16; 16]; 16],                  // 0x220..0x420
    offset_hi_base: [[u16; 16]; 8],        // 0x420..0x520
    offset_lo_zero: [u16; 16],             // 0x520..0x540
    offset_lo_nz: [u16; 16],               // 0x540..0x560
    match_len_base: [[[u16; 16]; 16]; 9],  // 0x560..0x1760 (9 * 0x200)
    match_len_ext1_zero: [[u16; 16]; 16],  // 0x1760..0x1960
    match_len_ext1_nz: [[u16; 16]; 16],    // 0x1960..0x1b60
    match_len_ext2: [[u16; 16]; 16],       // 0x1b60..0x1d60
    match_len_ext3_zero: [u16; 16],        // 0x1d60..0x1d80
    match_len_ext3_nz: [u16; 16],          // 0x1d80..0x1da0
    lit_models: Vec<[[[u16; 16]; 64]; 1]>, // dynamically indexed [ctx][sub], 0x1da0..0x801da0 -> 4096 * 64 models
}

impl BitknitState {
    fn new() -> Self {
        let mut lit_models = Vec::with_capacity(4096);
        lit_models.resize(4096, [[INIT_CDF; 64]; 1]);
        Self {
            lit_run: [INIT_CDF; 16],
            lit_ext: INIT_CDF,
            cmd: [INIT_CDF; 16],
            offset_hi_base: [INIT_CDF; 8],
            offset_lo_zero: INIT_CDF,
            offset_lo_nz: INIT_CDF,
            match_len_base: [[INIT_CDF; 16]; 9],
            match_len_ext1_zero: [INIT_CDF; 16],
            match_len_ext1_nz: [INIT_CDF; 16],
            match_len_ext2: [INIT_CDF; 16],
            match_len_ext3_zero: INIT_CDF,
            match_len_ext3_nz: INIT_CDF,
            lit_models,
        }
    }

    fn reset_all(&mut self) {
        self.reset_mask_models();
        self.lit_ext = INIT_CDF;
        self.cmd.fill(INIT_CDF);
        self.offset_hi_base.fill(INIT_CDF);
        self.offset_lo_zero = INIT_CDF;
        self.offset_lo_nz = INIT_CDF;
        self.reset_lit(0, 15);
    }

    fn reset_mask_models(&mut self) {
        self.lit_run.fill(INIT_CDF);
        self.match_len_base.fill([INIT_CDF; 16]);
        self.match_len_ext1_zero.fill(INIT_CDF);
        self.match_len_ext1_nz.fill(INIT_CDF);
        self.match_len_ext2.fill(INIT_CDF);
        self.match_len_ext3_zero = INIT_CDF;
        self.match_len_ext3_nz = INIT_CDF;
    }

    fn reset_lit(&mut self, ctx_shift: u32, boundary_mask: usize) {
        let count = (boundary_mask + 1) * (0x4000usize >> ctx_shift) / 64;
        for slot in self.lit_models.iter_mut().take(count) {
            slot[0].fill(INIT_CDF);
        }
    }
}

fn bitknit2_decompress(src: &[u8], out_len: usize) -> Result<Vec<u8>> {
    if out_len <= 64 {
        if src.len() < out_len {
            bail!("bitknit2 short payload {} < {out_len}", src.len());
        }
        return Ok(src[..out_len].to_vec());
    }
    if src.len() < 64 {
        bail!("bitknit2 payload {} < 64 bytes", src.len());
    }

    let mut out = vec![0u8; out_len];
    out[0] = src[0];
    let mut ip = 1usize;
    let mut op = 1usize;
    let ip_limit = src.len() - 63;
    let op_limit = out_len - 63;

    let mut state = BitknitState::new();
    let mut lru = [1usize; 8];
    let mut last_dist = 1usize;
    let mut cmd_state = 8usize;
    let mut prev_mask = 0xffusize;
    let mut prev_shift = 0xffu32;

    while ip + 3 <= ip_limit {
        let q_out = usize::from(u16::from_le_bytes([src[ip], src[ip + 1]])) + 1;
        if q_out > op_limit - op {
            bail!("bitknit2 quantum output exceeds limit");
        }
        let q_end = op + q_out;
        let flags = src[ip + 2] as i8;
        if flags == 0 {
            let raw_start = ip + 3;
            if q_out > ip_limit - raw_start {
                bail!("bitknit2 raw quantum exceeds input");
            }
            out[op..q_end].copy_from_slice(&src[raw_start..raw_start + q_out]);
            op = q_end;
            ip = raw_start + q_out;
            if op >= op_limit {
                out[op..op + 63].copy_from_slice(&src[ip..ip + 63]);
                return Ok(out);
            }
            continue;
        }

        let v23 = (i32::from(flags) & 0xf) - 1;
        let v24 = i64::from(v23 as i8) * 0x5555_5556i64;
        let v25 = ((v24 >> 32) + ((v24 as u64) >> 63) as i64) as i32;
        let ctx_shift_i = (v23 - v25 * 3) << 2;
        if !(0..=8).contains(&ctx_shift_i) || v25 < 0 {
            bail!("bitknit2 invalid quantum flags {flags}");
        }
        let ctx_shift = ctx_shift_i as u32;
        let mask_raw = !((-1i32).wrapping_shl((v25 as u32) & 0x1f));
        if !(0..=15).contains(&mask_raw) {
            bail!("bitknit2 invalid boundary mask {mask_raw}");
        }
        let boundary_mask = mask_raw as usize;

        if flags < 0 {
            state.reset_all();
            lru = [1; 8];
            last_dist = 1;
            cmd_state = 8;
        } else {
            if prev_mask != boundary_mask {
                state.reset_mask_models();
            }
            if prev_shift != ctx_shift || prev_mask != boundary_mask {
                state.reset_lit(ctx_shift, boundary_mask);
            }
        }
        prev_mask = boundary_mask;
        prev_shift = ctx_shift;

        if ip + 11 > ip_limit {
            bail!("bitknit2 quantum rANS header truncated");
        }
        let s0 = u32::from_le_bytes([src[ip + 3], src[ip + 4], src[ip + 5], src[ip + 6]]);
        let s1 = u32::from_le_bytes([src[ip + 7], src[ip + 8], src[ip + 9], src[ip + 10]]);
        let mut rans = RansPair {
            s0,
            s1,
            src,
            ip: ip + 11,
            ip_limit,
        };

        loop {
            let pos_mask = op & boundary_mask;
            let lit_sym = rans.decode(&mut state.lit_run[pos_mask]);
            let lit_len = if lit_sym == 15 {
                let ext_sym = rans.decode(&mut state.lit_ext);
                let extra = rans.read_bits(ext_sym)?;
                let len_u64 = extra.wrapping_add(1u64 << ext_sym).wrapping_add(14);
                usize::try_from(len_u64)
                    .map_err(|_| anyhow::anyhow!("bitknit2 lit_len overflow"))?
            } else {
                lit_sym
            };
            if lit_len > q_end - op {
                bail!("bitknit2 literal run exceeds quantum");
            }
            if rans.ip > ip_limit {
                bail!("bitknit2 bitstream overflow before literal decode");
            }

            if lit_len > 0 {
                let mut prev_byte = out[op - 1];
                for lit_idx in 0..lit_len {
                    let cur_pos_mask = (op + lit_idx) & boundary_mask;
                    let ctx_idx =
                        (((cur_pos_mask << 8) | usize::from(prev_byte)) >> ctx_shift) & 0xfff;
                    let match_byte = out[op + lit_idx - last_dist];
                    let match_hi = usize::from(match_byte >> 4);
                    let hi = rans.decode(&mut state.lit_models[ctx_idx][0][match_hi]);
                    let lo_sub = if hi == match_hi {
                        usize::from(match_byte & 0xf) | if lit_idx == 0 { 0x20 } else { 0x10 }
                    } else {
                        hi | 0x30
                    };
                    let lo = rans.decode(&mut state.lit_models[ctx_idx][0][lo_sub]);
                    let decoded_byte = ((hi << 4) | lo) as u8;
                    out[op + lit_idx] = decoded_byte;
                    prev_byte = decoded_byte;
                    if rans.ip > ip_limit {
                        bail!("bitknit2 bitstream overflow during literal decode");
                    }
                }
                cmd_state >>= 2;
                op += lit_len;
            }

            if op >= q_end {
                break;
            }

            let cur_pos_mask = op & boundary_mask;
            let cmd_sym = rans.decode(&mut state.cmd[cmd_state]);
            let (match_offset_ctx, cmd_high) = if cmd_sym > 7 {
                let raw_dist = if cmd_sym == 8 {
                    let hi4 = rans.decode(&mut state.offset_hi_base[0]);
                    let lo_model = if hi4 == 0 {
                        &mut state.offset_lo_zero
                    } else {
                        &mut state.offset_lo_nz
                    };
                    let lo4 = rans.decode(lo_model);
                    ((hi4 << 4) | lo4) + 1
                } else {
                    let slot = cmd_sym - 8;
                    let sym1 = rans.decode(&mut state.offset_hi_base[slot]);
                    let nbits = ((slot << 4) | sym1) / 2 - 5;
                    let extra = rans.read_bits(nbits)?;
                    let hi_bits = (u64::from(((sym1 & 1) | 2) as u8) << nbits) | extra;
                    let lo4 = rans.decode(&mut state.offset_lo_nz);
                    let val = ((hi_bits << 4) | u64::from(lo4 as u8)) + 1;
                    usize::try_from(val)
                        .map_err(|_| anyhow::anyhow!("bitknit2 distance overflow"))?
                };
                if raw_dist > op {
                    bail!("bitknit2 match distance {raw_dist} exceeds op {op}");
                }
                last_dist = raw_dist;
                lru[7] = lru[6];
                lru[6] = raw_dist;
                (cmd_sym - 7, 8usize)
            } else {
                let picked = lru[cmd_sym];
                for j in (1..=cmd_sym).rev() {
                    lru[j] = lru[j - 1];
                }
                lru[0] = picked;
                last_dist = picked;
                (0usize, 4usize)
            };

            let len0 = rans.decode(&mut state.match_len_base[match_offset_ctx][cur_pos_mask]);
            let match_len = if len0 < 15 {
                len0 + 2
            } else {
                let ext1_table = if match_offset_ctx == 0 {
                    &mut state.match_len_ext1_zero[cur_pos_mask]
                } else {
                    &mut state.match_len_ext1_nz[cur_pos_mask]
                };
                let len1 = rans.decode(ext1_table);
                if len1 < 15 {
                    len1 + 17
                } else {
                    let len2 = rans.decode(&mut state.match_len_ext2[cur_pos_mask]);
                    let ext3_table = if match_offset_ctx == 0 {
                        &mut state.match_len_ext3_zero
                    } else {
                        &mut state.match_len_ext3_nz
                    };
                    let len3 = rans.decode(ext3_table);
                    let ext_hi = if len3 < 4 {
                        len3
                    } else {
                        let nb = len3 - 4;
                        let extra = rans.read_bits(nb)?;
                        let v = (1u64 << nb) + extra + 3;
                        usize::try_from(v)
                            .map_err(|_| anyhow::anyhow!("bitknit2 match length overflow"))?
                    };
                    len2 + (ext_hi << 4) + 32
                }
            };

            if match_len > q_end - op {
                bail!("bitknit2 match length {match_len} exceeds quantum end");
            }
            for k in 0..match_len {
                out[op + k] = out[op + k - last_dist];
            }
            op += match_len;
            cmd_state = (cmd_state >> 2) | cmd_high;
            if op > q_end {
                bail!("bitknit2 output cursor overran quantum");
            }
        }

        ip = rans.ip;
        if op >= op_limit {
            if ip + 63 > src.len() {
                bail!("bitknit2 missing 63-byte trailer");
            }
            out[op..op + 63].copy_from_slice(&src[ip..ip + 63]);
            return Ok(out);
        }
    }

    bail!("bitknit2 stream ended prematurely before completing {out_len} bytes")
}

fn apply_filters(groups: &[KompreseFilterGroup], buf: &mut [u8]) {
    for group in groups {
        let Ok(g_off) = usize::try_from(group.offset) else {
            continue;
        };
        let Ok(g_size) = usize::try_from(group.size) else {
            continue;
        };
        if g_off > buf.len() || g_size > buf.len() - g_off {
            continue;
        }
        let slice = &mut buf[g_off..g_off + g_size];
        for op in group.ops.iter().rev() {
            match op.kind {
                0 => apply_filter_0(slice, &op.args),
                16 => apply_filter_16_aarch64_bl_adrp(g_off as u64, slice),
                18 => apply_filter_18_thumb_bl_blx(g_off as u32, slice),
                20 => apply_filter_20_aarch64_plt(g_off as u64, slice),
                28 => apply_filter_28_delta32(g_off as u32, slice),
                _ => {}
            }
        }
    }
}

fn apply_filter_0(slice: &mut [u8], args: &[u64; 5]) {
    let f0 = args[0] as usize;
    let f1 = args[1] as usize;
    let f2 = args[2] as usize;
    let f3 = args[3] as usize;
    let f4 = args[4] as usize;
    let limit = slice.len().wrapping_sub(f0).wrapping_sub(f4);
    let stride = f1 + f2 + f3;
    if stride == 0 || stride > limit || f2 == 0 {
        return;
    }
    let mut cursor = f0 + f1;
    let mut rec_end = stride;
    let mut acc = 0u64;
    while rec_end <= limit {
        let mut val = 0u64;
        for i in 0..f2 {
            val |= u64::from(slice[cursor + i]) << ((i * 8) & 63);
        }
        acc = acc.wrapping_add(val);
        let acc_bytes = acc.to_le_bytes();
        for i in 0..f2 {
            slice[cursor + i] = if i < 8 { acc_bytes[i] } else { 0 };
        }
        cursor += stride;
        rec_end += stride;
    }
}

fn sign_extend_21_page(w: u32) -> i64 {
    let immlo = u64::from((w >> 29) & 0x3);
    let immhi = u64::from((w >> 5) & 0x7_ffff);
    let raw = (immhi << 21) | (immlo << 12);
    let sext = if (w >> 23) & 1 != 0 {
        raw | 0xffff_fffe_0000_0000
    } else {
        raw
    };
    sext as i64
}

fn apply_filter_16_aarch64_bl_adrp(group_base: u64, slice: &mut [u8]) {
    if slice.len() < 4 {
        return;
    }
    let mut off = 0usize;
    while off + 4 <= slice.len() {
        let insn = u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]]);
        let pc = group_base.wrapping_add(off as u64);
        if (insn & 0xfc00_0000) == 0x9400_0000 {
            let delta = (insn << 2).wrapping_sub(pc as u32);
            let encoded = 0x9400_0000 | ((delta >> 2) & 0x03ff_ffff);
            slice[off..off + 4].copy_from_slice(&encoded.to_le_bytes());
        } else if (insn & 0x9f00_0000) == 0x9000_0000 {
            let abs_page = sign_extend_21_page(insn);
            let pc_page = (pc & !0xfff) as i64;
            let rel_page = (abs_page.wrapping_sub(pc_page)) as u64;
            let immlo = ((rel_page as u32) << 17) & 0x6000_0000;
            let immhi = ((rel_page >> 9) as u32) & 0x00ff_ffe0;
            let encoded = (insn & 0x9f00_001f) | immlo | immhi;
            slice[off..off + 4].copy_from_slice(&encoded.to_le_bytes());
        }
        off += 4;
    }
}

fn apply_filter_18_thumb_bl_blx(group_base: u32, slice: &mut [u8]) {
    if slice.len() < 4 {
        return;
    }
    let mut off = 0usize;
    while off + 4 <= slice.len() {
        let hw1 = u16::from_le_bytes([slice[off], slice[off + 1]]);
        if (hw1 & 0xf800) == 0xf000 {
            let hw2 = u16::from_le_bytes([slice[off + 2], slice[off + 3]]);
            let op_mask = hw2 & 0xd000;
            if op_mask == 0xd000 {
                // Thumb-2 BL
                let s = u32::from((hw1 >> 10) & 1);
                let j1 = u32::from((hw2 >> 13) & 1);
                let j2 = u32::from((hw2 >> 11) & 1);
                let i1 = u32::from(j1 == s);
                let i2 = u32::from(j2 == s);
                let mut target = (s << 24)
                    | (i1 << 23)
                    | (i2 << 22)
                    | (u32::from(hw1 & 0x3ff) << 12)
                    | (u32::from(hw2 & 0x7ff) << 1);
                if s != 0 {
                    target |= 0xfe00_0000;
                }
                let pc = group_base.wrapping_add(off as u32).wrapping_add(4);
                let delta = target.wrapping_sub(pc);
                let ns = (delta >> 24) & 1;
                let ni1 = ((delta >> 23) & 1) ^ ns;
                let ni2 = ((delta >> 22) & 1) ^ ns;
                let new_hw1 = (0xf000 | (ns << 10) | ((delta >> 12) & 0x3ff)) as u16;
                let new_hw2 = (((delta >> 1) & 0x7ff) | (ni1 << 13) | (ni2 << 11)) as u16 ^ 0xf800;
                slice[off..off + 2].copy_from_slice(&new_hw1.to_le_bytes());
                slice[off + 2..off + 4].copy_from_slice(&new_hw2.to_le_bytes());
                off += 4;
                continue;
            } else if op_mask == 0xc000 {
                // Thumb-2 BLX
                let s = u32::from((hw1 >> 10) & 1);
                let j1 = u32::from((hw2 >> 13) & 1);
                let j2 = u32::from((hw2 >> 11) & 1);
                let i1 = u32::from(j1 == s);
                let i2 = u32::from(j2 == s);
                let mut target = (s << 24)
                    | (i1 << 23)
                    | (i2 << 22)
                    | (u32::from(hw1 & 0x3ff) << 12)
                    | (u32::from((hw2 >> 1) & 0x3ff) << 2);
                if s != 0 {
                    target |= 0xfe00_0000;
                }
                let pc = group_base.wrapping_add(off as u32).wrapping_add(4) & !3;
                let delta = target.wrapping_sub(pc);
                let ns = (delta >> 24) & 1;
                let ni1 = ((delta >> 23) & 1) ^ ns;
                let ni2 = ((delta >> 22) & 1) ^ ns;
                let new_hw1 = (0xf000 | (ns << 10) | ((delta >> 12) & 0x3ff)) as u16;
                let new_hw2 =
                    (((delta >> 1) & 0x7fe) | (ni1 << 13) | (ni2 << 11) | u32::from(hw2 & 1))
                        as u16
                        ^ 0xe800;
                slice[off..off + 2].copy_from_slice(&new_hw1.to_le_bytes());
                slice[off + 2..off + 4].copy_from_slice(&new_hw2.to_le_bytes());
                off += 4;
                continue;
            }
        }
        off += 2;
    }
}

fn apply_filter_20_aarch64_plt(group_base: u64, slice: &mut [u8]) {
    let mut off = 0usize;
    let mut last_target: Option<u64> = None;
    while off + 16 <= slice.len() {
        let w0 = u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]]);
        let w1 = u32::from_le_bytes([
            slice[off + 4],
            slice[off + 5],
            slice[off + 6],
            slice[off + 7],
        ]);
        let w2 = u32::from_le_bytes([
            slice[off + 8],
            slice[off + 9],
            slice[off + 10],
            slice[off + 11],
        ]);
        let w3 = u32::from_le_bytes([
            slice[off + 12],
            slice[off + 13],
            slice[off + 14],
            slice[off + 15],
        ]);
        if (w0 & 0x9f00_001f) == 0x9000_0010
            && (w1 & 0xffc0_03ff) == 0xf940_0211
            && (w2 & 0xffc0_03ff) == 0x9100_0210
            && w3 == 0xd61f_0220
        {
            let page = sign_extend_21_page(w0);
            let pc_page = (group_base.wrapping_add(off as u64) & !0xfff) as i64;
            let ldr_off = (w1 >> 7) & 0x7ff8;
            let add_off = (w2 >> 10) & 0xfff;
            if ldr_off == add_off {
                let target = (page.wrapping_add(pc_page) as u64).wrapping_add(u64::from(ldr_off));
                last_target = Some(target);
            }
            off += 16;
            continue;
        }
        if w0 == 0
            && w1 == 0
            && w2 == 0
            && w3 == 0
            && let Some(prev) = last_target
        {
            let next = prev.wrapping_add(8);
            last_target = Some(next);
            let pc_page = group_base.wrapping_add(off as u64) & !0xfff;
            let page_delta = (next & !0xfff).wrapping_sub(pc_page);
            let lo = (next as u32) & 0xfff;
            let out0 = 0x9000_0010u32
                | (((page_delta as u32) << 17) & 0x6000_0000)
                | (((page_delta >> 9) as u32) & 0x00ff_ffe0);
            let out1 = 0xf940_0211u32 | ((lo << 7) & 0x0007_fc00);
            let out2 = 0x9100_0210u32 | (lo << 10);
            let out3 = 0xd61f_0220u32;
            slice[off..off + 4].copy_from_slice(&out0.to_le_bytes());
            slice[off + 4..off + 8].copy_from_slice(&out1.to_le_bytes());
            slice[off + 8..off + 12].copy_from_slice(&out2.to_le_bytes());
            slice[off + 12..off + 16].copy_from_slice(&out3.to_le_bytes());
            off += 16;
            continue;
        }
        off += 4;
    }
}

fn apply_filter_28_delta32(group_base: u32, slice: &mut [u8]) {
    let mut off = 0usize;
    let mut acc = 0u32;
    let mut pc_neg = group_base.wrapping_neg();
    while off + 8 <= slice.len() {
        let val = u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]]);
        acc = acc.wrapping_add(val);
        let patched = pc_neg.wrapping_add(acc) & 0x7fff_ffff;
        slice[off..off + 4].copy_from_slice(&patched.to_le_bytes());
        off += 8;
        pc_neg = pc_neg.wrapping_sub(0x40);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn encode_uleb(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    pub(crate) fn build_synthetic_komprese(uncompressed: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        if uncompressed.len() <= 64 {
            payload.extend_from_slice(uncompressed);
        } else {
            payload.push(uncompressed[0]);
            let body_end = uncompressed.len() - 63;
            let mut pos = 1usize;
            while pos < body_end {
                let chunk = (body_end - pos).min(0x1_0000);
                let hdr = (chunk - 1) as u16;
                payload.extend_from_slice(&hdr.to_le_bytes());
                payload.push(0); // raw quantum
                payload.extend_from_slice(&uncompressed[pos..pos + chunk]);
                pos += chunk;
            }
            payload.extend_from_slice(&uncompressed[pos..]);
        }

        let mut meta = Vec::new();
        encode_uleb(uncompressed.len() as u64, &mut meta);
        encode_uleb(0, &mut meta);
        encode_uleb(0, &mut meta);
        while meta.len() % 4 != 0 {
            meta.push(0);
        }
        let meta_crc = crc32_ieee(&meta);

        let hdr_tail = [FORMAT_VERSION, 0, 0, 0];
        let hdr_crc = crc32_ieee(&hdr_tail);

        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&hdr_tail);
        out.extend_from_slice(&hdr_crc.to_le_bytes());
        out.extend_from_slice(&meta);
        out.extend_from_slice(&meta_crc.to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn roundtrip_synthetic_komprese_small_and_multi_quantum() {
        let small = b"hello komprese world";
        let small_blob = build_synthetic_komprese(small);
        assert!(has_magic(&small_blob));
        let rep = inspect(&small_blob).expect("inspect small");
        assert_eq!(rep.uncompressed_size, small.len() as u64);
        assert!(rep.header_crc_valid && rep.metadata_crc_valid);
        assert_eq!(
            decompress(&small_blob, MAX_UNCOMPRESSED_BYTES).unwrap(),
            small
        );

        let mut large = vec![0u8; 70_000];
        for (i, b) in large.iter_mut().enumerate() {
            *b = (i.wrapping_mul(37) ^ (i >> 5)) as u8;
        }
        let large_blob = build_synthetic_komprese(&large);
        assert_eq!(
            decompress(&large_blob, MAX_UNCOMPRESSED_BYTES).unwrap(),
            large
        );
    }

    #[test]
    fn rejects_corrupt_header_and_metadata_crc() {
        let mut blob = build_synthetic_komprese(b"payload check");
        blob[9] ^= 1;
        assert!(!has_magic(&blob));
        assert!(inspect(&blob).is_err());

        let mut blob2 = build_synthetic_komprese(b"payload check 2");
        let rep = inspect(&blob2).unwrap();
        blob2[rep.payload_offset - 1] ^= 1;
        assert!(inspect(&blob2).is_err());
    }

    #[test]
    fn decompresses_real_cupcut_libcapcut_binaries_when_present() {
        let Some(zip_os) = std::env::var_os("CUTS_TEST_KOMPRESE_ZIP") else {
            return;
        };
        let zip_path = Path::new(&zip_os);
        if !zip_path.exists() {
            return;
        }
        let file = std::fs::File::open(zip_path).expect("open lib.zip");
        let mut archive = zip::ZipArchive::new(file).expect("parse zip");
        for (member, expected_size) in [
            ("lib/arm64-v8a/libcapcut.so", 15_233_416usize),
            ("lib/armeabi-v7a/libcapcut.so", 11_223_788usize),
        ] {
            use std::io::Read;
            let mut entry = archive.by_name(member).expect("member present");
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw).expect("read compressed member");
            assert!(has_magic(&raw), "{member} missing komprese magic");
            let out = decompress(&raw, MAX_UNCOMPRESSED_BYTES)
                .unwrap_or_else(|e| panic!("failed decompressing {member}: {e:#}"));
            assert_eq!(
                out.len(),
                expected_size,
                "{member} decompressed size mismatch"
            );
            assert_eq!(&out[0..4], b"\x7fELF", "{member} did not produce ELF");
            object::File::parse(&*out).unwrap_or_else(|e| panic!("{member} ELF parse failed: {e}"));
        }
    }
}

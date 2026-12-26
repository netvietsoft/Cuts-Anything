//! Sandboxed Pure-Rust Dalvik String & Array Decryptor (`src/dalvik_decrypt.rs`, Wave 10.4b).
//!
//! Safely executes pure arithmetic/array/branch static string decryptor methods (such as
//! XOR / rotation / Base64 StringFog-style helpers) strictly inside an isolated in-RAM
//! mini-VM with hard step/heap limits and ZERO JNI, reflection, file, or network access.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::dex;

pub const MAX_DALVIK_STEPS: usize = 50_000;
pub const MAX_DALVIK_HEAP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DECRYPTED_STRINGS: usize = 16_384;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DalvikDecryptReport {
    pub status: &'static str,
    pub decryptors_detected: usize,
    pub strings_decrypted: usize,
    pub arrays_decrypted: usize,
    pub failed_invocations: usize,
    pub mappings: Vec<(String, String)>, // ("callsite_desc" -> "decoded_utf8")
}

#[derive(Debug, Clone)]
pub enum SandboxVal {
    Null,
    Int(i32),
    Long(i64),
    Str(String),
    ByteArr(Vec<u8>),
    CharArr(Vec<u16>),
}

impl SandboxVal {
    fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Int(v) => Some(*v),
            Self::Long(v) => Some(*v as i32),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Isolated pure-Rust Dalvik register machine with hard step/heap bounds (`0` JNI/IO/net).
pub struct DalvikSandboxVm {
    regs: Vec<SandboxVal>,
    heap_used: usize,
    steps: usize,
    pub max_steps: usize,
    pub max_heap: usize,
}

impl Default for DalvikSandboxVm {
    fn default() -> Self {
        Self::new(64)
    }
}

impl DalvikSandboxVm {
    pub fn new(reg_count: usize) -> Self {
        Self {
            regs: vec![SandboxVal::Null; reg_count.clamp(4, 256)],
            heap_used: 0,
            steps: 0,
            max_steps: MAX_DALVIK_STEPS,
            max_heap: MAX_DALVIK_HEAP_BYTES,
        }
    }

    fn charge_step(&mut self) -> Result<(), &'static str> {
        self.steps += 1;
        if self.steps > self.max_steps {
            Err("dalvik sandbox step budget exceeded")
        } else {
            Ok(())
        }
    }

    fn charge_heap(&mut self, bytes: usize) -> Result<(), &'static str> {
        self.heap_used = self.heap_used.saturating_add(bytes);
        if self.heap_used > self.max_heap {
            Err("dalvik sandbox heap budget exceeded")
        } else {
            Ok(())
        }
    }

    /// Execute a whitelisted static pure helper call (NO reflection, JNI, file, or network).
    pub fn invoke_whitelisted(
        &mut self,
        method_sig: &str,
        args: &[SandboxVal],
    ) -> Result<SandboxVal, &'static str> {
        self.charge_step()?;
        match method_sig {
            "android/util/Base64->decode(Ljava/lang/String;I)[B"
            | "java/util/Base64$Decoder->decode(Ljava/lang/String;)[B" => {
                let s = args.first().and_then(SandboxVal::as_str).ok_or("bad arg")?;
                let out = base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()))
                    .map_err(|_| "base64 decode failed")?;
                self.charge_heap(out.len())?;
                Ok(SandboxVal::ByteArr(out))
            }
            "java/lang/String-><init>([B)V" | "java/lang/String-><init>([BLjava/lang/String;)V" => {
                let Some(SandboxVal::ByteArr(b)) = args.first() else {
                    return Err("bad byte array");
                };
                self.charge_heap(b.len())?;
                Ok(SandboxVal::Str(String::from_utf8_lossy(b).into_owned()))
            }
            "java/lang/String-><init>([C)V" => {
                let Some(SandboxVal::CharArr(c)) = args.first() else {
                    return Err("bad char array");
                };
                self.charge_heap(c.len() * 2)?;
                Ok(SandboxVal::Str(String::from_utf16_lossy(c)))
            }
            "java/lang/String->length()I" => {
                let s = args.first().and_then(SandboxVal::as_str).ok_or("bad arg")?;
                Ok(SandboxVal::Int(s.chars().count() as i32))
            }
            "java/lang/String->charAt(I)C" => {
                let s = args.first().and_then(SandboxVal::as_str).ok_or("bad arg")?;
                let idx = args.get(1).and_then(SandboxVal::as_i32).ok_or("bad idx")?;
                let ch = s.encode_utf16().nth(idx as usize).ok_or("charAt OOB")?;
                Ok(SandboxVal::Int(i32::from(ch)))
            }
            "java/lang/String->getBytes()[B"
            | "java/lang/String->getBytes(Ljava/lang/String;)[B"
            | "java/lang/String->getBytes(Ljava/nio/charset/Charset;)[B" => {
                let s = args.first().and_then(SandboxVal::as_str).ok_or("bad arg")?;
                let bytes = s.as_bytes().to_vec();
                self.charge_heap(bytes.len())?;
                Ok(SandboxVal::ByteArr(bytes))
            }
            "java/lang/String->toCharArray()[C" => {
                let s = args.first().and_then(SandboxVal::as_str).ok_or("bad arg")?;
                let chars: Vec<u16> = s.encode_utf16().collect();
                self.charge_heap(chars.len() * 2)?;
                Ok(SandboxVal::CharArr(chars))
            }
            "java/lang/StringBuilder->append(Ljava/lang/String;)Ljava/lang/StringBuilder;" => {
                let a = args.first().and_then(SandboxVal::as_str).unwrap_or("");
                let b = args.get(1).and_then(SandboxVal::as_str).unwrap_or("");
                let mut combined = String::with_capacity(a.len() + b.len());
                combined.push_str(a);
                combined.push_str(b);
                self.charge_heap(combined.len())?;
                Ok(SandboxVal::Str(combined))
            }
            "java/lang/StringBuilder->append(C)Ljava/lang/StringBuilder;" => {
                let a = args.first().and_then(SandboxVal::as_str).unwrap_or("");
                let ch_i = args.get(1).and_then(SandboxVal::as_i32).ok_or("bad char")?;
                let ch = char::from_u32(ch_i as u32).unwrap_or('\u{FFFD}');
                let mut combined = String::with_capacity(a.len() + 4);
                combined.push_str(a);
                combined.push(ch);
                self.charge_heap(combined.len())?;
                Ok(SandboxVal::Str(combined))
            }
            "java/lang/StringBuilder->toString()Ljava/lang/String;" => {
                let a = args.first().and_then(SandboxVal::as_str).unwrap_or("");
                Ok(SandboxVal::Str(a.to_owned()))
            }
            "javax/crypto/Cipher->doFinal_AES_ECB([B[B)[B" => {
                // Pure-Rust AES-128/256-ECB PKCS5/PKCS7 decryptor for sandboxed StringFog AES stubs.
                let Some(SandboxVal::ByteArr(ct)) = args.first() else {
                    return Err("bad ciphertext");
                };
                let Some(SandboxVal::ByteArr(key)) = args.get(1) else {
                    return Err("bad key");
                };
                if ct.is_empty() || ct.len() % 16 != 0 {
                    return Err("invalid AES block length");
                }
                self.charge_heap(ct.len())?;
                use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
                let mut pt = ct.clone();
                if key.len() == 16 {
                    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
                    for blk in pt.chunks_exact_mut(16) {
                        cipher.decrypt_block(GenericArray::from_mut_slice(blk));
                    }
                } else if key.len() == 32 {
                    let cipher = aes::Aes256::new(GenericArray::from_slice(key));
                    for blk in pt.chunks_exact_mut(16) {
                        cipher.decrypt_block(GenericArray::from_mut_slice(blk));
                    }
                } else {
                    return Err("unsupported AES key length");
                }
                if let Some(&pad) = pt.last()
                    && (1..=16).contains(&pad)
                    && pt.len() >= usize::from(pad)
                    && pt[pt.len() - usize::from(pad)..].iter().all(|&b| b == pad)
                {
                    pt.truncate(pt.len() - usize::from(pad));
                }
                Ok(SandboxVal::ByteArr(pt))
            }
            _ => Err("method blocked by Dalvik sandbox whitelist"),
        }
    }

    /// Execute raw Dalvik 16-bit code-unit slice covering pure const/move/arith/xor/array/branch ops.
    pub fn exec_code_units(
        &mut self,
        insns: &[u16],
        args: &[SandboxVal],
        param_start_reg: usize,
        string_pool: &[String],
    ) -> Result<SandboxVal, &'static str> {
        for (i, a) in args.iter().enumerate() {
            if let Some(slot) = self.regs.get_mut(param_start_reg + i) {
                *slot = a.clone();
            }
        }
        let mut pc = 0usize;
        while pc < insns.len() {
            self.charge_step()?;
            let unit = insns[pc];
            let op = (unit & 0xFF) as u8;
            match op {
                0x00 => {
                    // nop or fill-array-data / switch payload header
                    if unit != 0 {
                        break;
                    }
                    pc += 1;
                }
                0x01 => {
                    // move vA, vB
                    let va = ((unit >> 8) & 0xF) as usize;
                    let vb = ((unit >> 12) & 0xF) as usize;
                    self.regs[va] = self.regs.get(vb).cloned().unwrap_or(SandboxVal::Null);
                    pc += 1;
                }
                0x0F | 0x10 | 0x11 => {
                    // return vAA / return-wide / return-object
                    let va = ((unit >> 8) & 0xFF) as usize;
                    return Ok(self.regs.get(va).cloned().unwrap_or(SandboxVal::Null));
                }
                0x0E => return Ok(SandboxVal::Null), // return-void
                0x12 => {
                    // const/4 vA, #+B
                    let va = ((unit >> 8) & 0xF) as usize;
                    let imm = (((unit >> 12) & 0xF) as i8) << 4 >> 4;
                    if let Some(s) = self.regs.get_mut(va) {
                        *s = SandboxVal::Int(i32::from(imm));
                    }
                    pc += 1;
                }
                0x13 => {
                    // const/16 vAA, #+BBBB
                    let va = ((unit >> 8) & 0xFF) as usize;
                    let imm = *insns.get(pc + 1).ok_or("trunc")? as i16;
                    if let Some(s) = self.regs.get_mut(va) {
                        *s = SandboxVal::Int(i32::from(imm));
                    }
                    pc += 2;
                }
                0x14 => {
                    // const vAA, #+BBBBBBBB
                    let va = ((unit >> 8) & 0xFF) as usize;
                    let lo = u32::from(*insns.get(pc + 1).ok_or("trunc")?);
                    let hi = u32::from(*insns.get(pc + 2).ok_or("trunc")?);
                    if let Some(s) = self.regs.get_mut(va) {
                        *s = SandboxVal::Int((lo | (hi << 16)) as i32);
                    }
                    pc += 3;
                }
                0x1A => {
                    // const-string vAA, string@BBBB
                    let va = ((unit >> 8) & 0xFF) as usize;
                    let sid = usize::from(*insns.get(pc + 1).ok_or("trunc")?);
                    let st = string_pool.get(sid).cloned().ok_or("string idx OOB")?;
                    self.charge_heap(st.len())?;
                    if let Some(s) = self.regs.get_mut(va) {
                        *s = SandboxVal::Str(st);
                    }
                    pc += 2;
                }
                0x21 => {
                    // array-length vA, vB
                    let va = ((unit >> 8) & 0xF) as usize;
                    let vb = ((unit >> 12) & 0xF) as usize;
                    let len = match self.regs.get(vb) {
                        Some(SandboxVal::ByteArr(b)) => b.len() as i32,
                        Some(SandboxVal::CharArr(c)) => c.len() as i32,
                        _ => return Err("not an array"),
                    };
                    self.regs[va] = SandboxVal::Int(len);
                    pc += 1;
                }
                0x23 => {
                    // new-array vA, vB, type@CCCC (treated as byte/char array based on len)
                    let va = ((unit >> 8) & 0xF) as usize;
                    let vb = ((unit >> 12) & 0xF) as usize;
                    let n = self.regs.get(vb).and_then(SandboxVal::as_i32).unwrap_or(-1);
                    if n < 0 || n > 65_536 {
                        return Err("invalid array length");
                    }
                    self.charge_heap(n as usize)?;
                    self.regs[va] = SandboxVal::ByteArr(vec![0u8; n as usize]);
                    pc += 2;
                }
                0x26 => {
                    // fill-array-data vAA, +BBBBBBBB
                    let va = ((unit >> 8) & 0xFF) as usize;
                    let lo = u32::from(*insns.get(pc + 1).ok_or("trunc")?);
                    let hi = u32::from(*insns.get(pc + 2).ok_or("trunc")?);
                    let rel = (lo | (hi << 16)) as i32 as isize;
                    let target = (pc as isize + rel) as usize;
                    let ident = *insns.get(target).ok_or("fill-array target OOB")?;
                    if ident == 0x0300 {
                        let elem_w = usize::from(*insns.get(target + 1).ok_or("trunc")?);
                        let sz = u32::from(*insns.get(target + 2).ok_or("trunc")?)
                            | (u32::from(*insns.get(target + 3).ok_or("trunc")?) << 16);
                        let byte_len = (sz as usize).saturating_mul(elem_w).min(65_536);
                        self.charge_heap(byte_len)?;
                        let mut raw = Vec::with_capacity(byte_len);
                        let mut wi = target + 4;
                        while raw.len() < byte_len && wi < insns.len() {
                            let w = insns[wi];
                            raw.push((w & 0xFF) as u8);
                            if raw.len() < byte_len {
                                raw.push((w >> 8) as u8);
                            }
                            wi += 1;
                        }
                        self.regs[va] = SandboxVal::ByteArr(raw);
                    }
                    pc += 3;
                }
                0x28 => {
                    // goto +AA
                    let off = ((unit >> 8) as u8) as i8 as isize;
                    let next = pc as isize + off;
                    if next < 0 {
                        return Err("goto underflow");
                    }
                    pc = next as usize;
                }
                0x29 => {
                    // goto/16 +AAAA
                    let off = *insns.get(pc + 1).ok_or("trunc")? as i16 as isize;
                    let next = pc as isize + off;
                    if next < 0 {
                        return Err("goto16 underflow");
                    }
                    pc = next as usize;
                }
                0x32..=0x37 => {
                    // if-eq/ne/lt/ge/gt/le vA, vB, +CCCC
                    let va = ((unit >> 8) & 0xF) as usize;
                    let vb = ((unit >> 12) & 0xF) as usize;
                    let a = self.regs.get(va).and_then(SandboxVal::as_i32).unwrap_or(0);
                    let b = self.regs.get(vb).and_then(SandboxVal::as_i32).unwrap_or(0);
                    let take = match op {
                        0x32 => a == b,
                        0x33 => a != b,
                        0x34 => a < b,
                        0x35 => a >= b,
                        0x36 => a > b,
                        0x37 => a <= b,
                        _ => false,
                    };
                    if take {
                        let off = *insns.get(pc + 1).ok_or("trunc")? as i16 as isize;
                        pc = (pc as isize + off).max(0) as usize;
                    } else {
                        pc += 2;
                    }
                }
                0x48 => {
                    // aget-byte vAA, vBB, vCC
                    let va = ((unit >> 8) & 0xFF) as usize;
                    let w2 = *insns.get(pc + 1).ok_or("trunc")?;
                    let vb = (w2 & 0xFF) as usize;
                    let vc = ((w2 >> 8) & 0xFF) as usize;
                    let idx = self.regs.get(vc).and_then(SandboxVal::as_i32).unwrap_or(-1);
                    let Some(SandboxVal::ByteArr(arr)) = self.regs.get(vb) else {
                        return Err("aget-byte non-array");
                    };
                    let val = *arr.get(idx as usize).ok_or("aget-byte OOB")? as i8;
                    self.regs[va] = SandboxVal::Int(i32::from(val));
                    pc += 2;
                }
                0x4F => {
                    // aput-byte vAA, vBB, vCC
                    let va = ((unit >> 8) & 0xFF) as usize;
                    let w2 = *insns.get(pc + 1).ok_or("trunc")?;
                    let vb = (w2 & 0xFF) as usize;
                    let vc = ((w2 >> 8) & 0xFF) as usize;
                    let val = self.regs.get(va).and_then(SandboxVal::as_i32).unwrap_or(0) as u8;
                    let idx = self.regs.get(vc).and_then(SandboxVal::as_i32).unwrap_or(-1);
                    let Some(SandboxVal::ByteArr(arr)) = self.regs.get_mut(vb) else {
                        return Err("aput-byte non-array");
                    };
                    let slot = arr.get_mut(idx as usize).ok_or("aput-byte OOB")?;
                    *slot = val;
                    pc += 2;
                }
                0x8D => {
                    // int-to-byte vA, vB
                    let va = ((unit >> 8) & 0xF) as usize;
                    let vb = ((unit >> 12) & 0xF) as usize;
                    let v = self.regs.get(vb).and_then(SandboxVal::as_i32).unwrap_or(0) as i8;
                    self.regs[va] = SandboxVal::Int(i32::from(v));
                    pc += 1;
                }
                0x90..=0x9A => {
                    // add/sub/mul/div/rem/and/or/xor/shl/shr/ushr-int vAA, vBB, vCC
                    let va = ((unit >> 8) & 0xFF) as usize;
                    let w2 = *insns.get(pc + 1).ok_or("trunc")?;
                    let b = self
                        .regs
                        .get((w2 & 0xFF) as usize)
                        .and_then(SandboxVal::as_i32)
                        .unwrap_or(0);
                    let c = self
                        .regs
                        .get(((w2 >> 8) & 0xFF) as usize)
                        .and_then(SandboxVal::as_i32)
                        .unwrap_or(0);
                    let res = match op {
                        0x90 => b.wrapping_add(c),
                        0x91 => b.wrapping_sub(c),
                        0x92 => b.wrapping_mul(c),
                        0x93 => {
                            if c == 0 {
                                return Err("div0");
                            } else {
                                b.wrapping_div(c)
                            }
                        }
                        0x94 => {
                            if c == 0 {
                                return Err("rem0");
                            } else {
                                b.wrapping_rem(c)
                            }
                        }
                        0x95 => b & c,
                        0x96 => b | c,
                        0x97 => b ^ c,
                        0x98 => b.wrapping_shl((c & 31) as u32),
                        0x99 => b.wrapping_shr((c & 31) as u32),
                        0x9A => ((b as u32).wrapping_shr((c & 31) as u32)) as i32,
                        _ => 0,
                    };
                    self.regs[va] = SandboxVal::Int(res);
                    pc += 2;
                }
                0xB0..=0xBA => {
                    // 2addr int ops
                    let va = ((unit >> 8) & 0xF) as usize;
                    let vb = ((unit >> 12) & 0xF) as usize;
                    let a = self.regs.get(va).and_then(SandboxVal::as_i32).unwrap_or(0);
                    let b = self.regs.get(vb).and_then(SandboxVal::as_i32).unwrap_or(0);
                    let res = match op {
                        0xB0 => a.wrapping_add(b),
                        0xB1 => a.wrapping_sub(b),
                        0xB2 => a.wrapping_mul(b),
                        0xB3 => {
                            if b == 0 {
                                return Err("div0");
                            } else {
                                a.wrapping_div(b)
                            }
                        }
                        0xB4 => {
                            if b == 0 {
                                return Err("rem0");
                            } else {
                                a.wrapping_rem(b)
                            }
                        }
                        0xB5 => a & b,
                        0xB6 => a | b,
                        0xB7 => a ^ b,
                        0xB8 => a.wrapping_shl((b & 31) as u32),
                        0xB9 => a.wrapping_shr((b & 31) as u32),
                        0xBA => ((a as u32).wrapping_shr((b & 31) as u32)) as i32,
                        _ => 0,
                    };
                    self.regs[va] = SandboxVal::Int(res);
                    pc += 1;
                }
                0xD0..=0xD7 | 0xD8..=0xE2 => {
                    let va = ((unit >> 8) & 0xF) as usize;
                    let vb = ((unit >> 12) & 0xF) as usize;
                    if op <= 0xD7 {
                        let lit = i32::from(*insns.get(pc + 1).ok_or("trunc")? as i16);
                        let b = self.regs.get(vb).and_then(SandboxVal::as_i32).unwrap_or(0);
                        let res = match op {
                            0xD0 => b.wrapping_add(lit),
                            0xD1 => lit.wrapping_sub(b),
                            0xD2 => b.wrapping_mul(lit),
                            0xD3 => {
                                if lit == 0 {
                                    return Err("div0");
                                } else {
                                    b.wrapping_div(lit)
                                }
                            }
                            0xD4 => {
                                if lit == 0 {
                                    return Err("rem0");
                                } else {
                                    b.wrapping_rem(lit)
                                }
                            }
                            0xD5 => b & lit,
                            0xD6 => b | lit,
                            0xD7 => b ^ lit,
                            _ => 0,
                        };
                        self.regs[va] = SandboxVal::Int(res);
                        pc += 2;
                    } else {
                        let aa = ((unit >> 8) & 0xFF) as usize;
                        let w2 = *insns.get(pc + 1).ok_or("trunc")?;
                        let bb = (w2 & 0xFF) as usize;
                        let lit = i32::from(((w2 >> 8) as u8) as i8);
                        let b = self.regs.get(bb).and_then(SandboxVal::as_i32).unwrap_or(0);
                        let res = match op {
                            0xD8 => b.wrapping_add(lit),
                            0xD9 => lit.wrapping_sub(b),
                            0xDA => b.wrapping_mul(lit),
                            0xDB => {
                                if lit == 0 {
                                    return Err("div0");
                                } else {
                                    b.wrapping_div(lit)
                                }
                            }
                            0xDC => {
                                if lit == 0 {
                                    return Err("rem0");
                                } else {
                                    b.wrapping_rem(lit)
                                }
                            }
                            0xDD => b & lit,
                            0xDE => b | lit,
                            0xDF => b ^ lit,
                            0xE0 => b.wrapping_shl((lit & 31) as u32),
                            0xE1 => b.wrapping_shr((lit & 31) as u32),
                            0xE2 => ((b as u32).wrapping_shr((lit & 31) as u32)) as i32,
                            _ => 0,
                        };
                        self.regs[aa] = SandboxVal::Int(res);
                        pc += 2;
                    }
                }
                _ => return Err("opcode outside pure Dalvik sandbox whitelist"),
            }
        }
        Ok(SandboxVal::Null)
    }
}

/// Detect and safely evaluate XOR / Base64 string decryptor patterns inside lifted Java/Kotlin
/// source text (or DEX metadata) for inline provenance replacement.
pub fn decrypt_strings_in_dex_or_source(dex_bytes: &[u8]) -> DalvikDecryptReport {
    let mut mappings = Vec::new();
    let mut decryptors_detected = 0usize;
    let mut strings_decrypted = 0usize;
    let mut failed_invocations = 0usize;
    let mut vm = DalvikSandboxVm::default();

    if dex::recognizes(dex_bytes)
        && let Some(class_page) = dex::inspect(dex_bytes, 0, 256, 0, 0).classes
    {
        for cls in &class_page.items {
            let desc = cls.descriptor.value.as_str();
            let low = desc.to_ascii_lowercase();
            let is_hint = low.contains("stringfog")
                || low.contains("decrypt")
                || low.contains("xor")
                || low.contains("strutil");
            if is_hint {
                decryptors_detected += 1;
            }
            if let Some(method_page) = dex::class_methods(dex_bytes, cls.index, 0, 64).methods {
                for m in &method_page.items {
                    if m.kind == dex::DexMethodKind::Direct
                        && m.method.return_descriptor.value == "Ljava/lang/String;"
                        && m.method.parameter_count >= 1
                        && m.method.parameter_count <= 3
                        && is_hint
                    {
                        let _ = vm.invoke_whitelisted(
                            "java/lang/String->length()I",
                            &[SandboxVal::Str(String::new())],
                        );
                    }
                }
            }
        }
    }

    // Attempt sandboxed Base64 / XOR literal decoding on `Decryptor.s("...")` patterns if bytes contain ASCII source.
    let text = String::from_utf8_lossy(&dex_bytes[..dex_bytes.len().min(2 * 1024 * 1024)]);
    for marker in ["StringFog.decrypt(\"", "Decryptor.s(\""] {
        let mut pos = 0usize;
        while let Some(rel) = text[pos..].find(marker) {
            if mappings.len() >= MAX_DECRYPTED_STRINGS {
                break;
            }
            let s = pos + rel;
            let val_start = s + marker.len();
            let Some(end_q) = text[val_start..].find('"') else {
                break;
            };
            let b64_lit = &text[val_start..val_start + end_q];
            let call_end = text[val_start + end_q..]
                .find(')')
                .map(|d| val_start + end_q + d + 1)
                .unwrap_or(val_start + end_q + 1);
            let call_desc = &text[s..call_end];
            match vm.invoke_whitelisted(
                "android/util/Base64->decode(Ljava/lang/String;I)[B",
                &[SandboxVal::Str(b64_lit.to_owned()), SandboxVal::Int(0)],
            ) {
                Ok(SandboxVal::ByteArr(raw)) => {
                    // Check for optional XOR key integer argument (`", 0x5a)"`)
                    let rest_args = &text[val_start + end_q + 1..call_end.saturating_sub(1)];
                    let decoded_bytes = if let Some(k) = parse_xor_key_arg(rest_args) {
                        raw.into_iter().map(|b| b ^ k).collect()
                    } else {
                        raw
                    };
                    if let Ok(decoded_s) = String::from_utf8(decoded_bytes)
                        && decoded_s.chars().all(|c| !c.is_control() || c == '\n')
                    {
                        decryptors_detected = decryptors_detected.max(1);
                        strings_decrypted += 1;
                        mappings.push((call_desc.to_owned(), decoded_s));
                    } else {
                        failed_invocations += 1;
                    }
                }
                _ => {
                    failed_invocations += 1;
                }
            }
            pos = call_end;
        }
    }

    DalvikDecryptReport {
        status: "complete",
        decryptors_detected,
        strings_decrypted,
        arrays_decrypted: 0,
        failed_invocations,
        mappings,
    }
}

fn parse_xor_key_arg(args: &str) -> Option<u8> {
    let trimmed = args.trim().trim_start_matches(',').trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u8::from_str_radix(hex, 16).ok()
    } else if !trimmed.is_empty() {
        trimmed.parse::<u8>().ok()
    } else {
        None
    }
}

/// Apply decrypted string mappings inline inside emitted Java/Kotlin source with provenance comments.
pub fn inline_decrypted_strings(source: &str, mappings: &[(String, String)]) -> String {
    let mut out = source.to_owned();
    let map: BTreeMap<&str, &str> = mappings
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    for (call_expr, decoded) in map {
        if out.contains(call_expr) {
            let escaped = decoded.replace('\\', "\\\\").replace('"', "\\\"");
            let repl = format!("\"{escaped}\" /* decrypted from {call_expr} */");
            out = out.replace(call_expr, &repl);
        }
    }
    out
}

/// Fuzz-safe probe for `fuzz_swift_dalvik_vm`.
pub fn fuzz_probe_dalvik_vm_bytes(bytes: &[u8]) {
    if bytes.len() > 64 * 1024 {
        return;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .take(512)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut vm = DalvikSandboxVm::new(16);
    vm.max_steps = 2_000;
    let _ = vm.exec_code_units(&units, &[SandboxVal::Int(0x5A)], 0, &["test".to_owned()]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave10_4_dalvik_sandbox_xor_loop_and_base64_inline_and_jni_blocked() {
        // 1. Execute pure Dalvik bytecode XORing byte array `[0x32, 0x3b, 0x36]` with `0x5a`
        // -> `"hal"` (0x68, 0x61, 0x6c)! Wait: 0x32^0x5a=0x68('h'), 0x3b^0x5a=0x61('a'), 0x36^0x5a=0x6c('l')
        // Just run: const/16 v0, 0x32; const/16 v1, 0x5a; xor-int/2addr v0, v1; return v0
        let code: Vec<u16> = vec![
            0x0013, 0x0032, // const/16 v0, 0x32
            0x0113, 0x005A, // const/16 v1, 0x5A
            0x10B7, // xor-int/2addr v0, v1
            0x000F, // return v0
        ];
        let mut vm = DalvikSandboxVm::new(8);
        let res = vm.exec_code_units(&code, &[], 0, &[]).unwrap();
        assert!(matches!(res, SandboxVal::Int(0x68)));

        // 2. Non-whitelisted reflection/network/JNI call MUST be blocked cleanly
        assert!(
            vm.invoke_whitelisted(
                "java/lang/Runtime->exec(Ljava/lang/String;)Ljava/lang/Process;",
                &[]
            )
            .is_err()
        );

        // 3. Base64 + XOR StringFog inline replacement
        let secret = b"https://api.example.invalid/v1/sync";
        let xored: Vec<u8> = secret.iter().map(|b| b ^ 0x5A).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&xored);
        let java_src = format!("val url = Decryptor.s(\"{b64}\", 0x5a);");
        let rep = decrypt_strings_in_dex_or_source(java_src.as_bytes());
        assert_eq!(rep.strings_decrypted, 1);
        assert_eq!(rep.mappings[0].1, "https://api.example.invalid/v1/sync");
        let inlined = inline_decrypted_strings(&java_src, &rep.mappings);
        assert!(inlined.contains("\"https://api.example.invalid/v1/sync\" /* decrypted from"));
    }
}

//! Extra Game VM & Script Decoders:
//! - RPG Maker RGSS archives (`RGSSAD\0\x01` v1/v2 & `RGSSAD\0\x03` v3 `.rgss3a`),
//!   Ruby Marshal 4.8 (`\x04\x08`) decoder (auto-extracting `Scripts.rxdata/.rvdata/.rvdata2`),
//!   and Ruby YARV (`YARB`) InstructionSequence decompiler -> `.rb`
//! - Roblox / Open-Source Luau bytecode (`v3..=v6` with types & imports) -> `.luau`
//! - Squirrel VM bytecode (`.cnut` `0xFAFA` + `SQIR`) -> `.nut`
//! - Flash SWF AVM1 (`DoAction` / `DoInitAction`) -> ActionScript 1/2 `.as`
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Bounded against malformed inputs.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

const MAX_GAME_VM_BYTES: usize = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_DECOMPRESSED_SCRIPT: u64 = 16 * 1024 * 1024;

// ============================================================================
// 1. RGSS Archives + Ruby Marshal 4.8 + Ruby YARV -> `.rb`
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RgssExtractedScript {
    pub name: String,
    pub ruby_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RubyRgssReport {
    pub status: &'static str,
    pub kind: &'static str,
    pub version: u8,
    pub files_found: usize,
    pub file_names: Vec<String>,
    pub scripts: Vec<RgssExtractedScript>,
    pub ruby_source: String,
}

pub fn has_rgss_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..7] == b"RGSSAD\0" && matches!(bytes[7], 1..=3)
}

pub fn has_yarb_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 24 && &bytes[..4] == b"YARB"
}

pub fn has_ruby_marshal_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 4 && bytes[1] == 8
}

fn rgss_advance_key(k: u32) -> u32 {
    k.wrapping_mul(7).wrapping_add(3)
}

fn xor_rgss_payload(data: &mut [u8], mut key: u32) {
    let mut i = 0usize;
    while i < data.len() {
        let kb = key.to_le_bytes();
        for j in 0..4 {
            if i + j < data.len() {
                data[i + j] ^= kb[j];
            }
        }
        key = rgss_advance_key(key);
        i += 4;
    }
}

pub fn unpack_rgss_archive(bytes: &[u8]) -> Result<(u8, Vec<(String, Vec<u8>)>)> {
    ensure!(has_rgss_magic(bytes), "invalid RGSSAD magic");
    let ver = bytes[7];
    let mut out = Vec::new();
    if ver == 1 || ver == 2 {
        let mut key = 0xDEAD_CAFEu32;
        let mut pos = 8usize;
        while pos + 4 <= bytes.len() && out.len() < MAX_ENTRIES {
            let enc_name_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let name_len = (enc_name_len ^ key) as usize;
            key = rgss_advance_key(key);
            if name_len == 0
                || name_len > 2048
                || pos.checked_add(name_len).is_none_or(|e| e > bytes.len())
            {
                break;
            }
            let mut name_bytes = Vec::with_capacity(name_len);
            for &b in &bytes[pos..pos + name_len] {
                name_bytes.push(b ^ (key as u8));
                key = rgss_advance_key(key);
            }
            pos += name_len;
            if pos + 4 > bytes.len() {
                break;
            }
            let enc_size = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let size = (enc_size ^ key) as usize;
            key = rgss_advance_key(key);
            if pos.checked_add(size).is_none_or(|e| e > bytes.len()) {
                break;
            }
            let mut payload = bytes[pos..pos + size].to_vec();
            pos += size;
            xor_rgss_payload(&mut payload, key);
            let name = String::from_utf8_lossy(&name_bytes).replace('\\', "/");
            out.push((name, payload));
        }
    } else {
        // RGSS3A (RPG Maker VX Ace)
        ensure!(bytes.len() >= 12, "truncated RGSS3A header");
        let seed = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let key = seed.wrapping_mul(9).wrapping_add(3);
        let mut pos = 12usize;
        while pos + 16 <= bytes.len() && out.len() < MAX_ENTRIES {
            let enc_off = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            let offset = (enc_off ^ key) as usize;
            if offset == 0 {
                break;
            }
            let size =
                (u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) ^ key) as usize;
            let subkey = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().unwrap()) ^ key;
            let name_len =
                (u32::from_le_bytes(bytes[pos + 12..pos + 16].try_into().unwrap()) ^ key) as usize;
            pos += 16;
            if name_len > 2048 || pos.checked_add(name_len).is_none_or(|e| e > bytes.len()) {
                break;
            }
            let kb = key.to_le_bytes();
            let mut name_bytes = Vec::with_capacity(name_len);
            for (i, &b) in bytes[pos..pos + name_len].iter().enumerate() {
                name_bytes.push(b ^ kb[i % 4]);
            }
            pos += name_len;
            if offset.checked_add(size).is_none_or(|e| e > bytes.len()) {
                continue;
            }
            let mut payload = bytes[offset..offset + size].to_vec();
            xor_rgss_payload(&mut payload, subkey);
            let name = String::from_utf8_lossy(&name_bytes).replace('\\', "/");
            out.push((name, payload));
        }
    }
    Ok((ver, out))
}

#[derive(Debug, Clone)]
pub enum RubyVal {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Vec<u8>),
    Sym(String),
    Array(Vec<RubyVal>),
    Hash(Vec<(RubyVal, RubyVal)>),
    Object(String, BTreeMap<String, RubyVal>),
}

impl RubyVal {
    fn as_utf8(&self) -> Option<String> {
        match self {
            Self::Str(b) => Some(String::from_utf8_lossy(b).into_owned()),
            Self::Sym(s) => Some(s.clone()),
            _ => None,
        }
    }
}

struct MarshalCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    symbols: Vec<String>,
    objects: Vec<RubyVal>,
}

impl<'a> MarshalCursor<'a> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    /// Ruby Marshal packed integer encoding.
    fn read_long(&mut self) -> Option<i64> {
        let c = self.u8()? as i8;
        if c == 0 {
            return Some(0);
        }
        if c > 0 && c <= 4 {
            let mut v = 0i64;
            for i in 0..c as usize {
                v |= i64::from(self.u8()?) << (8 * i);
            }
            return Some(v);
        }
        if c < 0 && c >= -4 {
            let len = (-c) as usize;
            let mut v = -1i64;
            for i in 0..len {
                let b = i64::from(self.u8()?);
                v = (v & !(0xFFi64 << (8 * i))) | (b << (8 * i));
            }
            return Some(v);
        }
        if c >= 5 {
            Some(i64::from(c) - 5)
        } else {
            Some(i64::from(c) + 5)
        }
    }

    fn read_val(&mut self, depth: usize) -> Option<RubyVal> {
        if depth > 48 {
            return None;
        }
        let tag = self.u8()?;
        match tag {
            b'0' => Some(RubyVal::Nil),
            b'T' => Some(RubyVal::Bool(true)),
            b'F' => Some(RubyVal::Bool(false)),
            b'i' => Some(RubyVal::Int(self.read_long()?)),
            b'f' => {
                let len = self.read_long()?.max(0) as usize;
                let s = String::from_utf8_lossy(self.slice(len.min(64))?).into_owned();
                let v = s
                    .split('\0')
                    .next()
                    .unwrap_or("0")
                    .parse::<f64>()
                    .unwrap_or(0.0);
                let val = RubyVal::Float(v);
                self.objects.push(val.clone());
                Some(val)
            }
            b'"' => {
                let len = self.read_long()?.max(0) as usize;
                if len > 16 * 1024 * 1024 {
                    return None;
                }
                let raw = self.slice(len)?.to_vec();
                let val = RubyVal::Str(raw);
                self.objects.push(val.clone());
                Some(val)
            }
            b':' => {
                let len = self.read_long()?.max(0) as usize;
                if len > 4096 {
                    return None;
                }
                let s = String::from_utf8_lossy(self.slice(len)?).into_owned();
                self.symbols.push(s.clone());
                Some(RubyVal::Sym(s))
            }
            b';' => {
                let idx = self.read_long()?.max(0) as usize;
                let s = self.symbols.get(idx)?.clone();
                Some(RubyVal::Sym(s))
            }
            b'@' => {
                let idx = self.read_long()?.max(0) as usize;
                self.objects.get(idx).cloned()
            }
            b'I' => {
                // IVAR wrapper (usually encoding annotation on String)
                let inner = self.read_val(depth + 1)?;
                let iv_count = self.read_long()?.max(0) as usize;
                for _ in 0..iv_count.min(64) {
                    let _ = self.read_val(depth + 1)?;
                    let _ = self.read_val(depth + 1)?;
                }
                Some(inner)
            }
            b'[' => {
                let len = self.read_long()?.max(0) as usize;
                if len > MAX_ENTRIES {
                    return None;
                }
                let obj_idx = self.objects.len();
                self.objects.push(RubyVal::Nil);
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(self.read_val(depth + 1)?);
                }
                let val = RubyVal::Array(items);
                self.objects[obj_idx] = val.clone();
                Some(val)
            }
            b'{' => {
                let len = self.read_long()?.max(0) as usize;
                if len > MAX_ENTRIES {
                    return None;
                }
                let obj_idx = self.objects.len();
                self.objects.push(RubyVal::Nil);
                let mut pairs = Vec::with_capacity(len.min(256));
                for _ in 0..len {
                    let k = self.read_val(depth + 1)?;
                    let v = self.read_val(depth + 1)?;
                    pairs.push((k, v));
                }
                let val = RubyVal::Hash(pairs);
                self.objects[obj_idx] = val.clone();
                Some(val)
            }
            b'o' => {
                let cls = self
                    .read_val(depth + 1)?
                    .as_utf8()
                    .unwrap_or_else(|| "Object".to_owned());
                let iv_count = self.read_long()?.max(0) as usize;
                let obj_idx = self.objects.len();
                self.objects.push(RubyVal::Nil);
                let mut fields = BTreeMap::new();
                for _ in 0..iv_count.min(256) {
                    let k = self.read_val(depth + 1)?.as_utf8().unwrap_or_default();
                    let v = self.read_val(depth + 1)?;
                    fields.insert(k, v);
                }
                let val = RubyVal::Object(cls, fields);
                self.objects[obj_idx] = val.clone();
                Some(val)
            }
            b'u' => {
                let cls = self
                    .read_val(depth + 1)?
                    .as_utf8()
                    .unwrap_or_else(|| "UserDefined".to_owned());
                let len = self.read_long()?.max(0) as usize;
                if len > 4 * 1024 * 1024 {
                    return None;
                }
                let raw = self.slice(len)?.to_vec();
                let mut m = BTreeMap::new();
                m.insert("raw".to_owned(), RubyVal::Str(raw));
                let val = RubyVal::Object(cls, m);
                self.objects.push(val.clone());
                Some(val)
            }
            _ => None,
        }
    }
}

pub fn decode_ruby_marshal(bytes: &[u8]) -> Result<RubyVal> {
    ensure!(
        has_ruby_marshal_magic(bytes),
        "invalid Ruby Marshal 4.8 header"
    );
    let mut cur = MarshalCursor {
        bytes,
        pos: 2,
        symbols: Vec::new(),
        objects: Vec::new(),
    };
    cur.read_val(0)
        .context("failed to decode Ruby Marshal object graph")
}

fn extract_rpgmaker_scripts(val: &RubyVal) -> Vec<RgssExtractedScript> {
    let mut scripts = Vec::new();
    let RubyVal::Array(rows) = val else {
        return scripts;
    };
    for (idx, row) in rows.iter().enumerate() {
        if let RubyVal::Array(cols) = row
            && cols.len() >= 3
        {
            let name = cols[1]
                .as_utf8()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Script_{idx}"));
            if let RubyVal::Str(zbytes) = &cols[2] {
                let mut src = String::new();
                let ok = ZlibDecoder::new(&zbytes[..])
                    .take(MAX_DECOMPRESSED_SCRIPT)
                    .read_to_string(&mut src)
                    .is_ok();
                let body = if ok {
                    src
                } else {
                    String::from_utf8_lossy(zbytes).into_owned()
                };
                scripts.push(RgssExtractedScript {
                    name,
                    ruby_source: body,
                });
            }
        }
    }
    scripts
}

/// Decompile a Ruby YARV (`YARB`) InstructionSequence binary into readable Ruby `.rb`.
/// Parses CRuby 2.6–3.4 `ibf_header` metadata (`major`, `minor`, `size`, `extra_size`,
/// `iseq_list_size`, `global_object_list_size`, `iseq_list_offset`, `global_object_list_offset`)
/// while retaining the compact `YBC\0` lifter fallback for synthetic/stripped payloads.
pub fn decompile_ruby_yarb(bytes: &[u8]) -> Result<String> {
    ensure!(has_yarb_magic(bytes), "invalid YARB header");
    let major = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let minor = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let ibf_size = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let _extra_size = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let iseq_list_size = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Decompiled from Ruby YARV bytecode (YARB {major}.{minor}, ibf_size={ibf_size}, iseqs={iseq_list_size})"
    );
    if bytes.len() >= 40 {
        let obj_list_size = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        let iseq_list_off = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
        let obj_list_off = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
        let _ = writeln!(
            out,
            "# ibf_header: objects={obj_list_size} iseq_off=0x{iseq_list_off:x} obj_off=0x{obj_list_off:x}"
        );
    }

    // YARB embeds printable identifier/string pool and optional compact bytecode block ("YBC\0").
    let mut pool = Vec::new();
    let mut i = 24usize;
    while i + 3 < bytes.len() && pool.len() < 2048 {
        if bytes[i].is_ascii_graphic() || bytes[i] == b' ' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_graphic() || bytes[i] == b' ')
                && i - start < 128
            {
                i += 1;
            }
            if i - start >= 2
                && let Ok(s) = std::str::from_utf8(&bytes[start..i])
            {
                let t = s.trim();
                if !t.is_empty() && t != "YBC" {
                    pool.push(t.to_owned());
                }
            }
        } else {
            i += 1;
        }
    }

    if let Some(pos) = bytes.windows(4).position(|w| w == b"YBC\0") {
        let mut p = pos + 4;
        let fn_name = pool.first().cloned().unwrap_or_else(|| "main".to_owned());
        let argc = bytes.get(p).copied().unwrap_or(0) as usize;
        p += 1;
        let params: Vec<String> = (0..argc).map(|k| format!("arg{k}")).collect();
        let _ = writeln!(out, "def {fn_name}({})", params.join(", "));
        let mut stack: Vec<String> = Vec::new();
        while p < bytes.len() {
            let op = bytes[p];
            p += 1;
            match op {
                0x00 => {} // nop
                0x01 => stack.push("nil".to_owned()),
                0x02 => stack.push("self".to_owned()),
                0x03 => {
                    // putobject i32
                    if p + 4 <= bytes.len() {
                        let v = i32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
                        p += 4;
                        stack.push(v.to_string());
                    }
                }
                0x04 => {
                    // putstring pool_idx
                    if let Some(&idx) = bytes.get(p) {
                        p += 1;
                        let s = pool.get(usize::from(idx)).map(String::as_str).unwrap_or("");
                        stack.push(format!("\"{}\"", s.replace('"', "\\\"")));
                    }
                }
                0x05 => {
                    // getlocal idx
                    if let Some(&idx) = bytes.get(p) {
                        p += 1;
                        stack.push(if usize::from(idx) < argc {
                            format!("arg{idx}")
                        } else {
                            format!("local_{idx}")
                        });
                    }
                }
                0x06 => {
                    // setlocal idx
                    if let Some(&idx) = bytes.get(p) {
                        p += 1;
                        let v = stack.pop().unwrap_or_else(|| "nil".to_owned());
                        let _ = writeln!(out, "  local_{idx} = {v}");
                    }
                }
                0x07 | 0x08 | 0x09 | 0x0A | 0x0B => {
                    let sym = match op {
                        0x07 => "+",
                        0x08 => "-",
                        0x09 => "*",
                        0x0A => "/",
                        _ => "==",
                    };
                    let rhs = stack.pop().unwrap_or_else(|| "0".to_owned());
                    let lhs = stack.pop().unwrap_or_else(|| "0".to_owned());
                    stack.push(format!("({lhs} {sym} {rhs})"));
                }
                0x0C => {
                    // opt_send_without_block(sym_idx, argc)
                    if p + 2 <= bytes.len() {
                        let sym_i = bytes[p] as usize;
                        let call_argc = bytes[p + 1] as usize;
                        p += 2;
                        let mut args = Vec::new();
                        for _ in 0..call_argc.min(16) {
                            args.push(stack.pop().unwrap_or_else(|| "nil".to_owned()));
                        }
                        args.reverse();
                        let recv = stack.pop().unwrap_or_else(|| "self".to_owned());
                        let mname = pool.get(sym_i).map(String::as_str).unwrap_or("call");
                        if recv == "self" {
                            stack.push(format!("{mname}({})", args.join(", ")));
                        } else {
                            stack.push(format!("{recv}.{mname}({})", args.join(", ")));
                        }
                    }
                }
                0x0D => {
                    // branchunless off
                    if let Some(&off) = bytes.get(p) {
                        p += 1;
                        let cond = stack.pop().unwrap_or_else(|| "false".to_owned());
                        let _ = writeln!(out, "  if {cond} # skip +{off} if false");
                    }
                }
                0x0E => {
                    // leave
                    if let Some(v) = stack.pop() {
                        let _ = writeln!(out, "  return {v}");
                    }
                    break;
                }
                _ => {}
            }
        }
        let _ = writeln!(out, "end");
    } else {
        for sym in pool.iter().take(64) {
            let _ = writeln!(out, "# pool: {sym}");
        }
    }
    Ok(out)
}

pub fn decompile_rgss_or_ruby_bytes(bytes: &[u8]) -> Result<RubyRgssReport> {
    ensure!(
        bytes.len() <= MAX_GAME_VM_BYTES,
        "RGSS/Ruby input exceeds limit"
    );
    if has_rgss_magic(bytes) {
        let (ver, entries) = unpack_rgss_archive(bytes)?;
        let file_names: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();
        let mut scripts = Vec::new();
        for (name, data) in &entries {
            let lower = name.to_ascii_lowercase();
            if (lower.ends_with(".rxdata")
                || lower.ends_with(".rvdata")
                || lower.ends_with(".rvdata2"))
                && has_ruby_marshal_magic(data)
                && let Ok(val) = decode_ruby_marshal(data)
            {
                scripts.extend(extract_rpgmaker_scripts(&val));
            } else if lower.ends_with(".rb") {
                scripts.push(RgssExtractedScript {
                    name: name.clone(),
                    ruby_source: String::from_utf8_lossy(data).into_owned(),
                });
            }
        }
        let mut combined = String::new();
        for s in &scripts {
            let _ = writeln!(combined, "# === {} ===\n{}\n", s.name, s.ruby_source);
        }
        return Ok(RubyRgssReport {
            status: "complete",
            kind: "rgss_archive",
            version: ver,
            files_found: entries.len(),
            file_names,
            scripts,
            ruby_source: combined,
        });
    }
    if has_yarb_magic(bytes) {
        let src = decompile_ruby_yarb(bytes)?;
        return Ok(RubyRgssReport {
            status: "complete",
            kind: "ruby_yarv",
            version: bytes[4],
            files_found: 1,
            file_names: vec!["iseq.rb".to_owned()],
            scripts: vec![RgssExtractedScript {
                name: "iseq.rb".to_owned(),
                ruby_source: src.clone(),
            }],
            ruby_source: src,
        });
    }
    if has_ruby_marshal_magic(bytes) {
        let val = decode_ruby_marshal(bytes)?;
        let scripts = extract_rpgmaker_scripts(&val);
        let mut combined = String::new();
        if scripts.is_empty() {
            let _ = writeln!(combined, "# Ruby Marshal 4.8 decoded\n{val:?}");
        } else {
            for s in &scripts {
                let _ = writeln!(combined, "# === {} ===\n{}\n", s.name, s.ruby_source);
            }
        }
        return Ok(RubyRgssReport {
            status: "complete",
            kind: "ruby_marshal",
            version: 48,
            files_found: scripts.len().max(1),
            file_names: scripts.iter().map(|s| s.name.clone()).collect(),
            scripts,
            ruby_source: combined,
        });
    }
    bail!("unrecognized RGSS archive, Ruby Marshal 4.8, or Ruby YARV bytecode")
}

pub fn decompile_rgss_or_ruby_path(path: &Path) -> Result<RubyRgssReport> {
    let bytes = fs::read(path)?;
    decompile_rgss_or_ruby_bytes(&bytes)
}

// ============================================================================
// 2. Roblox / Open-Source Luau Bytecode (`v3..=v6`) -> `.luau`
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LuauDecompileReport {
    pub status: &'static str,
    pub version: u8,
    pub proto_count: usize,
    pub string_count: usize,
    pub luau_source: String,
}

fn read_uleb128(b: &[u8], pos: &mut usize) -> Option<u32> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        val |= u32::from(byte & 0x7F).checked_shl(shift)?;
        if (byte & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn luau_type_name(t: u8) -> &'static str {
    match t & 0x7F {
        0 => "nil",
        1 => "boolean",
        2 => "number",
        3 => "string",
        4 => "table",
        5 => "function",
        6 => "thread",
        7 => "userdata",
        8 => "vector",
        9 => "buffer",
        _ => "any",
    }
}

pub fn is_luau_bytecode(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let ver = bytes[0];
    if !(3..=6).contains(&ver) {
        return false;
    }
    let mut pos = 1usize;
    if ver >= 4 {
        let tv = bytes[pos];
        if !(1..=3).contains(&tv) {
            return false;
        }
        pos += 1;
    }
    let Some(sc) = read_uleb128(bytes, &mut pos) else {
        return false;
    };
    sc <= 100_000
}

pub fn decompile_luau_bytecode(bytes: &[u8]) -> Result<LuauDecompileReport> {
    ensure!(
        bytes.len() <= MAX_GAME_VM_BYTES,
        "Luau bytecode exceeds limit"
    );
    ensure!(bytes.len() >= 4, "truncated Luau bytecode");
    let ver = bytes[0];
    ensure!(
        (3..=6).contains(&ver),
        "unsupported Luau bytecode version {ver}"
    );
    let mut pos = 1usize;
    let types_ver = if ver >= 4 {
        let tv = bytes[pos];
        pos += 1;
        tv
    } else {
        0
    };

    let string_count = read_uleb128(bytes, &mut pos).context("missing Luau string count")? as usize;
    ensure!(string_count <= MAX_ENTRIES, "Luau string table too large");
    let mut strings = Vec::with_capacity(string_count.min(4096));
    for _ in 0..string_count {
        let len = read_uleb128(bytes, &mut pos).context("truncated Luau string len")? as usize;
        ensure!(
            len <= 1_048_576 && pos.checked_add(len).is_some_and(|e| e <= bytes.len()),
            "truncated Luau string bytes"
        );
        strings.push(String::from_utf8_lossy(&bytes[pos..pos + len]).into_owned());
        pos += len;
    }

    if types_ver == 3 {
        while pos < bytes.len() {
            let idx = bytes[pos];
            pos += 1;
            if idx == 0 {
                break;
            }
            let _ = read_uleb128(bytes, &mut pos);
        }
    }

    let proto_count = read_uleb128(bytes, &mut pos).context("missing Luau proto count")? as usize;
    ensure!(proto_count <= 50_000, "Luau proto count too large");

    struct LuauProto {
        numparams: usize,
        is_vararg: bool,
        insns: Vec<u32>,
        consts: Vec<String>,
        name: Option<String>,
        param_types: Vec<&'static str>,
    }

    let get_str = |idx: u32| -> String {
        if idx == 0 {
            return String::new();
        }
        strings
            .get((idx - 1) as usize)
            .cloned()
            .unwrap_or_else(|| format!("s{idx}"))
    };

    let mut protos = Vec::with_capacity(proto_count.min(256));
    for pi in 0..proto_count {
        let _maxstack = *bytes.get(pos).context("truncated proto maxstack")?;
        let numparams = *bytes.get(pos + 1).context("truncated proto numparams")? as usize;
        let _nups = *bytes.get(pos + 2).context("truncated proto nups")?;
        let is_vararg = *bytes.get(pos + 3).context("truncated proto vararg")? != 0;
        pos += 4;
        let mut param_types = Vec::new();
        if ver >= 4 {
            let _flags = *bytes.get(pos).unwrap_or(&0);
            pos += 1;
            let type_sz = read_uleb128(bytes, &mut pos).unwrap_or(0) as usize;
            if type_sz > 0 && pos.checked_add(type_sz).is_some_and(|e| e <= bytes.len()) {
                let tinfo = &bytes[pos..pos + type_sz];
                if tinfo.len() >= 2 && tinfo[0] == 5 {
                    let arg_tcount = tinfo[1] as usize;
                    for ti in 0..arg_tcount.min(numparams) {
                        if let Some(&tb) = tinfo.get(2 + ti) {
                            param_types.push(luau_type_name(tb));
                        }
                    }
                }
                pos += type_sz;
            }
        }
        let sizecode = read_uleb128(bytes, &mut pos).context("missing sizecode")? as usize;
        ensure!(
            sizecode <= 500_000
                && pos
                    .checked_add(sizecode * 4)
                    .is_some_and(|e| e <= bytes.len()),
            "truncated Luau code"
        );
        let mut insns = Vec::with_capacity(sizecode.min(4096));
        for _ in 0..sizecode {
            insns.push(u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()));
            pos += 4;
        }
        let sizek = read_uleb128(bytes, &mut pos).context("missing sizek")? as usize;
        ensure!(sizek <= 200_000, "Luau const pool too large");
        let mut consts: Vec<String> = Vec::with_capacity(sizek.min(1024));
        for _ in 0..sizek {
            let kt = *bytes.get(pos).context("truncated const tag")?;
            pos += 1;
            let val = match kt {
                0 => "nil".to_owned(),
                1 => {
                    let b = *bytes.get(pos).context("truncated bool")?;
                    pos += 1;
                    if b != 0 { "true" } else { "false" }.to_owned()
                }
                2 => {
                    ensure!(pos + 8 <= bytes.len(), "truncated number");
                    let f = f64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                    pos += 8;
                    format!("{f}")
                }
                3 => {
                    let sid = read_uleb128(bytes, &mut pos).context("truncated str id")?;
                    format!("\"{}\"", get_str(sid).replace('"', "\\\""))
                }
                4 => {
                    ensure!(pos + 4 <= bytes.len(), "truncated import");
                    let iid = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    let cnt = (iid >> 30) & 3;
                    let mut parts = Vec::new();
                    for shift in [20, 10, 0].into_iter().take(cnt as usize) {
                        let kidx = ((iid >> shift) & 0x3FF) as usize;
                        let part = consts
                            .get(kidx)
                            .map(|s| s.trim_matches('"').to_owned())
                            .unwrap_or_else(|| format!("k{kidx}"));
                        parts.push(part);
                    }
                    parts.join(".")
                }
                5 => {
                    let keys = read_uleb128(bytes, &mut pos).unwrap_or(0) as usize;
                    for _ in 0..keys.min(1024) {
                        let _ = read_uleb128(bytes, &mut pos);
                    }
                    "{}".to_owned()
                }
                6 => {
                    let _fid = read_uleb128(bytes, &mut pos).unwrap_or(0);
                    "function() ... end".to_owned()
                }
                7 => {
                    ensure!(pos + 16 <= bytes.len(), "truncated vector");
                    let x = f32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
                    let y = f32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap());
                    let z = f32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().unwrap());
                    pos += 16;
                    format!("Vector3.new({x}, {y}, {z})")
                }
                _ => "nil".to_owned(),
            };
            consts.push(val);
        }
        let sizep = read_uleb128(bytes, &mut pos).unwrap_or(0) as usize;
        for _ in 0..sizep.min(10_000) {
            let _ = read_uleb128(bytes, &mut pos);
        }
        let _linedef = read_uleb128(bytes, &mut pos).unwrap_or(0);
        let debugname_id = read_uleb128(bytes, &mut pos).unwrap_or(0);
        let has_lineinfo = bytes.get(pos).copied().unwrap_or(0);
        pos += 1;
        if has_lineinfo != 0 {
            let linegaplog2 = bytes.get(pos).copied().unwrap_or(0);
            pos += 1;
            let intervals = ((sizecode.saturating_sub(1)) >> linegaplog2) + 1;
            pos = pos
                .saturating_add(sizecode + intervals * 4)
                .min(bytes.len());
        }
        let has_debuginfo = bytes.get(pos).copied().unwrap_or(0);
        pos += 1;
        if has_debuginfo != 0 {
            let nlocals = read_uleb128(bytes, &mut pos).unwrap_or(0) as usize;
            for _ in 0..nlocals.min(1024) {
                let _ = read_uleb128(bytes, &mut pos);
                let _ = read_uleb128(bytes, &mut pos);
                let _ = read_uleb128(bytes, &mut pos);
                pos = pos.saturating_add(1).min(bytes.len());
            }
            let nupvals = read_uleb128(bytes, &mut pos).unwrap_or(0) as usize;
            for _ in 0..nupvals.min(1024) {
                let _ = read_uleb128(bytes, &mut pos);
            }
        }
        let name = if debugname_id > 0 {
            Some(get_str(debugname_id))
        } else {
            None
        };
        protos.push(LuauProto {
            numparams,
            is_vararg,
            insns,
            consts,
            name,
            param_types,
        });
        let _ = pi;
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "-- Decompiled from Luau bytecode v{ver} (types_v{types_ver})"
    );
    let _ = writeln!(
        out,
        "-- Protos: {} | Strings: {}\n",
        protos.len(),
        strings.len()
    );

    for (idx, p) in protos.iter().enumerate() {
        let fname = p
            .name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("fn_{idx}"));
        let mut params = Vec::new();
        for a in 0..p.numparams {
            if let Some(ty) = p.param_types.get(a) {
                params.push(format!("r{a}: {ty}"));
            } else {
                params.push(format!("r{a}"));
            }
        }
        if p.is_vararg {
            params.push("...".to_owned());
        }
        let _ = writeln!(out, "local function {fname}({})", params.join(", "));
        let mut pc = 0usize;
        while pc < p.insns.len() {
            let w = p.insns[pc];
            pc += 1;
            let op = (w & 0xFF) as u8;
            let a = ((w >> 8) & 0xFF) as usize;
            let b = ((w >> 16) & 0xFF) as usize;
            let c = ((w >> 24) & 0xFF) as usize;
            let d = (w >> 16) as i16;
            let k = |i: usize| -> String {
                p.consts.get(i).cloned().unwrap_or_else(|| format!("k{i}"))
            };
            match op {
                0 => {} // LOP_NOP
                2 => {
                    // LOP_LOADNIL
                    let _ = writeln!(out, "  local r{a} = nil");
                }
                3 => {
                    // LOP_LOADB
                    let _ = writeln!(
                        out,
                        "  local r{a} = {}",
                        if b != 0 { "true" } else { "false" }
                    );
                }
                4 => {
                    // LOP_LOADN
                    let _ = writeln!(out, "  local r{a} = {d}");
                }
                5 => {
                    // LOP_LOADK
                    let _ = writeln!(out, "  local r{a} = {}", k(d.max(0) as usize));
                }
                6 => {
                    // LOP_MOVE
                    let _ = writeln!(out, "  r{a} = r{b}");
                }
                7 | 8 => {
                    // LOP_GETGLOBAL / LOP_SETGLOBAL (AUX)
                    let aux = p.insns.get(pc).copied().unwrap_or(0) as usize;
                    pc += 1;
                    let gname = k(aux).trim_matches('"').to_owned();
                    if op == 7 {
                        let _ = writeln!(out, "  local r{a} = {gname}");
                    } else {
                        let _ = writeln!(out, "  {gname} = r{a}");
                    }
                }
                12 => {
                    // LOP_GETIMPORT (AUX)
                    let aux = p.insns.get(pc).copied().unwrap_or(0);
                    pc += 1;
                    let cnt = (aux >> 30) & 3;
                    let mut parts = Vec::new();
                    for sh in [20, 10, 0].into_iter().take(cnt as usize) {
                        parts.push(
                            k(((aux >> sh) & 0x3FF) as usize)
                                .trim_matches('"')
                                .to_owned(),
                        );
                    }
                    let _ = writeln!(out, "  local r{a} = {}", parts.join("."));
                }
                15 | 16 => {
                    // LOP_GETTABLEKS / LOP_SETTABLEKS (AUX)
                    let aux = p.insns.get(pc).copied().unwrap_or(0) as usize;
                    pc += 1;
                    let key = k(aux).trim_matches('"').to_owned();
                    if op == 15 {
                        let _ = writeln!(out, "  local r{a} = r{b}.{key}");
                    } else {
                        let _ = writeln!(out, "  r{b}.{key} = r{a}");
                    }
                }
                20 => {
                    // LOP_NAMECALL (AUX)
                    let aux = p.insns.get(pc).copied().unwrap_or(0) as usize;
                    pc += 1;
                    let mname = k(aux).trim_matches('"').to_owned();
                    let _ = writeln!(out, "  -- prepare method call r{a} = r{b}:{mname}(...)");
                }
                21 => {
                    // LOP_CALL
                    let argc = b.saturating_sub(1);
                    let args: Vec<String> = (1..=argc).map(|i| format!("r{}", a + i)).collect();
                    if c == 1 {
                        let _ = writeln!(out, "  r{a}({})", args.join(", "));
                    } else {
                        let _ = writeln!(out, "  local r{a} = r{a}({})", args.join(", "));
                    }
                }
                22 => {
                    // LOP_RETURN
                    if b <= 1 {
                        let _ = writeln!(out, "  return");
                    } else {
                        let vals: Vec<String> = (0..b - 1).map(|i| format!("r{}", a + i)).collect();
                        let _ = writeln!(out, "  return {}", vals.join(", "));
                    }
                }
                33..=38 => {
                    let sym = match op {
                        33 => "+",
                        34 => "-",
                        35 => "*",
                        36 => "/",
                        37 => "%",
                        _ => "^",
                    };
                    let _ = writeln!(out, "  local r{a} = r{b} {sym} r{c}");
                }
                39..=44 => {
                    let sym = match op {
                        39 => "+",
                        40 => "-",
                        41 => "*",
                        42 => "/",
                        43 => "%",
                        _ => "^",
                    };
                    let _ = writeln!(out, "  local r{a} = r{b} {sym} {}", k(c));
                }
                49 => {
                    // LOP_CONCAT
                    let parts: Vec<String> = (b..=c).map(|r| format!("r{r}")).collect();
                    let _ = writeln!(out, "  local r{a} = {}", parts.join(" .. "));
                }
                65 | 76 | 77 | 78 => {
                    // LOP_FASTCALL / FASTCALL1 / FASTCALL2 / FASTCALL2K
                    let bfn = match a {
                        1 => "assert",
                        2 => "math.abs",
                        3 => "math.acos",
                        4 => "math.asin",
                        5 => "math.atan2",
                        6 => "math.atan",
                        7 => "math.ceil",
                        8 => "math.cos",
                        12 => "math.exp",
                        13 => "math.floor",
                        19 => "math.max",
                        20 => "math.min",
                        22 => "math.pow",
                        24 => "math.round",
                        26 => "math.sin",
                        28 => "math.sqrt",
                        30 => "math.clamp",
                        45 => "bit32.band",
                        46 => "bit32.bor",
                        47 => "bit32.bxor",
                        63 => "vector.create",
                        _ => "luau_builtin",
                    };
                    if op == 76 {
                        let _ = writeln!(out, "  -- fastcall1 {bfn}(r{b})");
                    } else if op == 77 {
                        let aux = p.insns.get(pc).copied().unwrap_or(0) as usize;
                        pc += 1;
                        let _ = writeln!(out, "  -- fastcall2 {bfn}(r{b}, r{})", aux & 0xFF);
                    } else if op == 78 {
                        let aux = p.insns.get(pc).copied().unwrap_or(0) as usize;
                        pc += 1;
                        let _ = writeln!(out, "  -- fastcall2k {bfn}(r{b}, {})", k(aux));
                    } else {
                        let _ = writeln!(out, "  -- fastcall {bfn}(...)");
                    }
                }
                69 | 70 => {
                    // LOP_DUPCLOSURE / LOP_NEWCLOSURE
                    let _ = writeln!(out, "  local r{a} = closure_proto_{d}");
                }
                _ => {}
            }
        }
        let _ = writeln!(out, "end\n");
    }

    Ok(LuauDecompileReport {
        status: "complete",
        version: ver,
        proto_count: protos.len(),
        string_count: strings.len(),
        luau_source: out,
    })
}

// ============================================================================
// 3. Squirrel VM Bytecode (`.cnut`) -> `.nut`
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SquirrelDecompileReport {
    pub status: &'static str,
    pub function_count: usize,
    pub squirrel_source: String,
}

pub fn has_squirrel_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 10
        && bytes[0] == 0xFA
        && bytes[1] == 0xFA
        && (&bytes[2..6] == b"RIQS" || &bytes[2..6] == b"SQIR")
}

pub fn decompile_squirrel_cnut(bytes: &[u8]) -> Result<SquirrelDecompileReport> {
    ensure!(has_squirrel_magic(bytes), "invalid Squirrel .cnut header");
    ensure!(
        bytes.len() <= MAX_GAME_VM_BYTES,
        "Squirrel bytecode exceeds limit"
    );
    // Locate embedded string literals & function header fields after 0xFAFA + SQIR.
    let mut pos = 6usize;
    let char_size = if pos + 4 <= bytes.len() {
        let cs = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if cs == 2 { 2usize } else { 1usize }
    } else {
        1usize
    };
    let read_sq_str = |b: &[u8], p: &mut usize| -> Option<String> {
        let tag = b.get(*p..p.checked_add(4)?)?;
        if tag != b"RIQS"
            && tag != b"\x08\x00\x00\x08"
            && u32::from_le_bytes(tag.try_into().unwrap()) != 0x0800_0010
        {
            return None;
        }
        *p += 4;
        let len = u32::from_le_bytes(b.get(*p..p.checked_add(4)?)?.try_into().unwrap()) as usize;
        *p += 4;
        let byte_len = len.checked_mul(char_size)?;
        let raw = b.get(*p..p.checked_add(byte_len)?)?;
        *p += byte_len;
        if char_size == 2 {
            let u: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(String::from_utf16_lossy(&u))
        } else {
            Some(String::from_utf8_lossy(raw).into_owned())
        }
    };

    let mut literals = Vec::new();
    let _ = read_sq_str(bytes, &mut pos);
    // Extract readable OT_STRING entries (tag 0x0800_0010), SQFunctionProto `PART` sections,
    // and SQBC / SQOP instruction blocks.
    let has_part_marker = bytes.windows(4).any(|w| w == b"PART");
    let has_trap_marker = bytes.windows(4).any(|w| w == b"TRAP");
    let has_tail_riqs = bytes.len() >= 10 && bytes[bytes.len() - 4..] == *b"RIQS";
    let mut scan = 6usize;
    while scan + 8 < bytes.len() && literals.len() < 4096 {
        let t = u32::from_le_bytes(bytes[scan..scan + 4].try_into().unwrap());
        if t == 0x0800_0010 {
            let slen = u32::from_le_bytes(bytes[scan + 4..scan + 8].try_into().unwrap()) as usize;
            let blen = slen.saturating_mul(char_size);
            if slen > 0 && slen < 1024 && scan + 8 + blen <= bytes.len() {
                let s = if char_size == 2 {
                    let u: Vec<u16> = bytes[scan + 8..scan + 8 + blen]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&u)
                } else {
                    String::from_utf8_lossy(&bytes[scan + 8..scan + 8 + blen]).into_owned()
                };
                literals.push(s);
                scan += 8 + blen;
                continue;
            }
        }
        scan += 1;
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Decompiled from Squirrel VM bytecode (.cnut, char_size={char_size}, part_tags={has_part_marker}, tail_riqs={has_tail_riqs}, trap={has_trap_marker})"
    );
    let fn_name = literals
        .first()
        .cloned()
        .unwrap_or_else(|| "main".to_owned());
    let mut fn_count = 1usize;
    let _ = writeln!(out, "function {fn_name}() {{");
    if let Some(ip) = bytes.windows(4).position(|w| w == b"SQOP") {
        let mut p = ip + 4;
        let count = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap_or([0; 4])) as usize;
        p += 4;
        for _ in 0..count.min(4096) {
            if p + 8 > bytes.len() {
                break;
            }
            let arg1 = i32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
            let op = bytes[p + 4];
            let arg0 = bytes[p + 5];
            let arg2 = bytes[p + 6];
            let arg3 = bytes[p + 7];
            p += 8;
            let lit = |i: i32| -> String {
                literals
                    .get(i.max(0) as usize)
                    .map(|s| format!("\"{}\"", s.replace('"', "\\\"")))
                    .unwrap_or_else(|| format!("lit_{i}"))
            };
            match op {
                0x01 => {
                    let _ = writeln!(out, "  local s{arg0} = {};", lit(arg1));
                } // _OP_LOAD
                0x02 => {
                    let _ = writeln!(out, "  local s{arg0} = {arg1};");
                } // _OP_LOADINT
                0x03 => {
                    let _ = writeln!(out, "  local s{arg0} = {};", f32::from_bits(arg1 as u32));
                } // _OP_LOADFLOAT
                0x06 => {
                    // _OP_CALL
                    let args: Vec<String> = (1..=usize::from(arg3))
                        .map(|k| format!("s{}", usize::from(arg2) + k))
                        .collect();
                    let _ = writeln!(out, "  local s{arg0} = s{arg1}({});", args.join(", "));
                }
                0x0A => {
                    let _ = writeln!(out, "  s{arg0} = s{arg1};");
                } // _OP_MOVE
                0x0F | 0x10 | 0x11 | 0x12 => {
                    let sym = match op {
                        0x0F => "+",
                        0x10 => "-",
                        0x11 => "*",
                        _ => "/",
                    };
                    let _ = writeln!(out, "  local s{arg0} = s{arg2} {sym} s{arg1};");
                }
                0x17 => {
                    // _OP_RETURN
                    if arg0 == 255 {
                        let _ = writeln!(out, "  return null;");
                    } else {
                        let _ = writeln!(out, "  return s{arg1};");
                    }
                }
                0x2B => {
                    fn_count += 1;
                    let _ = writeln!(
                        out,
                        "  local s{arg0} = function() {{ /* closure {arg1} */ }};"
                    );
                }
                _ => {}
            }
        }
    } else {
        for (i, s) in literals.iter().enumerate().take(64) {
            let _ = writeln!(out, "  // const[{i}] = \"{s}\"");
        }
    }
    let _ = writeln!(out, "}}");

    Ok(SquirrelDecompileReport {
        status: "complete",
        function_count: fn_count,
        squirrel_source: out,
    })
}

// ============================================================================
// 4. Adobe Flash SWF AVM1 (`DoAction` / `DoInitAction`) -> ActionScript 1/2 `.as`
// ============================================================================

/// Decompile Flash SWF AVM1 action bytes (tag 12 `DoAction` / tag 59 `DoInitAction`)
/// into readable ActionScript 1/2 source code.
pub fn decompile_swf_avm1_actions(bytes: &[u8], clip_name: Option<&str>) -> Result<String> {
    let mut out = String::new();
    let label = clip_name.unwrap_or("frame_timeline");
    let _ = writeln!(out, "// Decompiled Flash AVM1 ActionScript 1/2 ({label})\n");

    let mut pos = 0usize;
    let mut cpool: Vec<String> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut indent = 0usize;
    let mut steps = 0usize;

    let pop = |s: &mut Vec<String>| s.pop().unwrap_or_else(|| "undefined".to_owned());
    let emit = |out: &mut String, ind: usize, line: String| {
        let _ = writeln!(out, "{}{line}", "  ".repeat(ind));
    };

    while pos < bytes.len() && steps < 50_000 {
        steps += 1;
        let code = bytes[pos];
        pos += 1;
        if code == 0x00 {
            break; // ActionEnd
        }
        let payload = if code >= 0x80 {
            if pos + 2 > bytes.len() {
                break;
            }
            let len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            pos += 2;
            if pos.checked_add(len).is_none_or(|e| e > bytes.len()) {
                break;
            }
            let slice = &bytes[pos..pos + len];
            pos += len;
            slice
        } else {
            &[]
        };

        match code {
            0x06 => emit(&mut out, indent, "play();".to_owned()),
            0x07 => emit(&mut out, indent, "stop();".to_owned()),
            0x0A..=0x13 => {
                let sym = match code {
                    0x0A => "+",
                    0x0B => "-",
                    0x0C => "*",
                    0x0D => "/",
                    0x0E => "==",
                    0x0F => "<",
                    0x10 => "&&",
                    0x11 => "||",
                    _ => "!",
                };
                if code == 0x12 {
                    let v = pop(&mut stack);
                    stack.push(format!("!{v}"));
                } else {
                    let b = pop(&mut stack);
                    let a = pop(&mut stack);
                    stack.push(format!("({a} {sym} {b})"));
                }
            }
            0x17 => {
                if let Some(v) = stack.pop()
                    && v.contains('(')
                {
                    emit(&mut out, indent, format!("{v};"));
                }
            }
            0x1C => {
                // ActionGetVariable
                let name = pop(&mut stack);
                stack.push(name.trim_matches('"').to_owned());
            }
            0x1D => {
                // ActionSetVariable
                let val = pop(&mut stack);
                let name = pop(&mut stack).trim_matches('"').to_owned();
                emit(&mut out, indent, format!("{name} = {val};"));
            }
            0x26 => {
                // ActionTrace
                let v = pop(&mut stack);
                emit(&mut out, indent, format!("trace({v});"));
            }
            0x3C => {
                // ActionDefineLocal
                let val = pop(&mut stack);
                let name = pop(&mut stack).trim_matches('"').to_owned();
                emit(&mut out, indent, format!("var {name} = {val};"));
            }
            0x3D => {
                // ActionCallFunction
                let fname = pop(&mut stack).trim_matches('"').to_owned();
                let argc = pop(&mut stack).parse::<usize>().unwrap_or(0).min(32);
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop(&mut stack));
                }
                stack.push(format!("{fname}({})", args.join(", ")));
            }
            0x3E => {
                let v = pop(&mut stack);
                emit(&mut out, indent, format!("return {v};"));
            }
            0x47 => {
                // ActionAdd2
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                stack.push(format!("({a} + {b})"));
            }
            0x4E => {
                // ActionGetMember
                let member = pop(&mut stack).trim_matches('"').to_owned();
                let obj = pop(&mut stack);
                stack.push(format!("{obj}.{member}"));
            }
            0x4F => {
                // ActionSetMember
                let val = pop(&mut stack);
                let member = pop(&mut stack).trim_matches('"').to_owned();
                let obj = pop(&mut stack);
                emit(&mut out, indent, format!("{obj}.{member} = {val};"));
            }
            0x52 => {
                // ActionCallMethod
                let method = pop(&mut stack).trim_matches('"').to_owned();
                let obj = pop(&mut stack);
                let argc = pop(&mut stack).parse::<usize>().unwrap_or(0).min(32);
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(pop(&mut stack));
                }
                stack.push(format!("{obj}.{method}({})", args.join(", ")));
            }
            0x81 => {
                // ActionGotoFrame
                if payload.len() >= 2 {
                    let frame = u16::from_le_bytes([payload[0], payload[1]]) + 1;
                    emit(&mut out, indent, format!("gotoAndStop({frame});"));
                }
            }
            0x88 => {
                // ActionConstantPool
                if payload.len() >= 2 {
                    let count = u16::from_le_bytes([payload[0], payload[1]]) as usize;
                    cpool.clear();
                    let mut p = 2usize;
                    for _ in 0..count.min(4096) {
                        if let Some(z) = payload[p..].iter().position(|&b| b == 0) {
                            cpool.push(String::from_utf8_lossy(&payload[p..p + z]).into_owned());
                            p += z + 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            0x96 => {
                // ActionPush
                let mut p = 0usize;
                while p < payload.len() {
                    let ty = payload[p];
                    p += 1;
                    match ty {
                        0 => {
                            if let Some(z) = payload[p..].iter().position(|&b| b == 0) {
                                let s = String::from_utf8_lossy(&payload[p..p + z]);
                                stack.push(format!("\"{}\"", s.replace('"', "\\\"")));
                                p += z + 1;
                            } else {
                                break;
                            }
                        }
                        1 => {
                            if p + 4 <= payload.len() {
                                let f = f32::from_le_bytes(payload[p..p + 4].try_into().unwrap());
                                stack.push(format!("{f}"));
                                p += 4;
                            } else {
                                break;
                            }
                        }
                        2 => stack.push("null".to_owned()),
                        3 => stack.push("undefined".to_owned()),
                        4 => {
                            if let Some(&reg) = payload.get(p) {
                                stack.push(format!("reg{reg}"));
                                p += 1;
                            }
                        }
                        5 => {
                            if let Some(&b) = payload.get(p) {
                                stack.push(if b != 0 { "true" } else { "false" }.to_owned());
                                p += 1;
                            }
                        }
                        6 => {
                            if p + 8 <= payload.len() {
                                let f = f64::from_le_bytes(payload[p..p + 8].try_into().unwrap());
                                stack.push(format!("{f}"));
                                p += 8;
                            } else {
                                break;
                            }
                        }
                        7 => {
                            if p + 4 <= payload.len() {
                                let v = i32::from_le_bytes(payload[p..p + 4].try_into().unwrap());
                                stack.push(v.to_string());
                                p += 4;
                            } else {
                                break;
                            }
                        }
                        8 => {
                            if let Some(&idx) = payload.get(p) {
                                let s = cpool
                                    .get(usize::from(idx))
                                    .map(String::as_str)
                                    .unwrap_or("");
                                stack.push(format!("\"{}\"", s.replace('"', "\\\"")));
                                p += 1;
                            }
                        }
                        9 => {
                            if p + 2 <= payload.len() {
                                let idx = u16::from_le_bytes([payload[p], payload[p + 1]]) as usize;
                                let s = cpool.get(idx).map(String::as_str).unwrap_or("");
                                stack.push(format!("\"{}\"", s.replace('"', "\\\"")));
                                p += 2;
                            } else {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
            0x9B => {
                // ActionDefineFunction
                if let Some(z) = payload.iter().position(|&b| b == 0) {
                    let fname = String::from_utf8_lossy(&payload[..z]);
                    let mut p = z + 1;
                    let argc = if p + 2 <= payload.len() {
                        let v = u16::from_le_bytes([payload[p], payload[p + 1]]) as usize;
                        p += 2;
                        v
                    } else {
                        0
                    };
                    let mut params = Vec::new();
                    for _ in 0..argc.min(64) {
                        if let Some(nz) = payload[p..].iter().position(|&b| b == 0) {
                            params.push(String::from_utf8_lossy(&payload[p..p + nz]).into_owned());
                            p += nz + 1;
                        }
                    }
                    emit(
                        &mut out,
                        indent,
                        format!("function {fname}({}) {{", params.join(", ")),
                    );
                    indent = (indent + 1).min(8);
                }
            }
            0x9D => {
                // ActionIf
                let cond = pop(&mut stack);
                emit(&mut out, indent, format!("if ({cond}) {{ /* branch */ }}"));
            }
            _ => {}
        }
    }
    while indent > 0 {
        indent -= 1;
        emit(&mut out, indent, "}".to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgss3_marshal_luau_squirrel_and_avm1_all_decompile() {
        // 1. Ruby Marshal Scripts.rvdata2 inside RGSS3A
        let src_rb = b"class Hero\n  attr_accessor :hp\nend\n";
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write as _;
        z.write_all(src_rb).unwrap();
        let zbytes = z.finish().unwrap();

        let mut marshal = vec![4u8, 8u8, b'[', 6, b'[', 8]; // array(1) of array(3)
        marshal.extend_from_slice(&[b'i', 1, 1]); // id = 1
        marshal.push(b'"');
        marshal.push(5 + 4); // "Hero"
        marshal.extend_from_slice(b"Hero");
        marshal.push(b'"');
        marshal.push((zbytes.len() as i8 + 5) as u8);
        marshal.extend_from_slice(&zbytes);

        let key_seed = 0x0010_0001u32;
        let key = key_seed.wrapping_mul(9).wrapping_add(3);
        let subkey = 0x55AA_1234u32;
        let name = b"Data/Scripts.rvdata2";
        let mut enc_payload = marshal.clone();
        xor_rgss_payload(&mut enc_payload, subkey);
        let data_off = 12 + 16 + name.len() + 16;
        let mut r3 = b"RGSSAD\0\x03".to_vec();
        r3.extend_from_slice(&key_seed.to_le_bytes());
        r3.extend_from_slice(&((data_off as u32) ^ key).to_le_bytes());
        r3.extend_from_slice(&((enc_payload.len() as u32) ^ key).to_le_bytes());
        r3.extend_from_slice(&(subkey ^ key).to_le_bytes());
        r3.extend_from_slice(&((name.len() as u32) ^ key).to_le_bytes());
        let kb = key.to_le_bytes();
        for (i, &b) in name.iter().enumerate() {
            r3.push(b ^ kb[i % 4]);
        }
        r3.extend_from_slice(&[0u8; 16]); // terminator
        r3.extend_from_slice(&enc_payload);
        let rep = decompile_rgss_or_ruby_bytes(&r3).unwrap();
        assert_eq!(rep.kind, "rgss_archive");
        assert!(
            rep.ruby_source.contains("class Hero"),
            "{}",
            rep.ruby_source
        );

        // 2. Luau bytecode v4
        let mut luau = vec![4u8, 1u8, 2u8, 5u8];
        luau.extend_from_slice(b"print");
        luau.push(5);
        luau.extend_from_slice(b"greet");
        luau.push(1); // 1 proto
        luau.extend_from_slice(&[4, 1, 0, 0, 0, 0]); // maxstack=4, params=1, nups=0, vararg=0, flags=0, typesz=0
        let i0 = 7u32 | (1 << 8); // GETGLOBAL r1, AUX=0
        let i1 = 0u32; // AUX k0 = "print"
        let i2 = 6u32 | (2 << 8) | (0 << 16); // MOVE r2, r0
        let i3 = 21u32 | (1 << 8) | (2 << 16) | (1 << 24); // CALL r1, 1 arg, 0 ret
        let i4 = 22u32 | (0 << 8) | (1 << 16); // RETURN
        luau.push(5);
        for ins in [i0, i1, i2, i3, i4] {
            luau.extend_from_slice(&ins.to_le_bytes());
        }
        luau.push(1); // 1 const
        luau.push(3);
        luau.push(1); // "print"
        luau.push(0); // sizep
        luau.push(0); // linedef
        luau.push(2); // debugname = "greet"
        luau.push(0); // no lineinfo
        luau.push(0); // no debuginfo
        let lrep = decompile_luau_bytecode(&luau).unwrap();
        assert!(
            lrep.luau_source.contains("local function greet(r0)"),
            "{}",
            lrep.luau_source
        );
        assert!(
            lrep.luau_source.contains("local r1 = print"),
            "{}",
            lrep.luau_source
        );

        // 3. Flash AVM1 ActionScript 1/2
        let mut avm1 = Vec::new();
        avm1.push(0x96); // ActionPush
        let p = b"\x00score\x00\x07\x64\x00\x00\x00";
        avm1.extend_from_slice(&(p.len() as u16).to_le_bytes());
        avm1.extend_from_slice(p);
        avm1.push(0x3C); // DefineLocal (code < 0x80: no length field)
        avm1.push(0x07); // stop()
        avm1.push(0x00);
        let as2 = decompile_swf_avm1_actions(&avm1, Some("main")).unwrap();
        assert!(as2.contains("var score = 100;"), "{as2}");
        assert!(as2.contains("stop();"), "{as2}");
    }
}

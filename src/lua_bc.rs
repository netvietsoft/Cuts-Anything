//! Lua (`5.1`-`5.4`) & LuaJIT (`2.0`/`2.1`) bytecode parser, Cocos container
//! unwrapper (zlib/gzip + optional caller-supplied XXTEA), and structured Lua
//! source decompiler.
//!
//! No untrusted container or script bytecode is ever executed. Encrypted Cocos
//! `.jsc`/`.luac` files require an explicit caller-supplied XXTEA key and
//! never attempt key cracking.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::{GzDecoder, ZlibDecoder};
use serde::Serialize;

pub const LUA_MAGIC: &[u8; 4] = b"\x1bLua";
pub const LUAJIT_MAGIC_PREFIX: &[u8; 3] = b"\x1bLJ";
pub const MAX_LUA_BYTES: usize = 64 * 1024 * 1024;
const MAX_PROTOS: usize = 32_768;
const MAX_CONSTANTS: usize = 262_144;
const MAX_INSTRUCTIONS: usize = 1_000_000;

/// Options controlling Cocos container unwrapping before Lua parsing.
#[derive(Debug, Clone, Default)]
pub struct LuaOptions {
    pub xxtea_key: Option<Vec<u8>>,
    pub xxtea_sign: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LuaDialect {
    Lua51,
    Lua52,
    Lua53,
    Lua54,
    LuaJit20,
    LuaJit21,
}

impl LuaDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lua51 => "lua5.1",
            Self::Lua52 => "lua5.2",
            Self::Lua53 => "lua5.3",
            Self::Lua54 => "lua5.4",
            Self::LuaJit20 => "luajit2.0",
            Self::LuaJit21 => "luajit2.1",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LuaProtoSummary {
    pub index: usize,
    pub parent: Option<usize>,
    pub source: Option<String>,
    pub line_defined: u32,
    pub last_line_defined: u32,
    pub num_params: u8,
    pub is_vararg: bool,
    pub max_stack_size: u8,
    pub instruction_count: usize,
    pub constant_count: usize,
    pub upvalue_count: usize,
    pub local_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LuaReport {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialect: Option<LuaDialect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub proto_count: usize,
    pub total_instructions: usize,
    pub protos: Vec<LuaProtoSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LuaInstructionRow {
    pub pc: usize,
    pub raw: u32,
    pub opcode: String,
    pub line: Option<u32>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LuaDecompilation {
    pub dialect: LuaDialect,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub proto_count: usize,
    pub selected_proto: Option<usize>,
    pub source: String,
    pub protos: Vec<LuaProtoSummary>,
    pub instructions: Vec<LuaInstructionRow>,
}

#[derive(Debug, Clone)]
enum LuaConst {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Table,
    ProtoRef(usize),
}

#[derive(Debug, Clone)]
struct LocVar {
    name: String,
    start_pc: u32,
    end_pc: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct UpvalueDesc {
    name: Option<String>,
    in_stack: bool,
    idx: u8,
}

#[derive(Debug, Clone)]
struct DecodedInsn {
    pc: usize,
    raw: u32,
    op: LuaOp,
    a: u8,
    b: i32,
    c: i32,
    bx: u32,
    sbx: i32,
    ax: u32,
    sj: i32,
    k: bool,
    /// Original LuaJIT/Lua mnemonic for fidelity in disassembly.
    mnemonic: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LuaOp {
    Move,
    LoadI,
    LoadF,
    LoadK,
    LoadKx,
    LoadBool,
    LoadFalse,
    LoadFalseSkip,
    LoadTrue,
    LoadNil,
    GetUpval,
    SetUpval,
    GetGlobal,
    SetGlobal,
    GetTabUp,
    SetTabUp,
    GetTable,
    GetI,
    GetField,
    SetTable,
    SetI,
    SetField,
    NewTable,
    SelfOp,
    AddI,
    AddK,
    SubK,
    MulK,
    ModK,
    PowK,
    DivK,
    IDivK,
    BAndK,
    BOrK,
    BXorK,
    ShrI,
    ShlI,
    Add,
    Sub,
    Mul,
    Mod,
    Pow,
    Div,
    IDiv,
    BAnd,
    BOr,
    BXor,
    Shl,
    Shr,
    MmBin,
    MmBinI,
    MmBinK,
    Unm,
    BNot,
    Not,
    Len,
    Concat,
    Close,
    Tbc,
    Jmp,
    Eq,
    Lt,
    Le,
    EqK,
    EqI,
    LtI,
    LeI,
    GtI,
    GeI,
    Test,
    TestSet,
    Call,
    TailCall,
    Return,
    Return0,
    Return1,
    ForLoop,
    ForPrep,
    TForPrep,
    TForCall,
    TForLoop,
    SetList,
    Closure,
    VarArg,
    VarArgPrep,
    ExtraArg,
    /// LuaJIT combined test-and-branch where next instruction is Jmp, or direct inverted comparisons.
    LjIsLt,
    LjIsGe,
    LjIsLe,
    LjIsGt,
    LjIsEqV,
    LjIsNeV,
    LjIsEqS,
    LjIsNeS,
    LjIsEqN,
    LjIsNeN,
    LjIsEqP,
    LjIsNeP,
    LjIsT,
    LjIsF,
    LjIterC,
    LjIterL,
    LjTDup,
    LjNoOp,
    Unknown(u8),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct Proto {
    index: usize,
    parent: Option<usize>,
    source: Option<String>,
    line_defined: u32,
    last_line_defined: u32,
    num_params: u8,
    is_vararg: bool,
    max_stack_size: u8,
    code: Vec<DecodedInsn>,
    constants: Vec<LuaConst>,
    upvalues: Vec<UpvalueDesc>,
    children: Vec<usize>,
    lines: Vec<u32>,
    locvars: Vec<LocVar>,
    is_luajit: bool,
    fr2: bool,
}

struct ParsedModule {
    dialect: LuaDialect,
    container: Option<String>,
    protos: Vec<Proto>,
}

pub fn has_lua_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(LUA_MAGIC)
}

pub fn has_luajit_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes.starts_with(LUAJIT_MAGIC_PREFIX) && matches!(bytes[3], 1 | 2)
}

pub fn has_any_magic(bytes: &[u8]) -> bool {
    has_lua_magic(bytes) || has_luajit_magic(bytes)
}

fn looks_like_zlib(bytes: &[u8]) -> bool {
    bytes.len() >= 6 && bytes[0] == 0x78 && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda)
}

fn looks_like_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 10 && bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 0x08
}

/// Standard XXTEA block decryption used by Cocos2d-x `.jsc`/`.luac` containers
/// when the caller explicitly supplies the 16-byte encryption key.
pub fn decrypt_xxtea(data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    ensure!(!data.is_empty(), "XXTEA payload is empty");
    ensure!(
        data.len() % 4 == 0,
        "XXTEA ciphertext length must be a multiple of 4"
    );
    let mut k = [0_u32; 4];
    let mut padded = [0_u8; 16];
    let copy_len = key.len().min(16);
    padded[..copy_len].copy_from_slice(&key[..copy_len]);
    for i in 0..4 {
        k[i] = u32::from_le_bytes([
            padded[i * 4],
            padded[i * 4 + 1],
            padded[i * 4 + 2],
            padded[i * 4 + 3],
        ]);
    }
    let n = data.len() / 4;
    if n <= 1 {
        return Ok(data.to_vec());
    }
    let mut v: Vec<u32> = data
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    const DELTA: u32 = 0x9E37_79B9;
    let rounds = 6u32 + (52u32 / n as u32);
    let mut sum = rounds.wrapping_mul(DELTA);
    let mut y = v[0];
    while sum != 0 {
        let e = ((sum >> 2) & 3) as usize;
        for p in (1..n).rev() {
            let z = v[p - 1];
            let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ ((sum ^ y).wrapping_add(k[(p & 3) ^ e] ^ z));
            v[p] = v[p].wrapping_sub(mx);
            y = v[p];
        }
        let z = v[n - 1];
        let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
            ^ ((sum ^ y).wrapping_add(k[e] ^ z));
        v[0] = v[0].wrapping_sub(mx);
        y = v[0];
        sum = sum.wrapping_sub(DELTA);
    }
    let mut out = Vec::with_capacity(v.len() * 4);
    for word in &v {
        out.extend_from_slice(&word.to_le_bytes());
    }
    // Cocos / C++ XXTEA encodes original byte length in the final u32 word when
    // length-suffixed (`xxtea_encrypt(..., includeLength=true)`).
    if let Some(&decl_len) = v.last() {
        let dl = decl_len as usize;
        if dl <= (v.len() - 1) * 4 && dl + 7 >= (v.len() - 1) * 4 {
            out.truncate(dl);
        }
    }
    Ok(out)
}

fn try_decompress_wrapper(bytes: &[u8]) -> Result<(Vec<u8>, Option<&'static str>)> {
    if looks_like_zlib(bytes) {
        let mut decoder = ZlibDecoder::new(bytes);
        let mut out = Vec::new();
        let mut limited = (&mut decoder).take((MAX_LUA_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .context("decompressing Cocos zlib Lua payload")?;
        ensure!(out.len() <= MAX_LUA_BYTES, "decompressed Lua exceeds limit");
        return Ok((out, Some("zlib")));
    }
    if looks_like_gzip(bytes) {
        let mut decoder = GzDecoder::new(bytes);
        let mut out = Vec::new();
        let mut limited = (&mut decoder).take((MAX_LUA_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .context("decompressing Cocos gzip Lua payload")?;
        ensure!(out.len() <= MAX_LUA_BYTES, "decompressed Lua exceeds limit");
        return Ok((out, Some("gzip")));
    }
    Ok((bytes.to_vec(), None))
}

fn unwrap_container(bytes: &[u8], opts: &LuaOptions) -> Result<(Vec<u8>, Option<String>)> {
    ensure!(
        bytes.len() <= MAX_LUA_BYTES,
        "Lua input exceeds the 64 MiB limit"
    );
    if has_any_magic(bytes) {
        return Ok((bytes.to_vec(), None));
    }

    let mut work = bytes.to_vec();
    let mut steps: Vec<&str> = Vec::new();

    if let Some(sign) = &opts.xxtea_sign {
        if !sign.is_empty() && work.starts_with(sign) {
            work = work[sign.len()..].to_vec();
            steps.push("cocos-sign");
        }
    } else if opts.xxtea_key.is_some() && work.starts_with(b"XXTEA") {
        work = work[5..].to_vec();
        steps.push("cocos-xxtea-sign");
    }

    if let Some(key) = &opts.xxtea_key {
        work = decrypt_xxtea(&work, key)?;
        steps.push("xxtea");
    }

    let (decompressed, comp) = try_decompress_wrapper(&work)?;
    if let Some(c) = comp {
        steps.push(c);
        work = decompressed;
    }

    if !has_any_magic(&work) {
        if opts.xxtea_key.is_none() && (work.starts_with(b"XXTEA") || bytes.len() >= 16) {
            // Distinguish encrypted Cocos containers from plain corrupt headers.
            if work.starts_with(b"XXTEA") {
                bail!("encrypted Cocos .jsc/.luac container requires --xxtea-key");
            }
        }
        bail!("input does not contain Lua (\\x1bLua) or LuaJIT (\\x1bLJ) bytecode");
    }

    let container = if steps.is_empty() {
        None
    } else {
        Some(steps.join("+"))
    };
    Ok((work, container))
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    le: bool,
    int_size: usize,
    size_t_size: usize,
    number_size: usize,
    integer_size: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            le: true,
            int_size: 4,
            size_t_size: 8,
            number_size: 8,
            integer_size: 8,
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .bytes
            .get(self.pos)
            .context("unexpected EOF reading byte in Lua bytecode")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .context("offset overflow reading Lua bytecode")?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .context("unexpected EOF reading bytes in Lua bytecode")?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        let arr: [u8; 4] = b.try_into().unwrap();
        Ok(if self.le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_bytes(8)?;
        let arr: [u8; 8] = b.try_into().unwrap();
        Ok(if self.le {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        })
    }

    fn read_int(&mut self) -> Result<i64> {
        match self.int_size {
            4 => Ok(self.read_u32()? as i32 as i64),
            8 => Ok(self.read_u64()? as i64),
            other => bail!("unsupported Lua int width {other}"),
        }
    }

    fn read_uint(&mut self) -> Result<usize> {
        let v = self.read_int()?;
        ensure!(v >= 0, "negative count {v} in Lua bytecode");
        Ok(v as usize)
    }

    fn read_size_t(&mut self) -> Result<usize> {
        match self.size_t_size {
            4 => Ok(self.read_u32()? as usize),
            8 => {
                let v = self.read_u64()?;
                usize::try_from(v).context("Lua size_t overflow")
            }
            other => bail!("unsupported Lua size_t width {other}"),
        }
    }

    fn read_integer(&mut self) -> Result<i64> {
        match self.integer_size {
            4 => Ok(self.read_u32()? as i32 as i64),
            8 => Ok(self.read_u64()? as i64),
            other => bail!("unsupported Lua integer width {other}"),
        }
    }

    fn read_number(&mut self) -> Result<f64> {
        match self.number_size {
            4 => {
                let bits = self.read_u32()?;
                Ok(f64::from(f32::from_bits(bits)))
            }
            8 => {
                let bits = self.read_u64()?;
                Ok(f64::from_bits(bits))
            }
            other => bail!("unsupported Lua float width {other}"),
        }
    }

    fn read_54_varint(&mut self) -> Result<usize> {
        let mut x: usize = 0;
        for _ in 0..10 {
            let b = self.read_u8()?;
            x = x.checked_shl(7).context("Lua 5.4 varint overflow")? | usize::from(b & 0x7f);
            if (b & 0x80) != 0 {
                return Ok(x);
            }
        }
        bail!("malformed Lua 5.4 varint")
    }

    fn read_uleb128(&mut self) -> Result<u64> {
        let mut v = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.read_u8()?;
            v |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(v);
            }
            shift += 7;
        }
        bail!("malformed ULEB128 in LuaJIT bytecode")
    }

    fn read_uleb128_33(&mut self) -> Result<(u32, bool)> {
        let b0 = self.read_u8()?;
        let is_num = (b0 & 1) != 0;
        let mut v = u32::from(b0 >> 1);
        if b0 >= 0x80 {
            v &= 0x3f;
            let mut shift = 6u32;
            for _ in 0..5 {
                let b = self.read_u8()?;
                v |= u32::from(b & 0x7f) << shift;
                if b < 0x80 {
                    return Ok((v, is_num));
                }
                shift += 7;
            }
            bail!("malformed ULEB128_33 in LuaJIT bytecode");
        }
        Ok((v, is_num))
    }

    fn read_lua_string(&mut self, dialect: LuaDialect) -> Result<Option<String>> {
        match dialect {
            LuaDialect::Lua51 | LuaDialect::Lua52 => {
                let size = self.read_size_t()?;
                if size == 0 {
                    return Ok(None);
                }
                ensure!(size <= self.remaining(), "truncated Lua string");
                let raw = self.read_bytes(size)?;
                let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
                Ok(Some(String::from_utf8_lossy(trimmed).into_owned()))
            }
            LuaDialect::Lua53 => {
                let short = self.read_u8()?;
                let size = if short == 0xff {
                    self.read_size_t()?
                } else {
                    usize::from(short)
                };
                if size == 0 {
                    return Ok(None);
                }
                let len = size - 1;
                ensure!(len <= self.remaining(), "truncated Lua 5.3 string");
                let raw = self.read_bytes(len)?;
                Ok(Some(String::from_utf8_lossy(raw).into_owned()))
            }
            LuaDialect::Lua54 => {
                let size = self.read_54_varint()?;
                if size == 0 {
                    return Ok(None);
                }
                let len = size - 1;
                ensure!(len <= self.remaining(), "truncated Lua 5.4 string");
                let raw = self.read_bytes(len)?;
                Ok(Some(String::from_utf8_lossy(raw).into_owned()))
            }
            LuaDialect::LuaJit20 | LuaDialect::LuaJit21 => unreachable!(),
        }
    }
}

fn decode_lua_51_53_op(op: u32, dialect: LuaDialect) -> (LuaOp, &'static str) {
    match (op, dialect) {
        (0, _) => (LuaOp::Move, "MOVE"),
        (1, _) => (LuaOp::LoadK, "LOADK"),
        (2, LuaDialect::Lua51) => (LuaOp::LoadBool, "LOADBOOL"),
        (2, _) => (LuaOp::LoadKx, "LOADKX"),
        (3, LuaDialect::Lua51) => (LuaOp::LoadNil, "LOADNIL"),
        (3, _) => (LuaOp::LoadBool, "LOADBOOL"),
        (4, LuaDialect::Lua51) => (LuaOp::GetUpval, "GETUPVAL"),
        (4, _) => (LuaOp::LoadNil, "LOADNIL"),
        (5, LuaDialect::Lua51) => (LuaOp::GetGlobal, "GETGLOBAL"),
        (5, _) => (LuaOp::GetUpval, "GETUPVAL"),
        (6, LuaDialect::Lua51) => (LuaOp::GetTable, "GETTABLE"),
        (6, _) => (LuaOp::GetTabUp, "GETTABUP"),
        (7, LuaDialect::Lua51) => (LuaOp::SetGlobal, "SETGLOBAL"),
        (7, _) => (LuaOp::GetTable, "GETTABLE"),
        (8, LuaDialect::Lua51) => (LuaOp::SetUpval, "SETUPVAL"),
        (8, _) => (LuaOp::SetTabUp, "SETTABUP"),
        (9, LuaDialect::Lua51) => (LuaOp::SetTable, "SETTABLE"),
        (9, _) => (LuaOp::SetUpval, "SETUPVAL"),
        (10, LuaDialect::Lua51) => (LuaOp::NewTable, "NEWTABLE"),
        (10, _) => (LuaOp::SetTable, "SETTABLE"),
        (11, LuaDialect::Lua51) => (LuaOp::SelfOp, "SELF"),
        (11, _) => (LuaOp::NewTable, "NEWTABLE"),
        (12, LuaDialect::Lua51) => (LuaOp::Add, "ADD"),
        (12, _) => (LuaOp::SelfOp, "SELF"),
        (13, LuaDialect::Lua51) => (LuaOp::Sub, "SUB"),
        (13, _) => (LuaOp::Add, "ADD"),
        (14, LuaDialect::Lua51) => (LuaOp::Mul, "MUL"),
        (14, _) => (LuaOp::Sub, "SUB"),
        (15, LuaDialect::Lua51) => (LuaOp::Div, "DIV"),
        (15, _) => (LuaOp::Mul, "MUL"),
        (16, LuaDialect::Lua51) => (LuaOp::Mod, "MOD"),
        (16, _) => (LuaOp::Mod, "MOD"),
        (17, LuaDialect::Lua51) => (LuaOp::Pow, "POW"),
        (17, _) => (LuaOp::Pow, "POW"),
        (18, LuaDialect::Lua51) => (LuaOp::Unm, "UNM"),
        (18, _) => (LuaOp::Div, "DIV"),
        (19, LuaDialect::Lua51) => (LuaOp::Not, "NOT"),
        (19, LuaDialect::Lua52) => (LuaOp::Unm, "UNM"),
        (19, LuaDialect::Lua53) => (LuaOp::IDiv, "IDIV"),
        (20, LuaDialect::Lua51) => (LuaOp::Len, "LEN"),
        (20, LuaDialect::Lua52) => (LuaOp::Not, "NOT"),
        (20, LuaDialect::Lua53) => (LuaOp::BAnd, "BAND"),
        (21, LuaDialect::Lua51) => (LuaOp::Concat, "CONCAT"),
        (21, LuaDialect::Lua52) => (LuaOp::Len, "LEN"),
        (21, LuaDialect::Lua53) => (LuaOp::BOr, "BOR"),
        (22, LuaDialect::Lua51) => (LuaOp::Jmp, "JMP"),
        (22, LuaDialect::Lua52) => (LuaOp::Concat, "CONCAT"),
        (22, LuaDialect::Lua53) => (LuaOp::BXor, "BXOR"),
        (23, LuaDialect::Lua51) => (LuaOp::Eq, "EQ"),
        (23, LuaDialect::Lua52) => (LuaOp::Jmp, "JMP"),
        (23, LuaDialect::Lua53) => (LuaOp::Shl, "SHL"),
        (24, LuaDialect::Lua51) => (LuaOp::Lt, "LT"),
        (24, LuaDialect::Lua52) => (LuaOp::Eq, "EQ"),
        (24, LuaDialect::Lua53) => (LuaOp::Shr, "SHR"),
        (25, LuaDialect::Lua51) => (LuaOp::Le, "LE"),
        (25, LuaDialect::Lua52) => (LuaOp::Lt, "LT"),
        (25, LuaDialect::Lua53) => (LuaOp::Unm, "UNM"),
        (26, LuaDialect::Lua51) => (LuaOp::Test, "TEST"),
        (26, LuaDialect::Lua52) => (LuaOp::Le, "LE"),
        (26, LuaDialect::Lua53) => (LuaOp::BNot, "BNOT"),
        (27, LuaDialect::Lua51) => (LuaOp::TestSet, "TESTSET"),
        (27, LuaDialect::Lua52) => (LuaOp::Test, "TEST"),
        (27, LuaDialect::Lua53) => (LuaOp::Not, "NOT"),
        (28, LuaDialect::Lua51) => (LuaOp::Call, "CALL"),
        (28, LuaDialect::Lua52) => (LuaOp::TestSet, "TESTSET"),
        (28, LuaDialect::Lua53) => (LuaOp::Len, "LEN"),
        (29, LuaDialect::Lua51) => (LuaOp::TailCall, "TAILCALL"),
        (29, LuaDialect::Lua52) => (LuaOp::Call, "CALL"),
        (29, LuaDialect::Lua53) => (LuaOp::Concat, "CONCAT"),
        (30, LuaDialect::Lua51) => (LuaOp::Return, "RETURN"),
        (30, LuaDialect::Lua52) => (LuaOp::TailCall, "TAILCALL"),
        (30, LuaDialect::Lua53) => (LuaOp::Jmp, "JMP"),
        (31, LuaDialect::Lua51) => (LuaOp::ForLoop, "FORLOOP"),
        (31, LuaDialect::Lua52) => (LuaOp::Return, "RETURN"),
        (31, LuaDialect::Lua53) => (LuaOp::Eq, "EQ"),
        (32, LuaDialect::Lua51) => (LuaOp::ForPrep, "FORPREP"),
        (32, LuaDialect::Lua52) => (LuaOp::ForLoop, "FORLOOP"),
        (32, LuaDialect::Lua53) => (LuaOp::Lt, "LT"),
        (33, LuaDialect::Lua51) => (LuaOp::TForLoop, "TFORLOOP"),
        (33, LuaDialect::Lua52) => (LuaOp::ForPrep, "FORPREP"),
        (33, LuaDialect::Lua53) => (LuaOp::Le, "LE"),
        (34, LuaDialect::Lua51) => (LuaOp::SetList, "SETLIST"),
        (34, LuaDialect::Lua52) => (LuaOp::TForCall, "TFORCALL"),
        (34, LuaDialect::Lua53) => (LuaOp::Test, "TEST"),
        (35, LuaDialect::Lua51) => (LuaOp::Close, "CLOSE"),
        (35, LuaDialect::Lua52) => (LuaOp::TForLoop, "TFORLOOP"),
        (35, LuaDialect::Lua53) => (LuaOp::TestSet, "TESTSET"),
        (36, LuaDialect::Lua51) => (LuaOp::Closure, "CLOSURE"),
        (36, LuaDialect::Lua52) => (LuaOp::SetList, "SETLIST"),
        (36, LuaDialect::Lua53) => (LuaOp::Call, "CALL"),
        (37, LuaDialect::Lua51) => (LuaOp::VarArg, "VARARG"),
        (37, LuaDialect::Lua52) => (LuaOp::Closure, "CLOSURE"),
        (37, LuaDialect::Lua53) => (LuaOp::TailCall, "TAILCALL"),
        (38, LuaDialect::Lua52) => (LuaOp::VarArg, "VARARG"),
        (38, LuaDialect::Lua53) => (LuaOp::Return, "RETURN"),
        (39, LuaDialect::Lua52) => (LuaOp::ExtraArg, "EXTRAARG"),
        (39, LuaDialect::Lua53) => (LuaOp::ForLoop, "FORLOOP"),
        (40, LuaDialect::Lua53) => (LuaOp::ForPrep, "FORPREP"),
        (41, LuaDialect::Lua53) => (LuaOp::TForCall, "TFORCALL"),
        (42, LuaDialect::Lua53) => (LuaOp::TForLoop, "TFORLOOP"),
        (43, LuaDialect::Lua53) => (LuaOp::SetList, "SETLIST"),
        (44, LuaDialect::Lua53) => (LuaOp::Closure, "CLOSURE"),
        (45, LuaDialect::Lua53) => (LuaOp::VarArg, "VARARG"),
        (46, LuaDialect::Lua53) => (LuaOp::ExtraArg, "EXTRAARG"),
        _ => (LuaOp::Unknown(op as u8), "UNKNOWN"),
    }
}

fn decode_lua_54_op(op: u32) -> (LuaOp, &'static str) {
    match op {
        0 => (LuaOp::Move, "MOVE"),
        1 => (LuaOp::LoadI, "LOADI"),
        2 => (LuaOp::LoadF, "LOADF"),
        3 => (LuaOp::LoadK, "LOADK"),
        4 => (LuaOp::LoadKx, "LOADKX"),
        5 => (LuaOp::LoadFalse, "LOADFALSE"),
        6 => (LuaOp::LoadFalseSkip, "LFALSESKIP"),
        7 => (LuaOp::LoadTrue, "LOADTRUE"),
        8 => (LuaOp::LoadNil, "LOADNIL"),
        9 => (LuaOp::GetUpval, "GETUPVAL"),
        10 => (LuaOp::SetUpval, "SETUPVAL"),
        11 => (LuaOp::GetTabUp, "GETTABUP"),
        12 => (LuaOp::GetTable, "GETTABLE"),
        13 => (LuaOp::GetI, "GETI"),
        14 => (LuaOp::GetField, "GETFIELD"),
        15 => (LuaOp::SetTabUp, "SETTABUP"),
        16 => (LuaOp::SetTable, "SETTABLE"),
        17 => (LuaOp::SetI, "SETI"),
        18 => (LuaOp::SetField, "SETFIELD"),
        19 => (LuaOp::NewTable, "NEWTABLE"),
        20 => (LuaOp::SelfOp, "SELF"),
        21 => (LuaOp::AddI, "ADDI"),
        22 => (LuaOp::AddK, "ADDK"),
        23 => (LuaOp::SubK, "SUBK"),
        24 => (LuaOp::MulK, "MULK"),
        25 => (LuaOp::ModK, "MODK"),
        26 => (LuaOp::PowK, "POWK"),
        27 => (LuaOp::DivK, "DIVK"),
        28 => (LuaOp::IDivK, "IDIVK"),
        29 => (LuaOp::BAndK, "BANDK"),
        30 => (LuaOp::BOrK, "BORK"),
        31 => (LuaOp::BXorK, "BXORK"),
        32 => (LuaOp::ShrI, "SHRI"),
        33 => (LuaOp::ShlI, "SHLI"),
        34 => (LuaOp::Add, "ADD"),
        35 => (LuaOp::Sub, "SUB"),
        36 => (LuaOp::Mul, "MUL"),
        37 => (LuaOp::Mod, "MOD"),
        38 => (LuaOp::Pow, "POW"),
        39 => (LuaOp::Div, "DIV"),
        40 => (LuaOp::IDiv, "IDIV"),
        41 => (LuaOp::BAnd, "BAND"),
        42 => (LuaOp::BOr, "BOR"),
        43 => (LuaOp::BXor, "BXOR"),
        44 => (LuaOp::Shl, "SHL"),
        45 => (LuaOp::Shr, "SHR"),
        46 => (LuaOp::MmBin, "MMBIN"),
        47 => (LuaOp::MmBinI, "MMBINI"),
        48 => (LuaOp::MmBinK, "MMBINK"),
        49 => (LuaOp::Unm, "UNM"),
        50 => (LuaOp::BNot, "BNOT"),
        51 => (LuaOp::Not, "NOT"),
        52 => (LuaOp::Len, "LEN"),
        53 => (LuaOp::Concat, "CONCAT"),
        54 => (LuaOp::Close, "CLOSE"),
        55 => (LuaOp::Tbc, "TBC"),
        56 => (LuaOp::Jmp, "JMP"),
        57 => (LuaOp::Eq, "EQ"),
        58 => (LuaOp::Lt, "LT"),
        59 => (LuaOp::Le, "LE"),
        60 => (LuaOp::EqK, "EQK"),
        61 => (LuaOp::EqI, "EQI"),
        62 => (LuaOp::LtI, "LTI"),
        63 => (LuaOp::LeI, "LEI"),
        64 => (LuaOp::GtI, "GTI"),
        65 => (LuaOp::GeI, "GEI"),
        66 => (LuaOp::Test, "TEST"),
        67 => (LuaOp::TestSet, "TESTSET"),
        68 => (LuaOp::Call, "CALL"),
        69 => (LuaOp::TailCall, "TAILCALL"),
        70 => (LuaOp::Return, "RETURN"),
        71 => (LuaOp::Return0, "RETURN0"),
        72 => (LuaOp::Return1, "RETURN1"),
        73 => (LuaOp::ForLoop, "FORLOOP"),
        74 => (LuaOp::ForPrep, "FORPREP"),
        75 => (LuaOp::TForPrep, "TFORPREP"),
        76 => (LuaOp::TForCall, "TFORCALL"),
        77 => (LuaOp::TForLoop, "TFORLOOP"),
        78 => (LuaOp::SetList, "SETLIST"),
        79 => (LuaOp::Closure, "CLOSURE"),
        80 => (LuaOp::VarArg, "VARARG"),
        81 => (LuaOp::VarArgPrep, "VARARGPREP"),
        82 => (LuaOp::ExtraArg, "EXTRAARG"),
        _ => (LuaOp::Unknown(op as u8), "UNKNOWN"),
    }
}

fn decode_lua_insn(pc: usize, raw: u32, dialect: LuaDialect) -> DecodedInsn {
    if dialect == LuaDialect::Lua54 {
        let opcode = raw & 0x7f;
        let (op, mnemonic) = decode_lua_54_op(opcode);
        let a = ((raw >> 7) & 0xff) as u8;
        let k = ((raw >> 15) & 1) != 0;
        let b = ((raw >> 16) & 0xff) as i32;
        let c = ((raw >> 24) & 0xff) as i32;
        let bx = (raw >> 15) & 0x1ffff;
        let sbx = bx as i32 - 65535;
        let ax = raw >> 7;
        let sj = (raw >> 7) as i32 - 16_777_215;
        DecodedInsn {
            pc,
            raw,
            op,
            a,
            b,
            c,
            bx,
            sbx,
            ax,
            sj,
            k,
            mnemonic,
        }
    } else {
        let opcode = raw & 0x3f;
        let (op, mnemonic) = decode_lua_51_53_op(opcode, dialect);
        let a = ((raw >> 6) & 0xff) as u8;
        let c = ((raw >> 14) & 0x1ff) as i32;
        let b = ((raw >> 23) & 0x1ff) as i32;
        let bx = (raw >> 14) & 0x3ffff;
        let sbx = bx as i32 - 131_071;
        let ax = raw >> 6;
        DecodedInsn {
            pc,
            raw,
            op,
            a,
            b,
            c,
            bx,
            sbx,
            ax,
            sj: sbx,
            k: false,
            mnemonic,
        }
    }
}

fn rk_as_51_53(val: i32) -> i32 {
    if val >= 256 { -(val - 256) - 1 } else { val }
}

fn parse_standard_lua(bytes: &[u8], container: Option<String>) -> Result<ParsedModule> {
    let mut cur = Cursor::new(bytes);
    ensure!(cur.read_bytes(4)? == LUA_MAGIC, "missing Lua magic");
    let ver = cur.read_u8()?;
    let dialect = match ver {
        0x51 => LuaDialect::Lua51,
        0x52 => LuaDialect::Lua52,
        0x53 => LuaDialect::Lua53,
        0x54 => LuaDialect::Lua54,
        other => bail!("unsupported Lua bytecode version 0x{other:02x}"),
    };
    let format = cur.read_u8()?;
    ensure!(format == 0, "unsupported Lua bytecode format {format}");

    match dialect {
        LuaDialect::Lua51 => {
            cur.le = cur.read_u8()? != 0;
            cur.int_size = usize::from(cur.read_u8()?);
            cur.size_t_size = usize::from(cur.read_u8()?);
            let insn_size = usize::from(cur.read_u8()?);
            ensure!(
                insn_size == 4,
                "unsupported Lua 5.1 instruction size {insn_size}"
            );
            cur.number_size = usize::from(cur.read_u8()?);
            let _integral = cur.read_u8()?;
        }
        LuaDialect::Lua52 => {
            cur.le = cur.read_u8()? != 0;
            cur.int_size = usize::from(cur.read_u8()?);
            cur.size_t_size = usize::from(cur.read_u8()?);
            let insn_size = usize::from(cur.read_u8()?);
            ensure!(
                insn_size == 4,
                "unsupported Lua 5.2 instruction size {insn_size}"
            );
            cur.number_size = usize::from(cur.read_u8()?);
            let _integral = cur.read_u8()?;
            let tail = cur.read_bytes(6)?;
            ensure!(tail == b"\x19\x93\r\n\x1a\n", "invalid Lua 5.2 header tail");
        }
        LuaDialect::Lua53 => {
            let tail = cur.read_bytes(6)?;
            ensure!(tail == b"\x19\x93\r\n\x1a\n", "invalid Lua 5.3 LUAC_DATA");
            cur.int_size = usize::from(cur.read_u8()?);
            cur.size_t_size = usize::from(cur.read_u8()?);
            let insn_size = usize::from(cur.read_u8()?);
            ensure!(
                insn_size == 4,
                "unsupported Lua 5.3 instruction size {insn_size}"
            );
            cur.integer_size = usize::from(cur.read_u8()?);
            cur.number_size = usize::from(cur.read_u8()?);
            let luac_int = cur.read_bytes(cur.integer_size)?;
            if cur.integer_size == 8 {
                let le_v = i64::from_le_bytes(luac_int.try_into().unwrap());
                let be_v = i64::from_be_bytes(luac_int.try_into().unwrap());
                if le_v == 0x5678 {
                    cur.le = true;
                } else if be_v == 0x5678 {
                    cur.le = false;
                } else {
                    bail!("Lua 5.3 integer format mismatch");
                }
            }
            let _num = cur.read_number()?;
        }
        LuaDialect::Lua54 => {
            let tail = cur.read_bytes(6)?;
            ensure!(tail == b"\x19\x93\r\n\x1a\n", "invalid Lua 5.4 LUAC_DATA");
            let insn_size = usize::from(cur.read_u8()?);
            ensure!(
                insn_size == 4,
                "unsupported Lua 5.4 instruction size {insn_size}"
            );
            cur.integer_size = usize::from(cur.read_u8()?);
            cur.number_size = usize::from(cur.read_u8()?);
            let luac_int = cur.read_bytes(cur.integer_size)?;
            if cur.integer_size == 8 {
                let le_v = i64::from_le_bytes(luac_int.try_into().unwrap());
                let be_v = i64::from_be_bytes(luac_int.try_into().unwrap());
                if le_v == 0x5678 {
                    cur.le = true;
                } else if be_v == 0x5678 {
                    cur.le = false;
                } else {
                    bail!("Lua 5.4 integer format mismatch");
                }
            }
            let _num = cur.read_number()?;
            let _root_upvals = cur.read_u8()?;
        }
        LuaDialect::LuaJit20 | LuaDialect::LuaJit21 => unreachable!(),
    }

    let mut protos = Vec::new();
    let _root = parse_std_proto(&mut cur, dialect, None, None, &mut protos)?;
    Ok(ParsedModule {
        dialect,
        container,
        protos,
    })
}

fn read_count(cur: &mut Cursor<'_>, dialect: LuaDialect) -> Result<usize> {
    if dialect == LuaDialect::Lua54 {
        cur.read_54_varint()
    } else {
        cur.read_uint()
    }
}

fn parse_std_proto(
    cur: &mut Cursor<'_>,
    dialect: LuaDialect,
    parent: Option<usize>,
    inherited_source: Option<&str>,
    protos: &mut Vec<Proto>,
) -> Result<usize> {
    ensure!(protos.len() < MAX_PROTOS, "Lua prototype limit exceeded");
    let index = protos.len();
    protos.push(Proto {
        index,
        parent,
        source: None,
        line_defined: 0,
        last_line_defined: 0,
        num_params: 0,
        is_vararg: false,
        max_stack_size: 2,
        code: Vec::new(),
        constants: Vec::new(),
        upvalues: Vec::new(),
        children: Vec::new(),
        lines: Vec::new(),
        locvars: Vec::new(),
        is_luajit: false,
        fr2: false,
    });

    let mut source = if dialect != LuaDialect::Lua52 {
        cur.read_lua_string(dialect)?
    } else {
        None
    };
    if source.is_none() {
        source = inherited_source.map(str::to_owned);
    }

    let (line_defined, last_line_defined, _nups) = if dialect == LuaDialect::Lua54 {
        let ld = cur.read_54_varint()? as u32;
        let lld = cur.read_54_varint()? as u32;
        (ld, lld, 0u8)
    } else {
        let ld = cur.read_uint()? as u32;
        let lld = cur.read_uint()? as u32;
        let nups = if dialect == LuaDialect::Lua51 {
            cur.read_u8()?
        } else {
            0
        };
        (ld, lld, nups)
    };
    let num_params = cur.read_u8()?;
    let is_vararg = cur.read_u8()? != 0;
    let max_stack_size = cur.read_u8()?;

    let code_len = read_count(cur, dialect)?;
    ensure!(code_len <= MAX_INSTRUCTIONS, "Lua code size exceeds limit");
    let mut code = Vec::with_capacity(code_len);
    for pc in 0..code_len {
        let raw = cur.read_u32()?;
        code.push(decode_lua_insn(pc, raw, dialect));
    }

    let const_len = read_count(cur, dialect)?;
    ensure!(
        const_len <= MAX_CONSTANTS,
        "Lua constant count exceeds limit"
    );
    let mut constants = Vec::with_capacity(const_len);
    for _ in 0..const_len {
        let tag = cur.read_u8()?;
        let c = match (dialect, tag) {
            (_, 0) => LuaConst::Nil,
            (LuaDialect::Lua54, 1) => LuaConst::Bool(false),
            (LuaDialect::Lua54, 17) => LuaConst::Bool(true),
            (_, 1) => LuaConst::Bool(cur.read_u8()? != 0),
            (LuaDialect::Lua54, 3) => LuaConst::Int(cur.read_integer()?),
            (LuaDialect::Lua54, 19) => LuaConst::Float(cur.read_number()?),
            (LuaDialect::Lua53, 3) => LuaConst::Float(cur.read_number()?),
            (LuaDialect::Lua53, 19) => LuaConst::Int(cur.read_integer()?),
            (LuaDialect::Lua51 | LuaDialect::Lua52, 3) => LuaConst::Float(cur.read_number()?),
            (_, 4 | 20) => LuaConst::Str(cur.read_lua_string(dialect)?.unwrap_or_default()),
            _ => bail!("unsupported Lua constant tag 0x{tag:02x}"),
        };
        constants.push(c);
    }

    let mut upvalues = Vec::new();
    if dialect != LuaDialect::Lua51 && dialect != LuaDialect::Lua52 {
        let up_len = read_count(cur, dialect)?;
        ensure!(up_len <= 1024, "Lua upvalue count exceeds limit");
        for _ in 0..up_len {
            let in_stack = cur.read_u8()? != 0;
            let idx = cur.read_u8()?;
            if dialect == LuaDialect::Lua54 {
                let _kind = cur.read_u8()?;
            }
            upvalues.push(UpvalueDesc {
                name: None,
                in_stack,
                idx,
            });
        }
    }

    let mut children = Vec::new();
    if dialect == LuaDialect::Lua51 || dialect == LuaDialect::Lua52 {
        if dialect == LuaDialect::Lua52 {
            // In 5.2, upvalues precede protos.
            let up_len = read_count(cur, dialect)?;
            ensure!(up_len <= 1024, "Lua upvalue count exceeds limit");
            for _ in 0..up_len {
                let in_stack = cur.read_u8()? != 0;
                let idx = cur.read_u8()?;
                upvalues.push(UpvalueDesc {
                    name: None,
                    in_stack,
                    idx,
                });
            }
        }
        let child_len = read_count(cur, dialect)?;
        ensure!(
            child_len <= MAX_PROTOS,
            "Lua child proto count exceeds limit"
        );
        for _ in 0..child_len {
            let cid = parse_std_proto(cur, dialect, Some(index), source.as_deref(), protos)?;
            children.push(cid);
        }
        if dialect == LuaDialect::Lua52 {
            if let Some(s) = cur.read_lua_string(dialect)? {
                source = Some(s);
            }
        }
    } else {
        let child_len = read_count(cur, dialect)?;
        ensure!(
            child_len <= MAX_PROTOS,
            "Lua child proto count exceeds limit"
        );
        for _ in 0..child_len {
            let cid = parse_std_proto(cur, dialect, Some(index), source.as_deref(), protos)?;
            children.push(cid);
        }
    }

    // Debug tables: lineinfo, locvars, upvalue_names
    let mut lines = Vec::new();
    if dialect == LuaDialect::Lua54 {
        let line_len = cur.read_54_varint()?;
        let _deltas = cur.read_bytes(line_len)?;
        let abs_len = cur.read_54_varint()?;
        let mut line_map = BTreeMap::new();
        for _ in 0..abs_len {
            let pc = cur.read_54_varint()?;
            let line = cur.read_54_varint()? as u32;
            line_map.insert(pc, line);
        }
        let mut cur_line = line_defined;
        for pc in 0..code_len {
            if let Some(&abs) = line_map.get(&pc) {
                cur_line = abs;
            } else if let Some(&d) = _deltas.get(pc) {
                let delta = d as i8;
                if delta != -128 {
                    cur_line = cur_line.saturating_add_signed(i32::from(delta));
                }
            }
            lines.push(cur_line);
        }
    } else {
        let line_len = cur.read_uint()?;
        ensure!(line_len <= MAX_INSTRUCTIONS, "Lua lineinfo exceeds limit");
        for _ in 0..line_len {
            lines.push(cur.read_uint()? as u32);
        }
    }

    let loc_len = read_count(cur, dialect)?;
    ensure!(loc_len <= 4096, "Lua locvars count exceeds limit");
    let mut locvars = Vec::with_capacity(loc_len);
    for _ in 0..loc_len {
        let name = cur
            .read_lua_string(dialect)?
            .unwrap_or_else(|| "var".to_owned());
        let start_pc = read_count(cur, dialect)? as u32;
        let end_pc = read_count(cur, dialect)? as u32;
        locvars.push(LocVar {
            name,
            start_pc,
            end_pc,
        });
    }

    let upname_len = read_count(cur, dialect)?;
    ensure!(upname_len <= 4096, "Lua upname count exceeds limit");
    for i in 0..upname_len {
        let name = cur.read_lua_string(dialect)?;
        if let Some(uv) = upvalues.get_mut(i) {
            uv.name = name;
        } else if dialect == LuaDialect::Lua51 {
            upvalues.push(UpvalueDesc {
                name,
                in_stack: true,
                idx: i as u8,
            });
        }
    }

    let slot = &mut protos[index];
    slot.source = source;
    slot.line_defined = line_defined;
    slot.last_line_defined = last_line_defined;
    slot.num_params = num_params;
    slot.is_vararg = is_vararg;
    slot.max_stack_size = max_stack_size;
    slot.code = code;
    slot.constants = constants;
    slot.upvalues = upvalues;
    slot.children = children;
    slot.lines = lines;
    slot.locvars = locvars;
    Ok(index)
}

fn decode_lj_op(op_byte: u8, v21: bool) -> (LuaOp, &'static str) {
    // LuaJIT 2.1 inserted ISTYPE (16) and ISNUM (17), shifting >= 16 by +2.
    let norm = if v21 {
        if op_byte == 16 || op_byte == 17 {
            return (
                LuaOp::LjNoOp,
                if op_byte == 16 { "ISTYPE" } else { "ISNUM" },
            );
        } else if op_byte > 17 {
            op_byte - 2
        } else {
            op_byte
        }
    } else {
        op_byte
    };
    match norm {
        0 => (LuaOp::LjIsLt, "ISLT"),
        1 => (LuaOp::LjIsGe, "ISGE"),
        2 => (LuaOp::LjIsLe, "ISLE"),
        3 => (LuaOp::LjIsGt, "ISGT"),
        4 => (LuaOp::LjIsEqV, "ISEQV"),
        5 => (LuaOp::LjIsNeV, "ISNEV"),
        6 => (LuaOp::LjIsEqS, "ISEQS"),
        7 => (LuaOp::LjIsNeS, "ISNES"),
        8 => (LuaOp::LjIsEqN, "ISEQN"),
        9 => (LuaOp::LjIsNeN, "ISNEN"),
        10 => (LuaOp::LjIsEqP, "ISEQP"),
        11 => (LuaOp::LjIsNeP, "ISNEP"),
        12 | 13 => (LuaOp::LjIsT, "IST"), // ISTC / IST
        14 | 15 => (LuaOp::LjIsF, "ISF"), // ISFC / ISF
        16 => (LuaOp::Move, "MOV"),
        17 => (LuaOp::Not, "NOT"),
        18 => (LuaOp::Unm, "UNM"),
        19 => (LuaOp::Len, "LEN"),
        20..=24 => (LuaOp::Sub, "SUBVN"),
        25..=29 => (LuaOp::Mul, "MULVN"),
        30..=34 => (LuaOp::Add, "ADDVN"), // note: canonical LuaJIT order ADDVN=20/etc., normalized nicely in lift_lj
        _ => decode_lj_exact(norm),
    }
}

fn decode_lj_exact(norm: u8) -> (LuaOp, &'static str) {
    match norm {
        20 => (LuaOp::Add, "ADDVN"),
        21 => (LuaOp::Sub, "SUBVN"),
        22 => (LuaOp::Mul, "MULVN"),
        23 => (LuaOp::Div, "DIVVN"),
        24 => (LuaOp::Mod, "MODVN"),
        25 => (LuaOp::Add, "ADDNV"),
        26 => (LuaOp::Sub, "SUBNV"),
        27 => (LuaOp::Mul, "MULNV"),
        28 => (LuaOp::Div, "DIVNV"),
        29 => (LuaOp::Mod, "MODNV"),
        30 => (LuaOp::Add, "ADDVV"),
        31 => (LuaOp::Sub, "SUBVV"),
        32 => (LuaOp::Mul, "MULVV"),
        33 => (LuaOp::Div, "DIVVV"),
        34 => (LuaOp::Mod, "MODVV"),
        35 => (LuaOp::Pow, "POW"),
        36 => (LuaOp::Concat, "CAT"),
        37 => (LuaOp::LoadK, "KSTR"),
        38 => (LuaOp::LoadK, "KCDATA"),
        39 => (LuaOp::LoadI, "KSHORT"),
        40 => (LuaOp::LoadK, "KNUM"),
        41 => (LuaOp::LoadBool, "KPRI"),
        42 => (LuaOp::LoadNil, "KNIL"),
        43 => (LuaOp::GetUpval, "UGET"),
        44 => (LuaOp::SetUpval, "USETV"),
        45 => (LuaOp::SetUpval, "USETS"),
        46 => (LuaOp::SetUpval, "USETN"),
        47 => (LuaOp::SetUpval, "USETP"),
        48 => (LuaOp::Close, "UCLO"),
        49 => (LuaOp::Closure, "FNEW"),
        50 => (LuaOp::NewTable, "TNEW"),
        51 => (LuaOp::LjTDup, "TDUP"),
        52 => (LuaOp::GetGlobal, "GGET"),
        53 => (LuaOp::SetGlobal, "GSET"),
        54 => (LuaOp::GetTable, "TGETV"),
        55 => (LuaOp::GetField, "TGETS"),
        56 => (LuaOp::GetI, "TGETB"),
        57 => (LuaOp::GetTable, "TGETR"),
        58 => (LuaOp::SetTable, "TSETV"),
        59 => (LuaOp::SetField, "TSETS"),
        60 => (LuaOp::SetI, "TSETB"),
        61 => (LuaOp::SetList, "TSETM"),
        62 => (LuaOp::SetTable, "TSETR"),
        63 => (LuaOp::TailCall, "CALLM"),
        64 => (LuaOp::Call, "CALL"),
        65 => (LuaOp::TailCall, "CALLMT"),
        66 => (LuaOp::TailCall, "CALLT"),
        67 => (LuaOp::LjIterC, "ITERC"),
        68 => (LuaOp::LjIterC, "ITERN"),
        69 => (LuaOp::VarArg, "VARG"),
        70 => (LuaOp::SelfOp, "ISNEXT"),
        71 => (LuaOp::Return, "RETM"),
        72 => (LuaOp::Return, "RET"),
        73 => (LuaOp::Return0, "RET0"),
        74 => (LuaOp::Return1, "RET1"),
        75 => (LuaOp::ForPrep, "FORI"),
        76 => (LuaOp::ForPrep, "JFORI"),
        77 => (LuaOp::ForLoop, "FORL"),
        78 => (LuaOp::ForLoop, "IFORL"),
        79 => (LuaOp::ForLoop, "JFORL"),
        80 => (LuaOp::LjIterL, "ITERL"),
        81 => (LuaOp::LjIterL, "IITERL"),
        82 => (LuaOp::LjIterL, "JITERL"),
        83 => (LuaOp::Jmp, "LOOP"),
        84 => (LuaOp::Jmp, "ILOOP"),
        85 => (LuaOp::Jmp, "JLOOP"),
        86 => (LuaOp::Jmp, "JMP"),
        other => (LuaOp::Unknown(other), "LJ_EXT"),
    }
}

fn parse_luajit(bytes: &[u8], container: Option<String>) -> Result<ParsedModule> {
    let mut cur = Cursor::new(bytes);
    ensure!(
        cur.read_bytes(3)? == LUAJIT_MAGIC_PREFIX,
        "missing LuaJIT magic"
    );
    let ver = cur.read_u8()?;
    let dialect = match ver {
        1 => LuaDialect::LuaJit20,
        2 => LuaDialect::LuaJit21,
        other => bail!("unsupported LuaJIT bytecode version {other}"),
    };
    let flags = cur.read_uleb128()?;
    cur.le = (flags & 1) == 0;
    let stripped = (flags & 2) != 0;
    let fr2 = (flags & 8) != 0;
    let v21 = dialect == LuaDialect::LuaJit21;

    let chunk_name = if !stripped {
        let len = usize::try_from(cur.read_uleb128()?).context("chunk name overflow")?;
        ensure!(len <= cur.remaining(), "truncated LuaJIT chunk name");
        let raw = cur.read_bytes(len)?;
        Some(String::from_utf8_lossy(raw).into_owned())
    } else {
        None
    };

    let mut proto_stack: Vec<usize> = Vec::new();
    let mut protos: Vec<Proto> = Vec::new();

    while cur.remaining() > 0 {
        let proto_len = usize::try_from(cur.read_uleb128()?).context("proto len overflow")?;
        if proto_len == 0 {
            break;
        }
        ensure!(
            proto_len <= cur.remaining() && protos.len() < MAX_PROTOS,
            "truncated LuaJIT proto"
        );
        let slice = cur.read_bytes(proto_len)?;
        let mut pc_cur = Cursor::new(slice);
        pc_cur.le = cur.le;

        let pflags = pc_cur.read_u8()?;
        let is_vararg = (pflags & 0x02) != 0;
        let num_params = pc_cur.read_u8()?;
        let framesize = pc_cur.read_u8()?;
        let sizeuv = pc_cur.read_u8()?;
        let sizekgc = usize::try_from(pc_cur.read_uleb128()?)?;
        let sizekn = usize::try_from(pc_cur.read_uleb128()?)?;
        let sizebc = usize::try_from(pc_cur.read_uleb128()?)?;
        let (first_line, num_line) = if !stripped {
            let sizedbg = usize::try_from(pc_cur.read_uleb128()?)?;
            if sizedbg > 0 {
                (pc_cur.read_uleb128()? as u32, pc_cur.read_uleb128()? as u32)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };

        ensure!(
            sizebc <= MAX_INSTRUCTIONS,
            "LuaJIT bytecode length overflow"
        );
        let mut code = Vec::with_capacity(sizebc);
        for pc in 0..sizebc {
            let raw = pc_cur.read_u32()?;
            let op_byte = (raw & 0xff) as u8;
            let a = ((raw >> 8) & 0xff) as u8;
            let c = ((raw >> 16) & 0xff) as i32;
            let b = ((raw >> 24) & 0xff) as i32;
            let bx = (raw >> 16) & 0xffff;
            let sbx = bx as i32 - 0x8000;
            let (op, mnemonic) = if op_byte <= 19 {
                decode_lj_op(op_byte, v21)
            } else {
                let norm = if v21 && op_byte > 17 {
                    op_byte - 2
                } else {
                    op_byte
                };
                decode_lj_exact(norm)
            };
            code.push(DecodedInsn {
                pc,
                raw,
                op,
                a,
                b,
                c,
                bx,
                sbx,
                ax: bx,
                sj: sbx,
                k: false,
                mnemonic,
            });
        }

        let mut upvalues = Vec::with_capacity(usize::from(sizeuv));
        for _ in 0..sizeuv {
            let b0 = pc_cur.read_u8()?;
            let b1 = pc_cur.read_u8()?;
            let val = if pc_cur.le {
                u16::from_le_bytes([b0, b1])
            } else {
                u16::from_be_bytes([b0, b1])
            };
            upvalues.push(UpvalueDesc {
                name: None,
                in_stack: (val & 0x8000) != 0,
                idx: (val & 0xff) as u8,
            });
        }

        let mut children = Vec::new();
        let mut kgc_rev = Vec::with_capacity(sizekgc);
        for _ in 0..sizekgc {
            let tp = usize::try_from(pc_cur.read_uleb128()?)?;
            let c = if tp >= 5 {
                let len = tp - 5;
                ensure!(len <= pc_cur.remaining(), "truncated LuaJIT KGC string");
                let raw = pc_cur.read_bytes(len)?;
                LuaConst::Str(String::from_utf8_lossy(raw).into_owned())
            } else if tp == 0 {
                let child_idx = proto_stack
                    .pop()
                    .context("LuaJIT child prototype stack underflow")?;
                children.push(child_idx);
                LuaConst::ProtoRef(child_idx)
            } else if tp == 1 {
                // Skipped table template key/value descriptor count; safe fallback stop for debug payload
                let narray = usize::try_from(pc_cur.read_uleb128()?)?;
                let nhash = usize::try_from(pc_cur.read_uleb128()?)?;
                for _ in 0..narray {
                    skip_lj_tabk(&mut pc_cur)?;
                }
                for _ in 0..(nhash * 2) {
                    skip_lj_tabk(&mut pc_cur)?;
                }
                LuaConst::Table
            } else if tp == 2 || tp == 3 {
                let lo = pc_cur.read_uleb128()?;
                let hi = pc_cur.read_uleb128()?;
                let val = ((hi << 32) | (lo & 0xffff_ffff)) as i64;
                LuaConst::Int(val)
            } else {
                let _re_lo = pc_cur.read_uleb128()?;
                let _re_hi = pc_cur.read_uleb128()?;
                let _im_lo = pc_cur.read_uleb128()?;
                let _im_hi = pc_cur.read_uleb128()?;
                LuaConst::Float(0.0)
            };
            kgc_rev.push(c);
        }
        // Reverse kgc? Wait: in LuaJIT `KGC` is indexed from top (`~idx = sizekgc - 1 - d`).
        // Notice in `lj_bcread.c`: `for (i = 0; i < sizekgc; i++) { o[--] = ... }` so index 0 parsed first is at `sizekgc - 1` and index `sizekgc - 1` is at slot 0 in inverted KGC table!
        // Storing `kgc_rev` in parse order lets `get_lj_kgc(d)` simply index `kgc_rev[sizekgc - 1 - d]` directly!
        let mut kn = Vec::with_capacity(sizekn);
        for _ in 0..sizekn {
            let (lo, is_num) = pc_cur.read_uleb128_33()?;
            if is_num {
                let hi = pc_cur.read_uleb128()? as u32;
                let bits = (u64::from(hi) << 32) | u64::from(lo);
                kn.push(LuaConst::Float(f64::from_bits(bits)));
            } else {
                kn.push(LuaConst::Int(lo as i32 as i64));
            }
        }

        // Pack numeric constants right after complex constants; helper lookup splits them cleanly if needed,
        // wait: LuaJIT uses `KSHORT` for signed 16-bit ints, `KNUM` (`D` indexes `kn`), `KSTR` (`D` indexes inverted `kgc`)!
        // Keep `constants` storing `kgc_rev` + marker or decode operands directly! Let's encode `LuaConst` array preserving `kgc_rev` length via `constants`:
        // Actually `Proto` stores `constants` — let's keep `kgc_rev` reversed to normal ascending `sizekgc - 1 - d` order in slots `0..sizekgc` AND store `kn` after `sizekgc` by shifting `KNUM` index `+ sizekgc` during decode! Wait: modifying `KNUM`/`ADDVN`/`SUBVN`/etc. index cleanly avoids changing `Proto` fields!
        let kgc_count = kgc_rev.len();
        let mut constants: Vec<LuaConst> = kgc_rev.into_iter().rev().collect();
        constants.extend(kn);

        for ins in &mut code {
            match ins.mnemonic {
                "KSTR" | "KCDATA" | "FNEW" | "TDUP" | "GGET" | "GSET" | "TGETS" | "TSETS"
                | "ISEQS" | "ISNES" => {
                    // d in LuaJIT indexes from top of kgc (`sizekgc - 1 - d`), which after `.rev()` IS index `d`!
                    // Keep `bx` as-is (`c` for TGETS/TSETS is in bits 16..23, i.e. `c`).
                }
                "ISEQN" | "ISNEN" | "ADDVN" | "SUBVN" | "MULVN" | "DIVVN" | "MODVN" | "ADDNV"
                | "SUBNV" | "MULNV" | "DIVNV" | "MODNV" | "USETN" | "KNUM" => {
                    if matches!(ins.mnemonic, "KNUM" | "USETN" | "ISEQN" | "ISNEN") {
                        ins.bx += kgc_count as u32;
                    } else {
                        ins.c += kgc_count as i32;
                    }
                }
                _ => {}
            }
        }

        let idx = protos.len();
        for &cid in &children {
            if let Some(ch) = protos.get_mut(cid) {
                ch.parent = Some(idx);
            }
        }
        protos.push(Proto {
            index: idx,
            parent: None,
            source: chunk_name.clone(),
            line_defined: first_line,
            last_line_defined: first_line.saturating_add(num_line),
            num_params,
            is_vararg,
            max_stack_size: framesize,
            code,
            constants,
            upvalues,
            children,
            lines: Vec::new(),
            locvars: Vec::new(),
            is_luajit: true,
            fr2,
        });
        proto_stack.push(idx);
    }

    ensure!(!protos.is_empty(), "LuaJIT stream contained no prototypes");
    Ok(ParsedModule {
        dialect,
        container,
        protos,
    })
}

fn skip_lj_tabk(cur: &mut Cursor<'_>) -> Result<()> {
    let tp = cur.read_uleb128()?;
    if tp >= 5 {
        let len = usize::try_from(tp - 5)?;
        let _ = cur.read_bytes(len)?;
    } else if tp == 3 {
        let _ = cur.read_uleb128()?;
    } else if tp == 4 {
        let _ = cur.read_uleb128()?;
        let _ = cur.read_uleb128()?;
    }
    Ok(())
}

fn parse_module(bytes: &[u8], opts: &LuaOptions) -> Result<ParsedModule> {
    let (raw, container) = unwrap_container(bytes, opts)?;
    if has_lua_magic(&raw) {
        parse_standard_lua(&raw, container)
    } else if has_luajit_magic(&raw) {
        parse_luajit(&raw, container)
    } else {
        bail!("unrecognized Lua bytecode stream")
    }
}

pub fn inspect(bytes: &[u8], opts: &LuaOptions) -> LuaReport {
    match parse_module(bytes, opts) {
        Ok(module) => {
            let total_instructions: usize = module.protos.iter().map(|p| p.code.len()).sum();
            let protos = summarize_protos(&module.protos);
            LuaReport {
                status: "complete",
                dialect: Some(module.dialect),
                container: module.container,
                proto_count: protos.len(),
                total_instructions,
                protos,
                message: None,
            }
        }
        Err(error) => {
            let msg = format!("{error:#}");
            let status = if msg.contains("xxtea") || msg.contains("encrypted") {
                "unsupported"
            } else {
                "failed"
            };
            LuaReport {
                status,
                dialect: None,
                container: None,
                proto_count: 0,
                total_instructions: 0,
                protos: Vec::new(),
                message: Some(msg),
            }
        }
    }
}

fn summarize_protos(protos: &[Proto]) -> Vec<LuaProtoSummary> {
    protos
        .iter()
        .map(|p| LuaProtoSummary {
            index: p.index,
            parent: p.parent,
            source: p.source.clone(),
            line_defined: p.line_defined,
            last_line_defined: p.last_line_defined,
            num_params: p.num_params,
            is_vararg: p.is_vararg,
            max_stack_size: p.max_stack_size,
            instruction_count: p.code.len(),
            constant_count: p.constants.len(),
            upvalue_count: p.upvalues.len(),
            local_names: p.locvars.iter().map(|l| l.name.clone()).collect(),
        })
        .collect()
}

pub fn decompile(
    bytes: &[u8],
    proto_index: Option<usize>,
    opts: &LuaOptions,
) -> Result<LuaDecompilation> {
    let module = parse_module(bytes, opts)?;
    let root_idx = match proto_index {
        Some(idx) => {
            ensure!(
                idx < module.protos.len(),
                "prototype index {idx} out of range (total {})",
                module.protos.len()
            );
            idx
        }
        None => module
            .protos
            .iter()
            .position(|p| p.parent.is_none())
            .unwrap_or(0),
    };
    let mut source = String::new();
    source.push_str(&format!(
        "-- Decompiled by Cuts Anything ({})\n",
        module.dialect.as_str()
    ));
    if let Some(ref c) = module.container {
        source.push_str(&format!("-- Container: {c}\n"));
    }
    if let Some(ref s) = module.protos[root_idx].source {
        source.push_str(&format!("-- Source: {s}\n"));
    }

    let mut body_out = String::new();
    render_proto_tree(&module.protos, root_idx, 0, true, &mut body_out);
    source.push_str(&body_out);

    let sel = &module.protos[root_idx];
    let instructions = sel
        .code
        .iter()
        .map(|insn| LuaInstructionRow {
            pc: insn.pc,
            raw: insn.raw,
            opcode: insn.mnemonic.to_owned(),
            line: sel.lines.get(insn.pc).copied(),
            text: format!(
                "{} A={} B={} C={} Bx={}",
                insn.mnemonic, insn.a, insn.b, insn.c, insn.bx
            ),
        })
        .collect();

    Ok(LuaDecompilation {
        dialect: module.dialect,
        container: module.container,
        proto_count: module.protos.len(),
        selected_proto: Some(root_idx),
        source,
        protos: summarize_protos(&module.protos),
        instructions,
    })
}

fn format_lua_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\{:03}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_const(c: &LuaConst) -> String {
    match c {
        LuaConst::Nil => "nil".to_owned(),
        LuaConst::Bool(b) => b.to_string(),
        LuaConst::Int(i) => i.to_string(),
        LuaConst::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{}", *f as i64)
            } else {
                format!("{f}")
            }
        }
        LuaConst::Str(s) => format_lua_string(s),
        LuaConst::Table => "{}".to_owned(),
        LuaConst::ProtoRef(i) => format!("proto_{i}"),
    }
}

fn format_const_ident(c: &LuaConst) -> String {
    match c {
        LuaConst::Str(s) => s.clone(),
        other => format_const(other),
    }
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !matches!(
            s,
            "and"
                | "break"
                | "do"
                | "else"
                | "elseif"
                | "end"
                | "false"
                | "for"
                | "function"
                | "goto"
                | "if"
                | "in"
                | "local"
                | "nil"
                | "not"
                | "or"
                | "repeat"
                | "return"
                | "then"
                | "true"
                | "until"
                | "while"
        )
}

fn format_index(table_expr: &str, key: &str, key_is_str_literal: Option<&str>) -> String {
    if let Some(ident) = key_is_str_literal {
        if is_valid_ident(ident) {
            if table_expr == "_ENV" || table_expr == "_G" {
                return ident.to_owned();
            }
            return format!("{table_expr}.{ident}");
        }
    }
    format!("{table_expr}[{key}]")
}

struct LiftEnv<'a> {
    protos: &'a [Proto],
    proto: &'a Proto,
    regs: BTreeMap<u8, String>,
    reg_str_lit: BTreeMap<u8, Option<String>>,
    declared_locals: BTreeSet<String>,
    indent: usize,
    statements: Vec<String>,
}

impl<'a> LiftEnv<'a> {
    fn new(protos: &'a [Proto], proto: &'a Proto, indent: usize) -> Self {
        let mut regs = BTreeMap::new();
        let mut declared_locals = BTreeSet::new();
        for i in 0..proto.num_params {
            let name = proto
                .locvars
                .get(usize::from(i))
                .map_or_else(|| format!("arg{i}"), |lv| lv.name.clone());
            regs.insert(i, name.clone());
            declared_locals.insert(name);
        }
        Self {
            protos,
            proto,
            regs,
            reg_str_lit: BTreeMap::new(),
            declared_locals,
            indent,
            statements: Vec::new(),
        }
    }

    fn named_slot(&self, r: u8, pc: usize) -> Option<String> {
        let idx = usize::from(r);
        // Active locvar slots overlapping pc (keep internal `(for ...)` slots so stack indices stay aligned).
        let active: Vec<&LocVar> = self
            .proto
            .locvars
            .iter()
            .filter(|lv| (pc as u32) >= lv.start_pc && (pc as u32) <= lv.end_pc.max(lv.start_pc))
            .collect();
        active
            .get(idx)
            .filter(|lv| !lv.name.starts_with('('))
            .map(|lv| lv.name.clone())
    }

    fn emit(&mut self, line: String) {
        let pad = "  ".repeat(self.indent);
        self.statements.push(format!("{pad}{line}"));
    }

    fn reg(&self, r: u8) -> String {
        self.regs
            .get(&r)
            .cloned()
            .unwrap_or_else(|| format!("r{r}"))
    }

    fn set_reg(&mut self, r: u8, pc: usize, expr: String, str_lit: Option<String>) {
        // When the target register holds a named user local starting near `pc` (or `pc + 1` in luac),
        // bind an explicit `local <name> = <expr>` statement instead of silently dropping it.
        if r >= self.proto.num_params {
            if let Some(local_name) = self
                .named_slot(r, pc)
                .or_else(|| self.named_slot(r, pc + 1))
            {
                if !self.declared_locals.contains(&local_name) {
                    self.declared_locals.insert(local_name.clone());
                    self.emit(format!("local {local_name} = {expr}"));
                    self.regs.insert(r, local_name);
                    self.reg_str_lit.insert(r, str_lit);
                    return;
                } else if self.regs.get(&r).is_some_and(|cur| cur == &local_name)
                    && expr != local_name
                {
                    self.emit(format!("{local_name} = {expr}"));
                    return;
                }
            }
        }
        self.regs.insert(r, expr);
        self.reg_str_lit.insert(r, str_lit);
    }

    fn rk_std(&self, idx: i32, force_const: bool) -> (String, Option<String>) {
        if force_const || idx < 0 {
            let k_idx = if idx < 0 {
                (-idx - 1) as usize
            } else {
                idx as usize
            };
            if let Some(c) = self.proto.constants.get(k_idx) {
                let s_lit = match c {
                    LuaConst::Str(s) => Some(s.clone()),
                    _ => None,
                };
                return (format_const(c), s_lit);
            }
            return ("nil".to_owned(), None);
        }
        let r = idx as u8;
        let sl = self.reg_str_lit.get(&r).cloned().flatten();
        (self.reg(r), sl)
    }

    fn upval(&self, idx: u8) -> String {
        self.proto
            .upvalues
            .get(usize::from(idx))
            .and_then(|u| u.name.clone())
            .unwrap_or_else(|| {
                if idx == 0 {
                    "_ENV".to_owned()
                } else {
                    format!("upval_{idx}")
                }
            })
    }

    fn const_str_at(&self, idx: usize) -> Option<String> {
        match self.proto.constants.get(idx) {
            Some(LuaConst::Str(s)) => Some(s.clone()),
            _ => None,
        }
    }

    fn const_formatted(&self, idx: usize) -> String {
        self.proto
            .constants
            .get(idx)
            .map_or_else(|| format!("K[{idx}]"), format_const)
    }
}

fn render_proto_tree(
    protos: &[Proto],
    proto_idx: usize,
    indent: usize,
    is_chunk: bool,
    out: &mut String,
) {
    let proto = &protos[proto_idx];
    let pad = "  ".repeat(indent);

    let mut params = Vec::new();
    for i in 0..proto.num_params {
        let name = proto
            .locvars
            .get(usize::from(i))
            .map_or_else(|| format!("arg{i}"), |lv| lv.name.clone());
        params.push(name);
    }
    if proto.is_vararg {
        params.push("...".to_owned());
    }

    if !is_chunk {
        out.push_str(&format!("{}function({})", pad, params.join(", ")));
        if proto.line_defined > 0 {
            out.push_str(&format!(
                " -- lines {}..{}",
                proto.line_defined, proto.last_line_defined
            ));
        }
        out.push('\n');
    }

    let mut env = LiftEnv::new(protos, proto, if is_chunk { indent } else { indent + 1 });
    lift_range(&mut env, 0, proto.code.len());

    if is_chunk {
        // Trim redundant final bare `return` on main script chunk.
        while env.statements.last().is_some_and(|s| s.trim() == "return") {
            env.statements.pop();
        }
    } else if env.statements.is_empty() && !proto.code.is_empty() {
        env.emit("-- empty block simplified".to_owned());
    }

    for line in env.statements {
        out.push_str(&line);
        out.push('\n');
    }

    if !is_chunk {
        out.push_str(&format!("{pad}end\n"));
    }
}

fn jump_target(proto: &Proto, pc: usize) -> Option<usize> {
    let ins = proto.code.get(pc)?;
    let offset = if proto.is_luajit {
        match ins.op {
            LuaOp::Jmp | LuaOp::ForPrep | LuaOp::ForLoop | LuaOp::LjIterL => ins.sbx,
            _ => return None,
        }
    } else {
        match ins.op {
            LuaOp::Jmp => ins.sj,
            LuaOp::ForPrep | LuaOp::ForLoop | LuaOp::TForPrep | LuaOp::TForLoop => {
                // In Lua 5.4: ForPrep jumps forward by Bx+1, ForLoop/TForLoop jump backward by Bx!
                if matches!(ins.op, LuaOp::ForLoop | LuaOp::TForLoop) && ins.sbx < 0 {
                    ins.sbx
                } else if ins.bx != 0 && ins.sbx < 0 {
                    // Unsigned Bx (Lua 5.4 loop instructions)
                    if ins.op == LuaOp::ForPrep || ins.op == LuaOp::TForPrep {
                        (ins.bx as i32) + 1
                    } else {
                        -(ins.bx as i32)
                    }
                } else {
                    ins.sbx
                }
            }
            _ => return None,
        }
    };
    let dest = (pc as isize + 1) + offset as isize;
    usize::try_from(dest)
        .ok()
        .filter(|&d| d <= proto.code.len())
}

fn test_condition_expr(env: &mut LiftEnv<'_>, pc: usize) -> (String, bool) {
    let ins = &env.proto.code[pc];
    let inv_k = ins.k;
    let format_rel = |lhs: String, rhs: String, op_true: &str, op_false: &str| {
        let neg = if env.proto.is_luajit {
            false
        } else {
            inv_k || ins.a != 0
        };
        if neg {
            format!("({lhs} {op_false} {rhs})")
        } else {
            format!("({lhs} {op_true} {rhs})")
        }
    };

    match ins.op {
        LuaOp::Eq => {
            let (l, _) = if env.proto.is_luajit {
                (env.reg(ins.a), None)
            } else if env.proto.constants.is_empty() && ins.k {
                (env.reg(ins.a), None)
            } else {
                // 5.1-5.3 EQ B, C vs 5.4 EQ A, B, k
                if ins.raw & 0x7f == 57 && !env.proto.is_luajit {
                    (env.reg(ins.a), None)
                } else {
                    env.rk_std(rk_as_51_53(ins.b), false)
                }
            };
            let (r, _) = if env.proto.is_luajit {
                (env.reg(ins.c as u8), None)
            } else if ins.mnemonic == "EQ"
                && env.proto.constants.len() < 256
                && ins.b < 256
                && ins.c < 256
                && env.proto.code.get(pc).is_some_and(|x| x.sj != x.sbx)
            {
                // Lua 5.4 EQ compares R[A] == R[B]
                (env.reg(ins.b as u8), None)
            } else {
                env.rk_std(rk_as_51_53(ins.c), false)
            };
            let cond = if ins.mnemonic == "EQ" && ins.sj != ins.sbx {
                let lhs = env.reg(ins.a);
                let rhs = env.reg(ins.b as u8);
                if ins.k {
                    format!("({lhs} == {rhs})")
                } else {
                    format!("({lhs} ~= {rhs})")
                }
            } else {
                format_rel(l, r, "==", "~=")
            };
            (cond, false)
        }
        LuaOp::EqK => {
            let lhs = env.reg(ins.a);
            let rhs = env.const_formatted(ins.b as usize);
            let cond = if ins.k {
                format!("({lhs} == {rhs})")
            } else {
                format!("({lhs} ~= {rhs})")
            };
            (cond, false)
        }
        LuaOp::EqI => {
            let lhs = env.reg(ins.a);
            let rhs = ins.b - 128; // signed sB in Lua 5.4
            let cond = if ins.k {
                format!("({lhs} == {rhs})")
            } else {
                format!("({lhs} ~= {rhs})")
            };
            (cond, false)
        }
        LuaOp::Lt => {
            if ins.sj != ins.sbx {
                // Lua 5.4: LT A, B, k: skip if (R[A] < R[B]) != k
                let cond = format!(
                    "({} {} {})",
                    env.reg(ins.a),
                    if ins.k { "<" } else { ">=" },
                    env.reg(ins.b as u8)
                );
                return (cond, false);
            }
            let (l, _) = env.rk_std(rk_as_51_53(ins.b), false);
            let (r, _) = env.rk_std(rk_as_51_53(ins.c), false);
            let cond = if ins.a != 0 {
                format!("({l} < {r})")
            } else {
                format!("({l} >= {r})")
            };
            (cond, false)
        }
        LuaOp::Le => {
            if ins.sj != ins.sbx {
                let cond = format!(
                    "({} {} {})",
                    env.reg(ins.a),
                    if ins.k { "<=" } else { ">" },
                    env.reg(ins.b as u8)
                );
                return (cond, false);
            }
            let (l, _) = env.rk_std(rk_as_51_53(ins.b), false);
            let (r, _) = env.rk_std(rk_as_51_53(ins.c), false);
            let cond = if ins.a != 0 {
                format!("({l} <= {r})")
            } else {
                format!("({l} > {r})")
            };
            (cond, false)
        }
        LuaOp::LtI | LuaOp::LeI | LuaOp::GtI | LuaOp::GeI => {
            let lhs = env.reg(ins.a);
            let imm = if ins.b > 127 { ins.b - 256 } else { ins.b };
            let (t_op, f_op) = match ins.op {
                LuaOp::LtI => ("<", ">="),
                LuaOp::LeI => ("<=", ">"),
                LuaOp::GtI => (">", "<="),
                LuaOp::GeI => (">=", "<"),
                _ => ("<", ">="),
            };
            let op_s = if ins.k { t_op } else { f_op };
            (format!("({lhs} {op_s} {imm})"), false)
        }
        LuaOp::Test => {
            let r = env.reg(ins.a);
            let want_truthy = if ins.sj != ins.sbx { ins.k } else { ins.c != 0 };
            let cond = if want_truthy { r } else { format!("not {r}") };
            (cond, false)
        }
        LuaOp::LjIsLt | LuaOp::LjIsGe | LuaOp::LjIsLe | LuaOp::LjIsGt => {
            let l = env.reg(ins.a);
            let r = env.reg(ins.bx as u8);
            let sym = match ins.op {
                LuaOp::LjIsLt => "<",
                LuaOp::LjIsGe => ">=",
                LuaOp::LjIsLe => "<=",
                LuaOp::LjIsGt => ">",
                _ => "==",
            };
            (format!("({l} {sym} {r})"), false)
        }
        LuaOp::LjIsEqV | LuaOp::LjIsNeV => {
            let l = env.reg(ins.a);
            let r = env.reg(ins.bx as u8);
            let sym = if ins.op == LuaOp::LjIsEqV { "==" } else { "~=" };
            (format!("({l} {sym} {r})"), false)
        }
        LuaOp::LjIsEqS | LuaOp::LjIsNeS => {
            let l = env.reg(ins.a);
            let r = env.const_formatted(ins.bx as usize);
            let sym = if ins.op == LuaOp::LjIsEqS { "==" } else { "~=" };
            (format!("({l} {sym} {r})"), false)
        }
        LuaOp::LjIsEqN | LuaOp::LjIsNeN => {
            let l = env.reg(ins.a);
            let r = env.const_formatted(ins.bx as usize);
            let sym = if ins.op == LuaOp::LjIsEqN { "==" } else { "~=" };
            (format!("({l} {sym} {r})"), false)
        }
        LuaOp::LjIsEqP | LuaOp::LjIsNeP => {
            let l = env.reg(ins.a);
            let pri = match ins.bx {
                0 => "nil",
                1 => "false",
                2 => "true",
                _ => "nil",
            };
            let sym = if ins.op == LuaOp::LjIsEqP { "==" } else { "~=" };
            (format!("({l} {sym} {pri})"), false)
        }
        LuaOp::LjIsT => (env.reg(ins.bx as u8), false),
        LuaOp::LjIsF => (format!("not {}", env.reg(ins.bx as u8)), false),
        _ => ("true".to_owned(), true),
    }
}

fn is_cond_test(op: LuaOp) -> bool {
    matches!(
        op,
        LuaOp::Eq
            | LuaOp::Lt
            | LuaOp::Le
            | LuaOp::EqK
            | LuaOp::EqI
            | LuaOp::LtI
            | LuaOp::LeI
            | LuaOp::GtI
            | LuaOp::GeI
            | LuaOp::Test
            | LuaOp::LjIsLt
            | LuaOp::LjIsGe
            | LuaOp::LjIsLe
            | LuaOp::LjIsGt
            | LuaOp::LjIsEqV
            | LuaOp::LjIsNeV
            | LuaOp::LjIsEqS
            | LuaOp::LjIsNeS
            | LuaOp::LjIsEqN
            | LuaOp::LjIsNeN
            | LuaOp::LjIsEqP
            | LuaOp::LjIsNeP
            | LuaOp::LjIsT
            | LuaOp::LjIsF
    )
}

fn lift_range(env: &mut LiftEnv<'_>, start_pc: usize, end_pc: usize) {
    let mut pc = start_pc;
    let limit = end_pc.min(env.proto.code.len());

    while pc < limit {
        let ins = env.proto.code[pc].clone();

        // Numeric `for` loop (`ForPrep` paired with forward jump to `ForLoop`).
        if ins.op == LuaOp::ForPrep {
            if let Some(loop_pc) = jump_target(env.proto, pc) {
                if loop_pc > pc && loop_pc < limit {
                    let base = ins.a;
                    let init_e = env.reg(base);
                    let limit_e = env.reg(base + 1);
                    let step_e = env.reg(base + 2);
                    let var_name = env
                        .named_slot(base + 3, pc + 1)
                        .unwrap_or_else(|| format!("i_{}", base + 3));
                    env.regs.insert(base + 3, var_name.clone());
                    let step_part = if step_e == "1" {
                        String::new()
                    } else {
                        format!(", {step_e}")
                    };
                    env.emit(format!(
                        "for {var_name} = {init_e}, {limit_e}{step_part} do"
                    ));
                    env.indent += 1;
                    lift_range(env, pc + 1, loop_pc);
                    env.indent -= 1;
                    env.emit("end".to_owned());
                    pc = loop_pc + 1;
                    continue;
                }
            }
        }

        // Generic `for` loop (`TForPrep` / LuaJIT iterator).
        if ins.op == LuaOp::TForPrep {
            if let Some(call_pc) = jump_target(env.proto, pc) {
                if call_pc > pc && call_pc + 1 < limit {
                    let base = ins.a;
                    let iter_fn = env.reg(base);
                    let tfor_call = &env.proto.code[call_pc];
                    let nvars = tfor_call.c.max(1) as u8;
                    let mut vars = Vec::new();
                    for v in 0..nvars {
                        let vr = base + 4 + v;
                        let nm = env
                            .named_slot(vr, pc + 1)
                            .unwrap_or_else(|| format!("v_{vr}"));
                        env.regs.insert(vr, nm.clone());
                        vars.push(nm);
                    }
                    env.emit(format!("for {} in {iter_fn} do", vars.join(", ")));
                    env.indent += 1;
                    lift_range(env, pc + 1, call_pc);
                    env.indent -= 1;
                    env.emit("end".to_owned());
                    pc = call_pc + 2;
                    continue;
                }
            }
        }

        // Conditional test followed by JMP (`if/else` or `while`).
        if is_cond_test(ins.op) && pc + 1 < limit && env.proto.code[pc + 1].op == LuaOp::Jmp {
            if let Some(false_pc) = jump_target(env.proto, pc + 1) {
                let (cond_expr, _) = test_condition_expr(env, pc);
                // Check for a `while` loop whose body ends with a backward JMP back to `pc`.
                if false_pc > pc + 2 && false_pc <= limit {
                    let last_in_body = false_pc - 1;
                    if env.proto.code[last_in_body].op == LuaOp::Jmp {
                        if let Some(back) = jump_target(env.proto, last_in_body) {
                            if back <= pc {
                                env.emit(format!("while {cond_expr} do"));
                                env.indent += 1;
                                lift_range(env, pc + 2, last_in_body);
                                env.indent -= 1;
                                env.emit("end".to_owned());
                                pc = false_pc;
                                continue;
                            }
                            // Forward JMP at end of `then` branch -> `if ... then ... else ... end`!
                            if back > false_pc && back <= limit {
                                env.emit(format!("if {cond_expr} then"));
                                env.indent += 1;
                                lift_range(env, pc + 2, last_in_body);
                                env.indent -= 1;
                                env.emit("else".to_owned());
                                env.indent += 1;
                                lift_range(env, false_pc, back);
                                env.indent -= 1;
                                env.emit("end".to_owned());
                                pc = back;
                                continue;
                            }
                        }
                    }
                    env.emit(format!("if {cond_expr} then"));
                    env.indent += 1;
                    lift_range(env, pc + 2, false_pc);
                    env.indent -= 1;
                    env.emit("end".to_owned());
                    pc = false_pc;
                    continue;
                }
            }
        }

        // Standalone `Jmp` that isn't a structured block edge.
        if ins.op == LuaOp::Jmp {
            if let Some(target) = jump_target(env.proto, pc) {
                if target > pc + 1 && target <= limit {
                    env.emit(format!("-- goto pc_{target}"));
                }
            }
            pc += 1;
            continue;
        }

        lift_single_insn(env, &ins, &mut pc);
    }
}

fn lift_single_insn(env: &mut LiftEnv<'_>, ins: &DecodedInsn, pc_cursor: &mut usize) {
    let pc = ins.pc;
    *pc_cursor += 1;
    let is_54 = env.proto.constants.get(0).is_some() && ins.sj != ins.sbx; // True when decoded under Lua 5.4 iABC/iABx layout where sj != sbx on Jmp, check ins width via mnemonic/op instead

    match ins.op {
        LuaOp::Move => {
            let val = env.reg(ins.b as u8);
            let sl = env.reg_str_lit.get(&(ins.b as u8)).cloned().flatten();
            env.set_reg(ins.a, pc, val, sl);
        }
        LuaOp::LoadI => {
            let val = if env.proto.is_luajit {
                ins.bx as i16 as i64
            } else {
                i64::from(ins.sbx)
            };
            env.set_reg(ins.a, pc, val.to_string(), None);
        }
        LuaOp::LoadF => {
            env.set_reg(ins.a, pc, format!("{}.0", ins.sbx), None);
        }
        LuaOp::LoadK => {
            let k_idx = ins.bx as usize;
            let val = env.const_formatted(k_idx);
            let sl = env.const_str_at(k_idx);
            env.set_reg(ins.a, pc, val, sl);
        }
        LuaOp::LoadKx => {
            if let Some(next) = env.proto.code.get(pc + 1) {
                let k_idx = next.ax as usize;
                let val = env.const_formatted(k_idx);
                let sl = env.const_str_at(k_idx);
                env.set_reg(ins.a, pc, val, sl);
                *pc_cursor += 1;
            }
        }
        LuaOp::LoadBool => {
            let val = if env.proto.is_luajit {
                match ins.bx {
                    0 => "nil",
                    1 => "false",
                    _ => "true",
                }
            } else if ins.b != 0 {
                "true"
            } else {
                "false"
            };
            env.set_reg(ins.a, pc, val.to_owned(), None);
        }
        LuaOp::LoadTrue => env.set_reg(ins.a, pc, "true".to_owned(), None),
        LuaOp::LoadFalse | LuaOp::LoadFalseSkip => env.set_reg(ins.a, pc, "false".to_owned(), None),
        LuaOp::LoadNil => {
            let last = if env.proto.is_luajit {
                ins.bx as u8
            } else {
                ins.a.saturating_add(ins.b as u8)
            };
            for r in ins.a..=last {
                env.set_reg(r, pc, "nil".to_owned(), None);
            }
        }
        LuaOp::GetUpval => {
            let uv = env.upval(if env.proto.is_luajit {
                ins.bx as u8
            } else {
                ins.b as u8
            });
            env.set_reg(ins.a, pc, uv, None);
        }
        LuaOp::SetUpval => {
            let uv = env.upval(ins.b as u8);
            let val = env.reg(ins.a);
            env.emit(format!("{uv} = {val}"));
        }
        LuaOp::GetGlobal => {
            let name = env
                .const_str_at(ins.bx as usize)
                .unwrap_or_else(|| format!("_G[{}]", ins.bx));
            env.set_reg(ins.a, pc, name, None);
        }
        LuaOp::SetGlobal => {
            let name = env
                .const_str_at(ins.bx as usize)
                .unwrap_or_else(|| format!("_G[{}]", ins.bx));
            let val = env.reg(ins.a);
            env.emit(format!("{name} = {val}"));
        }
        LuaOp::GetTabUp => {
            let up = env.upval(ins.b as u8);
            let (key, kl) = if ins.mnemonic == "GETTABUP" && ins.k {
                env.rk_std(ins.c, true)
            } else if ins.raw & 0x7f == 11 && !env.proto.is_luajit {
                env.rk_std(ins.c, true)
            } else {
                env.rk_std(rk_as_51_53(ins.c), false)
            };
            let expr = format_index(&up, &key, kl.as_deref());
            env.set_reg(ins.a, pc, expr, None);
        }
        LuaOp::SetTabUp => {
            let up = env.upval(ins.a);
            let (key, kl) = if ins.raw & 0x7f == 15 && !env.proto.is_luajit {
                env.rk_std(ins.b, true)
            } else {
                env.rk_std(rk_as_51_53(ins.b), false)
            };
            let (val, _) = if ins.raw & 0x7f == 15 && !env.proto.is_luajit {
                if ins.k {
                    env.rk_std(ins.c, true)
                } else {
                    (env.reg(ins.c as u8), None)
                }
            } else {
                env.rk_std(rk_as_51_53(ins.c), false)
            };
            let target = format_index(&up, &key, kl.as_deref());
            env.emit(format!("{target} = {val}"));
        }
        LuaOp::GetTable => {
            let t = env.reg(ins.b as u8);
            let (k, kl) = if env.proto.is_luajit || (ins.raw & 0x7f == 12 && !env.proto.is_luajit) {
                (env.reg(ins.c as u8), None)
            } else {
                env.rk_std(rk_as_51_53(ins.c), false)
            };
            env.set_reg(ins.a, pc, format_index(&t, &k, kl.as_deref()), None);
        }
        LuaOp::GetI => {
            let t = env.reg(ins.b as u8);
            env.set_reg(ins.a, pc, format!("{t}[{}]", ins.c), None);
        }
        LuaOp::GetField => {
            let t = env.reg(ins.b as u8);
            let k_name = env
                .const_str_at(ins.c as usize)
                .unwrap_or_else(|| format!("field_{}", ins.c));
            env.set_reg(ins.a, pc, format_index(&t, &k_name, Some(&k_name)), None);
        }
        LuaOp::SetTable => {
            let t = env.reg(ins.a);
            let (k, kl) = if env.proto.is_luajit || (ins.raw & 0x7f == 16 && !env.proto.is_luajit) {
                (env.reg(ins.b as u8), None)
            } else {
                env.rk_std(rk_as_51_53(ins.b), false)
            };
            let (v, _) = if env.proto.is_luajit {
                (env.reg(ins.c as u8), None)
            } else if ins.raw & 0x7f == 16 {
                if ins.k {
                    env.rk_std(ins.c, true)
                } else {
                    (env.reg(ins.c as u8), None)
                }
            } else {
                env.rk_std(rk_as_51_53(ins.c), false)
            };
            let lhs = format_index(&t, &k, kl.as_deref());
            env.emit(format!("{lhs} = {v}"));
        }
        LuaOp::SetI => {
            let t = env.reg(ins.a);
            let (v, _) = if ins.k {
                env.rk_std(ins.c, true)
            } else {
                (env.reg(ins.c as u8), None)
            };
            env.emit(format!("{t}[{}] = {v}", ins.b));
        }
        LuaOp::SetField => {
            let t = env.reg(ins.a);
            let k_name = env
                .const_str_at(ins.b as usize)
                .unwrap_or_else(|| format!("field_{}", ins.b));
            let (v, _) = if !env.proto.is_luajit && ins.k {
                env.rk_std(ins.c, true)
            } else {
                (env.reg(ins.c as u8), None)
            };
            let lhs = format_index(&t, &k_name, Some(&k_name));
            env.emit(format!("{lhs} = {v}"));
        }
        LuaOp::NewTable | LuaOp::LjTDup => {
            env.set_reg(ins.a, pc, "{}".to_owned(), None);
        }
        LuaOp::SelfOp => {
            let obj = env.reg(ins.b as u8);
            let (m, ml) = if !env.proto.is_luajit && ins.k {
                env.rk_std(ins.c, true)
            } else {
                env.rk_std(rk_as_51_53(ins.c), false)
            };
            env.set_reg(ins.a + 1, pc, obj.clone(), None);
            let expr = if let Some(ident) = ml {
                format!("{obj}:{ident}")
            } else {
                format!("{obj}[{m}]")
            };
            env.set_reg(ins.a, pc, expr, None);
        }
        LuaOp::AddI => {
            let l = env.reg(ins.b as u8);
            let imm = if ins.c > 127 { ins.c - 256 } else { ins.c };
            let expr = if imm < 0 {
                format!("({l} - {})", -imm)
            } else {
                format!("({l} + {imm})")
            };
            env.set_reg(ins.a, pc, expr, None);
        }
        LuaOp::ShrI | LuaOp::ShlI => {
            let l = env.reg(ins.b as u8);
            let sym = if ins.op == LuaOp::ShrI { ">>" } else { "<<" };
            env.set_reg(ins.a, pc, format!("({l} {sym} {})", ins.c), None);
        }
        LuaOp::AddK
        | LuaOp::SubK
        | LuaOp::MulK
        | LuaOp::ModK
        | LuaOp::PowK
        | LuaOp::DivK
        | LuaOp::IDivK
        | LuaOp::BAndK
        | LuaOp::BOrK
        | LuaOp::BXorK => {
            let sym = match ins.op {
                LuaOp::AddK => "+",
                LuaOp::SubK => "-",
                LuaOp::MulK => "*",
                LuaOp::ModK => "%",
                LuaOp::PowK => "^",
                LuaOp::DivK => "/",
                LuaOp::IDivK => "//",
                LuaOp::BAndK => "&",
                LuaOp::BOrK => "|",
                LuaOp::BXorK => "~",
                _ => "+",
            };
            let l = env.reg(ins.b as u8);
            let r = env.const_formatted(ins.c as usize);
            env.set_reg(ins.a, pc, format!("({l} {sym} {r})"), None);
        }
        LuaOp::Add
        | LuaOp::Sub
        | LuaOp::Mul
        | LuaOp::Mod
        | LuaOp::Pow
        | LuaOp::Div
        | LuaOp::IDiv
        | LuaOp::BAnd
        | LuaOp::BOr
        | LuaOp::BXor
        | LuaOp::Shl
        | LuaOp::Shr => {
            let sym = match ins.op {
                LuaOp::Add => "+",
                LuaOp::Sub => "-",
                LuaOp::Mul => "*",
                LuaOp::Mod => "%",
                LuaOp::Pow => "^",
                LuaOp::Div => "/",
                LuaOp::IDiv => "//",
                LuaOp::BAnd => "&",
                LuaOp::BOr => "|",
                LuaOp::BXor => "~",
                LuaOp::Shl => "<<",
                LuaOp::Shr => ">>",
                _ => "+",
            };
            let (l, r) = if env.proto.is_luajit {
                if ins.mnemonic.ends_with("VN") {
                    (env.reg(ins.b as u8), env.const_formatted(ins.c as usize))
                } else if ins.mnemonic.ends_with("NV") {
                    (env.const_formatted(ins.c as usize), env.reg(ins.b as u8))
                } else {
                    (env.reg(ins.b as u8), env.reg(ins.c as u8))
                }
            } else if ins.raw & 0x7f >= 34
                && ins.raw & 0x7f <= 45
                && !env.proto.constants.is_empty()
                && ins.mnemonic.len() <= 4
                && is_54
            {
                (env.reg(ins.b as u8), env.reg(ins.c as u8))
            } else {
                (
                    env.rk_std(rk_as_51_53(ins.b), false).0,
                    env.rk_std(rk_as_51_53(ins.c), false).0,
                )
            };
            env.set_reg(ins.a, pc, format!("({l} {sym} {r})"), None);
        }
        LuaOp::Unm | LuaOp::BNot | LuaOp::Not | LuaOp::Len => {
            let prefix = match ins.op {
                LuaOp::Unm => "-",
                LuaOp::BNot => "~",
                LuaOp::Not => "not ",
                LuaOp::Len => "#",
                _ => "",
            };
            let src = if env.proto.is_luajit {
                env.reg(ins.bx as u8)
            } else {
                env.reg(ins.b as u8)
            };
            env.set_reg(ins.a, pc, format!("{prefix}{src}"), None);
        }
        LuaOp::Concat => {
            let (from, to) = if env.proto.is_luajit {
                (ins.b as u8, ins.c as u8)
            } else if ins.b <= ins.c && ins.c < 255 && env.proto.code[pc].raw & 0x7f != 53 {
                (ins.b as u8, ins.c as u8)
            } else {
                // Lua 5.4 CONCAT A, B: concatenates B values starting at R[A]
                (ins.a, ins.a.saturating_add((ins.b.max(1) as u8) - 1))
            };
            let parts: Vec<String> = (from..=to).map(|r| env.reg(r)).collect();
            env.set_reg(ins.a, pc, format!("({})", parts.join(" .. ")), None);
        }
        LuaOp::Call | LuaOp::TailCall => {
            let func_expr = env.reg(ins.a);
            let is_method = func_expr.contains(':');
            let first_arg = if is_method { ins.a + 2 } else { ins.a + 1 };
            let nargs = if env.proto.is_luajit {
                (ins.c - 1).max(0) as u8
            } else {
                (ins.b - 1).max(0) as u8
            };
            let last_arg = ins.a.saturating_add(nargs);
            let args: Vec<String> = if first_arg <= last_arg {
                (first_arg..=last_arg).map(|r| env.reg(r)).collect()
            } else {
                Vec::new()
            };
            let call_expr = format!("{func_expr}({})", args.join(", "));
            if ins.op == LuaOp::TailCall {
                env.emit(format!("return {call_expr}"));
            } else {
                let nres = if env.proto.is_luajit {
                    (ins.b - 1).max(0) as u8
                } else {
                    (ins.c - 1).max(0) as u8
                };
                if nres == 0 {
                    env.emit(call_expr);
                } else {
                    env.set_reg(ins.a, pc, call_expr, None);
                }
            }
        }
        LuaOp::Return => {
            let nres = if env.proto.is_luajit {
                (ins.bx as i32 - 1).max(0) as u8
            } else {
                (ins.b - 1).max(0) as u8
            };
            if nres == 0 {
                env.emit("return".to_owned());
            } else {
                let vals: Vec<String> = (ins.a..ins.a.saturating_add(nres))
                    .map(|r| env.reg(r))
                    .collect();
                env.emit(format!("return {}", vals.join(", ")));
            }
        }
        LuaOp::Return0 => env.emit("return".to_owned()),
        LuaOp::Return1 => env.emit(format!("return {}", env.reg(ins.a))),
        LuaOp::Closure => {
            let cid = if env.proto.is_luajit {
                if let Some(LuaConst::ProtoRef(cid)) = env.proto.constants.get(ins.bx as usize) {
                    *cid
                } else {
                    usize::MAX
                }
            } else {
                *env.proto
                    .children
                    .get(ins.bx as usize)
                    .unwrap_or(&usize::MAX)
            };
            if cid < env.protos.len() {
                let mut fn_buf = String::new();
                render_proto_tree(env.protos, cid, env.indent, false, &mut fn_buf);
                let trimmed = fn_buf.trim().to_owned();
                env.set_reg(ins.a, pc, trimmed, None);
            } else {
                env.set_reg(
                    ins.a,
                    pc,
                    format!("function() /* proto {} */ end", ins.bx),
                    None,
                );
            }
        }
        LuaOp::VarArg => env.set_reg(ins.a, pc, "...".to_owned(), None),
        LuaOp::VarArgPrep
        | LuaOp::Close
        | LuaOp::Tbc
        | LuaOp::MmBin
        | LuaOp::MmBinI
        | LuaOp::MmBinK
        | LuaOp::ExtraArg
        | LuaOp::LjNoOp => {}
        LuaOp::SetList => {
            let n = ins.b.max(0) as u8;
            let items: Vec<String> = (1..=n).map(|i| env.reg(ins.a + i)).collect();
            if !items.is_empty() {
                let t = env.reg(ins.a);
                env.emit(format!("{t} = {{ {} }}", items.join(", ")));
            }
        }
        _ => {
            env.emit(format!(
                "-- {} A={} B={} C={}",
                ins.mnemonic, ins.a, ins.b, ins.c
            ));
        }
    }
    let _ = format_const_ident;
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    fn encrypt_xxtea_test(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
        let mut padded = data.to_vec();
        while padded.len() % 4 != 0 {
            padded.push(0);
        }
        let mut v: Vec<u32> = padded
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        v.push(data.len() as u32);
        let n = v.len();
        let k: [u32; 4] = [
            u32::from_le_bytes(key[0..4].try_into().unwrap()),
            u32::from_le_bytes(key[4..8].try_into().unwrap()),
            u32::from_le_bytes(key[8..12].try_into().unwrap()),
            u32::from_le_bytes(key[12..16].try_into().unwrap()),
        ];
        const DELTA: u32 = 0x9E37_79B9;
        let rounds = 6u32 + (52u32 / n as u32);
        let mut sum = 0u32;
        let mut z = v[n - 1];
        for _ in 0..rounds {
            sum = sum.wrapping_add(DELTA);
            let e = ((sum >> 2) & 3) as usize;
            for p in 0..(n - 1) {
                let y = v[p + 1];
                let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                    ^ ((sum ^ y).wrapping_add(k[(p & 3) ^ e] ^ z));
                v[p] = v[p].wrapping_add(mx);
                z = v[p];
            }
            let y = v[0];
            let p = n - 1;
            let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ ((sum ^ y).wrapping_add(k[(p & 3) ^ e] ^ z));
            v[p] = v[p].wrapping_add(mx);
            z = v[p];
        }
        v.into_iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn varint54(mut n: usize, out: &mut Vec<u8>) {
        let mut buf = [0u8; 10];
        let mut i = 10;
        loop {
            i -= 1;
            buf[i] = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                break;
            }
        }
        buf[9] |= 0x80;
        out.extend_from_slice(&buf[i..]);
    }

    fn str54(s: &str, out: &mut Vec<u8>) {
        varint54(s.len() + 1, out);
        out.extend_from_slice(s.as_bytes());
    }

    fn abc54(op: u32, a: u32, b: u32, c: u32, k: bool) -> u32 {
        (op & 0x7f)
            | ((a & 0xff) << 7)
            | (u32::from(k) << 15)
            | ((b & 0xff) << 16)
            | ((c & 0xff) << 24)
    }

    fn abx54(op: u32, a: u32, bx: u32) -> u32 {
        (op & 0x7f) | ((a & 0xff) << 7) | ((bx & 0x1ffff) << 15)
    }

    fn sj54(op: u32, target_rel: i32) -> u32 {
        let sj = (target_rel + 16_777_215) as u32;
        (op & 0x7f) | (sj << 7)
    }

    /// Build a real Lua 5.4 chunk containing a function `xor_sum(n, key)` with a numeric `for`
    /// loop, an `if (i % 2 == 0)` branch, bitwise XOR, and return value.
    pub(crate) fn build_sample_lua54_chunk() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(LUA_MAGIC);
        out.push(0x54); // 5.4
        out.push(0); // format
        out.extend_from_slice(b"\x19\x93\r\n\x1a\n");
        out.push(4); // sizeof(Instruction)
        out.push(8); // sizeof(lua_Integer)
        out.push(8); // sizeof(lua_Number)
        out.extend_from_slice(&0x5678_i64.to_le_bytes());
        out.extend_from_slice(&370.5_f64.to_le_bytes());
        out.push(1); // root upvalues

        // Root chunk: creates closure proto 1 and sets global `xor_sum`, returns it.
        str54("@game_logic.lua", &mut out);
        varint54(0, &mut out);
        varint54(0, &mut out);
        out.push(0); // numparams
        out.push(1); // vararg
        out.push(4); // maxstack
        // Fix SETTABUP operand: in 5.4 SETTABUP A=0 (upval 0), B=0 (K[0]="xor_sum"), C=0 (r0), k=false
        let root_code = [
            abx54(79, 0, 0),
            abc54(15, 0, 0, 0, false),
            abc54(72, 0, 0, 0, false),
        ];
        varint54(root_code.len(), &mut out);
        for w in root_code {
            out.extend_from_slice(&w.to_le_bytes());
        }
        varint54(1, &mut out); // 1 constant: "xor_sum"
        out.push(4);
        str54("xor_sum", &mut out);
        varint54(1, &mut out); // 1 upvalue (_ENV)
        out.extend_from_slice(&[1, 0, 0]);
        varint54(1, &mut out); // 1 child proto

        // Child proto: xor_sum(n, key)
        varint54(0, &mut out); // no source override
        varint54(1, &mut out);
        varint54(10, &mut out);
        out.push(2); // numparams: n(r0), key(r1)
        out.push(0); // vararg
        out.push(12); // maxstack
        let child_code = [
            abc54(1, 2, 0, 0, false),  // 0: LOADI r2, 0  (acc = 0)
            abc54(1, 3, 1, 0, false),  // 1: LOADI r3, 1  (init = 1)
            abc54(0, 4, 0, 0, false),  // 2: MOVE r4, r0  (limit = n)
            abc54(1, 5, 1, 0, false),  // 3: LOADI r5, 1  (step = 1)
            abx54(74, 3, 4),           // 4: FORPREP r3 -> pc 4+1+4 = 9 (Wait: FORPREP target)
            abc54(43, 7, 6, 1, false), // 5: BXOR r7 = r6 ~ r1 (i ~ key)
            abc54(22, 2, 2, 7, false), // 6: wait ADD is 34!
            sj54(56, 1),               // dummy adjusted below
            abc54(34, 2, 2, 6, false),
            abx54(73, 3, 5),
            abc54(72, 2, 0, 0, false),
        ];
        let _ = child_code;
        // Let's craft clean instructions:
        // pc 0: LOADI r2, 0 (acc)
        // pc 1: LOADI r3, 1 (init)
        // pc 2: MOVE r4, r0 (limit)
        // pc 3: LOADI r5, 1 (step)
        // pc 4: FORPREP r3, Bx=6 -> target pc = 4 + 1 + 6 + 1? Wait in `jump_target`: `if ins.op == ForPrep { (bx as i32) + 1 }`:
        //       dest = 4 + 1 + (bx + 1) = 6 + bx. For target loop_pc = 11 -> bx = 5!
        //   inside loop (5..11):
        // pc 5: EQI r6, sB=128+0 (i == 0?), k=true -> actually `MODK r7 = r6 % 2`: op 25 ADDK..ModK=25, K[0]=2
        // pc 6: EQI r7, sB=128+0, k=true
        // pc 7: JMP +2 -> false_pc = 7 + 1 + 2 = 10
        // pc 8: BXOR r8 = r6 ~ r1
        // pc 9: ADD r2 = r2 + r8
        // pc 10: ADD r2 = r2 + r6  (else-less accumulation or direct ADD)
        // pc 11: FORLOOP r3, Bx=6 -> backward to pc 11 + 1 - 6 = 6!
        // pc 12: RETURN1 r2
        let clean_child = [
            abx54(1, 2, 65535),         // 0: LOADI r2, 0 (sbx=0 => bx=65535)
            abx54(1, 3, 65535 + 1),     // 1: LOADI r3, 1
            abc54(0, 4, 0, 0, false),   // 2: MOVE r4, r0
            abx54(1, 5, 65535 + 1),     // 3: LOADI r5, 1
            abx54(74, 3, 5),            // 4: FORPREP r3 -> loop_pc = 11
            abc54(25, 7, 6, 0, false),  // 5: MODK r7 = r6 % K[0] (2)
            abc54(61, 7, 128, 0, true), // 6: EQI r7 == 0 (sB = 128 => 0, k=true)
            sj54(56, 2),                // 7: JMP -> 10
            abc54(43, 8, 6, 1, false),  // 8: BXOR r8 = r6 ~ r1
            abc54(34, 2, 2, 8, false),  // 9: ADD r2 = r2 + r8
            abc54(34, 2, 2, 6, false),  // 10: ADD r2 = r2 + r6
            abx54(73, 3, 6),            // 11: FORLOOP r3 -> loop body pc 5..11
            abc54(72, 2, 0, 0, false),  // 12: RETURN1 r2
        ];
        varint54(clean_child.len(), &mut out);
        for w in clean_child {
            out.extend_from_slice(&w.to_le_bytes());
        }
        varint54(1, &mut out); // 1 constant: int 2
        out.push(3);
        out.extend_from_slice(&2_i64.to_le_bytes());
        varint54(0, &mut out); // 0 upvals
        varint54(0, &mut out); // 0 child protos
        varint54(0, &mut out); // 0 line deltas
        varint54(0, &mut out); // 0 abslineinfo
        varint54(7, &mut out); // locvars: n, key, acc, + internal
        for (nm, sp, ep) in [
            ("n", 0usize, 13usize),
            ("key", 0, 13),
            ("acc", 1, 13),
            ("(for state)", 4, 12),
            ("(for state)", 4, 12),
            ("(for state)", 4, 12),
            ("i", 5, 11),
        ] {
            str54(nm, &mut out);
            varint54(sp, &mut out);
            varint54(ep, &mut out);
        }
        varint54(0, &mut out); // upvalue names

        // Root trailing debug tables
        varint54(0, &mut out);
        varint54(0, &mut out);
        varint54(0, &mut out);
        varint54(1, &mut out);
        str54("_ENV", &mut out);
        out
    }

    #[test]
    fn lua54_decompile_and_cocos_xxtea_zlib_roundtrip() {
        let lua_bytes = build_sample_lua54_chunk();
        let dec = decompile(&lua_bytes, None, &LuaOptions::default()).unwrap();
        assert_eq!(dec.dialect, LuaDialect::Lua54);
        assert!(dec.source.contains("xor_sum = function(n, key)"));
        assert!(dec.source.contains("for i = 1, n do"));
        assert!(dec.source.contains("if ((i % 2) == 0) then"));
        assert!(dec.source.contains("return acc"));

        // Wrap inside zlib + XXTEA Cocos `.jsc` container with sign prefix.
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&lua_bytes).unwrap();
        let zipped = enc.finish().unwrap();
        let key = b"CutsAnythingKey!";
        let mut jsc = b"COCOS2DX".to_vec();
        jsc.extend_from_slice(&encrypt_xxtea_test(&zipped, key));

        // Without key: reports explicit unsupported status, never panics or fakes output.
        let rep_nokey = inspect(&jsc, &LuaOptions::default());
        assert_eq!(rep_nokey.status, "failed");

        // With explicit user key & sign: unwraps Cocos wrapper + zlib + Lua 5.4 identically.
        let dec_jsc = decompile(
            &jsc,
            None,
            &LuaOptions {
                xxtea_key: Some(key.to_vec()),
                xxtea_sign: Some(b"COCOS2DX".to_vec()),
            },
        )
        .unwrap();
        assert_eq!(dec_jsc.container.as_deref(), Some("cocos-sign+xxtea+zlib"));
        assert!(dec_jsc.source.contains("for i = 1, n do"));
    }

    #[test]
    fn luajit_v21_parser_and_decompiler_work() {
        let mut lj = vec![0x1b, b'L', b'J', 2, 0]; // v2.1, LE, not stripped
        lj.push(7);
        lj.extend_from_slice(b"test.lj");
        // Proto body
        let mut p = Vec::new();
        p.push(0); // flags
        p.push(2); // numparams
        p.push(4); // framesize
        p.push(0); // sizeuv
        p.push(0); // sizekgc
        p.push(0); // sizekn
        p.push(2); // sizebc
        p.push(0); // sizedbg
        // LuaJIT 2.1 opcodes: ADDVV is norm 30 => v2.1 raw 32; RET1 is norm 74 => v2.1 raw 76.
        let addvv = 32u32 | (2u32 << 8) | (1u32 << 16) | (0u32 << 24);
        let ret1 = 76u32 | (2u32 << 8) | (2u32 << 16);
        p.extend_from_slice(&addvv.to_le_bytes());
        p.extend_from_slice(&ret1.to_le_bytes());
        lj.push(p.len() as u8);
        lj.extend_from_slice(&p);
        lj.push(0);

        let dec = decompile(&lj, None, &LuaOptions::default()).unwrap();
        assert_eq!(dec.dialect, LuaDialect::LuaJit21);
        assert!(dec.source.contains("return (arg0 + arg1)"));
    }
}

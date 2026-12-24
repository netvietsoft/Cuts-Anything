//! Pure-Rust Bounded LLVM 3.7 Bitstream & IR Reader for DirectX `DXIL` (SM6)
//! and Apple `metallib` (`AIR`).
//!
//! Supports:
//! - Raw LLVM Bitcode (`BC\xc0\xde`) & Apple Bitcode Wrapper (`0x0B17_C0DE`).
//! - Full LLVM Bitstream framing: `END_BLOCK (0)`, `ENTER_SUBBLOCK (1)`,
//!   `DEFINE_ABBREV (2)` (`Literal`, `Fixed`, `VBR`, `Array`, `Char6`, `Blob`),
//!   `UNABBREV_RECORD (3)`, and persistent `BLOCKINFO_BLOCK (0)`.
//! - `MODULE_BLOCK (8)`: `TYPE_BLOCK_ID_NEW (17)`, `CONSTANTS_BLOCK_ID (11)`,
//!   `VALUE_SYMTAB_BLOCK_ID (14)`, `STRTAB_BLOCK_ID (23)`, `FUNCTION_BLOCK_ID (12)`
//!   (LLVM 3.7 relative value numbering), and `METADATA_BLOCK_ID (15)`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::BTreeMap;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const LLVM_BC_MAGIC: &[u8; 4] = b"BC\xc0\xde";
pub const APPLE_BC_WRAPPER_MAGIC: u32 = 0x0B17_C0DE;

pub const MAX_BITCODE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BLOCK_DEPTH: usize = 16;
pub const MAX_RECORDS: usize = 500_000;
pub const MAX_TYPES: usize = 65_536;
pub const MAX_CONSTANTS: usize = 131_072;
pub const MAX_VALUES_PER_FN: usize = 131_072;
pub const MAX_ABBREVS_PER_BLOCK: usize = 4_096;

pub const BLOCKINFO_BLOCK_ID: u32 = 0;
pub const MODULE_BLOCK_ID: u32 = 8;
pub const CONSTANTS_BLOCK_ID: u32 = 11;
pub const FUNCTION_BLOCK_ID: u32 = 12;
pub const VALUE_SYMTAB_BLOCK_ID: u32 = 14;
pub const METADATA_BLOCK_ID: u32 = 15;
pub const TYPE_BLOCK_ID_NEW: u32 = 17;
pub const STRTAB_BLOCK_ID: u32 = 23;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlvmType {
    Void,
    Half,
    Float,
    Double,
    Integer(u32),
    Vector {
        elem: u32,
        count: u32,
    },
    Array {
        elem: u32,
        len: u64,
    },
    Struct {
        name: Option<String>,
        fields: Vec<u32>,
        packed: bool,
    },
    Pointer {
        elem: u32,
        addr_space: u32,
    },
    Function {
        ret: u32,
        params: Vec<u32>,
        vararg: bool,
    },
    Metadata,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LlvmConst {
    Int(i64),
    Float(f64),
    Null,
    Undef,
    Bytes(Vec<u8>),
    Aggregate(Vec<u64>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlvmInstruction {
    pub opcode: String,
    pub code: u32,
    pub operands: Vec<u64>,
    pub raw_blob: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlvmFunction {
    pub name: String,
    pub type_id: u32,
    pub num_blocks: usize,
    pub instructions: Vec<LlvmInstruction>,
    pub call_targets: Vec<String>,
    pub air_stage: Option<String>,
    pub air_args: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DxilResourceBinding {
    pub name: String,
    pub class: String,
    pub slot: u32,
    pub space: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlvmModule {
    pub wrapped: bool,
    pub records_parsed: usize,
    pub blocks_entered: usize,
    pub types: Vec<LlvmType>,
    pub constants: Vec<LlvmConst>,
    pub symbols: BTreeMap<u64, String>,
    pub metadata_strings: Vec<String>,
    pub functions: Vec<LlvmFunction>,
    pub dxil_shader_model: Option<String>,
    pub dxil_resources: Vec<DxilResourceBinding>,
    pub air_intrinsics: Vec<String>,
    pub dx_intrinsics: Vec<String>,
}

#[derive(Debug, Clone)]
enum AbbrevOp {
    Literal(u64),
    Fixed(u8),
    Vbr(u8),
    Array(Box<AbbrevOp>),
    Char6,
    Blob,
}

#[derive(Debug, Clone)]
struct Abbrev {
    ops: Vec<AbbrevOp>,
}

/// Safe LSB-first bit-level cursor over an LLVM Bitstream.
pub struct BitCursor<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
    bit_end: usize,
}

impl<'a> BitCursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            bit_pos: 0,
            bit_end: bytes.len().saturating_mul(8),
        }
    }

    pub fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    pub fn remaining_bits(&self) -> usize {
        self.bit_end.saturating_sub(self.bit_pos)
    }

    pub fn read_bits(&mut self, width: u8) -> Result<u64> {
        ensure!(width <= 64, "bit read width > 64");
        if width == 0 {
            return Ok(0);
        }
        ensure!(
            self.remaining_bits() >= usize::from(width),
            "unexpected EOF in LLVM bitstream"
        );
        let mut out = 0u64;
        let mut taken = 0u8;
        while taken < width {
            let byte_ix = self.bit_pos / 8;
            let bit_off = (self.bit_pos % 8) as u8;
            let avail = 8 - bit_off;
            let want = (width - taken).min(avail);
            let mask = (1u16 << want) - 1;
            let bits = (u16::from(self.bytes[byte_ix]) >> bit_off) & mask;
            out |= u64::from(bits) << taken;
            self.bit_pos += usize::from(want);
            taken += want;
        }
        Ok(out)
    }

    pub fn read_vbr(&mut self, width: u8) -> Result<u64> {
        ensure!((1..=32).contains(&width), "invalid VBR width {width}");
        let cont_bit = 1u64 << (width - 1);
        let data_mask = cont_bit - 1;
        let mut val = 0u64;
        let mut shift = 0u32;
        for _ in 0..16 {
            let chunk = self.read_bits(width)?;
            let piece = chunk & data_mask;
            if shift < 64 {
                val |= piece.checked_shl(shift).unwrap_or(0);
            }
            if (chunk & cont_bit) == 0 {
                return Ok(val);
            }
            shift = shift.saturating_add(u32::from(width - 1));
        }
        bail!("VBR integer exceeded safe chunk limit");
    }

    pub fn align_32(&mut self) -> Result<()> {
        let rem = self.bit_pos % 32;
        if rem != 0 {
            let skip = 32 - rem;
            ensure!(
                self.remaining_bits() >= skip,
                "truncated 32-bit alignment in bitstream"
            );
            self.bit_pos += skip;
        }
        Ok(())
    }

    pub fn read_char6(v: u64) -> char {
        match v & 0x3F {
            0..=25 => (b'a' + (v as u8)) as char,
            26..=51 => (b'A' + (v as u8 - 26)) as char,
            52..=61 => (b'0' + (v as u8 - 52)) as char,
            62 => '.',
            _ => '_',
        }
    }

    fn read_blob(&mut self, len: usize) -> Result<Vec<u8>> {
        self.align_32()?;
        let start_byte = self.bit_pos / 8;
        let end_byte = start_byte
            .checked_add(len)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| anyhow::anyhow!("truncated Blob in LLVM bitstream"))?;
        let data = self.bytes[start_byte..end_byte].to_vec();
        self.bit_pos = end_byte.saturating_mul(8);
        self.align_32()?;
        Ok(data)
    }
}

fn read_abbrev_def(cur: &mut BitCursor<'_>) -> Result<Abbrev> {
    let num_ops = cur.read_vbr(5)? as usize;
    ensure!(num_ops <= 64, "DEFINE_ABBREV exceeds 64 operands");
    let mut ops = Vec::with_capacity(num_ops);
    let mut i = 0usize;
    while i < num_ops {
        let is_lit = cur.read_bits(1)? != 0;
        if is_lit {
            let v = cur.read_vbr(8)?;
            ops.push(AbbrevOp::Literal(v));
        } else {
            let enc = cur.read_bits(3)?;
            match enc {
                1 => {
                    let w = cur.read_vbr(5)? as u8;
                    ops.push(AbbrevOp::Fixed(w.min(64)));
                }
                2 => {
                    let w = (cur.read_vbr(5)? as u8).clamp(1, 32);
                    ops.push(AbbrevOp::Vbr(w));
                }
                3 => {
                    // Array consumes the following operand encoding.
                    if i + 1 < num_ops {
                        i += 1;
                        let elem_lit = cur.read_bits(1)? != 0;
                        let elem = if elem_lit {
                            AbbrevOp::Literal(cur.read_vbr(8)?)
                        } else {
                            match cur.read_bits(3)? {
                                1 => AbbrevOp::Fixed((cur.read_vbr(5)? as u8).min(64)),
                                2 => AbbrevOp::Vbr((cur.read_vbr(5)? as u8).clamp(1, 32)),
                                4 => AbbrevOp::Char6,
                                _ => AbbrevOp::Vbr(6),
                            }
                        };
                        ops.push(AbbrevOp::Array(Box::new(elem)));
                    }
                }
                4 => ops.push(AbbrevOp::Char6),
                5 => ops.push(AbbrevOp::Blob),
                _ => ops.push(AbbrevOp::Vbr(6)),
            }
        }
        i += 1;
    }
    Ok(Abbrev { ops })
}

fn read_abbrev_record(
    cur: &mut BitCursor<'_>,
    ab: &Abbrev,
) -> Result<(u32, Vec<u64>, Option<Vec<u8>>)> {
    let mut vals = Vec::new();
    let mut blob = None;
    for op in &ab.ops {
        match op {
            AbbrevOp::Literal(v) => vals.push(*v),
            AbbrevOp::Fixed(w) => vals.push(cur.read_bits(*w)?),
            AbbrevOp::Vbr(w) => vals.push(cur.read_vbr(*w)?),
            AbbrevOp::Char6 => vals.push(u64::from(BitCursor::read_char6(cur.read_bits(6)?) as u8)),
            AbbrevOp::Array(elem) => {
                let len = cur.read_vbr(6)? as usize;
                ensure!(len <= 65_536, "abbrev array exceeds safe bound");
                for _ in 0..len {
                    match elem.as_ref() {
                        AbbrevOp::Literal(v) => vals.push(*v),
                        AbbrevOp::Fixed(w) => vals.push(cur.read_bits(*w)?),
                        AbbrevOp::Vbr(w) => vals.push(cur.read_vbr(*w)?),
                        AbbrevOp::Char6 => {
                            vals.push(u64::from(BitCursor::read_char6(cur.read_bits(6)?) as u8))
                        }
                        _ => vals.push(cur.read_vbr(6)?),
                    }
                }
            }
            AbbrevOp::Blob => {
                let len = cur.read_vbr(6)? as usize;
                ensure!(len <= 16 * 1024 * 1024, "abbrev blob exceeds 16 MiB");
                blob = Some(cur.read_blob(len)?);
            }
        }
    }
    let code = vals.first().copied().unwrap_or(0) as u32;
    let operands = if vals.len() > 1 {
        vals[1..].to_vec()
    } else {
        Vec::new()
    };
    Ok((code, operands, blob))
}

fn func_opcode_name(code: u32) -> &'static str {
    match code {
        2 => "binop",
        3 => "cast",
        10 => "ret",
        11 => "br",
        12 => "switch",
        16 => "phi",
        19 => "alloca",
        20 => "load",
        24 => "store",
        26 => "extractvalue",
        27 => "insertvalue",
        28 => "cmp2",
        29 => "select",
        34 => "call",
        43 => "gep",
        _ => "op",
    }
}

/// Decode zigzag-encoded signed VBR integer (`CONSTANTS_BLOCK` code 4).
fn decode_signed_vbr(v: u64) -> i64 {
    if (v & 1) == 0 {
        (v >> 1) as i64
    } else {
        -((v >> 1) as i64) - 1
    }
}

struct BlockFrame {
    block_id: u32,
    abbrev_len: u8,
    end_bit: usize,
    abbrevs: Vec<Abbrev>,
    info_bid: u32,
}

/// Parse an LLVM 3.7 Bitcode module (`BC\xc0\xde` or Apple wrapper `0x0B17_C0DE`).
pub fn parse_module(input: &[u8]) -> Result<LlvmModule> {
    ensure!(
        input.len() <= MAX_BITCODE_BYTES,
        "LLVM bitcode exceeds 64 MiB limit"
    );
    ensure!(input.len() >= 4, "LLVM bitcode too short");

    let (wrapped, stream) =
        if u32::from_le_bytes([input[0], input[1], input[2], input[3]]) == APPLE_BC_WRAPPER_MAGIC {
            ensure!(input.len() >= 20, "truncated Apple bitcode wrapper");
            let off = u32::from_le_bytes(input[8..12].try_into().unwrap()) as usize;
            let sz = u32::from_le_bytes(input[12..16].try_into().unwrap()) as usize;
            let end = off
                .checked_add(sz)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| anyhow::anyhow!("invalid Apple bitcode wrapper slice"))?;
            (true, &input[off..end])
        } else {
            (false, input)
        };
    ensure!(
        stream.len() >= 4 && &stream[..4] == LLVM_BC_MAGIC,
        "invalid LLVM bitcode magic (expected BC\\xc0\\xde)"
    );

    let mut module = LlvmModule {
        wrapped,
        ..LlvmModule::default()
    };
    // Also harvest ASCII DXIL/AIR symbol strings directly for metadata correlation.
    harvest_intrinsic_strings(stream, &mut module);

    let mut cur = BitCursor::new(&stream[4..]);
    let mut global_abbrevs: BTreeMap<u32, Vec<Abbrev>> = BTreeMap::new();
    let mut stack: Vec<BlockFrame> = vec![BlockFrame {
        block_id: 0xFFFF_FFFF,
        abbrev_len: 2,
        end_bit: cur.bit_end,
        abbrevs: Vec::new(),
        info_bid: 0,
    }];
    let mut pending_struct_name: Option<String> = None;
    let mut cur_fn: Option<LlvmFunction> = None;

    while !stack.is_empty() && module.records_parsed < MAX_RECORDS {
        let abbrev_len = stack.last().unwrap().abbrev_len;
        if cur.remaining_bits() < usize::from(abbrev_len) {
            break;
        }
        let ab_id = cur.read_bits(abbrev_len)? as usize;
        match ab_id {
            0 => {
                // END_BLOCK
                cur.align_32()?;
                let finished = stack.pop().unwrap();
                if finished.block_id == FUNCTION_BLOCK_ID
                    && let Some(fn_info) = cur_fn.take()
                {
                    module.functions.push(fn_info);
                }
            }
            1 => {
                // ENTER_SUBBLOCK
                ensure!(
                    stack.len() < MAX_BLOCK_DEPTH,
                    "LLVM bitstream nesting exceeds MAX_BLOCK_DEPTH"
                );
                let block_id = cur.read_vbr(8)? as u32;
                let new_ab_len = (cur.read_vbr(4)? as u8).clamp(2, 32);
                cur.align_32()?;
                let block_words = cur.read_bits(32)? as usize;
                let block_bits = block_words.saturating_mul(32);
                let end_bit = cur.bit_pos().saturating_add(block_bits).min(cur.bit_end);
                let inherited = global_abbrevs.get(&block_id).cloned().unwrap_or_default();
                module.blocks_entered += 1;
                if block_id == FUNCTION_BLOCK_ID {
                    cur_fn = Some(LlvmFunction {
                        name: format!("fn_{}", module.functions.len()),
                        ..LlvmFunction::default()
                    });
                }
                stack.push(BlockFrame {
                    block_id,
                    abbrev_len: new_ab_len,
                    end_bit,
                    abbrevs: inherited,
                    info_bid: 0,
                });
            }
            2 => {
                // DEFINE_ABBREV
                let def = read_abbrev_def(&mut cur)?;
                let top = stack.last_mut().unwrap();
                if top.block_id == BLOCKINFO_BLOCK_ID && top.info_bid != 0 {
                    let list = global_abbrevs.entry(top.info_bid).or_default();
                    if list.len() < MAX_ABBREVS_PER_BLOCK {
                        list.push(def);
                    }
                } else if top.abbrevs.len() < MAX_ABBREVS_PER_BLOCK {
                    top.abbrevs.push(def);
                }
            }
            _ => {
                let (code, ops, blob) = if ab_id == 3 {
                    // UNABBREV_RECORD
                    let code = cur.read_vbr(6)? as u32;
                    let nops = cur.read_vbr(6)? as usize;
                    ensure!(nops <= 65_536, "unabbrev record operand count too large");
                    let mut v = Vec::with_capacity(nops.min(1024));
                    for _ in 0..nops {
                        v.push(cur.read_vbr(6)?);
                    }
                    (code, v, None)
                } else {
                    let idx = ab_id - 4;
                    let ab = stack
                        .last()
                        .and_then(|f| f.abbrevs.get(idx))
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("unknown abbrev id {ab_id}"))?;
                    read_abbrev_record(&mut cur, &ab)?
                };
                module.records_parsed += 1;
                let cur_bid = stack.last().unwrap().block_id;
                match cur_bid {
                    BLOCKINFO_BLOCK_ID => {
                        if code == 1
                            && let Some(&bid) = ops.first()
                        {
                            stack.last_mut().unwrap().info_bid = bid as u32;
                        }
                    }
                    TYPE_BLOCK_ID_NEW => {
                        if module.types.len() < MAX_TYPES {
                            handle_type_record(
                                code,
                                &ops,
                                &mut pending_struct_name,
                                &mut module.types,
                            );
                        }
                    }
                    CONSTANTS_BLOCK_ID => {
                        if module.constants.len() < MAX_CONSTANTS {
                            handle_const_record(code, &ops, &mut module.constants);
                        }
                    }
                    VALUE_SYMTAB_BLOCK_ID => {
                        if code == 1 && ops.len() >= 2 {
                            let vid = ops[0];
                            let s: String = ops[1..].iter().map(|&c| (c as u8) as char).collect();
                            module.symbols.insert(vid, s);
                        }
                    }
                    STRTAB_BLOCK_ID => {
                        if let Some(b) = blob {
                            for part in b.split(|&x| x == 0) {
                                if !part.is_empty()
                                    && let Ok(s) = std::str::from_utf8(part)
                                {
                                    module.metadata_strings.push(s.to_owned());
                                }
                            }
                        }
                    }
                    METADATA_BLOCK_ID => {
                        if code == 1 {
                            // METADATA_STRING
                            let raw_s: Vec<u8> = if let Some(b) = blob {
                                b
                            } else {
                                ops.iter().map(|&v| v as u8).collect()
                            };
                            if let Ok(s) = std::str::from_utf8(&raw_s)
                                && !s.is_empty()
                            {
                                module.metadata_strings.push(s.to_owned());
                            }
                        }
                    }
                    FUNCTION_BLOCK_ID => {
                        if let Some(ref mut f) = cur_fn
                            && f.instructions.len() < MAX_VALUES_PER_FN
                        {
                            if code == 1
                                && let Some(&nb) = ops.first()
                            {
                                // DECLAREBLOCKS
                                f.num_blocks = nb as usize;
                            } else {
                                f.instructions.push(LlvmInstruction {
                                    opcode: func_opcode_name(code).to_owned(),
                                    code,
                                    operands: ops,
                                    raw_blob: blob,
                                });
                            }
                        }
                    }
                    _ => {}
                }
                if cur.bit_pos() > stack.last().unwrap().end_bit {
                    let finished = stack.pop().unwrap();
                    if finished.block_id == FUNCTION_BLOCK_ID
                        && let Some(fn_info) = cur_fn.take()
                    {
                        module.functions.push(fn_info);
                    }
                }
            }
        }
    }
    if let Some(fn_info) = cur_fn.take() {
        module.functions.push(fn_info);
    }

    // Resolve DXIL shader model & AIR stage hints from parsed metadata strings.
    for ms in &module.metadata_strings {
        if matches!(ms.as_str(), "ps" | "vs" | "cs" | "gs" | "hs" | "ds" | "lib") {
            module
                .dxil_shader_model
                .get_or_insert_with(|| format!("{ms}_6_0"));
        } else if ms.starts_with("dx.op.") && !module.dx_intrinsics.contains(ms) {
            module.dx_intrinsics.push(ms.clone());
        } else if ms.starts_with("air.") && !module.air_intrinsics.contains(ms) {
            module.air_intrinsics.push(ms.clone());
        }
    }
    Ok(module)
}

fn handle_type_record(
    code: u32,
    ops: &[u64],
    pending_name: &mut Option<String>,
    types: &mut Vec<LlvmType>,
) {
    match code {
        2 => types.push(LlvmType::Void),
        3 => types.push(LlvmType::Float),
        4 => types.push(LlvmType::Double),
        7 => types.push(LlvmType::Integer(ops.first().copied().unwrap_or(32) as u32)),
        8 => types.push(LlvmType::Pointer {
            elem: ops.first().copied().unwrap_or(0) as u32,
            addr_space: ops.get(1).copied().unwrap_or(0) as u32,
        }),
        10 => types.push(LlvmType::Half),
        11 => types.push(LlvmType::Array {
            len: ops.first().copied().unwrap_or(0),
            elem: ops.get(1).copied().unwrap_or(0) as u32,
        }),
        12 => types.push(LlvmType::Vector {
            count: ops.first().copied().unwrap_or(0) as u32,
            elem: ops.get(1).copied().unwrap_or(0) as u32,
        }),
        16 => types.push(LlvmType::Metadata),
        19 => {
            // STRUCT_NAME
            let s: String = ops.iter().map(|&c| (c as u8) as char).collect();
            *pending_name = Some(s);
        }
        18 | 20 => {
            // STRUCT_ANON / STRUCT_NAMED
            let packed = ops.first().copied().unwrap_or(0) != 0;
            let fields = if ops.len() > 1 {
                ops[1..].iter().map(|&x| x as u32).collect()
            } else {
                Vec::new()
            };
            types.push(LlvmType::Struct {
                name: if code == 20 {
                    pending_name.take()
                } else {
                    None
                },
                fields,
                packed,
            });
        }
        21 => {
            // FUNCTION
            let vararg = ops.first().copied().unwrap_or(0) != 0;
            let ret = ops.get(1).copied().unwrap_or(0) as u32;
            let params = if ops.len() > 2 {
                ops[2..].iter().map(|&x| x as u32).collect()
            } else {
                Vec::new()
            };
            types.push(LlvmType::Function {
                ret,
                params,
                vararg,
            });
        }
        _ => {}
    }
}

fn handle_const_record(code: u32, ops: &[u64], consts: &mut Vec<LlvmConst>) {
    match code {
        2 => consts.push(LlvmConst::Null),
        3 => consts.push(LlvmConst::Undef),
        4 => {
            let v = ops.first().copied().unwrap_or(0);
            consts.push(LlvmConst::Int(decode_signed_vbr(v)));
        }
        6 => {
            let raw = ops.first().copied().unwrap_or(0) as u32;
            consts.push(LlvmConst::Float(f64::from(f32::from_bits(raw))));
        }
        7 => consts.push(LlvmConst::Aggregate(ops.to_vec())),
        12 => consts.push(LlvmConst::Bytes(ops.iter().map(|&x| x as u8).collect())),
        _ => {}
    }
}

fn harvest_intrinsic_strings(bytes: &[u8], module: &mut LlvmModule) {
    let mut i = 0usize;
    while i + 5 < bytes.len() {
        if (bytes[i..].starts_with(b"dx.op.") || bytes[i..].starts_with(b"air."))
            && let Some(end) = bytes[i..bytes.len().min(i + 96)]
                .iter()
                .position(|&b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_'))
        {
            if let Ok(s) = std::str::from_utf8(&bytes[i..i + end]) {
                if s.starts_with("dx.op.") && !module.dx_intrinsics.iter().any(|x| x == s) {
                    module.dx_intrinsics.push(s.to_owned());
                } else if s.starts_with("air.") && !module.air_intrinsics.iter().any(|x| x == s) {
                    module.air_intrinsics.push(s.to_owned());
                }
            }
            i += end.max(1);
            continue;
        }
        i += 1;
    }
}

/// Map a Microsoft DXIL opcode number (`@dx.op.*` arg 0) to its HLSL SM6 equivalent.
pub fn dxil_opcode_to_hlsl(op: u32) -> &'static str {
    match op {
        4 => "LoadInput",
        5 => "StoreOutput",
        6..=33 => "unary_math",
        35..=40 => "binary_math",
        46..=48 => "mad",
        54 => "dot2",
        55 => "dot3",
        56 => "dot4",
        57 => "CreateHandle",
        59 => "CBufferLoadLegacy",
        60..=65 => "Sample",
        66 => "TextureLoad",
        67 => "TextureStore",
        68 => "BufferLoad",
        69 => "BufferStore",
        78 => "InterlockedOp",
        79 => "InterlockedCompareExchange",
        80 => "GroupMemoryBarrierWithGroupSync",
        93 => "SV_DispatchThreadID",
        94 => "SV_GroupID",
        95 => "SV_GroupThreadID",
        96 => "SV_GroupIndex",
        110 => "WaveIsFirstLane",
        111 => "WaveGetLaneIndex",
        115 => "WaveActiveAllEqual",
        119 => "WaveActiveSum",
        122 => "WaveReadLaneFirst",
        139 => "RawBufferLoad",
        140 => "RawBufferStore",
        216 => "AnnotateHandle",
        217 => "CreateHandleFromBinding",
        _ => "dx_op",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u64,
        bits: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }
        fn write_bits(&mut self, val: u64, width: u8) {
            self.cur |= val << self.bits;
            self.bits += width;
            while self.bits >= 8 {
                self.bytes.push((self.cur & 0xFF) as u8);
                self.cur >>= 8;
                self.bits -= 8;
            }
        }
        fn write_vbr(&mut self, mut val: u64, width: u8) {
            let cont = 1u64 << (width - 1);
            let mask = cont - 1;
            loop {
                let mut chunk = val & mask;
                val >>= width - 1;
                if val != 0 {
                    chunk |= cont;
                }
                self.write_bits(chunk, width);
                if val == 0 {
                    break;
                }
            }
        }
        fn align_32(&mut self) {
            while self.bits > 0 {
                self.bytes.push((self.cur & 0xFF) as u8);
                self.cur = 0;
                self.bits = 0;
            }
            while !self.bytes.len().is_multiple_of(4) {
                self.bytes.push(0);
            }
        }
    }

    #[test]
    fn parses_valid_llvm_bitstream_module_type_const_and_function_blocks() {
        let mut bw = BitWriter::new();
        // ENTER_SUBBLOCK MODULE_BLOCK(8), abbrev_len=4
        bw.write_bits(1, 2);
        bw.write_vbr(8, 8);
        bw.write_vbr(4, 4);
        bw.align_32();
        let len_pos = bw.bytes.len();
        bw.write_bits(0, 32); // placeholder words

        // ENTER_SUBBLOCK TYPE_BLOCK_ID_NEW(17), abbrev_len=4
        bw.write_bits(1, 4);
        bw.write_vbr(17, 8);
        bw.write_vbr(4, 4);
        bw.align_32();
        let tlen_pos = bw.bytes.len();
        bw.write_bits(0, 32);
        // UNABBREV: FLOAT (code=3, 0 ops)
        bw.write_bits(3, 4);
        bw.write_vbr(3, 6);
        bw.write_vbr(0, 6);
        // UNABBREV: INTEGER 32 (code=7, 1 op=32)
        bw.write_bits(3, 4);
        bw.write_vbr(7, 6);
        bw.write_vbr(1, 6);
        bw.write_vbr(32, 6);
        // END_BLOCK TYPE
        bw.write_bits(0, 4);
        bw.align_32();
        let twords = ((bw.bytes.len() - tlen_pos - 4) / 4) as u32;
        bw.bytes[tlen_pos..tlen_pos + 4].copy_from_slice(&twords.to_le_bytes());

        // ENTER_SUBBLOCK CONSTANTS_BLOCK(11), abbrev_len=4
        bw.write_bits(1, 4);
        bw.write_vbr(11, 8);
        bw.write_vbr(4, 4);
        bw.align_32();
        let clen_pos = bw.bytes.len();
        bw.write_bits(0, 32);
        // INT zigzag(42) -> 84 (code=4)
        bw.write_bits(3, 4);
        bw.write_vbr(4, 6);
        bw.write_vbr(1, 6);
        bw.write_vbr(84, 6);
        bw.write_bits(0, 4);
        bw.align_32();
        let cwords = ((bw.bytes.len() - clen_pos - 4) / 4) as u32;
        bw.bytes[clen_pos..clen_pos + 4].copy_from_slice(&cwords.to_le_bytes());

        // ENTER_SUBBLOCK FUNCTION_BLOCK(12), abbrev_len=4
        bw.write_bits(1, 4);
        bw.write_vbr(12, 8);
        bw.write_vbr(4, 4);
        bw.align_32();
        let flen_pos = bw.bytes.len();
        bw.write_bits(0, 32);
        // DECLAREBLOCKS=1
        bw.write_bits(3, 4);
        bw.write_vbr(1, 6);
        bw.write_vbr(1, 6);
        bw.write_vbr(1, 6);
        // INST_RET (code=10, 0 ops)
        bw.write_bits(3, 4);
        bw.write_vbr(10, 6);
        bw.write_vbr(0, 6);
        bw.write_bits(0, 4);
        bw.align_32();
        let fwords = ((bw.bytes.len() - flen_pos - 4) / 4) as u32;
        bw.bytes[flen_pos..flen_pos + 4].copy_from_slice(&fwords.to_le_bytes());

        // END_BLOCK MODULE
        bw.write_bits(0, 4);
        bw.align_32();
        let mwords = ((bw.bytes.len() - len_pos - 4) / 4) as u32;
        bw.bytes[len_pos..len_pos + 4].copy_from_slice(&mwords.to_le_bytes());

        let mut bc = LLVM_BC_MAGIC.to_vec();
        bc.extend_from_slice(&bw.bytes);

        let parsed = parse_module(&bc).unwrap();
        assert_eq!(parsed.types.len(), 2);
        assert_eq!(parsed.types[0], LlvmType::Float);
        assert_eq!(parsed.types[1], LlvmType::Integer(32));
        assert_eq!(parsed.constants, vec![LlvmConst::Int(42)]);
        assert_eq!(parsed.functions.len(), 1);
        assert_eq!(parsed.functions[0].instructions[0].opcode, "ret");
        assert_eq!(dxil_opcode_to_hlsl(119), "WaveActiveSum");
    }
}

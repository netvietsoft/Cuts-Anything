//! Bounded CPython `.pyc` header, marshal v2/v3/v4, and bytecode inventory parser.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::pyc_ops::{self, PycDecodedInstruction};

/// Maximum size accepted for standalone `.pyc` inspection and pseudocode building.
pub const MAX_PYC_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of instructions returned per page from `code_instructions`.
pub const MAX_INSTRUCTIONS_PAGE: usize = 512;
/// Maximum number of code objects returned per page from `inspect_pyc`.
pub const MAX_CODES_PAGE: usize = 256;

const MAX_MARSHAL_DEPTH: usize = 64;
const MAX_MARSHAL_OBJECTS: usize = 131_072;
const MAX_COLLECTION_LEN: usize = 65_536;
const MAX_STRING_BYTES: usize = 16 * 1024 * 1024;
const MAX_CODE_OBJECTS: usize = 16_384;
const MAX_CODE_ARGS: u32 = 4_096;
const MAX_LONG_DIGITS: usize = 4_096;
const MAX_EXCEPTION_ENTRIES: usize = 8_192;

const FLAG_REF: u8 = 0x80;
const CO_FAST_LOCAL: u8 = 0x20;
const CO_FAST_CELL: u8 = 0x40;
const CO_FAST_FREE: u8 = 0x80;

pub const CO_OPTIMIZED: u32 = 0x0001;
pub const CO_NEWLOCALS: u32 = 0x0002;
pub const CO_VARARGS: u32 = 0x0004;
pub const CO_VARKEYWORDS: u32 = 0x0008;
pub const CO_NESTED: u32 = 0x0010;
pub const CO_GENERATOR: u32 = 0x0020;
pub const CO_COROUTINE: u32 = 0x0080;
pub const CO_ITERABLE_COROUTINE: u32 = 0x0100;
pub const CO_ASYNC_GENERATOR: u32 = 0x0200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PycStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

impl PycStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "message")]
pub enum PycError {
    Malformed(String),
    Unsupported(String),
}

impl fmt::Display for PycError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(message) => write!(f, "malformed Python bytecode: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported Python bytecode: {message}"),
        }
    }
}

impl std::error::Error for PycError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PycHeader {
    pub magic_raw: [u8; 4],
    pub magic_number: u16,
    pub python_major: u8,
    pub python_minor: u8,
    pub header_len: usize,
    pub bit_field: u32,
    pub timestamp: Option<u32>,
    pub source_size: Option<u32>,
    pub sip_hash: Option<u64>,
}

impl PycHeader {
    pub fn version(self) -> (u8, u8) {
        (self.python_major, self.python_minor)
    }

    pub fn version_label(&self) -> String {
        format!("{}.{}", self.python_major, self.python_minor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PycExceptionEntry {
    pub start: usize,
    pub end: usize,
    pub target: usize,
    pub depth: usize,
    pub lasti: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PycCodeSummary {
    pub code_index: usize,
    pub name: String,
    pub qualname: String,
    pub filename: String,
    pub firstlineno: u32,
    pub signature: String,
    pub argcount: u32,
    pub posonlyargcount: u32,
    pub kwonlyargcount: u32,
    pub flags: u32,
    pub code_size: usize,
    pub const_count: usize,
    pub name_count: usize,
    pub local_count: usize,
    pub is_async: bool,
    pub is_generator: bool,
    pub parent_index: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PycReport {
    pub status: PycStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<PycHeader>,
    pub total_codes: usize,
    pub offset: usize,
    pub codes: Vec<PycCodeSummary>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PycInstructionPage {
    pub status: PycStatus,
    pub code: PycCodeSummary,
    pub total_instructions: usize,
    pub decoded_bytes: usize,
    pub offset: usize,
    pub instructions: Vec<PycDecodedInstruction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exception_table: Vec<PycExceptionEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

#[derive(Debug, Clone)]
pub enum MarshalValue {
    Null,
    None,
    Bool(bool),
    StopIter,
    Ellipsis,
    Int(i64),
    Long(String),
    Float(f64),
    Complex { real: f64, imag: f64 },
    Bytes(Vec<u8>),
    String(String),
    Tuple(Vec<MarshalValue>),
    List(Vec<MarshalValue>),
    Dict(Vec<(MarshalValue, MarshalValue)>),
    Set(Vec<MarshalValue>),
    FrozenSet(Vec<MarshalValue>),
    Code(Box<PycCodeObject>),
}

impl MarshalValue {
    pub fn display_python(&self) -> String {
        match self {
            Self::Null => "<null>".to_owned(),
            Self::None => "None".to_owned(),
            Self::Bool(true) => "True".to_owned(),
            Self::Bool(false) => "False".to_owned(),
            Self::StopIter => "StopIteration".to_owned(),
            Self::Ellipsis => "...".to_owned(),
            Self::Int(v) => v.to_string(),
            Self::Long(text) => text.clone(),
            Self::Float(v) => format_python_float(*v),
            Self::Complex { real, imag } => {
                if *real == 0.0 {
                    format!("{}j", format_python_float(*imag))
                } else if *imag >= 0.0 {
                    format!(
                        "({}+{}j)",
                        format_python_float(*real),
                        format_python_float(*imag)
                    )
                } else {
                    format!(
                        "({}{}j)",
                        format_python_float(*real),
                        format_python_float(*imag)
                    )
                }
            }
            Self::Bytes(bytes) => format_python_bytes(bytes),
            Self::String(text) => format_python_string(text),
            Self::Tuple(items) => {
                if items.is_empty() {
                    "()".to_owned()
                } else if items.len() == 1 {
                    format!("({},)", items[0].display_python())
                } else {
                    let rendered: Vec<String> = items
                        .iter()
                        .take(16)
                        .map(MarshalValue::display_python)
                        .collect();
                    if items.len() > 16 {
                        format!("({}, ...)", rendered.join(", "))
                    } else {
                        format!("({})", rendered.join(", "))
                    }
                }
            }
            Self::List(items) => {
                let rendered: Vec<String> = items
                    .iter()
                    .take(16)
                    .map(MarshalValue::display_python)
                    .collect();
                if items.len() > 16 {
                    format!("[{}, ...]", rendered.join(", "))
                } else {
                    format!("[{}]", rendered.join(", "))
                }
            }
            Self::Dict(pairs) => {
                let rendered: Vec<String> = pairs
                    .iter()
                    .take(12)
                    .map(|(k, v)| format!("{}: {}", k.display_python(), v.display_python()))
                    .collect();
                if pairs.len() > 12 {
                    format!("{{{}, ...}}", rendered.join(", "))
                } else {
                    format!("{{{}}}", rendered.join(", "))
                }
            }
            Self::Set(items) => {
                if items.is_empty() {
                    "set()".to_owned()
                } else {
                    let rendered: Vec<String> = items
                        .iter()
                        .take(16)
                        .map(MarshalValue::display_python)
                        .collect();
                    if items.len() > 16 {
                        format!("{{{}, ...}}", rendered.join(", "))
                    } else {
                        format!("{{{}}}", rendered.join(", "))
                    }
                }
            }
            Self::FrozenSet(items) => {
                if items.is_empty() {
                    "frozenset()".to_owned()
                } else {
                    let rendered: Vec<String> = items
                        .iter()
                        .take(16)
                        .map(MarshalValue::display_python)
                        .collect();
                    format!("frozenset([{}])", rendered.join(", "))
                }
            }
            Self::Code(code) => format!("<code object {} line {}>", code.name, code.firstlineno),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PycCodeObject {
    pub argcount: u32,
    pub posonlyargcount: u32,
    pub kwonlyargcount: u32,
    pub stacksize: u32,
    pub flags: u32,
    pub code: Vec<u8>,
    pub consts: Vec<MarshalValue>,
    pub names: Vec<String>,
    /// Python 3.11+ unified localsplus array, or `varnames + cellvars + freevars` synthesized for 3.6–3.10.
    pub localsplus: Vec<String>,
    pub varnames: Vec<String>,
    pub cellvars: Vec<String>,
    pub freevars: Vec<String>,
    pub filename: String,
    pub name: String,
    pub qualname: String,
    pub firstlineno: u32,
    pub exception_table: Vec<PycExceptionEntry>,
    pub is_unified_locals: bool,
}

#[derive(Debug, Clone)]
pub struct IndexedPyc {
    pub header: PycHeader,
    pub codes: Vec<FlatCode>,
}

#[derive(Debug, Clone)]
pub struct FlatCode {
    pub code_index: usize,
    pub parent_index: Option<usize>,
    pub qualname: String,
    pub object: PycCodeObject,
}

impl FlatCode {
    pub fn summary(&self) -> PycCodeSummary {
        let co = &self.object;
        PycCodeSummary {
            code_index: self.code_index,
            name: co.name.clone(),
            qualname: self.qualname.clone(),
            filename: co.filename.clone(),
            firstlineno: co.firstlineno,
            signature: format_signature(co),
            argcount: co.argcount,
            posonlyargcount: co.posonlyargcount,
            kwonlyargcount: co.kwonlyargcount,
            flags: co.flags,
            code_size: co.code.len(),
            const_count: co.consts.len(),
            name_count: co.names.len(),
            local_count: co.localsplus.len(),
            is_async: (co.flags & (CO_COROUTINE | CO_ITERABLE_COROUTINE | CO_ASYNC_GENERATOR)) != 0,
            is_generator: (co.flags & (CO_GENERATOR | CO_ASYNC_GENERATOR)) != 0,
            parent_index: self.parent_index,
        }
    }
}

/// Map a 16-bit CPython `.pyc` magic number to `(major, minor)` and header byte count.
pub fn magic_version_info(magic: u16) -> Option<(u8, u8, usize)> {
    match magic {
        62_171..=62_211 => Some((2, 7, 8)),
        3_360..=3_379 => Some((3, 6, 12)),
        3_390..=3_394 => Some((3, 7, 16)),
        3_400..=3_413 => Some((3, 8, 16)),
        3_420..=3_425 => Some((3, 9, 16)),
        3_430..=3_439 => Some((3, 10, 16)),
        3_450..=3_495 => Some((3, 11, 16)),
        3_500..=3_531 => Some((3, 12, 16)),
        3_550..=3_571 => Some((3, 13, 16)),
        3_590..=3_650 => Some((3, 14, 16)),
        _ => None,
    }
}

/// Return the canonical 4-byte `.pyc` magic header `[lo, hi, 0x0d, 0x0a]` for a Python version.
pub fn magic_for_version(major: u8, minor: u8) -> Option<[u8; 4]> {
    let number: u16 = match (major, minor) {
        (2, 7) => 62_211,
        (3, 6) => 3_379,
        (3, 7) => 3_394,
        (3, 8) => 3_413,
        (3, 9) => 3_425,
        (3, 10) => 3_439,
        (3, 11) => 3_495,
        (3, 12) => 3_531,
        (3, 13) => 3_571,
        (3, 14) => 3_625,
        _ => return None,
    };
    let [lo, hi] = number.to_le_bytes();
    Some([lo, hi, 0x0d, 0x0a])
}

pub fn header_len_for_magic(magic: [u8; 4]) -> Option<usize> {
    if magic[2] != 0x0d || magic[3] != 0x0a {
        return None;
    }
    let number = u16::from_le_bytes([magic[0], magic[1]]);
    magic_version_info(number).map(|(_, _, len)| len)
}

/// Probe the leading bytes of a `.pyc` file. Returns `Some` only when magic, `\r\n`,
/// header length, PEP 552 bitfield, and trailing `TYPE_CODE` marker all hold.
pub fn probe_header(bytes: &[u8]) -> Option<PycHeader> {
    if bytes.len() < 12 || bytes[2] != 0x0d || bytes[3] != 0x0a {
        return None;
    }
    let magic_number = u16::from_le_bytes([bytes[0], bytes[1]]);
    let (python_major, python_minor, header_len) = magic_version_info(magic_number)?;
    if bytes.len() <= header_len {
        return None;
    }
    let first_tag = bytes[header_len] & !FLAG_REF;
    if first_tag != b'c' {
        return None;
    }
    let magic_raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if header_len == 16 {
        let bit_field = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        if bit_field > 3 {
            return None;
        }
        let (timestamp, source_size, sip_hash) = if bit_field == 0 {
            (
                Some(u32::from_le_bytes(bytes[8..12].try_into().ok()?)),
                Some(u32::from_le_bytes(bytes[12..16].try_into().ok()?)),
                None,
            )
        } else {
            (
                None,
                None,
                Some(u64::from_le_bytes(bytes[8..16].try_into().ok()?)),
            )
        };
        Some(PycHeader {
            magic_raw,
            magic_number,
            python_major,
            python_minor,
            header_len,
            bit_field,
            timestamp,
            source_size,
            sip_hash,
        })
    } else if header_len == 12 {
        Some(PycHeader {
            magic_raw,
            magic_number,
            python_major,
            python_minor,
            header_len,
            bit_field: 0,
            timestamp: Some(u32::from_le_bytes(bytes[4..8].try_into().ok()?)),
            source_size: Some(u32::from_le_bytes(bytes[8..12].try_into().ok()?)),
            sip_hash: None,
        })
    } else {
        Some(PycHeader {
            magic_raw,
            magic_number,
            python_major,
            python_minor,
            header_len,
            bit_field: 0,
            timestamp: Some(u32::from_le_bytes(bytes[4..8].try_into().ok()?)),
            source_size: None,
            sip_hash: None,
        })
    }
}

pub fn has_magic(bytes: &[u8]) -> bool {
    probe_header(bytes).is_some()
}

/// Ensure raw marshalled code bytes carry a valid `.pyc` header matching `magic`.
pub fn synthesize_pyc(magic: [u8; 4], payload: &[u8]) -> Vec<u8> {
    if probe_header(payload).is_some() {
        return payload.to_vec();
    }
    let header_len = header_len_for_magic(magic).unwrap_or(16);
    let mut out = Vec::with_capacity(header_len + payload.len());
    out.extend_from_slice(&magic);
    out.resize(header_len, 0);
    out.extend_from_slice(payload);
    out
}

/// Read an arbitrary marshalled object (used for PyInstaller PYZ TOCs and raw marshal buffers).
pub fn read_marshal_value(bytes: &[u8], version: (u8, u8)) -> Result<MarshalValue, PycError> {
    if bytes.len() as u64 > MAX_PYC_BYTES {
        return Err(PycError::Unsupported(
            "marshal payload exceeds the 64 MiB limit".to_owned(),
        ));
    }
    let mut reader = MarshalReader {
        bytes,
        pos: 0,
        version,
        refs: Vec::new(),
        objects: 0,
        code_objects: 0,
    };
    reader.read_value(0)
}

impl IndexedPyc {
    pub fn parse(bytes: &[u8]) -> Result<Self, PycError> {
        if bytes.len() as u64 > MAX_PYC_BYTES {
            return Err(PycError::Unsupported(
                "Python .pyc input exceeds the 64 MiB limit".to_owned(),
            ));
        }
        let header = probe_header(bytes).ok_or_else(|| {
            if bytes.len() >= 4 && bytes[2] == 0x0d && bytes[3] == 0x0a {
                let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
                if magic_version_info(magic).is_none() {
                    PycError::Unsupported(format!("unsupported .pyc magic number {magic}"))
                } else {
                    PycError::Malformed("truncated header or non-code root object".to_owned())
                }
            } else {
                PycError::Malformed("missing .pyc magic header".to_owned())
            }
        })?;
        let payload = &bytes[header.header_len..];
        let mut reader = MarshalReader {
            bytes: payload,
            pos: 0,
            version: header.version(),
            refs: Vec::new(),
            objects: 0,
            code_objects: 0,
        };
        let root = reader.read_value(0)?;
        if reader.pos != payload.len() {
            return Err(PycError::Malformed(format!(
                "trailing {} bytes after root code object",
                payload.len() - reader.pos
            )));
        }
        let root_code = match root {
            MarshalValue::Code(co) => *co,
            _ => {
                return Err(PycError::Malformed(
                    "root marshalled object is not a Python code object".to_owned(),
                ));
            }
        };
        let mut codes = Vec::new();
        flatten_codes(&root_code, None, "", &mut codes)?;
        Ok(Self { header, codes })
    }

    pub fn code_count(&self) -> usize {
        self.codes.len()
    }
}

fn flatten_codes(
    co: &PycCodeObject,
    parent_index: Option<usize>,
    parent_qualname: &str,
    out: &mut Vec<FlatCode>,
) -> Result<(), PycError> {
    if out.len() >= MAX_CODE_OBJECTS {
        return Err(PycError::Unsupported(format!(
            "module exceeds {MAX_CODE_OBJECTS} nested code objects"
        )));
    }
    let qualname = if !co.qualname.is_empty() && co.qualname != co.name {
        co.qualname.clone()
    } else if parent_qualname.is_empty() || parent_qualname == "<module>" {
        co.name.clone()
    } else {
        format!("{parent_qualname}.{}", co.name)
    };
    let my_index = out.len();
    out.push(FlatCode {
        code_index: my_index,
        parent_index,
        qualname: qualname.clone(),
        object: co.clone(),
    });
    for constant in &co.consts {
        if let MarshalValue::Code(child) = constant {
            flatten_codes(child, Some(my_index), &qualname, out)?;
        }
    }
    Ok(())
}

pub fn inspect_pyc(bytes: &[u8], offset: usize, limit: usize) -> PycReport {
    let clamped_limit = limit.min(MAX_CODES_PAGE);
    match IndexedPyc::parse(bytes) {
        Ok(parsed) => {
            let total_codes = parsed.codes.len();
            let codes: Vec<PycCodeSummary> = parsed
                .codes
                .iter()
                .skip(offset)
                .take(clamped_limit)
                .map(FlatCode::summary)
                .collect();
            let end = offset.saturating_add(codes.len()).min(total_codes);
            let supported_version = parsed.header.version() >= (3, 6);
            PycReport {
                status: if supported_version {
                    PycStatus::Complete
                } else {
                    PycStatus::Partial
                },
                issue: (!supported_version).then(|| {
                    format!(
                        "Python {} metadata parsed; bytecode decompilation targets Python 3.6+",
                        parsed.header.version_label()
                    )
                }),
                header: Some(parsed.header),
                total_codes,
                offset,
                codes,
                has_more: end < total_codes,
                next_offset: (clamped_limit != 0 && end < total_codes).then_some(end),
            }
        }
        Err(PycError::Unsupported(message)) => PycReport {
            status: PycStatus::Unsupported,
            issue: Some(message),
            header: probe_header(bytes),
            total_codes: 0,
            offset,
            codes: Vec::new(),
            has_more: false,
            next_offset: None,
        },
        Err(PycError::Malformed(message)) => PycReport {
            status: PycStatus::Failed,
            issue: Some(message),
            header: probe_header(bytes),
            total_codes: 0,
            offset,
            codes: Vec::new(),
            has_more: false,
            next_offset: None,
        },
    }
}

pub fn code_instructions(
    bytes: &[u8],
    code_index: usize,
    offset: usize,
    limit: usize,
) -> Result<PycInstructionPage, PycError> {
    let parsed = IndexedPyc::parse(bytes)?;
    let flat = parsed.codes.get(code_index).ok_or_else(|| {
        PycError::Malformed(format!(
            "code index {code_index} out of range (total {})",
            parsed.codes.len()
        ))
    })?;
    let summary = flat.summary();
    let decoded = pyc_ops::decode_instructions(parsed.header.version(), &flat.object);
    let total_instructions = decoded.instructions.len();
    let clamped_limit = limit.clamp(0, MAX_INSTRUCTIONS_PAGE);
    let page: Vec<PycDecodedInstruction> = decoded
        .instructions
        .into_iter()
        .skip(offset)
        .take(clamped_limit)
        .collect();
    let end = offset.saturating_add(page.len()).min(total_instructions);
    let status = if decoded.diagnostics.is_empty() && decoded.unsupported == 0 {
        PycStatus::Complete
    } else if total_instructions > 0 {
        PycStatus::Partial
    } else {
        PycStatus::Unsupported
    };
    Ok(PycInstructionPage {
        status,
        code: summary,
        total_instructions,
        decoded_bytes: decoded.decoded_bytes,
        offset,
        instructions: page,
        exception_table: flat.object.exception_table.clone(),
        diagnostics: decoded.diagnostics,
        has_more: end < total_instructions,
        next_offset: (clamped_limit != 0 && end < total_instructions).then_some(end),
    })
}

pub(crate) fn format_signature(co: &PycCodeObject) -> String {
    if co.name == "<module>" {
        return "<module>".to_owned();
    }
    let total_positional = (co.argcount as usize).min(MAX_CODE_ARGS as usize);
    let kwonly = (co.kwonlyargcount as usize).min(MAX_CODE_ARGS as usize);
    let posonly = (co.posonlyargcount as usize).min(total_positional);
    let mut idx = 0usize;
    let mut parts = Vec::new();
    for pos in 0..total_positional {
        let name = co
            .varnames
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("arg_{idx}"));
        parts.push(name);
        idx += 1;
        if posonly > 0 && pos + 1 == posonly {
            parts.push("/".to_owned());
        }
    }
    let has_varargs = (co.flags & CO_VARARGS) != 0;
    let has_varkw = (co.flags & CO_VARKEYWORDS) != 0;
    // In CPython code objects, kwonlyargs sit immediately after argcount and before *args/**kwargs in varnames.
    if has_varargs {
        let vararg_idx = total_positional + kwonly;
        let name = co
            .varnames
            .get(vararg_idx)
            .cloned()
            .unwrap_or_else(|| "args".to_owned());
        parts.push(format!("*{name}"));
    } else if kwonly > 0 {
        parts.push("*".to_owned());
    }
    for _ in 0..kwonly {
        let name = co
            .varnames
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("kw_{idx}"));
        parts.push(name);
        idx += 1;
    }
    if has_varkw {
        let varkw_idx = total_positional + kwonly + usize::from(has_varargs);
        let name = co
            .varnames
            .get(varkw_idx)
            .cloned()
            .unwrap_or_else(|| "kwargs".to_owned());
        parts.push(format!("**{name}"));
    }
    let prefix = if (co.flags & (CO_COROUTINE | CO_ASYNC_GENERATOR)) != 0 {
        "async def"
    } else {
        "def"
    };
    format!("{prefix} {}({})", co.name, parts.join(", "))
}

struct MarshalReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    version: (u8, u8),
    refs: Vec<Option<MarshalValue>>,
    objects: usize,
    code_objects: usize,
}

impl<'a> MarshalReader<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, PycError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PycError::Malformed("unexpected end of marshal stream".to_owned()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], PycError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| PycError::Malformed("truncated marshal field".to_owned()))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_i32(&mut self) -> Result<i32, PycError> {
        let raw: [u8; 4] = self.read_exact(4)?.try_into().expect("4 bytes");
        Ok(i32::from_le_bytes(raw))
    }

    fn read_u32(&mut self) -> Result<u32, PycError> {
        let raw: [u8; 4] = self.read_exact(4)?.try_into().expect("4 bytes");
        Ok(u32::from_le_bytes(raw))
    }

    fn read_i64(&mut self) -> Result<i64, PycError> {
        let raw: [u8; 8] = self.read_exact(8)?.try_into().expect("8 bytes");
        Ok(i64::from_le_bytes(raw))
    }

    fn read_f64(&mut self) -> Result<f64, PycError> {
        let raw: [u8; 8] = self.read_exact(8)?.try_into().expect("8 bytes");
        Ok(f64::from_le_bytes(raw))
    }

    fn read_len_u32(&mut self, limit: usize, label: &str) -> Result<usize, PycError> {
        let raw = self.read_u32()? as usize;
        if raw > limit {
            return Err(PycError::Unsupported(format!(
                "{label} length {raw} exceeds limit {limit}"
            )));
        }
        if raw > self.remaining() {
            return Err(PycError::Malformed(format!(
                "{label} length {raw} exceeds remaining stream ({})",
                self.remaining()
            )));
        }
        Ok(raw)
    }

    fn bump_object_budget(&mut self) -> Result<(), PycError> {
        self.objects += 1;
        if self.objects > MAX_MARSHAL_OBJECTS {
            return Err(PycError::Unsupported(format!(
                "marshal stream exceeds {MAX_MARSHAL_OBJECTS} objects"
            )));
        }
        Ok(())
    }

    fn reserve_ref(&mut self) -> Result<usize, PycError> {
        if self.refs.len() >= MAX_MARSHAL_OBJECTS {
            return Err(PycError::Unsupported(
                "marshal reference table exceeds object budget".to_owned(),
            ));
        }
        let index = self.refs.len();
        self.refs.push(None);
        Ok(index)
    }

    fn finish_ref(&mut self, slot: Option<usize>, val: &MarshalValue) {
        if let Some(index) = slot
            && let Some(entry) = self.refs.get_mut(index)
        {
            *entry = Some(val.clone());
        }
    }

    fn read_value(&mut self, depth: usize) -> Result<MarshalValue, PycError> {
        if depth >= MAX_MARSHAL_DEPTH {
            return Err(PycError::Unsupported(format!(
                "marshal recursion depth exceeds {MAX_MARSHAL_DEPTH}"
            )));
        }
        self.bump_object_budget()?;
        let raw_tag = self.read_u8()?;
        let has_ref = (raw_tag & FLAG_REF) != 0;
        let tag = raw_tag & !FLAG_REF;

        match tag {
            b'0' => Ok(MarshalValue::Null),
            b'N' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let val = MarshalValue::None;
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'F' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let val = MarshalValue::Bool(false);
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'T' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let val = MarshalValue::Bool(true);
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'S' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let val = MarshalValue::StopIter;
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'.' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let val = MarshalValue::Ellipsis;
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'i' => {
                let v = i64::from(self.read_i32()?);
                let val = MarshalValue::Int(v);
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'I' => {
                let v = self.read_i64()?;
                let val = MarshalValue::Int(v);
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'l' => {
                let n = self.read_i32()?;
                let count = n.unsigned_abs() as usize;
                if count > MAX_LONG_DIGITS {
                    return Err(PycError::Unsupported(format!(
                        "Python int digit count {count} exceeds limit {MAX_LONG_DIGITS}"
                    )));
                }
                let raw = self.read_exact(count * 2)?;
                let mut digits = Vec::with_capacity(count);
                for chunk in raw.chunks_exact(2) {
                    digits.push(u16::from_le_bytes([chunk[0], chunk[1]]) & 0x7fff);
                }
                let text = format_base32768(n < 0, &digits);
                let val = if let Ok(small) = text.parse::<i64>() {
                    MarshalValue::Int(small)
                } else {
                    MarshalValue::Long(text)
                };
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'f' => {
                let len = usize::from(self.read_u8()?);
                let raw = self.read_exact(len)?;
                let s = String::from_utf8_lossy(raw);
                let f = s.parse::<f64>().unwrap_or(0.0);
                let val = MarshalValue::Float(f);
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'g' => {
                let f = self.read_f64()?;
                let val = MarshalValue::Float(f);
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'x' => {
                let rlen = usize::from(self.read_u8()?);
                let rraw = self.read_exact(rlen)?;
                let ilen = usize::from(self.read_u8()?);
                let iraw = self.read_exact(ilen)?;
                let real = String::from_utf8_lossy(rraw).parse::<f64>().unwrap_or(0.0);
                let imag = String::from_utf8_lossy(iraw).parse::<f64>().unwrap_or(0.0);
                let val = MarshalValue::Complex { real, imag };
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'y' => {
                let real = self.read_f64()?;
                let imag = self.read_f64()?;
                let val = MarshalValue::Complex { real, imag };
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b's' => {
                let len = self.read_len_u32(MAX_STRING_BYTES, "bytes")?;
                let raw = self.read_exact(len)?.to_vec();
                let val = if self.version.0 < 3 {
                    match String::from_utf8(raw.clone()) {
                        Ok(text) => MarshalValue::String(text),
                        Err(_) => MarshalValue::Bytes(raw),
                    }
                } else {
                    MarshalValue::Bytes(raw)
                };
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b't' | b'u' | b'a' | b'A' => {
                let len = self.read_len_u32(MAX_STRING_BYTES, "string")?;
                let raw = self.read_exact(len)?;
                let val = MarshalValue::String(String::from_utf8_lossy(raw).into_owned());
                if has_ref || (self.version.0 < 3 && tag == b't') {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'z' | b'Z' => {
                let len = usize::from(self.read_u8()?);
                let raw = self.read_exact(len)?;
                let val = MarshalValue::String(String::from_utf8_lossy(raw).into_owned());
                if has_ref {
                    self.refs.push(Some(val.clone()));
                }
                Ok(val)
            }
            b'r' => {
                let idx = self.read_u32()? as usize;
                let entry = self.refs.get(idx).ok_or_else(|| {
                    PycError::Malformed(format!("marshal TYPE_REF index {idx} out of range"))
                })?;
                let target = entry.as_ref().ok_or_else(|| {
                    PycError::Malformed(format!("cyclic marshal TYPE_REF to slot {idx}"))
                })?;
                let remaining_budget = MAX_MARSHAL_OBJECTS.saturating_sub(self.objects);
                let weight = marshal_node_weight(target, remaining_budget);
                self.objects = self.objects.saturating_add(weight);
                if self.objects > MAX_MARSHAL_OBJECTS {
                    return Err(PycError::Unsupported(format!(
                        "marshal stream exceeds {MAX_MARSHAL_OBJECTS} objects"
                    )));
                }
                Ok(target.clone())
            }
            b'(' | b')' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let len = if tag == b')' {
                    usize::from(self.read_u8()?)
                } else {
                    self.read_len_u32(MAX_COLLECTION_LEN, "collection tuple")?
                };
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                let val = MarshalValue::Tuple(items);
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'[' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let len = self.read_len_u32(MAX_COLLECTION_LEN, "collection list")?;
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                let val = MarshalValue::List(items);
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'{' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let mut pairs = Vec::new();
                loop {
                    let key = self.read_value(depth + 1)?;
                    if matches!(key, MarshalValue::Null) {
                        break;
                    }
                    let val = self.read_value(depth + 1)?;
                    pairs.push((key, val));
                    if pairs.len() > MAX_COLLECTION_LEN {
                        return Err(PycError::Unsupported(format!(
                            "marshal dict exceeds {MAX_COLLECTION_LEN} entries"
                        )));
                    }
                }
                let val = MarshalValue::Dict(pairs);
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'<' | b'>' => {
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let len = self.read_len_u32(MAX_COLLECTION_LEN, "collection set")?;
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                let val = if tag == b'<' {
                    MarshalValue::Set(items)
                } else {
                    MarshalValue::FrozenSet(items)
                };
                self.finish_ref(slot, &val);
                Ok(val)
            }
            b'c' => {
                self.code_objects += 1;
                if self.code_objects > MAX_CODE_OBJECTS {
                    return Err(PycError::Unsupported(format!(
                        "marshal stream exceeds {MAX_CODE_OBJECTS} code objects"
                    )));
                }
                let slot = has_ref.then(|| self.reserve_ref()).transpose()?;
                let co = self.read_code_object(depth + 1)?;
                let val = MarshalValue::Code(Box::new(co));
                self.finish_ref(slot, &val);
                Ok(val)
            }
            other => Err(PycError::Malformed(format!(
                "unknown marshal type tag 0x{other:02x}"
            ))),
        }
    }

    fn read_code_object(&mut self, depth: usize) -> Result<PycCodeObject, PycError> {
        let argcount = self.read_u32()?;
        let posonlyargcount = if self.version >= (3, 8) {
            self.read_u32()?
        } else {
            0
        };
        let kwonlyargcount = if self.version >= (3, 0) {
            self.read_u32()?
        } else {
            0
        };
        if argcount > MAX_CODE_ARGS || kwonlyargcount > MAX_CODE_ARGS || posonlyargcount > argcount
        {
            return Err(PycError::Malformed(format!(
                "code object argument counts out of bounds (argcount={argcount}, posonly={posonlyargcount}, kwonly={kwonlyargcount})"
            )));
        }
        if self.version < (3, 11) {
            let _nlocals = self.read_u32()?;
        }
        let stacksize = self.read_u32()?;
        let flags = self.read_u32()?;
        let code = self.read_bytes_value(depth)?;
        let consts = self.read_tuple_value(depth)?;
        let names = self.read_string_tuple(depth)?;

        let (localsplus, varnames, cellvars, freevars) = if self.version >= (3, 11) {
            let localsplus = self.read_string_tuple(depth)?;
            let kinds = self.read_bytes_value(depth)?;
            let mut vars = Vec::new();
            let mut cells = Vec::new();
            let mut frees = Vec::new();
            for (idx, name) in localsplus.iter().enumerate() {
                let kind = kinds.get(idx).copied().unwrap_or(CO_FAST_LOCAL);
                if (kind & CO_FAST_LOCAL) != 0 {
                    vars.push(name.clone());
                }
                if (kind & CO_FAST_CELL) != 0 {
                    cells.push(name.clone());
                }
                if (kind & CO_FAST_FREE) != 0 {
                    frees.push(name.clone());
                }
            }
            (localsplus, vars, cells, frees)
        } else {
            let vars = self.read_string_tuple(depth)?;
            let frees = self.read_string_tuple(depth)?;
            let cells = self.read_string_tuple(depth)?;
            let mut localsplus = Vec::with_capacity(vars.len() + cells.len() + frees.len());
            localsplus.extend(vars.iter().cloned());
            localsplus.extend(cells.iter().cloned());
            localsplus.extend(frees.iter().cloned());
            (localsplus, vars, cells, frees)
        };

        let filename = self.read_string_value(depth)?;
        let name = self.read_string_value(depth)?;
        let qualname = if self.version >= (3, 11) {
            self.read_string_value(depth)?
        } else {
            name.clone()
        };
        let firstlineno = self.read_u32()?;
        let _linetable = self.read_bytes_value(depth)?;
        let exception_table = if self.version >= (3, 11) {
            let raw = self.read_bytes_value(depth)?;
            parse_exception_table(&raw)
        } else {
            Vec::new()
        };

        Ok(PycCodeObject {
            argcount,
            posonlyargcount,
            kwonlyargcount,
            stacksize,
            flags,
            code,
            consts,
            names,
            localsplus,
            varnames,
            cellvars,
            freevars,
            filename,
            name,
            qualname,
            firstlineno,
            exception_table,
            is_unified_locals: self.version >= (3, 11),
        })
    }

    fn read_bytes_value(&mut self, depth: usize) -> Result<Vec<u8>, PycError> {
        match self.read_value(depth)? {
            MarshalValue::Bytes(bytes) => Ok(bytes),
            MarshalValue::String(s) => Ok(s.into_bytes()),
            other => Err(PycError::Malformed(format!(
                "expected bytes field in code object, got {}",
                other.display_python()
            ))),
        }
    }

    fn read_string_value(&mut self, depth: usize) -> Result<String, PycError> {
        match self.read_value(depth)? {
            MarshalValue::String(s) => Ok(s),
            MarshalValue::Bytes(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
            other => Err(PycError::Malformed(format!(
                "expected string field in code object, got {}",
                other.display_python()
            ))),
        }
    }

    fn read_tuple_value(&mut self, depth: usize) -> Result<Vec<MarshalValue>, PycError> {
        match self.read_value(depth)? {
            MarshalValue::Tuple(items) | MarshalValue::List(items) => Ok(items),
            other => Err(PycError::Malformed(format!(
                "expected tuple field in code object, got {}",
                other.display_python()
            ))),
        }
    }

    fn read_string_tuple(&mut self, depth: usize) -> Result<Vec<String>, PycError> {
        let items = self.read_tuple_value(depth)?;
        items
            .into_iter()
            .map(|item| match item {
                MarshalValue::String(s) => Ok(s),
                MarshalValue::Bytes(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
                other => Err(PycError::Malformed(format!(
                    "expected string item in code tuple, got {}",
                    other.display_python()
                ))),
            })
            .collect()
    }
}

fn marshal_node_weight(val: &MarshalValue, budget: usize) -> usize {
    let mut stack = vec![val];
    let mut count = 0usize;
    while let Some(node) = stack.pop() {
        count += 1;
        if count > budget {
            return count;
        }
        match node {
            MarshalValue::Tuple(items)
            | MarshalValue::List(items)
            | MarshalValue::Set(items)
            | MarshalValue::FrozenSet(items) => {
                stack.extend(items.iter());
            }
            MarshalValue::Dict(pairs) => {
                for (k, v) in pairs {
                    stack.push(k);
                    stack.push(v);
                }
            }
            MarshalValue::Code(co) => {
                stack.extend(co.consts.iter());
            }
            _ => {}
        }
    }
    count
}

/// Decode CPython 3.11+ `co_exceptiontable` 6-bit varints.
fn parse_exception_table(raw: &[u8]) -> Vec<PycExceptionEntry> {
    let mut entries = Vec::new();
    let mut i = 0usize;
    while i < raw.len() && entries.len() < MAX_EXCEPTION_ENTRIES {
        let Some((start_words, next)) = read_exctable_varint(raw, i) else {
            break;
        };
        let Some((len_words, next)) = read_exctable_varint(raw, next) else {
            break;
        };
        let Some((target_words, next)) = read_exctable_varint(raw, next) else {
            break;
        };
        let Some((dl, next)) = read_exctable_varint(raw, next) else {
            break;
        };
        i = next;
        let start = start_words.saturating_mul(2);
        let end = start.saturating_add(len_words.saturating_mul(2));
        let target = target_words.saturating_mul(2);
        entries.push(PycExceptionEntry {
            start,
            end,
            target,
            depth: dl >> 1,
            lasti: (dl & 1) != 0,
        });
    }
    entries
}

fn read_exctable_varint(raw: &[u8], mut i: usize) -> Option<(usize, usize)> {
    let first = *raw.get(i)?;
    i += 1;
    let mut val = usize::from(first & 0x3f);
    let mut more = (first & 0x40) != 0;
    let mut steps = 0usize;
    while more {
        if steps >= 5 {
            return None;
        }
        let b = *raw.get(i)?;
        i += 1;
        val = (val << 6) | usize::from(b & 0x3f);
        more = (b & 0x40) != 0;
        steps += 1;
    }
    Some((val, i))
}

fn format_base32768(negative: bool, digits: &[u16]) -> String {
    if digits.is_empty() || digits.iter().all(|&d| d == 0) {
        return "0".to_owned();
    }
    if digits.len() > 64 {
        let mut hex = String::with_capacity(digits.len() * 4 + 4);
        if negative {
            hex.push('-');
        }
        hex.push_str("0x<long:");
        hex.push_str(&digits.len().to_string());
        hex.push_str("_limbs>");
        return hex;
    }
    let mut dec: Vec<u32> = vec![0];
    for &limb in digits.iter().rev() {
        let mut carry = u32::from(limb);
        for d in &mut dec {
            let v = u64::from(*d) * 32_768 + u64::from(carry);
            *d = (v % 1_000_000_000) as u32;
            carry = (v / 1_000_000_000) as u32;
        }
        while carry > 0 {
            dec.push(carry % 1_000_000_000);
            carry /= 1_000_000_000;
        }
    }
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if let Some((&top, rest)) = dec.split_last() {
        out.push_str(&top.to_string());
        for &chunk in rest.iter().rev() {
            out.push_str(&format!("{chunk:09}"));
        }
    }
    out
}

fn format_python_float(v: f64) -> String {
    if v.is_nan() {
        "float('nan')".to_owned()
    } else if v.is_infinite() {
        if v.is_sign_positive() {
            "float('inf')".to_owned()
        } else {
            "float('-inf')".to_owned()
        }
    } else {
        let s = format!("{v}");
        if s.contains('.') || s.contains('e') || s.contains('E') {
            s
        } else {
            format!("{s}.0")
        }
    }
}

pub(crate) fn format_python_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(256) + 2);
    out.push('\'');
    let mut count = 0usize;
    for ch in s.chars() {
        if count >= 256 {
            out.push_str("...");
            break;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
        count += 1;
    }
    out.push('\'');
    out
}

fn format_python_bytes(bytes: &[u8]) -> String {
    let mut out = String::from("b'");
    for &b in bytes.iter().take(128) {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    if bytes.len() > 128 {
        out.push_str("...");
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_marshal_tiny_f_313() -> Vec<u8> {
        // Exact Python 3.13.17 marshal output from `compile('def f(a, b=1): x = a + b; return x', 't.py', 'exec')`.
        // Note `0x00` bytes kept exact.
        let mut out = magic_for_version(3, 13).unwrap().to_vec();
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        let hex = "e30200000000000000000000000200000003000000f30c000000950058012d0000006f22240029014ea9002903da0161da0162da01787303000000202020da04742e7079da0166720700000001000000730a00000080009031913588719828f300000000";
        for chunk in hex.as_bytes().chunks_exact(2) {
            let s = std::str::from_utf8(chunk).unwrap();
            out.push(u8::from_str_radix(s, 16).unwrap());
        }
        out
    }

    #[test]
    fn parses_real_python_313_marshal_and_flag_ref_slots() {
        let bytes = minimal_marshal_tiny_f_313();
        let report = inspect_pyc(&bytes, 0, 16);
        assert_eq!(report.status, PycStatus::Complete);
        assert_eq!(report.total_codes, 1);
        let co = &report.codes[0];
        assert_eq!(co.name, "f");
        assert_eq!(co.qualname, "f");
        assert_eq!(co.filename, "t.py");
        assert_eq!(co.signature, "def f(a, b)");
        let insns = code_instructions(&bytes, 0, 0, 64).unwrap();
        assert_eq!(insns.status, PycStatus::Complete);
        assert_eq!(insns.instructions[0].opname, "RESUME");
        assert_eq!(insns.instructions[1].opname, "LOAD_FAST_LOAD_FAST");
        assert_eq!(insns.instructions[2].opname, "BINARY_OP");
        assert_eq!(insns.instructions[2].operand, "+");
        assert_eq!(insns.instructions[3].opname, "STORE_FAST_LOAD_FAST");
        assert_eq!(insns.instructions[4].opname, "RETURN_VALUE");
    }

    #[test]
    fn rejects_arbitrary_short_or_coff_like_buffers() {
        assert!(!has_magic(&[]));
        assert!(!has_magic(&[
            0x4c, 0x01, 0x0d, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'c'
        ]));
    }

    #[test]
    fn rejects_hostile_code_object_argument_counts() {
        let mut bytes = minimal_marshal_tiny_f_313();
        // Set argcount (offset 17..21) to 0x0c000002 (201M), matching the hostile mutation hang.
        bytes[17..21].copy_from_slice(&0x0c00_0002_u32.to_le_bytes());
        let report = inspect_pyc(&bytes, 0, 16);
        assert_eq!(report.status, PycStatus::Failed);
    }
}

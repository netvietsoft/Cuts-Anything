//! Structured JVM `.class` and `.jar` bytecode-to-Java AST decompiler.
//!
//! Parses standard Java class files (`0xCAFEBABE`), lifts JVM stack-based bytecode
//! into typed expressions and structured control flow (`if/else`, `while`, `switch`,
//! `try/catch`), applies `oss_resolver` policies and `dev_polish` Javadoc lineage +
//! contextual variable naming, and emits `javac`-compilable `.java` source files.

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::dev_polish::{
    self, ClassNode, DocStyle, LineageGraph, MethodDocContext, MethodSigNode, SymbolSuggestion,
    VarRole,
};
use crate::oss_resolver::{self, ItemDisposition, OssPolicy, OssResolutionReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::Path;

const MAX_CLASS_BYTES: usize = 32 * 1024 * 1024;
const MAX_JAR_ENTRIES: usize = 8192;
const MAX_OPS_PER_BLOCK: usize = 4096;

#[derive(Debug, Clone)]
pub struct JvmJavaDecompileOptions {
    pub max_classes: Option<usize>,
    pub class_filter: Option<String>,
    pub oss_policy: OssPolicy,
    pub semantic_names: bool,
}

impl Default for JvmJavaDecompileOptions {
    fn default() -> Self {
        Self {
            max_classes: None,
            class_filter: None,
            oss_policy: OssPolicy::Auto,
            semantic_names: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledJvmJavaClass {
    pub internal_name: String,
    pub fqn: String,
    pub package_name: String,
    pub class_name: String,
    pub relative_path: String,
    pub super_fqn: Option<String>,
    pub interfaces: Vec<String>,
    pub access_flags: u16,
    #[serde(default)]
    pub disposition: ItemDisposition,
    pub methods_lifted: usize,
    pub java_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmJavaReport {
    pub status: String,
    pub classes_found: usize,
    pub classes_emitted: usize,
    pub oss_classes_skipped: usize,
    pub methods_lifted: usize,
    pub files: Vec<DecompiledJvmJavaClass>,
    pub oss_report: OssResolutionReport,
    pub symbol_suggestions: Vec<SymbolSuggestion>,
}

#[derive(Debug, Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    String(u16),
    Fieldref(u16, u16),
    Methodref(u16, u16),
    InterfaceMethodref(u16, u16),
    NameAndType(u16, u16),
    MethodHandle(u8, u16),
    MethodType(u16),
    Dynamic(u16, u16),
    InvokeDynamic(u16, u16),
    Other,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedClassField {
    pub access_flags: u16,
    pub name: String,
    pub descriptor: String,
    pub constant_value: Option<String>,
    pub signature: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedLocalVar {
    pub start_pc: u16,
    pub length: u16,
    pub name: String,
    pub descriptor: String,
    pub slot: u16,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedExcHandler {
    pub start_pc: u16,
    pub end_pc: u16,
    pub handler_pc: u16,
    pub catch_type: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedClassMethod {
    pub access_flags: u16,
    pub name: String,
    pub descriptor: String,
    pub signature: Option<String>,
    pub exceptions: Vec<String>,
    pub max_locals: u16,
    pub code: Vec<u8>,
    pub handlers: Vec<ParsedExcHandler>,
    pub locals: Vec<ParsedLocalVar>,
}

#[derive(Debug, Clone)]
struct BootstrapMethod {
    handle_index: u16,
    args: Vec<u16>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedClassFile {
    pub minor_version: u16,
    pub major_version: u16,
    pub access_flags: u16,
    pub this_internal: String,
    pub super_internal: Option<String>,
    pub interfaces: Vec<String>,
    pub fields: Vec<ParsedClassField>,
    pub methods: Vec<ParsedClassMethod>,
    pub signature: Option<String>,
    pub source_file: Option<String>,
    pool: Vec<CpEntry>,
    bootstraps: Vec<BootstrapMethod>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or("unexpected EOF reading u8")?;
        self.pos += 1;
        Ok(b)
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 2)
            .ok_or("unexpected EOF reading u16")?;
        self.pos += 2;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("unexpected EOF reading u32")?;
        self.pos += 4;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or("integer overflow reading slice")?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or("unexpected EOF reading slice")?;
        self.pos = end;
        Ok(slice)
    }
}

fn decode_modified_utf8(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b0 = raw[i];
        if b0 & 0x80 == 0 {
            units.push(u16::from(b0));
            i += 1;
        } else if b0 == 0xc0 && raw.get(i + 1) == Some(&0x80) {
            units.push(0);
            i += 2;
        } else if (b0 & 0xe0) == 0xc0 && i + 1 < raw.len() {
            let b1 = raw[i + 1];
            units.push((u16::from(b0 & 0x1f) << 6) | u16::from(b1 & 0x3f));
            i += 2;
        } else if (b0 & 0xf0) == 0xe0 && i + 2 < raw.len() {
            let b1 = raw[i + 1];
            let b2 = raw[i + 2];
            units.push(
                (u16::from(b0 & 0x0f) << 12) | (u16::from(b1 & 0x3f) << 6) | u16::from(b2 & 0x3f),
            );
            i += 3;
        } else {
            units.push(u16::from(b0));
            i += 1;
        }
    }
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

impl ParsedClassFile {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_CLASS_BYTES {
            return Err("class file exceeds size limit");
        }
        let mut r = Reader::new(bytes);
        if r.u32()? != 0xCAFE_BABE {
            return Err("missing JVM 0xCAFEBABE magic");
        }
        let minor_version = r.u16()?;
        let major_version = r.u16()?;
        let cp_count = usize::from(r.u16()?);
        if cp_count == 0 {
            return Err("invalid constant pool count");
        }
        let mut pool = Vec::with_capacity(cp_count);
        pool.push(CpEntry::Empty);
        while pool.len() < cp_count {
            let tag = r.u8()?;
            let entry = match tag {
                1 => {
                    let len = usize::from(r.u16()?);
                    CpEntry::Utf8(decode_modified_utf8(r.take(len)?))
                }
                3 => CpEntry::Integer(r.u32()? as i32),
                4 => CpEntry::Float(f32::from_bits(r.u32()?)),
                5 => {
                    let hi = u64::from(r.u32()?);
                    let lo = u64::from(r.u32()?);
                    pool.push(CpEntry::Long(((hi << 32) | lo) as i64));
                    if pool.len() < cp_count {
                        pool.push(CpEntry::Empty);
                    }
                    continue;
                }
                6 => {
                    let hi = u64::from(r.u32()?);
                    let lo = u64::from(r.u32()?);
                    pool.push(CpEntry::Double(f64::from_bits((hi << 32) | lo)));
                    if pool.len() < cp_count {
                        pool.push(CpEntry::Empty);
                    }
                    continue;
                }
                7 => CpEntry::Class(r.u16()?),
                8 => CpEntry::String(r.u16()?),
                9 => CpEntry::Fieldref(r.u16()?, r.u16()?),
                10 => CpEntry::Methodref(r.u16()?, r.u16()?),
                11 => CpEntry::InterfaceMethodref(r.u16()?, r.u16()?),
                12 => CpEntry::NameAndType(r.u16()?, r.u16()?),
                15 => CpEntry::MethodHandle(r.u8()?, r.u16()?),
                16 => CpEntry::MethodType(r.u16()?),
                17 => CpEntry::Dynamic(r.u16()?, r.u16()?),
                18 => CpEntry::InvokeDynamic(r.u16()?, r.u16()?),
                19 | 20 => {
                    let _ = r.u16()?;
                    CpEntry::Other
                }
                _ => return Err("unsupported constant pool tag"),
            };
            pool.push(entry);
        }

        let access_flags = r.u16()?;
        let this_idx = r.u16()?;
        let super_idx = r.u16()?;
        let this_internal = cp_class(&pool, this_idx).unwrap_or_else(|| "UnknownClass".to_owned());
        let super_internal = if super_idx == 0 {
            None
        } else {
            cp_class(&pool, super_idx)
        };

        let iface_count = usize::from(r.u16()?);
        let mut interfaces = Vec::with_capacity(iface_count);
        for _ in 0..iface_count {
            let idx = r.u16()?;
            if let Some(name) = cp_class(&pool, idx) {
                interfaces.push(name);
            }
        }

        let field_count = usize::from(r.u16()?);
        let mut fields = Vec::with_capacity(field_count);
        for _ in 0..field_count {
            let af = r.u16()?;
            let name_idx = r.u16()?;
            let desc_idx = r.u16()?;
            let name = cp_utf8(&pool, name_idx).unwrap_or_default();
            let descriptor =
                cp_utf8(&pool, desc_idx).unwrap_or_else(|| "Ljava/lang/Object;".into());
            let mut constant_value = None;
            let mut signature = None;
            let attr_count = usize::from(r.u16()?);
            for _ in 0..attr_count {
                let aname_idx = r.u16()?;
                let alen = r.u32()? as usize;
                let abytes = r.take(alen)?;
                let aname = cp_utf8(&pool, aname_idx).unwrap_or_default();
                if aname == "ConstantValue" && abytes.len() >= 2 {
                    let cidx = u16::from_be_bytes([abytes[0], abytes[1]]);
                    constant_value = Some(format_cp_constant(&pool, cidx, Some(&descriptor)));
                } else if aname == "Signature" && abytes.len() >= 2 {
                    let sidx = u16::from_be_bytes([abytes[0], abytes[1]]);
                    signature = cp_utf8(&pool, sidx);
                }
            }
            fields.push(ParsedClassField {
                access_flags: af,
                name,
                descriptor,
                constant_value,
                signature,
            });
        }

        let method_count = usize::from(r.u16()?);
        let mut methods = Vec::with_capacity(method_count);
        for _ in 0..method_count {
            let af = r.u16()?;
            let name_idx = r.u16()?;
            let desc_idx = r.u16()?;
            let name = cp_utf8(&pool, name_idx).unwrap_or_default();
            let descriptor = cp_utf8(&pool, desc_idx).unwrap_or_else(|| "()V".into());
            let mut signature = None;
            let mut exceptions = Vec::new();
            let mut max_locals = 8u16;
            let mut code = Vec::new();
            let mut handlers = Vec::new();
            let mut locals = Vec::new();
            let attr_count = usize::from(r.u16()?);
            for _ in 0..attr_count {
                let aname_idx = r.u16()?;
                let alen = r.u32()? as usize;
                let abytes = r.take(alen)?;
                let aname = cp_utf8(&pool, aname_idx).unwrap_or_default();
                match aname.as_str() {
                    "Signature" if abytes.len() >= 2 => {
                        let sidx = u16::from_be_bytes([abytes[0], abytes[1]]);
                        signature = cp_utf8(&pool, sidx);
                    }
                    "Exceptions" if abytes.len() >= 2 => {
                        let mut er = Reader::new(abytes);
                        let n = usize::from(er.u16().unwrap_or(0));
                        for _ in 0..n {
                            if let Ok(cidx) = er.u16()
                                && let Some(cls) = cp_class(&pool, cidx)
                            {
                                exceptions.push(cls);
                            }
                        }
                    }
                    "Code" if abytes.len() >= 8 => {
                        let mut cr = Reader::new(abytes);
                        let _max_stack = cr.u16().unwrap_or(0);
                        max_locals = cr.u16().unwrap_or(8);
                        let code_len = cr.u32().unwrap_or(0) as usize;
                        if let Ok(cslice) = cr.take(code_len) {
                            code = cslice.to_vec();
                        }
                        let exc_len = usize::from(cr.u16().unwrap_or(0));
                        for _ in 0..exc_len {
                            let Ok(start_pc) = cr.u16() else { break };
                            let Ok(end_pc) = cr.u16() else { break };
                            let Ok(handler_pc) = cr.u16() else { break };
                            let Ok(catch_idx) = cr.u16() else { break };
                            let catch_type = if catch_idx == 0 {
                                None
                            } else {
                                cp_class(&pool, catch_idx)
                            };
                            handlers.push(ParsedExcHandler {
                                start_pc,
                                end_pc,
                                handler_pc,
                                catch_type,
                            });
                        }
                        let cattr_len = usize::from(cr.u16().unwrap_or(0));
                        for _ in 0..cattr_len {
                            let Ok(cn_idx) = cr.u16() else { break };
                            let Ok(clen) = cr.u32() else { break };
                            let Ok(cbytes) = cr.take(clen as usize) else {
                                break;
                            };
                            if cp_utf8(&pool, cn_idx).as_deref() == Some("LocalVariableTable")
                                && cbytes.len() >= 2
                            {
                                let mut lr = Reader::new(cbytes);
                                let lcount = usize::from(lr.u16().unwrap_or(0));
                                for _ in 0..lcount {
                                    let Ok(start_pc) = lr.u16() else { break };
                                    let Ok(length) = lr.u16() else { break };
                                    let Ok(ln_idx) = lr.u16() else { break };
                                    let Ok(ld_idx) = lr.u16() else { break };
                                    let Ok(slot) = lr.u16() else { break };
                                    locals.push(ParsedLocalVar {
                                        start_pc,
                                        length,
                                        name: cp_utf8(&pool, ln_idx).unwrap_or_default(),
                                        descriptor: cp_utf8(&pool, ld_idx).unwrap_or_default(),
                                        slot,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            methods.push(ParsedClassMethod {
                access_flags: af,
                name,
                descriptor,
                signature,
                exceptions,
                max_locals,
                code,
                handlers,
                locals,
            });
        }

        let mut class_sig = None;
        let mut source_file = None;
        let mut bootstraps = Vec::new();
        let cattr_count = usize::from(r.u16().unwrap_or(0));
        for _ in 0..cattr_count {
            let Ok(aname_idx) = r.u16() else { break };
            let Ok(alen) = r.u32() else { break };
            let Ok(abytes) = r.take(alen as usize) else {
                break;
            };
            let aname = cp_utf8(&pool, aname_idx).unwrap_or_default();
            match aname.as_str() {
                "Signature" if abytes.len() >= 2 => {
                    let sidx = u16::from_be_bytes([abytes[0], abytes[1]]);
                    class_sig = cp_utf8(&pool, sidx);
                }
                "SourceFile" if abytes.len() >= 2 => {
                    let sidx = u16::from_be_bytes([abytes[0], abytes[1]]);
                    source_file = cp_utf8(&pool, sidx);
                }
                "BootstrapMethods" if abytes.len() >= 2 => {
                    let mut br = Reader::new(abytes);
                    let bcount = usize::from(br.u16().unwrap_or(0));
                    for _ in 0..bcount {
                        let Ok(handle_index) = br.u16() else { break };
                        let Ok(acount) = br.u16() else { break };
                        let mut args = Vec::with_capacity(usize::from(acount));
                        for _ in 0..acount {
                            if let Ok(a) = br.u16() {
                                args.push(a);
                            }
                        }
                        bootstraps.push(BootstrapMethod { handle_index, args });
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            minor_version,
            major_version,
            access_flags,
            this_internal,
            super_internal,
            interfaces,
            fields,
            methods,
            signature: class_sig,
            source_file,
            pool,
            bootstraps,
        })
    }

    pub(crate) fn fqn(&self) -> String {
        self.this_internal.replace('/', ".")
    }
}

fn cp_utf8(pool: &[CpEntry], idx: u16) -> Option<String> {
    match pool.get(usize::from(idx)) {
        Some(CpEntry::Utf8(s)) => Some(s.clone()),
        _ => None,
    }
}

fn cp_class(pool: &[CpEntry], idx: u16) -> Option<String> {
    match pool.get(usize::from(idx)) {
        Some(CpEntry::Class(n)) => cp_utf8(pool, *n),
        _ => None,
    }
}

fn cp_name_and_type(pool: &[CpEntry], idx: u16) -> (String, String) {
    match pool.get(usize::from(idx)) {
        Some(CpEntry::NameAndType(n, d)) => (
            cp_utf8(pool, *n).unwrap_or_default(),
            cp_utf8(pool, *d).unwrap_or_default(),
        ),
        _ => (String::new(), String::new()),
    }
}

fn cp_member(pool: &[CpEntry], idx: u16) -> (String, String, String) {
    match pool.get(usize::from(idx)) {
        Some(CpEntry::Fieldref(c, nt))
        | Some(CpEntry::Methodref(c, nt))
        | Some(CpEntry::InterfaceMethodref(c, nt)) => {
            let cls = cp_class(pool, *c).unwrap_or_else(|| "Object".into());
            let (name, desc) = cp_name_and_type(pool, *nt);
            (cls, name, desc)
        }
        _ => ("Object".into(), "member".into(), "()V".into()),
    }
}

fn escape_java_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_cp_constant(pool: &[CpEntry], idx: u16, expected_desc: Option<&str>) -> String {
    match pool.get(usize::from(idx)) {
        Some(CpEntry::Integer(v)) => match expected_desc {
            Some("Z") => if *v != 0 { "true" } else { "false" }.to_owned(),
            Some("C") => {
                if let Some(ch) = char::from_u32(*v as u32)
                    && (ch == ' ' || ch.is_ascii_graphic())
                {
                    if ch == '\'' || ch == '\\' {
                        format!("'\\{ch}'")
                    } else {
                        format!("'{ch}'")
                    }
                } else {
                    format!("(char) {v}")
                }
            }
            Some("B") => format!("(byte) {}", *v as i8),
            Some("S") => format!("(short) {}", *v as i16),
            _ => v.to_string(),
        },
        Some(CpEntry::Float(v)) => {
            if v.is_nan() {
                "Float.NaN".into()
            } else if *v == f32::INFINITY {
                "Float.POSITIVE_INFINITY".into()
            } else if *v == f32::NEG_INFINITY {
                "Float.NEGATIVE_INFINITY".into()
            } else {
                let mut s = format!("{v}");
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                s.push('f');
                s
            }
        }
        Some(CpEntry::Long(v)) => format!("{v}L"),
        Some(CpEntry::Double(v)) => {
            if v.is_nan() {
                "Double.NaN".into()
            } else if *v == f64::INFINITY {
                "Double.POSITIVE_INFINITY".into()
            } else if *v == f64::NEG_INFINITY {
                "Double.NEGATIVE_INFINITY".into()
            } else {
                let mut s = format!("{v}");
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                s
            }
        }
        Some(CpEntry::String(sidx)) => cp_utf8(pool, *sidx)
            .map(|s| escape_java_str(&s))
            .unwrap_or_else(|| "\"\"".into()),
        Some(CpEntry::Class(nidx)) => cp_utf8(pool, *nidx)
            .map(|s| format!("{}.class", descriptor_or_internal_to_java(&s)))
            .unwrap_or_else(|| "Object.class".into()),
        Some(CpEntry::Dynamic(_, nt)) => {
            let (n, _) = cp_name_and_type(pool, *nt);
            sanitize_ident(&n)
        }
        _ => "null".into(),
    }
}

fn sanitize_ident(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean.starts_with(|c: char| c.is_ascii_digit()) {
        format!("id_{clean}")
    } else {
        match clean.as_str() {
            "class" | "interface" | "enum" | "default" | "switch" | "case" | "return" | "if"
            | "else" | "for" | "while" | "do" | "try" | "catch" | "finally" | "throw"
            | "throws" | "public" | "private" | "protected" | "static" | "final" | "abstract"
            | "synchronized" | "volatile" | "transient" | "native" | "new" | "this" | "super"
            | "null" | "true" | "false" | "int" | "long" | "float" | "double" | "boolean"
            | "byte" | "short" | "char" | "void" | "package" | "import" | "extends"
            | "implements" | "instanceof" | "assert" | "var" | "record" | "yield" => {
                format!("{clean}_")
            }
            _ => clean,
        }
    }
}

fn shorten_java_type(fqn: &str) -> String {
    let dotted = fqn.replace('/', ".").replace('$', ".");
    if let Some(rest) = dotted.strip_prefix("java.lang.")
        && !rest.contains('.')
    {
        return rest.to_owned();
    }
    dotted
}

pub(crate) fn descriptor_to_java_type(desc: &str) -> String {
    if desc.starts_with('[') {
        let mut dims = 0usize;
        for ch in desc.bytes() {
            if ch == b'[' {
                dims += 1;
            } else {
                break;
            }
        }
        let base = descriptor_to_java_type(&desc[dims..]);
        let mut out = base;
        for _ in 0..dims {
            out.push_str("[]");
        }
        return out;
    }
    match desc {
        "V" => "void".into(),
        "Z" => "boolean".into(),
        "B" => "byte".into(),
        "S" => "short".into(),
        "C" => "char".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "F" => "float".into(),
        "D" => "double".into(),
        _ => {
            if desc.starts_with('L') && desc.ends_with(';') {
                shorten_java_type(&desc[1..desc.len() - 1])
            } else {
                shorten_java_type(desc)
            }
        }
    }
}

fn descriptor_or_internal_to_java(raw: &str) -> String {
    if raw.starts_with('[') {
        descriptor_to_java_type(raw)
    } else {
        shorten_java_type(raw)
    }
}

pub(crate) fn parse_method_descriptor(desc: &str) -> (Vec<String>, String) {
    let Some(close) = desc.find(')') else {
        return (Vec::new(), "void".into());
    };
    let params_str = &desc[1..close];
    let ret_str = &desc[close + 1..];
    let mut params = Vec::new();
    let bytes = params_str.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'L' {
            if let Some(rel) = params_str[i..].find(';') {
                i += rel + 1;
            } else {
                i = bytes.len();
            }
        } else if i < bytes.len() {
            i += 1;
        }
        params.push(params_str[start..i].to_owned());
    }
    (params, ret_str.to_owned())
}

#[derive(Debug, Clone)]
enum InsnArg {
    None,
    I32(i32),
    Slot(usize),
    Cp(u16),
    Branch(usize),
    Switch {
        default_pc: usize,
        cases: Vec<(i32, usize)>,
    },
    Iinc(usize, i16),
    NewArray(u8),
    MultiArray(u16, u8),
}

#[derive(Debug, Clone)]
struct JvmOp {
    pc: usize,
    next_pc: usize,
    opcode: u8,
    arg: InsnArg,
}

fn decode_jvm_ops(code: &[u8]) -> Vec<JvmOp> {
    let mut ops = Vec::new();
    let mut pc = 0usize;
    let r_i16 = |b: &[u8], o: usize| -> i16 {
        i16::from_be_bytes([
            b.get(o).copied().unwrap_or(0),
            b.get(o + 1).copied().unwrap_or(0),
        ])
    };
    let r_u16 = |b: &[u8], o: usize| -> u16 {
        u16::from_be_bytes([
            b.get(o).copied().unwrap_or(0),
            b.get(o + 1).copied().unwrap_or(0),
        ])
    };
    let r_i32 = |b: &[u8], o: usize| -> i32 {
        i32::from_be_bytes([
            b.get(o).copied().unwrap_or(0),
            b.get(o + 1).copied().unwrap_or(0),
            b.get(o + 2).copied().unwrap_or(0),
            b.get(o + 3).copied().unwrap_or(0),
        ])
    };

    while pc < code.len() && ops.len() < MAX_OPS_PER_BLOCK {
        let opcode = code[pc];
        let mut next_pc = pc + 1;
        let arg = match opcode {
            0x10 => {
                next_pc = pc + 2;
                InsnArg::I32(i32::from(code.get(pc + 1).copied().unwrap_or(0) as i8))
            }
            0x11 => {
                next_pc = pc + 3;
                InsnArg::I32(i32::from(r_i16(code, pc + 1)))
            }
            0x12 => {
                next_pc = pc + 2;
                InsnArg::Cp(u16::from(code.get(pc + 1).copied().unwrap_or(0)))
            }
            0x13 | 0x14 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => {
                next_pc = pc + 3;
                InsnArg::Cp(r_u16(code, pc + 1))
            }
            0xb9 | 0xba => {
                next_pc = pc + 5;
                InsnArg::Cp(r_u16(code, pc + 1))
            }
            0x15..=0x19 | 0x36..=0x3a | 0xa9 => {
                next_pc = pc + 2;
                InsnArg::Slot(usize::from(code.get(pc + 1).copied().unwrap_or(0)))
            }
            0x84 => {
                next_pc = pc + 3;
                InsnArg::Iinc(
                    usize::from(code.get(pc + 1).copied().unwrap_or(0)),
                    i16::from(code.get(pc + 2).copied().unwrap_or(0) as i8),
                )
            }
            0x99..=0xa8 | 0xc6 | 0xc7 => {
                next_pc = pc + 3;
                let off = i32::from(r_i16(code, pc + 1));
                let tgt = (pc as i32 + off).max(0) as usize;
                InsnArg::Branch(tgt)
            }
            0xc8 | 0xc9 => {
                next_pc = pc + 5;
                let off = r_i32(code, pc + 1);
                let tgt = (pc as i32 + off).max(0) as usize;
                InsnArg::Branch(tgt)
            }
            0xaa => {
                let pad = (4 - ((pc + 1) % 4)) % 4;
                let base = pc + 1 + pad;
                let def_off = r_i32(code, base);
                let low = r_i32(code, base + 4);
                let high = r_i32(code, base + 8);
                let count = if high >= low {
                    ((high - low) as usize).saturating_add(1).min(512)
                } else {
                    0
                };
                next_pc = base + 12 + count * 4;
                let mut cases = Vec::with_capacity(count);
                for k in 0..count {
                    let off = r_i32(code, base + 12 + k * 4);
                    let tgt = (pc as i32 + off).max(0) as usize;
                    cases.push((low.saturating_add(k as i32), tgt));
                }
                InsnArg::Switch {
                    default_pc: (pc as i32 + def_off).max(0) as usize,
                    cases,
                }
            }
            0xab => {
                let pad = (4 - ((pc + 1) % 4)) % 4;
                let base = pc + 1 + pad;
                let def_off = r_i32(code, base);
                let count = (r_i32(code, base + 4).max(0) as usize).min(512);
                next_pc = base + 8 + count * 8;
                let mut cases = Vec::with_capacity(count);
                for k in 0..count {
                    let key = r_i32(code, base + 8 + k * 8);
                    let off = r_i32(code, base + 12 + k * 8);
                    let tgt = (pc as i32 + off).max(0) as usize;
                    cases.push((key, tgt));
                }
                InsnArg::Switch {
                    default_pc: (pc as i32 + def_off).max(0) as usize,
                    cases,
                }
            }
            0xbc => {
                next_pc = pc + 2;
                InsnArg::NewArray(code.get(pc + 1).copied().unwrap_or(10))
            }
            0xc5 => {
                next_pc = pc + 4;
                InsnArg::MultiArray(r_u16(code, pc + 1), code.get(pc + 3).copied().unwrap_or(1))
            }
            0xc4 => {
                let sub = code.get(pc + 1).copied().unwrap_or(0);
                if sub == 0x84 {
                    next_pc = pc + 6;
                    InsnArg::Iinc(usize::from(r_u16(code, pc + 2)), r_i16(code, pc + 4))
                } else {
                    next_pc = pc + 4;
                    InsnArg::Slot(usize::from(r_u16(code, pc + 2)))
                }
            }
            _ => InsnArg::None,
        };
        if next_pc > code.len() {
            break;
        }
        ops.push(JvmOp {
            pc,
            next_pc,
            opcode,
            arg,
        });
        pc = next_pc;
    }
    ops
}

fn slot_param_map(
    cls: &ParsedClassFile,
    method: &ParsedClassMethod,
    semantic_names: bool,
) -> (BTreeMap<usize, String>, BTreeMap<usize, String>) {
    let (param_descs, _) = parse_method_descriptor(&method.descriptor);
    let is_static = method.access_flags & 0x0008 != 0;
    let mut slot_names = BTreeMap::new();
    let mut slot_types = BTreeMap::new();
    let mut used = BTreeSet::new();
    let mut slot = 0usize;
    if !is_static {
        slot_names.insert(0, "this".to_owned());
        slot_types.insert(0, shorten_java_type(&cls.this_internal));
        used.insert("this".to_owned());
        slot = 1;
    }

    for (idx, desc) in param_descs.iter().enumerate() {
        let jtype = descriptor_to_java_type(desc);
        let debug_name = method
            .locals
            .iter()
            .find(|lv| usize::from(lv.slot) == slot && lv.start_pc == 0 && !lv.name.is_empty())
            .map(|lv| sanitize_ident(&lv.name));
        let mut name = if let Some(dn) = debug_name {
            dn
        } else if semantic_names {
            let role = if idx == 0 && method.name.starts_with("set") {
                VarRole::Param
            } else {
                VarRole::Param
            };
            dev_polish::suggest_identifier(
                &jtype,
                None,
                None,
                role,
                idx,
                DocStyle::Javadoc,
                &mut used,
            )
        } else {
            format!("param{idx}")
        };
        if used.contains(&name) {
            name = format!("{name}_{slot}");
        }
        used.insert(name.clone());
        slot_names.insert(slot, name);
        slot_types.insert(slot, jtype);
        slot += if desc == "J" || desc == "D" { 2 } else { 1 };
    }

    for lv in &method.locals {
        let s = usize::from(lv.slot);
        slot_types
            .entry(s)
            .or_insert_with(|| descriptor_to_java_type(&lv.descriptor));
        if !slot_names.contains_key(&s) && !lv.name.is_empty() {
            let mut candidate = sanitize_ident(&lv.name);
            if used.contains(&candidate) {
                candidate = format!("{candidate}_{s}");
            }
            used.insert(candidate.clone());
            slot_names.insert(s, candidate);
        }
    }
    (slot_names, slot_types)
}

fn newarray_type(atype: u8) -> &'static str {
    match atype {
        4 => "boolean",
        5 => "char",
        6 => "float",
        7 => "double",
        8 => "byte",
        9 => "short",
        10 => "int",
        11 => "long",
        _ => "int",
    }
}

#[derive(Debug, Clone)]
struct JvmVal {
    expr: String,
    ty: Option<String>,
    /// When `Some((elem_type, elems))`, this stack value is an in-progress `new T[N]`
    /// whose elements are being populated via `dup; iconst_i; val; *astore`.
    pending_array: Option<(String, Vec<(usize, String)>)>,
}

impl JvmVal {
    fn new(expr: impl Into<String>, ty: Option<String>) -> Self {
        Self {
            expr: expr.into(),
            ty,
            pending_array: None,
        }
    }

    fn rendered(&self) -> String {
        if let Some((ref elem_ty, ref elems)) = self.pending_array
            && !elems.is_empty()
        {
            let mut sorted = elems.clone();
            sorted.sort_by_key(|(idx, _)| *idx);
            let vals: Vec<&str> = sorted.iter().map(|(_, v)| v.as_str()).collect();
            return format!("new {elem_ty}[]{{{}}}", vals.join(", "));
        }
        self.expr.clone()
    }
}

fn fold_stringbuilder_chain(expr: &str) -> String {
    let Some(rest) = expr.strip_prefix("new StringBuilder()") else {
        return expr.to_owned();
    };
    let Some(mid) = rest.strip_suffix(".toString()") else {
        return expr.to_owned();
    };
    let mut parts = Vec::new();
    let mut cur = mid;
    while let Some(after_dot) = cur.strip_prefix(".append(") {
        let mut depth = 1i32;
        let mut in_str = false;
        let mut esc = false;
        let mut close_idx = None;
        for (i, ch) in after_dot.char_indices() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            if ch == '"' {
                in_str = true;
            } else if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
        }
        let Some(ci) = close_idx else {
            return expr.to_owned();
        };
        parts.push(after_dot[..ci].trim().to_owned());
        cur = &after_dot[ci + 1..];
    }
    if cur.is_empty() && !parts.is_empty() {
        parts.join(" + ")
    } else {
        expr.to_owned()
    }
}

fn clean_jvm_bool_cond(cond: &str) -> String {
    let t = cond.trim();
    let inner = t
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(t);
    for (suffix, negated) in [(" != 0", false), (" == 0", true)] {
        if let Some(lhs) = inner.strip_suffix(suffix) {
            let l = lhs.trim();
            let looks_bool = l.contains(".contains(")
                || l.contains(".startsWith(")
                || l.contains(".endsWith(")
                || l.contains(".equals(")
                || l.contains(".equalsIgnoreCase(")
                || l.contains(".isEmpty()")
                || l.contains(".matches(")
                || l.contains(".exists()")
                || l.contains(".isDirectory()")
                || l.contains(".isFile()")
                || l.contains(".mkdirs()")
                || l.contains(" instanceof ");
            if looks_bool {
                return if negated {
                    format!("!{l}")
                } else {
                    l.to_owned()
                };
            }
        }
    }
    t.to_owned()
}

fn cond_from_branch(opcode: u8, stack: &mut Vec<JvmVal>) -> String {
    let pop1 = |st: &mut Vec<JvmVal>| {
        st.pop()
            .map(|v| v.rendered())
            .unwrap_or_else(|| "0".into())
    };
    let raw = match opcode {
        0x99 => format!("({} == 0)", pop1(stack)),
        0x9a => format!("({} != 0)", pop1(stack)),
        0x9b => format!("({} < 0)", pop1(stack)),
        0x9c => format!("({} >= 0)", pop1(stack)),
        0x9d => format!("({} > 0)", pop1(stack)),
        0x9e => format!("({} <= 0)", pop1(stack)),
        0x9f..=0xa4 => {
            let b = pop1(stack);
            let a = pop1(stack);
            let op = match opcode {
                0x9f => "==",
                0xa0 => "!=",
                0xa1 => "<",
                0xa2 => ">=",
                0xa3 => ">",
                0xa4 => "<=",
                _ => "==",
            };
            format!("({a} {op} {b})")
        }
        0xa5 => {
            let b = pop1(stack);
            let a = pop1(stack);
            format!("({a} == {b})")
        }
        0xa6 => {
            let b = pop1(stack);
            let a = pop1(stack);
            format!("({a} != {b})")
        }
        0xc6 => format!("({} == null)", pop1(stack)),
        0xc7 => format!("({} != null)", pop1(stack)),
        _ => "true".into(),
    };
    clean_jvm_bool_cond(&raw)
}

fn negate_cond(cond: &str) -> String {
    let trimmed = cond.trim();
    if let Some(rest) = trimmed.strip_prefix('!')
        && !rest.starts_with('=')
    {
        return rest.trim().to_owned();
    }
    if let Some((l, r)) = trimmed.split_once(" == ") {
        return clean_jvm_bool_cond(&format!("{l} != {r}"));
    }
    if let Some((l, r)) = trimmed.split_once(" != ") {
        return clean_jvm_bool_cond(&format!("{l} == {r}"));
    }
    if let Some((l, r)) = trimmed.split_once(" >= ") {
        return format!("{l} < {r}");
    }
    if let Some((l, r)) = trimmed.split_once(" <= ") {
        return format!("{l} > {r}");
    }
    if let Some((l, r)) = trimmed.split_once(" > ") {
        return format!("{l} <= {r}");
    }
    if let Some((l, r)) = trimmed.split_once(" < ") {
        return format!("{l} >= {r}");
    }
    format!("!({trimmed})")
}

fn types_compatible(existing: &str, incoming: &str) -> bool {
    if existing == incoming || incoming == "Object" || existing == "Object" {
        return true;
    }
    const INT_LIKE: &[&str] = &["int", "boolean", "byte", "short", "char"];
    INT_LIKE.contains(&existing) && INT_LIKE.contains(&incoming)
}

fn infer_type_from_expr(expr: &str, fallback: &str) -> String {
    if let Some(rest) = expr.strip_prefix("new ") {
        if let Some(p) = rest.find('(') {
            return rest[..p].trim().to_owned();
        }
        if let Some(b) = rest.find('[') {
            return format!("{}[]", rest[..b].trim());
        }
    }
    if expr.starts_with('"') && expr.ends_with('"') {
        return "String".into();
    }
    fallback.to_owned()
}

fn is_primitive_java_type(ty: &str) -> bool {
    matches!(
        ty,
        "int" | "long" | "float" | "double" | "boolean" | "byte" | "short" | "char"
    )
}

#[allow(clippy::too_many_arguments)]
fn lift_linear_range(
    cls: &ParsedClassFile,
    ops: &[JvmOp],
    handlers: &[ParsedExcHandler],
    start_idx: usize,
    end_idx: usize,
    slot_names: &mut BTreeMap<usize, String>,
    slot_types: &mut BTreeMap<usize, String>,
    declared_slots: &mut BTreeSet<usize>,
    active_loops: &[(usize, usize)], // (header_pc, after_latch_pc)
    opened_handlers: &mut BTreeSet<(u16, u16, u16)>,
    semantic_names: bool,
    indent: usize,
    is_ctor: bool,
    ret_desc: &str,
    out_lines: &mut Vec<String>,
) {
    let mut stack: Vec<JvmVal> = Vec::new();
    let pad = "    ".repeat(indent);
    let mut used_names: BTreeSet<String> = slot_names.values().cloned().collect();

    // Pre-scan natural backward-goto loops strictly inside `[start_idx, end_idx)` that are not yet entered.
    let mut loop_spans: BTreeMap<usize, usize> = BTreeMap::new(); // header_idx -> furthest latch_idx
    for j in start_idx..end_idx {
        if matches!(ops[j].opcode, 0xa7 | 0xc8)
            && let InsnArg::Branch(target_pc) = ops[j].arg
            && target_pc <= ops[j].pc
            && !active_loops.iter().any(|(hpc, _)| *hpc == target_pc)
            && let Some(h_idx) = ops.iter().position(|o| o.pc == target_pc)
            && h_idx >= start_idx
            && h_idx < j
        {
            loop_spans
                .entry(h_idx)
                .and_modify(|cur| {
                    if j > *cur {
                        *cur = j;
                    }
                })
                .or_insert(j);
        }
    }

    let local_slot_name = |slot: usize,
                           hint_type: &str,
                           role: VarRole,
                           s_names: &mut BTreeMap<usize, String>,
                           s_types: &mut BTreeMap<usize, String>|
     -> String {
        if let Some(n) = s_names.get(&slot) {
            return n.clone();
        }
        let jtype = s_types
            .get(&slot)
            .cloned()
            .unwrap_or_else(|| hint_type.to_owned());
        let name = if semantic_names {
            let mut local_used: BTreeSet<String> = s_names.values().cloned().collect();
            dev_polish::suggest_identifier(
                &jtype,
                None,
                None,
                role,
                slot,
                DocStyle::Javadoc,
                &mut local_used,
            )
        } else {
            format!("var{slot}")
        };
        s_names.insert(slot, name.clone());
        s_types.entry(slot).or_insert_with(|| jtype);
        name
    };

    let mut idx = start_idx;
    while idx < end_idx {
        let op = &ops[idx];
        let opcode = op.opcode;

        // 0. Check if a guarded `try { ... } catch (...) { ... }` block starts right here.
        if let Some(h) = handlers.iter().find(|h| {
            let key = (h.start_pc, h.end_pc, h.handler_pc);
            !opened_handlers.contains(&key) && usize::from(h.start_pc) == op.pc
        }) {
            let try_end = ops
                .iter()
                .position(|o| o.pc >= usize::from(h.end_pc))
                .unwrap_or(end_idx)
                .min(end_idx);
            let catch_idx = ops
                .iter()
                .position(|o| o.pc == usize::from(h.handler_pc))
                .unwrap_or(try_end);
            if try_end > idx && catch_idx <= end_idx {
                opened_handlers.insert((h.start_pc, h.end_pc, h.handler_pc));
                // Determine where the try block exits cleanly (often `goto after_catch` right before `catch_idx`).
                let mut try_body_end = try_end;
                let mut after_catch_idx = end_idx;
                if try_end < ops.len()
                    && matches!(ops[try_end].opcode, 0xa7 | 0xc8)
                    && let InsnArg::Branch(after_pc) = ops[try_end].arg
                    && let Some(ai) = ops.iter().position(|o| o.pc == after_pc)
                    && ai > catch_idx
                    && ai <= end_idx
                {
                    after_catch_idx = ai;
                } else if try_end > idx
                    && matches!(ops[try_end - 1].opcode, 0xa7 | 0xc8)
                    && let InsnArg::Branch(after_pc) = ops[try_end - 1].arg
                    && let Some(ai) = ops.iter().position(|o| o.pc == after_pc)
                    && ai > catch_idx
                    && ai <= end_idx
                {
                    try_body_end = try_end - 1;
                    after_catch_idx = ai;
                } else if catch_idx < end_idx {
                    // Find shortest catch slice up to next return/throw/goto/loop-latch.
                    let mut c_end = catch_idx + 1;
                    while c_end < end_idx {
                        if matches!(ops[c_end].opcode, 0xa7 | 0xc8 | 0xac..=0xb1 | 0xbf) {
                            c_end += 1;
                            break;
                        }
                        c_end += 1;
                    }
                    after_catch_idx = c_end.min(end_idx);
                }

                out_lines.push(format!("{pad}try {{"));
                lift_linear_range(
                    cls,
                    ops,
                    handlers,
                    idx,
                    try_body_end,
                    slot_names,
                    slot_types,
                    declared_slots,
                    active_loops,
                    opened_handlers,
                    semantic_names,
                    indent + 1,
                    is_ctor,
                    ret_desc,
                    out_lines,
                );
                let catch_ty = h
                    .catch_type
                    .as_deref()
                    .map(shorten_java_type)
                    .unwrap_or_else(|| "Throwable".into());
                // Detect caught exception variable stored at `catch_idx` (`astore`)
                let mut catch_var = "ex".to_owned();
                let mut catch_body_start = catch_idx;
                if catch_idx < ops.len() {
                    let cop = ops[catch_idx].opcode;
                    let c_slot = match (cop, &ops[catch_idx].arg) {
                        (0x3a, InsnArg::Slot(s)) => Some(*s),
                        (0x4b..=0x4e, _) => Some(usize::from(cop - 0x4b)),
                        (0x57, _) => {
                            // `pop` -> empty/ignored catch!
                            catch_body_start = catch_idx + 1;
                            None
                        }
                        _ => None,
                    };
                    if let Some(cs) = c_slot {
                        catch_var = format!("ex{cs}");
                        slot_names.insert(cs, catch_var.clone());
                        slot_types.insert(cs, catch_ty.clone());
                        declared_slots.insert(cs);
                        catch_body_start = catch_idx + 1;
                    }
                }
                out_lines.push(format!("{pad}}} catch ({catch_ty} {catch_var}) {{"));
                if catch_body_start < after_catch_idx {
                    lift_linear_range(
                        cls,
                        ops,
                        handlers,
                        catch_body_start,
                        after_catch_idx,
                        slot_names,
                        slot_types,
                        declared_slots,
                        active_loops,
                        opened_handlers,
                        semantic_names,
                        indent + 1,
                        is_ctor,
                        ret_desc,
                        out_lines,
                    );
                }
                out_lines.push(format!("{pad}}}"));
                idx = after_catch_idx;
                continue;
            }
        }

        // 1. Check if a natural `while` loop starts at `idx` (`header_idx -> latch_idx`).
        if let Some(&latch_idx) = loop_spans.get(&idx)
            && latch_idx < end_idx
        {
            let header_pc = op.pc;
            let after_latch_pc = ops.get(latch_idx + 1).map(|o| o.pc).unwrap_or(usize::MAX);
            let mut next_loops = active_loops.to_vec();
            next_loops.push((header_pc, after_latch_pc));

            // Check if the loop starts with a clean condition guard jumping right to `latch_idx + 1`.
            // (e.g., `iload i; iload n; if_icmpge after_latch`)
            let mut body_start = idx;
            let mut while_cond = "true".to_owned();
            // Peek ahead up to 4 pure push ops for a header condition branch targeting `after_latch_pc`.
            let mut peek_end = idx;
            while peek_end < latch_idx.min(idx + 5)
                && matches!(
                    ops[peek_end].opcode,
                    0x01..=0x2d | 0x85..=0x98 | 0xb2 | 0xb4 | 0xbe
                )
            {
                peek_end += 1;
            }
            if peek_end < latch_idx
                && matches!(ops[peek_end].opcode, 0x99..=0xa6 | 0xc6 | 0xc7)
                && let InsnArg::Branch(tpc) = ops[peek_end].arg
                && tpc == after_latch_pc
            {
                // Evaluate the small push prefix on a scratch stack to build `while (cond)` cleanly.
                let mut hdr_lines = Vec::new();
                lift_linear_range(
                    cls,
                    ops,
                    handlers,
                    idx,
                    peek_end,
                    slot_names,
                    slot_types,
                    declared_slots,
                    &next_loops,
                    opened_handlers,
                    semantic_names,
                    indent,
                    is_ctor,
                    ret_desc,
                    &mut hdr_lines,
                );
                // Re-eval directly only when no side-effect lines were emitted:
                if hdr_lines.is_empty() {
                    let mut tmp_stack: Vec<JvmVal> = Vec::new();
                    for pop_op in &ops[idx..peek_end] {
                        match pop_op.opcode {
                            0x01 => tmp_stack.push(JvmVal::new("null", None)),
                            0x02..=0x08 => tmp_stack.push(JvmVal::new(
                                (i32::from(pop_op.opcode) - 3).to_string(),
                                Some("int".into()),
                            )),
                            0x09..=0x0a => tmp_stack.push(JvmVal::new(
                                format!("{}L", pop_op.opcode - 0x09),
                                Some("long".into()),
                            )),
                            0x15..=0x19 => {
                                if let InsnArg::Slot(s) = pop_op.arg {
                                    let n = local_slot_name(s, "int", VarRole::Local, slot_names, slot_types);
                                    let t = slot_types.get(&s).cloned();
                                    tmp_stack.push(JvmVal::new(n, t));
                                }
                            }
                            0x1a..=0x2d => {
                                let off = pop_op.opcode - 0x1a;
                                let s = usize::from(off % 4);
                                let hint = ["int", "long", "float", "double", "Object"]
                                    [usize::from(off / 4)];
                                let n = local_slot_name(s, hint, VarRole::Local, slot_names, slot_types);
                                let t = slot_types.get(&s).cloned();
                                tmp_stack.push(JvmVal::new(n, t));
                            }
                            0x94..=0x98 => {
                                let b = tmp_stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                                let a = tmp_stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                                tmp_stack.push(JvmVal::new(format!("Long.compare({a}, {b})"), Some("int".into())));
                            }
                            0xbe => {
                                let a = tmp_stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "arr".into());
                                tmp_stack.push(JvmVal::new(format!("{a}.length"), Some("int".into())));
                            }
                            _ => {}
                        }
                    }
                    if !tmp_stack.is_empty() {
                        let raw_c = negate_cond(&cond_from_branch(ops[peek_end].opcode, &mut tmp_stack));
                        // Turn `(Long.compare(a, b) < 0)` into `(a < b)`
                        while_cond = simplify_long_compare_cond(&raw_c);
                        body_start = peek_end + 1;
                    }
                }
            }

            out_lines.push(format!("{pad}while ({while_cond}) {{"));
            lift_linear_range(
                cls,
                ops,
                handlers,
                body_start,
                latch_idx,
                slot_names,
                slot_types,
                declared_slots,
                &next_loops,
                opened_handlers,
                semantic_names,
                indent + 1,
                is_ctor,
                ret_desc,
                out_lines,
            );
            out_lines.push(format!("{pad}}}"));
            idx = latch_idx + 1;
            continue;
        }

        // 2. Conditional branch structuring (`if/else`, `if (...) continue;`, `if (...) break;`)
        if matches!(opcode, 0x99..=0xa6 | 0xc6 | 0xc7)
            && let InsnArg::Branch(target_pc) = op.arg
        {
            // Direct conditional jump back to an active loop header -> `if (cond) continue;`
            if active_loops.iter().any(|(hpc, _)| *hpc == target_pc) {
                let cond = simplify_long_compare_cond(&cond_from_branch(opcode, &mut stack));
                out_lines.push(format!("{pad}if ({cond}) continue;"));
                idx += 1;
                continue;
            }
            // Direct conditional jump to an active loop exit -> `if (cond) break;`
            if active_loops.iter().any(|(_, exit_pc)| *exit_pc == target_pc) {
                let cond = simplify_long_compare_cond(&cond_from_branch(opcode, &mut stack));
                out_lines.push(format!("{pad}if ({cond}) break;"));
                idx += 1;
                continue;
            }
            if target_pc > op.pc {
                if let Some(tgt_idx) = ops.iter().position(|o| o.pc == target_pc)
                    && tgt_idx <= end_idx
                {
                    let cond = simplify_long_compare_cond(&negate_cond(&cond_from_branch(opcode, &mut stack)));
                    // Pattern: `if (!cond) goto next; goto loop_header;` -> `if (cond) continue;`
                    if tgt_idx == idx + 2
                        && matches!(ops[idx + 1].opcode, 0xa7 | 0xc8)
                        && let InsnArg::Branch(jmp_pc) = ops[idx + 1].arg
                    {
                        if active_loops.iter().any(|(hpc, _)| *hpc == jmp_pc) {
                            out_lines.push(format!("{pad}if ({cond}) continue;"));
                            idx = tgt_idx;
                            continue;
                        }
                        if active_loops.iter().any(|(_, exit_pc)| *exit_pc == jmp_pc) {
                            out_lines.push(format!("{pad}if ({cond}) break;"));
                            idx = tgt_idx;
                            continue;
                        }
                    }
                    // Check forward `goto` at tgt_idx - 1 -> `if (...) { ... } else { ... }`
                    if tgt_idx > idx + 1
                        && ops[tgt_idx - 1].opcode == 0xa7
                        && let InsnArg::Branch(else_end_pc) = ops[tgt_idx - 1].arg
                        && else_end_pc > target_pc
                        && let Some(else_end_idx) = ops.iter().position(|o| o.pc == else_end_pc)
                        && else_end_idx <= end_idx
                    {
                        out_lines.push(format!("{pad}if ({cond}) {{"));
                        lift_linear_range(
                            cls,
                            ops,
                            handlers,
                            idx + 1,
                            tgt_idx - 1,
                            slot_names,
                            slot_types,
                            declared_slots,
                            active_loops,
                            opened_handlers,
                            semantic_names,
                            indent + 1,
                            is_ctor,
                            ret_desc,
                            out_lines,
                        );
                        out_lines.push(format!("{pad}}} else {{"));
                        lift_linear_range(
                            cls,
                            ops,
                            handlers,
                            tgt_idx,
                            else_end_idx,
                            slot_names,
                            slot_types,
                            declared_slots,
                            active_loops,
                            opened_handlers,
                            semantic_names,
                            indent + 1,
                            is_ctor,
                            ret_desc,
                            out_lines,
                        );
                        out_lines.push(format!("{pad}}}"));
                        idx = else_end_idx;
                        continue;
                    }
                    out_lines.push(format!("{pad}if ({cond}) {{"));
                    lift_linear_range(
                        cls,
                        ops,
                        handlers,
                        idx + 1,
                        tgt_idx,
                        slot_names,
                        slot_types,
                        declared_slots,
                        active_loops,
                        opened_handlers,
                        semantic_names,
                        indent + 1,
                        is_ctor,
                        ret_desc,
                        out_lines,
                    );
                    out_lines.push(format!("{pad}}}"));
                    idx = tgt_idx;
                    continue;
                }
            } else {
                let cond = simplify_long_compare_cond(&cond_from_branch(opcode, &mut stack));
                out_lines.push(format!("{pad}if ({cond}) continue;"));
                idx += 1;
                continue;
            }
        }

        if let InsnArg::Switch {
            default_pc,
            ref cases,
        } = op.arg
        {
            let key = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
            out_lines.push(format!("{pad}switch ({key}) {{"));
            let mut target_pcs: Vec<(i32, usize)> = cases.clone();
            target_pcs.sort_by_key(|(_, pc)| *pc);
            let def_idx = ops
                .iter()
                .position(|o| o.pc == default_pc)
                .unwrap_or(end_idx);
            let max_switch_end = def_idx.min(end_idx);
            let mut case_starts: Vec<usize> = cases
                .iter()
                .filter_map(|(_, tpc)| ops.iter().position(|o| o.pc == *tpc))
                .collect();
            case_starts.sort_unstable();
            case_starts.dedup();
            let mut grouped: BTreeMap<usize, Vec<i32>> = BTreeMap::new();
            for (k, tpc) in cases {
                if let Some(ci) = ops.iter().position(|o| o.pc == *tpc) {
                    grouped.entry(ci).or_default().push(*k);
                }
            }
            for (ci, keys) in grouped {
                if ci >= end_idx {
                    continue;
                }
                for k in keys {
                    out_lines.push(format!("{pad}    case {k}:"));
                }
                let next_boundary = case_starts
                    .iter()
                    .copied()
                    .find(|&s| s > ci)
                    .unwrap_or(max_switch_end)
                    .min(end_idx);
                let slice_end = if next_boundary > ci && ops[next_boundary - 1].opcode == 0xa7 {
                    next_boundary - 1
                } else {
                    next_boundary
                };
                lift_linear_range(
                    cls,
                    ops,
                    handlers,
                    ci,
                    slice_end,
                    slot_names,
                    slot_types,
                    declared_slots,
                    active_loops,
                    opened_handlers,
                    semantic_names,
                    indent + 2,
                    is_ctor,
                    ret_desc,
                    out_lines,
                );
                if slice_end > ci && !matches!(ops[slice_end - 1].opcode, 0xac..=0xb1 | 0xbf) {
                    out_lines.push(format!("{pad}        break;"));
                }
            }
            out_lines.push(format!("{pad}    default:"));
            if def_idx > idx && def_idx < end_idx {
                lift_linear_range(
                    cls,
                    ops,
                    handlers,
                    def_idx,
                    end_idx.min(def_idx + 12),
                    slot_names,
                    slot_types,
                    declared_slots,
                    active_loops,
                    opened_handlers,
                    semantic_names,
                    indent + 2,
                    is_ctor,
                    ret_desc,
                    out_lines,
                );
            }
            out_lines.push(format!("{pad}        break;"));
            out_lines.push(format!("{pad}}}"));
            break;
        }

        match opcode {
            0x00 => {}
            0x01 => stack.push(JvmVal::new("null", None)),
            0x02..=0x08 => stack.push(JvmVal::new(
                (i32::from(opcode) - 3).to_string(),
                Some("int".into()),
            )),
            0x09..=0x0a => stack.push(JvmVal::new(
                format!("{}L", opcode - 0x09),
                Some("long".into()),
            )),
            0x0b..=0x0d => stack.push(JvmVal::new(
                format!("{}.0f", opcode - 0x0b),
                Some("float".into()),
            )),
            0x0e..=0x0f => stack.push(JvmVal::new(
                format!("{}.0", opcode - 0x0e),
                Some("double".into()),
            )),
            0x10 | 0x11 => {
                if let InsnArg::I32(v) = op.arg {
                    stack.push(JvmVal::new(v.to_string(), Some("int".into())));
                }
            }
            0x12..=0x14 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let expr = format_cp_constant(&cls.pool, cp_idx, None);
                    let ty = match cls.pool.get(usize::from(cp_idx)) {
                        Some(CpEntry::String(_)) => Some("String".into()),
                        Some(CpEntry::Integer(_)) => Some("int".into()),
                        Some(CpEntry::Float(_)) => Some("float".into()),
                        Some(CpEntry::Long(_)) => Some("long".into()),
                        Some(CpEntry::Double(_)) => Some("double".into()),
                        Some(CpEntry::Class(_)) => Some("Class<?>".into()),
                        _ => None,
                    };
                    stack.push(JvmVal::new(expr, ty));
                }
            }
            0x15..=0x19 => {
                if let InsnArg::Slot(s) = op.arg {
                    let hint = match opcode {
                        0x15 => "int",
                        0x16 => "long",
                        0x17 => "float",
                        0x18 => "double",
                        _ => "Object",
                    };
                    let n = local_slot_name(s, hint, VarRole::Local, slot_names, slot_types);
                    let t = slot_types.get(&s).cloned().or_else(|| Some(hint.into()));
                    stack.push(JvmVal::new(n, t));
                }
            }
            0x1a..=0x2d => {
                let off = opcode - 0x1a;
                let group = off / 4;
                let slot = usize::from(off % 4);
                let hint = ["int", "long", "float", "double", "Object"][usize::from(group)];
                let n = local_slot_name(slot, hint, VarRole::Local, slot_names, slot_types);
                let t = slot_types.get(&slot).cloned().or_else(|| Some(hint.into()));
                stack.push(JvmVal::new(n, t));
            }
            0x2e..=0x35 => {
                let i = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                let arr_v = stack.pop().unwrap_or_else(|| JvmVal::new("arr", None));
                let elem_ty = arr_v
                    .ty
                    .as_deref()
                    .and_then(|t| t.strip_suffix("[]"))
                    .map(str::to_owned)
                    .or_else(|| {
                        Some(match opcode {
                            0x2e => "int",
                            0x2f => "long",
                            0x30 => "float",
                            0x31 => "double",
                            0x33 => "byte",
                            0x34 => "char",
                            0x35 => "short",
                            _ => "Object",
                        }
                        .to_owned())
                    });
                stack.push(JvmVal::new(format!("{}[{i}]", arr_v.rendered()), elem_ty));
            }
            0x36..=0x4e => {
                let (slot, hint) = match (opcode, &op.arg) {
                    (0x36..=0x3a, InsnArg::Slot(s)) => {
                        let h = match opcode {
                            0x36 => "int",
                            0x37 => "long",
                            0x38 => "float",
                            0x39 => "double",
                            _ => "Object",
                        };
                        (*s, h)
                    }
                    (0x3b..=0x4e, _) => {
                        let off = opcode - 0x3b;
                        let group = off / 4;
                        (
                            usize::from(off % 4),
                            ["int", "long", "float", "double", "Object"][usize::from(group)],
                        )
                    }
                    _ => (0, "Object"),
                };
                let rhs_v = stack.pop().unwrap_or_else(|| JvmVal::new("null", None));
                let rhs = fold_stringbuilder_chain(&rhs_v.rendered());
                let inferred_ty = rhs_v
                    .ty
                    .filter(|t| t != "Object" && t != "void")
                    .unwrap_or_else(|| infer_type_from_expr(&rhs, hint));

                // Live-range slot splitting: if `slot` was already declared with an incompatible type
                // (e.g., `int val5 = 0;` later reused for `String line = br.readLine();` or `File[]` reused
                // for `BufferedReader`), allocate a brand-new typed local variable!
                let need_split = declared_slots.contains(&slot)
                    && slot_types.get(&slot).is_some_and(|prev_ty| {
                        prev_ty != &inferred_ty
                            && (!types_compatible(prev_ty, &inferred_ty)
                                || (is_primitive_java_type(prev_ty) != is_primitive_java_type(&inferred_ty)))
                    });

                if need_split {
                    used_names.extend(slot_names.values().cloned());
                    let new_name = if semantic_names {
                        dev_polish::suggest_identifier(
                            &inferred_ty,
                            None,
                            None,
                            VarRole::Local,
                            slot,
                            DocStyle::Javadoc,
                            &mut used_names,
                        )
                    } else {
                        let mut k = 2usize;
                        let mut cand = format!("var{slot}_{k}");
                        while used_names.contains(&cand) {
                            k += 1;
                            cand = format!("var{slot}_{k}");
                        }
                        cand
                    };
                    used_names.insert(new_name.clone());
                    slot_names.insert(slot, new_name.clone());
                    slot_types.insert(slot, inferred_ty.clone());
                    out_lines.push(format!("{pad}{inferred_ty} {new_name} = {rhs};"));
                } else if !declared_slots.contains(&slot) {
                    // Upgrade generic `Object` slot type before first declaration!
                    if slot_types.get(&slot).is_none_or(|t| t == "Object") && inferred_ty != "Object" {
                        slot_types.insert(slot, inferred_ty.clone());
                        if !slot_names.contains_key(&slot) && semantic_names {
                            used_names.extend(slot_names.values().cloned());
                            let n = dev_polish::suggest_identifier(
                                &inferred_ty,
                                None,
                                None,
                                VarRole::Local,
                                slot,
                                DocStyle::Javadoc,
                                &mut used_names,
                            );
                            used_names.insert(n.clone());
                            slot_names.insert(slot, n);
                        }
                    }
                    let n = local_slot_name(slot, &inferred_ty, VarRole::Local, slot_names, slot_types);
                    declared_slots.insert(slot);
                    let ty = slot_types
                        .get(&slot)
                        .cloned()
                        .unwrap_or_else(|| inferred_ty.clone());
                    out_lines.push(format!("{pad}{ty} {n} = {rhs};"));
                } else {
                    let n = local_slot_name(slot, &inferred_ty, VarRole::Local, slot_names, slot_types);
                    out_lines.push(format!("{pad}{n} = {rhs};"));
                }
            }
            0x4f..=0x56 => {
                let val = stack
                    .pop()
                    .map(|v| fold_stringbuilder_chain(&v.rendered()))
                    .unwrap_or_else(|| "0".into());
                let i_str = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                let arr_v = stack.pop().unwrap_or_else(|| JvmVal::new("arr", None));
                // Fold `new T[N]; dup; iconst_k; val; *astore` into pending inline array initializer!
                if let Some((ref _elem_ty, _)) = arr_v.pending_array
                    && let Ok(elem_idx) = i_str.parse::<usize>()
                    && let Some(top) = stack.last_mut()
                    && top.expr == arr_v.expr
                    && let Some((_, ref mut elems)) = top.pending_array
                {
                    elems.push((elem_idx, val));
                } else {
                    out_lines.push(format!("{pad}{}[{i_str}] = {val};", arr_v.rendered()));
                }
            }
            0x57 => {
                if let Some(val) = stack.pop() {
                    let expr = fold_stringbuilder_chain(&val.rendered());
                    if expr.contains('(') || expr.starts_with("new ") {
                        out_lines.push(format!("{pad}{expr};"));
                    }
                }
            }
            0x58 => {
                let _ = stack.pop();
            }
            0x59 => {
                if let Some(top) = stack.last().cloned() {
                    stack.push(top);
                }
            }
            0x5c => {
                let len = stack.len();
                if len >= 2 {
                    let a = stack[len - 2].clone();
                    let b = stack[len - 1].clone();
                    stack.push(a);
                    stack.push(b);
                }
            }
            0x5f => {
                let len = stack.len();
                if len >= 2 {
                    stack.swap(len - 1, len - 2);
                }
            }
            0x60..=0x73 | 0x78..=0x83 => {
                let rhs = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                let lhs_v = stack.pop().unwrap_or_else(|| JvmVal::new("0", None));
                let lhs = lhs_v.rendered();
                let sym = match (opcode - 0x60) / 4 {
                    0 => "+",
                    1 => "-",
                    2 => "*",
                    3 => "/",
                    4 => "%",
                    6 => "<<",
                    7 => ">>",
                    8 => match opcode {
                        0x7c | 0x7d => ">>>",
                        0x7e | 0x7f => "&",
                        0x80 | 0x81 => "|",
                        _ => "^",
                    },
                    _ => match opcode {
                        0x78 | 0x79 => "<<",
                        0x7a | 0x7b => ">>",
                        0x7c | 0x7d => ">>>",
                        0x7e | 0x7f => "&",
                        0x80 | 0x81 => "|",
                        _ => "^",
                    },
                };
                let res_ty = match opcode % 4 {
                    0 => Some("int".into()),
                    1 => Some("long".into()),
                    2 => Some("float".into()),
                    _ => Some("double".into()),
                };
                stack.push(JvmVal::new(format!("({lhs} {sym} {rhs})"), res_ty));
            }
            0x74..=0x77 => {
                let a = stack.pop().unwrap_or_else(|| JvmVal::new("0", None));
                stack.push(JvmVal::new(format!("(-{})", a.rendered()), a.ty));
            }
            0x84 => {
                if let InsnArg::Iinc(slot, delta) = op.arg {
                    let n =
                        local_slot_name(slot, "int", VarRole::LoopIndex, slot_names, slot_types);
                    match delta {
                        1 => out_lines.push(format!("{pad}{n}++;")),
                        -1 => out_lines.push(format!("{pad}{n}--;")),
                        d if d > 0 => out_lines.push(format!("{pad}{n} += {d};")),
                        d => out_lines.push(format!("{pad}{n} -= {};", -d)),
                    }
                }
            }
            0x85..=0x93 => {
                let a = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                let (cast, cty) = match opcode {
                    0x85 | 0x8a | 0x8f => ("(long)", "long"),
                    0x86 | 0x89 | 0x90 => ("(float)", "float"),
                    0x87 | 0x8c | 0x8e => ("(double)", "double"),
                    0x88 | 0x8b | 0x8d => ("(int)", "int"),
                    0x91 => ("(byte)", "byte"),
                    0x92 => ("(char)", "char"),
                    _ => ("(short)", "short"),
                };
                stack.push(JvmVal::new(format!("{cast} {a}"), Some(cty.into())));
            }
            0x94..=0x98 => {
                let b = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                let a = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                let fn_name = if opcode == 0x94 {
                    "Long.compare"
                } else if opcode <= 0x96 {
                    "Float.compare"
                } else {
                    "Double.compare"
                };
                stack.push(JvmVal::new(format!("{fn_name}({a}, {b})"), Some("int".into())));
            }
            0xa7 | 0xc8 => {
                if let InsnArg::Branch(target_pc) = op.arg {
                    if active_loops.iter().any(|(hpc, _)| *hpc == target_pc) {
                        out_lines.push(format!("{pad}continue;"));
                    } else if active_loops.iter().any(|(_, exit_pc)| *exit_pc == target_pc) {
                        out_lines.push(format!("{pad}break;"));
                    } else if target_pc <= op.pc {
                        out_lines.push(format!("{pad}continue;"));
                    }
                }
            }
            0xac..=0xb0 => {
                let val = stack
                    .pop()
                    .map(|v| fold_stringbuilder_chain(&v.rendered()))
                    .unwrap_or_else(|| "0".into());
                let out_val = if ret_desc == "Z" {
                    if val == "1" {
                        "true".into()
                    } else if val == "0" {
                        "false".into()
                    } else {
                        val
                    }
                } else {
                    val
                };
                out_lines.push(format!("{pad}return {out_val};"));
            }
            0xb1 => {
                if !is_ctor || idx + 1 < end_idx {
                    out_lines.push(format!("{pad}return;"));
                }
            }
            0xb2 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let (owner, name, desc) = cp_member(&cls.pool, cp_idx);
                    stack.push(JvmVal::new(
                        format!("{}.{name}", shorten_java_type(&owner)),
                        Some(descriptor_to_java_type(&desc)),
                    ));
                }
            }
            0xb3 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let val = stack
                        .pop()
                        .map(|v| fold_stringbuilder_chain(&v.rendered()))
                        .unwrap_or_else(|| "null".into());
                    let (owner, name, desc) = cp_member(&cls.pool, cp_idx);
                    let fval = if desc == "Z" {
                        if val == "1" {
                            "true".into()
                        } else if val == "0" {
                            "false".into()
                        } else {
                            val
                        }
                    } else {
                        val
                    };
                    out_lines.push(format!(
                        "{pad}{}.{name} = {fval};",
                        shorten_java_type(&owner)
                    ));
                }
            }
            0xb4 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let obj = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "this".into());
                    let (_, name, desc) = cp_member(&cls.pool, cp_idx);
                    stack.push(JvmVal::new(
                        format!("{obj}.{name}"),
                        Some(descriptor_to_java_type(&desc)),
                    ));
                }
            }
            0xb5 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let val = stack
                        .pop()
                        .map(|v| fold_stringbuilder_chain(&v.rendered()))
                        .unwrap_or_else(|| "null".into());
                    let obj = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "this".into());
                    let (_, name, desc) = cp_member(&cls.pool, cp_idx);
                    let fval = if desc == "Z" {
                        if val == "1" {
                            "true".into()
                        } else if val == "0" {
                            "false".into()
                        } else {
                            val
                        }
                    } else {
                        val
                    };
                    out_lines.push(format!("{pad}{obj}.{name} = {fval};"));
                }
            }
            0xb6..=0xb9 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let (owner, name, desc) = cp_member(&cls.pool, cp_idx);
                    let (pdescs, ret) = parse_method_descriptor(&desc);
                    let mut args = Vec::with_capacity(pdescs.len());
                    for _ in 0..pdescs.len() {
                        args.push(
                            stack
                                .pop()
                                .map(|v| fold_stringbuilder_chain(&v.rendered()))
                                .unwrap_or_else(|| "null".into()),
                        );
                    }
                    args.reverse();
                    let args_str = args.join(", ");
                    let ret_jty = descriptor_to_java_type(&ret);
                    if opcode == 0xb8 {
                        let call = format!("{}.{name}({args_str})", shorten_java_type(&owner));
                        if ret == "V" {
                            out_lines.push(format!("{pad}{call};"));
                        } else {
                            stack.push(JvmVal::new(call, Some(ret_jty)));
                        }
                    } else {
                        let recv_v = stack.pop().unwrap_or_else(|| JvmVal::new("this", None));
                        let recv = recv_v.rendered();
                        if name == "<init>" {
                            if is_ctor && recv == "this" {
                                if owner
                                    == cls.super_internal.as_deref().unwrap_or("java/lang/Object")
                                {
                                    if !args_str.is_empty() {
                                        out_lines.push(format!("{pad}super({args_str});"));
                                    }
                                } else if owner == cls.this_internal {
                                    out_lines.push(format!("{pad}this({args_str});"));
                                }
                            } else if let Some(raw_ty) = recv.strip_prefix("__uninit_new:") {
                                let new_expr = format!("new {raw_ty}({args_str})");
                                if stack.last().map(|v| v.expr.as_str()) == Some(recv.as_str()) {
                                    if let Some(top) = stack.last_mut() {
                                        top.expr = new_expr;
                                        top.ty = Some(raw_ty.to_owned());
                                    }
                                } else {
                                    out_lines.push(format!("{pad}{new_expr};"));
                                }
                            } else {
                                out_lines.push(format!("{pad}{recv}.{name}({args_str});"));
                            }
                        } else {
                            let target =
                                if opcode == 0xb7 && recv == "this" && owner != cls.this_internal {
                                    "super".to_owned()
                                } else {
                                    recv
                                };
                            let call = fold_stringbuilder_chain(&format!("{target}.{name}({args_str})"));
                            if ret == "V" {
                                out_lines.push(format!("{pad}{call};"));
                            } else {
                                stack.push(JvmVal::new(call, Some(ret_jty)));
                            }
                        }
                    }
                }
            }
            0xba => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let (bsm_idx, name, desc) = match cls.pool.get(usize::from(cp_idx)) {
                        Some(CpEntry::InvokeDynamic(bi, nt)) => {
                            let (n, d) = cp_name_and_type(&cls.pool, *nt);
                            (*bi, n, d)
                        }
                        _ => (0, "dynamic".into(), "()Ljava/lang/Object;".into()),
                    };
                    let (pdescs, ret) = parse_method_descriptor(&desc);
                    let mut args = Vec::with_capacity(pdescs.len());
                    for _ in 0..pdescs.len() {
                        args.push(
                            stack
                                .pop()
                                .map(|v| fold_stringbuilder_chain(&v.rendered()))
                                .unwrap_or_else(|| "null".into()),
                        );
                    }
                    args.reverse();
                    let bsm_owner = cls
                        .bootstraps
                        .get(usize::from(bsm_idx))
                        .and_then(|b| {
                            if let Some(CpEntry::MethodHandle(_, mref)) =
                                cls.pool.get(usize::from(b.handle_index))
                            {
                                Some(cp_member(&cls.pool, *mref).0)
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default();
                    let bsm_is_concat = bsm_owner.contains("StringConcatFactory");
                    let bsm_is_lambda = bsm_owner.contains("LambdaMetafactory");
                    let expr = if bsm_is_concat {
                        let recipe = cls
                            .bootstraps
                            .get(usize::from(bsm_idx))
                            .and_then(|b| b.args.first())
                            .map(|&a| format_cp_constant(&cls.pool, a, None))
                            .unwrap_or_default();
                        if !recipe.is_empty() && args.len() == 1 {
                            let clean_r = recipe.trim_matches('"').replace('\u{0001}', "");
                            format!("{} + {}", escape_java_str(&clean_r), args[0])
                        } else if !args.is_empty() {
                            args.join(" + ")
                        } else {
                            "\"\"".into()
                        }
                    } else if bsm_is_lambda {
                        let target_ref = cls
                            .bootstraps
                            .get(usize::from(bsm_idx))
                            .and_then(|b| b.args.get(1))
                            .and_then(|&a| {
                                if let Some(CpEntry::MethodHandle(_, mref)) =
                                    cls.pool.get(usize::from(a))
                                {
                                    let (o, m, _) = cp_member(&cls.pool, *mref);
                                    Some(format!("{}::{m}", shorten_java_type(&o)))
                                } else {
                                    None
                                }
                            })
                            .unwrap_or_else(|| format!("this::{name}"));
                        if args.is_empty() {
                            target_ref
                        } else {
                            format!("(/* captures: {} */ {target_ref})", args.join(", "))
                        }
                    } else {
                        format!("{name}({})", args.join(", "))
                    };
                    if ret == "V" {
                        out_lines.push(format!("{pad}{expr};"));
                    } else {
                        stack.push(JvmVal::new(expr, Some(descriptor_to_java_type(&ret))));
                    }
                }
            }
            0xbb => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let ty = cp_class(&cls.pool, cp_idx)
                        .map(|s| shorten_java_type(&s))
                        .unwrap_or_else(|| "Object".into());
                    stack.push(JvmVal::new(format!("__uninit_new:{ty}"), Some(ty)));
                }
            }
            0xbc => {
                if let InsnArg::NewArray(atype) = op.arg {
                    let len = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                    let elem = newarray_type(atype);
                    let mut v = JvmVal::new(format!("new {elem}[{len}]"), Some(format!("{elem}[]")));
                    v.pending_array = Some((elem.to_owned(), Vec::new()));
                    stack.push(v);
                }
            }
            0xbd => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let len = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into());
                    let ty = cp_class(&cls.pool, cp_idx)
                        .map(|s| descriptor_or_internal_to_java(&s))
                        .unwrap_or_else(|| "Object".into());
                    let mut v = JvmVal::new(format!("new {ty}[{len}]"), Some(format!("{ty}[]")));
                    v.pending_array = Some((ty, Vec::new()));
                    stack.push(v);
                }
            }
            0xbe => {
                let arr = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "arr".into());
                stack.push(JvmVal::new(format!("{arr}.length"), Some("int".into())));
            }
            0xbf => {
                let exc = stack
                    .pop()
                    .map(|v| v.rendered())
                    .unwrap_or_else(|| "new RuntimeException()".into());
                out_lines.push(format!("{pad}throw {exc};"));
            }
            0xc0 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let val = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "null".into());
                    let ty = cp_class(&cls.pool, cp_idx)
                        .map(|s| descriptor_or_internal_to_java(&s))
                        .unwrap_or_else(|| "Object".into());
                    stack.push(JvmVal::new(format!("(({ty}) {val})"), Some(ty)));
                }
            }
            0xc1 => {
                if let InsnArg::Cp(cp_idx) = op.arg {
                    let val = stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "null".into());
                    let ty = cp_class(&cls.pool, cp_idx)
                        .map(|s| descriptor_or_internal_to_java(&s))
                        .unwrap_or_else(|| "Object".into());
                    stack.push(JvmVal::new(
                        format!("({val} instanceof {ty})"),
                        Some("boolean".into()),
                    ));
                }
            }
            0xc5 => {
                if let InsnArg::MultiArray(cp_idx, dims) = op.arg {
                    let mut counts = Vec::new();
                    for _ in 0..dims {
                        counts.push(stack.pop().map(|v| v.rendered()).unwrap_or_else(|| "0".into()));
                    }
                    counts.reverse();
                    let raw = cp_class(&cls.pool, cp_idx)
                        .map(|s| descriptor_or_internal_to_java(&s))
                        .unwrap_or_else(|| "Object[][]".into());
                    let base = raw.trim_end_matches("[]");
                    let brackets: String = counts.into_iter().map(|c| format!("[{c}]")).collect();
                    stack.push(JvmVal::new(format!("new {base}{brackets}"), Some(raw)));
                }
            }
            0xc2 | 0xc3 => {
                let _ = stack.pop();
            }
            _ => {}
        }
        idx += 1;
    }
}

fn simplify_long_compare_cond(cond: &str) -> String {
    let t = cond.trim();
    let inner = t
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(t);
    for prefix in ["Long.compare(", "Float.compare(", "Double.compare("] {
        if let Some(after) = inner.strip_prefix(prefix)
            && let Some((args, tail)) = after.split_once(") ")
            && let Some((lhs, rhs)) = args.split_once(", ")
            && let Some(op_part) = tail.strip_suffix(" 0")
        {
            return format!("({lhs} {op_part} {rhs})");
        }
    }
    t.to_owned()
}

pub(crate) fn render_parsed_class_java(
    cls: &ParsedClassFile,
    lineage: &LineageGraph,
    semantic_names: bool,
) -> (String, usize) {
    let fqn = cls.fqn();
    let (package_name, class_name) = match fqn.rsplit_once('.') {
        Some((p, c)) => (p.to_owned(), c.to_owned()),
        None => (String::new(), fqn.clone()),
    };

    let mut out = String::new();
    if !package_name.is_empty() {
        let _ = writeln!(out, "package {package_name};\n");
    }

    let fallback_node = ClassNode {
        fqn: fqn.clone(),
        simple_name: class_name.clone(),
        language: "java".into(),
        super_fqn: cls
            .super_internal
            .as_deref()
            .filter(|s| *s != "java/lang/Object")
            .map(|s| s.replace('/', ".")),
        interfaces: cls.interfaces.iter().map(|i| i.replace('/', ".")).collect(),
        direct_subclasses: Vec::new(),
        vtable_va: None,
        estimated_size: None,
        methods: Vec::new(),
        oss_deps: Vec::new(),
    };
    let cls_node = lineage.classes.get(&fqn).unwrap_or(&fallback_node);
    let doc = dev_polish::render_class_doc(DocStyle::Javadoc, cls_node, lineage, None);
    out.push_str(&doc);

    let is_interface = cls.access_flags & 0x0200 != 0;
    let is_enum = cls.access_flags & 0x4000 != 0;
    let is_abstract = cls.access_flags & 0x0400 != 0 && !is_interface;
    let is_final = cls.access_flags & 0x0010 != 0 && !is_enum;
    let vis = if cls.access_flags & 0x0001 != 0 {
        "public "
    } else {
        ""
    };
    let kind = if is_interface {
        "interface"
    } else if is_enum {
        "enum"
    } else {
        "class"
    };
    let mods = format!(
        "{vis}{}{}{kind}",
        if is_abstract { "abstract " } else { "" },
        if is_final { "final " } else { "" }
    );
    let mut header = format!("{mods} {class_name}");
    if let Some(ref sup) = cls.super_internal
        && sup != "java/lang/Object"
        && sup != "java/lang/Enum"
    {
        let _ = write!(header, " extends {}", shorten_java_type(sup));
    }
    if !cls.interfaces.is_empty() {
        let kw = if is_interface {
            "extends"
        } else {
            "implements"
        };
        let ifaces: Vec<String> = cls
            .interfaces
            .iter()
            .map(|s| shorten_java_type(s))
            .collect();
        let _ = write!(header, " {kw} {}", ifaces.join(", "));
    }
    let _ = writeln!(out, "{header} {{");

    for f in &cls.fields {
        if f.access_flags & 0x1000 != 0 {
            continue;
        }
        let mut fmods = String::new();
        if f.access_flags & 0x0001 != 0 {
            fmods.push_str("public ");
        } else if f.access_flags & 0x0002 != 0 {
            fmods.push_str("private ");
        } else if f.access_flags & 0x0004 != 0 {
            fmods.push_str("protected ");
        }
        if f.access_flags & 0x0008 != 0 {
            fmods.push_str("static ");
        }
        if f.access_flags & 0x0010 != 0 {
            fmods.push_str("final ");
        }
        let ty = descriptor_to_java_type(&f.descriptor);
        let init = f
            .constant_value
            .as_ref()
            .map(|c| format!(" = {c}"))
            .unwrap_or_default();
        let _ = writeln!(out, "    {fmods}{ty} {}{init};", sanitize_ident(&f.name));
    }
    if !cls.fields.is_empty() {
        out.push('\n');
    }

    let mut lifted_methods = 0usize;
    for m in &cls.methods {
        // Skip synthetic bridge methods unless no others
        if m.access_flags & 0x1000 != 0 {
            continue;
        }
        let (param_descs, ret_desc) = parse_method_descriptor(&m.descriptor);
        let is_ctor = m.name == "<init>";
        let is_clinit = m.name == "<clinit>";
        let is_native = m.access_flags & 0x0100 != 0;
        let is_m_abstract = m.access_flags & 0x0400 != 0;

        let ovr = if !is_ctor && !is_clinit && (m.access_flags & 0x0008 == 0) {
            lineage.resolve_override(&fqn, &m.name, param_descs.len(), None)
        } else {
            None
        };
        let callers = lineage.callers_of(&format!("{fqn}.{}", m.name));
        let doc_ctx = MethodDocContext {
            summary: None,
            overrides: ovr.as_ref(),
            callers: &callers,
            resource_refs: &[],
            jni_library: None,
            jni_va: None,
            jni_symbol: None,
            jni_c_file: None,
            native_crypto: &[],
            managed_crypto: &[],
            channel_links: &[],
        };
        let mdoc = dev_polish::render_method_doc(DocStyle::Javadoc, 1, &doc_ctx);
        out.push_str(&mdoc);
        if let Some(ref ov) = ovr
            && !cls
                .interfaces
                .iter()
                .any(|i| i.replace('/', ".") == ov.base_fqn)
        {
            out.push_str("    @Override\n");
        }

        if is_clinit {
            out.push_str("    static {\n");
        } else {
            let mut mmods = String::from("    ");
            if m.access_flags & 0x0001 != 0 && !is_interface {
                mmods.push_str("public ");
            } else if m.access_flags & 0x0002 != 0 {
                mmods.push_str("private ");
            } else if m.access_flags & 0x0004 != 0 {
                mmods.push_str("protected ");
            }
            if m.access_flags & 0x0008 != 0 {
                mmods.push_str("static ");
            }
            if is_m_abstract && !is_interface {
                mmods.push_str("abstract ");
            }
            if is_native {
                mmods.push_str("native ");
            }
            if m.access_flags & 0x0020 != 0 {
                mmods.push_str("synchronized ");
            }

            let (mut slot_names, mut slot_types) = slot_param_map(cls, m, semantic_names);
            let is_static = m.access_flags & 0x0008 != 0;
            let mut slot = if is_static { 0 } else { 1 };
            let mut params_fmt = Vec::with_capacity(param_descs.len());
            for desc in &param_descs {
                let pty = descriptor_to_java_type(desc);
                let pname = slot_names
                    .get(&slot)
                    .cloned()
                    .unwrap_or_else(|| format!("p{slot}"));
                params_fmt.push(format!("{pty} {pname}"));
                slot += if desc == "J" || desc == "D" { 2 } else { 1 };
            }
            let throws_clause = if m.exceptions.is_empty() {
                String::new()
            } else {
                let exs: Vec<String> = m.exceptions.iter().map(|e| shorten_java_type(e)).collect();
                format!(" throws {}", exs.join(", "))
            };
            if is_ctor {
                let _ = write!(
                    out,
                    "{mmods}{class_name}({}){throws_clause}",
                    params_fmt.join(", ")
                );
            } else {
                let ret_ty = descriptor_to_java_type(&ret_desc);
                let _ = write!(
                    out,
                    "{mmods}{ret_ty} {}({}){throws_clause}",
                    sanitize_ident(&m.name),
                    params_fmt.join(", ")
                );
            }
            if is_native || (is_m_abstract && is_interface) || is_m_abstract {
                out.push_str(";\n\n");
                lifted_methods += 1;
                continue;
            }
            out.push_str(" {\n");

            let ops = decode_jvm_ops(&m.code);
            let mut body_lines = Vec::new();
            let param_slots_end: usize = param_descs
                .iter()
                .map(|d| if d == "J" || d == "D" { 2 } else { 1 })
                .sum::<usize>()
                + usize::from(m.access_flags & 0x0008 == 0);
            let mut declared: BTreeSet<usize> = (0..param_slots_end).collect();
            let mut opened_handlers: BTreeSet<(u16, u16, u16)> = BTreeSet::new();
            lift_linear_range(
                cls,
                &ops,
                &m.handlers,
                0,
                ops.len(),
                &mut slot_names,
                &mut slot_types,
                &mut declared,
                &[],
                &mut opened_handlers,
                semantic_names,
                2,
                is_ctor,
                &ret_desc,
                &mut body_lines,
            );

            for line in body_lines {
                out.push_str(&line);
                out.push('\n');
            }
            out.push_str("    }\n\n");
            lifted_methods += 1;
            let _ = (&mut slot_names, &mut slot_types);
            continue;
        }

        // Static initializer body
        let ops = decode_jvm_ops(&m.code);
        let (mut slot_names, mut slot_types) = slot_param_map(cls, m, semantic_names);
        let mut declared: BTreeSet<usize> = slot_names.keys().copied().collect();
        let mut opened_handlers: BTreeSet<(u16, u16, u16)> = BTreeSet::new();
        let mut body_lines = Vec::new();
        lift_linear_range(
            cls,
            &ops,
            &m.handlers,
            0,
            ops.len(),
            &mut slot_names,
            &mut slot_types,
            &mut declared,
            &[],
            &mut opened_handlers,
            semantic_names,
            2,
            false,
            "V",
            &mut body_lines,
        );
        for line in body_lines {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str("    }\n\n");
        lifted_methods += 1;
    }

    out.push_str("}\n");
    (out, lifted_methods)
}

pub fn decompile_jvm_classes(
    class_blobs: &[Vec<u8>],
    opts: &JvmJavaDecompileOptions,
    external_lineage: Option<&LineageGraph>,
) -> Result<JvmJavaReport, String> {
    let mut parsed = Vec::new();
    for blob in class_blobs {
        if let Ok(cls) = ParsedClassFile::parse(blob) {
            parsed.push(cls);
        }
    }
    if parsed.is_empty() {
        return Err("no valid JVM class files found".into());
    }

    let fqns: Vec<String> = parsed.iter().map(ParsedClassFile::fqn).collect();
    let oss_report = oss_resolver::detect_jvm_oss(&fqns, &[], &[], None, opts.oss_policy, None);
    let has_app_or_mod = fqns.iter().any(|f| {
        oss_report
            .detected_libraries
            .iter()
            .all(|l| !l.matched_prefixes.iter().any(|p| f.starts_with(p)))
    }) || oss_report.modified_oss_items > 0;

    let mut graph = external_lineage.cloned().unwrap_or_default();
    let mut suggestions = Vec::new();
    for cls in &parsed {
        let fqn = cls.fqn();
        let simple_name = fqn.rsplit('.').next().unwrap_or(&fqn).to_owned();
        let super_fqn = cls
            .super_internal
            .as_deref()
            .filter(|s| *s != "java/lang/Object")
            .map(|s| s.replace('/', "."));
        let ifaces: Vec<String> = cls.interfaces.iter().map(|i| i.replace('/', ".")).collect();
        let method_sigs: Vec<MethodSigNode> = cls
            .methods
            .iter()
            .map(|m| {
                let (params, _) = parse_method_descriptor(&m.descriptor);
                MethodSigNode {
                    name: m.name.clone(),
                    arity: params.len(),
                    vtable_slot: None,
                    is_abstract: m.access_flags & 0x0400 != 0,
                    is_static: m.access_flags & 0x0008 != 0,
                    param_names: Vec::new(),
                }
            })
            .collect();
        graph.register_class(ClassNode {
            fqn: fqn.clone(),
            simple_name,
            language: "java".into(),
            super_fqn: super_fqn.clone(),
            interfaces: ifaces.clone(),
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: method_sigs,
            oss_deps: Vec::new(),
        });
        let mnames: Vec<String> = cls.methods.iter().map(|m| m.name.clone()).collect();
        if let Some(sug) = dev_polish::suggest_obfuscated_role(
            &fqn,
            super_fqn.as_deref(),
            &ifaces,
            &[],
            &mnames,
            &[],
        ) {
            suggestions.push(sug);
        }
    }
    graph.finalize();

    let mut files = Vec::new();
    let mut oss_classes_skipped = 0usize;
    let mut methods_lifted = 0usize;
    for cls in &parsed {
        if let Some(max) = opts.max_classes
            && files.len() >= max
        {
            break;
        }
        let fqn = cls.fqn();
        if let Some(ref flt) = opts.class_filter
            && !fqn.contains(flt.as_str())
        {
            continue;
        }
        let disp = oss_resolver::classify_symbol_or_class(
            &fqn,
            &oss_report,
            opts.oss_policy,
            has_app_or_mod,
            opts.class_filter.is_some(),
        );
        if matches!(disp, ItemDisposition::SkipUnmodifiedOss(_)) {
            oss_classes_skipped += 1;
            continue;
        }
        let (java_source, lifted) = render_parsed_class_java(cls, &graph, opts.semantic_names);
        let (package_name, class_name) = match fqn.rsplit_once('.') {
            Some((p, c)) => (p.to_owned(), c.to_owned()),
            None => (String::new(), fqn.clone()),
        };
        let relative_path = if package_name.is_empty() {
            format!("{class_name}.java")
        } else {
            format!("{}/{class_name}.java", package_name.replace('.', "/"))
        };
        methods_lifted += lifted;
        files.push(DecompiledJvmJavaClass {
            internal_name: cls.this_internal.clone(),
            fqn,
            package_name,
            class_name,
            relative_path,
            super_fqn: cls.super_internal.as_ref().map(|s| s.replace('/', ".")),
            interfaces: cls.interfaces.iter().map(|i| i.replace('/', ".")).collect(),
            access_flags: cls.access_flags,
            disposition: disp,
            methods_lifted: lifted,
            java_source,
        });
    }

    Ok(JvmJavaReport {
        status: "ok".into(),
        classes_found: parsed.len(),
        classes_emitted: files.len(),
        oss_classes_skipped,
        methods_lifted,
        files,
        oss_report,
        symbol_suggestions: suggestions,
    })
}

pub fn decompile_jvm_path(
    path: &Path,
    opts: &JvmJavaDecompileOptions,
) -> Result<JvmJavaReport, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        return decompile_jvm_classes(&[bytes], opts, None);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let cursor = std::io::Cursor::new(bytes);
        let mut archive = zip::ZipArchive::new(cursor)
            .map_err(|e| format!("failed to open archive {}: {e}", path.display()))?;
        let mut blobs = Vec::new();
        for idx in 0..archive.len().min(MAX_JAR_ENTRIES) {
            let Ok(mut entry) = archive.by_index(idx) else {
                continue;
            };
            let Ok(ename) = entry.name() else {
                continue;
            };
            if ename.ends_with(".class") && !ename.ends_with("module-info.class") {
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok() {
                    blobs.push(buf);
                }
            }
        }
        return decompile_jvm_classes(&blobs, opts, None);
    }
    Err(format!("unsupported JVM file format: {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_utf8(buf: &mut Vec<u8>, s: &str) {
        buf.push(1);
        push_u16(buf, s.len() as u16);
        buf.extend_from_slice(s.as_bytes());
    }

    fn build_minimal_adder_class() -> Vec<u8> {
        let mut c = Vec::new();
        push_u32(&mut c, 0xCAFE_BABE);
        push_u16(&mut c, 0);
        push_u16(&mut c, 55);
        push_u16(&mut c, 12); // cp_count (1..=11)
        // #1 Utf8 com/cuts/sample/Calc
        push_utf8(&mut c, "com/cuts/sample/Calc");
        // #2 Class #1
        c.push(7);
        push_u16(&mut c, 1);
        // #3 Utf8 java/lang/Object
        push_utf8(&mut c, "java/lang/Object");
        // #4 Class #3
        c.push(7);
        push_u16(&mut c, 3);
        // #5 Utf8 addTwo
        push_utf8(&mut c, "addTwo");
        // #6 Utf8 (II)I
        push_utf8(&mut c, "(II)I");
        // #7 Utf8 Code
        push_utf8(&mut c, "Code");
        // #8 Utf8 value
        push_utf8(&mut c, "value");
        // #9 Utf8 I
        push_utf8(&mut c, "I");
        // #10 Utf8 <init>
        push_utf8(&mut c, "<init>");
        // #11 Utf8 ()V
        push_utf8(&mut c, "()V");

        push_u16(&mut c, 0x0021); // public super
        push_u16(&mut c, 2); // this = Calc
        push_u16(&mut c, 4); // super = Object
        push_u16(&mut c, 0); // interfaces

        // 1 field: private int value
        push_u16(&mut c, 1);
        push_u16(&mut c, 0x0002);
        push_u16(&mut c, 8);
        push_u16(&mut c, 9);
        push_u16(&mut c, 0);

        // 1 method: public static int addTwo(int, int)
        push_u16(&mut c, 1);
        push_u16(&mut c, 0x0009); // public static
        push_u16(&mut c, 5); // addTwo
        push_u16(&mut c, 6); // (II)I
        push_u16(&mut c, 1); // 1 attribute: Code
        push_u16(&mut c, 7); // Code
        // iload_0 (0x1a), iload_1 (0x1b), iadd (0x60), ireturn (0xac) -> 4 bytes
        push_u32(&mut c, 12 + 4);
        push_u16(&mut c, 2); // max_stack
        push_u16(&mut c, 2); // max_locals
        push_u32(&mut c, 4); // code_len
        c.extend_from_slice(&[0x1a, 0x1b, 0x60, 0xac]);
        push_u16(&mut c, 0); // exc_len
        push_u16(&mut c, 0); // code attrs
        push_u16(&mut c, 0); // class attrs
        c
    }

    #[test]
    fn lifts_minimal_class_into_java_with_javadoc() {
        let bytes = build_minimal_adder_class();
        let report = decompile_jvm_classes(&[bytes], &JvmJavaDecompileOptions::default(), None)
            .expect("decompile");
        assert_eq!(report.classes_emitted, 1);
        let cls = &report.files[0];
        assert_eq!(cls.fqn, "com.cuts.sample.Calc");
        assert!(cls.java_source.contains("package com.cuts.sample;"));
        assert!(cls.java_source.contains("public class Calc"));
        assert!(cls.java_source.contains("private int value;"));
        assert!(cls.java_source.contains("public static int addTwo(int"));
        assert!(cls.java_source.contains("return ("));
        assert!(cls.java_source.contains("+"));
    }
}

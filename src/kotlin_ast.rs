//! Idiomatic Kotlin `.kt` AST lifter from Android DEX and JVM `.class`/`.jar` inputs.
//!
//! Decodes `@kotlin.Metadata` (`BitEncoding` + `JvmProtoBuf.StringTableTypes` + `ProtoBuf.Class`
//! and `ProtoBuf.Package`), pairs recovered Kotlin signatures/nullability/`data`/`sealed`/`suspend`
//! modifiers with lifted method bodies from `dalvik_java` or `jvm_java_ast`, strips Kotlin compiler
//! intrinsics boilerplate, and renders `KDoc`-annotated `.kt` source files.

#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::collapsible_if,
    clippy::collapsible_match
)]

use crate::dalvik_java::{self, DecompiledJavaClass, JavaDecompileOptions, JavaLinkContext};
use crate::dev_polish::{
    self, ClassNode, DocStyle, LineageGraph, MethodDocContext, SymbolSuggestion,
};
use crate::dex::{DalvikReferences, DexKotlinMetadata};
use crate::jvm_java_ast::{self, JvmJavaDecompileOptions};
use crate::oss_resolver::{self, ItemDisposition, OssPolicy, OssResolutionReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::Path;

const MAX_PROTO_DEPTH: usize = 16;

const PREDEFINED_STRINGS: [&str; 44] = [
    "kotlin/Any",
    "kotlin/Nothing",
    "kotlin/Unit",
    "kotlin/Throwable",
    "kotlin/Number",
    "kotlin/Byte",
    "kotlin/Double",
    "kotlin/Float",
    "kotlin/Int",
    "kotlin/Long",
    "kotlin/Short",
    "kotlin/Boolean",
    "kotlin/Char",
    "kotlin/CharSequence",
    "kotlin/String",
    "kotlin/Comparable",
    "kotlin/Enum",
    "kotlin/Array",
    "kotlin/ByteArray",
    "kotlin/DoubleArray",
    "kotlin/FloatArray",
    "kotlin/IntArray",
    "kotlin/LongArray",
    "kotlin/ShortArray",
    "kotlin/BooleanArray",
    "kotlin/CharArray",
    "kotlin/Cloneable",
    "kotlin/Annotation",
    "kotlin/collections/Iterable",
    "kotlin/collections/MutableIterable",
    "kotlin/collections/Collection",
    "kotlin/collections/MutableCollection",
    "kotlin/collections/List",
    "kotlin/collections/MutableList",
    "kotlin/collections/Set",
    "kotlin/collections/MutableSet",
    "kotlin/collections/Map",
    "kotlin/collections/MutableMap",
    "kotlin/collections/Map.Entry",
    "kotlin/collections/MutableMap.MutableEntry",
    "kotlin/collections/Iterator",
    "kotlin/collections/MutableIterator",
    "kotlin/collections/ListIterator",
    "kotlin/collections/MutableListIterator",
];

#[derive(Debug, Clone)]
pub struct KotlinDecompileOptions {
    pub max_classes: Option<usize>,
    pub class_filter: Option<String>,
    pub oss_policy: OssPolicy,
    pub only_kotlin: bool,
    pub semantic_names: bool,
    pub app_only: bool,
    pub compose_clean: bool,
}

impl Default for KotlinDecompileOptions {
    fn default() -> Self {
        Self {
            max_classes: None,
            class_filter: None,
            oss_policy: OssPolicy::Auto,
            only_kotlin: true,
            semantic_names: true,
            app_only: false,
            compose_clean: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeScreenNode {
    pub owner_class: String,
    pub composable_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub widgets_used: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_literals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub color_literals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_composables: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KotlinDeclKind {
    Class,
    DataClass,
    SealedClass,
    EnumClass,
    Interface,
    Object,
    AnnotationClass,
    FileFacade,
    SyntheticClass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledKotlinFile {
    pub fqn: String,
    pub package_name: String,
    pub file_name: String,
    pub relative_path: String,
    pub kind: KotlinDeclKind,
    #[serde(default)]
    pub disposition: ItemDisposition,
    pub property_count: usize,
    pub function_count: usize,
    pub suspend_function_count: usize,
    pub external_function_count: usize,
    pub kotlin_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KotlinAstReport {
    pub status: String,
    pub metadata_classes_found: usize,
    pub classes_emitted: usize,
    pub oss_classes_skipped: usize,
    pub functions_lifted: usize,
    pub suspend_functions_lifted: usize,
    pub external_functions_lifted: usize,
    pub files: Vec<DecompiledKotlinFile>,
    pub oss_report: OssResolutionReport,
    pub symbol_suggestions: Vec<SymbolSuggestion>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compose_screens: Vec<ComposeScreenNode>,
}

#[derive(Debug, Clone, Default)]
pub struct KtType {
    pub nullable: bool,
    pub class_name: Option<i32>,
    pub type_parameter: Option<i32>,
    pub type_parameter_name: Option<i32>,
    pub type_alias_name: Option<i32>,
    pub flags: i32,
    pub arguments: Vec<KtTypeArg>,
}

#[derive(Debug, Clone, Default)]
pub struct KtTypeArg {
    pub projection: i32, // 0=IN, 1=OUT, 2=INV, 3=STAR
    pub type_node: Option<KtType>,
    pub type_id: Option<i32>,
}

#[derive(Debug, Clone, Default)]
pub struct KtParam {
    pub flags: i32,
    pub name_idx: i32,
    pub type_node: Option<KtType>,
    pub type_id: Option<i32>,
}

impl KtParam {
    pub fn has_default(&self) -> bool {
        (self.flags >> 1) & 1 != 0
    }
    pub fn is_crossinline(&self) -> bool {
        (self.flags >> 2) & 1 != 0
    }
    pub fn is_noinline(&self) -> bool {
        (self.flags >> 3) & 1 != 0
    }
}

#[derive(Debug, Clone, Default)]
pub struct KtFunction {
    pub flags: i32,
    pub old_flags: i32,
    pub name_idx: i32,
    pub return_type: Option<KtType>,
    pub return_type_id: Option<i32>,
    pub receiver_type: Option<KtType>,
    pub receiver_type_id: Option<i32>,
    pub params: Vec<KtParam>,
}

impl KtFunction {
    fn eff_flags(&self) -> i32 {
        if self.flags != 0 {
            self.flags
        } else {
            self.old_flags
        }
    }
    pub fn is_operator(&self) -> bool {
        (self.eff_flags() >> 8) & 1 != 0
    }
    pub fn is_infix(&self) -> bool {
        (self.eff_flags() >> 9) & 1 != 0
    }
    pub fn is_inline(&self) -> bool {
        (self.eff_flags() >> 10) & 1 != 0
    }
    pub fn is_external(&self) -> bool {
        (self.eff_flags() >> 12) & 1 != 0
    }
    pub fn is_suspend(&self) -> bool {
        (self.eff_flags() >> 13) & 1 != 0
    }
    pub fn visibility(&self) -> &'static str {
        match (self.eff_flags() >> 1) & 7 {
            0 => "internal",
            1 => "private",
            2 => "protected",
            _ => "public",
        }
    }
    pub fn modality(&self) -> &'static str {
        match (self.eff_flags() >> 4) & 3 {
            1 => "open",
            2 => "abstract",
            3 => "sealed",
            _ => "final",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct KtProperty {
    pub flags: i32,
    pub old_flags: i32,
    pub name_idx: i32,
    pub return_type: Option<KtType>,
    pub return_type_id: Option<i32>,
}

impl KtProperty {
    fn eff_flags(&self) -> i32 {
        if self.flags != 0 {
            self.flags
        } else {
            self.old_flags
        }
    }
    pub fn is_var(&self) -> bool {
        (self.eff_flags() >> 8) & 1 != 0
    }
    pub fn is_const(&self) -> bool {
        (self.eff_flags() >> 11) & 1 != 0
    }
    pub fn is_lateinit(&self) -> bool {
        (self.eff_flags() >> 12) & 1 != 0
    }
    pub fn visibility(&self) -> &'static str {
        match (self.eff_flags() >> 1) & 7 {
            0 => "internal",
            1 => "private",
            2 => "protected",
            _ => "public",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct KtClassOrPackage {
    pub is_package_facade: bool,
    pub flags: i32,
    pub fq_name_idx: Option<i32>,
    pub companion_name_idx: Option<i32>,
    pub strings: Vec<String>,
    pub type_table: Vec<KtType>,
    pub first_nullable_type: Option<usize>,
    pub constructors: Vec<Vec<KtParam>>,
    pub functions: Vec<KtFunction>,
    pub properties: Vec<KtProperty>,
    pub supertype_ids: Vec<i32>,
    pub supertypes: Vec<KtType>,
}

impl KtClassOrPackage {
    pub fn is_inner(&self) -> bool {
        (self.flags >> 9) & 1 != 0
    }
    pub fn is_data(&self) -> bool {
        (self.flags >> 10) & 1 != 0
    }
    pub fn is_external(&self) -> bool {
        (self.flags >> 11) & 1 != 0
    }
    pub fn is_value(&self) -> bool {
        (self.flags >> 13) & 1 != 0
    }
    pub fn is_fun_interface(&self) -> bool {
        (self.flags >> 14) & 1 != 0
    }
    pub fn modality(&self) -> &'static str {
        match (self.flags >> 4) & 3 {
            1 => "open",
            2 => "abstract",
            3 => "sealed",
            _ => "final",
        }
    }
    pub fn class_kind(&self) -> KotlinDeclKind {
        if self.is_package_facade {
            return KotlinDeclKind::FileFacade;
        }
        match (self.flags >> 6) & 7 {
            1 => KotlinDeclKind::Interface,
            2 => KotlinDeclKind::EnumClass,
            4 => KotlinDeclKind::AnnotationClass,
            5 | 6 => KotlinDeclKind::Object,
            _ => {
                if self.is_data() {
                    KotlinDeclKind::DataClass
                } else if self.modality() == "sealed" {
                    KotlinDeclKind::SealedClass
                } else {
                    KotlinDeclKind::Class
                }
            }
        }
    }

    pub fn get_string(&self, idx: i32) -> &str {
        self.strings
            .get(usize::try_from(idx).unwrap_or(usize::MAX))
            .map(String::as_str)
            .unwrap_or("")
    }

    pub fn resolve_type(&self, direct: Option<&KtType>, id: Option<i32>) -> Option<KtType> {
        if let Some(t) = direct {
            return Some(t.clone());
        }
        let idx = usize::try_from(id?).ok()?;
        let mut t = self.type_table.get(idx)?.clone();
        if let Some(first) = self.first_nullable_type
            && idx >= first
        {
            t.nullable = true;
        }
        Some(t)
    }

    pub fn format_type(&self, ty: &KtType, depth: usize) -> String {
        if depth > 6 {
            return "Any".into();
        }
        let mut base = if let Some(cid) = ty.class_name {
            kotlin_type_short(self.get_string(cid))
        } else if let Some(tpid) = ty.type_parameter_name {
            self.get_string(tpid).to_owned()
        } else if let Some(tp_idx) = ty.type_parameter {
            format!("T{tp_idx}")
        } else if let Some(ta) = ty.type_alias_name {
            kotlin_type_short(self.get_string(ta))
        } else {
            "Any".into()
        };
        if !ty.arguments.is_empty() {
            let mut rendered_args = Vec::with_capacity(ty.arguments.len());
            for arg in &ty.arguments {
                if arg.projection == 3 {
                    rendered_args.push("*".into());
                } else if let Some(at) = self.resolve_type(arg.type_node.as_ref(), arg.type_id) {
                    let prefix = match arg.projection {
                        0 => "in ",
                        1 => "out ",
                        _ => "",
                    };
                    rendered_args.push(format!("{prefix}{}", self.format_type(&at, depth + 1)));
                } else {
                    rendered_args.push("*".into());
                }
            }
            let _ = write!(base, "<{}>", rendered_args.join(", "));
        }
        if ty.nullable {
            base.push('?');
        }
        base
    }
}

fn kotlin_type_short(raw: &str) -> String {
    if raw.is_empty() {
        return "Any".into();
    }
    let cleaned = raw.trim_start_matches('.').replace('/', ".");
    if let Some(short) = cleaned.strip_prefix("kotlin.") {
        if !short.contains('.') {
            return short.to_owned();
        }
        if let Some(col) = short.strip_prefix("collections.") {
            return col.to_owned();
        }
    }
    if let Some(short) = cleaned.strip_prefix("java.lang.")
        && !short.contains('.')
    {
        return short.to_owned();
    }
    cleaned
}

/// Exact inverse of `org.jetbrains.kotlin.metadata.jvm.deserialization.BitEncoding`.
pub fn decode_kotlin_bit_encoding(d1: &[String]) -> Vec<u8> {
    if d1.is_empty() || d1[0].is_empty() {
        return Vec::new();
    }
    let first_u16 = d1[0].encode_utf16().next();
    let collect_u16_bytes = |drop_first: bool| -> Vec<u8> {
        let total: usize = d1.iter().map(|s| s.encode_utf16().count()).sum();
        let mut out = Vec::with_capacity(total);
        for (idx, s) in d1.iter().enumerate() {
            let mut iter = s.encode_utf16();
            if idx == 0 && drop_first {
                let _ = iter.next();
            }
            for unit in iter {
                out.push((unit & 0xff) as u8);
            }
        }
        out
    };

    if first_u16 == Some(0x0000) {
        return collect_u16_bytes(true);
    }
    let mut raw = collect_u16_bytes(first_u16 == Some(0xffff));
    for b in &mut raw {
        *b = b.wrapping_add(127) & 0x7f;
    }
    let out_len = (7 * raw.len()) / 8;
    let mut out = vec![0u8; out_len];
    let mut byte_idx = 0usize;
    let mut bit = 0u32;
    for slot in out.iter_mut() {
        if byte_idx + 1 >= raw.len() {
            break;
        }
        let first = u32::from(raw[byte_idx]) >> bit;
        byte_idx += 1;
        let mask = (1u32 << (bit + 1)) - 1;
        let second = (u32::from(raw[byte_idx]) & mask) << (7 - bit);
        *slot = ((first + second) & 0xff) as u8;
        if bit == 6 {
            byte_idx += 1;
            bit = 0;
        } else {
            bit += 1;
        }
    }
    out
}

struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn has_more(&self) -> bool {
        self.pos < self.buf.len()
    }

    fn varint(&mut self) -> Option<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        while shift < 64 {
            let b = *self.buf.get(self.pos)?;
            self.pos += 1;
            val |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(val);
            }
            shift += 7;
        }
        None
    }

    fn bytes_len_prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.varint()?).ok()?;
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn skip_field(&mut self, wire_type: u64) -> Option<()> {
        match wire_type {
            0 => {
                let _ = self.varint()?;
            }
            1 => {
                self.pos = self.pos.checked_add(8)?;
            }
            2 => {
                let _ = self.bytes_len_prefixed()?;
            }
            5 => {
                self.pos = self.pos.checked_add(4)?;
            }
            _ => return None,
        }
        Some(())
    }
}

#[derive(Default)]
struct StringRecord {
    range: Option<i32>,
    predefined_index: Option<i32>,
    operation: i32,
    substring_indices: Vec<i32>,
    replace_chars: Vec<i32>,
    string: Option<String>,
}

fn parse_string_table_types(bytes: &[u8], d2: &[String]) -> Vec<String> {
    let mut pr = ProtoReader::new(bytes);
    let mut records = Vec::new();
    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        if tag == 10 {
            let Some(rec_bytes) = pr.bytes_len_prefixed() else {
                break;
            };
            let mut rr = ProtoReader::new(rec_bytes);
            let mut rec = StringRecord::default();
            while rr.has_more() {
                let Some(rt) = rr.varint() else { break };
                match rt {
                    8 => rec.range = rr.varint().map(|v| v as i32),
                    16 => rec.predefined_index = rr.varint().map(|v| v as i32),
                    24 => rec.operation = rr.varint().unwrap_or(0) as i32,
                    32 => {
                        if let Some(v) = rr.varint() {
                            rec.substring_indices.push(v as i32);
                        }
                    }
                    34 => {
                        if let Some(pack) = rr.bytes_len_prefixed() {
                            let mut pk = ProtoReader::new(pack);
                            while pk.has_more() {
                                if let Some(v) = pk.varint() {
                                    rec.substring_indices.push(v as i32);
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                    40 => {
                        if let Some(v) = rr.varint() {
                            rec.replace_chars.push(v as i32);
                        }
                    }
                    42 => {
                        if let Some(pack) = rr.bytes_len_prefixed() {
                            let mut pk = ProtoReader::new(pack);
                            while pk.has_more() {
                                if let Some(v) = pk.varint() {
                                    rec.replace_chars.push(v as i32);
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                    50 => {
                        if let Some(s) = rr.bytes_len_prefixed() {
                            rec.string = Some(String::from_utf8_lossy(s).into_owned());
                        }
                    }
                    other => {
                        if rr.skip_field(other & 7).is_none() {
                            break;
                        }
                    }
                }
            }
            records.push(rec);
        } else if pr.skip_field(tag & 7).is_none() {
            break;
        }
    }

    if records.is_empty() {
        return d2.to_vec();
    }

    let mut expanded = Vec::new();
    let mut d2_idx = 0usize;
    for rec in &records {
        let repeat = rec.range.unwrap_or(1).clamp(1, 256) as usize;
        for _ in 0..repeat {
            let mut s = if let Some(ref lit) = rec.string {
                lit.clone()
            } else if let Some(pid) = rec.predefined_index
                && let Some(p) = PREDEFINED_STRINGS.get(usize::try_from(pid).unwrap_or(usize::MAX))
            {
                (*p).to_owned()
            } else if let Some(d2s) = d2.get(d2_idx) {
                d2_idx += 1;
                d2s.clone()
            } else {
                d2_idx += 1;
                String::new()
            };

            if rec.substring_indices.len() >= 2 {
                let start = usize::try_from(rec.substring_indices[0]).unwrap_or(0);
                let end = usize::try_from(rec.substring_indices[1]).unwrap_or(s.len());
                if start <= end
                    && end <= s.len()
                    && s.is_char_boundary(start)
                    && s.is_char_boundary(end)
                {
                    s = s[start..end].to_owned();
                }
            }
            for pair in rec.replace_chars.chunks_exact(2) {
                if let (Some(from_c), Some(to_c)) = (
                    char::from_u32(pair[0] as u32),
                    char::from_u32(pair[1] as u32),
                ) {
                    let mut buf_t = [0u8; 4];
                    s = s.replace(from_c, to_c.encode_utf8(&mut buf_t));
                }
            }
            match rec.operation {
                1 => s = s.replace('$', "."),
                2 => {
                    if s.len() >= 2 {
                        let replaced = if let Some(inner) =
                            s.strip_prefix('L').and_then(|x| x.strip_suffix(';'))
                        {
                            inner.replace('$', ".")
                        } else {
                            s.replace('$', ".")
                        };
                        s = replaced;
                    }
                }
                _ => {}
            }
            expanded.push(s);
        }
    }
    while d2_idx < d2.len() {
        expanded.push(d2[d2_idx].clone());
        d2_idx += 1;
    }
    expanded
}

fn parse_kt_type(bytes: &[u8], depth: usize) -> KtType {
    let mut ty = KtType::default();
    if depth >= MAX_PROTO_DEPTH {
        return ty;
    }
    let mut pr = ProtoReader::new(bytes);
    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        match tag {
            8 => ty.flags = pr.varint().unwrap_or(0) as i32,
            18 => {
                if let Some(arg_bytes) = pr.bytes_len_prefixed() {
                    let mut ar = ProtoReader::new(arg_bytes);
                    let mut arg = KtTypeArg {
                        projection: 2,
                        type_node: None,
                        type_id: None,
                    };
                    while ar.has_more() {
                        let Some(at) = ar.varint() else { break };
                        match at {
                            8 => arg.projection = ar.varint().unwrap_or(2) as i32,
                            18 => {
                                if let Some(tb) = ar.bytes_len_prefixed() {
                                    arg.type_node = Some(parse_kt_type(tb, depth + 1));
                                }
                            }
                            24 => arg.type_id = ar.varint().map(|v| v as i32),
                            other => {
                                if ar.skip_field(other & 7).is_none() {
                                    break;
                                }
                            }
                        }
                    }
                    ty.arguments.push(arg);
                }
            }
            24 => ty.nullable = pr.varint().unwrap_or(0) != 0,
            48 => ty.class_name = pr.varint().map(|v| v as i32),
            56 => ty.type_parameter = pr.varint().map(|v| v as i32),
            72 => ty.type_parameter_name = pr.varint().map(|v| v as i32),
            96 => ty.type_alias_name = pr.varint().map(|v| v as i32),
            other => {
                if pr.skip_field(other & 7).is_none() {
                    break;
                }
            }
        }
    }
    ty
}

fn parse_type_table(bytes: &[u8]) -> (Vec<KtType>, Option<usize>) {
    let mut types = Vec::new();
    let mut first_nullable = None;
    let mut pr = ProtoReader::new(bytes);
    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        match tag {
            10 => {
                if let Some(tb) = pr.bytes_len_prefixed() {
                    types.push(parse_kt_type(tb, 0));
                }
            }
            16 => first_nullable = pr.varint().and_then(|v| usize::try_from(v).ok()),
            other => {
                if pr.skip_field(other & 7).is_none() {
                    break;
                }
            }
        }
    }
    (types, first_nullable)
}

fn parse_value_param(bytes: &[u8]) -> KtParam {
    let mut p = KtParam::default();
    let mut pr = ProtoReader::new(bytes);
    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        match tag {
            8 => p.flags = pr.varint().unwrap_or(0) as i32,
            16 => p.name_idx = pr.varint().unwrap_or(0) as i32,
            26 => {
                if let Some(tb) = pr.bytes_len_prefixed() {
                    p.type_node = Some(parse_kt_type(tb, 0));
                }
            }
            40 => p.type_id = pr.varint().map(|v| v as i32),
            other => {
                if pr.skip_field(other & 7).is_none() {
                    break;
                }
            }
        }
    }
    p
}

fn parse_constructor(bytes: &[u8]) -> Vec<KtParam> {
    let mut params = Vec::new();
    let mut pr = ProtoReader::new(bytes);
    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        match tag {
            18 => {
                if let Some(pb) = pr.bytes_len_prefixed() {
                    params.push(parse_value_param(pb));
                }
            }
            other => {
                if pr.skip_field(other & 7).is_none() {
                    break;
                }
            }
        }
    }
    params
}

fn parse_function(bytes: &[u8]) -> KtFunction {
    let mut f = KtFunction::default();
    let mut pr = ProtoReader::new(bytes);
    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        match tag {
            8 => f.old_flags = pr.varint().unwrap_or(0) as i32,
            16 => f.name_idx = pr.varint().unwrap_or(0) as i32,
            26 => {
                if let Some(tb) = pr.bytes_len_prefixed() {
                    f.return_type = Some(parse_kt_type(tb, 0));
                }
            }
            42 => {
                if let Some(tb) = pr.bytes_len_prefixed() {
                    f.receiver_type = Some(parse_kt_type(tb, 0));
                }
            }
            50 => {
                if let Some(pb) = pr.bytes_len_prefixed() {
                    f.params.push(parse_value_param(pb));
                }
            }
            56 => f.return_type_id = pr.varint().map(|v| v as i32),
            64 => f.receiver_type_id = pr.varint().map(|v| v as i32),
            72 => f.flags = pr.varint().unwrap_or(0) as i32,
            other => {
                if pr.skip_field(other & 7).is_none() {
                    break;
                }
            }
        }
    }
    f
}

fn parse_property(bytes: &[u8]) -> KtProperty {
    let mut p = KtProperty::default();
    let mut pr = ProtoReader::new(bytes);
    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        match tag {
            8 => p.old_flags = pr.varint().unwrap_or(0) as i32,
            16 => p.name_idx = pr.varint().unwrap_or(0) as i32,
            26 => {
                if let Some(tb) = pr.bytes_len_prefixed() {
                    p.return_type = Some(parse_kt_type(tb, 0));
                }
            }
            72 => p.return_type_id = pr.varint().map(|v| v as i32),
            88 => p.flags = pr.varint().unwrap_or(0) as i32,
            other => {
                if pr.skip_field(other & 7).is_none() {
                    break;
                }
            }
        }
    }
    p
}

pub fn decode_kotlin_metadata_proto(meta: &DexKotlinMetadata) -> Option<KtClassOrPackage> {
    if meta.d1.is_empty() {
        return None;
    }
    let decoded = decode_kotlin_bit_encoding(&meta.d1);
    if decoded.is_empty() {
        return None;
    }
    let mut outer = ProtoReader::new(&decoded);
    let st_bytes = outer.bytes_len_prefixed()?;
    let strings = parse_string_table_types(st_bytes, &meta.d2);
    let body = decoded.get(outer.pos..)?;
    let mut pr = ProtoReader::new(body);

    let is_facade = meta.kind == 2 || meta.kind == 5;
    let mut out = KtClassOrPackage {
        is_package_facade: is_facade,
        strings,
        ..Default::default()
    };

    while pr.has_more() {
        let Some(tag) = pr.varint() else { break };
        if is_facade {
            match tag {
                26 => {
                    if let Some(fb) = pr.bytes_len_prefixed() {
                        out.functions.push(parse_function(fb));
                    }
                }
                34 => {
                    if let Some(pb) = pr.bytes_len_prefixed() {
                        out.properties.push(parse_property(pb));
                    }
                }
                242 => {
                    if let Some(tb) = pr.bytes_len_prefixed() {
                        let (ts, fn_idx) = parse_type_table(tb);
                        out.type_table = ts;
                        out.first_nullable_type = fn_idx;
                    }
                }
                other => {
                    if pr.skip_field(other & 7).is_none() {
                        break;
                    }
                }
            }
        } else {
            match tag {
                8 => out.flags = pr.varint().unwrap_or(0) as i32,
                16 => {
                    if let Some(v) = pr.varint() {
                        out.supertype_ids.push(v as i32);
                    }
                }
                18 => {
                    if let Some(pack) = pr.bytes_len_prefixed() {
                        let mut pk = ProtoReader::new(pack);
                        while pk.has_more() {
                            if let Some(v) = pk.varint() {
                                out.supertype_ids.push(v as i32);
                            } else {
                                break;
                            }
                        }
                    }
                }
                24 => out.fq_name_idx = pr.varint().map(|v| v as i32),
                32 => out.companion_name_idx = pr.varint().map(|v| v as i32),
                50 => {
                    if let Some(tb) = pr.bytes_len_prefixed() {
                        out.supertypes.push(parse_kt_type(tb, 0));
                    }
                }
                66 => {
                    if let Some(cb) = pr.bytes_len_prefixed() {
                        out.constructors.push(parse_constructor(cb));
                    }
                }
                74 => {
                    if let Some(fb) = pr.bytes_len_prefixed() {
                        out.functions.push(parse_function(fb));
                    }
                }
                82 => {
                    if let Some(pb) = pr.bytes_len_prefixed() {
                        out.properties.push(parse_property(pb));
                    }
                }
                242 => {
                    if let Some(tb) = pr.bytes_len_prefixed() {
                        let (ts, fn_idx) = parse_type_table(tb);
                        out.type_table = ts;
                        out.first_nullable_type = fn_idx;
                    }
                }
                other => {
                    if pr.skip_field(other & 7).is_none() {
                        break;
                    }
                }
            }
        }
    }
    Some(out)
}

/// Extract `@kotlin.Metadata` from a standalone JVM `.class` buffer (`RuntimeVisibleAnnotations`).
pub fn extract_jvm_kotlin_metadata(class_bytes: &[u8]) -> Option<(String, DexKotlinMetadata)> {
    #[derive(Clone)]
    enum Cp {
        Empty,
        Utf8(String),
        Int(i32),
        Class(u16),
        Other,
    }
    struct R<'a> {
        b: &'a [u8],
        p: usize,
    }
    impl<'a> R<'a> {
        fn u8(&mut self) -> Option<u8> {
            let v = *self.b.get(self.p)?;
            self.p += 1;
            Some(v)
        }
        fn u16(&mut self) -> Option<u16> {
            let s = self.b.get(self.p..self.p + 2)?;
            self.p += 2;
            Some(u16::from_be_bytes([s[0], s[1]]))
        }
        fn u32(&mut self) -> Option<u32> {
            let s = self.b.get(self.p..self.p + 4)?;
            self.p += 4;
            Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        }
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let e = self.p.checked_add(n)?;
            let s = self.b.get(self.p..e)?;
            self.p = e;
            Some(s)
        }
    }

    fn dec_mutf8(raw: &[u8]) -> String {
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
                units.push((u16::from(b0 & 0x1f) << 6) | u16::from(raw[i + 1] & 0x3f));
                i += 2;
            } else if (b0 & 0xf0) == 0xe0 && i + 2 < raw.len() {
                units.push(
                    (u16::from(b0 & 0x0f) << 12)
                        | (u16::from(raw[i + 1] & 0x3f) << 6)
                        | u16::from(raw[i + 2] & 0x3f),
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

    fn skip_ann_value(r: &mut R<'_>) -> Option<()> {
        let tag = r.u8()?;
        match tag {
            b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' | b'c' => {
                let _ = r.u16()?;
            }
            b'e' => {
                let _ = r.u16()?;
                let _ = r.u16()?;
            }
            b'@' => {
                let _ = r.u16()?;
                let pairs = r.u16()?;
                for _ in 0..pairs {
                    let _ = r.u16()?;
                    skip_ann_value(r)?;
                }
            }
            b'[' => {
                let n = r.u16()?;
                for _ in 0..n {
                    skip_ann_value(r)?;
                }
            }
            _ => return None,
        }
        Some(())
    }

    let mut r = R {
        b: class_bytes,
        p: 0,
    };
    if r.u32()? != 0xCAFE_BABE {
        return None;
    }
    let _ = r.u16()?;
    let _ = r.u16()?;
    let cp_count = usize::from(r.u16()?);
    let mut pool = vec![Cp::Empty; 1];
    while pool.len() < cp_count {
        let tag = r.u8()?;
        let entry = match tag {
            1 => {
                let n = usize::from(r.u16()?);
                Cp::Utf8(dec_mutf8(r.take(n)?))
            }
            3 => Cp::Int(r.u32()? as i32),
            4 | 9 | 10 | 11 | 12 | 17 | 18 => {
                let _ = r.take(4)?;
                Cp::Other
            }
            5 | 6 => {
                let _ = r.take(8)?;
                pool.push(Cp::Other);
                if pool.len() < cp_count {
                    pool.push(Cp::Empty);
                }
                continue;
            }
            7 => Cp::Class(r.u16()?),
            8 | 16 | 19 | 20 => {
                let _ = r.take(2)?;
                Cp::Other
            }
            15 => {
                let _ = r.take(3)?;
                Cp::Other
            }
            _ => return None,
        };
        pool.push(entry);
    }
    let _access = r.u16()?;
    let this_cls = r.u16()?;
    let _super_cls = r.u16()?;
    let this_fqn = match pool.get(usize::from(this_cls)) {
        Some(Cp::Class(u)) => match pool.get(usize::from(*u)) {
            Some(Cp::Utf8(s)) => s.replace('/', "."),
            _ => String::new(),
        },
        _ => String::new(),
    };
    let ifaces = usize::from(r.u16()?);
    let _ = r.take(ifaces * 2)?;
    for _ in 0..2 {
        let cnt = usize::from(r.u16()?);
        for _ in 0..cnt {
            let _ = r.take(6)?;
            let acnt = usize::from(r.u16()?);
            for _ in 0..acnt {
                let _ = r.u16()?;
                let alen = r.u32()? as usize;
                let _ = r.take(alen)?;
            }
        }
    }
    let cattr = usize::from(r.u16()?);
    for _ in 0..cattr {
        let aname_idx = r.u16()?;
        let alen = r.u32()? as usize;
        let abytes = r.take(alen)?;
        let is_rva = matches!(pool.get(usize::from(aname_idx)), Some(Cp::Utf8(s)) if s == "RuntimeVisibleAnnotations");
        if !is_rva {
            continue;
        }
        let mut ar = R { b: abytes, p: 0 };
        let ann_count = usize::from(ar.u16()?);
        for _ in 0..ann_count {
            let tidx = ar.u16()?;
            let npairs = usize::from(ar.u16()?);
            let is_kt = matches!(pool.get(usize::from(tidx)), Some(Cp::Utf8(s)) if s == "Lkotlin/Metadata;");
            if !is_kt {
                for _ in 0..npairs {
                    let _ = ar.u16()?;
                    skip_ann_value(&mut ar)?;
                }
                continue;
            }
            let mut meta = DexKotlinMetadata {
                kind: 1,
                ..Default::default()
            };
            for _ in 0..npairs {
                let kidx = ar.u16()?;
                let kname = match pool.get(usize::from(kidx)) {
                    Some(Cp::Utf8(s)) => s.as_str(),
                    _ => "",
                };
                let tag = ar.u8()?;
                match (kname, tag) {
                    ("k", b'I') => {
                        let vidx = ar.u16()?;
                        if let Some(Cp::Int(v)) = pool.get(usize::from(vidx)) {
                            meta.kind = *v;
                        }
                    }
                    ("xi", b'I') => {
                        let vidx = ar.u16()?;
                        if let Some(Cp::Int(v)) = pool.get(usize::from(vidx)) {
                            meta.xi = *v;
                        }
                    }
                    ("xs", b's') => {
                        let vidx = ar.u16()?;
                        if let Some(Cp::Utf8(s)) = pool.get(usize::from(vidx)) {
                            meta.xs = Some(s.clone());
                        }
                    }
                    ("pn", b's') => {
                        let vidx = ar.u16()?;
                        if let Some(Cp::Utf8(s)) = pool.get(usize::from(vidx)) {
                            meta.pn = Some(s.clone());
                        }
                    }
                    (_, b'[') => {
                        let arr_len = usize::from(ar.u16()?);
                        for _ in 0..arr_len {
                            let et = ar.u8()?;
                            match (kname, et) {
                                ("mv", b'I') => {
                                    let vi = ar.u16()?;
                                    if let Some(Cp::Int(v)) = pool.get(usize::from(vi)) {
                                        meta.mv.push(*v);
                                    }
                                }
                                ("d1", b's') => {
                                    let si = ar.u16()?;
                                    if let Some(Cp::Utf8(s)) = pool.get(usize::from(si)) {
                                        meta.d1.push(s.clone());
                                    }
                                }
                                ("d2", b's') => {
                                    let si = ar.u16()?;
                                    if let Some(Cp::Utf8(s)) = pool.get(usize::from(si)) {
                                        meta.d2.push(s.clone());
                                    }
                                }
                                _ => {
                                    ar.p = ar.p.saturating_sub(1);
                                    let _ = skip_ann_value(&mut ar);
                                }
                            }
                        }
                    }
                    _ => {
                        ar.p = ar.p.saturating_sub(1);
                        let _ = skip_ann_value(&mut ar);
                    }
                }
            }
            return Some((this_fqn, meta));
        }
    }
    None
}

fn java_type_to_kotlin(jtype: &str) -> String {
    let t = jtype.trim();
    if let Some(inner) = t.strip_suffix("[]") {
        return match inner {
            "int" => "IntArray".into(),
            "long" => "LongArray".into(),
            "byte" => "ByteArray".into(),
            "short" => "ShortArray".into(),
            "boolean" => "BooleanArray".into(),
            "float" => "FloatArray".into(),
            "double" => "DoubleArray".into(),
            "char" => "CharArray".into(),
            other => format!("Array<{}>", java_type_to_kotlin(other)),
        };
    }
    match t {
        "void" => "Unit".into(),
        "boolean" => "Boolean".into(),
        "byte" => "Byte".into(),
        "short" => "Short".into(),
        "char" => "Char".into(),
        "int" => "Int".into(),
        "long" => "Long".into(),
        "float" => "Float".into(),
        "double" => "Double".into(),
        "Object" | "java.lang.Object" => "Any".into(),
        "String" | "java.lang.String" => "String".into(),
        other => other.to_owned(),
    }
}

fn is_synthetic_kotlin_method_name(name: &str) -> bool {
    name == "copy$default"
        || name.ends_with("$default")
        || (name.starts_with("component")
            && name.len() > 9
            && name[9..].chars().all(|c| c.is_ascii_digit()))
}

fn should_strip_intrinsics_line(trimmed: &str) -> bool {
    trimmed.contains("Intrinsics.checkNotNullParameter(")
        || trimmed.contains("Intrinsics.checkNotNullExpressionValue(")
        || trimmed.contains("Intrinsics.checkExpressionValueIsNotNull(")
        || trimmed.contains("DefaultConstructorMarker")
}

fn escape_kotlin_ident(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "_".into();
    }
    if trimmed.starts_with('`') && trimmed.ends_with('`') {
        return trimmed.to_owned();
    }
    const KT_HARD_KEYWORDS: &[&str] = &[
        "as", "break", "class", "continue", "do", "else", "false", "for", "fun", "if", "in",
        "interface", "is", "null", "object", "package", "return", "super", "this", "throw",
        "true", "try", "typealias", "typeof", "val", "var", "when", "while",
    ];
    if KT_HARD_KEYWORDS.contains(&trimmed) || trimmed.contains('$') {
        format!("`{trimmed}`")
    } else {
        trimmed.to_owned()
    }
}

fn simplify_kotlin_negations(s: &str) -> String {
    let mut out = s.to_owned();
    // Simplify `if (!(a == b))` -> `if (a != b)` and `if (!(a != b))` -> `if (a == b)`
    for (pat, repl) in [
        ("if (!(", "if ("),
        ("while (!(", "while ("),
    ] {
        if let Some(pos) = out.find(pat) {
            let inner_start = pos + pat.len();
            if let Some(end_rel) = out[inner_start..].find("))") {
                let inner = &out[inner_start..inner_start + end_rel];
                let flipped = if !inner.contains("&&") && !inner.contains("||") {
                    if let Some((l, r)) = inner.split_once(" == ") {
                        Some(format!("{l} != {r}"))
                    } else if let Some((l, r)) = inner.split_once(" != ") {
                        Some(format!("{l} == {r}"))
                    } else if let Some((l, r)) = inner.split_once(" <= ") {
                        Some(format!("{l} > {r}"))
                    } else if let Some((l, r)) = inner.split_once(" >= ") {
                        Some(format!("{l} < {r}"))
                    } else if let Some((l, r)) = inner.split_once(" < ") {
                        Some(format!("{l} >= {r}"))
                    } else if let Some((l, r)) = inner.split_once(" > ") {
                        Some(format!("{l} <= {r}"))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(f) = flipped {
                    let mut next = String::with_capacity(out.len());
                    next.push_str(&out[..pos]);
                    next.push_str(repl);
                    next.push_str(&f);
                    next.push(')');
                    next.push_str(&out[inner_start + end_rel + 2..]);
                    out = next;
                }
            }
        }
    }
    out
}

fn replace_kotlin_expr_keywords(s: &str, escaped_vars: &BTreeSet<String>) -> String {
    let mut out = s.replace(" new ", " ");
    if let Some(rest) = out.strip_prefix("new ") {
        out = rest.to_owned();
    }
    out = out.replace("(new ", "(");
    out = out.replace("= new ", "= ");
    out = out.replace(", new ", ", ");
    out = out.replace("return new ", "return ");
    out = out.replace("throw new ", "throw ");
    // Fold `Intrinsics.checkNotNull(x)` -> `x!!`
    while let Some(pos) = out.find("Intrinsics.checkNotNull(") {
        let arg_start = pos + "Intrinsics.checkNotNull(".len();
        let mut depth = 1i32;
        let mut end = None;
        for (i, ch) in out[arg_start..].char_indices() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    end = Some(arg_start + i);
                    break;
                }
            }
        }
        if let Some(e) = end {
            let inner = out[arg_start..e].trim();
            let first_arg = inner.split(',').next().unwrap_or(inner).trim();
            out = format!("{}{}!!{}", &out[..pos], first_arg, &out[e + 1..]);
        } else {
            break;
        }
    }
    // Backtick-escape known local/param identifiers that collide with Kotlin hard keywords.
    for kw in escaped_vars {
        let mut res = String::with_capacity(out.len() + 8);
        let bytes = out.as_bytes();
        let kw_b = kw.as_bytes();
        let mut i = 0;
        let mut in_str = false;
        while i < bytes.len() {
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_str = !in_str;
            }
            if !in_str
                && i + kw_b.len() <= bytes.len()
                && &bytes[i..i + kw_b.len()] == kw_b
                && (i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && bytes[i - 1] != b'_'
                        && bytes[i - 1] != b'`'
                        && bytes[i - 1] != b'.'))
                && (i + kw_b.len() == bytes.len()
                    || (!bytes[i + kw_b.len()].is_ascii_alphanumeric()
                        && bytes[i + kw_b.len()] != b'_'
                        && bytes[i + kw_b.len()] != b'`'))
            {
                // Avoid escaping actual `val ` / `var ` declaration prefixes at start of statement.
                let at_decl_start = (kw == "val" || kw == "var")
                    && out[..i].trim().is_empty()
                    && out[i + kw_b.len()..].starts_with(' ');
                if !at_decl_start {
                    res.push('`');
                    res.push_str(kw);
                    res.push('`');
                    i += kw_b.len();
                    continue;
                }
            }
            res.push(bytes[i] as char);
            i += 1;
        }
        out = res;
    }
    out
}

fn translate_java_stmt_to_kotlin(line: &str) -> Option<String> {
    translate_java_stmt_to_kotlin_ctx(line, &BTreeSet::new(), false)
}

fn translate_java_stmt_to_kotlin_ctx(
    line: &str,
    escaped_vars: &BTreeSet<String>,
    returns_unit: bool,
) -> Option<String> {
    let trimmed = line.trim();
    if should_strip_intrinsics_line(trimmed) {
        return None;
    }
    if trimmed.is_empty() {
        return Some(String::new());
    }
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
        return Some(line.to_owned());
    }
    let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
    let mut s = trimmed.trim_end_matches(';').to_owned();

    if returns_unit && (s == "return Unit.INSTANCE" || s == "return kotlin.Unit.INSTANCE") {
        return Some(format!("{indent}return"));
    }

    // `switch (x) {` -> `when (x) {`
    if let Some(rest) = s.strip_prefix("switch ") {
        s = format!("when {rest}");
    } else if s.starts_with("switch(") {
        s = format!("when {}", &s[6..]);
    } else if let Some(rest) = s.strip_prefix("case ") {
        if let Some(val) = rest.strip_suffix(':') {
            s = format!("{val} ->");
        }
    } else if s == "default:" {
        s = "else ->".into();
    } else if s == "break" {
        return None;
    } else if let Some(rest) = s.strip_prefix("final ") {
        // `final Type name = rhs` -> `val name: Type = rhs`
        if let Some((lhs, rhs)) = rest.split_once(" = ") {
            let parts: Vec<&str> = lhs.split_whitespace().collect();
            if parts.len() == 2 {
                s = format!(
                    "val {}: {} = {rhs}",
                    escape_kotlin_ident(parts[1]),
                    java_type_to_kotlin(parts[0])
                );
            }
        }
    } else if let Some((lhs, rhs)) = s.split_once(" = ") {
        let parts: Vec<&str> = lhs.split_whitespace().collect();
        if parts.len() == 2
            && !matches!(
                parts[0],
                "return" | "throw" | "if" | "while" | "for" | "else"
            )
            && !parts[0].contains('(')
            && !parts[1].contains('.')
            && !parts[1].contains('[')
        {
            s = format!(
                "var {}: {} = {rhs}",
                escape_kotlin_ident(parts[1]),
                java_type_to_kotlin(parts[0])
            );
        }
    } else {
        // Uninitialized Java local declaration: `ViewDataBinding binder` -> `var binder: ViewDataBinding? = null`
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() == 2
            && !matches!(
                parts[0],
                "return" | "throw" | "if" | "while" | "for" | "else" | "package" | "import" | "case"
            )
            && !parts[0].contains('(')
            && !parts[0].contains('{')
            && !parts[1].contains('(')
            && !parts[1].contains('{')
            && !parts[1].contains('.')
            && !parts[1].contains('[')
            && parts[1]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        {
            let kty = java_type_to_kotlin(parts[0]);
            let default_val = match kty.as_str() {
                "Int" | "Short" | "Byte" => "0",
                "Long" => "0L",
                "Float" => "0.0f",
                "Double" => "0.0",
                "Boolean" => "false",
                "Char" => "'\\u0000'",
                _ => "null",
            };
            let nullable = if default_val == "null" { "?" } else { "" };
            s = format!(
                "var {}: {kty}{nullable} = {default_val}",
                escape_kotlin_ident(parts[1])
            );
        }
    }

    s = s.replace(" instanceof ", " is ");
    s = simplify_kotlin_negations(&s);
    s = replace_kotlin_expr_keywords(&s, escaped_vars);
    // Simple null-coalesce `(x != null ? x : y)` -> `(x ?: y)` when direct
    let coalesced = if let Some((before, q_rest)) = s.split_once(" != null ? ")
        && let Some((_, else_p)) = q_rest.split_once(" : ")
    {
        Some(format!("{before} ?: {else_p}"))
    } else {
        None
    };
    if let Some(c) = coalesced {
        s = c;
    }
    Some(format!("{indent}{s}"))
}

fn split_kotlin_pkg_and_class(fqn: &str) -> (String, String) {
    let segs: Vec<&str> = fqn.split('.').collect();
    if segs.len() <= 1 {
        return (String::new(), fqn.to_owned());
    }
    // Stop package at the first UpperCase outer class segment so inner classes
    // like `androidx.databinding.ViewDataBindingKtx.ExternalSyntheticLambda0` keep
    // `package androidx.databinding` instead of treating `ViewDataBindingKtx` as a package.
    if let Some(cls_start) = segs
        .iter()
        .position(|s| s.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
    {
        let pkg = segs[..cls_start].join(".");
        let cls = segs[cls_start..].join("_");
        (pkg, cls)
    } else {
        match fqn.rsplit_once('.') {
            Some((p, c)) => (p.to_owned(), c.to_owned()),
            None => (String::new(), fqn.to_owned()),
        }
    }
}

fn translate_kotlin_body_lines(
    body_lines: &[String],
    base_indent: &str,
    escaped_vars: &BTreeSet<String>,
    returns_unit: bool,
) -> Vec<String> {
    // First track any Java local declarations whose name collides with a Kotlin keyword.
    let mut local_escaped = escaped_vars.clone();
    for line in body_lines {
        let t = line.trim().trim_end_matches(';');
        if let Some((lhs, _)) = t.split_once(" = ") {
            let parts: Vec<&str> = lhs.split_whitespace().collect();
            if parts.len() == 2 && escape_kotlin_ident(parts[1]).starts_with('`') {
                local_escaped.insert(parts[1].to_owned());
            }
        } else {
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() == 2 && escape_kotlin_ident(parts[1]).starts_with('`') {
                local_escaped.insert(parts[1].to_owned());
            }
        }
    }

    let mut out = Vec::with_capacity(body_lines.len());
    let mut i = 0usize;
    while i < body_lines.len() {
        let cur = &body_lines[i];
        let t = cur.trim().trim_end_matches(';');
        // Collapse `Type name;` immediately followed by `name = rhs;` -> `var name: KotlinType = rhs`
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() == 2
            && !t.contains('=')
            && !t.contains('(')
            && !matches!(parts[0], "return" | "throw" | "if" | "while" | "for" | "else")
            && let Some(next_raw) = body_lines.get(i + 1)
        {
            let next_t = next_raw.trim().trim_end_matches(';');
            let prefix = format!("{} = ", parts[1]);
            if let Some(rhs) = next_t.strip_prefix(&prefix) {
                let rel_indent: String = cur.chars().take_while(|c| c.is_whitespace()).collect();
                let merged = format!("{} {} = {};", parts[0], parts[1], rhs);
                if let Some(kl) =
                    translate_java_stmt_to_kotlin_ctx(&merged, &local_escaped, returns_unit)
                {
                    if !kl.trim().is_empty() {
                        out.push(format!("{base_indent}{rel_indent}{}", kl.trim_start()));
                    }
                }
                i += 2;
                continue;
            }
        }

        if let Some(kl) = translate_java_stmt_to_kotlin_ctx(cur, &local_escaped, returns_unit) {
            if !kl.trim().is_empty() {
                // `extract_methods_from_java_source` stripped 4 spaces; inside a class body
                // `base_indent` is `"    "` so `rel_indent` (`"    "` for top-level body stmts)
                // becomes 8 spaces cleanly!
                out.push(format!("{base_indent}{kl}"));
            }
        }
        i += 1;
    }
    out
}

struct MethodExtract {
    header_idx: usize,
    is_static: bool,
    is_native: bool,
    is_ctor: bool,
    name: String,
    params: Vec<(String, String)>,
    return_type: String,
    body_lines: Vec<String>,
}

fn extract_methods_from_java_source(
    java_src: &str,
) -> (
    Vec<(bool, String, String, Option<String>)>,
    Vec<MethodExtract>,
) {
    let lines: Vec<&str> = java_src.lines().collect();
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut in_class = false;
    let mut i = 0;

    while i < lines.len() {
        let t = lines[i].trim();
        if !in_class {
            if (t.contains("class ") || t.contains("interface ") || t.contains("enum "))
                && t.ends_with('{')
            {
                in_class = true;
            }
            i += 1;
            continue;
        }
        if t == "}" && lines[i].starts_with('}') {
            break;
        }
        // Top-level field inside class at 4-space indent
        if lines[i].starts_with("    ")
            && !lines[i].starts_with("     ")
            && t.ends_with(';')
            && !t.contains('(')
            && !t.starts_with("//")
            && !t.starts_with("return")
        {
            let is_val = t.contains("final ");
            let clean = t
                .trim_end_matches(';')
                .replace("public ", "")
                .replace("private ", "")
                .replace("protected ", "")
                .replace("static ", "")
                .replace("final ", "");
            let (decl, init) = match clean.split_once(" = ") {
                Some((l, r)) => (l.trim(), Some(r.trim().to_owned())),
                None => (clean.trim(), None),
            };
            if let Some((ty, name)) = decl.rsplit_once(' ') {
                fields.push((
                    is_val,
                    java_type_to_kotlin(ty),
                    name.trim().to_owned(),
                    init,
                ));
            }
            i += 1;
            continue;
        }
        // Method header at 4-space indent ending with `{` or native `;`
        if lines[i].starts_with("    ")
            && !lines[i].starts_with("     ")
            && t.contains('(')
            && (t.ends_with('{') || (t.contains("native ") && t.ends_with(';')))
            && !t.starts_with("if ")
            && !t.starts_with("for ")
            && !t.starts_with("while ")
            && !t.starts_with("switch ")
        {
            let is_static = t.contains("static ");
            let is_native = t.contains("native ");
            let is_abstract = t.contains("abstract ") && !t.ends_with('{');
            let open_paren = t.find('(').unwrap_or(0);
            let close_paren = t.rfind(')').unwrap_or(open_paren);
            let before_paren = t[..open_paren]
                .replace("public ", "")
                .replace("private ", "")
                .replace("protected ", "")
                .replace("static ", "")
                .replace("final ", "")
                .replace("synchronized ", "")
                .replace("abstract ", "")
                .replace("native ", "");
            let parts: Vec<&str> = before_paren.split_whitespace().collect();
            let (ret_ty, mname, is_ctor) = if parts.len() >= 2 {
                (
                    java_type_to_kotlin(parts[parts.len() - 2]),
                    parts[parts.len() - 1].to_owned(),
                    false,
                )
            } else if parts.len() == 1 {
                ("Unit".into(), parts[0].to_owned(), true)
            } else {
                i += 1;
                continue;
            };
            let params_str = &t[open_paren + 1..close_paren];
            let mut params = Vec::new();
            if !params_str.trim().is_empty() {
                for p in params_str.split(',') {
                    let pt = p.trim();
                    if let Some((ty, nm)) = pt.rsplit_once(' ') {
                        params.push((java_type_to_kotlin(ty.trim()), nm.trim().to_owned()));
                    }
                }
            }
            let mut body_lines = Vec::new();
            if t.ends_with('{') {
                let mut depth = 1i32;
                i += 1;
                while i < lines.len() && depth > 0 {
                    let bl = lines[i];
                    let bt = bl.trim();
                    for ch in bt.chars() {
                        if ch == '{' {
                            depth += 1;
                        } else if ch == '}' {
                            depth -= 1;
                        }
                    }
                    if depth == 0 && bt == "}" {
                        i += 1;
                        break;
                    }
                    let stripped = bl.strip_prefix("    ").unwrap_or(bl);
                    body_lines.push(stripped.to_owned());
                    i += 1;
                }
            } else {
                let _ = is_abstract;
                i += 1;
            }
            methods.push(MethodExtract {
                header_idx: i,
                is_static,
                is_native,
                is_ctor,
                name: mname,
                params,
                return_type: ret_ty,
                body_lines,
            });
            continue;
        }
        i += 1;
    }
    let _ = &methods.iter().map(|m| m.header_idx).collect::<Vec<_>>();
    (fields, methods)
}

fn detect_composable_param_cutoff(
    params: &[(String, String)],
    body_lines: &[String],
) -> Option<usize> {
    let has_composer_param = params
        .iter()
        .position(|(t, _)| t.ends_with("Composer") || t == "androidx.compose.runtime.Composer");
    if let Some(idx) = has_composer_param {
        return Some(idx);
    }
    if body_lines
        .iter()
        .any(|l| l.contains("startRestartGroup(") || l.contains("endRestartGroup("))
    {
        return Some(params.len());
    }
    None
}

fn is_compose_boilerplate_line(line: &str) -> bool {
    const MARKERS: &[&str] = &[
        "startRestartGroup(",
        "endRestartGroup(",
        "updateScope(",
        "isTraceInProgress(",
        "traceEventStart(",
        "traceEventEnd(",
        "sourceInformation(",
        "sourceInformationMarkerStart(",
        "sourceInformationMarkerEnd(",
        "skipToGroupEnd(",
        "getSkipping(",
        "updateChangedFlags(",
        "startReplaceGroup(",
        "endReplaceGroup(",
        "startReplaceableGroup(",
        "endReplaceableGroup(",
    ];
    let t = line.trim();
    MARKERS.iter().any(|m| t.contains(m))
        || (t.contains("$dirty")
            && (t.contains("val ") || t.contains("var ") || t.contains("if (")))
        || (t.starts_with("if (") && t.contains("endRestartGroup"))
}

fn extract_quoted_arg_after(line: &str, needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = 0usize;
    while let Some(rel) = line[cur..].find(needle) {
        let s = cur + rel + needle.len();
        if let Some(end) = line[s..].find('"') {
            let val = &line[s..s + end];
            if !val.is_empty() && val.len() <= 128 {
                out.push(val.to_owned());
            }
            cur = s + end + 1;
        } else {
            break;
        }
    }
    out
}

pub fn clean_composable_kotlin_source(source: &str) -> String {
    let mut out = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim();
        if is_compose_boilerplate_line(t) {
            i += 1;
            continue;
        }
        // Rewrite `fun Name(..., composer: Composer, $changed: Int[, $default: Int])`
        if let Some(fun_pos) = line.find("fun ")
            && let Some(open_rel) = line[fun_pos..].find('(')
            && let Some(close_rel) = line[fun_pos + open_rel..].find(')')
            && (line.contains("Composer") || line.contains("$changed"))
        {
            let indent = &line[..fun_pos];
            let p_start = fun_pos + open_rel + 1;
            let p_end = fun_pos + open_rel + close_rel;
            let params_raw = &line[p_start..p_end];
            let cleaned_params: Vec<&str> = params_raw
                .split(',')
                .map(str::trim)
                .filter(|p| {
                    !p.is_empty()
                        && !p.contains("Composer")
                        && !p.contains("$changed")
                        && !p.contains("$default")
                })
                .collect();
            if !out
                .last()
                .is_some_and(|l: &String| l.trim() == "@Composable")
            {
                out.push(format!("{indent}@Composable"));
            }
            out.push(format!(
                "{}{}{}",
                &line[..p_start],
                cleaned_params.join(", "),
                &line[p_end..]
            ));
            i += 1;
            continue;
        }
        out.push(line.to_owned());
        i += 1;
    }
    out.join("\n")
}

pub fn extract_compose_screens_from_files(
    files: &[DecompiledKotlinFile],
) -> Vec<ComposeScreenNode> {
    const WIDGETS: &[&str] = &[
        "Scaffold",
        "TopAppBar",
        "NavigationBar",
        "LazyColumn",
        "LazyRow",
        "Row",
        "Column",
        "Box",
        "Text",
        "Button",
        "OutlinedButton",
        "IconButton",
        "Image",
        "Icon",
        "Card",
        "ModalBottomSheet",
        "AlertDialog",
        "TextField",
        "Surface",
        "NavHost",
    ];
    let mut nodes = Vec::new();
    for f in files {
        let mut cur_name: Option<String> = None;
        let mut pending_comp = false;
        let mut widgets = std::collections::BTreeSet::new();
        let mut routes = std::collections::BTreeSet::new();
        let mut texts = Vec::new();
        let mut colors = std::collections::BTreeSet::new();
        let mut children = std::collections::BTreeSet::new();
        let mut depth = 0i32;

        let flush = |nodes: &mut Vec<ComposeScreenNode>,
                     cur: &mut Option<String>,
                     w: &mut std::collections::BTreeSet<String>,
                     r: &mut std::collections::BTreeSet<String>,
                     tx: &mut Vec<String>,
                     cl: &mut std::collections::BTreeSet<String>,
                     ch: &mut std::collections::BTreeSet<String>| {
            if let Some(cname) = cur.take() {
                nodes.push(ComposeScreenNode {
                    owner_class: f.fqn.clone(),
                    composable_name: cname,
                    widgets_used: w.iter().cloned().collect(),
                    routes: r.iter().cloned().collect(),
                    text_literals: std::mem::take(tx),
                    color_literals: cl.iter().cloned().collect(),
                    child_composables: ch.iter().cloned().collect(),
                });
            }
            w.clear();
            r.clear();
            tx.clear();
            cl.clear();
            ch.clear();
        };

        for line in f.kotlin_source.lines() {
            let t = line.trim();
            if t == "@Composable" {
                pending_comp = true;
                continue;
            }
            if pending_comp && let Some(fp) = t.find("fun ") {
                let rest = &t[fp + 4..];
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                cur_name = (!name.is_empty()).then_some(name);
                pending_comp = false;
                depth = 0;
            }
            if cur_name.is_some() {
                for &wg in WIDGETS {
                    if t.contains(&format!("{wg}(")) || t.contains(&format!("{wg} {{")) || t == wg {
                        widgets.insert(wg.to_owned());
                    }
                }
                for rt in extract_quoted_arg_after(t, "composable(\"") {
                    routes.insert(rt);
                }
                for tx in extract_quoted_arg_after(t, "Text(\"") {
                    if texts.len() < 32 {
                        texts.push(tx);
                    }
                }
                let mut cc = 0usize;
                while let Some(rel) = t[cc..].find("Color(0x") {
                    let s = cc + rel;
                    if let Some(end) = t[s..].find(')') {
                        colors.insert(t[s..s + end + 1].to_owned());
                        cc = s + end + 1;
                    } else {
                        break;
                    }
                }
                if let Some(call_end) = t.find('(') {
                    let head = t[..call_end].trim();
                    if head.len() > 2
                        && head.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                        && head.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !WIDGETS.contains(&head)
                    {
                        children.insert(head.to_owned());
                    }
                }
                for c in t.chars() {
                    if c == '{' {
                        depth += 1;
                    } else if c == '}' {
                        depth -= 1;
                    }
                }
                if depth <= 0 && t.contains('}') {
                    flush(
                        &mut nodes,
                        &mut cur_name,
                        &mut widgets,
                        &mut routes,
                        &mut texts,
                        &mut colors,
                        &mut children,
                    );
                }
            }
        }
        flush(
            &mut nodes,
            &mut cur_name,
            &mut widgets,
            &mut routes,
            &mut texts,
            &mut colors,
            &mut children,
        );
    }
    nodes
}

fn render_kotlin_source(
    fqn: &str,
    decl_kind: KotlinDeclKind,
    proto: Option<&KtClassOrPackage>,
    java_src: &str,
    lineage: &LineageGraph,
    super_fqn: Option<&str>,
    interfaces: &[String],
) -> (String, usize, usize, usize, usize) {
    let (pkg, raw_cls) = split_kotlin_pkg_and_class(fqn);
    let mut out = String::new();
    if !pkg.is_empty() {
        let _ = writeln!(out, "package {pkg}\n");
    }

    let fallback_node = ClassNode {
        fqn: fqn.to_owned(),
        simple_name: raw_cls.clone(),
        language: "kotlin".into(),
        super_fqn: super_fqn.map(str::to_owned),
        interfaces: interfaces.to_vec(),
        direct_subclasses: Vec::new(),
        vtable_va: None,
        estimated_size: None,
        methods: Vec::new(),
        oss_deps: Vec::new(),
    };
    let cls_node = lineage.classes.get(fqn).unwrap_or(&fallback_node);
    out.push_str(&dev_polish::render_class_doc(
        DocStyle::KDoc,
        cls_node,
        lineage,
        None,
    ));

    let (fields, methods) = extract_methods_from_java_source(java_src);
    let kt_fn_map: BTreeMap<String, &KtFunction> = proto
        .map(|p| {
            p.functions
                .iter()
                .map(|f| (p.get_string(f.name_idx).to_owned(), f))
                .collect()
        })
        .unwrap_or_default();
    let kt_prop_map: BTreeMap<String, &KtProperty> = proto
        .map(|p| {
            p.properties
                .iter()
                .map(|pr| (p.get_string(pr.name_idx).to_owned(), pr))
                .collect()
        })
        .unwrap_or_default();

    let is_facade = decl_kind == KotlinDeclKind::FileFacade;
    let indent = if is_facade { "" } else { "    " };

    // Build header if not top-level file facade
    if !is_facade {
        let kw = match decl_kind {
            KotlinDeclKind::DataClass => "data class",
            KotlinDeclKind::SealedClass => "sealed class",
            KotlinDeclKind::Interface => "interface",
            KotlinDeclKind::EnumClass => "enum class",
            KotlinDeclKind::Object => "object",
            KotlinDeclKind::AnnotationClass => "annotation class",
            _ => "class",
        };
        let mut header = format!("{kw} {raw_cls}");
        if decl_kind == KotlinDeclKind::DataClass
            && let Some(pr) = proto
            && let Some(ctor_params) = pr.constructors.first()
            && !ctor_params.is_empty()
        {
            let mut cparts = Vec::new();
            for cp in ctor_params {
                let pname = pr.get_string(cp.name_idx);
                let pty = pr
                    .resolve_type(cp.type_node.as_ref(), cp.type_id)
                    .map(|t| pr.format_type(&t, 0))
                    .unwrap_or_else(|| "Any".into());
                let is_var = kt_prop_map.get(pname).is_some_and(|p| p.is_var());
                let kw_p = if is_var { "var" } else { "val" };
                cparts.push(format!("{kw_p} {pname}: {pty}"));
            }
            let _ = write!(header, "(\n    {}\n)", cparts.join(",\n    "));
        }
        let mut supertypes = Vec::new();
        if let Some(sup) = super_fqn
            && sup != "java.lang.Object"
            && sup != "java.lang.Enum"
        {
            supertypes.push(sup.rsplit('.').next().unwrap_or(sup).to_owned());
        }
        for iface in interfaces {
            supertypes.push(iface.rsplit('.').next().unwrap_or(iface).to_owned());
        }
        if !supertypes.is_empty() {
            let _ = write!(header, " : {}", supertypes.join(", "));
        }
        let _ = writeln!(out, "{header} {{");
    }

    let mut prop_count = 0usize;
    let mut fn_count = 0usize;
    let mut suspend_count = 0usize;
    let mut ext_count = 0usize;

    // Emit properties (skip data class primary ctor fields already rendered inline)
    let ctor_prop_names: BTreeSet<String> = if decl_kind == KotlinDeclKind::DataClass {
        proto
            .and_then(|p| p.constructors.first())
            .map(|ps| {
                ps.iter()
                    .filter_map(|cp| proto.map(|pr| pr.get_string(cp.name_idx).to_owned()))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };

    for (is_final, jty, fname, init) in &fields {
        if fname.starts_with('$') || fname == "INSTANCE" || ctor_prop_names.contains(fname) {
            continue;
        }
        let kt_prop = kt_prop_map.get(fname.as_str());
        let is_var = kt_prop.map(|p| p.is_var()).unwrap_or(!*is_final);
        let ty = kt_prop
            .and_then(|p| {
                proto.and_then(|pr| pr.resolve_type(p.return_type.as_ref(), p.return_type_id))
            })
            .and_then(|t| proto.map(|pr| pr.format_type(&t, 0)))
            .unwrap_or_else(|| jty.clone());
        let kw_p = if is_var { "var" } else { "val" };
        let rhs = init
            .as_ref()
            .filter(|v| !v.contains("DefaultConstructorMarker"))
            .map(|v| format!(" = {v}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{indent}{kw_p} {}: {ty}{rhs}",
            escape_kotlin_ident(fname)
        );
        prop_count += 1;
    }
    if prop_count > 0 {
        out.push('\n');
    }

    // Group companion static methods cleanly vs instance methods
    for m in &methods {
        if m.is_ctor {
            if decl_kind == KotlinDeclKind::DataClass {
                continue;
            }
            if m.params
                .iter()
                .any(|(t, _)| t.contains("DefaultConstructorMarker"))
            {
                continue;
            }
            let mut escaped_params = BTreeSet::new();
            let ps: Vec<String> = m
                .params
                .iter()
                .map(|(t, n)| {
                    let en = escape_kotlin_ident(n);
                    if en.starts_with('`') {
                        escaped_params.insert(n.clone());
                    }
                    format!("{en}: {t}")
                })
                .collect();
            let _ = writeln!(out, "{indent}constructor({}) {{", ps.join(", "));
            for kl in translate_kotlin_body_lines(&m.body_lines, indent, &escaped_params, true) {
                out.push_str(&kl);
                out.push('\n');
            }
            let _ = writeln!(out, "{indent}}}\n");
            fn_count += 1;
            continue;
        }

        if is_synthetic_kotlin_method_name(&m.name) {
            continue;
        }
        // Skip trivial Kotlin property accessors when already emitted as properties
        if decl_kind == KotlinDeclKind::DataClass
            && (m.name.starts_with("get") || m.name.starts_with("set"))
            && m.body_lines.len() <= 2
            && fields.iter().any(|(_, _, fnm, _)| {
                let cap = format!(
                    "{}{}",
                    fnm.chars()
                        .next()
                        .map(|c| c.to_ascii_uppercase())
                        .unwrap_or('_'),
                    &fnm.get(1..).unwrap_or("")
                );
                m.name == format!("get{cap}") || m.name == format!("set{cap}")
            })
        {
            continue;
        }

        let kt_fn = kt_fn_map.get(m.name.as_str()).copied();
        let is_suspend = kt_fn.is_some_and(KtFunction::is_suspend)
            || m.params
                .last()
                .is_some_and(|(t, _)| t.contains("Continuation"));
        let is_external = m.is_native || kt_fn.is_some_and(KtFunction::is_external);
        let ovr = if !m.is_static {
            lineage.resolve_override(fqn, &m.name, m.params.len(), None)
        } else {
            None
        };
        let callers = lineage.callers_of(&format!("{fqn}.{}", m.name));
        let note_str = if is_suspend {
            Some("Kotlin coroutine suspend function")
        } else {
            None
        };
        let doc_ctx = MethodDocContext {
            summary: note_str,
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
        let indent_lvl = if is_facade { 0 } else { 1 };
        out.push_str(&dev_polish::render_method_doc(
            DocStyle::KDoc,
            indent_lvl,
            &doc_ctx,
        ));

        let mut mods = String::from(indent);
        if ovr.is_some() {
            mods.push_str("override ");
        }
        if let Some(kf) = kt_fn {
            if kf.is_inline() {
                mods.push_str("inline ");
            }
            if kf.is_operator() {
                mods.push_str("operator ");
            }
            if kf.is_infix() {
                mods.push_str("infix ");
            }
        }
        if is_suspend {
            mods.push_str("suspend ");
            suspend_count += 1;
        }
        if is_external {
            mods.push_str("external ");
            ext_count += 1;
        }

        // Strip trailing Kotlin Continuation param for suspend fun
        let compose_cutoff = detect_composable_param_cutoff(&m.params, &m.body_lines);
        let eff_params: Vec<(String, String)> = if is_suspend
            && m.params
                .last()
                .is_some_and(|(t, _)| t.contains("Continuation"))
        {
            m.params[..m.params.len() - 1].to_vec()
        } else if let Some(cut) = compose_cutoff {
            m.params[..cut].to_vec()
        } else {
            m.params.clone()
        };

        let mut escaped_params = BTreeSet::new();
        let rendered_params: Vec<String> = eff_params
            .iter()
            .enumerate()
            .map(|(pi, (jty, pname))| {
                let meta_p = kt_fn.and_then(|kf| kf.params.get(pi));
                let kname_raw = meta_p
                    .and_then(|mp| proto.map(|pr| pr.get_string(mp.name_idx)))
                    .filter(|s| !s.is_empty())
                    .unwrap_or(pname.as_str());
                let kname = escape_kotlin_ident(kname_raw);
                if kname.starts_with('`') {
                    escaped_params.insert(kname_raw.to_owned());
                }
                let kty = meta_p
                    .and_then(|mp| {
                        proto.and_then(|pr| pr.resolve_type(mp.type_node.as_ref(), mp.type_id))
                    })
                    .and_then(|t| proto.map(|pr| pr.format_type(&t, 0)))
                    .unwrap_or_else(|| jty.clone());
                format!("{kname}: {kty}")
            })
            .collect();

        let ret_ty = kt_fn
            .and_then(|kf| {
                proto.and_then(|pr| pr.resolve_type(kf.return_type.as_ref(), kf.return_type_id))
            })
            .and_then(|t| proto.map(|pr| pr.format_type(&t, 0)))
            .unwrap_or_else(|| m.return_type.clone());
        let returns_unit = ret_ty == "Unit"
            || (is_suspend
                && ret_ty == "Any"
                && m.body_lines
                    .iter()
                    .any(|l| l.trim() == "return Unit.INSTANCE;"));
        let ret_suffix = if returns_unit {
            String::new()
        } else {
            format!(": {ret_ty}")
        };
        let fn_name_esc = escape_kotlin_ident(&m.name);

        if is_external || m.body_lines.is_empty() {
            let _ = writeln!(
                out,
                "{mods}fun {fn_name_esc}({}){ret_suffix}\n",
                rendered_params.join(", ")
            );
        } else {
            let _ = writeln!(
                out,
                "{mods}fun {fn_name_esc}({}){ret_suffix} {{",
                rendered_params.join(", ")
            );
            for kl in translate_kotlin_body_lines(
                &m.body_lines,
                indent,
                &escaped_params,
                returns_unit,
            ) {
                out.push_str(&kl);
                out.push('\n');
            }
            let _ = writeln!(out, "{indent}}}\n");
        }
        fn_count += 1;
    }

    if !is_facade {
        out.push_str("}\n");
    }
    (out, prop_count, fn_count, suspend_count, ext_count)
}

pub fn decompile_dex_kotlin_bytes(
    bytes: &[u8],
    opts: &KotlinDecompileOptions,
    external_lineage: Option<&LineageGraph>,
) -> Result<KotlinAstReport, &'static str> {
    decompile_dex_kotlin_bytes_with_pkg(bytes, opts, external_lineage, None)
}

pub fn decompile_dex_kotlin_bytes_with_pkg(
    bytes: &[u8],
    opts: &KotlinDecompileOptions,
    external_lineage: Option<&LineageGraph>,
    app_package: Option<&str>,
) -> Result<KotlinAstReport, &'static str> {
    let dex = DalvikReferences::parse(bytes)?;
    let mut kotlin_metas: BTreeMap<
        String,
        (
            DexKotlinMetadata,
            Option<KtClassOrPackage>,
            Option<String>,
            Vec<String>,
        ),
    > = BTreeMap::new();
    let max_c = opts.max_classes.unwrap_or(2048);

    for idx in 0..dex.class_count() {
        let Ok(cls) = dex.class_def(idx) else {
            continue;
        };
        let desc = cls.descriptor.value.as_str();
        let fqn = desc
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('/', ".");
        // Pre-filter before touching annotation / protobuf metadata on 74-DEX super-apps.
        if let Some(ref cf) = opts.class_filter
            && !desc.contains(cf)
            && !fqn.contains(cf)
        {
            continue;
        }
        if opts.app_only
            && opts.class_filter.is_none()
            && crate::dalvik_java::is_known_ad_or_framework_class(&fqn, app_package)
        {
            continue;
        }
        if let Some(km) = dex.kotlin_class_metadata(&cls) {
            let super_fqn = cls
                .superclass_type_index
                .and_then(|s| dex.type_descriptor(s, cls.class_def_offset).ok())
                .map(|d| {
                    d.value
                        .trim_start_matches('L')
                        .trim_end_matches(';')
                        .replace('/', ".")
                });
            let ifaces: Vec<String> = dex
                .class_interfaces(&cls)
                .into_iter()
                .map(|d| {
                    d.trim_start_matches('L')
                        .trim_end_matches(';')
                        .replace('/', ".")
                })
                .collect();
            let decoded_proto = decode_kotlin_metadata_proto(&km);
            kotlin_metas.insert(fqn, (km, decoded_proto, super_fqn, ifaces));
            if opts.only_kotlin && kotlin_metas.len() >= max_c.saturating_mul(2) {
                break;
            }
        }
    }

    if opts.only_kotlin && kotlin_metas.is_empty() {
        return Ok(KotlinAstReport {
            status: "ok".into(),
            metadata_classes_found: 0,
            classes_emitted: 0,
            oss_classes_skipped: 0,
            functions_lifted: 0,
            suspend_functions_lifted: 0,
            external_functions_lifted: 0,
            files: Vec::new(),
            oss_report: oss_resolver::merge_oss_reports(opts.oss_policy, Vec::new(), Vec::new()),
            symbol_suggestions: Vec::new(),
            compose_screens: Vec::new(),
        });
    }

    let allow_fqns = opts.only_kotlin.then(|| {
        kotlin_metas
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    });
    let j_opts = JavaDecompileOptions {
        class_filter: opts.class_filter.clone(),
        method_filter: None,
        max_classes: max_c,
        max_methods_per_class: 256,
        hide_synthetic: false,
        app_only: opts.app_only,
        allow_fqns,
    };
    let mut ctx = JavaLinkContext {
        app_package: app_package.map(str::to_owned),
        oss_policy: opts.oss_policy,
        apply_semantic_names: opts.semantic_names,
        ..JavaLinkContext::default()
    };
    if let Some(ext) = external_lineage {
        ctx.external_lineage = Some(ext.clone());
    }
    let jreport = dalvik_java::decompile_dex_bytes(bytes, &j_opts, &ctx)
        .map_err(|_| "DEX Java decompilation failed")?;
    let lineage = external_lineage.cloned().unwrap_or_default();

    let mut files = Vec::new();
    let mut functions_lifted = 0usize;
    let mut suspend_functions_lifted = 0usize;
    let mut external_functions_lifted = 0usize;

    for jc in &jreport.classes {
        let entry = kotlin_metas.get(&jc.java_name);
        if opts.only_kotlin && entry.is_none() {
            continue;
        }
        let (decl_kind, proto_ref, sup, ifaces) = if let Some((km, proto, s, ifa)) = entry {
            let dk = if km.kind == 2 || km.kind == 5 {
                KotlinDeclKind::FileFacade
            } else if km.kind == 3 {
                KotlinDeclKind::SyntheticClass
            } else if let Some(p) = proto {
                p.class_kind()
            } else {
                KotlinDeclKind::Class
            };
            (dk, proto.as_ref(), s.as_deref(), ifa.as_slice())
        } else {
            (KotlinDeclKind::Class, None, None, &[][..])
        };

        let (raw_kotlin_source, prop_cnt, fn_cnt, susp_raw, ext_cnt) = render_kotlin_source(
            &jc.java_name,
            decl_kind,
            proto_ref,
            &jc.source,
            &lineage,
            sup,
            ifaces,
        );
        let (mut kotlin_source, susp_unfolded) =
            crate::state_flow::unfold_kotlin_coroutines(&raw_kotlin_source);
        if opts.compose_clean {
            kotlin_source = clean_composable_kotlin_source(&kotlin_source);
        }
        let susp_cnt = susp_raw + susp_unfolded;
        functions_lifted += fn_cnt;
        suspend_functions_lifted += susp_cnt;
        external_functions_lifted += ext_cnt;
        let package_name = jc
            .java_name
            .rsplit_once('.')
            .map(|(p, _)| p.to_owned())
            .unwrap_or_default();
        let kt_rel = jc.relative_path.trim_end_matches(".java").to_owned() + ".kt";
        let file_name = kt_rel.rsplit('/').next().unwrap_or("File.kt").to_owned();
        let disp = parse_disposition_label(&jc.disposition);
        files.push(DecompiledKotlinFile {
            fqn: jc.java_name.clone(),
            package_name,
            file_name,
            relative_path: kt_rel,
            kind: decl_kind,
            disposition: disp,
            property_count: prop_cnt,
            function_count: fn_cnt,
            suspend_function_count: susp_cnt,
            external_function_count: ext_cnt,
            kotlin_source,
        });
    }

    let oss_report = jreport.oss_report.unwrap_or_else(|| {
        oss_resolver::detect_jvm_oss(&[], &[], &[], None, opts.oss_policy, None)
    });

    let compose_screens = if opts.compose_clean {
        extract_compose_screens_from_files(&files)
    } else {
        Vec::new()
    };
    Ok(KotlinAstReport {
        status: "ok".into(),
        metadata_classes_found: kotlin_metas.len(),
        classes_emitted: files.len(),
        oss_classes_skipped: jreport.oss_classes_skipped,
        functions_lifted,
        suspend_functions_lifted,
        external_functions_lifted,
        files,
        oss_report,
        symbol_suggestions: jreport.symbol_suggestions,
        compose_screens,
    })
}

pub fn decompile_kotlin_path(
    path: &Path,
    opts: &KotlinDecompileOptions,
) -> Result<KotlinAstReport, String> {
    decompile_kotlin_path_with_parallel(path, opts, true)
}

/// Wave 9.2: Streaming `ZipArchive<File>` (removes 800 MB `fs::read` & 8,192 entry cap)
/// with optional `std::thread::scope` parallel multi-DEX `class_def` ranking.
pub fn decompile_kotlin_path_with_parallel(
    path: &Path,
    opts: &KotlinDecompileOptions,
    parallel_dex: bool,
) -> Result<KotlinAstReport, String> {
    if crate::split_apk::is_split_container_path(path) {
        let vc = crate::split_apk::VirtualSplitContainer::open(path).map_err(|e| e.to_string())?;
        let app_pkg = vc.package_name.clone();
        let dex_entries = vc
            .read_entries_batch(|e| {
                let n = e.virtual_path.to_ascii_lowercase();
                (n.starts_with("classes") && n.ends_with(".dex") && !n.contains('/'))
                    || (n.ends_with(".dex")
                        && (n.starts_with("dex/classes") || n.contains("/dex/classes")))
            })
            .map_err(|e| e.to_string())?;
        let dex_blobs: Vec<Vec<u8>> = dex_entries.into_iter().map(|(_, _, b)| b).collect();
        return decompile_multi_dex_kotlin(&dex_blobs, opts, app_pkg.as_deref(), parallel_dex);
    }

    // Read only 4-byte magic first so huge 800 MB APKs are streamed via `ZipArchive<File>`.
    let mut magic = [0u8; 4];
    let magic_len = fs::File::open(path)
        .and_then(|mut f| f.read(&mut magic))
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if magic_len >= 4 && &magic == b"dex\n" {
        let bytes =
            fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        return decompile_dex_kotlin_bytes(&bytes, opts, None).map_err(str::to_owned);
    }

    let mut class_blobs = Vec::new();
    let mut dex_blobs = Vec::new();
    let mut apk_pkg: Option<String> = None;
    if magic_len >= 4 && &magic == b"\xca\xfe\xba\xbe" {
        let bytes =
            fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        class_blobs.push(bytes);
    } else if magic_len >= 4 && &magic == b"PK\x03\x04" {
        let file =
            fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| format!("failed to open archive {}: {e}", path.display()))?;

        // Extract `package="..."` from `AndroidManifest.xml` so single-APK `app_only` prioritizes app DEX first.
        if let Ok(mut entry) = archive.by_name("AndroidManifest.xml")
            && entry.size() <= 8 * 1024 * 1024
        {
            let mut m_buf = Vec::with_capacity((entry.size() as usize).min(256 * 1024));
            if entry.read_to_end(&mut m_buf).is_ok() {
                apk_pkg = crate::android_axml::decode(&m_buf, false)
                    .ok()
                    .and_then(|rep| rep.manifest)
                    .and_then(|m| m.package)
                    .filter(|p| !p.is_empty());
            }
        }

        // Fast direct lookup for `classes.dex`, `classes2.dex`..`classes128.dex` (instant even on 50k-entry APKs).
        let mut seen_dex = BTreeSet::new();
        for idx in 1..=128usize {
            let name = if idx == 1 {
                "classes.dex".to_owned()
            } else {
                format!("classes{idx}.dex")
            };
            if let Some(zip_idx) = archive.index_for_name(&name)
                && let Ok((buf, _)) = crate::split_apk::read_zip_entry_lenient(
                    &mut archive,
                    zip_idx,
                    128 * 1024 * 1024,
                )
                && crate::dex::recognizes(&buf)
            {
                seen_dex.insert(name);
                dex_blobs.push(buf);
            }
        }
        // Fallback central-directory scan (up to 262,144 entries, zero payload read for assets).
        let scan_cap = archive.len().min(262_144);
        let mut dex_names = Vec::new();
        let mut class_names = Vec::new();
        for idx in 0..scan_cap {
            let Ok(e) = archive.by_index_raw(idx) else {
                continue;
            };
            if e.is_dir() {
                continue;
            }
            let Ok(name_cow) = e.name() else {
                continue;
            };
            let name = name_cow.into_owned();
            if name.starts_with("classes") && name.ends_with(".dex") && !seen_dex.contains(&name) {
                if e.size() <= 128 * 1024 * 1024 && dex_names.len() < 256 {
                    dex_names.push(name);
                }
            } else if dex_blobs.is_empty()
                && dex_names.is_empty()
                && name.ends_with(".class")
                && !name.ends_with("module-info.class")
                && e.size() <= 8 * 1024 * 1024
                && class_names.len() < 8192
            {
                class_names.push(name);
            }
        }
        for name in dex_names {
            if let Ok(mut entry) = archive.by_name(&name) {
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok() {
                    dex_blobs.push(buf);
                }
            }
        }
        if dex_blobs.is_empty() {
            for name in class_names {
                if let Ok(mut entry) = archive.by_name(&name) {
                    let mut buf = Vec::new();
                    if entry.read_to_end(&mut buf).is_ok() {
                        class_blobs.push(buf);
                    }
                }
            }
        }
    } else {
        return Err(format!(
            "unsupported Kotlin container format: {}",
            path.display()
        ));
    }

    if !dex_blobs.is_empty() {
        return decompile_multi_dex_kotlin(&dex_blobs, opts, apk_pkg.as_deref(), parallel_dex);
    }

    // .class / .jar flow using jvm_java_ast + extract_jvm_kotlin_metadata
    let mut kt_metas = BTreeMap::new();
    for blob in &class_blobs {
        if let Some((fqn, meta)) = extract_jvm_kotlin_metadata(blob) {
            let decoded = decode_kotlin_metadata_proto(&meta);
            kt_metas.insert(fqn, (meta, decoded));
        }
    }
    let jreport = jvm_java_ast::decompile_jvm_classes(
        &class_blobs,
        &JvmJavaDecompileOptions {
            max_classes: opts.max_classes,
            class_filter: opts.class_filter.clone(),
            oss_policy: opts.oss_policy,
            semantic_names: opts.semantic_names,
        },
        None,
    )?;
    let empty_lineage = LineageGraph::default();
    let mut files = Vec::new();
    let mut functions_lifted = 0usize;
    let mut suspend_functions_lifted = 0usize;
    let mut external_functions_lifted = 0usize;
    for jc in &jreport.files {
        let entry = kt_metas.get(&jc.fqn);
        if opts.only_kotlin && entry.is_none() {
            continue;
        }
        let (decl_kind, proto_ref) = if let Some((km, proto)) = entry {
            let dk = if km.kind == 2 || km.kind == 5 {
                KotlinDeclKind::FileFacade
            } else if km.kind == 3 {
                KotlinDeclKind::SyntheticClass
            } else if let Some(p) = proto {
                p.class_kind()
            } else {
                KotlinDeclKind::Class
            };
            (dk, proto.as_ref())
        } else {
            (KotlinDeclKind::Class, None)
        };
        let (raw_kotlin_source, prop_cnt, fn_cnt, susp_raw, ext_cnt) = render_kotlin_source(
            &jc.fqn,
            decl_kind,
            proto_ref,
            &jc.java_source,
            &empty_lineage,
            jc.super_fqn.as_deref(),
            &jc.interfaces,
        );
        let (mut kotlin_source, susp_unfolded) =
            crate::state_flow::unfold_kotlin_coroutines(&raw_kotlin_source);
        if opts.compose_clean {
            kotlin_source = clean_composable_kotlin_source(&kotlin_source);
        }
        let susp_cnt = susp_raw + susp_unfolded;
        functions_lifted += fn_cnt;
        suspend_functions_lifted += susp_cnt;
        external_functions_lifted += ext_cnt;
        let kt_rel = jc.relative_path.trim_end_matches(".java").to_owned() + ".kt";
        let file_name = kt_rel.rsplit('/').next().unwrap_or("File.kt").to_owned();
        files.push(DecompiledKotlinFile {
            fqn: jc.fqn.clone(),
            package_name: jc.package_name.clone(),
            file_name,
            relative_path: kt_rel,
            kind: decl_kind,
            disposition: jc.disposition.clone(),
            property_count: prop_cnt,
            function_count: fn_cnt,
            suspend_function_count: susp_cnt,
            external_function_count: ext_cnt,
            kotlin_source,
        });
    }

    let compose_screens = if opts.compose_clean {
        extract_compose_screens_from_files(&files)
    } else {
        Vec::new()
    };
    Ok(KotlinAstReport {
        status: "ok".into(),
        metadata_classes_found: kt_metas.len(),
        classes_emitted: files.len(),
        oss_classes_skipped: jreport.oss_classes_skipped,
        functions_lifted,
        suspend_functions_lifted,
        external_functions_lifted,
        files,
        oss_report: jreport.oss_report,
        symbol_suggestions: jreport.symbol_suggestions,
        compose_screens,
    })
}

/// Convert a single already-lifted `DecompiledJavaClass` with optional `DexKotlinMetadata` helper.
pub fn decompile_java_class_to_kotlin(
    jc: &DecompiledJavaClass,
    meta: Option<&DexKotlinMetadata>,
    lineage: &LineageGraph,
) -> DecompiledKotlinFile {
    let proto = meta.and_then(decode_kotlin_metadata_proto);
    let dk = match meta.map(|m| m.kind) {
        Some(2 | 5) => KotlinDeclKind::FileFacade,
        Some(3) => KotlinDeclKind::SyntheticClass,
        _ => proto
            .as_ref()
            .map(KtClassOrPackage::class_kind)
            .unwrap_or(KotlinDeclKind::Class),
    };
    let (kotlin_source, prop_cnt, fn_cnt, susp_cnt, ext_cnt) = render_kotlin_source(
        &jc.java_name,
        dk,
        proto.as_ref(),
        &jc.source,
        lineage,
        None,
        &[],
    );
    let package_name = jc
        .java_name
        .rsplit_once('.')
        .map(|(p, _)| p.to_owned())
        .unwrap_or_default();
    let kt_rel = jc.relative_path.trim_end_matches(".java").to_owned() + ".kt";
    let file_name = kt_rel.rsplit('/').next().unwrap_or("File.kt").to_owned();
    DecompiledKotlinFile {
        fqn: jc.java_name.clone(),
        package_name,
        file_name,
        relative_path: kt_rel,
        kind: dk,
        disposition: parse_disposition_label(&jc.disposition),
        property_count: prop_cnt,
        function_count: fn_cnt,
        suspend_function_count: susp_cnt,
        external_function_count: ext_cnt,
        kotlin_source,
    }
}

fn parse_disposition_label(raw: &str) -> ItemDisposition {
    if let Some(lib) = raw.strip_prefix("modified_oss:") {
        ItemDisposition::ModifiedOss(lib.to_owned())
    } else if let Some(lib) = raw.strip_prefix("third_party:") {
        ItemDisposition::ThirdPartyDecompile(lib.to_owned())
    } else if let Some(lib) = raw.strip_prefix("skipped_oss:") {
        ItemDisposition::SkipUnmodifiedOss(lib.to_owned())
    } else {
        ItemDisposition::AppCode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_kotlin_bit_encoding_utf0_and_proto() {
        // Minimal valid \u0000-prefixed StringTableTypes (empty, len 0) + ProtoBuf.Class (flags=0x0406=IS_DATA, fqName=0, prop 'id')
        // StringTableTypes len = 0 -> [0x00]
        // ProtoBuf.Class:
        //   field 1 (flags, tag 8): varint 1030 (0x0406 = HAS_ANNOTATIONS=0? 0x0406 -> bit10=1 => IS_DATA, bit1..3=3 => PUBLIC) -> 0x86 0x08
        //   field 3 (fq_name, tag 24): varint 0
        //   field 10 (property, tag 82): len 7 -> tag 88 flags 6, tag 16 name 1, tag 26 returnType (tag 48 className 2)
        let proto_bytes = vec![
            0x00, // StringTableTypes length = 0
            8, 0x86, 0x08, // Class.flags = 1030 (IS_DATA)
            24, 0, // Class.fq_name = 0 ("com/cuts/User")
            82, 8, // Class.property len 8:
            16, 1, //   Property.name = 1 ("id")
            26, 2, 48, 2, //   Property.return_type: class_name = 2 ("kotlin/Int")
            88, 6, //   Property.flags = 6 (val)
        ];
        let mut d1_chars = String::from("\u{0000}");
        for b in proto_bytes {
            d1_chars.push(char::from(b));
        }
        let meta = DexKotlinMetadata {
            kind: 1,
            mv: vec![2, 0, 0],
            d1: vec![d1_chars],
            d2: vec!["com/cuts/User".into(), "id".into(), "kotlin/Int".into()],
            xs: None,
            pn: None,
            xi: 0,
        };
        let parsed = decode_kotlin_metadata_proto(&meta).expect("decode proto");
        assert_eq!(parsed.class_kind(), KotlinDeclKind::DataClass);
        assert_eq!(
            parsed.get_string(parsed.fq_name_idx.unwrap()),
            "com/cuts/User"
        );
        assert_eq!(parsed.properties.len(), 1);
        let p = &parsed.properties[0];
        assert_eq!(parsed.get_string(p.name_idx), "id");
        let pty = parsed
            .resolve_type(p.return_type.as_ref(), p.return_type_id)
            .expect("type");
        assert_eq!(parsed.format_type(&pty, 0), "Int");
    }

    #[test]
    fn renders_idiomatic_kotlin_stripping_intrinsics() {
        let java_src = r#"package com.cuts.kt;

public final class Greeter {
    private final String label;

    public Greeter(String label) {
        Intrinsics.checkNotNullParameter(label, "label");
        this.label = label;
    }

    public final String greet(String target) {
        Intrinsics.checkNotNullParameter(target, "target");
        final int len = target.length();
        switch (len) {
            case 0:
                return "empty";
            default:
                return label + target;
        }
    }
}
"#;
        let lineage = LineageGraph::default();
        let (kt, props, fns, _, _) = render_kotlin_source(
            "com.cuts.kt.Greeter",
            KotlinDeclKind::DataClass,
            None,
            java_src,
            &lineage,
            None,
            &[],
        );
        assert_eq!(props, 1);
        assert_eq!(fns, 1);
        assert!(kt.contains("data class Greeter"));
        assert!(kt.contains("val label: String"));
        assert!(kt.contains("when (len) {"));
        assert!(kt.contains("val len: Int = target.length()"));
        assert!(!kt.contains("Intrinsics.checkNotNullParameter"));
        assert!(!kt.contains("/**") || kt.contains(" * "));
    }

    #[test]
    fn wave9_2_finds_classes_dex_beyond_8192_zip_entries() {
        use std::io::Write as _;
        let td = crate::oss_resolver::create_scoped_temp_dir("kt_big_zip").unwrap();
        let apk_p = td.path().join("many_assets.apk");
        {
            let f = fs::File::create(&apk_p).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opt = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for i in 0..8_250usize {
                zw.start_file(format!("assets/a_{i}.bin"), opt).unwrap();
                zw.write_all(b"x").unwrap();
            }
            // Place a minimal valid-magic classes.dex past index 8,250.
            zw.start_file("classes.dex", opt).unwrap();
            zw.write_all(b"dex\n035\0").unwrap();
            zw.finish().unwrap();
        }
        // Should stream & find classes.dex past entry 8,192 (not fail with "unsupported" or "no valid JVM").
        let res = decompile_kotlin_path(&apk_p, &KotlinDecompileOptions::default());
        assert!(res.is_ok(), "unexpected error: {:?}", res.err());
    }

    #[test]
    fn cleans_jetpack_compose_state_machine_and_extracts_ui_tree() {
        let raw_kt = r#"package com.demo.ui;

class HomeScreen {
    fun HomeContent(title: String, composer: Composer, $changed: Int, $default: Int) {
        composer = composer.startRestartGroup(12345)
        if (ComposerKt.isTraceInProgress()) ComposerKt.traceEventStart(12345, $dirty, -1, "Home")
        if (($dirty and 3) == 0 && composer.getSkipping()) { composer.skipToGroupEnd() }
        Scaffold {
            composable("home")
            Text("Home")
            val bg = Color(0xFF102030)
            CustomBanner()
        }
        val endRestartGroup = composer.endRestartGroup()
        if (endRestartGroup != null) endRestartGroup.updateScope { }
    }
}
"#;
        let cleaned = clean_composable_kotlin_source(raw_kt);
        assert!(cleaned.contains("@Composable"), "{cleaned}");
        assert!(
            cleaned.contains("fun HomeContent(title: String)"),
            "{cleaned}"
        );
        assert!(!cleaned.contains("startRestartGroup("), "{cleaned}");
        assert!(!cleaned.contains("skipToGroupEnd("), "{cleaned}");
        assert!(!cleaned.contains("traceEventStart("), "{cleaned}");
        assert!(!cleaned.contains("endRestartGroup("), "{cleaned}");

        let file = DecompiledKotlinFile {
            fqn: "com.demo.ui.HomeScreen".into(),
            package_name: "com.demo.ui".into(),
            file_name: "HomeScreen.kt".into(),
            relative_path: "com/demo/ui/HomeScreen.kt".into(),
            kind: KotlinDeclKind::Class,
            disposition: ItemDisposition::default(),
            property_count: 0,
            function_count: 1,
            suspend_function_count: 0,
            external_function_count: 0,
            kotlin_source: cleaned,
        };
        let nodes = extract_compose_screens_from_files(&[file]);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].composable_name, "HomeContent");
        assert!(nodes[0].widgets_used.contains(&"Scaffold".to_owned()));
        assert!(nodes[0].widgets_used.contains(&"Text".to_owned()));
        assert!(nodes[0].routes.contains(&"home".to_owned()));
        assert!(nodes[0].text_literals.contains(&"Home".to_owned()));
        assert!(
            nodes[0]
                .color_literals
                .contains(&"Color(0xFF102030)".to_owned())
        );
        assert!(
            nodes[0]
                .child_composables
                .contains(&"CustomBanner".to_owned())
        );
    }
}

fn dex_priority_score(
    blob: &[u8],
    app_pkg: Option<&str>,
    class_filter: Option<&str>,
) -> (u8, usize) {
    let app_slash = app_pkg
        .filter(|p| !p.is_empty())
        .map(|p| p.replace('.', "/"));
    let fast_has_app = app_slash.as_ref().is_some_and(|s| {
        let nb = s.as_bytes();
        blob.windows(nb.len()).any(|w| w == nb)
    });
    let Ok(refs) = crate::dex::DalvikReferences::parse(blob) else {
        return (3, 0);
    };
    let total = refs.class_count();
    let sample = if fast_has_app || class_filter.is_some() {
        total
    } else {
        total.min(2048)
    };
    let mut has_app = false;
    let mut has_non_sdk = false;
    let mut has_filter = false;
    let filter_norm = class_filter.map(|f| f.replace('.', "/"));
    for ci in 0..sample {
        let Ok(cls) = refs.class_def(ci) else {
            continue;
        };
        let desc = cls.descriptor.value.as_str();
        let fqn = desc
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(desc)
            .replace('/', ".");
        if let Some(ref fnm) = filter_norm
            && desc.contains(fnm.as_str())
        {
            has_filter = true;
        }
        let is_sdk = crate::dalvik_java::is_known_ad_or_framework_class(&fqn, app_pkg);
        if !is_sdk {
            has_non_sdk = true;
            if app_pkg.is_some_and(|p| !p.is_empty() && fqn.starts_with(p)) {
                has_app = true;
            }
        }
    }
    let prio = if has_filter || has_app {
        0u8
    } else if has_non_sdk {
        1
    } else {
        2
    };
    (prio, total)
}

fn decompile_multi_dex_kotlin(
    dex_blobs: &[Vec<u8>],
    opts: &KotlinDecompileOptions,
    app_pkg: Option<&str>,
    parallel_dex: bool,
) -> Result<KotlinAstReport, String> {
    // Phase 1: Parallel `class_def` ranking on `>= 4` DEX blobs so SDK-first APKs never starve app code.
    let mut order: Vec<(usize, u8, usize)> = if parallel_dex && dex_blobs.len() >= 4 {
        let n_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(1);
        let chunk_sz = dex_blobs.len().div_ceil(n_workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = dex_blobs
                .chunks(chunk_sz)
                .enumerate()
                .map(|(ci, chunk)| {
                    let base = ci * chunk_sz;
                    let flt = opts.class_filter.as_deref();
                    s.spawn(move || {
                        chunk
                            .iter()
                            .enumerate()
                            .map(|(off, b)| {
                                let (p, cnt) = dex_priority_score(b, app_pkg, flt);
                                (base + off, p, cnt)
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .flatten()
                .collect()
        })
    } else {
        dex_blobs
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let (p, cnt) = dex_priority_score(b, app_pkg, opts.class_filter.as_deref());
                (i, p, cnt)
            })
            .collect()
    };
    order.sort_by_key(|&(idx, prio, _)| (prio, idx));

    // Phase 2: Lift winning DEX blobs first up to `opts.max_classes`.
    let mut merged_files = Vec::new();
    let mut meta_total = 0usize;
    let mut skipped_total = 0usize;
    let mut fns_total = 0usize;
    let mut susp_total = 0usize;
    let mut ext_total = 0usize;
    let mut oss_acc = Vec::new();
    let mut sug_acc = Vec::new();
    let cap = opts.max_classes;
    let has_app_dex = order.iter().any(|&(_, prio, _)| prio == 0);
    for (idx, prio, _) in order {
        if opts.app_only && opts.class_filter.is_none() && has_app_dex && prio >= 1 {
            continue;
        }
        let blob = &dex_blobs[idx];
        let mut slice_opts = opts.clone();
        if let Some(m) = cap {
            let rem = m.saturating_sub(merged_files.len());
            if rem == 0 {
                break;
            }
            slice_opts.max_classes = Some(rem);
        }
        if let Ok(rep) = decompile_dex_kotlin_bytes_with_pkg(blob, &slice_opts, None, app_pkg) {
            meta_total += rep.metadata_classes_found;
            skipped_total += rep.oss_classes_skipped;
            fns_total += rep.functions_lifted;
            susp_total += rep.suspend_functions_lifted;
            ext_total += rep.external_functions_lifted;
            oss_acc.push(rep.oss_report);
            sug_acc.extend(rep.symbol_suggestions);
            for f in rep.files {
                if opts.app_only
                    && opts.class_filter.is_none()
                    && crate::dalvik_java::is_known_ad_or_framework_class(&f.fqn, app_pkg)
                {
                    skipped_total += 1;
                    continue;
                }
                merged_files.push(f);
                if let Some(m) = cap
                    && merged_files.len() >= m
                {
                    break;
                }
            }
            if let Some(m) = cap
                && merged_files.len() >= m
            {
                break;
            }
        }
    }
    merged_files.sort_by_key(|f| {
        let is_sdk = crate::dalvik_java::is_known_ad_or_framework_class(&f.fqn, app_pkg);
        let is_app = app_pkg.is_some_and(|p| !p.is_empty() && f.fqn.starts_with(p));
        if is_app && !is_sdk {
            0u8
        } else if !is_sdk {
            1
        } else {
            2
        }
    });
    if let Some(m) = opts.max_classes {
        merged_files.truncate(m);
    }
    let compose_screens = if opts.compose_clean {
        extract_compose_screens_from_files(&merged_files)
    } else {
        Vec::new()
    };
    Ok(KotlinAstReport {
        status: "ok".into(),
        metadata_classes_found: meta_total,
        classes_emitted: merged_files.len(),
        oss_classes_skipped: skipped_total,
        functions_lifted: fns_total,
        suspend_functions_lifted: susp_total,
        external_functions_lifted: ext_total,
        files: merged_files,
        oss_report: oss_resolver::merge_oss_reports(opts.oss_policy, Vec::new(), oss_acc),
        symbol_suggestions: sug_acc,
        compose_screens,
    })
}

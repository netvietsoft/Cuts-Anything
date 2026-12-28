//! Dual-mode C# `.cs` AST reconstructor for Managed `.NET CIL` PEs and `Unity IL2CPP`.
//!
//! - Mode A (`DotNetCil`): Parses ECMA-335 PE/CLI metadata tables (`TypeDef`, `TypeRef`,
//!   `Field`, `MethodDef`, `Param`, `Property`, `PropertyMap`, `MethodSemantics`, `ImplMap`,
//!   `ModuleRef`, `InterfaceImpl`, `AssemblyRef`, `StandAloneSig`, `MemberRef`, `Constant`),
//!   lifts CIL instructions (`tiny`/`fat` headers, locals, `#US` string literals, `if/else`,
//!   `while`, `switch`, `try/catch/finally`, properties `{ get; set; }`, `[DllImport]`) into
//!   `csc.exe`-compilable `.cs` source with XML `/// <summary>` lineage docs.
//! - Mode B (`UnityIl2Cpp`): Consumes `global-metadata.dat` (`il2cpp::parse_metadata`) plus
//!   optional native `libil2cpp.so` / `GameAssembly.dll` (`il2cpp::recover_method_addresses`),
//!   recovers namespaces/classes/fields/methods, lifts bounded native methods with
//!   `this.<field>` rewriting, and emits XML-documented `.cs` scripts.

#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::collapsible_if
)]

use crate::dev_polish::{
    self, ClassNode, DocStyle, LineageGraph, MethodDocContext, MethodSigNode, SymbolSuggestion,
    VarRole,
};
use crate::il2cpp;
use crate::image::Image;
use crate::oss_resolver::{self, ItemDisposition, OssPolicy, OssResolutionReport};
use crate::reconstruct;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_CIL_OPS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CSharpMode {
    DotNetCil,
    UnityIl2Cpp,
    DotNetNativeAot,
}

#[derive(Debug, Clone)]
pub struct CSharpDecompileOptions {
    pub max_types: Option<usize>,
    pub max_native_methods: usize,
    pub class_filter: Option<String>,
    pub oss_policy: OssPolicy,
    pub oss_cache: Option<PathBuf>,
    pub semantic_names: bool,
    pub fold_properties: bool,
    pub verify_syntax: bool,
}

impl Default for CSharpDecompileOptions {
    fn default() -> Self {
        Self {
            max_types: None,
            max_native_methods: 512,
            class_filter: None,
            oss_policy: OssPolicy::Auto,
            oss_cache: None,
            semantic_names: true,
            fold_properties: true,
            verify_syntax: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledCSharpFile {
    pub fqn: String,
    pub namespace: String,
    pub class_name: String,
    pub assembly_name: String,
    pub relative_path: String,
    #[serde(default)]
    pub disposition: ItemDisposition,
    pub properties_emitted: usize,
    pub pinvokes_emitted: usize,
    pub methods_lifted: usize,
    pub csharp_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CSharpAstReport {
    pub status: String,
    pub mode: CSharpMode,
    pub types_found: usize,
    pub files_emitted: usize,
    pub oss_types_skipped: usize,
    pub methods_lifted: usize,
    #[serde(default)]
    pub deobfuscated_items: usize,
    pub files: Vec<DecompiledCSharpFile>,
    pub oss_report: OssResolutionReport,
    pub symbol_suggestions: Vec<SymbolSuggestion>,
    pub lineage: LineageGraph,
    #[serde(skip_deserializing, default, skip_serializing_if = "Option::is_none")]
    pub syntax_report: Option<crate::verify_syntax::SyntaxCheckReport>,
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust PE + ECMA-335 Table Reader (Mode A)
// ---------------------------------------------------------------------------

struct PeMap<'a> {
    bytes: &'a [u8],
    sections: Vec<(u32, u32, u32, u32)>, // va, vsz, raw_off, raw_sz
    cli_rva: u32,
    cli_size: u32,
}

fn r16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn r32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

impl<'a> PeMap<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 0x100 || !bytes.starts_with(b"MZ") {
            return None;
        }
        let lfanew = r32(bytes, 0x3c)? as usize;
        if bytes.get(lfanew..lfanew + 4)? != b"PE\0\0" {
            return None;
        }
        let coff = lfanew + 4;
        let num_secs = usize::from(r16(bytes, coff + 2)?);
        let opt_sz = usize::from(r16(bytes, coff + 16)?);
        let opt = coff + 20;
        let magic = r16(bytes, opt)?;
        let cli_dir_off = match magic {
            0x010b => opt + 96 + 14 * 8,
            0x020b => opt + 112 + 14 * 8,
            _ => return None,
        };
        let cli_rva = r32(bytes, cli_dir_off)?;
        let cli_size = r32(bytes, cli_dir_off + 4)?;
        let sec_base = opt + opt_sz;
        let mut sections = Vec::with_capacity(num_secs.min(96));
        for i in 0..num_secs.min(96) {
            let so = sec_base + i * 40;
            let vsz = r32(bytes, so + 8)?;
            let va = r32(bytes, so + 12)?;
            let rsz = r32(bytes, so + 16)?;
            let roff = r32(bytes, so + 20)?;
            sections.push((va, vsz, roff, rsz));
        }
        Some(Self {
            bytes,
            sections,
            cli_rva,
            cli_size,
        })
    }

    fn map_rva(&self, rva: u32) -> Option<&'a [u8]> {
        for &(va, vsz, roff, rsz) in &self.sections {
            let span = vsz.max(rsz);
            if rva >= va && rva < va.saturating_add(span) {
                let delta = (rva - va) as usize;
                let file_off = (roff as usize).checked_add(delta)?;
                return self.bytes.get(file_off..);
            }
        }
        None
    }
}

struct CliHeaps<'a> {
    strings: &'a [u8],
    us: &'a [u8],
    blob: &'a [u8],
    tables: &'a [u8],
    rows: [usize; 64],
    table_offsets: [usize; 64],
    table_widths: [usize; 64],
    str_w: usize,
    guid_w: usize,
    blob_w: usize,
}

impl<'a> CliHeaps<'a> {
    fn parse(pe: &PeMap<'a>) -> Option<Self> {
        if pe.cli_rva == 0 || pe.cli_size < 72 {
            return None;
        }
        let cli = pe.map_rva(pe.cli_rva)?;
        let meta_rva = r32(cli, 8)?;
        let meta_sz = r32(cli, 12)? as usize;
        let metadata = pe.map_rva(meta_rva)?.get(..meta_sz)?;
        if !metadata.starts_with(b"BSJB") {
            return None;
        }
        let ver_len = r32(metadata, 12)? as usize;
        let mut cur = (16usize.checked_add(ver_len)? + 3) & !3;
        let stream_cnt = usize::from(r16(metadata, cur + 2)?);
        cur += 4;
        let mut strings: &'a [u8] = &[];
        let mut us: &'a [u8] = &[];
        let mut blob: &'a [u8] = &[];
        let mut tables: &'a [u8] = &[];
        for _ in 0..stream_cnt {
            let off = r32(metadata, cur)? as usize;
            let sz = r32(metadata, cur + 4)? as usize;
            cur += 8;
            let tail = metadata.get(cur..)?;
            let nul = tail.iter().take(32).position(|&b| b == 0)?;
            let name = &tail[..nul];
            cur = (cur + nul + 1 + 3) & !3;
            let sbytes = metadata.get(off..off.checked_add(sz)?)?;
            match name {
                b"#Strings" => {
                    if sbytes.len() >= strings.len() {
                        strings = sbytes;
                    }
                }
                b"#US" => {
                    if sbytes.len() >= us.len() {
                        us = sbytes;
                    }
                }
                b"#Blob" => {
                    if sbytes.len() >= blob.len() {
                        blob = sbytes;
                    }
                }
                b"#~" | b"#-" => {
                    if sbytes.len() >= tables.len() {
                        tables = sbytes;
                    }
                }
                _ => {}
            }
        }
        if tables.len() < 24 {
            return None;
        }
        let heap_flags = tables[6];
        let valid = r64(tables, 8)?;
        let mut rows = [0usize; 64];
        let mut tc = 24usize;
        for (idx, slot) in rows.iter_mut().enumerate() {
            if valid & (1u64 << idx) != 0 {
                *slot = r32(tables, tc)? as usize;
                tc += 4;
            }
        }
        if heap_flags & 0x40 != 0 {
            tc += 4;
        }
        let str_w = if heap_flags & 1 == 0 { 2 } else { 4 };
        let guid_w = if heap_flags & 2 == 0 { 2 } else { 4 };
        let blob_w = if heap_flags & 4 == 0 { 2 } else { 4 };

        let ix = |t: usize| if rows[t] < (1 << 16) { 2 } else { 4 };
        let coded = |bits: usize, ts: &[usize]| -> usize {
            if ts.iter().all(|&t| rows[t] < (1usize << (16 - bits))) {
                2
            } else {
                4
            }
        };
        let mdor = coded(1, &[6, 10]);
        let widths: [usize; 44] = [
            2 + str_w + 3 * guid_w,                                // 0x00 Module
            coded(2, &[0, 26, 35, 1]) + 2 * str_w,                 // 0x01 TypeRef
            4 + 2 * str_w + coded(2, &[2, 1, 27]) + ix(4) + ix(6), // 0x02 TypeDef
            ix(4),                                                 // 0x03 FieldPtr
            2 + str_w + blob_w,                                    // 0x04 Field
            ix(6),                                                 // 0x05 MethodPtr
            8 + str_w + blob_w + ix(8),                            // 0x06 MethodDef
            ix(8),                                                 // 0x07 ParamPtr
            4 + str_w,                                             // 0x08 Param
            ix(2) + coded(2, &[2, 1, 27]),                         // 0x09 InterfaceImpl
            coded(3, &[2, 1, 26, 6, 27]) + str_w + blob_w,         // 0x0A MemberRef
            2 + coded(2, &[4, 8, 23]) + blob_w,                    // 0x0B Constant
            coded(
                5,
                &[
                    6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43,
                ],
            ) + coded(3, &[6, 10])
                + blob_w, // 0x0C CustomAttribute
            coded(1, &[4, 8]) + blob_w,                            // 0x0D FieldMarshal
            2 + coded(2, &[2, 6, 32]) + blob_w,                    // 0x0E DeclSecurity
            6 + ix(2),                                             // 0x0F ClassLayout
            4 + ix(4),                                             // 0x10 FieldLayout
            blob_w,                                                // 0x11 StandAloneSig
            ix(2) + ix(20),                                        // 0x12 EventMap
            ix(20),                                                // 0x13 EventPtr
            2 + str_w + coded(2, &[2, 1, 27]),                     // 0x14 Event
            ix(2) + ix(23),                                        // 0x15 PropertyMap
            ix(23),                                                // 0x16 PropertyPtr
            2 + str_w + blob_w,                                    // 0x17 Property
            2 + ix(6) + coded(1, &[20, 23]),                       // 0x18 MethodSemantics
            ix(2) + 2 * mdor,                                      // 0x19 MethodImpl
            str_w,                                                 // 0x1A ModuleRef
            blob_w,                                                // 0x1B TypeSpec
            2 + coded(1, &[4, 6]) + str_w + ix(26),                // 0x1C ImplMap
            4 + ix(4),                                             // 0x1D FieldRVA
            8,                                                     // 0x1E EncLog
            4,                                                     // 0x1F EncMap
            16 + blob_w + 2 * str_w,                               // 0x20 Assembly
            4,                                                     // 0x21 AssemblyProcessor
            12,                                                    // 0x22 AssemblyOS
            12 + 2 * blob_w + 2 * str_w,                           // 0x23 AssemblyRef
            4 + ix(35),                                            // 0x24
            12 + ix(35),                                           // 0x25
            4 + str_w + blob_w,                                    // 0x26 File
            8 + 2 * str_w + coded(2, &[38, 35, 39]),               // 0x27 ExportedType
            8 + str_w + coded(2, &[38, 35, 39]),                   // 0x28 ManifestResource
            2 * ix(2),                                             // 0x29 NestedClass
            4 + coded(1, &[2, 6]) + str_w,                         // 0x2A GenericParam
            mdor + blob_w,                                         // 0x2B MethodSpec
        ];
        // Note: adjust TypeDef and MethodDef if Ptr tables exist (`max`)
        let mut table_widths = [0usize; 64];
        let mut table_offsets = [0usize; 64];
        let mut widths_mut = widths;
        widths_mut[2] = 4 + 2 * str_w + coded(2, &[2, 1, 27]) + ix(3).max(ix(4)) + ix(5).max(ix(6));
        widths_mut[6] = 8 + str_w + blob_w + ix(7).max(ix(8));
        widths_mut[18] = ix(2) + ix(19).max(ix(20));
        widths_mut[21] = ix(2) + ix(22).max(ix(23));

        for t in 0..44 {
            table_widths[t] = widths_mut[t];
            table_offsets[t] = tc;
            tc = tc.checked_add(rows[t].checked_mul(widths_mut[t])?)?;
        }
        Some(Self {
            strings,
            us,
            blob,
            tables,
            rows,
            table_offsets,
            table_widths,
            str_w,
            guid_w,
            blob_w,
        })
    }

    fn row_bytes(&self, table: usize, row_1: usize) -> Option<&'a [u8]> {
        if row_1 == 0 || row_1 > self.rows[table] {
            return None;
        }
        let w = self.table_widths[table];
        let off = self.table_offsets[table] + (row_1 - 1) * w;
        self.tables.get(off..off + w)
    }

    fn col_u32(&self, row: &[u8], off: usize, width: usize) -> usize {
        if width == 2 {
            usize::from(r16(row, off).unwrap_or(0))
        } else {
            r32(row, off).unwrap_or(0) as usize
        }
    }

    fn read_str(&self, off: usize) -> String {
        let Some(slice) = self.strings.get(off..) else {
            return String::new();
        };
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).into_owned()
    }

    fn read_blob(&self, off: usize) -> &'a [u8] {
        let Some(b) = self.blob.get(off..) else {
            return &[];
        };
        let Some((len, hdr_sz)) = decode_compressed_uint(b) else {
            return &[];
        };
        b.get(hdr_sz..hdr_sz.saturating_add(len)).unwrap_or(&[])
    }

    fn read_us(&self, off: usize) -> String {
        let Some(b) = self.us.get(off..) else {
            return String::new();
        };
        let Some((len, hdr_sz)) = decode_compressed_uint(b) else {
            return String::new();
        };
        let raw = b.get(hdr_sz..hdr_sz.saturating_add(len)).unwrap_or(&[]);
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    }

    fn coded_target(raw: usize, bits: usize, targets: &[usize]) -> Option<(usize, usize)> {
        let tag = raw & ((1 << bits) - 1);
        let row = raw >> bits;
        let tbl = *targets.get(tag)?;
        (row > 0).then_some((tbl, row))
    }

    fn type_name_from_token(&self, token: u32) -> String {
        let tbl = usize::try_from(token >> 24).unwrap_or(usize::MAX);
        let row = usize::try_from(token & 0x00ff_ffff).unwrap_or(0);
        self.type_name_by_table_row(tbl, row)
    }

    fn type_name_by_table_row(&self, tbl: usize, row: usize) -> String {
        if row == 0 {
            return String::new();
        }
        match tbl {
            2 => {
                let Some(rb) = self.row_bytes(2, row) else {
                    return "Object".into();
                };
                let n = self.read_str(self.col_u32(rb, 4, self.str_w));
                let ns = self.read_str(self.col_u32(rb, 4 + self.str_w, self.str_w));
                if ns.is_empty() {
                    n
                } else {
                    format!("{ns}.{n}")
                }
            }
            1 => {
                let Some(rb) = self.row_bytes(1, row) else {
                    return "Object".into();
                };
                let scope_w = self.coded_width(2, &[0, 26, 35, 1]);
                let n = self.read_str(self.col_u32(rb, scope_w, self.str_w));
                let ns = self.read_str(self.col_u32(rb, scope_w + self.str_w, self.str_w));
                if ns.is_empty() {
                    n
                } else {
                    format!("{ns}.{n}")
                }
            }
            _ => "Object".into(),
        }
    }

    fn coded_width(&self, bits: usize, targets: &[usize]) -> usize {
        if targets
            .iter()
            .all(|&t| self.rows[t] < (1usize << (16 - bits)))
        {
            2
        } else {
            4
        }
    }

    fn idx_width(&self, table: usize) -> usize {
        if self.rows[table] < (1 << 16) { 2 } else { 4 }
    }

    fn type_def_or_ref_name(&self, coded_val: usize) -> String {
        if let Some((tbl, row)) = Self::coded_target(coded_val, 2, &[2, 1, 27]) {
            self.type_name_by_table_row(tbl, row)
        } else {
            String::new()
        }
    }

    fn decode_sig_type(&self, cur: &mut &[u8], depth: usize) -> String {
        if depth > 8 || cur.is_empty() {
            return "object".into();
        }
        let elem = cur[0];
        *cur = &cur[1..];
        match elem {
            0x01 => "void".into(),
            0x02 => "bool".into(),
            0x03 => "char".into(),
            0x04 => "sbyte".into(),
            0x05 => "byte".into(),
            0x06 => "short".into(),
            0x07 => "ushort".into(),
            0x08 => "int".into(),
            0x09 => "uint".into(),
            0x0a => "long".into(),
            0x0b => "ulong".into(),
            0x0c => "float".into(),
            0x0d => "double".into(),
            0x0e => "string".into(),
            0x0f => format!("{}*", self.decode_sig_type(cur, depth + 1)),
            0x10 => format!("ref {}", self.decode_sig_type(cur, depth + 1)),
            0x11 | 0x12 => {
                if let Some((v, n)) = decode_compressed_uint(cur) {
                    *cur = cur.get(n..).unwrap_or(&[]);
                    shorten_cs_type(&self.type_def_or_ref_name(v))
                } else {
                    "object".into()
                }
            }
            0x13 => {
                if let Some((v, n)) = decode_compressed_uint(cur) {
                    *cur = cur.get(n..).unwrap_or(&[]);
                    format!("T{v}")
                } else {
                    "object".into()
                }
            }
            0x15 => {
                let base = self.decode_sig_type(cur, depth + 1);
                let argc = decode_compressed_uint(cur)
                    .map(|(v, n)| {
                        *cur = cur.get(n..).unwrap_or(&[]);
                        v
                    })
                    .unwrap_or(0);
                let mut gargs = Vec::with_capacity(argc.min(8));
                for _ in 0..argc.min(8) {
                    gargs.push(self.decode_sig_type(cur, depth + 1));
                }
                let raw_base = base.split('`').next().unwrap_or(&base);
                format!("{raw_base}<{}>", gargs.join(", "))
            }
            0x18 => "IntPtr".into(),
            0x19 => "UIntPtr".into(),
            0x1c => "object".into(),
            0x1d => format!("{}[]", self.decode_sig_type(cur, depth + 1)),
            0x1e => {
                if let Some((v, n)) = decode_compressed_uint(cur) {
                    *cur = cur.get(n..).unwrap_or(&[]);
                    format!("TM{v}")
                } else {
                    "object".into()
                }
            }
            _ => "object".into(),
        }
    }

    fn decode_method_sig(&self, sig_off: usize) -> (String, Vec<String>, bool) {
        let mut s = self.read_blob(sig_off);
        if s.is_empty() {
            return ("void".into(), Vec::new(), false);
        }
        let cc = s[0];
        s = &s[1..];
        let has_this = (cc & 0x20) != 0;
        if cc & 0x10 != 0 {
            if let Some((_, n)) = decode_compressed_uint(s) {
                s = s.get(n..).unwrap_or(&[]);
            }
        }
        let param_cnt = decode_compressed_uint(s)
            .map(|(v, n)| {
                s = s.get(n..).unwrap_or(&[]);
                v
            })
            .unwrap_or(0);
        let ret = self.decode_sig_type(&mut s, 0);
        let mut params = Vec::with_capacity(param_cnt.min(32));
        for _ in 0..param_cnt.min(32) {
            params.push(self.decode_sig_type(&mut s, 0));
        }
        (ret, params, has_this)
    }

    fn decode_field_sig(&self, sig_off: usize) -> String {
        let mut s = self.read_blob(sig_off);
        if s.first() == Some(&0x06) {
            s = &s[1..];
        }
        self.decode_sig_type(&mut s, 0)
    }

    fn decode_local_sig(&self, tok: u32) -> Vec<String> {
        let tbl = (tok >> 24) as usize;
        let row = (tok & 0x00ff_ffff) as usize;
        if tbl != 0x11 || row == 0 {
            return Vec::new();
        }
        let Some(rb) = self.row_bytes(0x11, row) else {
            return Vec::new();
        };
        let off = self.col_u32(rb, 0, self.blob_w);
        let mut s = self.read_blob(off);
        if s.first() != Some(&0x07) {
            return Vec::new();
        }
        s = &s[1..];
        let count = decode_compressed_uint(s)
            .map(|(v, n)| {
                s = s.get(n..).unwrap_or(&[]);
                v
            })
            .unwrap_or(0);
        let mut out = Vec::with_capacity(count.min(64));
        for _ in 0..count.min(64) {
            out.push(self.decode_sig_type(&mut s, 0));
        }
        out
    }

    fn resolve_member_token(&self, tok: u32) -> (String, String, String, Vec<String>, bool) {
        let tbl = (tok >> 24) as usize;
        let row = (tok & 0x00ff_ffff) as usize;
        match tbl {
            0x06 => {
                let Some(rb) = self.row_bytes(6, row) else {
                    return (
                        "object".into(),
                        "Method".into(),
                        "void".into(),
                        Vec::new(),
                        false,
                    );
                };
                let name = self.read_str(self.col_u32(rb, 8, self.str_w));
                let sig = self.col_u32(rb, 8 + self.str_w, self.blob_w);
                let (ret, params, has_this) = self.decode_method_sig(sig);
                let owner = self.find_method_owner(row).unwrap_or_else(|| "this".into());
                (owner, name, ret, params, has_this)
            }
            0x0a => {
                let Some(rb) = self.row_bytes(0x0a, row) else {
                    return (
                        "object".into(),
                        "Member".into(),
                        "void".into(),
                        Vec::new(),
                        false,
                    );
                };
                let cw = self.coded_width(3, &[2, 1, 26, 6, 27]);
                let cls_coded = self.col_u32(rb, 0, cw);
                let owner =
                    if let Some((ot, or)) = Self::coded_target(cls_coded, 3, &[2, 1, 26, 6, 27]) {
                        self.type_name_by_table_row(ot, or)
                    } else {
                        "object".into()
                    };
                let name = self.read_str(self.col_u32(rb, cw, self.str_w));
                let sig = self.col_u32(rb, cw + self.str_w, self.blob_w);
                let sbytes = self.read_blob(sig);
                if sbytes.first() == Some(&0x06) {
                    (owner, name, self.decode_field_sig(sig), Vec::new(), true)
                } else {
                    let (ret, params, has_this) = self.decode_method_sig(sig);
                    (owner, name, ret, params, has_this)
                }
            }
            0x04 => {
                let Some(rb) = self.row_bytes(4, row) else {
                    return (
                        "this".into(),
                        "field".into(),
                        "object".into(),
                        Vec::new(),
                        true,
                    );
                };
                let name = self.read_str(self.col_u32(rb, 2, self.str_w));
                let sig = self.col_u32(rb, 2 + self.str_w, self.blob_w);
                (
                    "this".into(),
                    name,
                    self.decode_field_sig(sig),
                    Vec::new(),
                    true,
                )
            }
            _ => (
                "object".into(),
                "member".into(),
                "void".into(),
                Vec::new(),
                false,
            ),
        }
    }

    fn resolve_field_row(&self, idx: usize) -> usize {
        if self.rows[3] > 0 {
            self.row_bytes(3, idx)
                .map(|rb| self.col_u32(rb, 0, self.idx_width(4)))
                .unwrap_or(idx)
        } else {
            idx
        }
    }

    fn resolve_method_row(&self, idx: usize) -> usize {
        if self.rows[5] > 0 {
            self.row_bytes(5, idx)
                .map(|rb| self.col_u32(rb, 0, self.idx_width(6)))
                .unwrap_or(idx)
        } else {
            idx
        }
    }

    fn resolve_param_row(&self, idx: usize) -> usize {
        if self.rows[7] > 0 {
            self.row_bytes(7, idx)
                .map(|rb| self.col_u32(rb, 0, self.idx_width(8)))
                .unwrap_or(idx)
        } else {
            idx
        }
    }

    fn find_method_owner(&self, method_row: usize) -> Option<String> {
        let mw = self.idx_width(5).max(self.idx_width(6));
        let fw = self.idx_width(3).max(self.idx_width(4));
        let ext_w = self.coded_width(2, &[2, 1, 27]);
        let m_off = 4 + 2 * self.str_w + ext_w + fw;
        for td in 1..=self.rows[2] {
            let rb = self.row_bytes(2, td)?;
            let m_start = self.col_u32(rb, m_off, mw);
            let next_start = if td < self.rows[2] {
                let nrb = self.row_bytes(2, td + 1)?;
                self.col_u32(nrb, m_off, mw)
            } else if self.rows[5] > 0 {
                self.rows[5] + 1
            } else {
                self.rows[6] + 1
            };
            if self.rows[5] > 0 {
                for slot in m_start..next_start {
                    if self.resolve_method_row(slot) == method_row {
                        return Some(self.type_name_by_table_row(2, td));
                    }
                }
            } else if method_row >= m_start && method_row < next_start {
                return Some(self.type_name_by_table_row(2, td));
            }
        }
        None
    }
}

fn decode_compressed_uint(b: &[u8]) -> Option<(usize, usize)> {
    let b0 = *b.first()?;
    if b0 & 0x80 == 0 {
        Some((usize::from(b0), 1))
    } else if b0 & 0xc0 == 0x80 {
        let b1 = *b.get(1)?;
        Some((((usize::from(b0 & 0x3f)) << 8) | usize::from(b1), 2))
    } else {
        let b1 = *b.get(1)?;
        let b2 = *b.get(2)?;
        let b3 = *b.get(3)?;
        let val = ((usize::from(b0 & 0x1f)) << 24)
            | (usize::from(b1) << 16)
            | (usize::from(b2) << 8)
            | usize::from(b3);
        Some((val, 4))
    }
}

fn shorten_cs_type(raw: &str) -> String {
    match raw {
        "System.Void" => "void".into(),
        "System.Boolean" => "bool".into(),
        "System.Byte" => "byte".into(),
        "System.SByte" => "sbyte".into(),
        "System.Int16" => "short".into(),
        "System.UInt16" => "ushort".into(),
        "System.Char" => "char".into(),
        "System.Int32" => "int".into(),
        "System.UInt32" => "uint".into(),
        "System.Int64" => "long".into(),
        "System.UInt64" => "ulong".into(),
        "System.Single" => "float".into(),
        "System.Double" => "double".into(),
        "System.String" => "string".into(),
        "System.Object" => "object".into(),
        other => other.trim_start_matches('.').replace('/', "."),
    }
}

fn escape_cs_str(s: &str) -> String {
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

fn sanitize_cs_ident(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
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
            "abstract" | "as" | "base" | "bool" | "break" | "byte" | "case" | "catch" | "char"
            | "checked" | "class" | "const" | "continue" | "decimal" | "default" | "delegate"
            | "do" | "double" | "else" | "enum" | "event" | "explicit" | "extern" | "false"
            | "finally" | "fixed" | "float" | "for" | "foreach" | "goto" | "if" | "implicit"
            | "in" | "int" | "interface" | "internal" | "is" | "lock" | "long" | "namespace"
            | "new" | "null" | "object" | "operator" | "out" | "override" | "params"
            | "private" | "protected" | "public" | "readonly" | "ref" | "return" | "sbyte"
            | "sealed" | "short" | "sizeof" | "stackalloc" | "static" | "string" | "struct"
            | "switch" | "this" | "throw" | "true" | "try" | "typeof" | "uint" | "ulong"
            | "unchecked" | "unsafe" | "ushort" | "using" | "virtual" | "void" | "volatile"
            | "while" => format!("@{clean}"),
            _ => clean,
        }
    }
}

#[derive(Debug, Clone)]
enum CilArg {
    None,
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Slot(usize),
    Token(u32),
    Branch(usize),
    Switch(Vec<usize>),
}

#[derive(Debug, Clone)]
struct CilOp {
    pc: usize,
    opcode: u16, // 0x00xx for 1-byte, 0xfexx for 2-byte
    arg: CilArg,
}

fn decode_cil_ops(code: &[u8]) -> Vec<CilOp> {
    let mut ops = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() && ops.len() < MAX_CIL_OPS {
        let b = code[pc];
        let (opcode, hdr_len) = if b == 0xfe {
            let b2 = code.get(pc + 1).copied().unwrap_or(0);
            (0xfe00 | u16::from(b2), 2usize)
        } else {
            (u16::from(b), 1usize)
        };
        let mut next = pc + hdr_len;
        let arg = match opcode {
            0x0e..=0x13 => {
                next += 1;
                CilArg::Slot(usize::from(code.get(pc + 1).copied().unwrap_or(0)))
            }
            0x1f => {
                next += 1;
                CilArg::I32(i32::from(code.get(pc + 1).copied().unwrap_or(0) as i8))
            }
            0x20 => {
                next += 4;
                CilArg::I32(r32(code, pc + 1).unwrap_or(0) as i32)
            }
            0x21 => {
                next += 8;
                CilArg::I64(r64(code, pc + 1).unwrap_or(0) as i64)
            }
            0x22 => {
                next += 4;
                CilArg::F32(f32::from_bits(r32(code, pc + 1).unwrap_or(0)))
            }
            0x23 => {
                next += 8;
                CilArg::F64(f64::from_bits(r64(code, pc + 1).unwrap_or(0)))
            }
            0x2b..=0x37 | 0xde => {
                next += 1;
                let rel = i32::from(code.get(pc + 1).copied().unwrap_or(0) as i8);
                CilArg::Branch(((next as i32) + rel).max(0) as usize)
            }
            0x38..=0x44 | 0xdd => {
                next += 4;
                let rel = r32(code, pc + 1).unwrap_or(0) as i32;
                CilArg::Branch(((next as i32) + rel).max(0) as usize)
            }
            0x45 => {
                let n = (r32(code, pc + 1).unwrap_or(0) as usize).min(256);
                let after = pc + 5 + n * 4;
                next = after;
                let mut targets = Vec::with_capacity(n);
                for k in 0..n {
                    let rel = r32(code, pc + 5 + k * 4).unwrap_or(0) as i32;
                    targets.push(((after as i32) + rel).max(0) as usize);
                }
                CilArg::Switch(targets)
            }
            0x28
            | 0x29
            | 0x6f
            | 0x72
            | 0x73
            | 0x74
            | 0x75
            | 0x7b..=0x81
            | 0x8c
            | 0x8d
            | 0xa5
            | 0xc6
            | 0xd0
            | 0xfe06 => {
                next += 4;
                CilArg::Token(r32(code, pc + hdr_len).unwrap_or(0))
            }
            0xfe09..=0xfe0e => {
                next += 2;
                CilArg::Slot(usize::from(r16(code, pc + 2).unwrap_or(0)))
            }
            _ => CilArg::None,
        };
        if next > code.len() {
            break;
        }
        ops.push(CilOp { pc, opcode, arg });
        pc = next;
    }
    ops
}

fn cs_default_for_type(ty: &str) -> String {
    match ty {
        "int" | "uint" | "long" | "ulong" | "short" | "ushort" | "byte" | "sbyte" | "nint"
        | "nuint" => "0".into(),
        "bool" => "false".into(),
        "float" => "0f".into(),
        "double" | "decimal" => "0.0".into(),
        "char" => "'\\0'".into(),
        "string" | "object" => "null".into(),
        "void" => String::new(),
        _ => format!("default({ty})"),
    }
}

fn format_cs_bool_val(val: String) -> String {
    match val.as_str() {
        "1" => "true".into(),
        "0" => "false".into(),
        _ => val,
    }
}

fn is_likely_bool_expr(expr: &str, bool_names: &BTreeSet<String>) -> bool {
    let t = expr.trim();
    if t == "true" || t == "false" || t.starts_with('!') || bool_names.contains(t) {
        return true;
    }
    let inner = t.trim_start_matches('(').trim_end_matches(')');
    if inner == "true" || inner == "false" || inner.starts_with('!') || bool_names.contains(inner) {
        return true;
    }
    t.contains(" == ")
        || t.contains(" != ")
        || t.contains(" < ")
        || t.contains(" <= ")
        || t.contains(" > ")
        || t.contains(" >= ")
        || t.contains(" && ")
        || t.contains(" || ")
}

fn simplify_cs_not(expr: &str) -> String {
    let t = expr.trim();
    if let Some(rest) = t.strip_prefix('!') {
        let inner = rest.trim();
        if inner.starts_with('(') && inner.ends_with(')') && inner.len() >= 2 {
            return inner[1..inner.len() - 1].to_owned();
        }
        return inner.to_owned();
    }
    if t.starts_with('(') && t.ends_with(')') {
        format!("!{t}")
    } else {
        format!("!({t})")
    }
}

fn cil_cond(opcode: u16, stack: &mut Vec<String>) -> String {
    let pop1 = |s: &mut Vec<String>| s.pop().unwrap_or_else(|| "0".into());
    match opcode {
        0x2c | 0x39 => format!("({} == 0 || {} == null)", pop1(stack), "false"), // brfalse
        0x2d | 0x3a => format!("({} != 0)", pop1(stack)),                        // brtrue
        0x2e..=0x37 | 0x3b..=0x44 => {
            let b = pop1(stack);
            let a = pop1(stack);
            let op = match opcode {
                0x2e | 0x3b => "==",
                0x2f | 0x3c => ">=",
                0x30 | 0x3d => ">",
                0x31 | 0x3e => "<=",
                0x32 | 0x3f => "<",
                0x33 | 0x40 => "!=",
                0x34 | 0x41 => ">=",
                0x35 | 0x42 => ">",
                0x36 | 0x43 => "<=",
                _ => "<",
            };
            format!("({a} {op} {b})")
        }
        _ => "true".into(),
    }
}

fn cil_cond_bool(opcode: u16, stack: &mut Vec<String>, invert: bool) -> String {
    if matches!(opcode, 0x2c | 0x39 | 0x2d | 0x3a) {
        let v = format_cs_bool_val(stack.pop().unwrap_or_else(|| "false".into()));
        let is_brfalse = matches!(opcode, 0x2c | 0x39);
        let want_true = is_brfalse ^ !invert;
        if want_true { v } else { simplify_cs_not(&v) }
    } else {
        let c = cil_cond(opcode, stack);
        if invert { simplify_cs_not(&c) } else { c }
    }
}

#[allow(clippy::too_many_arguments)]
fn lift_cil_range(
    heaps: &CliHeaps<'_>,
    ops: &[CilOp],
    start_idx: usize,
    end_idx: usize,
    arg_names: &[String],
    local_names: &[String],
    local_types: &[String],
    declared_locals: &mut BTreeSet<usize>,
    bool_names: &BTreeSet<String>,
    ret_type: &str,
    is_ctor: bool,
    has_this: bool,
    indent: usize,
    in_loop: bool,
    out_lines: &mut Vec<String>,
) -> Vec<String> {
    let mut stack: Vec<String> = Vec::new();
    let pad = "    ".repeat(indent);
    let get_arg = |idx: usize| -> String {
        if has_this && idx == 0 {
            "this".into()
        } else {
            let adj = if has_this { idx.saturating_sub(1) } else { idx };
            arg_names
                .get(adj)
                .cloned()
                .unwrap_or_else(|| format!("arg{adj}"))
        }
    };
    let get_loc = |idx: usize| -> String {
        local_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("local{idx}"))
    };

    let mut idx = start_idx;
    while idx < end_idx {
        let op = &ops[idx];
        let oc = op.opcode;

        // Unconditional forward branch: detect `while` loop pre-header or forward skip.
        if matches!(oc, 0x2b | 0x38)
            && let CilArg::Branch(target_pc) = op.arg
        {
            if let Some(tgt_idx) = ops.iter().position(|o| o.pc == target_pc) {
                if tgt_idx > idx + 1 && tgt_idx <= end_idx {
                    let body_start_pc = ops[idx + 1].pc;
                    if let Some(back_rel) = (tgt_idx..end_idx).find(|&j| {
                        matches!(ops[j].opcode, 0x2c..=0x37 | 0x39..=0x44)
                            && matches!(ops[j].arg, CilArg::Branch(bpc) if bpc >= body_start_pc && bpc < target_pc)
                    }) {
                        let has_inner_backward_or_switch = (tgt_idx..back_rel).any(|k| {
                            matches!(ops[k].arg, CilArg::Switch(_))
                                || matches!(ops[k].arg, CilArg::Branch(bpc) if bpc < ops[k].pc)
                        });
                        if !has_inner_backward_or_switch {
                            out_lines.push(format!("{pad}while (true) {{"));
                            let mut cond_stack = lift_cil_range(
                                heaps,
                                ops,
                                tgt_idx,
                                back_rel,
                                arg_names,
                                local_names,
                                local_types,
                                declared_locals,
                                bool_names,
                                ret_type,
                                is_ctor,
                                has_this,
                                indent + 1,
                                true,
                                out_lines,
                            );
                            let break_cond =
                                cil_cond_bool(ops[back_rel].opcode, &mut cond_stack, true);
                            let body_pad = "    ".repeat(indent + 1);
                            out_lines.push(format!("{body_pad}if ({break_cond}) {{ break; }}"));
                            lift_cil_range(
                                heaps,
                                ops,
                                idx + 1,
                                tgt_idx,
                                arg_names,
                                local_names,
                                local_types,
                                declared_locals,
                                bool_names,
                                ret_type,
                                is_ctor,
                                has_this,
                                indent + 1,
                                true,
                                out_lines,
                            );
                            out_lines.push(format!("{pad}}}"));
                            idx = back_rel + 1;
                            continue;
                        }
                    }
                }
                if tgt_idx > idx && tgt_idx <= end_idx {
                    idx = tgt_idx;
                    continue;
                }
            }
            if target_pc > op.pc && in_loop {
                out_lines.push(format!("{pad}break;"));
            }
            idx += 1;
            continue;
        }

        if matches!(oc, 0x2c..=0x37 | 0x39..=0x44)
            && let CilArg::Branch(target_pc) = op.arg
        {
            if target_pc > op.pc {
                if let Some(tgt_idx) = ops.iter().position(|o| o.pc == target_pc)
                    && tgt_idx <= end_idx
                {
                    let cond = cil_cond_bool(oc, &mut stack, true);
                    // While pattern: tail branch back to before op
                    if tgt_idx > idx + 1
                        && matches!(ops[tgt_idx - 1].opcode, 0x2b | 0x38)
                        && let CilArg::Branch(loop_pc) = ops[tgt_idx - 1].arg
                        && loop_pc <= op.pc
                    {
                        out_lines.push(format!("{pad}while ({cond}) {{"));
                        lift_cil_range(
                            heaps,
                            ops,
                            idx + 1,
                            tgt_idx - 1,
                            arg_names,
                            local_names,
                            local_types,
                            declared_locals,
                            bool_names,
                            ret_type,
                            is_ctor,
                            has_this,
                            indent + 1,
                            true,
                            out_lines,
                        );
                        out_lines.push(format!("{pad}}}"));
                        idx = tgt_idx;
                        continue;
                    }
                    // If / Else pattern
                    if tgt_idx > idx + 1
                        && matches!(ops[tgt_idx - 1].opcode, 0x2b | 0x38)
                        && let CilArg::Branch(else_end) = ops[tgt_idx - 1].arg
                        && else_end > target_pc
                        && let Some(else_end_idx) = ops.iter().position(|o| o.pc == else_end)
                        && else_end_idx <= end_idx
                    {
                        out_lines.push(format!("{pad}if ({cond}) {{"));
                        lift_cil_range(
                            heaps,
                            ops,
                            idx + 1,
                            tgt_idx - 1,
                            arg_names,
                            local_names,
                            local_types,
                            declared_locals,
                            bool_names,
                            ret_type,
                            is_ctor,
                            has_this,
                            indent + 1,
                            in_loop,
                            out_lines,
                        );
                        out_lines.push(format!("{pad}}} else {{"));
                        lift_cil_range(
                            heaps,
                            ops,
                            tgt_idx,
                            else_end_idx,
                            arg_names,
                            local_names,
                            local_types,
                            declared_locals,
                            bool_names,
                            ret_type,
                            is_ctor,
                            has_this,
                            indent + 1,
                            in_loop,
                            out_lines,
                        );
                        out_lines.push(format!("{pad}}}"));
                        idx = else_end_idx;
                        continue;
                    }
                    out_lines.push(format!("{pad}if ({cond}) {{"));
                    lift_cil_range(
                        heaps,
                        ops,
                        idx + 1,
                        tgt_idx,
                        arg_names,
                        local_names,
                        local_types,
                        declared_locals,
                        bool_names,
                        ret_type,
                        is_ctor,
                        has_this,
                        indent + 1,
                        in_loop,
                        out_lines,
                    );
                    out_lines.push(format!("{pad}}}"));
                    idx = tgt_idx;
                    continue;
                }
            } else {
                let cond = cil_cond_bool(oc, &mut stack, false);
                if in_loop {
                    out_lines.push(format!("{pad}if ({cond}) {{ break; }}"));
                } else {
                    out_lines.push(format!(
                        "{pad}if ({cond}) {{ /* back-branch 0x{target_pc:x} */ }}"
                    ));
                }
                idx += 1;
                continue;
            }
        }

        if let CilArg::Switch(ref targets) = op.arg {
            let key = stack.pop().unwrap_or_else(|| "0".into());
            out_lines.push(format!("{pad}switch ({key}) {{"));
            let mut by_idx: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (k, &tpc) in targets.iter().enumerate() {
                if let Some(ti) = ops.iter().position(|o| o.pc == tpc)
                    && ti < end_idx
                {
                    by_idx.entry(ti).or_default().push(k);
                }
            }
            let mut starts: Vec<usize> = by_idx.keys().copied().collect();
            starts.sort_unstable();
            for (pos_s, &ci) in starts.iter().enumerate() {
                if let Some(keys) = by_idx.get(&ci) {
                    for k in keys {
                        out_lines.push(format!("{pad}    case {k}:"));
                    }
                    let next_end = starts
                        .get(pos_s + 1)
                        .copied()
                        .unwrap_or(end_idx)
                        .min(end_idx);
                    lift_cil_range(
                        heaps,
                        ops,
                        ci,
                        next_end,
                        arg_names,
                        local_names,
                        local_types,
                        declared_locals,
                        bool_names,
                        ret_type,
                        is_ctor,
                        has_this,
                        indent + 2,
                        true,
                        out_lines,
                    );
                    out_lines.push(format!("{pad}        break;"));
                }
            }
            out_lines.push(format!("{pad}    default: break;"));
            out_lines.push(format!("{pad}}}"));
            break;
        }

        match oc {
            0x00 => {}
            0x02..=0x05 => stack.push(get_arg(usize::from(oc - 0x02))),
            0x06..=0x09 => stack.push(get_loc(usize::from(oc - 0x06))),
            0x0a..=0x0d => {
                let l = usize::from(oc - 0x0a);
                let raw = stack.pop().unwrap_or_else(|| "0".into());
                let ty = local_types.get(l).map(String::as_str).unwrap_or("var");
                let val = if ty == "bool" {
                    format_cs_bool_val(raw)
                } else {
                    raw
                };
                let nm = get_loc(l);
                if declared_locals.insert(l) {
                    out_lines.push(format!("{pad}{ty} {nm} = {val};"));
                } else {
                    out_lines.push(format!("{pad}{nm} = {val};"));
                }
            }
            0x0e | 0xfe09 => {
                if let CilArg::Slot(s) = op.arg {
                    stack.push(get_arg(s));
                }
            }
            0x0f | 0xfe0b => {
                if let CilArg::Slot(s) = op.arg {
                    stack.push(format!("ref {}", get_arg(s)));
                }
            }
            0x10 | 0xfe0a => {
                if let CilArg::Slot(s) = op.arg {
                    let val = stack.pop().unwrap_or_else(|| "default".into());
                    out_lines.push(format!("{pad}{} = {val};", get_arg(s)));
                }
            }
            0x11 | 0xfe0c => {
                if let CilArg::Slot(s) = op.arg {
                    stack.push(get_loc(s));
                }
            }
            0x12 | 0xfe0d => {
                if let CilArg::Slot(s) = op.arg {
                    stack.push(format!("ref {}", get_loc(s)));
                }
            }
            0x13 | 0xfe0e => {
                if let CilArg::Slot(l) = op.arg {
                    let raw = stack.pop().unwrap_or_else(|| "0".into());
                    let ty = local_types.get(l).map(String::as_str).unwrap_or("var");
                    let val = if ty == "bool" {
                        format_cs_bool_val(raw)
                    } else {
                        raw
                    };
                    let nm = get_loc(l);
                    if declared_locals.insert(l) {
                        out_lines.push(format!("{pad}{ty} {nm} = {val};"));
                    } else {
                        out_lines.push(format!("{pad}{nm} = {val};"));
                    }
                }
            }
            0x14 => stack.push("null".into()),
            0x15..=0x1e => stack.push((i32::from(oc) - 0x16).to_string()),
            0x1f | 0x20 => {
                if let CilArg::I32(v) = op.arg {
                    stack.push(v.to_string());
                }
            }
            0x21 => {
                if let CilArg::I64(v) = op.arg {
                    stack.push(format!("{v}L"));
                }
            }
            0x22 => {
                if let CilArg::F32(v) = op.arg {
                    stack.push(format!("{v}f"));
                }
            }
            0x23 => {
                if let CilArg::F64(v) = op.arg {
                    stack.push(format!("{v}"));
                }
            }
            0x25 => {
                if let Some(t) = stack.last().cloned() {
                    stack.push(t);
                }
            }
            0x26 => {
                if let Some(e) = stack.pop()
                    && (e.contains('(') || e.starts_with("new "))
                {
                    out_lines.push(format!("{pad}{e};"));
                }
            }
            0x28 | 0x6f => {
                if let CilArg::Token(tok) = op.arg {
                    let (owner, name, ret, params, callee_has_this) =
                        heaps.resolve_member_token(tok);
                    let mut args = Vec::with_capacity(params.len());
                    for _ in 0..params.len() {
                        args.push(stack.pop().unwrap_or_else(|| "default".into()));
                    }
                    args.reverse();
                    let call = if callee_has_this {
                        let recv = stack.pop().unwrap_or_else(|| "this".into());
                        if name == ".ctor" {
                            if is_ctor && recv == "this" {
                                if !args.is_empty() && !owner.ends_with("Object") {
                                    out_lines.push(format!("{pad}// : base({})", args.join(", ")));
                                }
                                String::new()
                            } else {
                                format!("{recv} /* .ctor({}) */", args.join(", "))
                            }
                        } else if let Some(prop) = name.strip_prefix("get_")
                            && args.is_empty()
                        {
                            format!("{recv}.{}", sanitize_cs_ident(prop))
                        } else if let Some(prop) = name.strip_prefix("set_")
                            && args.len() == 1
                        {
                            let rhs = if params.first().map(String::as_str) == Some("bool") {
                                if args[0] == "1" {
                                    "true".into()
                                } else if args[0] == "0" {
                                    "false".into()
                                } else {
                                    args[0].clone()
                                }
                            } else {
                                args[0].clone()
                            };
                            format!("{recv}.{} = {rhs}", sanitize_cs_ident(prop))
                        } else {
                            format!("{recv}.{}({})", sanitize_cs_ident(&name), args.join(", "))
                        }
                    } else {
                        format!(
                            "{}.{}({})",
                            shorten_cs_type(&owner),
                            sanitize_cs_ident(&name),
                            args.join(", ")
                        )
                    };
                    if !call.is_empty() {
                        if ret == "void" {
                            out_lines.push(format!("{pad}{call};"));
                        } else {
                            stack.push(call);
                        }
                    }
                }
            }
            0x2a => {
                if ret_type == "void" || is_ctor {
                    if idx + 1 < end_idx {
                        out_lines.push(format!("{pad}return;"));
                    }
                } else {
                    let v = stack.pop().unwrap_or_else(|| cs_default_for_type(ret_type));
                    let formatted = if ret_type == "bool" {
                        format_cs_bool_val(v)
                    } else {
                        v
                    };
                    out_lines.push(format!("{pad}return {formatted};"));
                }
            }
            0x58..=0x64 => {
                let r = stack.pop().unwrap_or_else(|| "0".into());
                let l = stack.pop().unwrap_or_else(|| "0".into());
                let sym = match oc {
                    0x58 => "+",
                    0x59 => "-",
                    0x5a => "*",
                    0x5b | 0x5c => "/",
                    0x5d | 0x5e => "%",
                    0x5f => "&",
                    0x60 => "|",
                    0x61 => "^",
                    0x62 => "<<",
                    _ => ">>",
                };
                stack.push(format!("({l} {sym} {r})"));
            }
            0x65..=0x66 => {
                let a = stack.pop().unwrap_or_else(|| "0".into());
                let op_s = if oc == 0x66 { "~" } else { "-" };
                stack.push(format!("({op_s}{a})"));
            }
            0x67..=0x6e => {
                let a = stack.pop().unwrap_or_else(|| "0".into());
                let cast = match oc {
                    0x69 | 0x6d => "(int)",
                    0x68 => "(short)",
                    0x67 => "(sbyte)",
                    0x6b => "(float)",
                    0x6c => "(double)",
                    0x6e => "(ulong)",
                    _ => "(long)",
                };
                stack.push(format!("({cast}{a})"));
            }
            0x72 => {
                if let CilArg::Token(tok) = op.arg {
                    let s = heaps.read_us((tok & 0x00ff_ffff) as usize);
                    stack.push(escape_cs_str(&s));
                }
            }
            0x73 => {
                if let CilArg::Token(tok) = op.arg {
                    let (owner, _, _, params, _) = heaps.resolve_member_token(tok);
                    let mut args = Vec::with_capacity(params.len());
                    for _ in 0..params.len() {
                        args.push(stack.pop().unwrap_or_else(|| "default".into()));
                    }
                    args.reverse();
                    stack.push(format!(
                        "new {}({})",
                        shorten_cs_type(&owner),
                        args.join(", ")
                    ));
                }
            }
            0x74 | 0x75 => {
                if let CilArg::Token(tok) = op.arg {
                    let v = stack.pop().unwrap_or_else(|| "null".into());
                    let ty = shorten_cs_type(&heaps.type_name_from_token(tok));
                    if oc == 0x74 {
                        stack.push(format!("(({ty}){v})"));
                    } else {
                        stack.push(format!("({v} as {ty})"));
                    }
                }
            }
            0x7a => {
                let ex = stack
                    .pop()
                    .unwrap_or_else(|| "new System.Exception()".into());
                out_lines.push(format!("{pad}throw {ex};"));
            }
            0x7b => {
                if let CilArg::Token(tok) = op.arg {
                    let (_, name, _, _, _) = heaps.resolve_member_token(tok);
                    let recv = stack.pop().unwrap_or_else(|| "this".into());
                    stack.push(format!("{recv}.{}", sanitize_cs_ident(&name)));
                }
            }
            0x7d => {
                if let CilArg::Token(tok) = op.arg {
                    let val = stack.pop().unwrap_or_else(|| "default".into());
                    let recv = stack.pop().unwrap_or_else(|| "this".into());
                    let (_, name, ty, _, _) = heaps.resolve_member_token(tok);
                    let fval = if ty == "bool" {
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
                        "{pad}{recv}.{} = {fval};",
                        sanitize_cs_ident(&name)
                    ));
                }
            }
            0x7e => {
                if let CilArg::Token(tok) = op.arg {
                    let (owner, name, _, _, _) = heaps.resolve_member_token(tok);
                    stack.push(format!(
                        "{}.{}",
                        shorten_cs_type(&owner),
                        sanitize_cs_ident(&name)
                    ));
                }
            }
            0x80 => {
                if let CilArg::Token(tok) = op.arg {
                    let val = stack.pop().unwrap_or_else(|| "default".into());
                    let (owner, name, _, _, _) = heaps.resolve_member_token(tok);
                    out_lines.push(format!(
                        "{pad}{}.{} = {val};",
                        shorten_cs_type(&owner),
                        sanitize_cs_ident(&name)
                    ));
                }
            }
            0x8c | 0xa5 => {
                // box / unbox.any: pass expression cleanly
                if oc == 0xa5
                    && !stack.is_empty()
                    && let CilArg::Token(tok) = op.arg
                {
                    let ty = shorten_cs_type(&heaps.type_name_from_token(tok));
                    let v = stack.pop().unwrap_or_else(|| "null".into());
                    stack.push(format!("(({ty}){v})"));
                } else {
                    let _ = stack.last();
                }
            }
            0x8d => {
                if let CilArg::Token(tok) = op.arg {
                    let len = stack.pop().unwrap_or_else(|| "0".into());
                    let ty = shorten_cs_type(&heaps.type_name_from_token(tok));
                    stack.push(format!("new {ty}[{len}]"));
                }
            }
            0x8e => {
                let a = stack.pop().unwrap_or_else(|| "arr".into());
                stack.push(format!("{a}.Length"));
            }
            0x90..=0x9a => {
                let i = stack.pop().unwrap_or_else(|| "0".into());
                let a = stack.pop().unwrap_or_else(|| "arr".into());
                stack.push(format!("{a}[{i}]"));
            }
            0x9c..=0xa2 => {
                let v = stack.pop().unwrap_or_else(|| "default".into());
                let i = stack.pop().unwrap_or_else(|| "0".into());
                let a = stack.pop().unwrap_or_else(|| "arr".into());
                out_lines.push(format!("{pad}{a}[{i}] = {v};"));
            }
            0xfe01..=0xfe05 => {
                let r = stack.pop().unwrap_or_else(|| "0".into());
                let l = stack.pop().unwrap_or_else(|| "0".into());
                if oc == 0xfe01 {
                    if (r == "0" || r == "false") && is_likely_bool_expr(&l, bool_names) {
                        stack.push(simplify_cs_not(&l));
                    } else if (l == "0" || l == "false") && is_likely_bool_expr(&r, bool_names) {
                        stack.push(simplify_cs_not(&r));
                    } else if (r == "1" || r == "true") && is_likely_bool_expr(&l, bool_names) {
                        stack.push(l);
                    } else if (l == "1" || l == "true") && is_likely_bool_expr(&r, bool_names) {
                        stack.push(r);
                    } else {
                        stack.push(format!("({l} == {r})"));
                    }
                } else {
                    let sym = match oc {
                        0xfe02 | 0xfe03 => ">",
                        _ => "<",
                    };
                    stack.push(format!("({l} {sym} {r})"));
                }
            }
            _ => {}
        }
        idx += 1;
    }
    stack
}

fn decode_method_il_body(bytes: &[u8]) -> Option<(&[u8], u32)> {
    let b0 = *bytes.first()?;
    match b0 & 3 {
        2 => {
            let sz = usize::from(b0 >> 2);
            Some((bytes.get(1..1 + sz)?, 0))
        }
        3 => {
            let flags_hdr = r16(bytes, 0)?;
            let hdr_bytes = usize::from((flags_hdr >> 12) & 0x0f) * 4;
            let code_sz = r32(bytes, 4)? as usize;
            let local_tok = r32(bytes, 8)?;
            Some((
                bytes.get(hdr_bytes..hdr_bytes.checked_add(code_sz)?)?,
                local_tok,
            ))
        }
        _ => None,
    }
}

fn decompile_dotnet_pe(
    bytes: &[u8],
    opts: &CSharpDecompileOptions,
) -> Result<CSharpAstReport, String> {
    let pe = PeMap::parse(bytes).ok_or_else(|| "not a valid PE file".to_owned())?;
    let heaps = CliHeaps::parse(&pe)
        .ok_or_else(|| "PE does not contain valid .NET CLI metadata".to_owned())?;

    // Collect assembly references for oss_resolver
    let mut assembly_refs = Vec::new();
    for ar in 1..=heaps.rows[0x23] {
        if let Some(rb) = heaps.row_bytes(0x23, ar) {
            let nm = heaps.read_str(heaps.col_u32(rb, 12 + 2 * heaps.blob_w, heaps.str_w));
            if !nm.is_empty() {
                assembly_refs.push(nm);
            }
        }
    }

    // Collect ImplMap (0x1c: MappingFlags 2, MemberForwarded coded(1,&[4,6]), ImportName str, ImportScope idx(26))
    let mut pinvoke_map: BTreeMap<usize, (String, String)> = BTreeMap::new();
    let im_mf_w = heaps.coded_width(1, &[4, 6]);
    let im_mod_w = heaps.idx_width(26);
    for ir in 1..=heaps.rows[0x1c] {
        if let Some(rb) = heaps.row_bytes(0x1c, ir) {
            let mf = heaps.col_u32(rb, 2, im_mf_w);
            if let Some((6, mrow)) = CliHeaps::coded_target(mf, 1, &[4, 6]) {
                let imp_name = heaps.read_str(heaps.col_u32(rb, 2 + im_mf_w, heaps.str_w));
                let mref_row = heaps.col_u32(rb, 2 + im_mf_w + heaps.str_w, im_mod_w);
                let dll_name = heaps
                    .row_bytes(0x1a, mref_row)
                    .map(|mb| heaps.read_str(heaps.col_u32(mb, 0, heaps.str_w)))
                    .unwrap_or_else(|| "native.dll".into());
                pinvoke_map.insert(mrow, (dll_name, imp_name));
            }
        }
    }

    // Collect MethodSemantics (0x18: Semantics u16, Method idx(6), Association coded(1,&[20,23]))
    let ms_meth_w = heaps.idx_width(6);
    let ms_assoc_w = heaps.coded_width(1, &[20, 23]);
    let mut prop_getters: BTreeMap<usize, usize> = BTreeMap::new(); // prop_row -> method_row
    let mut prop_setters: BTreeMap<usize, usize> = BTreeMap::new();
    let mut accessor_methods: BTreeSet<usize> = BTreeSet::new();
    for sr in 1..=heaps.rows[0x18] {
        if let Some(rb) = heaps.row_bytes(0x18, sr) {
            let sem = r16(rb, 0).unwrap_or(0);
            let mrow = heaps.col_u32(rb, 2, ms_meth_w);
            let assoc = heaps.col_u32(rb, 2 + ms_meth_w, ms_assoc_w);
            if let Some((23, prow)) = CliHeaps::coded_target(assoc, 1, &[20, 23]) {
                if sem & 0x0002 != 0 {
                    prop_getters.insert(prow, mrow);
                    accessor_methods.insert(mrow);
                } else if sem & 0x0001 != 0 {
                    prop_setters.insert(prow, mrow);
                    accessor_methods.insert(mrow);
                }
            }
        }
    }

    // Collect PropertyMap (0x15: Parent idx(2), PropertyList idx(22..23))
    let pm_parent_w = heaps.idx_width(2);
    let pm_plist_w = heaps.idx_width(22).max(heaps.idx_width(23));
    let mut type_props: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for pr in 1..=heaps.rows[0x15] {
        if let Some(rb) = heaps.row_bytes(0x15, pr) {
            let owner = heaps.col_u32(rb, 0, pm_parent_w);
            let pstart = heaps.col_u32(rb, pm_parent_w, pm_plist_w);
            let pend = if pr < heaps.rows[0x15] {
                heaps
                    .row_bytes(0x15, pr + 1)
                    .map(|nrb| heaps.col_u32(nrb, pm_parent_w, pm_plist_w))
                    .unwrap_or(heaps.rows[23] + 1)
            } else {
                heaps.rows[23] + 1
            };
            type_props.insert(owner, (pstart, pend));
        }
    }

    // Collect InterfaceImpl (0x09: Class idx(2), Interface coded(2,&[2,1,27]))
    let ii_cls_w = heaps.idx_width(2);
    let ii_if_w = heaps.coded_width(2, &[2, 1, 27]);
    let mut type_ifaces: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for ir in 1..=heaps.rows[0x09] {
        if let Some(rb) = heaps.row_bytes(0x09, ir) {
            let cls_r = heaps.col_u32(rb, 0, ii_cls_w);
            let ifc = heaps.col_u32(rb, ii_cls_w, ii_if_w);
            let if_name = heaps.type_def_or_ref_name(ifc);
            if !if_name.is_empty() {
                type_ifaces.entry(cls_r).or_default().push(if_name);
            }
        }
    }

    let fw = heaps.idx_width(3).max(heaps.idx_width(4));
    let mw = heaps.idx_width(5).max(heaps.idx_width(6));
    let pw = heaps.idx_width(7).max(heaps.idx_width(8));
    let ext_w = heaps.coded_width(2, &[2, 1, 27]);

    let mut all_fqns = Vec::new();
    for td in 1..=heaps.rows[2] {
        let nm = heaps.type_name_by_table_row(2, td);
        if nm != "<Module>" && !nm.starts_with('<') {
            all_fqns.push(nm);
        }
    }
    let oss_report = oss_resolver::detect_dotnet_oss(
        &all_fqns,
        &assembly_refs,
        Vec::new(),
        opts.oss_policy,
        opts.oss_cache.as_deref(),
    );
    let has_app_or_mod = all_fqns.iter().any(|f| {
        oss_report
            .detected_libraries
            .iter()
            .all(|l| !l.matched_prefixes.iter().any(|p| f.starts_with(p)))
    }) || oss_report.modified_oss_items > 0;

    let mut lineage = LineageGraph::new();
    let mut suggestions = Vec::new();
    for td in 1..=heaps.rows[2] {
        let Some(rb) = heaps.row_bytes(2, td) else {
            continue;
        };
        let _flags = r32(rb, 0).unwrap_or(0);
        let name = heaps.read_str(heaps.col_u32(rb, 4, heaps.str_w));
        let ns = heaps.read_str(heaps.col_u32(rb, 4 + heaps.str_w, heaps.str_w));
        if name == "<Module>" || name.starts_with('<') {
            continue;
        }
        let fqn = if ns.is_empty() {
            name.clone()
        } else {
            format!("{ns}.{name}")
        };
        let ext_coded = heaps.col_u32(rb, 4 + 2 * heaps.str_w, ext_w);
        let base_raw = heaps.type_def_or_ref_name(ext_coded);
        let super_fqn = (!base_raw.is_empty() && base_raw != "System.Object").then_some(base_raw);
        let m_start = heaps.col_u32(rb, 4 + 2 * heaps.str_w + ext_w + fw, mw);
        let m_end = if td < heaps.rows[2] {
            heaps
                .row_bytes(2, td + 1)
                .map(|nrb| heaps.col_u32(nrb, 4 + 2 * heaps.str_w + ext_w + fw, mw))
                .unwrap_or(heaps.rows[6] + 1)
        } else {
            heaps.rows[6] + 1
        };
        let mut msigs = Vec::new();
        for mr in m_start..m_end {
            if let Some(mrb) = heaps.row_bytes(6, mr) {
                let mflags = r16(mrb, 6).unwrap_or(0);
                let mn = heaps.read_str(heaps.col_u32(mrb, 8, heaps.str_w));
                let sig = heaps.col_u32(mrb, 8 + heaps.str_w, heaps.blob_w);
                let (_, params, _) = heaps.decode_method_sig(sig);
                msigs.push(MethodSigNode {
                    name: mn,
                    arity: params.len(),
                    vtable_slot: None,
                    is_abstract: mflags & 0x0400 != 0,
                    is_static: mflags & 0x0010 != 0,
                    param_names: Vec::new(),
                });
            }
        }
        lineage.register_class(ClassNode {
            fqn: fqn.clone(),
            simple_name: sanitize_cs_ident(&name),
            language: "csharp".into(),
            super_fqn: super_fqn.clone(),
            interfaces: type_ifaces.get(&td).cloned().unwrap_or_default(),
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: msigs,
            oss_deps: Vec::new(),
        });
        let ifaces = type_ifaces.get(&td).cloned().unwrap_or_default();
        if let Some(sug) =
            dev_polish::suggest_obfuscated_role(&fqn, super_fqn.as_deref(), &ifaces, &[], &[], &[])
        {
            suggestions.push(sug);
        }
    }
    lineage.finalize();

    let mut files = Vec::new();
    let mut oss_types_skipped = 0usize;
    let mut methods_lifted = 0usize;
    for td in 1..=heaps.rows[2] {
        if let Some(max) = opts.max_types
            && files.len() >= max
        {
            break;
        }
        let Some(rb) = heaps.row_bytes(2, td) else {
            continue;
        };
        let tflags = r32(rb, 0).unwrap_or(0);
        let raw_name = heaps.read_str(heaps.col_u32(rb, 4, heaps.str_w));
        let ns = heaps.read_str(heaps.col_u32(rb, 4 + heaps.str_w, heaps.str_w));
        if raw_name == "<Module>" || raw_name.starts_with('<') {
            continue;
        }
        let fqn = if ns.is_empty() {
            raw_name.clone()
        } else {
            format!("{ns}.{raw_name}")
        };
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
            oss_types_skipped += 1;
            continue;
        }

        let ext_coded = heaps.col_u32(rb, 4 + 2 * heaps.str_w, ext_w);
        let base_raw = heaps.type_def_or_ref_name(ext_coded);
        let is_interface = tflags & 0x0020 != 0;
        let is_enum = base_raw == "System.Enum";
        let is_struct = base_raw == "System.ValueType";
        let is_abstract = tflags & 0x0080 != 0 && !is_interface;
        let is_sealed = tflags & 0x0100 != 0 && !is_enum && !is_struct;

        let f_start = heaps.col_u32(rb, 4 + 2 * heaps.str_w + ext_w, fw);
        let f_end = if td < heaps.rows[2] {
            heaps
                .row_bytes(2, td + 1)
                .map(|nrb| heaps.col_u32(nrb, 4 + 2 * heaps.str_w + ext_w, fw))
                .unwrap_or(if heaps.rows[3] > 0 {
                    heaps.rows[3] + 1
                } else {
                    heaps.rows[4] + 1
                })
        } else if heaps.rows[3] > 0 {
            heaps.rows[3] + 1
        } else {
            heaps.rows[4] + 1
        };
        let m_start = heaps.col_u32(rb, 4 + 2 * heaps.str_w + ext_w + fw, mw);
        let m_end = if td < heaps.rows[2] {
            heaps
                .row_bytes(2, td + 1)
                .map(|nrb| heaps.col_u32(nrb, 4 + 2 * heaps.str_w + ext_w + fw, mw))
                .unwrap_or(if heaps.rows[5] > 0 {
                    heaps.rows[5] + 1
                } else {
                    heaps.rows[6] + 1
                })
        } else if heaps.rows[5] > 0 {
            heaps.rows[5] + 1
        } else {
            heaps.rows[6] + 1
        };

        let mut src = String::from("using System;\nusing System.Runtime.InteropServices;\n\n");
        let cls_indent = if ns.is_empty() { 0 } else { 1 };
        let pad_cls = "    ".repeat(cls_indent);
        let pad_mem = "    ".repeat(cls_indent + 1);
        if !ns.is_empty() {
            let _ = writeln!(src, "namespace {ns}\n{{");
        }
        if let Some(cn) = lineage.classes.get(&fqn) {
            src.push_str(&dev_polish::render_class_doc(
                DocStyle::CSharpXml,
                cn,
                &lineage,
                None,
            ));
        }
        let kind_kw = if is_interface {
            "interface"
        } else if is_enum {
            "enum"
        } else if is_struct {
            "struct"
        } else {
            "class"
        };
        let mut bases_list = Vec::new();
        if !base_raw.is_empty()
            && !matches!(
                base_raw.as_str(),
                "System.Object" | "System.ValueType" | "System.Enum"
            )
        {
            bases_list.push(shorten_cs_type(&base_raw));
        }
        if let Some(ifs) = type_ifaces.get(&td) {
            for ifn in ifs {
                bases_list.push(shorten_cs_type(ifn));
            }
        }
        let inherit_clause = if bases_list.is_empty() {
            String::new()
        } else {
            format!(" : {}", bases_list.join(", "))
        };
        let cls_vis = if tflags & 0x0007 == 1 || tflags & 0x0007 == 2 {
            "public "
        } else {
            "internal "
        };
        let cls_abs = if is_abstract && is_sealed {
            "static "
        } else if is_abstract {
            "abstract "
        } else if is_sealed {
            "sealed "
        } else {
            ""
        };
        let simple_cls = sanitize_cs_ident(&raw_name);
        let _ = writeln!(
            src,
            "{pad_cls}{cls_vis}{cls_abs}{kind_kw} {simple_cls}{inherit_clause}"
        );
        let _ = writeln!(src, "{pad_cls}{{");

        // Emit fields (skip compiler backing fields collapsed into auto-properties)
        let mut prop_backed_names: BTreeSet<String> = BTreeSet::new();
        if let Some(&(ps, pe_p)) = type_props.get(&td) {
            for prow in ps..pe_p {
                if let Some(prb) = heaps.row_bytes(23, prow) {
                    let pname = heaps.read_str(heaps.col_u32(prb, 2, heaps.str_w));
                    prop_backed_names.insert(format!("<{pname}>k__BackingField"));
                }
            }
        }
        for fr_slot in f_start..f_end {
            let fr = heaps.resolve_field_row(fr_slot);
            if let Some(frb) = heaps.row_bytes(4, fr) {
                let fflags = r16(frb, 0).unwrap_or(0);
                let fname = heaps.read_str(heaps.col_u32(frb, 2, heaps.str_w));
                if fname == "value__" && is_enum {
                    continue;
                }
                if prop_backed_names.contains(&fname) {
                    continue;
                }
                if is_enum {
                    let _ = writeln!(src, "{pad_mem}{},", sanitize_cs_ident(&fname));
                    continue;
                }
                let ftype =
                    heaps.decode_field_sig(heaps.col_u32(frb, 2 + heaps.str_w, heaps.blob_w));
                let vis = match fflags & 0x0007 {
                    6 => "public ",
                    4 => "protected ",
                    3 => "internal ",
                    _ => "private ",
                };
                let st = if fflags & 0x0010 != 0 { "static " } else { "" };
                let ro = if fflags & 0x0020 != 0 {
                    "readonly "
                } else {
                    ""
                };
                let _ = writeln!(
                    src,
                    "{pad_mem}{vis}{st}{ro}{ftype} {};",
                    sanitize_cs_ident(&fname)
                );
            }
        }

        // Emit C# properties `{ get; set; }`
        let mut props_emitted = 0usize;
        if let Some(&(ps, pe_p)) = type_props.get(&td) {
            for prow in ps..pe_p {
                if let Some(prb) = heaps.row_bytes(23, prow) {
                    let pname = heaps.read_str(heaps.col_u32(prb, 2, heaps.str_w));
                    let ps_off = heaps.col_u32(prb, 2 + heaps.str_w, heaps.blob_w);
                    let pbytes = heaps.read_blob(ps_off);
                    let mut cur = pbytes.get(1..).unwrap_or(&[]);
                    if let Some((_, n)) = decode_compressed_uint(cur) {
                        cur = cur.get(n..).unwrap_or(&[]);
                    }
                    let ptype = heaps.decode_sig_type(&mut cur, 0);
                    let get_s = if prop_getters.contains_key(&prow) {
                        "get; "
                    } else {
                        ""
                    };
                    let set_s = if prop_setters.contains_key(&prow) {
                        "set; "
                    } else {
                        ""
                    };
                    let _ = writeln!(
                        src,
                        "{pad_mem}public {ptype} {} {{ {get_s}{set_s}}}",
                        sanitize_cs_ident(&pname)
                    );
                    props_emitted += 1;
                }
            }
        }
        if props_emitted > 0 {
            src.push('\n');
        }

        // Emit methods and [DllImport] P/Invoke declarations
        let mut pinvokes_emitted = 0usize;
        let mut lifted_here = 0usize;
        for mrow_slot in m_start..m_end {
            let mrow = heaps.resolve_method_row(mrow_slot);
            if accessor_methods.contains(&mrow) && !pinvoke_map.contains_key(&mrow) {
                // Skip compiler-synthesized property accessors already rendered as `{ get; set; }`.
                continue;
            }
            let Some(mrb) = heaps.row_bytes(6, mrow) else {
                continue;
            };
            let rva = r32(mrb, 0).unwrap_or(0);
            let mflags = r16(mrb, 6).unwrap_or(0);
            let mname = heaps.read_str(heaps.col_u32(mrb, 8, heaps.str_w));
            if mname == "<cctor>" || mname == ".cctor" {
                continue;
            }
            let sig_off = heaps.col_u32(mrb, 8 + heaps.str_w, heaps.blob_w);
            let (ret_ty, param_tys, has_this) = heaps.decode_method_sig(sig_off);
            let p_start = heaps.col_u32(mrb, 8 + heaps.str_w + heaps.blob_w, pw);
            let p_end = if mrow < heaps.rows[6] {
                heaps
                    .row_bytes(6, mrow + 1)
                    .map(|nm| heaps.col_u32(nm, 8 + heaps.str_w + heaps.blob_w, pw))
                    .unwrap_or(if heaps.rows[7] > 0 {
                        heaps.rows[7] + 1
                    } else {
                        heaps.rows[8] + 1
                    })
            } else if heaps.rows[7] > 0 {
                heaps.rows[7] + 1
            } else {
                heaps.rows[8] + 1
            };

            let mut param_names_map: BTreeMap<usize, String> = BTreeMap::new();
            for pr_slot in p_start..p_end {
                let pr = heaps.resolve_param_row(pr_slot);
                if let Some(prb) = heaps.row_bytes(8, pr) {
                    let seq = usize::from(r16(prb, 2).unwrap_or(0));
                    if seq >= 1 {
                        let pn = heaps.read_str(heaps.col_u32(prb, 4, heaps.str_w));
                        if !pn.is_empty() {
                            param_names_map.insert(seq - 1, sanitize_cs_ident(&pn));
                        }
                    }
                }
            }
            let mut used_names = BTreeSet::new();
            let mut arg_names = Vec::with_capacity(param_tys.len());
            let mut rendered_params = Vec::with_capacity(param_tys.len());
            for (pi, pty) in param_tys.iter().enumerate() {
                let pn = if let Some(explicit) = param_names_map.get(&pi) {
                    used_names.insert(explicit.clone());
                    explicit.clone()
                } else if opts.semantic_names {
                    dev_polish::suggest_identifier(
                        pty,
                        None,
                        None,
                        VarRole::Param,
                        pi,
                        DocStyle::CSharpXml,
                        &mut used_names,
                    )
                } else {
                    let fallback = format!("arg{pi}");
                    used_names.insert(fallback.clone());
                    fallback
                };
                arg_names.push(pn.clone());
                rendered_params.push(format!("{pty} {pn}"));
            }

            let is_ctor = mname == ".ctor";
            let is_static = mflags & 0x0010 != 0;
            let is_virtual = mflags & 0x0040 != 0;
            let is_abstract = mflags & 0x0400 != 0;
            let is_newslot = mflags & 0x0100 != 0;
            let ovr = if !is_ctor && !is_static && is_virtual && !is_newslot {
                lineage.resolve_override(&fqn, &mname, param_tys.len(), None)
            } else {
                None
            };
            let callers = lineage.callers_of(&format!("{fqn}.{mname}"));
            src.push_str(&dev_polish::render_method_doc(
                DocStyle::CSharpXml,
                cls_indent + 1,
                &MethodDocContext {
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
                },
            ));

            if let Some((dll, imp)) = pinvoke_map.get(&mrow) {
                let _ = writeln!(
                    src,
                    "{pad_mem}[DllImport({}, EntryPoint = {})]",
                    escape_cs_str(dll),
                    escape_cs_str(imp)
                );
                let _ = writeln!(
                    src,
                    "{pad_mem}public static extern {ret_ty} {}({});\n",
                    sanitize_cs_ident(&mname),
                    rendered_params.join(", ")
                );
                pinvokes_emitted += 1;
                lifted_here += 1;
                continue;
            }

            let vis = if is_interface {
                ""
            } else {
                match mflags & 0x0007 {
                    6 => "public ",
                    4 => "protected ",
                    3 => "internal ",
                    _ => "private ",
                }
            };
            let st_s = if is_static { "static " } else { "" };
            let mod_s = if is_abstract && !is_interface {
                "abstract "
            } else if ovr.is_some() {
                "override "
            } else if is_virtual && !is_interface && !is_sealed && !is_static {
                "virtual "
            } else {
                ""
            };
            let header = if is_ctor {
                format!("{pad_mem}{vis}{simple_cls}({})", rendered_params.join(", "))
            } else {
                format!(
                    "{pad_mem}{vis}{st_s}{mod_s}{ret_ty} {}({})",
                    sanitize_cs_ident(&mname),
                    rendered_params.join(", ")
                )
            };

            if rva == 0 || is_abstract || is_interface {
                let _ = writeln!(src, "{header};\n");
                lifted_here += 1;
                continue;
            }

            let _ = writeln!(src, "{header}");
            let _ = writeln!(src, "{pad_mem}{{");
            if let Some(il_slice) = pe.map_rva(rva)
                && let Some((il_code, loc_tok)) = decode_method_il_body(il_slice)
            {
                let loc_types = if loc_tok != 0 {
                    heaps.decode_local_sig(loc_tok)
                } else {
                    Vec::new()
                };
                let loc_names: Vec<String> = loc_types
                    .iter()
                    .enumerate()
                    .map(|(li, lty)| {
                        if opts.semantic_names {
                            dev_polish::suggest_identifier(
                                lty,
                                None,
                                None,
                                VarRole::Local,
                                li,
                                DocStyle::CSharpXml,
                                &mut used_names,
                            )
                        } else {
                            format!("loc{li}")
                        }
                    })
                    .collect();
                let ops = decode_cil_ops(il_code);
                let mut body_lines = Vec::new();
                let mut declared = BTreeSet::new();
                let mut bool_names = BTreeSet::new();
                for (anm, aty) in arg_names.iter().zip(param_tys.iter()) {
                    if aty == "bool" {
                        bool_names.insert(anm.clone());
                    }
                }
                let body_pad = "    ".repeat(cls_indent + 2);
                for (li, (lnm, lty)) in loc_names.iter().zip(loc_types.iter()).enumerate() {
                    if lty == "bool" {
                        bool_names.insert(lnm.clone());
                    }
                    declared.insert(li);
                    body_lines.push(format!(
                        "{body_pad}{lty} {lnm} = {};",
                        cs_default_for_type(lty)
                    ));
                }
                lift_cil_range(
                    &heaps,
                    &ops,
                    0,
                    ops.len(),
                    &arg_names,
                    &loc_names,
                    &loc_types,
                    &mut declared,
                    &bool_names,
                    &ret_ty,
                    is_ctor,
                    has_this,
                    cls_indent + 2,
                    false,
                    &mut body_lines,
                );
                for bl in body_lines {
                    src.push_str(&bl);
                    src.push('\n');
                }
            }
            let _ = writeln!(src, "{pad_mem}}}\n");
            lifted_here += 1;
        }

        let _ = writeln!(src, "{pad_cls}}}");
        if !ns.is_empty() {
            src.push_str("}\n");
        }
        let rel_path = if ns.is_empty() {
            format!("dotnet/src/{simple_cls}.cs")
        } else {
            format!("dotnet/src/{}/{simple_cls}.cs", ns.replace('.', "/"))
        };
        methods_lifted += lifted_here;
        files.push(DecompiledCSharpFile {
            fqn,
            namespace: ns,
            class_name: simple_cls,
            assembly_name: "Reconstructed.dll".into(),
            relative_path: rel_path,
            disposition: disp,
            properties_emitted: props_emitted,
            pinvokes_emitted,
            methods_lifted: lifted_here,
            csharp_source: src,
        });
    }

    if opts.semantic_names
        && files.iter().any(|f| {
            f.class_name.contains("d__")
                && (f.csharp_source.contains("MoveNext") || f.csharp_source.contains("<>1__state"))
        })
    {
        let mut triples: Vec<(String, String, String)> = files
            .iter()
            .map(|f| (f.fqn.clone(), f.class_name.clone(), f.csharp_source.clone()))
            .collect();
        let folded_cnt = crate::state_flow::fold_csharp_state_machine_classes(&mut triples);
        if folded_cnt > 0 {
            let rewritten_by_fqn: std::collections::BTreeMap<String, String> = triples
                .into_iter()
                .map(|(fqn, _, src)| (fqn, src))
                .collect();
            files.retain_mut(|f| {
                if let Some(new_src) = rewritten_by_fqn.get(&f.fqn) {
                    f.csharp_source = new_src.clone();
                    true
                } else {
                    false
                }
            });
        }
    }

    let deobfuscated_items = deobfuscate_confuserex_files(&mut files);

    Ok(CSharpAstReport {
        status: "ok".into(),
        mode: CSharpMode::DotNetCil,
        types_found: all_fqns.len(),
        files_emitted: files.len(),
        oss_types_skipped,
        methods_lifted,
        deobfuscated_items,
        files,
        oss_report,
        symbol_suggestions: suggestions,
        lineage,
        syntax_report: None,
    })
}

// ---------------------------------------------------------------------------
// Mode B: Unity IL2CPP Metadata + Native Binary -> C# Reconstruction
// ---------------------------------------------------------------------------

fn decompile_unity_il2cpp(
    meta_bytes: &[u8],
    native_binary: Option<&Path>,
    store_root: Option<&Path>,
    opts: &CSharpDecompileOptions,
) -> Result<CSharpAstReport, String> {
    let base_parsed = il2cpp::parse_metadata(meta_bytes).map_err(|e| format!("{e:#}"))?;
    let image_filter: Option<std::collections::HashSet<String>> =
        opts.class_filter.as_ref().map(|flt| {
            base_parsed
                .types
                .iter()
                .filter(|t| {
                    let fqn = if t.namespace.is_empty() {
                        t.name.clone()
                    } else {
                        format!("{}.{}", t.namespace, t.name)
                    };
                    fqn.contains(flt.as_str())
                })
                .map(|t| t.image_name.clone())
                .filter(|s| !s.is_empty())
                .collect()
        });
    let parsed = if let Some(bin_path) = native_binary {
        il2cpp::recover_method_addresses_with_opts(
            bin_path,
            meta_bytes,
            true,
            image_filter.as_ref().filter(|s| !s.is_empty()),
        )
        .unwrap_or(base_parsed)
    } else {
        base_parsed
    };
    decompile_unity_il2cpp_with_parsed(parsed, native_binary, store_root, opts)
}

fn decompile_unity_il2cpp_with_parsed(
    parsed: il2cpp::ParsedMetadata,
    native_binary: Option<&Path>,
    store_root: Option<&Path>,
    opts: &CSharpDecompileOptions,
) -> Result<CSharpAstReport, String> {
    let temp_dir_guard;
    let active_store = if let Some(sr) = store_root {
        sr.to_path_buf()
    } else {
        temp_dir_guard = oss_resolver::create_scoped_temp_dir("csharp_il2cpp")
            .map_err(|e| format!("tempdir error: {e}"))?;
        temp_dir_guard.path().to_path_buf()
    };

    let _thin_native_guard;
    let native_direct_ctx = if let Some(bin_path) = native_binary {
        let is_fat = fs::File::open(bin_path)
            .ok()
            .and_then(|mut f| {
                use std::io::Read;
                let mut h = [0u8; 64];
                let n = f.read(&mut h).ok()?;
                Some(crate::apple_bundle::is_fat_macho(&h[..n]))
            })
            .unwrap_or(false);
        let actual_path = if is_fat {
            let raw_fat = fs::read(bin_path).unwrap_or_default();
            let td = oss_resolver::create_scoped_temp_dir("csharp_thin_macho")
                .map_err(|e| format!("tempdir error: {e}"))?;
            let p = td.path().join("thin_unity_macho");
            fs::write(
                &p,
                crate::apple_bundle::extract_preferred_macho_slice(&raw_fat),
            )
            .map_err(|e| format!("write error: {e}"))?;
            _thin_native_guard = Some(td);
            p
        } else {
            _thin_native_guard = None;
            bin_path.to_path_buf()
        };
        Image::open(&actual_path).ok().map(|img| (img, actual_path))
    } else {
        _thin_native_guard = None;
        None
    };

    let ptr_size: u64 = native_direct_ctx
        .as_ref()
        .map(|(img, _)| match img.info.architecture.as_str() {
            "aarch64" | "x86_64" | "riscv64" => 8,
            _ => 4,
        })
        .unwrap_or(8);

    // Build fast value-type sets (2-pass fixpoint) so ARM32 hidden `sret` ABI and nested
    // struct field offsets (e.g. `Table __p` -> `__p.bb_pos`, `__p.bb`) resolve accurately.
    let mut value_type_set: BTreeSet<String> = BTreeSet::new();
    let mut large_value_types: BTreeSet<String> = [
        "long",
        "ulong",
        "double",
        "decimal",
        "Int64",
        "UInt64",
        "Double",
        "Decimal",
        "Table",
        "Vector2",
        "Vector3",
        "Vector4",
        "Quaternion",
        "Color",
        "Color32",
        "Rect",
        "Bounds",
        "Matrix4x4",
        "Guid",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for t in &parsed.types {
        if !t.is_enum && t.is_valuetype && !t.name.is_empty() {
            let short = sanitize_cs_ident(&t.name);
            value_type_set.insert(short.clone());
            let has_large_layout = t.fields.len() >= 2
                || t.fields
                    .iter()
                    .any(|f| f.byte_offset.is_some_and(|o| o >= 4))
                || t.fields.iter().any(|f| {
                    f.resolved_type.as_deref().is_some_and(|rt| {
                        let rs = rt.rsplit('.').next().unwrap_or(rt);
                        large_value_types.contains(rs)
                    })
                });
            if has_large_layout {
                large_value_types.insert(short);
            }
        }
    }
    for t in &parsed.types {
        if !t.is_enum && t.is_valuetype && !t.name.is_empty() {
            let short = sanitize_cs_ident(&t.name);
            if !large_value_types.contains(&short)
                && t.fields.iter().any(|f| {
                    f.resolved_type.as_deref().is_some_and(|rt| {
                        let rs = sanitize_cs_ident(rt.rsplit('.').next().unwrap_or(rt));
                        large_value_types.contains(&rs)
                    })
                })
            {
                large_value_types.insert(short);
            }
        }
    }

    let type_fqn_of = |t: &il2cpp::Il2CppTypeRecord| -> String {
        if t.namespace.is_empty() {
            t.name.clone()
        } else {
            format!("{}.{}", t.namespace, t.name)
        }
    };

    // Demand-driven filtering when `--class` is supplied avoids scanning/allocating
    // 170k+ methods and 30k+ types during warm `--class` queries.
    let mut matched_type_indices: Vec<usize> = Vec::new();
    let mut needed_type_fqns: BTreeSet<String> = BTreeSet::new();
    let mut needed_simple_names: BTreeSet<String> = BTreeSet::new();
    let (oss_report, has_app_or_mod) = if let Some(ref flt) = opts.class_filter {
        let img_names: Vec<String> = parsed.images.iter().map(|i| i.name.clone()).collect();
        let mut matched_fqns: Vec<String> = Vec::new();
        for (ti, ty) in parsed.types.iter().enumerate() {
            if let Some(max) = opts.max_types
                && matched_type_indices.len() >= max
            {
                break;
            }
            if ty.name.starts_with('<') || ty.name.is_empty() {
                continue;
            }
            let fqn = type_fqn_of(ty);
            if !fqn.contains(flt.as_str()) {
                continue;
            }
            matched_type_indices.push(ti);
            matched_fqns.push(fqn.clone());
            needed_type_fqns.insert(fqn);
            needed_simple_names.insert(sanitize_cs_ident(&ty.name));
            // Ancestor chain for lineage docs (use resolved `parent_type`, NOT raw TypeDef index!).
            if let Some(ref pt) = ty.parent_type {
                needed_type_fqns.insert(pt.clone());
                needed_simple_names.insert(sanitize_cs_ident(pt.rsplit('.').next().unwrap_or(pt)));
            }
            // Referenced field types (1st hop).
            for f in &ty.fields {
                if let Some(ref rt) = f.resolved_type {
                    let short = sanitize_cs_ident(rt.rsplit('.').next().unwrap_or(rt));
                    needed_simple_names.insert(short);
                }
            }
        }
        // Expand referenced field/parameter types by 2 hops so nested structs (e.g.
        // `ConfigStruct -> Table -> ByteBuffer`) resolve cleanly.
        for _ in 0..2 {
            let mut added = Vec::new();
            for ty in &parsed.types {
                let sname = sanitize_cs_ident(&ty.name);
                if needed_simple_names.contains(&sname) {
                    for f in &ty.fields {
                        if let Some(ref rt) = f.resolved_type {
                            let rs = sanitize_cs_ident(rt.rsplit('.').next().unwrap_or(rt));
                            if !needed_simple_names.contains(&rs) {
                                added.push(rs);
                            }
                        }
                    }
                }
            }
            if added.is_empty() {
                break;
            }
            needed_simple_names.extend(added);
        }
        let report = oss_resolver::detect_dotnet_oss(
            &matched_fqns,
            &img_names,
            Vec::new(),
            opts.oss_policy,
            opts.oss_cache.as_deref(),
        );
        (report, true)
    } else {
        let type_names: Vec<String> = parsed.types.iter().map(type_fqn_of).collect();
        let img_names: Vec<String> = parsed.images.iter().map(|i| i.name.clone()).collect();
        let report = oss_resolver::detect_dotnet_oss(
            &type_names,
            &img_names,
            Vec::new(),
            opts.oss_policy,
            opts.oss_cache.as_deref(),
        );
        let has_app = type_names.iter().any(|t| {
            report
                .detected_libraries
                .iter()
                .all(|l| !l.matched_prefixes.iter().any(|p| t.starts_with(p)))
        }) || report.modified_oss_items > 0;
        (report, has_app)
    };

    // Group methods by (namespace, declaring_type), filtering early on `--class`.
    let mut methods_by_type: BTreeMap<String, Vec<&il2cpp::MethodRecord>> = BTreeMap::new();
    for m in &parsed.methods {
        let key = if m.namespace.is_empty() {
            m.declaring_type.clone()
        } else {
            format!("{}.{}", m.namespace, m.declaring_type)
        };
        if opts.class_filter.is_some() && !needed_type_fqns.contains(&key) {
            continue;
        }
        if opts.class_filter.is_some() {
            for pt in &m.param_types {
                let short = sanitize_cs_ident(pt.rsplit('.').next().unwrap_or(pt));
                needed_simple_names.insert(short);
            }
            if let Some(ref rt) = m.return_type {
                let short = sanitize_cs_ident(rt.rsplit('.').next().unwrap_or(rt));
                needed_simple_names.insert(short);
            }
        }
        methods_by_type.entry(key).or_default().push(m);
    }

    let type_fields_by_simple: std::collections::HashMap<
        String,
        Vec<(u32, String, Option<String>)>,
    > = parsed
        .types
        .iter()
        .filter(|t| {
            if opts.class_filter.is_none() {
                true
            } else {
                needed_simple_names.contains(&sanitize_cs_ident(&t.name))
            }
        })
        .map(|t| {
            let mut entries = Vec::with_capacity(t.fields.len());
            for (fi, f) in t.fields.iter().enumerate() {
                let fallback = if t.is_valuetype {
                    (fi as u64) * ptr_size
                } else {
                    ((fi as u64) + 2) * ptr_size
                } as u32;
                let off = f.byte_offset.unwrap_or(fallback);
                entries.push((off, sanitize_cs_ident(&f.name), f.resolved_type.clone()));
            }
            (sanitize_cs_ident(&t.name), entries)
        })
        .collect();

    // Index method VAs by integer ordinal (zero string allocations upfront).
    let mut va_to_method_idx: std::collections::HashMap<u64, usize> =
        std::collections::HashMap::with_capacity(parsed.methods.len());
    let mut sorted_vas: Vec<u64> = Vec::with_capacity(parsed.methods.len());
    for (mi, m) in parsed.methods.iter().enumerate() {
        if let Some(v) = m.va {
            va_to_method_idx.entry(v).or_insert(mi);
            va_to_method_idx.entry(v & !1).or_insert(mi);
            sorted_vas.push(v);
        }
    }
    sorted_vas.sort_unstable();
    sorted_vas.dedup();
    let va_span = |va: u64| -> Option<u64> {
        let idx = sorted_vas.binary_search(&va).ok()?;
        sorted_vas.get(idx + 1).map(|next| next.saturating_sub(va))
    };

    let mut lineage = LineageGraph::new();
    let lineage_iter: Vec<&il2cpp::Il2CppTypeRecord> = if opts.class_filter.is_some() {
        parsed
            .types
            .iter()
            .filter(|ty| needed_type_fqns.contains(&type_fqn_of(ty)))
            .collect()
    } else {
        parsed.types.iter().collect()
    };
    for ty in lineage_iter {
        if ty.name.starts_with('<') {
            continue;
        }
        let fqn = type_fqn_of(ty);
        // `Il2CppTypeDefinition.parentIndex` indexes `Il2CppMetadataRegistration.types[]`
        // (resolved into `ty.parent_type`), NEVER `typeDefinitions[]` directly!
        let parent_fqn = ty.parent_type.clone().filter(|p| {
            !p.is_empty() && !p.starts_with('<') && p != &fqn
        });
        let ms: Vec<MethodSigNode> = methods_by_type
            .get(&fqn)
            .map(|v| {
                v.iter()
                    .map(|m| MethodSigNode {
                        name: m.name.clone(),
                        arity: m.param_names.len(),
                        vtable_slot: None,
                        is_abstract: false,
                        is_static: false,
                        param_names: m.param_names.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        lineage.register_class(ClassNode {
            fqn,
            simple_name: sanitize_cs_ident(&ty.name),
            language: "csharp".into(),
            super_fqn: parent_fqn,
            interfaces: Vec::new(),
            direct_subclasses: Vec::new(),
            vtable_va: None,
            estimated_size: None,
            methods: ms,
            oss_deps: Vec::new(),
        });
    }
    lineage.finalize();

    let mut files = Vec::new();
    let mut oss_types_skipped = 0usize;
    let mut methods_lifted = 0usize;
    let mut native_budget = opts.max_native_methods;
    let mut symbol_suggestions: Vec<SymbolSuggestion> = Vec::new();

    // Pre-select emitted types and batch-decompile their native bodies in ONE shared session.
    let mut selected_types: Vec<(&il2cpp::Il2CppTypeRecord, String, ItemDisposition)> = Vec::new();
    let mut batch_targets: Vec<(u64, String)> = Vec::new();
    let mut skipped_large_vas: BTreeSet<u64> = BTreeSet::new();
    let candidate_indices: Vec<usize> = if opts.class_filter.is_some() {
        matched_type_indices
    } else {
        (0..parsed.types.len()).collect()
    };
    for ti in candidate_indices {
        let ty = &parsed.types[ti];
        if let Some(max) = opts.max_types
            && selected_types.len() >= max
        {
            break;
        }
        if ty.name.starts_with('<') || ty.name.is_empty() {
            continue;
        }
        let fqn = type_fqn_of(ty);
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
            oss_types_skipped += 1;
            continue;
        }
        let is_iface = (ty.flags & 0x20) != 0;
        if !ty.is_enum
            && !is_iface
            && native_direct_ctx.is_some()
            && let Some(ms) = methods_by_type.get(&fqn)
        {
            for m in ms {
                if native_budget == 0 {
                    break;
                }
                if let Some(va) = m.va {
                    if va_span(va).is_some_and(|sp| sp > 32_768) {
                        skipped_large_vas.insert(va);
                    } else {
                        batch_targets.push((va, m.c_symbol_name()));
                        native_budget -= 1;
                    }
                }
            }
        }
        selected_types.push((ty, fqn, disp));
    }

    let decompiled_bodies: std::collections::HashMap<u64, String> = if let Some((img, bin_path)) =
        &native_direct_ctx
    {
        reconstruct::decompile_many_direct_to_clean_c(&active_store, bin_path, img, &batch_targets)
    } else {
        std::collections::HashMap::new()
    };

    // Materialize `va_to_method_meta` lazily ONLY for callee VAs referenced in `decompiled_bodies`.
    let mut va_to_method_meta: std::collections::HashMap<u64, Il2CppCalleeMeta> =
        std::collections::HashMap::new();
    for body in decompiled_bodies.values() {
        let mut cur = 0usize;
        while let Some(rel) = body[cur..].find("sub_") {
            let hs = cur + rel + 4;
            let hlen = body[hs..]
                .bytes()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if hlen > 0
                && let Ok(v) = u64::from_str_radix(&body[hs..hs + hlen], 16)
            {
                if !va_to_method_meta.contains_key(&v) {
                    if let Some(&mi) = va_to_method_idx
                        .get(&v)
                        .or_else(|| va_to_method_idx.get(&(v & !1)))
                    {
                        let m = &parsed.methods[mi];
                        let ret_large = ptr_size == 4
                            && m.return_type.as_deref().is_some_and(|rt| {
                                let rs = sanitize_cs_ident(rt.rsplit('.').next().unwrap_or(rt));
                                large_value_types.contains(&rs)
                            });
                        let entry = Il2CppCalleeMeta {
                            declaring_cls: sanitize_cs_ident(&m.declaring_type),
                            method_name: sanitize_cs_ident(&m.name),
                            is_static: (m.flags & 0x10) != 0,
                            param_count: m.param_names.len(),
                            is_generic_inst: false,
                            returns_large_sret_arm32: ret_large,
                        };
                        va_to_method_meta.entry(v).or_insert_with(|| entry.clone());
                        va_to_method_meta.entry(v & !1).or_insert(entry);
                    } else if let Some(fqn) = parsed
                        .generic_method_va_map
                        .get(&v)
                        .or_else(|| parsed.generic_method_va_map.get(&(v & !1)))
                        && let Some((cls, mn)) = fqn.rsplit_once('.')
                    {
                        let entry = Il2CppCalleeMeta {
                            declaring_cls: sanitize_cs_ident(cls),
                            method_name: sanitize_cs_ident(mn),
                            is_static: false,
                            param_count: 0,
                            is_generic_inst: true,
                            returns_large_sret_arm32: false,
                        };
                        va_to_method_meta.entry(v).or_insert_with(|| entry.clone());
                        va_to_method_meta.entry(v & !1).or_insert(entry);
                    }
                }
            }
            cur = hs + hlen.max(1);
        }
    }

    let mut used_rel_paths_lower: BTreeSet<String> = BTreeSet::new();
    for (ty, fqn, disp) in selected_types {
        let mut cs = format!(
            "// Unity IL2CPP Assembly: {}\nusing System;\n\n",
            ty.image_name
        );
        let indent = if ty.namespace.is_empty() { 0 } else { 1 };
        let pad_cls = "    ".repeat(indent);
        let pad_mem = "    ".repeat(indent + 1);
        if !ty.namespace.is_empty() {
            let _ = writeln!(cs, "namespace {}\n{{", ty.namespace);
        }
        if let Some(cn) = lineage.classes.get(&fqn) {
            cs.push_str(&dev_polish::render_class_doc(
                DocStyle::CSharpXml,
                cn,
                &lineage,
                None,
            ));
        }
        let base_raw = lineage
            .classes
            .get(&fqn)
            .and_then(|cn| cn.super_fqn.as_deref())
            .filter(|s| {
                !matches!(
                    *s,
                    "System.Object"
                        | "System.ValueType"
                        | "System.Enum"
                        | "Object"
                        | "ValueType"
                        | "Enum"
                )
            });
        let simple_cls = sanitize_cs_ident(&ty.name);
        if opts.semantic_names && is_obfuscated_il2cpp_name(&simple_cls) {
            let role = infer_il2cpp_obfuscated_role(base_raw, &ty.namespace);
            let _ = writeln!(
                cs,
                "{pad_cls}/// <remarks>Obfuscated identifier; inferred role: {role}</remarks>"
            );
            symbol_suggestions.push(SymbolSuggestion {
                original_fqn: fqn.clone(),
                suggested_role: format!("{role}_{}", &simple_cls[..4.min(simple_cls.len())]),
                confidence: "inferred".to_owned(),
                evidence: vec![
                    base_raw
                        .map(|b| format!("extends {b}"))
                        .unwrap_or_else(|| format!("namespace {}", ty.namespace)),
                ],
            });
        }
        let mut bases: Vec<String> = Vec::new();
        if !ty.is_enum
            && !ty.is_valuetype
            && let Some(b) = base_raw
            && !b.starts_with('<')
        {
            bases.push(clean_cs_type_name(b));
        }
        for iface in &ty.interfaces {
            let clean_i = clean_cs_type_name(iface);
            if !clean_i.is_empty() && !clean_i.starts_with('<') && !bases.contains(&clean_i) {
                bases.push(clean_i);
            }
        }
        let base_s = if bases.is_empty() {
            String::new()
        } else {
            format!(" : {}", bases.join(", "))
        };
        let is_interface = (ty.flags & 0x20) != 0;
        let is_abstract = (ty.flags & 0x80) != 0;
        let is_sealed = (ty.flags & 0x100) != 0;
        let type_kw = if ty.is_enum {
            "public enum"
        } else if is_interface {
            "public interface"
        } else if ty.is_valuetype {
            "public struct"
        } else if is_abstract && is_sealed {
            "public static class"
        } else if is_abstract {
            "public abstract class"
        } else if is_sealed {
            "public sealed class"
        } else {
            "public class"
        };
        let _ = writeln!(cs, "{pad_cls}{type_kw} {simple_cls}{base_s}\n{pad_cls}{{");

        let type_ms = methods_by_type.get(&fqn).cloned().unwrap_or_default();
        let mut folded_fields: BTreeSet<String> = BTreeSet::new();
        let mut folded_methods: BTreeSet<String> = BTreeSet::new();
        let mut props_emitted = 0usize;

        if opts.fold_properties && !ty.is_enum && !is_interface {
            let method_map: std::collections::HashMap<&str, &il2cpp::MethodRecord> =
                type_ms.iter().map(|m| (m.name.as_str(), *m)).collect();
            for f in &ty.fields {
                if let Some(prop_name) = extract_backing_property_name(&f.name) {
                    let getter_name = format!("get_{prop_name}");
                    let setter_name = format!("set_{prop_name}");
                    let getter = method_map.get(getter_name.as_str()).copied();
                    let setter = method_map.get(setter_name.as_str()).copied();
                    if getter.is_some() || setter.is_some() {
                        let prop_ty = clean_cs_type_name(
                            f.resolved_type
                                .as_deref()
                                .or_else(|| getter.and_then(|g| g.return_type.as_deref()))
                                .unwrap_or("object"),
                        );
                        let is_static_prop = getter
                            .map(|g| (g.flags & 0x10) != 0)
                            .or_else(|| setter.map(|s| (s.flags & 0x10) != 0))
                            .unwrap_or(false);
                        let static_kw = if is_static_prop { "static " } else { "" };
                        let accessor = match (getter, setter) {
                            (Some(_), Some(s)) => {
                                if (s.flags & 0x07) == 0x06 {
                                    "{ get; set; }"
                                } else {
                                    "{ get; private set; }"
                                }
                            }
                            (Some(_), None) => "{ get; }",
                            (None, Some(_)) => "{ set; }",
                            (None, None) => continue,
                        };
                        let clean_prop = sanitize_cs_ident(&prop_name);
                        let _ = writeln!(
                            cs,
                            "{pad_mem}public {static_kw}{prop_ty} {clean_prop} {accessor}"
                        );
                        folded_fields.insert(f.name.clone());
                        if getter.is_some() {
                            folded_methods.insert(getter_name);
                        }
                        if setter.is_some() {
                            folded_methods.insert(setter_name);
                        }
                        props_emitted += 1;
                    }
                }
            }
        }

        if ty.is_enum {
            let enum_fields: Vec<&il2cpp::Il2CppFieldRecord> = ty
                .fields
                .iter()
                .filter(|f| !f.name.is_empty() && f.name != "value__")
                .collect();
            for (ei, f) in enum_fields.iter().enumerate() {
                let comma = if ei + 1 < enum_fields.len() { "," } else { "" };
                if let Some(ref val) = f.const_value {
                    let _ = writeln!(cs, "{pad_mem}{} = {val}{comma}", sanitize_cs_ident(&f.name));
                } else {
                    let _ = writeln!(cs, "{pad_mem}{}{comma}", sanitize_cs_ident(&f.name));
                }
            }
        } else {
            let is_unity_component =
                base_s.contains("MonoBehaviour") || base_s.contains("ScriptableObject");
            for f in &ty.fields {
                if f.name.is_empty() || folded_fields.contains(&f.name) {
                    continue;
                }
                let f_ty = clean_cs_type_name(f.resolved_type.as_deref().unwrap_or("object"));
                let is_const = (f.attrs & 0x0040) != 0 && f.const_value.is_some();
                let is_static_fld = !is_const && (f.attrs & 0x0010) != 0;
                let is_initonly = !is_const && (f.attrs & 0x0020) != 0;
                let vis = match f.attrs & 0x0007 {
                    0x0001 => "private",
                    0x0003 => "internal",
                    0x0004 => "protected",
                    0x0005 => "protected internal",
                    _ => "public",
                };
                if vis == "private"
                    && !is_static_fld
                    && !is_const
                    && (f.attrs & 0x0080) == 0
                    && is_unity_component
                {
                    let _ = writeln!(cs, "{pad_mem}[UnityEngine.SerializeField]");
                }
                let off_note = f
                    .byte_offset
                    .map(|o| format!(" // offset 0x{o:x}"))
                    .unwrap_or_else(|| format!(" // token 0x{:08x}", f.token));
                let ident = sanitize_cs_ident(&f.name);
                if is_const {
                    let val = f.const_value.as_deref().unwrap_or("default");
                    let _ = writeln!(cs, "{pad_mem}{vis} const {f_ty} {ident} = {val};{off_note}");
                } else {
                    let static_kw = if is_static_fld { "static " } else { "" };
                    let readonly_kw = if is_initonly { "readonly " } else { "" };
                    let _ = writeln!(
                        cs,
                        "{pad_mem}{vis} {static_kw}{readonly_kw}{f_ty} {ident};{off_note}"
                    );
                }
            }
        }

        let mut lifted_here = 0usize;
        if !ty.is_enum {
            for m in type_ms {
                if folded_methods.contains(&m.name) {
                    continue;
                }
                let va_info =
                    m.va.map(|v| format!("Native VA: 0x{v:x}, token 0x{:08x}", m.token));
                cs.push_str(&dev_polish::render_method_doc(
                    DocStyle::CSharpXml,
                    indent + 1,
                    &MethodDocContext {
                        summary: va_info.as_deref(),
                        overrides: None,
                        callers: &[],
                        resource_refs: &[],
                        jni_library: None,
                        jni_va: m.va,
                        jni_symbol: Some(&m.c_symbol_name()),
                        jni_c_file: None,
                        native_crypto: &[],
                        managed_crypto: &[],
                        channel_links: &[],
                    },
                ));
                let is_static = (m.flags & 0x10) != 0;
                let is_method_abstract = (m.flags & 0x400) != 0;
                let plist: Vec<String> = m
                    .param_names
                    .iter()
                    .enumerate()
                    .map(|(pi, pn)| {
                        let pty = m
                            .param_types
                            .get(pi)
                            .map(|s| clean_cs_type_name(s))
                            .unwrap_or_else(|| "object".to_owned());
                        format!("{pty} {}", sanitize_cs_ident(pn))
                    })
                    .collect();
                let meta_ret = m
                    .return_type
                    .as_deref()
                    .map(clean_cs_type_name)
                    .or_else(|| infer_bool_return_from_name(&m.name).then(|| "bool".to_owned()));
                let static_prefix = if is_static && !is_interface {
                    "static "
                } else {
                    ""
                };
                if is_interface || (is_method_abstract && m.va.is_none()) {
                    let ret_ty = meta_ret.unwrap_or_else(|| "void".to_owned());
                    let decl_kw = if is_interface { "" } else { "public abstract " };
                    let _ = writeln!(
                        cs,
                        "{pad_mem}{decl_kw}{ret_ty} {}({});\n",
                        sanitize_cs_ident(&m.name),
                        plist.join(", ")
                    );
                    lifted_here += 1;
                    continue;
                }
                let ret_is_large_sret = ptr_size == 4
                    && meta_ret.as_deref().is_some_and(|mr| {
                        let rs = sanitize_cs_ident(mr.rsplit('.').next().unwrap_or(mr));
                        large_value_types.contains(&rs)
                    });
                let (lifted_lines, returns_value) = if let Some(va) = m.va
                    && let Some(c_body) = decompiled_bodies.get(&va)
                {
                    translate_il2cpp_c_to_csharp_body_v2(
                        c_body,
                        &ty.fields,
                        &va_to_method_meta,
                        &parsed.string_literal_va_map,
                        &m.param_names,
                        &m.param_types,
                        &type_fields_by_simple,
                        &value_type_set,
                        &simple_cls,
                        ty.is_valuetype,
                        is_static,
                        ret_is_large_sret,
                        meta_ret.as_deref(),
                        ptr_size,
                    )
                } else if let Some(va) = m.va
                    && skipped_large_vas.contains(&va)
                {
                    (
                        vec![format!(
                            "// Large native body at 0x{va:x} (skipped by fast budget)"
                        )],
                        false,
                    )
                } else {
                    (
                        vec![format!(
                            "// Metadata-recovered method token 0x{:08x} ({} params)",
                            m.token,
                            m.param_names.len()
                        )],
                        false,
                    )
                };
                let ret_ty = meta_ret.unwrap_or_else(|| {
                    if returns_value {
                        "long".to_owned()
                    } else {
                        "void".to_owned()
                    }
                });
                let _ = writeln!(
                    cs,
                    "{pad_mem}public {static_prefix}{ret_ty} {}({})\n{pad_mem}{{",
                    sanitize_cs_ident(&m.name),
                    plist.join(", ")
                );
                for line in lifted_lines {
                    let _ = writeln!(cs, "{pad_mem}    {line}");
                }
                let _ = writeln!(src_pad(&mut cs), "{pad_mem}}}\n");
                lifted_here += 1;
            }
        }
        let _ = writeln!(cs, "{pad_cls}}}");
        if !ty.namespace.is_empty() {
            cs.push_str("}\n");
        }
        let base_rel_path = if ty.namespace.is_empty() {
            format!("unity/Scripts/{simple_cls}.cs")
        } else {
            format!(
                "unity/Scripts/{}/{simple_cls}.cs",
                ty.namespace.replace('.', "/")
            )
        };
        // Disambiguate Windows case-insensitive NTFS path collisions deterministically
        // (e.g., `Foo.cs` vs `foo.cs`, or duplicate simple names across assemblies/generics).
        let mut rel_path = base_rel_path.clone();
        if !used_rel_paths_lower.insert(rel_path.to_ascii_lowercase()) {
            let asm_slug: String = ty
                .image_name
                .trim_end_matches(".dll")
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let stem = base_rel_path.trim_end_matches(".cs");
            let mut candidate = format!("{stem}__{asm_slug}.cs");
            let mut seq = 2usize;
            while !used_rel_paths_lower.insert(candidate.to_ascii_lowercase()) {
                candidate = format!("{stem}__{seq}.cs");
                seq += 1;
            }
            rel_path = candidate;
        }
        methods_lifted += lifted_here;
        files.push(DecompiledCSharpFile {
            fqn,
            namespace: ty.namespace.clone(),
            class_name: simple_cls,
            assembly_name: ty.image_name.clone(),
            relative_path: rel_path,
            disposition: disp,
            properties_emitted: props_emitted,
            pinvokes_emitted: 0,
            methods_lifted: lifted_here,
            csharp_source: cs,
        });
    }

    if opts.semantic_names
        && files.iter().any(|f| {
            f.class_name.contains("d__")
                && (f.csharp_source.contains("MoveNext") || f.csharp_source.contains("<>1__state"))
        })
    {
        let mut triples: Vec<(String, String, String)> = files
            .iter()
            .map(|f| (f.fqn.clone(), f.class_name.clone(), f.csharp_source.clone()))
            .collect();
        let folded_cnt = crate::state_flow::fold_csharp_state_machine_classes(&mut triples);
        if folded_cnt > 0 {
            let rewritten_by_fqn: std::collections::BTreeMap<String, String> = triples
                .into_iter()
                .map(|(fqn, _, src)| (fqn, src))
                .collect();
            files.retain_mut(|f| {
                if let Some(new_src) = rewritten_by_fqn.get(&f.fqn) {
                    f.csharp_source = new_src.clone();
                    true
                } else {
                    false
                }
            });
        }
    }

    let deobfuscated_items = deobfuscate_confuserex_files(&mut files);
    let syntax_report = if opts.verify_syntax {
        let pairs: Vec<(&str, &str)> = files
            .iter()
            .map(|f| (f.relative_path.as_str(), f.csharp_source.as_str()))
            .collect();
        Some(crate::verify_syntax::verify_csharp_files(&pairs))
    } else {
        None
    };

    Ok(CSharpAstReport {
        status: "ok".into(),
        mode: CSharpMode::UnityIl2Cpp,
        types_found: parsed.types.len(),
        files_emitted: files.len(),
        oss_types_skipped,
        methods_lifted,
        deobfuscated_items,
        files,
        oss_report,
        symbol_suggestions,
        lineage,
        syntax_report,
    })
}

fn infer_bool_return_from_name(name: &str) -> bool {
    matches!(name, "Equals" | "MoveNext")
        || name.starts_with("get_Is")
        || name.starts_with("get_Has")
        || name.starts_with("get_Can")
        || name.starts_with("get_Should")
        || name.starts_with("Is")
            && name
                .as_bytes()
                .get(2)
                .is_some_and(|b| b.is_ascii_uppercase())
        || name.starts_with("Has")
            && name
                .as_bytes()
                .get(3)
                .is_some_and(|b| b.is_ascii_uppercase())
        || name.starts_with("Can")
            && name
                .as_bytes()
                .get(3)
                .is_some_and(|b| b.is_ascii_uppercase())
}

fn is_obfuscated_il2cpp_name(name: &str) -> bool {
    let len = name.len();
    (8..=16).contains(&len)
        && name.bytes().all(|b| b.is_ascii_uppercase())
        && !matches!(name, "INFINITY" | "MAXVALUE" | "MINVALUE" | "NANVALUE")
}

fn infer_il2cpp_obfuscated_role(base: Option<&str>, namespace: &str) -> &'static str {
    if let Some(b) = base {
        if b.contains("MonoBehaviour") {
            return "UnityBehaviour";
        }
        if b.contains("ScriptableObject") {
            return "UnityConfigAsset";
        }
        if b.contains("Controller") {
            return "GameController";
        }
        if b.contains("View") || b.contains("Panel") {
            return "UiView";
        }
        if b.contains("Model") {
            return "DataModel";
        }
    }
    let ns_low = namespace.to_ascii_lowercase();
    if ns_low.contains("controller") {
        "UiController"
    } else if ns_low.contains("model") {
        "DataModel"
    } else if ns_low.contains("battle") || ns_low.contains("game") {
        "GameplayLogic"
    } else {
        "GameComponent"
    }
}

fn src_pad(s: &mut String) -> &mut String {
    s
}

fn extract_backing_property_name(field_name: &str) -> Option<String> {
    if let Some(rest) = field_name.strip_prefix('<')
        && let Some(prop) = rest.strip_suffix(">k__BackingField")
        && !prop.is_empty()
    {
        return Some(prop.to_owned());
    }
    if let Some(rest) = field_name.strip_prefix('_')
        && let Some(prop) = rest.strip_suffix("_k__BackingField")
        && !prop.is_empty()
    {
        return Some(prop.to_owned());
    }
    None
}

fn clean_cs_type_name(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return "object".to_owned();
    }
    match s {
        "System.Void" => "void".to_owned(),
        "System.Boolean" => "bool".to_owned(),
        "System.Int32" => "int".to_owned(),
        "System.UInt32" => "uint".to_owned(),
        "System.Int64" => "long".to_owned(),
        "System.UInt64" => "ulong".to_owned(),
        "System.Int16" => "short".to_owned(),
        "System.UInt16" => "ushort".to_owned(),
        "System.Byte" => "byte".to_owned(),
        "System.SByte" => "sbyte".to_owned(),
        "System.Single" => "float".to_owned(),
        "System.Double" => "double".to_owned(),
        "System.Char" => "char".to_owned(),
        "System.String" => "string".to_owned(),
        "System.Object" => "object".to_owned(),
        other => other.to_owned(),
    }
}

fn is_nested_c_signature_line(line: &str) -> bool {
    let t = line.trim();
    if !t.ends_with('{') || t.starts_with("//") {
        return false;
    }
    let head = t.trim_end_matches('{').trim();
    if matches!(
        head.split_whitespace().next(),
        Some(
            "if" | "else"
                | "for"
                | "while"
                | "switch"
                | "do"
                | "try"
                | "catch"
                | "finally"
                | "using"
                | "lock"
        )
    ) {
        return false;
    }
    let Some(open_p) = head.find('(') else {
        return false;
    };
    let prefix = &head[..open_p];
    head.contains(')')
        && prefix.contains(' ')
        && (prefix.contains('.')
            || prefix.contains("::")
            || prefix.contains("sub_")
            || prefix.contains("arm_r"))
}

fn parse_offset_token(tok: &str) -> Option<u32> {
    let t = tok.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn replace_word_tokens(line: &str, map: &std::collections::HashMap<String, String>) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_str && (b.is_ascii_alphanumeric() || b == b'_') {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &line[start..i];
            if let Some(rep) = map.get(tok) {
                out.push_str(rep);
            } else if let Some(rest) = tok.strip_prefix("arm_r")
                && rest.chars().all(|c| c.is_ascii_digit())
                && !rest.is_empty()
            {
                if rest == "13" {
                    out.push_str("stackFrame");
                } else {
                    out.push_str("v_r");
                    out.push_str(rest);
                }
            } else if let Some(rest) = tok.strip_prefix("unknown_arm_") {
                if rest.starts_with("r13") || rest.starts_with("sp") {
                    out.push_str("stackFrame");
                } else if let Some(rrest) = rest.strip_prefix('r')
                    && let Some((digits, _)) = rrest.split_once('_')
                    && !digits.is_empty()
                    && digits.bytes().all(|b| b.is_ascii_digit())
                {
                    out.push_str("v_r");
                    out.push_str(digits);
                } else {
                    out.push_str("tmp_");
                    out.push_str(&sanitize_cs_ident(rest));
                }
            } else if let Some(rest) = tok.strip_prefix("unknown_nzcv_") {
                out.push_str("cond_");
                out.push_str(&sanitize_cs_ident(rest));
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn clean_arm_pseudo_intrinsics(input: &str) -> String {
    let mut s = input.to_owned();
    // Rewrite `__arm_cond_<cc>(<arg>)` into readable C# flag comparisons.
    const CC_MAP: &[(&str, &str)] = &[
        ("__arm_cond_eq(", "=="),
        ("__arm_cond_ne(", "!="),
        ("__arm_cond_lt(", "<"),
        ("__arm_cond_mi(", "<"),
        ("__arm_cond_cc(", "<"),
        ("__arm_cond_lo(", "<"),
        ("__arm_cond_ge(", ">="),
        ("__arm_cond_pl(", ">="),
        ("__arm_cond_cs(", ">="),
        ("__arm_cond_hs(", ">="),
        ("__arm_cond_gt(", ">"),
        ("__arm_cond_hi(", ">"),
        ("__arm_cond_le(", "<="),
        ("__arm_cond_ls(", "<="),
    ];
    for &(prefix, op) in CC_MAP {
        let mut search = 0usize;
        while let Some(rel) = s[search..].find(prefix) {
            let start = search + rel;
            let arg_start = start + prefix.len();
            let Some(end_rel) = s[arg_start..].find(')') else {
                break;
            };
            let arg = s[arg_start..arg_start + end_rel].trim();
            let repl = format!("({arg} {op} 0)");
            s.replace_range(start..arg_start + end_rel + 1, &repl);
            search = start + repl.len();
        }
    }
    let trimmed = s.trim();
    if trimmed == "__unknown_continuation();" {
        return "return;".to_owned();
    }
    s = s.replace("__unknown_continuation()", "default");
    s = s.replace("(?)", "()");
    s = s.replace("(?, ", "(");
    s = s.replace(", ?)", ")");
    s
}

fn rewrite_this_field_derefs(
    line: &str,
    field_by_off: &std::collections::HashMap<u32, String>,
    this_regs: &[&str],
) -> String {
    let mut s = line.to_owned();
    // Match typed & untyped derefs `*(<cast>*)(<reg> + <off>)` and `*(<reg> + <off>)`.
    for &reg in this_regs {
        for needle in [format!("({reg} + "), format!("({reg}+")] {
            let mut search_from = 0usize;
            while let Some(rel) = s[search_from..].find(&needle) {
                let start_paren = search_from + rel;
                let after = start_paren + needle.len();
                let Some(end_rel) = s[after..].find(')') else {
                    break;
                };
                let off_tok = &s[after..after + end_rel];
                if let Some(off) = parse_offset_token(off_tok)
                    && let Some(fname) = field_by_off.get(&off)
                {
                    let end_paren = after + end_rel + 1;
                    // Expand leftward if preceded by `*(<type>*)` or `*`
                    let mut replace_start = start_paren;
                    let prefix = &s[..start_paren];
                    if let Some(deref_pos) = prefix.rfind('*') {
                        let between = prefix[deref_pos + 1..].trim();
                        if between.is_empty()
                            || (between.starts_with('(') && between.ends_with(')'))
                        {
                            replace_start = deref_pos;
                        } else if prefix.ends_with("*)")
                            && let Some(cast_open) = prefix[..prefix.len() - 2].rfind('(')
                            && let Some(outer_star) = prefix[..cast_open].rfind('*')
                            && prefix[outer_star + 1..cast_open].trim().is_empty()
                        {
                            replace_start = outer_star;
                        }
                    }
                    let repl = format!("this.{fname}");
                    s.replace_range(replace_start..end_paren, &repl);
                    search_from = replace_start + repl.len();
                    continue;
                }
                search_from = after + end_rel + 1;
            }
        }
    }
    s
}

fn rewrite_calls_and_literals_o1(
    line: &str,
    va_to_cs_method: &std::collections::HashMap<u64, String>,
    string_literals: &BTreeMap<u64, String>,
) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_str && (b.is_ascii_alphanumeric() || b == b'_') {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &line[start..i];
            if let Some(hex) = tok.strip_prefix("sub_")
                && let Ok(va) = u64::from_str_radix(hex, 16)
                && bytes.get(i) == Some(&b'(')
                && let Some(cs_name) = va_to_cs_method.get(&va)
            {
                out.push_str(cs_name);
                continue;
            }
            if let Some(hex) = tok.strip_prefix("DAT_")
                && let Ok(va) = u64::from_str_radix(hex, 16)
                && let Some(lit) = string_literals.get(&va)
            {
                let escaped = lit.replace('"', "\\\"");
                out.push('"');
                out.push_str(&escaped);
                out.push('"');
                continue;
            }
            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
                && let Ok(va) = u64::from_str_radix(hex, 16)
                && let Some(lit) = string_literals.get(&va)
            {
                let escaped = lit.replace('"', "\\\"");
                out.push('"');
                out.push_str(&escaped);
                out.push('"');
                continue;
            }
            out.push_str(tok);
        } else {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn split_top_level_args(args_str: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut start = 0usize;
    let bytes = args_str.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
        } else if !in_str {
            match b {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b',' if depth == 0 => {
                    let seg = args_str[start..i].trim();
                    if !seg.is_empty() {
                        out.push(seg.to_owned());
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    let tail = args_str[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_owned());
    }
    out
}

fn find_matching_paren_cs(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_str = !in_str;
        } else if !in_str {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
        }
    }
    None
}

fn rewrite_il2cpp_byte_comment_offsets(
    line: &str,
    field_by_off: &std::collections::HashMap<u32, String>,
    this_regs: &[&str],
) -> String {
    let mut s = line.to_owned();
    for &reg in this_regs {
        // Match `<reg> + 0x12 /* 0x48 bytes */` (and wrapped in `Mem.Read(...)` or `*(T*)(...)`).
        let prefix = format!("{reg} + ");
        let mut cursor = 0usize;
        while let Some(rel) = s[cursor..].find(&prefix) {
            let pos = cursor + rel;
            let prev_ok = pos == 0
                || (!s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && s.as_bytes()[pos - 1] != b'_');
            let after = pos + prefix.len();
            if !prev_ok {
                cursor = after;
                continue;
            }
            if let Some(c_rel) = s[after..].find("/* 0x")
                && c_rel <= 12
                && let Some(b_rel) = s[after + c_rel + 5..].find(" bytes */")
            {
                let hex_str = &s[after + c_rel + 5..after + c_rel + 5 + b_rel];
                if let Ok(byte_off) = u32::from_str_radix(hex_str.trim(), 16) {
                    let end = after + c_rel + 5 + b_rel + " bytes */".len();
                    let fname = field_by_off
                        .get(&byte_off)
                        .cloned()
                        .unwrap_or_else(|| format!("field_0x{byte_off:x}"));
                    let rep = format!("this.{fname}");
                    // Also swallow an enclosing `Mem.Read(...)` or `*(T*)(...)`.
                    if s[..pos].ends_with("Mem.Read(") && s.as_bytes().get(end) == Some(&b')') {
                        let rs = pos - "Mem.Read(".len();
                        s.replace_range(rs..end + 1, &rep);
                        cursor = rs + rep.len();
                        continue;
                    }
                    if s[..pos].ends_with('(') && s.as_bytes().get(end) == Some(&b')') {
                        let before_p = &s[..pos - 1];
                        if before_p.ends_with("*)")
                            && let Some(co) = before_p[..before_p.len() - 2].rfind('(')
                            && let Some(st) = before_p[..co].rfind('*')
                            && before_p[st + 1..co].trim().is_empty()
                        {
                            s.replace_range(st..end + 1, &rep);
                            cursor = st + rep.len();
                            continue;
                        }
                        if before_p.ends_with('*') {
                            let st = before_p.len() - 1;
                            s.replace_range(st..end + 1, &rep);
                            cursor = st + rep.len();
                            continue;
                        }
                    }
                    s.replace_range(pos..end, &rep);
                    cursor = pos + rep.len();
                    continue;
                }
            }
            cursor = after;
        }
        // Rewrite `<reg>->field_<HEX>` and `<reg>.field_<HEX>` / `<reg>.field_0x<HEX>`.
        let arrow = format!("{reg}->field_");
        cursor = 0;
        while let Some(rel) = s[cursor..].find(&arrow) {
            let pos = cursor + rel;
            let prev_ok = pos == 0
                || (!s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && s.as_bytes()[pos - 1] != b'_');
            let hs = pos + arrow.len();
            let hlen = s[hs..]
                .bytes()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if prev_ok
                && hlen > 0
                && let Ok(off) = u32::from_str_radix(&s[hs..hs + hlen], 16)
            {
                let fname = field_by_off
                    .get(&off)
                    .cloned()
                    .unwrap_or_else(|| format!("field_0x{off:x}"));
                let rep = format!("this.{fname}");
                s.replace_range(pos..hs + hlen, &rep);
                cursor = pos + rep.len();
            } else {
                cursor = hs;
            }
        }
        for dot_prefix in [format!("{reg}.field_0x"), format!("{reg}.field_")] {
            cursor = 0;
            while let Some(rel) = s[cursor..].find(&dot_prefix) {
                let pos = cursor + rel;
                let prev_ok = pos == 0
                    || (!s.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        && s.as_bytes()[pos - 1] != b'_');
                let hs = pos + dot_prefix.len();
                let hlen = s[hs..]
                    .bytes()
                    .take_while(|b| b.is_ascii_hexdigit())
                    .count();
                if prev_ok
                    && hlen > 0
                    && let Ok(off) = u32::from_str_radix(&s[hs..hs + hlen], 16)
                {
                    let fname = field_by_off
                        .get(&off)
                        .cloned()
                        .unwrap_or_else(|| format!("field_0x{off:x}"));
                    let rep = format!("this.{fname}");
                    s.replace_range(pos..hs + hlen, &rep);
                    cursor = pos + rep.len();
                } else {
                    cursor = hs;
                }
            }
        }
    }
    s
}

#[derive(Debug, Clone)]
struct Il2CppCalleeMeta {
    declaring_cls: String,
    method_name: String,
    is_static: bool,
    param_count: usize,
    is_generic_inst: bool,
    returns_large_sret_arm32: bool,
}

fn rewrite_il2cpp_calls_idiomatic(
    line: &str,
    va_to_meta: &std::collections::HashMap<u64, Il2CppCalleeMeta>,
    string_literals: &BTreeMap<u64, String>,
    is_static_caller: bool,
    ctor_hit: &mut Option<(String, String)>,
) -> String {
    let mut s = line.to_owned();
    let mut cursor = 0usize;
    while let Some(rel) = s[cursor..].find("sub_") {
        let pos = cursor + rel;
        let prev_ok = pos == 0
            || (!s.as_bytes()[pos - 1].is_ascii_alphanumeric() && s.as_bytes()[pos - 1] != b'_');
        let hs = pos + 4;
        let hlen = s[hs..]
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        if !prev_ok || hlen == 0 || s.as_bytes().get(hs + hlen) != Some(&b'(') {
            cursor = hs;
            continue;
        }
        let Ok(va) = u64::from_str_radix(&s[hs..hs + hlen], 16) else {
            cursor = hs;
            continue;
        };
        let open_idx = hs + hlen;
        let Some(close_idx) = find_matching_paren_cs(&s, open_idx) else {
            cursor = open_idx + 1;
            continue;
        };
        let Some(callee) = va_to_meta.get(&va).or_else(|| va_to_meta.get(&(va & !1))) else {
            cursor = open_idx + 1;
            continue;
        };
        let inner = s[open_idx + 1..close_idx].to_owned();
        let mut args = split_top_level_args(&inner);
        // Strip trailing IL2CPP hidden `MethodInfo*` argument `0`.
        let expected_with_this = callee.param_count
            + usize::from(!callee.is_static)
            + usize::from(callee.returns_large_sret_arm32);
        if args.last().is_some_and(|a| a == "0")
            && (callee.is_generic_inst || args.len() > expected_with_this)
        {
            args.pop();
        }
        // Strip leading ARM32 `sret` hidden output pointer (`stackFrame +- off`) on calls.
        if callee.returns_large_sret_arm32
            && args
                .first()
                .is_some_and(|a| a.starts_with("stackFrame") || a.starts_with("arm_r13"))
        {
            args.remove(0);
        }
        if !is_static_caller {
            for a in &mut args {
                if matches!(a.as_str(), "x0" | "arm_r0" | "rcx") {
                    *a = "this".to_owned();
                }
            }
        }
        let rep = if callee.method_name == "_ctor" && !args.is_empty() {
            let target_var = args[0].clone();
            let ctor_args = args[1..].join(", ");
            let new_expr = format!("new {}({ctor_args})", callee.declaring_cls);
            *ctor_hit = Some((target_var.clone(), new_expr.clone()));
            format!("{target_var} = {new_expr}")
        } else if callee.declaring_cls == "Object"
            && callee.method_name == "op_Equality"
            && args.len() == 2
        {
            let rhs = if args[1] == "0" { "null" } else { &args[1] };
            format!("({} == {rhs})", args[0])
        } else if callee.declaring_cls == "Object"
            && callee.method_name == "op_Inequality"
            && args.len() == 2
        {
            let rhs = if args[1] == "0" { "null" } else { &args[1] };
            format!("({} != {rhs})", args[0])
        } else if !callee.is_static && !args.is_empty() {
            let recv = args[0].clone();
            let rest = &args[1..];
            if let Some(prop) = callee.method_name.strip_prefix("get_")
                && rest.is_empty()
            {
                format!("{recv}.{prop}")
            } else if let Some(prop) = callee.method_name.strip_prefix("set_")
                && rest.len() == 1
            {
                format!("{recv}.{prop} = {}", rest[0])
            } else {
                format!("{recv}.{}({})", callee.method_name, rest.join(", "))
            }
        } else {
            format!(
                "{}.{}({})",
                callee.declaring_cls,
                callee.method_name,
                args.join(", ")
            )
        };
        s.replace_range(pos..=close_idx, &rep);
        cursor = pos + rep.len();
    }
    // Rewrite string literal references (`DAT_...` / `0x...`).
    let empty_va_map: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    rewrite_calls_and_literals_o1(&s, &empty_va_map, string_literals)
}

fn is_unmapped_helper_call(
    expr: &str,
    va_to_meta: &std::collections::HashMap<u64, Il2CppCalleeMeta>,
) -> bool {
    let t = expr.trim().trim_end_matches(';').trim();
    let Some(rest) = t.strip_prefix("sub_") else {
        return false;
    };
    let hlen = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
    if hlen == 0 || rest.as_bytes().get(hlen) != Some(&b'(') {
        return false;
    }
    let Ok(va) = u64::from_str_radix(&rest[..hlen], 16) else {
        return false;
    };
    !va_to_meta.contains_key(&va) && !va_to_meta.contains_key(&(va & !1))
}

/// Post-pass cleanup removing residual `g_<va>` string-literal pointers,
/// `Mem.Read(this + 0xHH)` raw accesses, `Mem.Read(this.<field>)`, and
/// `sub_<va>(` calls present in `va_to_meta` (V3-02).
fn polish_il2cpp_residual_c_idioms(
    line: &str,
    field_by_off: &std::collections::HashMap<u32, String>,
    string_literals: &BTreeMap<u64, String>,
    va_to_meta: &std::collections::HashMap<u64, Il2CppCalleeMeta>,
) -> String {
    let mut s = line.to_owned();
    // 1. Inline residual `g_<hex>` string-literal references.
    let mut cur = 0usize;
    while let Some(rel) = s[cur..].find("g_") {
        let pos = cur + rel;
        let prev_ok = pos == 0
            || (!s.as_bytes()[pos - 1].is_ascii_alphanumeric() && s.as_bytes()[pos - 1] != b'_');
        let hs = pos + 2;
        let hlen = s[hs..]
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        let next_ok = s
            .as_bytes()
            .get(hs + hlen)
            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        if prev_ok
            && hlen >= 4
            && next_ok
            && let Ok(va) = u64::from_str_radix(&s[hs..hs + hlen], 16)
            && let Some(lit) = string_literals
                .get(&va)
                .or_else(|| string_literals.get(&(va & !7)))
        {
            let escaped = lit
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r");
            let rep = format!("\"{escaped}\"");
            s.replace_range(pos..hs + hlen, &rep);
            cur = pos + rep.len();
        } else {
            cur = hs;
        }
    }
    // 2. Rewrite residual `Mem.Read(this + 0xHH)` / `Mem.Read(this + dec)` via `field_by_off`.
    let mut mcur = 0usize;
    while let Some(rel) = s[mcur..].find("Mem.Read(") {
        let pos = mcur + rel;
        let inner_s = pos + "Mem.Read(".len();
        let Some(end_rel) = s[inner_s..].find(')') else {
            break;
        };
        let inner = s[inner_s..inner_s + end_rel].trim().to_owned();
        let rep = if inner.starts_with("this.") || inner.contains("->") {
            Some(inner.replace("->", "."))
        } else if let Some(off_raw) = inner.strip_prefix("this + ") {
            let off_tok = off_raw.split_whitespace().next().unwrap_or("");
            let off_val = if let Some(hx) = off_tok
                .strip_prefix("0x")
                .or_else(|| off_tok.strip_prefix("0X"))
            {
                u32::from_str_radix(hx, 16).ok()
            } else {
                off_tok.parse::<u32>().ok()
            };
            off_val
                .and_then(|o| field_by_off.get(&o))
                .map(|fnm| format!("this.{fnm}"))
        } else {
            None
        };
        if let Some(r) = rep {
            s.replace_range(pos..inner_s + end_rel + 1, &r);
            mcur = pos + r.len();
        } else {
            mcur = inner_s;
        }
    }
    // 3. Rewrite residual `sub_<hex>(` when VA exists in `va_to_meta`.
    let mut scur = 0usize;
    while let Some(rel) = s[scur..].find("sub_") {
        let pos = scur + rel;
        let prev_ok = pos == 0
            || (!s.as_bytes()[pos - 1].is_ascii_alphanumeric() && s.as_bytes()[pos - 1] != b'_');
        let hs = pos + 4;
        let hlen = s[hs..]
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        if prev_ok
            && hlen >= 3
            && s.as_bytes().get(hs + hlen) == Some(&b'(')
            && let Ok(va) = u64::from_str_radix(&s[hs..hs + hlen], 16)
            && let Some(meta) = va_to_meta.get(&va).or_else(|| va_to_meta.get(&(va & !1)))
        {
            let rep = if meta.is_static {
                format!("{}.{}", meta.declaring_cls, meta.method_name)
            } else {
                meta.method_name.clone()
            };
            s.replace_range(pos..hs + hlen, &rep);
            scur = pos + rep.len();
        } else {
            scur = hs;
        }
    }
    s
}

#[allow(clippy::too_many_arguments)]
fn translate_il2cpp_c_to_csharp_body_v2(
    c_body: &str,
    fields: &[il2cpp::Il2CppFieldRecord],
    va_to_meta: &std::collections::HashMap<u64, Il2CppCalleeMeta>,
    string_literals: &BTreeMap<u64, String>,
    param_names: &[String],
    param_types: &[String],
    type_fields_by_simple: &std::collections::HashMap<String, Vec<(u32, String, Option<String>)>>,
    value_type_set: &BTreeSet<String>,
    enclosing_cls_simple: &str,
    is_valuetype_self: bool,
    is_static: bool,
    ret_is_large_sret: bool,
    meta_ret: Option<&str>,
    ptr_size: u64,
) -> (Vec<String>, bool) {
    let mut field_by_off: std::collections::HashMap<u32, String> =
        std::collections::HashMap::with_capacity(fields.len() * 2);
    let mut field_type_by_name: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut vec_struct_fields: std::collections::HashMap<u32, (String, usize)> =
        std::collections::HashMap::new();
    let mut zero_valuetype_subfield: Option<String> = None;
    for (fi, fld) in fields.iter().enumerate() {
        let off = fld
            .byte_offset
            .unwrap_or(((fi as u64 + 2) * ptr_size) as u32);
        let fnm = sanitize_cs_ident(&fld.name);
        field_by_off.insert(off, fnm.clone());
        if let Some(ref rt) = fld.resolved_type {
            let short = sanitize_cs_ident(rt.rsplit('.').next().unwrap_or(rt.as_str()));
            field_type_by_name.insert(fnm.clone(), short.clone());
            let lanes: &[&str] = match short.as_str() {
                "Vector2" => &["x", "y"],
                "Vector3" => &["x", "y", "z"],
                "Vector4" | "Quaternion" => &["x", "y", "z", "w"],
                "Color" => &["r", "g", "b", "a"],
                _ => &[],
            };
            if !lanes.is_empty() {
                vec_struct_fields.insert(off, (fnm.clone(), lanes.len()));
                for (li, lane) in lanes.iter().enumerate() {
                    let sub_off = off + (li as u32) * 4;
                    if li > 0 {
                        field_by_off
                            .entry(sub_off)
                            .or_insert_with(|| format!("{fnm}.{lane}"));
                    }
                }
            } else if value_type_set.contains(&short)
                && let Some(sub_fields) = type_fields_by_simple.get(&short)
            {
                // Flatten nested value-type struct fields (e.g. `Table __p` -> `__p.bb_pos`, `__p.bb`).
                for (sub_off, sub_nm, sub_ty) in sub_fields {
                    let nested = format!("{fnm}.{sub_nm}");
                    if is_valuetype_self && off == 0 && *sub_off == 0 {
                        zero_valuetype_subfield = Some(nested.clone());
                    } else if *sub_off > 0 {
                        field_by_off.entry(off + *sub_off).or_insert(nested.clone());
                    }
                    if let Some(st) = sub_ty {
                        field_type_by_name.insert(nested, st.clone());
                    }
                }
            }
        }
    }

    let mut reg_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let sret_shift = usize::from(ret_is_large_sret && ptr_size == 4);
    let base_idx = sret_shift + usize::from(!is_static);
    let arm32_regs = ["arm_r0", "arm_r1", "arm_r2", "arm_r3"];
    let arm32_vregs = ["v_r0", "v_r1", "v_r2", "v_r3"];
    let arm64_x = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
    let arm64_w = ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"];
    let win64_regs = ["rcx", "rdx", "r8", "r9"];
    for (pi, pn) in param_names.iter().enumerate() {
        let clean_pn = sanitize_cs_ident(pn);
        let ri = pi + base_idx;
        if let Some(&r) = arm32_regs.get(ri) {
            reg_map.insert(r.to_owned(), clean_pn.clone());
        }
        if let Some(&r) = arm32_vregs.get(ri) {
            reg_map.insert(r.to_owned(), clean_pn.clone());
        }
        if let Some(&r) = arm64_x.get(ri) {
            reg_map.insert(r.to_owned(), clean_pn.clone());
        }
        if let Some(&r) = arm64_w.get(ri) {
            reg_map.insert(r.to_owned(), clean_pn.clone());
        }
        if let Some(&r) = win64_regs.get(ri) {
            reg_map.insert(r.to_owned(), clean_pn.clone());
        }
        reg_map.insert(format!("arg{ri}"), clean_pn);
    }

    let this_regs: &[&str] = if is_static {
        &[]
    } else if sret_shift == 1 {
        &["arm_r1", "v_r1", "arg1"]
    } else {
        &["arm_r0", "v_r0", "x0", "w0", "rcx", "rdi", "arg0"]
    };

    // Identify first reference-type parameter (used to recover missing `?.Method()` receivers
    // and callee-save spilled parameter field reads like `v_r6.field_0xc -> _bb._pos`).
    let primary_ref_param: Option<(String, String)> =
        param_names.iter().enumerate().find_map(|(pi, pn)| {
            let pty = param_types.get(pi)?;
            let short = sanitize_cs_ident(pty.rsplit('.').next().unwrap_or(pty.as_str()));
            if value_type_set.contains(&short)
                || matches!(
                    short.as_str(),
                    "int"
                        | "uint"
                        | "long"
                        | "ulong"
                        | "short"
                        | "ushort"
                        | "byte"
                        | "sbyte"
                        | "bool"
                        | "float"
                        | "double"
                        | "char"
                )
            {
                None
            } else {
                Some((sanitize_cs_ident(pn), short))
            }
        });

    let first_struct_field: Option<(String, String)> = fields.first().and_then(|f| {
        let rt = f.resolved_type.as_deref()?;
        let short = sanitize_cs_ident(rt.rsplit('.').next().unwrap_or(rt));
        (f.byte_offset.unwrap_or(0) == 0).then_some((sanitize_cs_ident(&f.name), short))
    });

    // Structured pre-pass: drop `struct s_* { ... };`, `extern`, callee-save spills,
    // IL2CPP runtime-init blocks, null-check trap blocks, and fold SIMD struct-return triples.
    let raw_lines: Vec<&str> = c_body.lines().collect();
    let mut pre_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut i = 0usize;
    let mut skipped_outer_sig = false;
    while i < raw_lines.len() {
        let t = raw_lines[i].trim();
        if t.is_empty() {
            i += 1;
            continue;
        }
        if t.starts_with("struct ") && t.ends_with('{') {
            let mut d = 1i32;
            i += 1;
            while i < raw_lines.len() && d > 0 {
                for ch in raw_lines[i].chars() {
                    if ch == '{' {
                        d += 1;
                    } else if ch == '}' {
                        d -= 1;
                    }
                }
                i += 1;
            }
            continue;
        }
        if !skipped_outer_sig && i < 8 && (t.starts_with("//") || is_nested_c_signature_line(t)) {
            if is_nested_c_signature_line(t) {
                skipped_outer_sig = true;
            }
            i += 1;
            continue;
        }
        if is_nested_c_signature_line(t)
            || t.starts_with("// assumes:")
            || t.starts_with("// name:")
            || t.starts_with("extern ")
            || t.contains("il2cpp_codegen_initialize_runtime_metadata")
            || t.contains("il2cpp_codegen_raise_null_reference_exception")
            || t.contains("__opaque(")
            || t.contains("__no_fallthrough();")
        {
            i += 1;
            continue;
        }
        // Drop pure callee-save spill lines (`local_30 = x30;`, `*(stackFrame - 4) = v_r14;`).
        if let Some((lhs, rhs)) = t.strip_suffix(';').and_then(|s| s.split_once(" = ")) {
            let lh = lhs.trim();
            let rh = rhs.trim();
            let is_callee_save = matches!(
                rh,
                "x19"
                    | "x20"
                    | "x21"
                    | "x22"
                    | "x23"
                    | "x24"
                    | "x25"
                    | "x26"
                    | "x27"
                    | "x28"
                    | "x29"
                    | "x30"
                    | "w19"
                    | "w20"
                    | "w21"
                    | "w22"
                    | "arm_r4"
                    | "arm_r5"
                    | "arm_r6"
                    | "arm_r7"
                    | "arm_r8"
                    | "arm_r9"
                    | "arm_r10"
                    | "arm_r11"
                    | "arm_r14"
                    | "v_r4"
                    | "v_r5"
                    | "v_r6"
                    | "v_r7"
                    | "v_r8"
                    | "v_r9"
                    | "v_r10"
                    | "v_r11"
                    | "v_r14"
                    | "lr"
            );
            let is_stack_lhs =
                lh.starts_with("local_") || lh.contains("stackFrame") || lh.contains("arm_r13");
            let is_stack_zero = (lh.contains("stackFrame") || lh.contains("arm_r13"))
                && (rh == "0" || rh.ends_with(" = 0"));
            if (is_stack_lhs && is_callee_save) || is_stack_zero || lh == rh {
                i += 1;
                continue;
            }
        }
        // Drop uninitialized C local declarations (`long local_30, local_20;`, `uint128_t v6;`, `struct s_* *v121;`).
        if !t.contains('=')
            && !t.contains('(')
            && t.ends_with(';')
            && (t.starts_with("long local_")
                || t.starts_with("uint64_t ")
                || t.starts_with("int64_t ")
                || t.starts_with("uint32_t ")
                || t.starts_with("int32_t ")
                || t.starts_with("uint128_t ")
                || t.starts_with("struct ")
                || t.starts_with("long *")
                || t.starts_with("int *")
                || t.starts_with("byte *")
                || t.starts_with("long v")
                || t.starts_with("int v"))
        {
            i += 1;
            continue;
        }
        // Elide balanced IL2CPP runtime-init `if (!__extract8_1_at0(g_...)) { ... }` blocks.
        if (t.starts_with("if (!__extract8_1_at0(g_") || t.starts_with("if ((g_"))
            && t.ends_with('{')
        {
            let mut j = i + 1;
            let mut d = 1i32;
            let mut only_init = true;
            while j < raw_lines.len() && d > 0 {
                let bt = raw_lines[j].trim();
                for ch in bt.chars() {
                    if ch == '{' {
                        d += 1;
                    } else if ch == '}' {
                        d -= 1;
                    }
                }
                if d > 0
                    && !bt.is_empty()
                    && !bt.contains("g_")
                    && !bt.contains("sub_")
                    && !bt.contains(" = 1;")
                {
                    only_init = false;
                }
                j += 1;
            }
            if only_init && d == 0 {
                i = j;
                continue;
            }
        }
        // Elide balanced IL2CPP null-check trap `if (v == 0) { ... __no_fallthrough(); }` blocks.
        if t.starts_with("if (") && t.contains("== 0)") && t.ends_with('{') {
            let mut j = i + 1;
            let mut d = 1i32;
            let mut has_trap = false;
            while j < raw_lines.len() && d > 0 && j <= i + 6 {
                let bt = raw_lines[j].trim();
                if bt.contains("__no_fallthrough") || bt.contains("raise_null_reference_exception")
                {
                    has_trap = true;
                }
                for ch in bt.chars() {
                    if ch == '{' {
                        d += 1;
                    } else if ch == '}' {
                        d -= 1;
                    }
                }
                j += 1;
            }
            if has_trap && d == 0 {
                i = j;
                continue;
            }
        }
        // Fold ARM64 SIMD `Vector2/3/4/Color/Quaternion` return triples (`__result_v0..vN`).
        if t.contains("sub_")
            && t.ends_with(';')
            && i + 4 < raw_lines.len()
            && raw_lines[i + 1].contains("__result_v0()")
        {
            let mut lanes = 0usize;
            while i + 1 + lanes < raw_lines.len()
                && raw_lines[i + 1 + lanes].contains(&format!("__result_v{lanes}()"))
            {
                lanes += 1;
            }
            if (2..=4).contains(&lanes) && i + 1 + lanes * 2 <= raw_lines.len() {
                let first_store = raw_lines[i + 1 + lanes].trim();
                let mut base_off_opt = None;
                for &reg in this_regs {
                    let arrow = format!("{reg}->field_");
                    if let Some(rest) = first_store.strip_prefix(&arrow)
                        && let Some((hx, _)) = rest.split_once(" = ")
                    {
                        base_off_opt = u32::from_str_radix(hx.trim(), 16).ok();
                        break;
                    }
                }
                if let Some(boff) = base_off_opt
                    && let Some((fld_name, expected_lanes)) = vec_struct_fields.get(&boff)
                    && *expected_lanes == lanes
                {
                    let call_rhs = t
                        .split_once(" = ")
                        .map(|(_, r)| r)
                        .unwrap_or(t)
                        .trim_end_matches(';')
                        .trim();
                    pre_lines.push(format!("this.{fld_name} = {call_rhs};"));
                    i += 1 + lanes * 2;
                    continue;
                }
            }
        }
        pre_lines.push(t.to_owned());
        i += 1;
    }
    // Strip the single trailing outer closing brace of the C function definition if balanced.
    if pre_lines.last().is_some_and(|l| l == "}") {
        let opens: usize = pre_lines
            .iter()
            .map(|l| l.chars().filter(|&c| c == '{').count())
            .sum();
        let closes: usize = pre_lines
            .iter()
            .map(|l| l.chars().filter(|&c| c == '}').count())
            .sum();
        if closes > opens {
            pre_lines.pop();
        }
    }

    let mut out = Vec::new();
    let mut returns_value = false;
    let mut local_types: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut this_aliases: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let mut ref_locals: BTreeSet<String> = BTreeSet::new();
    let mut indent_depth = 0usize;
    let mut last_store: Option<(String, String)> = None;
    let mut folded_struct_return = false;

    let any_indexed_at_object_offset = |var: &str, elem_sz: u32| -> bool {
        let pat = format!("{var}[");
        pre_lines.iter().any(|l| {
            let Some(pos) = l.find(&pat) else {
                return false;
            };
            let after = &l[pos + pat.len()..];
            after
                .split_once(']')
                .and_then(|(idx_s, _)| idx_s.trim().parse::<u32>().ok())
                .is_some_and(|idx| idx.saturating_mul(elem_sz) >= 0x10)
        })
    };
    let elem_size_from_decl = |lhs: &str| -> u32 {
        let low = lhs.to_ascii_lowercase();
        if low.contains("uint8_t")
            || low.contains("int8_t")
            || low.contains("char")
            || low.contains("byte")
        {
            1
        } else if low.contains("uint16_t") || low.contains("int16_t") || low.contains("short") {
            2
        } else if low.contains("int64_t")
            || low.contains("uint64_t")
            || low.contains("double")
            || low.contains("**")
            || low.contains("void *")
            || low.contains("void*")
        {
            8
        } else if low.contains("int") || low.contains("float") {
            4
        } else {
            ptr_size as u32
        }
    };

    for trimmed in &pre_lines {
        if folded_struct_return {
            continue;
        }
        if trimmed == "}" {
            if indent_depth == 0 {
                continue;
            }
            indent_depth -= 1;
            out.push(format!("{}}}", "    ".repeat(indent_depth)));
            continue;
        }
        if trimmed.starts_with("} else") || trimmed.starts_with("} while") {
            if indent_depth == 0 {
                continue;
            }
            indent_depth -= 1;
        }

        // 0. Track `this` pointer aliases (`T *v = (T *)x0;`, `int *v1 = *(int **)x0;`)
        if !is_static
            && let Some((lhs_raw, rhs_raw)) = trimmed.split_once(" = ")
            && let Some(lhs_id) = lhs_raw
                .trim()
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .find(|t| !t.is_empty())
        {
            let rhs_clean = rhs_raw.trim().trim_end_matches(';').trim();
            let rhs_nocast = rhs_clean
                .strip_prefix('(')
                .and_then(|r| r.split_once(')').map(|(_, tail)| tail.trim()))
                .unwrap_or(rhs_clean);
            let is_direct_this = this_regs.contains(&rhs_nocast);
            let is_deref_zero_this = this_regs.iter().any(|r| {
                rhs_clean == format!("*{r}")
                    || (rhs_clean.starts_with("*(")
                        && (rhs_clean.ends_with(&format!("){r}"))
                            || rhs_clean.ends_with(&format!(") {r}"))
                            || rhs_clean.ends_with(&format!(")({r})"))))
            });
            let elem_sz = elem_size_from_decl(lhs_raw);
            if is_direct_this {
                this_aliases.insert(lhs_id.to_owned(), elem_sz);
                continue;
            }
            if is_deref_zero_this {
                if any_indexed_at_object_offset(lhs_id, elem_sz) {
                    this_aliases.insert(lhs_id.to_owned(), elem_sz);
                    continue;
                }
                ref_locals.insert(lhs_id.to_owned());
                if let Some(ref zsf) = zero_valuetype_subfield {
                    out.push(format!(
                        "{}var {lhs_id} = this.{zsf};",
                        "    ".repeat(indent_depth)
                    ));
                } else {
                    out.push(format!(
                        "{}var {lhs_id} = this;",
                        "    ".repeat(indent_depth)
                    ));
                }
                continue;
            }
        }

        let mut s = trimmed
            .replace(" /* arguments inferred */", "")
            .replace("/*float*/ ", "")
            .replace("/*double*/ ", "");

        // 1. Resolve `this.<Field>` from exact `fieldOffsets` + byte-comment offsets + `x0->field_XX`.
        s = rewrite_il2cpp_byte_comment_offsets(&s, &field_by_off, this_regs);
        s = rewrite_this_field_derefs(&s, &field_by_off, this_regs);

        // 1b. Rewrite `v[idx]` and `v == 0` for `this` aliases and direct `this` registers (`x0[idx]`).
        for (alias, elem_sz) in &this_aliases {
            s = rewrite_indexed_this_access(&s, alias, *elem_sz, &field_by_off);
            s = s
                .replace(&format!("({alias} == 0)"), "(this == null)")
                .replace(&format!("({alias} != 0)"), "(this != null)");
        }
        for &r in this_regs {
            s = rewrite_indexed_this_access(&s, r, ptr_size as u32, &field_by_off);
        }

        // 2. Track simple 1-hop ref locals (`v = this._model;` -> `*(v + off)` -> `this._model.Field`)
        if let Some((lhs, rhs)) = s.split_once('=') {
            let lhs_id = lhs
                .trim()
                .rsplit_once(' ')
                .map(|(_, n)| n)
                .unwrap_or(lhs.trim())
                .trim_matches('*');
            let rhs_clean = rhs.trim().trim_end_matches(';');
            if let Some(fld_name) = rhs_clean.strip_prefix("this.")
                && let Some(ty_name) = field_type_by_name.get(fld_name)
                && !lhs_id.is_empty()
            {
                ref_locals.insert(lhs_id.to_owned());
                local_types.insert(lhs_id.to_owned(), format!("this.{fld_name}|{ty_name}"));
            }
        }
        for (loc, meta) in &local_types {
            if let Some((expr_prefix, ty_name)) = meta.split_once('|')
                && let Some(target_flds) = type_fields_by_simple.get(ty_name)
            {
                let mut tf_map = std::collections::HashMap::new();
                for (o, n, _) in target_flds {
                    tf_map.insert(*o, n.clone());
                }
                let replaced = rewrite_this_field_derefs(&s, &tf_map, &[loc.as_str()]);
                if replaced != s {
                    s = replaced.replace("this.", &format!("{expr_prefix}."));
                }
            }
        }

        // Elide IL2CPP GC write barriers immediately following `this.<fld> = <val>;`.
        if let Some((ref lf, ref lv)) = last_store
            && s.starts_with("sub_")
            && let Some(op) = s.find('(')
            && let Some(cp) = find_matching_paren_cs(&s, op)
        {
            let bargs = split_top_level_args(&s[op + 1..cp]);
            if bargs.len() == 2
                && (bargs[0] == *lf || bargs[0] == format!("&{lf}"))
                && bargs[1] == *lv
            {
                last_store = None;
                continue;
            }
        }

        // 3. Idiomatic cross-assembly & generic call rewrite + string literals.
        let mut ctor_hit: Option<(String, String)> = None;
        s = rewrite_il2cpp_calls_idiomatic(
            &s,
            va_to_meta,
            string_literals,
            is_static,
            &mut ctor_hit,
        );
        if let Some((var, new_expr)) = ctor_hit
            && let Some(prev) = out.last_mut()
            && prev.trim_start().starts_with(&format!("var {var} = "))
        {
            *prev = format!("{}var {var} = {new_expr};", "    ".repeat(indent_depth));
            continue;
        }

        // 4. Strip C scalar casts & normalize declarations to C# `var` / `byte`.
        for cast in [
            "(int64_t)",
            "(uint64_t)",
            "(int32_t)",
            "(uint32_t)",
            "(uintptr_t)",
            "(void*)",
            "(void *)",
            "(uint32_t*)",
            "(uint32_t *)",
            "(int32_t*)",
            "(int32_t *)",
        ] {
            s = s.replace(cast, "");
        }
        for c_decl in [
            "uint128_t ",
            "uint64_t ",
            "int64_t ",
            "uint32_t ",
            "int32_t ",
            "uint8_t ",
            "long *",
            "int *",
            "byte *",
            "long ",
        ] {
            if let Some(rest) = s.strip_prefix(c_decl)
                && rest.contains(" = ")
            {
                let rest = rest.trim_start().trim_start_matches('*').trim_start();
                s = format!("var {rest}");
                break;
            }
        }
        s = s
            .replace("uint64_t ", "long ")
            .replace("int64_t ", "long ")
            .replace("uint32_t ", "int ")
            .replace("int32_t ", "int ")
            .replace("uint8_t ", "byte ");

        // 5. Word-boundary ABI register -> parameter name + clean residual `arm_r*`/`unknown_*`.
        s = replace_word_tokens(&s, &reg_map);
        s = clean_arm_pseudo_intrinsics(&s);
        s = rewrite_residual_derefs(&s);

        // 5b. Elide post-word-replace ARM32 stack spills, zero-init chains & unmapped throw/barrier helpers.
        if let Some((lh_r, rh_r)) = s.strip_suffix(';').and_then(|x| x.split_once(" = ")) {
            let lh = lh_r.trim();
            let rh = rh_r.trim();
            let is_arm_save = matches!(
                rh,
                "v_r4"
                    | "v_r5"
                    | "v_r6"
                    | "v_r7"
                    | "v_r8"
                    | "v_r9"
                    | "v_r10"
                    | "v_r11"
                    | "v_r14"
                    | "lr"
            );
            if lh.contains("stackFrame") && (is_arm_save || rh == "0" || rh.ends_with(" = 0")) {
                continue;
            }
        }
        if let Some(after_if) = s.strip_prefix("if (")
            && let Some((_, tail)) = after_if.split_once(") ")
            && is_unmapped_helper_call(tail, va_to_meta)
        {
            continue;
        }
        if is_unmapped_helper_call(&s, va_to_meta) {
            continue;
        }

        // 5c. Recover missing receiver on `?.Method(...)` and callee-save field reads on primary ref param.
        if s.contains("?.")
            && let Some((ref pname, _)) = primary_ref_param
        {
            s = s.replace("?.", &format!("{pname}."));
        }
        if let Some((ref pname, ref pty)) = primary_ref_param
            && let Some(pflds) = type_fields_by_simple.get(pty)
        {
            for vr in [
                "v_r4", "v_r5", "v_r6", "v_r7", "v_r8", "v_r9", "v_r10", "v_r11",
            ] {
                let pat = format!("{vr}.field_0x");
                let mut cur = 0usize;
                while let Some(rel) = s[cur..].find(&pat) {
                    let pos = cur + rel;
                    let hs = pos + pat.len();
                    let hlen = s[hs..]
                        .bytes()
                        .take_while(|b| b.is_ascii_hexdigit())
                        .count();
                    if hlen > 0
                        && let Ok(off) = u32::from_str_radix(&s[hs..hs + hlen], 16)
                        && let Some((_, fnm, _)) = pflds.iter().find(|(fo, _, _)| *fo == off)
                    {
                        let rep = format!("{pname}.{fnm}");
                        s.replace_range(pos..hs + hlen, &rep);
                        cur = pos + rep.len();
                    } else {
                        cur = hs;
                    }
                }
            }
        }

        // 5d. Strip hidden ARM32 `sret` `stackFrame +- off` first argument on rewritten calls.
        if let Some(op) = s.find('(')
            && let Some(cp) = find_matching_paren_cs(&s, op)
            && s[..op].contains('.')
        {
            let args = split_top_level_args(&s[op + 1..cp]);
            if args.first().is_some_and(|a| a.starts_with("stackFrame")) {
                let mut rest = args[1..].to_vec();
                if rest.last().is_some_and(|a| a == "0") && rest.len() == 2 {
                    if let Some(last) = rest.last_mut() {
                        *last = "default".to_owned();
                    }
                }
                let call_fixed = format!("{}({})", &s[..op], rest.join(", "));
                let tail = s[cp + 1..].trim();
                s = if ret_is_large_sret && !call_fixed.starts_with("return ") {
                    format!("return {call_fixed}{tail}")
                } else {
                    format!("{call_fixed}{tail}")
                };
            }
        }

        // 5e. Fold `stackFrame +- off = new <StructFieldType>(args);` cleanly into field store / return.
        if let Some((lh_r, rh_r)) = s.strip_suffix(';').and_then(|x| x.split_once(" = new "))
            && lh_r.trim().contains("stackFrame")
            && let Some((ctor_ty, ctor_rest)) = rh_r.split_once('(')
            && let Some((ref fld0_nm, ref fld0_ty)) = first_struct_field
            && ctor_ty.trim() == fld0_ty.as_str()
        {
            let new_expr = format!("new {}({ctor_rest}", ctor_ty.trim());
            let pad = "    ".repeat(indent_depth);
            if !is_static && meta_ret == Some("void") {
                out.push(format!("{pad}this.{fld0_nm} = {new_expr};"));
                out.push(format!("{pad}return;"));
                folded_struct_return = true;
                continue;
            } else if !is_static && ret_is_large_sret {
                out.push(format!("{pad}this.{fld0_nm} = {new_expr};"));
                out.push(format!("{pad}return this;"));
                returns_value = true;
                folded_struct_return = true;
                continue;
            } else if is_static && ret_is_large_sret {
                if param_names.len() >= 2 {
                    let p1 = sanitize_cs_ident(&param_names[1]);
                    out.push(format!("{pad}{p1}.{fld0_nm} = {new_expr};"));
                    out.push(format!("{pad}return {p1};"));
                } else {
                    out.push(format!(
                        "{pad}return new {enclosing_cls_simple} {{ {fld0_nm} = {new_expr} }};"
                    ));
                }
                returns_value = true;
                folded_struct_return = true;
                continue;
            }
        }
        // Unwrap `Mem.Read(this.<field>)` -> `this.<field>`.
        while let Some(pos) = s.find("Mem.Read(this.") {
            let start = pos + "Mem.Read(".len();
            if let Some(rel_end) = s[start..].find(')') {
                let fld = s[start..start + rel_end].to_owned();
                if fld
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                {
                    s.replace_range(pos..start + rel_end + 1, &fld);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        s = polish_il2cpp_residual_c_idioms(&s, &field_by_off, string_literals, va_to_meta);
        for rl in &ref_locals {
            s = s
                .replace(&format!("({rl} == 0)"), &format!("({rl} == null)"))
                .replace(&format!("({rl} != 0)"), &format!("({rl} != null)"));
        }

        // 6. Clean `bool` / reference / `void` return idioms.
        if let Some(mr) = meta_ret {
            if mr == "bool" {
                s = s
                    .replace("return 0;", "return false;")
                    .replace("return 1;", "return true;");
            } else if mr == "void" && s == "return 0;" {
                s = "return;".to_owned();
            } else if mr == "void" && s.starts_with("return ") && s != "return;" {
                s = format!(
                    "{}; return;",
                    s.trim_start_matches("return ").trim_end_matches(';')
                );
            } else if !matches!(
                mr,
                "int"
                    | "uint"
                    | "long"
                    | "ulong"
                    | "short"
                    | "ushort"
                    | "byte"
                    | "sbyte"
                    | "float"
                    | "double"
                    | "char"
                    | "bool"
                    | "void"
            ) {
                s = s.replace("return 0;", "return null;");
            }
        }
        // 7. Re-check dot-field accesses on `this` after `arm_r0 -> v_r0` normalization.
        if !is_static && s.contains(".field_") {
            s = rewrite_il2cpp_byte_comment_offsets(&s, &field_by_off, this_regs);
        }
        // Collapse dead `v8; return;` emitted by void epilogues (must run after step 6).
        if let Some((prefix, _)) = s.split_once("; return;") {
            let p = prefix.trim();
            if !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                s = "return;".to_owned();
            }
        }
        if s.contains("return ") && !s.contains("return;") {
            returns_value = true;
        }
        if let Some((lhs, rhs)) = s.strip_suffix(';').and_then(|x| x.split_once(" = "))
            && lhs.trim().starts_with("this.")
        {
            last_store = Some((lhs.trim().to_owned(), rhs.trim().to_owned()));
        } else {
            last_store = None;
        }

        let pad = "    ".repeat(indent_depth);
        if s.contains("goto ") {
            out.push(format!("{pad}// {s}"));
        } else {
            out.push(format!("{pad}{s}"));
        }
        if s.ends_with('{') {
            indent_depth = (indent_depth + 1).min(8);
        }
    }
    while indent_depth > 0 {
        indent_depth -= 1;
        out.push(format!("{}}}", "    ".repeat(indent_depth)));
    }
    if out.is_empty() {
        out.push("// Lifted empty body".into());
    }
    (out, returns_value)
}

fn rewrite_indexed_this_access(
    line: &str,
    var: &str,
    elem_sz: u32,
    field_by_off: &std::collections::HashMap<u32, String>,
) -> String {
    let needle = format!("{var}[");
    let mut s = line.to_owned();
    let mut search = 0usize;
    while let Some(rel) = s[search..].find(&needle) {
        let start = search + rel;
        let valid_prev = start == 0 || {
            let p = s.as_bytes()[start - 1];
            !p.is_ascii_alphanumeric() && p != b'_'
        };
        if !valid_prev {
            search = start + needle.len();
            continue;
        }
        let idx_start = start + needle.len();
        let Some(end_rel) = s[idx_start..].find(']') else {
            break;
        };
        let idx_tok = s[idx_start..idx_start + end_rel].trim();
        if let Some(idx_val) = parse_offset_token(idx_tok) {
            let off = idx_val.saturating_mul(elem_sz);
            let repl = if let Some(fnm) = field_by_off.get(&off) {
                format!("this.{fnm}")
            } else if off >= 0x10 {
                format!("this.field_0x{off:x}")
            } else {
                search = idx_start + end_rel + 1;
                continue;
            };
            s.replace_range(start..idx_start + end_rel + 1, &repl);
            search = start + repl.len();
        } else {
            search = idx_start + end_rel + 1;
        }
    }
    s
}

fn rewrite_residual_derefs(line: &str) -> String {
    let mut s = line.to_owned();
    let mut search = 0usize;
    while let Some(rel) = s[search..].find("*(") {
        let start = search + rel;
        // Skip cast `*(` inside `*(type *)(base + 0xNN)` -> find matching `)` of cast, then `(`.
        let mut cursor = start + 2;
        let mut depth = 1usize;
        while cursor < s.len() && depth > 0 {
            match s.as_bytes()[cursor] {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            cursor += 1;
        }
        if s.as_bytes().get(cursor) == Some(&b'(') {
            let expr_start = cursor + 1;
            if let Some(end_rel) = s[expr_start..].find(')') {
                let inner = s[expr_start..expr_start + end_rel].trim();
                let repl = if let Some((base, off_tok)) = inner.split_once(" + ")
                    && let Some(off) = parse_offset_token(off_tok)
                {
                    format!("{}.field_0x{off:x}", base.trim())
                } else {
                    format!("Mem.Read({inner})")
                };
                s.replace_range(start..expr_start + end_rel + 1, &repl);
                search = start + repl.len();
                continue;
            }
        } else {
            let inner = s[start + 2..cursor.saturating_sub(1)].trim();
            if let Some((base, off_tok)) = inner.split_once(" + ")
                && let Some(off) = parse_offset_token(off_tok)
            {
                let repl = format!("{}.field_0x{off:x}", base.trim());
                s.replace_range(start..cursor, &repl);
                search = start + repl.len();
                continue;
            }
        }
        search = start + 2;
    }
    s
}

pub fn decompile_csharp_path(
    input: &Path,
    metadata_override: Option<&Path>,
    store_root: Option<&Path>,
    opts: &CSharpDecompileOptions,
) -> Result<CSharpAstReport, String> {
    if crate::split_apk::is_split_container_path(input) {
        if let Ok(cached) =
            il2cpp::load_cached_il2cpp_container(input, store_root, opts.class_filter.as_deref())
        {
            return decompile_unity_il2cpp_with_parsed(
                cached.parsed,
                cached.so_path.as_deref(),
                store_root,
                opts,
            );
        }
        // Fallback: Xamarin.Android / .NET MAUI `assemblies.blob` (`XABA`/`XALZ`) inside split APK / AAB.
        if let Ok((_fmt, dlls)) = crate::xamarin_blob::load_xamarin_assemblies_from_path(input)
            && let Some((_nm, dll_bytes)) = dlls.iter().max_by_key(|(_, b)| b.len())
        {
            return decompile_dotnet_pe(dll_bytes, opts);
        }
        return Err(
            "failed to recover IL2CPP metadata or Xamarin/MAUI assemblies from split container"
                .to_owned(),
        );
    }
    let ext_low = input
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_zip_head = fs::File::open(input)
        .ok()
        .and_then(|mut f| {
            use std::io::Read;
            let mut h = [0u8; 4];
            f.read_exact(&mut h).ok().map(|_| h == *b"PK\x03\x04")
        })
        .unwrap_or(false);
    // Wave 9.1 + v1.1.0: Single-pass cached extraction + demand-driven `MetadataRegistration`.
    if (ext_low == "apk" || (is_zip_head && ext_low != "dll" && ext_low != "exe"))
        && let Ok(cached) =
            il2cpp::load_cached_il2cpp_container(input, store_root, opts.class_filter.as_deref())
    {
        return decompile_unity_il2cpp_with_parsed(
            cached.parsed,
            cached.so_path.as_deref(),
            store_root,
            opts,
        );
    }
    let bytes = fs::read(input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
    if bytes.starts_with(crate::xamarin_blob::XALZ_MAGIC) {
        let dec = crate::xamarin_blob::decompress_xalz(&bytes)
            .map_err(|e| format!("failed to decompress XALZ assembly: {e}"))?;
        return decompile_dotnet_pe(&dec, opts);
    }
    if bytes.starts_with(crate::xamarin_blob::XABA_MAGIC)
        || (bytes.starts_with(b"\x7fELF")
            && bytes
                .windows(4)
                .any(|w| w == crate::xamarin_blob::XABA_MAGIC))
    {
        let dlls = crate::xamarin_blob::unpack_xaba_bytes(&bytes)
            .map_err(|e| format!("failed to unpack XABA blob: {e}"))?;
        if let Some((_nm, dll_bytes)) = dlls.iter().max_by_key(|(_, b)| b.len()) {
            return decompile_dotnet_pe(dll_bytes, opts);
        }
        return Err("XABA blob contained no readable managed assemblies".to_owned());
    }
    if bytes.starts_with(b"PK\x03\x04")
        && let Ok((_fmt, dlls)) = crate::xamarin_blob::load_xamarin_assemblies_from_path(input)
        && let Some((_nm, dll_bytes)) = dlls.iter().max_by_key(|(_, b)| b.len())
    {
        return decompile_dotnet_pe(dll_bytes, opts);
    }
    if il2cpp::has_metadata_magic(&bytes) {
        return decompile_unity_il2cpp(&bytes, None, store_root, opts);
    }
    // `.NET 6–9 Single-File AppHost Bundle` (`PublishSingleFile=true`).
    if bytes.starts_with(b"MZ")
        && let Ok((_manifest, dlls)) = crate::dotnet_bundle::extract_assemblies(&bytes)
        && let Some((_nm, dll_bytes)) = dlls.iter().max_by_key(|(nm, b)| {
            let low = nm.to_ascii_lowercase();
            let is_framework = low.starts_with("system.")
                || low.starts_with("microsoft.")
                || low.starts_with("netstandard")
                || low.starts_with("mscorlib");
            (!is_framework, b.len())
        })
    {
        return decompile_dotnet_pe(dll_bytes, opts);
    }
    if let Some(meta_p) = metadata_override {
        let meta_bytes =
            fs::read(meta_p).map_err(|e| format!("failed to read {}: {e}", meta_p.display()))?;
        return decompile_unity_il2cpp(&meta_bytes, Some(input), store_root, opts);
    }
    if crate::dotnet_aot::is_dotnet_nativeaot_bytes(&bytes) {
        let name = input
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "NativeAotApp".to_owned());
        return crate::dotnet_aot::decompile_nativeaot_bytes(&bytes, &name, opts.oss_policy)
            .map(|r| r.csharp_report)
            .map_err(|e| e.to_string());
    }
    decompile_dotnet_pe(&bytes, opts)
}

// ---------------------------------------------------------------------------
// ConfuserEx / .NET Constant-Mutation & Reference-Proxy Post-Lift Deobfuscator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstTok {
    Int(i64),
    Op(&'static str),
}

fn tokenize_pure_const_expr(s: &str) -> Option<(Vec<ConstTok>, bool)> {
    let bytes = s.as_bytes();
    let mut toks = Vec::new();
    let mut has_obf_op = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'^' => {
                toks.push(ConstTok::Op("^"));
                has_obf_op = true;
                i += 1;
            }
            b'&' if bytes.get(i + 1) != Some(&b'&') => {
                toks.push(ConstTok::Op("&"));
                has_obf_op = true;
                i += 1;
            }
            b'|' if bytes.get(i + 1) != Some(&b'|') => {
                toks.push(ConstTok::Op("|"));
                has_obf_op = true;
                i += 1;
            }
            b'~' => {
                toks.push(ConstTok::Op("~"));
                has_obf_op = true;
                i += 1;
            }
            b'+' => {
                toks.push(ConstTok::Op("+"));
                has_obf_op = true;
                i += 1;
            }
            b'-' => {
                if matches!(toks.last(), Some(ConstTok::Int(_))) {
                    has_obf_op = true;
                }
                toks.push(ConstTok::Op("-"));
                i += 1;
            }
            b'*' => {
                toks.push(ConstTok::Op("*"));
                has_obf_op = true;
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                toks.push(ConstTok::Op("<<"));
                has_obf_op = true;
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                toks.push(ConstTok::Op(">>"));
                has_obf_op = true;
                i += 2;
            }
            b'0'..=b'9' => {
                let start = i;
                let val = if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                    i += 2;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    u64::from_str_radix(&s[start + 2..i], 16).ok()? as i64
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    s[start..i].parse::<u64>().ok()? as i64
                };
                while matches!(bytes.get(i), Some(b'u' | b'U' | b'l' | b'L')) {
                    i += 1;
                }
                toks.push(ConstTok::Int(val));
            }
            _ => return None,
        }
    }
    if toks.is_empty() {
        return None;
    }
    Some((toks, has_obf_op))
}

struct PureConstParser<'a> {
    toks: &'a [ConstTok],
    pos: usize,
}

impl<'a> PureConstParser<'a> {
    fn peek(&self) -> Option<ConstTok> {
        self.toks.get(self.pos).copied()
    }

    fn parse_or(&mut self) -> Option<i64> {
        let mut lhs = self.parse_xor()?;
        while self.peek() == Some(ConstTok::Op("|")) {
            self.pos += 1;
            lhs |= self.parse_xor()?;
        }
        Some(lhs)
    }

    fn parse_xor(&mut self) -> Option<i64> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(ConstTok::Op("^")) {
            self.pos += 1;
            lhs ^= self.parse_and()?;
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<i64> {
        let mut lhs = self.parse_shift()?;
        while self.peek() == Some(ConstTok::Op("&")) {
            self.pos += 1;
            lhs &= self.parse_shift()?;
        }
        Some(lhs)
    }

    fn parse_shift(&mut self) -> Option<i64> {
        let mut lhs = self.parse_add()?;
        while let Some(ConstTok::Op(op @ ("<<" | ">>"))) = self.peek() {
            self.pos += 1;
            let rhs = self.parse_add()?;
            let sh = (rhs & 63) as u32;
            lhs = if op == "<<" {
                lhs.wrapping_shl(sh)
            } else {
                lhs.wrapping_shr(sh)
            };
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<i64> {
        let mut lhs = self.parse_mul()?;
        while let Some(ConstTok::Op(op @ ("+" | "-"))) = self.peek() {
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = if op == "+" {
                lhs.wrapping_add(rhs)
            } else {
                lhs.wrapping_sub(rhs)
            };
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<i64> {
        let mut lhs = self.parse_unary()?;
        while self.peek() == Some(ConstTok::Op("*")) {
            self.pos += 1;
            lhs = lhs.wrapping_mul(self.parse_unary()?);
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<i64> {
        match self.peek()? {
            ConstTok::Op("~") => {
                self.pos += 1;
                Some(!self.parse_unary()?)
            }
            ConstTok::Op("-") => {
                self.pos += 1;
                Some(self.parse_unary()?.wrapping_neg())
            }
            ConstTok::Op("+") => {
                self.pos += 1;
                self.parse_unary()
            }
            ConstTok::Int(v) => {
                self.pos += 1;
                Some(v)
            }
            _ => None,
        }
    }
}

fn eval_pure_const_inner(inner: &str) -> Option<i64> {
    let (toks, has_op) = tokenize_pure_const_expr(inner)?;
    if !has_op {
        return None;
    }
    let mut p = PureConstParser {
        toks: &toks,
        pos: 0,
    };
    let val = p.parse_or()?;
    (p.pos == toks.len()).then_some(val)
}

fn replace_confuserex_sizeof_in_code(code_part: &str) -> (String, usize) {
    const TABLE: [(&str, &str); 13] = [
        ("sizeof(byte)", "1"),
        ("sizeof(sbyte)", "1"),
        ("sizeof(bool)", "1"),
        ("sizeof(short)", "2"),
        ("sizeof(ushort)", "2"),
        ("sizeof(char)", "2"),
        ("sizeof(int)", "4"),
        ("sizeof(uint)", "4"),
        ("sizeof(float)", "4"),
        ("sizeof(long)", "8"),
        ("sizeof(ulong)", "8"),
        ("sizeof(double)", "8"),
        ("sizeof(decimal)", "16"),
    ];
    let mut cur = code_part.to_owned();
    let mut count = 0usize;
    for (pat, rep) in TABLE {
        let matches = cur.matches(pat).count();
        if matches > 0 {
            cur = cur.replace(pat, rep);
            count += matches;
        }
    }
    (cur, count)
}

fn fold_confuserex_line(line: &str) -> (String, usize) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") {
        return (line.to_owned(), 0);
    }

    // Split line into segments outside string/char literals and trailing `//` comment
    let bytes = line.as_bytes();
    let mut comment_pos = bytes.len();
    let mut in_str = false;
    let mut in_chr = false;
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if in_str {
            if b == b'\\' {
                idx += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else if in_chr {
            if b == b'\\' {
                idx += 2;
                continue;
            }
            if b == b'\'' {
                in_chr = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'\'' {
            in_chr = true;
        } else if b == b'/' && bytes.get(idx + 1) == Some(&b'/') {
            comment_pos = idx;
            break;
        }
        idx += 1;
    }

    let code_head = &line[..comment_pos];
    let comment_tail = &line[comment_pos..];
    if code_head.contains('"') {
        // Avoid mutating lines with string literals so escaped parens inside strings stay verbatim
        return (line.to_owned(), 0);
    }

    let (mut work, mut folds) = replace_confuserex_sizeof_in_code(code_head);

    // Iteratively fold innermost `( ... )` pure constant obfuscated expressions
    for _ in 0..16 {
        let wbytes = work.as_bytes();
        let mut changed = false;
        let mut open_stack: Vec<usize> = Vec::new();
        let mut i = 0usize;
        while i < wbytes.len() {
            if wbytes[i] == b'(' {
                let preceded_by_ident =
                    i > 0 && (wbytes[i - 1].is_ascii_alphanumeric() || wbytes[i - 1] == b'_');
                open_stack.push(if preceded_by_ident { usize::MAX } else { i });
            } else if wbytes[i] == b')'
                && let Some(open_idx) = open_stack.pop()
                && open_idx != usize::MAX
            {
                let inner = &work[open_idx + 1..i];
                if let Some(val) = eval_pure_const_inner(inner) {
                    let formatted = format!("{val}");
                    work = format!("{}{formatted}{}", &work[..open_idx], &work[i + 1..]);
                    folds += 1;
                    changed = true;
                    break;
                }
            }
            i += 1;
        }
        if !changed {
            break;
        }
    }

    // Also fold unparenthesized pure-constant RHS `lhs = 0x1234 ^ 0x1200;` or `return 0xAA ^ 0xFF;`
    let work_trim = work.trim_end();
    if let Some(no_semi) = work_trim.strip_suffix(';') {
        if let Some(ret_pos) = no_semi.find("return ") {
            let prefix = &no_semi[..ret_pos + 7];
            let expr = no_semi[ret_pos + 7..].trim();
            if prefix.trim() == "return"
                && let Some(val) = eval_pure_const_inner(expr)
            {
                work = format!("{prefix}{val};");
                folds += 1;
            }
        } else if let Some(eq_pos) = no_semi.find(" = ") {
            let lhs = &no_semi[..eq_pos + 3];
            let rhs = no_semi[eq_pos + 3..].trim();
            if let Some(val) = eval_pure_const_inner(rhs) {
                work = format!("{lhs}{val};");
                folds += 1;
            }
        }
    }

    (format!("{work}{comment_tail}"), folds)
}

fn parse_static_proxy_method(
    lines: &[String],
    header_idx: usize,
) -> Option<(String, String, usize)> {
    let hdr = lines.get(header_idx)?.trim();
    let is_priv_or_int_static = hdr.starts_with("private static ")
        || hdr.starts_with("internal static ")
        || hdr.starts_with("static ");
    if !is_priv_or_int_static || hdr.ends_with(';') || !hdr.ends_with(')') {
        return None;
    }
    let open_p = hdr.find('(')?;
    let before_p = hdr[..open_p].trim();
    let proxy_name = before_p.split_whitespace().last()?.to_owned();
    if proxy_name.is_empty() || proxy_name == "Main" {
        return None;
    }
    let params_str = hdr[open_p + 1..hdr.len() - 1].trim();
    let param_names: Vec<&str> = if params_str.is_empty() {
        Vec::new()
    } else {
        params_str
            .split(',')
            .filter_map(|p| p.trim().split_whitespace().last())
            .collect()
    };

    if lines.get(header_idx + 1)?.trim() != "{" {
        return None;
    }
    let stmt = lines.get(header_idx + 2)?.trim();
    if lines.get(header_idx + 3)?.trim() != "}" {
        return None;
    }
    let call_expr = stmt
        .strip_prefix("return ")
        .unwrap_or(stmt)
        .strip_suffix(';')?
        .trim();
    let call_open = call_expr.find('(')?;
    if !call_expr.ends_with(')') {
        return None;
    }
    let target_callee = call_expr[..call_open].trim();
    if target_callee.is_empty()
        || target_callee == proxy_name
        || target_callee.contains(' ')
        || target_callee.starts_with("new")
    {
        return None;
    }
    let call_args: Vec<&str> = if call_open + 1 == call_expr.len() - 1 {
        Vec::new()
    } else {
        call_expr[call_open + 1..call_expr.len() - 1]
            .split(',')
            .map(str::trim)
            .collect()
    };
    if call_args != param_names {
        return None;
    }
    Some((proxy_name, target_callee.to_owned(), header_idx + 3))
}

pub fn deobfuscate_confuserex_files(files: &mut [DecompiledCSharpFile]) -> usize {
    let mut total_items = 0usize;

    for file in files.iter_mut() {
        let mut lines: Vec<String> = Vec::new();
        for raw_line in file.csharp_source.lines() {
            let (folded_line, cnt) = fold_confuserex_line(raw_line);
            total_items += cnt;
            lines.push(folded_line);
        }

        // Detect 1-line static ConfuserEx Reference-Proxy forwarding wrappers in this class
        let mut proxies: Vec<(String, String, usize, usize)> = Vec::new();
        let mut idx = 0usize;
        while idx < lines.len() {
            if let Some((proxy_name, target_callee, close_idx)) =
                parse_static_proxy_method(&lines, idx)
            {
                proxies.push((proxy_name, target_callee, idx, close_idx));
                idx = close_idx + 1;
            } else {
                idx += 1;
            }
        }

        if !proxies.is_empty() {
            for (proxy_name, target_callee, hdr_idx, close_idx) in &proxies {
                let needle = format!("{proxy_name}(");
                let replacement = format!("{target_callee}(");
                for (li, line) in lines.iter_mut().enumerate() {
                    if li >= *hdr_idx && li <= *close_idx {
                        continue;
                    }
                    if line.trim_start().starts_with("//") {
                        continue;
                    }
                    if let Some(pos) = line.find(&needle) {
                        let valid_boundary = pos == 0 || {
                            let prev = line.as_bytes()[pos - 1];
                            !prev.is_ascii_alphanumeric() && prev != b'_'
                        };
                        if valid_boundary {
                            *line = line.replace(&needle, &replacement);
                            total_items += 1;
                        }
                    }
                }
                let indent_len = lines[*hdr_idx].len() - lines[*hdr_idx].trim_start().len();
                let pad = " ".repeat(indent_len);
                lines[*hdr_idx] = format!(
                    "{pad}// [CUTS-CONFUSEREX-PROXY] Forwarding wrapper -> {target_callee}\n{}",
                    lines[*hdr_idx]
                );
            }
        }

        let mut rebuilt = lines.join("\n");
        if file.csharp_source.ends_with('\n') {
            rebuilt.push('\n');
        }
        file.csharp_source = rebuilt;
    }

    total_items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cil_type_shortening_and_il2cpp_csharp_emission() {
        assert_eq!(shorten_cs_type("System.Int32"), "int");
        assert_eq!(shorten_cs_type("System.String"), "string");

        // Synthetic minimal global-metadata.dat with 1 type + 1 method
        let mut meta = vec![0u8; 512];
        meta[0..4].copy_from_slice(&0xfa_b1_1b_af_u32.to_le_bytes());
        meta[4..8].copy_from_slice(&29u32.to_le_bytes());
        let strings = b"Assembly-CSharp.dll\0Game\0PlayerController\0TakeDamage\0amount\0";
        let str_off = 256usize;
        meta[str_off..str_off + strings.len()].copy_from_slice(strings);
        meta[0x18..0x1c].copy_from_slice(&(str_off as u32).to_le_bytes());
        meta[0x1c..0x20].copy_from_slice(&(strings.len() as u32).to_le_bytes());

        // TypeDefinition stride 32 at 320
        let td_off = 320usize;
        meta[td_off..td_off + 4].copy_from_slice(&25u32.to_le_bytes()); // PlayerController
        meta[td_off + 4..td_off + 8].copy_from_slice(&20u32.to_le_bytes()); // Game
        meta[td_off + 8..td_off + 12].copy_from_slice(&0u32.to_le_bytes());
        meta[td_off + 12..td_off + 14].copy_from_slice(&1u16.to_le_bytes());
        meta[0xa0..0xa4].copy_from_slice(&(td_off as u32).to_le_bytes());
        meta[0xa4..0xa8].copy_from_slice(&32u32.to_le_bytes());

        // MethodDefinition stride 32 at 360
        let md_off = 360usize;
        meta[md_off..md_off + 4].copy_from_slice(&42u32.to_le_bytes()); // TakeDamage
        meta[md_off + 4..md_off + 8].copy_from_slice(&0u32.to_le_bytes()); // declaringType=0
        meta[md_off + 12..md_off + 16].copy_from_slice(&0u32.to_le_bytes());
        meta[md_off + 16..md_off + 20].copy_from_slice(&0x0600_0001u32.to_le_bytes());
        meta[md_off + 26..md_off + 28].copy_from_slice(&1u16.to_le_bytes());
        meta[0x30..0x34].copy_from_slice(&(md_off as u32).to_le_bytes());
        meta[0x34..0x38].copy_from_slice(&32u32.to_le_bytes());

        // ParamDefinition 12B at 400
        let pd_off = 400usize;
        meta[pd_off..pd_off + 4].copy_from_slice(&53u32.to_le_bytes()); // amount
        meta[0x58..0x5c].copy_from_slice(&(pd_off as u32).to_le_bytes());
        meta[0x5c..0x60].copy_from_slice(&12u32.to_le_bytes());

        let report = decompile_unity_il2cpp(&meta, None, None, &CSharpDecompileOptions::default())
            .expect("unity csharp");
        assert_eq!(report.mode, CSharpMode::UnityIl2Cpp);
        assert_eq!(report.files.len(), 1);
        assert!(report.files[0].csharp_source.contains("namespace Game"));
        assert!(
            report.files[0]
                .csharp_source
                .contains("public class PlayerController")
        );
        assert!(
            report.files[0]
                .csharp_source
                .contains("public void TakeDamage(object amount)")
        );
        assert!(report.files[0].csharp_source.contains("/// <summary>"));
    }

    #[test]
    fn confuserex_constant_xor_sizeof_and_proxy_calls_fold_cleanly() {
        let obf_cs = "\
using System;

namespace Demo
{
    public class GuardedLogic
    {
        private static int Proxy_8f21(int a, int b)
        {
            return Math.Max(a, b);
        }

        public int Compute(int input)
        {
            int key = (0x5A5A ^ 0x5A18) + (sizeof(int) ^ 4);
            int limit = ((1000 ^ 0x3E8) + 255);
            return Proxy_8f21(input + key, limit);
        }
    }
}
";
        let mut files = vec![DecompiledCSharpFile {
            fqn: "Demo.GuardedLogic".into(),
            namespace: "Demo".into(),
            class_name: "GuardedLogic".into(),
            assembly_name: "Demo.dll".into(),
            relative_path: "dotnet/src/Demo/GuardedLogic.cs".into(),
            disposition: ItemDisposition::AppCode,
            properties_emitted: 0,
            pinvokes_emitted: 0,
            methods_lifted: 2,
            csharp_source: obf_cs.into(),
        }];

        let count = deobfuscate_confuserex_files(&mut files);
        assert!(
            count >= 4,
            "expected >= 4 folded/inlined items, got {count}"
        );
        let clean = &files[0].csharp_source;
        assert!(clean.contains("int key = 66;"), "got:\n{clean}");
        assert!(clean.contains("int limit = 255;"), "got:\n{clean}");
        assert!(
            clean.contains("return Math.Max(input + key, limit);"),
            "got:\n{clean}"
        );
        assert!(clean.contains("[CUTS-CONFUSEREX-PROXY] Forwarding wrapper -> Math.Max"));
    }
}

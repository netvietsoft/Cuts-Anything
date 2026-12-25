//! Pure-Rust Protocol & Data Schema Reconstructor (Tier 5):
//! - Protobuf (`FileDescriptorProto` wire decoder + `GeneratedMessageLite`/`IMessage` recovery) -> `schemas/*.proto`
//! - SQLite3 (`sqlite_master`), Room `@Entity`, & SQL DDL extractor -> `schemas/schema.sql`
//! - REST/WebSocket endpoint harvester -> `api/openapi.yaml` (OpenAPI 3.1.0)
//! - Request-Signing pipeline tracer (`Header -> Managed -> JNI/FFI -> Native Crypto`) -> `api/signing-pipeline.json`

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use zip::ZipArchive;

const MAX_PROTO_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_PROTO_FILES: usize = 64;
const MAX_NATIVE_SECTION_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NATIVE_TOTAL_SCAN_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoFieldSpec {
    pub name: String,
    pub number: u32,
    pub label: String,
    pub field_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oneof_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoEnumSpec {
    pub name: String,
    pub values: Vec<(String, i32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoMessageSpec {
    pub name: String,
    #[serde(default)]
    pub fields: Vec<ProtoFieldSpec>,
    #[serde(default)]
    pub nested_messages: Vec<ProtoMessageSpec>,
    #[serde(default)]
    pub nested_enums: Vec<ProtoEnumSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoMethodSpec {
    pub name: String,
    pub input_type: String,
    pub output_type: String,
    pub client_streaming: bool,
    pub server_streaming: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoServiceSpec {
    pub name: String,
    pub methods: Vec<ProtoMethodSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoFileSpec {
    pub file_name: String,
    pub package: String,
    pub syntax: String,
    pub dependencies: Vec<String>,
    pub messages: Vec<ProtoMessageSpec>,
    pub enums: Vec<ProtoEnumSpec>,
    pub services: Vec<ProtoServiceSpec>,
    pub proto_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEndpointSpec {
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    pub owner: String,
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub query_params: Vec<String>,
    pub framework: String,
    #[serde(default)]
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningChainRecord {
    pub header_or_param: String,
    pub managed_caller: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ffi_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_library: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_va: Option<String>,
    #[serde(default)]
    pub crypto_algorithms: Vec<String>,
    #[serde(default)]
    pub canonical_inputs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolSchemaReport {
    pub status: String,
    pub proto_files_emitted: usize,
    pub proto_messages_recovered: usize,
    pub sql_tables_recovered: usize,
    pub api_endpoints_recovered: usize,
    pub signing_chains_recovered: usize,
    pub servers: Vec<String>,
    #[serde(default)]
    pub sdk_telemetry_servers: Vec<String>,
    pub proto_files: Vec<ProtoFileSpec>,
    pub sql_statements: Vec<String>,
    pub endpoints: Vec<ApiEndpointSpec>,
    pub signing_chains: Vec<SigningChainRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openapi_yaml: Option<String>,
    #[serde(default)]
    pub written_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn skip_wire_field(bytes: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            let _ = read_varint(bytes, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= bytes.len()).then_some(())
        }
        2 => {
            let len = usize::try_from(read_varint(bytes, pos)?).ok()?;
            *pos = pos.checked_add(len)?;
            (*pos <= bytes.len()).then_some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= bytes.len()).then_some(())
        }
        _ => None,
    }
}

fn read_len_bytes<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::try_from(read_varint(bytes, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn proto_field_type_name(t: u64, type_name: Option<&str>) -> String {
    if let Some(tn) = type_name
        && !tn.is_empty()
    {
        return tn.trim_start_matches('.').to_owned();
    }
    match t {
        1 => "double".into(),
        2 => "float".into(),
        3 => "int64".into(),
        4 => "uint64".into(),
        5 => "int32".into(),
        6 => "fixed64".into(),
        7 => "fixed32".into(),
        8 => "bool".into(),
        9 => "string".into(),
        12 => "bytes".into(),
        13 => "uint32".into(),
        14 => "enum".into(),
        15 => "sfixed32".into(),
        16 => "sfixed64".into(),
        17 => "sint32".into(),
        18 => "sint64".into(),
        _ => "bytes".into(),
    }
}

fn parse_field_descriptor(slice: &[u8]) -> Option<(ProtoFieldSpec, Option<usize>)> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut number = 0u32;
    let mut label = String::new();
    let mut ftype = 0u64;
    let mut type_name: Option<String> = None;
    let mut oneof_idx: Option<usize> = None;

    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, 2) => name = String::from_utf8(read_len_bytes(slice, &mut pos)?.to_vec()).ok()?,
            (3, 0) => number = read_varint(slice, &mut pos)? as u32,
            (4, 0) => {
                label = match read_varint(slice, &mut pos)? {
                    2 => "required".into(),
                    3 => "repeated".into(),
                    _ => String::new(),
                };
            }
            (5, 0) => ftype = read_varint(slice, &mut pos)?,
            (6, 2) => {
                type_name = String::from_utf8(read_len_bytes(slice, &mut pos)?.to_vec()).ok();
            }
            (9, 0) => {
                oneof_idx = usize::try_from(read_varint(slice, &mut pos)?).ok();
            }
            _ => skip_wire_field(slice, &mut pos, wt)?,
        }
    }
    if name.is_empty() || number == 0 {
        return None;
    }
    Some((
        ProtoFieldSpec {
            name,
            number,
            label,
            field_type: proto_field_type_name(ftype, type_name.as_deref()),
            oneof_name: None,
        },
        oneof_idx,
    ))
}

fn parse_enum_descriptor(slice: &[u8]) -> Option<ProtoEnumSpec> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut values = Vec::new();
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, 2) => name = String::from_utf8(read_len_bytes(slice, &mut pos)?.to_vec()).ok()?,
            (2, 2) => {
                let vslice = read_len_bytes(slice, &mut pos)?;
                let mut vp = 0usize;
                let mut vname = String::new();
                let mut vnum = 0i32;
                while vp < vslice.len() {
                    let vtag = read_varint(vslice, &mut vp)?;
                    match (vtag >> 3, vtag & 7) {
                        (1, 2) => {
                            vname = String::from_utf8(read_len_bytes(vslice, &mut vp)?.to_vec())
                                .ok()?;
                        }
                        (2, 0) => vnum = read_varint(vslice, &mut vp)? as i32,
                        _ => skip_wire_field(vslice, &mut vp, vtag & 7)?,
                    }
                }
                if !vname.is_empty() {
                    values.push((vname, vnum));
                }
            }
            _ => skip_wire_field(slice, &mut pos, wt)?,
        }
    }
    (!name.is_empty()).then_some(ProtoEnumSpec { name, values })
}

fn parse_message_descriptor(slice: &[u8]) -> Option<ProtoMessageSpec> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut raw_fields: Vec<(ProtoFieldSpec, Option<usize>)> = Vec::new();
    let mut nested_messages = Vec::new();
    let mut nested_enums = Vec::new();
    let mut oneof_names = Vec::new();

    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, 2) => name = String::from_utf8(read_len_bytes(slice, &mut pos)?.to_vec()).ok()?,
            (2, 2) => {
                let fslice = read_len_bytes(slice, &mut pos)?;
                raw_fields.push(parse_field_descriptor(fslice)?);
            }
            (3, 2) => {
                let nslice = read_len_bytes(slice, &mut pos)?;
                if let Some(nm) = parse_message_descriptor(nslice) {
                    nested_messages.push(nm);
                }
            }
            (4, 2) => {
                let eslice = read_len_bytes(slice, &mut pos)?;
                if let Some(ne) = parse_enum_descriptor(eslice) {
                    nested_enums.push(ne);
                }
            }
            (8, 2) => {
                let oslice = read_len_bytes(slice, &mut pos)?;
                let mut op = 0usize;
                let mut oname = String::new();
                while op < oslice.len() {
                    let otag = read_varint(oslice, &mut op)?;
                    match (otag >> 3, otag & 7) {
                        (1, 2) => {
                            oname = String::from_utf8(read_len_bytes(oslice, &mut op)?.to_vec())
                                .ok()?;
                        }
                        _ => skip_wire_field(oslice, &mut op, otag & 7)?,
                    }
                }
                oneof_names.push(oname);
            }
            _ => skip_wire_field(slice, &mut pos, wt)?,
        }
    }
    if name.is_empty() {
        return None;
    }
    let fields = raw_fields
        .into_iter()
        .map(|(mut f, oi)| {
            if let Some(i) = oi {
                f.oneof_name = oneof_names.get(i).cloned();
            }
            f
        })
        .collect();
    Some(ProtoMessageSpec {
        name,
        fields,
        nested_messages,
        nested_enums,
    })
}

fn parse_service_descriptor(slice: &[u8]) -> Option<ProtoServiceSpec> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut methods = Vec::new();
    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, 2) => name = String::from_utf8(read_len_bytes(slice, &mut pos)?.to_vec()).ok()?,
            (2, 2) => {
                let mslice = read_len_bytes(slice, &mut pos)?;
                let mut mp = 0usize;
                let mut mname = String::new();
                let mut inp = String::new();
                let mut outp = String::new();
                let mut cs = false;
                let mut ss = false;
                while mp < mslice.len() {
                    let mtag = read_varint(mslice, &mut mp)?;
                    match (mtag >> 3, mtag & 7) {
                        (1, 2) => {
                            mname = String::from_utf8(read_len_bytes(mslice, &mut mp)?.to_vec())
                                .ok()?;
                        }
                        (2, 2) => {
                            inp = String::from_utf8(read_len_bytes(mslice, &mut mp)?.to_vec())
                                .ok()?
                                .trim_start_matches('.')
                                .to_owned();
                        }
                        (3, 2) => {
                            outp = String::from_utf8(read_len_bytes(mslice, &mut mp)?.to_vec())
                                .ok()?
                                .trim_start_matches('.')
                                .to_owned();
                        }
                        (5, 0) => cs = read_varint(mslice, &mut mp)? != 0,
                        (6, 0) => ss = read_varint(mslice, &mut mp)? != 0,
                        _ => skip_wire_field(mslice, &mut mp, mtag & 7)?,
                    }
                }
                if !mname.is_empty() {
                    methods.push(ProtoMethodSpec {
                        name: mname,
                        input_type: inp,
                        output_type: outp,
                        client_streaming: cs,
                        server_streaming: ss,
                    });
                }
            }
            _ => skip_wire_field(slice, &mut pos, wt)?,
        }
    }
    (!name.is_empty()).then_some(ProtoServiceSpec { name, methods })
}

fn render_proto_message(m: &ProtoMessageSpec, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    let _ = writeln!(out, "{pad}message {} {{", m.name);
    for ne in &m.nested_enums {
        let _ = writeln!(out, "{pad}  enum {} {{", ne.name);
        for (vn, vv) in &ne.values {
            let _ = writeln!(out, "{pad}    {vn} = {vv};");
        }
        let _ = writeln!(out, "{pad}  }}");
    }
    for nm in &m.nested_messages {
        render_proto_message(nm, indent + 1, out);
    }
    for f in &m.fields {
        let lbl = if f.label.is_empty() {
            String::new()
        } else {
            format!("{} ", f.label)
        };
        let _ = writeln!(
            out,
            "{pad}  {lbl}{} {} = {};",
            f.field_type, f.name, f.number
        );
    }
    let _ = writeln!(out, "{pad}}}\n");
}

fn render_proto_file_text(pf: &ProtoFileSpec) -> String {
    let mut out = String::new();
    let syn = if pf.syntax.is_empty() {
        "proto3"
    } else {
        pf.syntax.as_str()
    };
    let _ = writeln!(
        out,
        "// Reconstructed from embedded FileDescriptorProto: {}",
        pf.file_name
    );
    let _ = writeln!(out, "syntax = \"{syn}\";\n");
    if !pf.package.is_empty() {
        let _ = writeln!(out, "package {};\n", pf.package);
    }
    for dep in &pf.dependencies {
        let _ = writeln!(out, "import \"{dep}\";");
    }
    if !pf.dependencies.is_empty() {
        out.push('\n');
    }
    for e in &pf.enums {
        let _ = writeln!(out, "enum {} {{", e.name);
        for (vn, vv) in &e.values {
            let _ = writeln!(out, "  {vn} = {vv};");
        }
        out.push_str("}\n\n");
    }
    for m in &pf.messages {
        render_proto_message(m, 0, &mut out);
    }
    for s in &pf.services {
        let _ = writeln!(out, "service {} {{", s.name);
        for m in &s.methods {
            let cs = if m.client_streaming { "stream " } else { "" };
            let ss = if m.server_streaming { "stream " } else { "" };
            let _ = writeln!(
                out,
                "  rpc {}({cs}{}) returns ({ss}{});",
                m.name, m.input_type, m.output_type
            );
        }
        out.push_str("}\n\n");
    }
    out
}

/// Decodes a `FileDescriptorProto` starting at wire bytes `slice`.
pub fn parse_file_descriptor_proto(slice: &[u8]) -> Option<ProtoFileSpec> {
    let mut pos = 0usize;
    let mut file_name = String::new();
    let mut package = String::new();
    let mut syntax = String::new();
    let mut dependencies = Vec::new();
    let mut messages = Vec::new();
    let mut enums = Vec::new();
    let mut services = Vec::new();

    while pos < slice.len() {
        let Some(tag) = read_varint(slice, &mut pos) else {
            break;
        };
        let fnum = tag >> 3;
        let wt = tag & 7;
        if fnum == 0 || fnum > 20 {
            break;
        }
        match (fnum, wt) {
            (1, 2) => {
                let Ok(s) = read_len_bytes(slice, &mut pos)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(str::to_owned)
                    .ok_or(())
                else {
                    break;
                };
                if file_name.is_empty() {
                    file_name = s;
                } else {
                    break;
                }
            }
            (2, 2) => {
                if let Some(s) =
                    read_len_bytes(slice, &mut pos).and_then(|b| std::str::from_utf8(b).ok())
                {
                    package = s.to_owned();
                } else {
                    break;
                }
            }
            (3, 2) => {
                if let Some(s) =
                    read_len_bytes(slice, &mut pos).and_then(|b| std::str::from_utf8(b).ok())
                {
                    dependencies.push(s.to_owned());
                } else {
                    break;
                }
            }
            (4, 2) => {
                let Some(mslice) = read_len_bytes(slice, &mut pos) else {
                    break;
                };
                if let Some(msg) = parse_message_descriptor(mslice) {
                    messages.push(msg);
                }
            }
            (5, 2) => {
                let Some(eslice) = read_len_bytes(slice, &mut pos) else {
                    break;
                };
                if let Some(en) = parse_enum_descriptor(eslice) {
                    enums.push(en);
                }
            }
            (6, 2) => {
                let Some(sslice) = read_len_bytes(slice, &mut pos) else {
                    break;
                };
                if let Some(svc) = parse_service_descriptor(sslice) {
                    services.push(svc);
                }
            }
            (12, 2) => {
                if let Some(s) =
                    read_len_bytes(slice, &mut pos).and_then(|b| std::str::from_utf8(b).ok())
                {
                    syntax = s.to_owned();
                } else {
                    break;
                }
            }
            _ => {
                if skip_wire_field(slice, &mut pos, wt).is_none() {
                    break;
                }
            }
        }
    }

    if !file_name.ends_with(".proto")
        || (messages.is_empty() && enums.is_empty() && services.is_empty())
    {
        return None;
    }

    let mut spec = ProtoFileSpec {
        file_name,
        package,
        syntax,
        dependencies,
        messages,
        enums,
        services,
        proto_source: String::new(),
    };
    spec.proto_source = render_proto_file_text(&spec);
    Some(spec)
}

fn scan_bytes_for_protobuf_descriptors(bytes: &[u8]) -> Vec<ProtoFileSpec> {
    let mut found = Vec::new();
    let mut seen_names = BTreeSet::new();
    let limit = bytes.len().min(MAX_PROTO_SCAN_BYTES);
    let mut i = 0usize;
    while i + 10 < limit && found.len() < MAX_PROTO_FILES {
        if bytes[i] == 0x0a {
            let slen = usize::from(bytes[i + 1]);
            if (7..=120).contains(&slen) && i + 2 + slen <= limit {
                let tail = &bytes[i + 2..i + 2 + slen];
                if tail.ends_with(b".proto")
                    && tail.iter().all(|&b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.')
                    })
                {
                    let slice = &bytes[i..(i + 16_384).min(limit)];
                    if let Some(pf) = parse_file_descriptor_proto(slice)
                        && seen_names.insert(pf.file_name.clone())
                    {
                        found.push(pf);
                        i += 2 + slen;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    found
}

fn synthesize_proto_from_lite_sources(source_texts: &[(String, String)]) -> Vec<ProtoFileSpec> {
    let mut msgs = Vec::new();
    for (cls, src) in source_texts {
        if !(src.contains("GeneratedMessageLite")
            || src.contains("IMessage<")
            || src.contains("pb::IBufferMessage"))
        {
            continue;
        }
        let short = cls.rsplit('.').next().unwrap_or(cls);
        let mut fields = Vec::new();
        let mut fnum = 1u32;
        for line in src.lines() {
            let t = line.trim();
            if (t.starts_with("public ") || t.starts_with("private "))
                && t.ends_with(';')
                && !t.contains('(')
            {
                let clean = t.trim_end_matches(';');
                let parts: Vec<&str> = clean.split_whitespace().collect();
                if parts.len() >= 3 {
                    let ftype = parts[parts.len() - 2];
                    let fname = parts[parts.len() - 1].trim_end_matches('_');
                    if !fname.is_empty()
                        && !fname.ends_with("_FIELD_NUMBER")
                        && !fname.contains("DEFAULT_INSTANCE")
                    {
                        fields.push(ProtoFieldSpec {
                            name: fname.to_owned(),
                            number: fnum,
                            label: String::new(),
                            field_type: match ftype {
                                "int" | "Int" => "int32".into(),
                                "long" | "Long" => "int64".into(),
                                "boolean" | "bool" => "bool".into(),
                                "float" => "float".into(),
                                "double" => "double".into(),
                                "String" | "string" => "string".into(),
                                "ByteString" => "bytes".into(),
                                other => other.to_owned(),
                            },
                            oneof_name: None,
                        });
                        fnum += 1;
                    }
                }
            }
        }
        if !fields.is_empty() {
            msgs.push(ProtoMessageSpec {
                name: short.to_owned(),
                fields,
                nested_messages: Vec::new(),
                nested_enums: Vec::new(),
            });
        }
    }
    if msgs.is_empty() {
        return Vec::new();
    }
    let mut pf = ProtoFileSpec {
        file_name: "recovered_lite_messages.proto".into(),
        package: "recovered.proto".into(),
        syntax: "proto3".into(),
        dependencies: Vec::new(),
        messages: msgs,
        enums: Vec::new(),
        services: Vec::new(),
        proto_source: String::new(),
    };
    pf.proto_source = render_proto_file_text(&pf);
    vec![pf]
}

fn extract_sql_statements_from_text(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    for pat in [
        "CREATE TABLE ",
        "CREATE UNIQUE INDEX ",
        "CREATE INDEX ",
        "CREATE VIEW ",
        "CREATE TABLE IF NOT EXISTS ",
    ] {
        let mut cur = 0usize;
        while let Some(rel) = text[cur..].find(pat) {
            let start = cur + rel;
            let mut pos = start;
            let mut depth = 0i32;
            let mut saw_paren = false;
            while pos < bytes.len() && pos - start < 2048 {
                let ch = bytes[pos];
                if ch == b'(' {
                    depth += 1;
                    saw_paren = true;
                } else if ch == b')' {
                    depth -= 1;
                    if saw_paren && depth == 0 {
                        pos += 1;
                        break;
                    }
                } else if (ch == b';' || ch == b'"' || ch == 0) && !saw_paren {
                    break;
                }
                pos += 1;
            }
            let stmt = text[start..pos].trim().trim_end_matches('"').trim();
            if stmt.len() > pat.len() + 4 && stmt.contains('(') {
                let normalized = if stmt.ends_with(';') {
                    stmt.to_owned()
                } else {
                    format!("{stmt};")
                };
                out.insert(normalized);
            }
            cur = start + pat.len();
        }
    }
}

fn extract_ascii_runs_min_len(bytes: &[u8], min_len: usize) -> Vec<String> {
    let mut runs = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        let printable = (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\t';
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len
                && let Ok(txt) = std::str::from_utf8(&bytes[s..i])
            {
                runs.push(txt.to_owned());
            }
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= min_len
        && let Ok(txt) = std::str::from_utf8(&bytes[s..])
    {
        runs.push(txt.to_owned());
    }
    runs
}

fn read_dex_uleb128(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let mut val = 0usize;
    for i in 0..5 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        val |= usize::from(b & 0x7f) << (i * 7);
        if (b & 0x80) == 0 {
            return Some(val);
        }
    }
    Some(val)
}

pub fn extract_exact_binary_strings(blob: &[u8], min_len: usize) -> Vec<String> {
    use object::{Object as _, ObjectSection as _, SectionKind};

    // 1. Exact DEX string_ids pool extraction (ULEB128 + NUL-delimited MUTF-8) so adjacent strings never glue together.
    if crate::dex::recognizes(blob) && blob.len() >= 0x44 {
        let str_count = u32::from_le_bytes(blob[0x38..0x3c].try_into().unwrap_or([0; 4])) as usize;
        let str_off = u32::from_le_bytes(blob[0x3c..0x40].try_into().unwrap_or([0; 4])) as usize;
        if str_count > 0 && str_off.saturating_add(str_count.saturating_mul(4)) <= blob.len() {
            let mut out = Vec::new();
            for idx in 0..str_count.min(250_000) {
                let entry_off = str_off + idx * 4;
                let data_off =
                    u32::from_le_bytes(blob[entry_off..entry_off + 4].try_into().unwrap_or([0; 4]))
                        as usize;
                if data_off >= blob.len() {
                    continue;
                }
                let mut cur = data_off;
                if read_dex_uleb128(blob, &mut cur).is_none() {
                    continue;
                }
                let max_end = cur.saturating_add(4096).min(blob.len());
                let nul_rel = blob[cur..max_end]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(max_end - cur);
                let slice = &blob[cur..cur + nul_rel];
                if slice.len() >= min_len
                    && let Ok(txt) = std::str::from_utf8(slice)
                {
                    out.push(txt.to_owned());
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    // 2. Binary property list (Apple bplist00)
    if crate::apple_bundle::is_bplist(blob)
        && let Ok(pv) = crate::apple_bundle::decode_bplist(blob)
    {
        let mut raw = Vec::new();
        pv.collect_strings(&mut raw, 120_000);
        let out: Vec<String> = raw.into_iter().filter(|s| s.len() >= min_len).collect();
        if !out.is_empty() {
            return out;
        }
    }

    // 3. ELF/PE/Mach-O (including Fat Mach-O ARM64 slice) NUL-bounded data sections
    let sliced = if crate::apple_bundle::is_fat_macho(blob) {
        Some(crate::apple_bundle::extract_preferred_macho_slice(blob))
    } else {
        None
    };
    let target = sliced.as_deref().unwrap_or(blob);
    if let Ok(obj) = object::File::parse(target) {
        let mut out = Vec::new();
        for sec in obj.sections() {
            if sec.kind() == SectionKind::Text {
                continue;
            }
            let Ok(data) = sec.data() else {
                continue;
            };
            for run in extract_ascii_runs_min_len(data, min_len) {
                out.push(run);
                if out.len() >= 200_000 {
                    return out;
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    // 4. Fallback ASCII sweep for SQLite/metadata/raw blobs
    extract_ascii_runs_min_len(blob, min_len)
}

pub fn classify_url_or_endpoint_tier(url_or_host: &str, owner: &str) -> &'static str {
    let u = url_or_host.to_ascii_lowercase();
    let o = owner.to_ascii_lowercase();
    const SDK_DOMAINS: &[&str] = &[
        "googleads",
        "doubleclick",
        "admob",
        "googlesyndication",
        "googleadservices",
        "app-measurement",
        "firebase",
        "crashlytics",
        "applovin",
        "unityads",
        "ironsource",
        "vungle",
        "facebook.com/tr",
        "graph.facebook.com",
        "adjust.com",
        "appsflyer",
        "onesignal",
        "sentry.io",
        "bugly",
        "umeng",
        "bytedance",
        "pangolin",
        "pglstatp",
        "mbridge",
        "inmobi",
        "chartboost",
        "fyber",
        "mopub",
        "amplitude.com",
        "mixpanel.com",
        "branch.io",
        "revenuecat.com",
        "adapty.io",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "crashlytics.com",
        "app-measurement.com",
        "agora.io",
        "zego.im",
        "vungle.com",
        "liftoff.io",
        "bigo.sg",
        "pangle.io",
        "ironsrc.com",
        "supersonicads.com",
        "unityads.unity3d.com",
    ];
    const SDK_OWNER_PREFIXES: &[&str] = &[
        "com.google.android.gms",
        "com.google.firebase",
        "com.applovin",
        "com.unity3d.ads",
        "com.ironsource",
        "com.facebook",
        "com.adjust",
        "com.appsflyer",
        "com.bytedance",
        "io.sentry",
        "com.revenuecat",
        "com.vungle",
        "io.agora",
        "im.zego",
        "com.mbridge",
        "com.unity3d.services",
    ];
    if SDK_DOMAINS.iter().any(|d| u.contains(d)) || SDK_OWNER_PREFIXES.iter().any(|p| o.contains(p))
    {
        "third_party_sdk_telemetry"
    } else {
        "primary_app_api"
    }
}

fn should_skip_url(u: &str) -> bool {
    let lower = u.to_ascii_lowercase();
    if u.contains("%s")
        || u.contains("%d")
        || u.contains("%@")
        || u.contains("%1$")
        || u.contains("%2$")
        || u.contains("\\n")
        || u.contains("...")
    {
        return true;
    }
    if lower.contains("schemas.android.com")
        || lower.contains("w3.org")
        || lower.contains("xmlpull.org")
        || lower.contains("apache.org")
        || lower.contains("unity3d.com")
        || lower.contains("example.org/xml")
        || lower.contains("developer.android.com")
        || lower.contains("developer.apple.com")
        || lower.contains("googlesource.com")
        || lower.contains("mozilla.org")
        || lower.contains("openssl.org")
        || lower.contains("reactjs.org")
        || lower.contains("react.dev")
        || lower.contains("radix-ui.com")
        || lower.contains("npmjs.com")
        || lower.contains("github.com")
        || lower.contains("electronjs.org")
        || lower.contains("typescriptlang.org")
        || lower.contains("tailwindcss.com")
        || lower.contains("vitejs.dev")
        || lower.contains("/commit/")
        || lower.contains("/commits/")
        || lower.contains("/pull/")
        || lower.contains("/pulls/")
        || lower.contains("/issues/")
        || lower.contains("/blob/")
        || lower.contains("/tree/")
        || lower.contains("/wiki/")
        || lower.contains("/releases/tag/")
        || lower.contains("raw.githubusercontent.com")
        || lower.contains("issuetracker.google.com")
        || lower.contains("mvnrepository.com")
        || lower.contains("repo1.maven.org")
        || lower.contains("jitpack.io")
        || lower.contains("stackoverflow.com")
        || lower.contains("shields.io")
        || lower.contains("schemas.xmlsoap.org")
        || lower.contains("ns.adobe.com")
        || lower.contains("purl.org")
        || lower.contains("creativecommons.org")
        || lower.contains("spdx.org")
        || lower.contains("exoplayer")
        || lower.contains("androidx/media")
        || lower.contains("googleapis.com/auth/")
    {
        return true;
    }
    // Allow relative API paths (`/api/...`, `/v1/...`) and ES6 template-base paths (`{API}/v1/...`).
    if (u.starts_with('/') || u.starts_with('{'))
        && u.len() >= 4
        && u.len() <= 240
        && !u.contains(' ')
        && !u.contains('`')
        && !u.contains(';')
        && u.contains('/')
    {
        return false;
    }
    let after_scheme = u.split_once("://").map(|(_, rest)| rest).unwrap_or(u);
    let host_port = after_scheme
        .split(&['/', '?', '#'][..])
        .next()
        .unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    let valid_host = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && (host.contains('.') || host == "localhost");
    !valid_host || (!lower.contains("localhost") && u.len() < 10)
}

/// Normalize ES6 template-literal URL paths (e.g. `` `/api/items/${this.table}`;let `` -> `/api/items/{table}`).
pub fn sanitize_es6_template_url(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches('`')
        .split('`')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut rest = trimmed;
    while let Some(pos) = rest.find("${") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        if let Some(close) = after.find('}') {
            let expr = after[..close].trim();
            let param = expr
                .rsplit('.')
                .next()
                .unwrap_or("param")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>();
            out.push('{');
            out.push_str(if param.is_empty() { "param" } else { &param });
            out.push('}');
            rest = &after[close + 1..];
        } else {
            break;
        }
    }
    out.push_str(rest);
    out.trim_end_matches(|ch: char| matches!(ch, ',' | '.' | ';' | ':' | ')' | '"' | '\''))
        .to_owned()
}

fn collect_urls_from_text(
    text: &str,
    owner: &str,
    headers: &[String],
    framework: &str,
    servers_set: &mut BTreeSet<String>,
    endpoints: &mut Vec<ApiEndpointSpec>,
    seen_eps: &mut BTreeSet<(String, String)>,
) {
    for scheme in ["https://", "http://", "wss://"] {
        let mut c = 0usize;
        while let Some(rel) = text[c..].find(scheme) {
            let s = c + rel;
            let end = text[s..]
                .find(|ch: char| {
                    ch.is_ascii_whitespace()
                        || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | '\\' | '\0' | ';')
                })
                .map(|r| s + r)
                .unwrap_or(text.len());
            let mut raw_url =
                text[s..end].trim_end_matches(|ch: char| matches!(ch, ',' | '.' | ';' | ':'));
            // Trim glued second URL scheme (common in Rust `.rdata` adjacent string literals).
            for next_scheme in ["https://", "http://", "wss://"] {
                if let Some(pos) = raw_url[scheme.len()..].find(next_scheme) {
                    raw_url = &raw_url[..scheme.len() + pos];
                }
            }
            for trailing in ["https:", "http:", "wss:", "https", "http", "wss"] {
                if raw_url.len() > scheme.len() + trailing.len() && raw_url.ends_with(trailing) {
                    raw_url = raw_url[..raw_url.len() - trailing.len()]
                        .trim_end_matches(|ch: char| matches!(ch, ',' | '.' | ';' | ':'));
                }
            }
            let cleaned_url = sanitize_es6_template_url(raw_url);
            let full_url = cleaned_url.as_str();
            if !should_skip_url(full_url) {
                let root_end = full_url[scheme.len()..]
                    .find('/')
                    .map(|r| scheme.len() + r)
                    .unwrap_or(full_url.len());
                let base = &full_url[..root_end];
                if base.len() > scheme.len() + 2 {
                    servers_set.insert(base.to_owned());
                }
                let path_part = &full_url[root_end..];
                let clean_path = path_part.split('?').next().unwrap_or(path_part);
                if clean_path.len() > 1
                    && !clean_path.contains('*')
                    && !clean_path.contains('%')
                    && seen_eps.insert(("GET".into(), clean_path.to_owned()))
                {
                    let tier = classify_url_or_endpoint_tier(full_url, owner).to_owned();
                    endpoints.push(ApiEndpointSpec {
                        method: "GET".into(),
                        path: clean_path.to_owned(),
                        base_url: Some(base.to_owned()),
                        owner: owner.to_owned(),
                        headers: headers.to_vec(),
                        query_params: Vec::new(),
                        framework: framework.to_owned(),
                        tier,
                    });
                }
            }
            c = end.max(s + scheme.len());
        }
    }
}

fn render_openapi_yaml(servers: &[String], endpoints: &[ApiEndpointSpec]) -> String {
    let mut y = String::new();
    y.push_str("openapi: \"3.1.0\"\n");
    y.push_str("info:\n  title: \"Reconstructed API Specification\"\n  version: \"1.0.0\"\n");
    if !servers.is_empty() {
        y.push_str("servers:\n");
        for s in servers.iter().take(16) {
            let _ = writeln!(y, "  - url: \"{}\"", s.replace('"', "\\\""));
        }
    }
    y.push_str("paths:\n");
    let mut primary_eps: Vec<&ApiEndpointSpec> = endpoints
        .iter()
        .filter(|ep| ep.tier != "third_party_sdk_telemetry")
        .collect();
    if primary_eps.is_empty() {
        primary_eps = endpoints.iter().collect();
    }
    let mut grouped: BTreeMap<String, Vec<&ApiEndpointSpec>> = BTreeMap::new();
    for ep in primary_eps {
        let norm_path = if ep.path.starts_with('/') {
            ep.path.clone()
        } else {
            format!("/{}", ep.path)
        };
        grouped.entry(norm_path).or_default().push(ep);
    }
    if grouped.is_empty() {
        y.push_str("  {}:\n");
        return y;
    }
    for (path, eps) in grouped {
        let _ = writeln!(y, "  \"{}\":", path.replace('"', "\\\""));
        let mut seen_methods = BTreeSet::new();
        for ep in eps {
            let m = ep.method.to_ascii_lowercase();
            if !seen_methods.insert(m.clone()) {
                continue;
            }
            let _ = writeln!(y, "    {m}:");
            let _ = writeln!(
                y,
                "      summary: \"Recovered from {} ({})\"",
                ep.owner, ep.framework
            );
            let tier_lbl = if ep.tier.is_empty() {
                "primary_app_api"
            } else {
                ep.tier.as_str()
            };
            let _ = writeln!(y, "      x-cuts-tier: \"{tier_lbl}\"");
            if !ep.headers.is_empty() || !ep.query_params.is_empty() {
                y.push_str("      parameters:\n");
                for h in &ep.headers {
                    let _ = writeln!(
                        y,
                        "        - name: \"{h}\"\n          in: header\n          schema:\n            type: string"
                    );
                }
                for q in &ep.query_params {
                    let _ = writeln!(
                        y,
                        "        - name: \"{q}\"\n          in: query\n          schema:\n            type: string"
                    );
                }
            }
            y.push_str("      responses:\n        \"200\":\n          description: \"Success\"\n          content:\n            application/json:\n              schema:\n                type: object\n");
        }
    }
    y
}

fn extract_native_rodata_blobs(path: &Path, warnings: &mut Vec<String>) -> Option<Vec<Vec<u8>>> {
    use object::{Object as _, ObjectSection as _, SectionKind, read::ReadCache};

    let file = File::open(path).ok()?;
    let cache = ReadCache::new(file);
    let obj = object::File::parse(&cache).ok()?;
    let mut total_read = 0u64;
    let mut blobs = Vec::new();
    for sec in obj.sections() {
        let kind = sec.kind();
        let name = sec.name().unwrap_or("").to_ascii_lowercase();
        let wanted_name = matches!(
            name.as_str(),
            ".rdata"
                | ".rodata"
                | ".data.rel.ro"
                | ".data"
                | "__cstring"
                | "__const"
                | "__cfstring"
        );
        let skip_name = name.starts_with(".debug")
            || matches!(name.as_str(), ".pdata" | ".reloc" | ".eh_frame" | ".xdata");
        if kind == SectionKind::Text || skip_name {
            continue;
        }
        let wanted_kind = matches!(
            kind,
            SectionKind::ReadOnlyData
                | SectionKind::ReadOnlyString
                | SectionKind::ReadOnlyDataWithRel
                | SectionKind::Data
        );
        if !wanted_kind && !wanted_name {
            continue;
        }
        let Some((file_off, file_sz)) = sec.file_range() else {
            continue;
        };
        if file_sz == 0 {
            continue;
        }
        if total_read >= MAX_NATIVE_TOTAL_SCAN_BYTES {
            warnings.push(format!(
                "native section scan budget ({MAX_NATIVE_TOTAL_SCAN_BYTES} B) reached before section '{name}'"
            ));
            break;
        }
        let remaining = MAX_NATIVE_TOTAL_SCAN_BYTES - total_read;
        let to_read = file_sz.min(MAX_NATIVE_SECTION_BYTES).min(remaining);
        if to_read < file_sz {
            warnings.push(format!(
                "native section '{name}' truncated from {file_sz} B to {to_read} B during protocol scan"
            ));
        }
        let Ok(slice) = object::ReadRef::read_bytes_at(&cache, file_off, to_read) else {
            continue;
        };
        total_read += slice.len() as u64;
        blobs.push(slice.to_vec());
    }
    (!blobs.is_empty()).then_some(blobs)
}

fn collect_relative_api_paths_from_text(
    text: &str,
    servers_set: &BTreeSet<String>,
    endpoints: &mut Vec<ApiEndpointSpec>,
    seen_eps: &mut BTreeSet<(String, String)>,
) {
    const PREFIXES: &[&str] = &[
        "/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/oauth/", "/auth/",
    ];
    const SKIP_PREFIXES: &[&str] = &[
        "/usr/", "/etc/", "/proc/", "/var/", "/tmp/", "/.cargo/", "/api/doc",
    ];
    let bytes = text.as_bytes();
    for &prefix in PREFIXES {
        let mut cursor = 0usize;
        while let Some(rel) = text[cursor..].find(prefix) {
            let start = cursor + rel;
            cursor = start + prefix.len();
            // Reject paths glued immediately inside a URL authority/word like `foo/api/bar` or `https://.../api/bar`
            if start > 0 {
                let prev = bytes[start - 1];
                if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'-' | b'.' | b':') {
                    continue;
                }
            }
            let mut end = start;
            while end < bytes.len() && end - start < 120 {
                let b = bytes[end];
                if b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'.' | b'/' | b'{' | b'}' | b':' | b'-')
                {
                    end += 1;
                } else {
                    break;
                }
            }
            let mut candidate =
                text[start..end].trim_end_matches(|c: char| matches!(c, '.' | ':' | '/'));
            for embedded in ["https:", "http:", "wss:"] {
                if let Some(pos) = candidate.find(embedded) {
                    candidate =
                        candidate[..pos].trim_end_matches(|c: char| matches!(c, '.' | ':' | '/'));
                }
            }
            if let Some(pos) = candidate[prefix.len()..].find("/api/") {
                let first_seg = &candidate[..prefix.len() + pos];
                let rest = &candidate[prefix.len() + pos..];
                if rest.starts_with(first_seg) {
                    candidate = first_seg.trim_end_matches('/');
                }
            }
            if candidate.len() < 5
                || candidate.len() > 120
                || candidate.contains('%')
                || SKIP_PREFIXES.iter().any(|p| candidate.starts_with(p))
                || should_skip_url(candidate)
            {
                continue;
            }
            if seen_eps.insert(("POST".into(), candidate.to_owned())) {
                let tier = classify_url_or_endpoint_tier(candidate, "binary_rodata").to_owned();
                endpoints.push(ApiEndpointSpec {
                    method: "POST".into(),
                    path: candidate.to_owned(),
                    base_url: servers_set.iter().next().cloned(),
                    owner: "binary_rodata".into(),
                    headers: Vec::new(),
                    query_params: Vec::new(),
                    framework: "BinaryStrings".into(),
                    tier,
                });
            }
        }
    }
}

pub fn extract_protocol_and_schemas(
    input: &Path,
    source_texts: &[(String, String)],
    jni_links: &[(String, String, String, Option<String>, Option<String>)], // (java_cls, java_m, jni_sym, lib, va)
    crypto_algos: &[String],
    output_dir: Option<&Path>,
) -> Result<ProtocolSchemaReport> {
    let mut raw_blobs: Vec<Vec<u8>> = Vec::new();
    let mut literal_proto_texts: Vec<(String, String)> = Vec::new();
    let mut owned_sources: Vec<(String, String)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if input.is_file() {
        let ext = input
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if crate::asar::is_asar_file(input) {
            if let Ok(files) = crate::asar::read_asar_text_files(input, true, 16 * 1024 * 1024, 128)
            {
                owned_sources.extend(files);
            }
        } else if crate::split_apk::is_split_container_path(input) {
            if let Ok(vc) = crate::split_apk::VirtualSplitContainer::open(input)
                && let Ok(batch) = vc.read_entries_batch(|e| {
                    let lower = e.virtual_path.to_ascii_lowercase();
                    e.size <= MAX_PROTO_SCAN_BYTES as u64
                        && (lower.ends_with(".proto")
                            || lower.ends_with(".dex")
                            || lower.ends_with(".so")
                            || lower.ends_with("global-metadata.dat")
                            || lower.ends_with(".db")
                            || lower.ends_with(".sqlite"))
                })
            {
                for (_, nm, buf) in batch {
                    let lower = nm.to_ascii_lowercase();
                    if lower.ends_with(".proto") {
                        literal_proto_texts.push((nm, String::from_utf8_lossy(&buf).into_owned()));
                    } else if raw_blobs.len() < 24 {
                        raw_blobs.push(buf);
                    }
                }
            }
        } else if ext == "apk" || ext == "zip" || ext == "jar" || ext == "ipa" || ext == "nupkg" {
            let f = File::open(input)?;
            let mut zip = ZipArchive::new(f)?;
            for i in 0..zip.len() {
                let Ok(mut e) = zip.by_index(i) else {
                    continue;
                };
                if e.is_dir() || e.size() > MAX_PROTO_SCAN_BYTES as u64 {
                    continue;
                }
                let Ok(nm) = e.name().map(|c| c.into_owned()) else {
                    continue;
                };
                let lower = nm.to_ascii_lowercase();
                if lower.ends_with(".proto") {
                    let mut s = String::new();
                    if e.read_to_string(&mut s).is_ok() {
                        literal_proto_texts.push((nm, s));
                    }
                } else if (lower.ends_with(".js")
                    || lower.ends_with(".mjs")
                    || lower.ends_with(".ts")
                    || lower.ends_with(".tsx"))
                    && !crate::asar::is_vendor_bloat_path(&nm, e.size())
                    && owned_sources.len() < 64
                {
                    let mut s = String::new();
                    if e.read_to_string(&mut s).is_ok() {
                        owned_sources.push((nm, s));
                    }
                } else if (lower.ends_with(".dex")
                    || lower.ends_with(".so")
                    || lower.ends_with(".dll")
                    || lower.ends_with(".dylib")
                    || lower.ends_with("global-metadata.dat")
                    || lower.ends_with(".db")
                    || lower.ends_with(".sqlite")
                    || (lower.starts_with("payload/") && lower.ends_with("info.plist"))
                    || (lower.starts_with("payload/")
                        && lower.contains(".app/")
                        && !lower.contains('.')))
                    && raw_blobs.len() < 24
                {
                    let mut buf = Vec::new();
                    if e.read_to_end(&mut buf).is_ok() {
                        raw_blobs.push(buf);
                    }
                }
            }
        } else if (ext == "exe" || ext == "7z")
            && let Ok(vc) = crate::desktop_installer::VirtualDesktopContainer::open(input)
            && !vc.entries.is_empty()
        {
            // Scan embedded desktop installer `.asar` or author JS entries in a scoped temp dir.
            let asar_hits: Vec<String> = vc
                .entries
                .iter()
                .filter(|e| e.virtual_path.to_ascii_lowercase().ends_with(".asar"))
                .map(|e| e.virtual_path.clone())
                .take(4)
                .collect();
            if !asar_hits.is_empty()
                && let Ok(td) = crate::oss_resolver::create_scoped_temp_dir("proto_installer_asar")
            {
                let _ = vc.extract_to_dir(td.path());
                let mut stack = vec![td.path().to_path_buf()];
                while let Some(d) = stack.pop() {
                    let Ok(rd) = fs::read_dir(&d) else { continue };
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p
                            .extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|s| s.eq_ignore_ascii_case("asar"))
                            && let Ok(files) =
                                crate::asar::read_asar_text_files(&p, true, 16 * 1024 * 1024, 128)
                        {
                            owned_sources.extend(files);
                        }
                    }
                }
            } else {
                for e in vc.entries.iter().take(256) {
                    let low = e.virtual_path.to_ascii_lowercase();
                    if (low.ends_with(".js") || low.ends_with(".mjs") || low.ends_with(".ts"))
                        && !crate::asar::is_vendor_bloat_path(&e.virtual_path, e.size)
                        && e.size <= 2 * 1024 * 1024
                        && owned_sources.len() < 64
                        && let Ok(bytes) = vc.read_entry(&e.virtual_path)
                    {
                        owned_sources.push((
                            e.virtual_path.clone(),
                            String::from_utf8_lossy(&bytes).into_owned(),
                        ));
                    }
                }
            }
        } else if let Some(native_blobs) = extract_native_rodata_blobs(input, &mut warnings) {
            raw_blobs.extend(native_blobs);
        } else {
            let file_len = fs::metadata(input).map(|m| m.len()).unwrap_or(0);
            if file_len <= MAX_PROTO_SCAN_BYTES as u64 {
                if let Ok(buf) = fs::read(input) {
                    raw_blobs.push(buf);
                }
            } else {
                warnings.push(format!(
                    "skipped standalone file {} ({file_len} B > MAX_PROTO_SCAN_BYTES {MAX_PROTO_SCAN_BYTES} B)",
                    input.display()
                ));
            }
        }
    } else if input.is_dir() {
        let mut stack = vec![input.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let lower = p.to_string_lossy().to_ascii_lowercase();
                if lower.ends_with(".proto") {
                    if let Ok(s) = fs::read_to_string(&p) {
                        literal_proto_texts.push((
                            p.file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .into_owned(),
                            s,
                        ));
                    }
                } else if (lower.ends_with(".dex")
                    || lower.ends_with(".so")
                    || lower.ends_with(".dll")
                    || lower.ends_with(".exe")
                    || lower.ends_with(".db")
                    || lower.ends_with(".sqlite"))
                    && raw_blobs.len() < 16
                    && let Ok(b) = fs::read(&p)
                    && b.len() <= MAX_PROTO_SCAN_BYTES
                {
                    raw_blobs.push(b);
                }
            }
        }
    }

    let mut proto_files = Vec::new();
    let mut seen_proto = BTreeSet::new();
    for (nm, txt) in literal_proto_texts {
        if seen_proto.insert(nm.clone()) {
            proto_files.push(ProtoFileSpec {
                file_name: nm,
                package: String::new(),
                syntax: if txt.contains("proto3") {
                    "proto3".into()
                } else {
                    "proto2".into()
                },
                dependencies: Vec::new(),
                messages: Vec::new(),
                enums: Vec::new(),
                services: Vec::new(),
                proto_source: txt,
            });
        }
    }
    for blob in &raw_blobs {
        for pf in scan_bytes_for_protobuf_descriptors(blob) {
            if seen_proto.insert(pf.file_name.clone()) {
                proto_files.push(pf);
            }
        }
    }
    let combined_sources: Vec<(String, String)> = if owned_sources.is_empty() {
        Vec::new()
    } else {
        source_texts.iter().cloned().chain(owned_sources).collect()
    };
    let effective_sources: &[(String, String)] = if combined_sources.is_empty() {
        source_texts
    } else {
        &combined_sources
    };
    for pf in synthesize_proto_from_lite_sources(effective_sources) {
        if seen_proto.insert(pf.file_name.clone()) {
            proto_files.push(pf);
        }
    }

    // Extract SQL DDL statements from raw blobs (including embedded SQLite3 databases) + source texts
    let mut sql_set = BTreeSet::new();
    for (_, src) in effective_sources {
        extract_sql_statements_from_text(src, &mut sql_set);
    }
    for blob in &raw_blobs {
        for run in extract_ascii_runs_min_len(blob, 16) {
            if run.contains("CREATE TABLE")
                || run.contains("CREATE INDEX")
                || run.contains("CREATE VIEW")
            {
                extract_sql_statements_from_text(&run, &mut sql_set);
            }
        }
    }
    let sql_statements: Vec<String> = sql_set.into_iter().collect();

    // Extract API servers & endpoints + signing chains
    let mut servers_set = BTreeSet::new();
    let mut endpoints = Vec::new();
    let mut seen_eps: BTreeSet<(String, String)> = BTreeSet::new();
    let mut signing_chains = Vec::new();
    let mut seen_chains = BTreeSet::new();

    for (owner, src) in effective_sources {
        let mut file_headers = Vec::new();
        for pat in ["@Header(\"", "addHeader(\"", "header(\""] {
            let mut c = 0usize;
            while let Some(rel) = src[c..].find(pat) {
                let s = c + rel + pat.len();
                if let Some(end) = src[s..].find('"') {
                    let h = &src[s..s + end];
                    if !h.is_empty() && !file_headers.contains(&h.to_owned()) {
                        file_headers.push(h.to_owned());
                    }
                }
                c = s;
            }
        }

        // Scan URLs in source
        collect_urls_from_text(
            src,
            owner,
            &file_headers,
            "UrlLiteral",
            &mut servers_set,
            &mut endpoints,
            &mut seen_eps,
        );

        // Scan Retrofit/ASP.NET/Fetch/Dio annotations & calls (including ES6 backtick templates)
        for (pat, method, fw) in [
            ("@GET(\"", "GET", "Retrofit"),
            ("@POST(\"", "POST", "Retrofit"),
            ("@PUT(\"", "PUT", "Retrofit"),
            ("@DELETE(\"", "DELETE", "Retrofit"),
            ("[HttpGet(\"", "GET", "AspNetCore"),
            ("[HttpPost(\"", "POST", "AspNetCore"),
            ("UnityWebRequest.Get(\"", "GET", "UnityWebRequest"),
            ("UnityWebRequest.Post(\"", "POST", "UnityWebRequest"),
            ("fetch(\"", "GET", "WebFetch"),
            ("fetch(`", "GET", "WebFetch"),
            ("axios.post(\"", "POST", "Axios"),
            ("axios.post(`", "POST", "Axios"),
            ("axios.get(\"", "GET", "Axios"),
            ("axios.get(`", "GET", "Axios"),
            ("dio.post(\"", "POST", "DartDio"),
            ("dio.get(\"", "GET", "DartDio"),
        ] {
            let delim = if pat.ends_with('`') { '`' } else { '"' };
            let mut c = 0usize;
            while let Some(rel) = src[c..].find(pat) {
                let s = c + rel + pat.len();
                if let Some(end) = src[s..].find(delim) {
                    let raw_ep = &src[s..s + end];
                    let ep = sanitize_es6_template_url(raw_ep);
                    let mut ep_headers = file_headers.clone();
                    let ctx_win = &src[s..src.len().min(s + 320)];
                    for auth_hdr in ["Authorization", "X-API-Key", "X-Signature", "x-api-key"] {
                        if ctx_win.contains(auth_hdr)
                            && !ep_headers.iter().any(|h| h.eq_ignore_ascii_case(auth_hdr))
                        {
                            ep_headers.push(auth_hdr.to_owned());
                        }
                    }
                    if !ep.is_empty()
                        && !should_skip_url(&ep)
                        && seen_eps.insert((method.to_owned(), ep.clone()))
                    {
                        let tier = classify_url_or_endpoint_tier(&ep, owner).to_owned();
                        endpoints.push(ApiEndpointSpec {
                            method: method.into(),
                            path: ep,
                            base_url: servers_set.iter().next().cloned(),
                            owner: owner.clone(),
                            headers: ep_headers,
                            query_params: Vec::new(),
                            framework: fw.into(),
                            tier,
                        });
                    }
                }
                c = s;
            }
        }

        // Trace signing headers & crypto params inside this source
        for hdr in &file_headers {
            let lh = hdr.to_ascii_lowercase();
            if lh.contains("sign")
                || lh.contains("gorgon")
                || lh.contains("argus")
                || lh.contains("khronos")
                || lh.contains("token")
                || lh.contains("auth")
                || lh.contains("hmac")
            {
                let jni_hit = jni_links.iter().find(|(jcls, _, jsym, _, _)| {
                    owner.contains(jcls)
                        || jcls.contains(owner)
                        || src.contains(jsym.as_str())
                        || jsym.to_ascii_lowercase().contains("sign")
                });
                let algos = if crypto_algos.is_empty() {
                    let mut v = Vec::new();
                    for a in ["SHA-256", "HMAC", "MD5", "AES", "secp256k1", "XXTEA"] {
                        if src.to_ascii_lowercase().contains(&a.to_ascii_lowercase()) {
                            v.push(a.to_owned());
                        }
                    }
                    v
                } else {
                    crypto_algos.to_vec()
                };
                if seen_chains.insert((hdr.clone(), owner.clone())) {
                    signing_chains.push(SigningChainRecord {
                        header_or_param: hdr.clone(),
                        managed_caller: owner.clone(),
                        ffi_symbol: jni_hit.map(|j| j.2.clone()),
                        native_library: jni_hit.and_then(|j| j.3.clone()),
                        native_va: jni_hit.and_then(|j| j.4.clone()),
                        crypto_algorithms: algos,
                        canonical_inputs: vec![
                            "method".into(),
                            "path".into(),
                            "timestamp".into(),
                            "body".into(),
                        ],
                    });
                }
            }
        }
    }

    // Also harvest base URLs / REST paths / signing headers directly from binary blobs
    const NATIVE_SIGN_HEADERS: &[&str] = &[
        "X-Req-Timestamp",
        "X-Req-Nonce",
        "X-Req-Signature",
        "X-Signature",
        "X-Api-Signature",
        "X-Timestamp",
        "X-Nonce",
    ];
    let mut inferred_native_crypto: Vec<String> = crypto_algos.to_vec();
    if inferred_native_crypto.is_empty() {
        let mut found_crypto = BTreeSet::new();
        for blob in &raw_blobs {
            for run in extract_ascii_runs_min_len(blob, 4) {
                let lr = run.to_ascii_lowercase();
                for (needle, label) in [
                    ("ed25519", "ed25519"),
                    ("p-256", "p256"),
                    ("secp256r1", "p256"),
                    ("sha256", "sha256"),
                    ("sha-256", "sha256"),
                    ("blake2b", "blake2b"),
                    ("hmac", "hmac"),
                    ("chacha20", "chacha20"),
                ] {
                    if lr.contains(needle) {
                        found_crypto.insert(label.to_owned());
                    }
                }
            }
        }
        inferred_native_crypto = found_crypto.into_iter().collect();
    }
    for blob in &raw_blobs {
        for run in extract_exact_binary_strings(blob, 10) {
            if run.contains("https://") || run.contains("http://") || run.contains("wss://") {
                collect_urls_from_text(
                    &run,
                    "binary_rodata",
                    &[],
                    "BinaryStrings",
                    &mut servers_set,
                    &mut endpoints,
                    &mut seen_eps,
                );
            }
            collect_relative_api_paths_from_text(&run, &servers_set, &mut endpoints, &mut seen_eps);
            for &hdr in NATIVE_SIGN_HEADERS {
                if run.contains(hdr)
                    && seen_chains.insert((hdr.to_owned(), "native_rodata".to_owned()))
                {
                    signing_chains.push(SigningChainRecord {
                        header_or_param: hdr.to_owned(),
                        managed_caller: "native_rodata".into(),
                        ffi_symbol: None,
                        native_library: None,
                        native_va: None,
                        crypto_algorithms: inferred_native_crypto.clone(),
                        canonical_inputs: vec!["timestamp".into(), "nonce".into(), "body".into()],
                    });
                }
            }
        }
    }

    // If JNI signing bridge exists even without explicit `@Header`, record bridge signing chain
    for (jcls, jm, jsym, lib, va) in jni_links {
        let lm = jm.to_ascii_lowercase();
        if (lm.contains("sign")
            || lm.contains("encrypt")
            || lm.contains("hmac")
            || lm.contains("token"))
            && seen_chains.insert((jsym.clone(), jcls.clone()))
        {
            signing_chains.push(SigningChainRecord {
                header_or_param: format!("jni_param:{jm}"),
                managed_caller: format!("{jcls}.{jm}"),
                ffi_symbol: Some(jsym.clone()),
                native_library: lib.clone(),
                native_va: va.clone(),
                crypto_algorithms: crypto_algos.to_vec(),
                canonical_inputs: vec!["payload".into(), "nonce".into(), "timestamp".into()],
            });
        }
    }

    let mut primary_servers = Vec::new();
    let mut sdk_telemetry_servers = Vec::new();
    for s in &servers_set {
        if classify_url_or_endpoint_tier(s, "") == "third_party_sdk_telemetry" {
            sdk_telemetry_servers.push(s.clone());
        } else {
            primary_servers.push(s.clone());
        }
    }
    let servers = if primary_servers.is_empty() {
        servers_set.into_iter().collect()
    } else {
        primary_servers
    };
    endpoints.sort_by_key(|ep| {
        if ep.tier == "third_party_sdk_telemetry" {
            1u8
        } else {
            0u8
        }
    });
    let openapi_yaml = if !endpoints.is_empty() || !servers.is_empty() {
        Some(render_openapi_yaml(&servers, &endpoints))
    } else {
        None
    };

    let proto_messages_recovered: usize = proto_files.iter().map(|p| p.messages.len()).sum();
    let mut report = ProtocolSchemaReport {
        status: "ok".into(),
        proto_files_emitted: proto_files.len(),
        proto_messages_recovered,
        sql_tables_recovered: sql_statements.len(),
        api_endpoints_recovered: endpoints.len(),
        signing_chains_recovered: signing_chains.len(),
        servers,
        sdk_telemetry_servers,
        proto_files,
        sql_statements,
        endpoints,
        signing_chains,
        openapi_yaml,
        written_files: Vec::new(),
        warnings,
    };

    if let Some(out) = output_dir {
        let sdir = out.join("schemas");
        let adir = out.join("api");
        let pdir = out.join("protocol");
        fs::create_dir_all(&sdir)?;
        fs::create_dir_all(&adir)?;
        fs::create_dir_all(&pdir)?;
        let mut written = Vec::new();
        for pf in &report.proto_files {
            let clean_name = Path::new(&pf.file_name)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "recovered.proto".into());
            let dest = sdir.join(clean_name);
            fs::write(&dest, &pf.proto_source)?;
            written.push(dest.display().to_string());
        }
        if !report.sql_statements.is_empty() {
            let sql_p = sdir.join("schema.sql");
            fs::write(&sql_p, format!("{}\n", report.sql_statements.join("\n\n")))?;
            written.push(sql_p.display().to_string());
        }
        if let Some(ref yaml) = report.openapi_yaml {
            let oa_p = adir.join("openapi.yaml");
            fs::write(&oa_p, yaml)?;
            written.push(oa_p.display().to_string());
        }
        if !report.signing_chains.is_empty() {
            let sp = adir.join("signing-pipeline.json");
            fs::write(&sp, serde_json::to_string_pretty(&report.signing_chains)?)?;
            written.push(sp.display().to_string());
        }
        let prep = pdir.join("protocol-report.json");
        fs::write(&prep, serde_json::to_string_pretty(&report)?)?;
        written.push(prep.display().to_string());
        report.written_files = written;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_len_field(field_num: u64, payload: &[u8], out: &mut Vec<u8>) {
        out.push(((field_num << 3) | 2) as u8);
        out.push(payload.len() as u8);
        out.extend_from_slice(payload);
    }

    #[test]
    fn decodes_wire_protobuf_descriptor_sql_openapi_and_signing_pipeline() {
        // Synthetic FileDescriptorProto ("combat.proto", package "game.net", message Hero { int32 hp = 1; string name = 2; })
        let mut f1 = Vec::new();
        encode_len_field(1, b"hp", &mut f1);
        f1.extend_from_slice(&[3 << 3, 1, 5 << 3, 5]); // number=1, type=TYPE_INT32
        let mut f2 = Vec::new();
        encode_len_field(1, b"name", &mut f2);
        f2.extend_from_slice(&[3 << 3, 2, 5 << 3, 9]); // number=2, type=TYPE_STRING
        let mut msg = Vec::new();
        encode_len_field(1, b"Hero", &mut msg);
        encode_len_field(2, &f1, &mut msg);
        encode_len_field(2, &f2, &mut msg);
        let mut fd = Vec::new();
        encode_len_field(1, b"combat.proto", &mut fd);
        encode_len_field(2, b"game.net", &mut fd);
        encode_len_field(4, &msg, &mut fd);
        encode_len_field(12, b"proto3", &mut fd);

        let dir = crate::oss_resolver::create_scoped_temp_dir("proto_test").unwrap();
        let bin_p = dir.path().join("libgame.so");
        let mut blob = vec![0u8; 64];
        blob.extend_from_slice(&fd);
        blob.extend_from_slice(b"\0CREATE TABLE players (id INTEGER PRIMARY KEY, score INTEGER)\0");
        fs::write(&bin_p, &blob).unwrap();

        let sources = vec![(
            "com.demo.NetApi".into(),
            "@POST(\"api/v1/login\")\n@Header(\"X-Sign\")\nvar url = \"https://api.examplegame.io/api/v1/login\";\nnativeSign();\n".into(),
        )];
        let jni = vec![(
            "com.demo.NetApi".into(),
            "nativeSign".into(),
            "Java_com_demo_NetApi_nativeSign".into(),
            Some("libsign.so".into()),
            Some("0x401200".into()),
        )];
        let rep = extract_protocol_and_schemas(
            &bin_p,
            &sources,
            &jni,
            &["SHA-256".into()],
            Some(&dir.path().join("out")),
        )
        .expect("extract protocols");
        assert_eq!(rep.proto_files_emitted, 1);
        assert!(rep.proto_files[0].proto_source.contains("message Hero"));
        assert!(rep.proto_files[0].proto_source.contains("int32 hp = 1;"));
        assert_eq!(rep.sql_tables_recovered, 1);
        assert!(rep.api_endpoints_recovered >= 1);
        assert!(rep.signing_chains_recovered >= 1);
        assert!(
            rep.openapi_yaml
                .as_deref()
                .unwrap_or("")
                .contains("openapi: \"3.1.0\"")
        );
        assert!(dir.path().join("out/schemas/combat.proto").is_file());
        assert!(dir.path().join("out/schemas/schema.sql").is_file());
        assert!(dir.path().join("out/api/openapi.yaml").is_file());
        assert!(dir.path().join("out/api/signing-pipeline.json").is_file());
        assert!(
            dir.path()
                .join("out/protocol/protocol-report.json")
                .is_file()
        );
    }

    #[test]
    fn exact_dex_strings_avoid_glued_urls_and_separate_sdk_telemetry() {
        // Minimal valid DEX header + string_ids table containing 2 adjacent NUL-terminated URLs
        let s1 = b"https://api.example-corp.io/v1/orders";
        let s2 = b"https://googleads.g.doubleclick.net/mads/gma";
        let mut dex_bytes = vec![0u8; 0x70];
        dex_bytes[0..8].copy_from_slice(b"dex\n035\0");
        dex_bytes[0x38..0x3c].copy_from_slice(&2u32.to_le_bytes()); // string_ids_size
        dex_bytes[0x3c..0x40].copy_from_slice(&0x70u32.to_le_bytes()); // string_ids_off
        let str_data_start = 0x70usize + 8;
        let off1 = str_data_start;
        dex_bytes.extend_from_slice(&(off1 as u32).to_le_bytes());
        let off2 = off1 + 1 + s1.len() + 1;
        dex_bytes.extend_from_slice(&(off2 as u32).to_le_bytes());
        dex_bytes.push(s1.len() as u8);
        dex_bytes.extend_from_slice(s1);
        dex_bytes.push(0);
        dex_bytes.push(s2.len() as u8);
        dex_bytes.extend_from_slice(s2);
        dex_bytes.push(0);
        let total_len = dex_bytes.len() as u32;
        dex_bytes[0x20..0x24].copy_from_slice(&total_len.to_le_bytes());

        let extracted = extract_exact_binary_strings(&dex_bytes, 10);
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0], "https://api.example-corp.io/v1/orders");
        assert_eq!(extracted[1], "https://googleads.g.doubleclick.net/mads/gma");
        assert_eq!(
            classify_url_or_endpoint_tier(&extracted[0], "AppApi"),
            "primary_app_api"
        );
        assert_eq!(
            classify_url_or_endpoint_tier(&extracted[1], "Gms"),
            "third_party_sdk_telemetry"
        );
    }

    #[test]
    fn large_native_pe_extracts_rodata_paths_sql_and_signing_headers() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("proto_large_pe").unwrap();
        let pe_path = dir.path().join("large_native_app.exe");
        // Build a valid PE32+ > 34 MiB (sparse zero .text + real .rdata)
        let text_size: u32 = 34 * 1024 * 1024;
        let rdata_off: usize = 0x200 + text_size as usize;
        let rdata_size: u32 = 0x1000;
        let mut pe = vec![0u8; rdata_off + rdata_size as usize];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
        let opt = 0x98usize;
        pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        let rdata_rva = 0x1000u32 + text_size;
        pe[opt + 56..opt + 60].copy_from_slice(&(rdata_rva + 0x1000).to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let s0 = opt + 0xf0;
        pe[s0..s0 + 5].copy_from_slice(b".text");
        pe[s0 + 8..s0 + 12].copy_from_slice(&text_size.to_le_bytes());
        pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[s0 + 16..s0 + 20].copy_from_slice(&text_size.to_le_bytes());
        pe[s0 + 20..s0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        let s1 = s0 + 40;
        pe[s1..s1 + 6].copy_from_slice(b".rdata");
        pe[s1 + 8..s1 + 12].copy_from_slice(&rdata_size.to_le_bytes());
        pe[s1 + 12..s1 + 16].copy_from_slice(&rdata_rva.to_le_bytes());
        pe[s1 + 16..s1 + 20].copy_from_slice(&rdata_size.to_le_bytes());
        pe[s1 + 20..s1 + 24].copy_from_slice(&(rdata_off as u32).to_le_bytes());
        pe[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        let payload = b"\xc0\x0c/api/configs\0\xc0\x0f/api/tts/submit\0https://api.example.test/v1/render\0CREATE TABLE configs (\n id TEXT PRIMARY KEY\n);\0X-Req-TimestampX-Req-Nonce sha256\0";
        pe[rdata_off..rdata_off + payload.len()].copy_from_slice(payload);
        fs::write(&pe_path, &pe).unwrap();

        let rep = extract_protocol_and_schemas(&pe_path, &[], &[], &[], Some(dir.path())).unwrap();
        assert!(rep.sql_tables_recovered >= 1, "{:?}", rep.sql_statements);
        assert!(rep.api_endpoints_recovered >= 3, "{:?}", rep.endpoints);
        assert!(
            rep.endpoints.iter().any(|e| e.path == "/api/configs"),
            "{:?}",
            rep.endpoints
        );
        assert!(
            rep.endpoints.iter().any(|e| e.path == "/api/tts/submit"),
            "{:?}",
            rep.endpoints
        );
        assert!(
            rep.signing_chains_recovered >= 2,
            "{:?}",
            rep.signing_chains
        );
        assert!(rep.openapi_yaml.is_some());
    }

    #[test]
    fn filters_exoplayer_and_androidx_vcs_noise_urls() {
        assert!(should_skip_url(
            "https://github.com/google/ExoPlayer/commit/9f352434c72da527d1fa7963447c3cf680db884f"
        ));
        assert!(should_skip_url(
            "/google/ExoPlayer/commit/9f352434c72da527d1fa7963447c3cf680db884f"
        ));
        assert!(should_skip_url("/androidx/media/pull/1742"));
        assert!(!should_skip_url("/api/v1/login"));
    }
}

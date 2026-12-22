//! GPU Shader Decompiler (`SPIR-V` `0x07230203` -> GLSL) & Direct3D `DXBC` Inspector.
//!
//! Parses binary SPIR-V modules (little- and big-endian), resolves types, names,
//! decorations, uniforms/in/out variables, `GLSL.std.450` math intrinsics, vector
//! swizzles, matrix operations, `OpSelectionMerge` branches, and `OpLoopMerge` loops
//! into clean GLSL 450 shader source code.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

pub const SPIRV_MAGIC_LE: [u8; 4] = [0x03, 0x02, 0x23, 0x07];
pub const SPIRV_MAGIC_BE: [u8; 4] = [0x07, 0x23, 0x02, 0x03];
pub const DXBC_MAGIC: &[u8; 4] = b"DXBC";
pub const MAX_SPIRV_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct SpirvEntryPointInfo {
    pub execution_model: String,
    pub id: u32,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SpirvReport {
    pub status: &'static str,
    pub kind: &'static str,
    pub version: String,
    pub id_bound: u32,
    pub instruction_count: usize,
    pub entry_points: Vec<SpirvEntryPointInfo>,
    pub dxbc_chunks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SpirvDecompilation {
    pub version: String,
    pub entry_points: Vec<SpirvEntryPointInfo>,
    pub glsl: String,
    pub instruction_count: usize,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 20
        && (bytes[..4] == SPIRV_MAGIC_LE
            || bytes[..4] == SPIRV_MAGIC_BE
            || &bytes[..4] == DXBC_MAGIC)
}

pub fn is_spirv(bytes: &[u8]) -> bool {
    bytes.len() >= 20 && (bytes[..4] == SPIRV_MAGIC_LE || bytes[..4] == SPIRV_MAGIC_BE)
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum SpvType {
    Void,
    Bool,
    Int { bits: u32, signed: bool },
    Float { bits: u32 },
    Vector { elem: u32, count: u32 },
    Matrix { col: u32, count: u32 },
    Sampler,
    Image,
    SampledImage,
    Array { elem: u32, len_id: u32 },
    Struct(Vec<u32>),
    Pointer { storage: u32, pointee: u32 },
    Function { ret: u32, params: Vec<u32> },
}

#[derive(Debug, Clone)]
struct SpvInsn {
    op: u16,
    words: Vec<u32>,
}

fn read_str_words(words: &[u32]) -> String {
    let mut raw = Vec::with_capacity(words.len() * 4);
    for &w in words {
        for b in w.to_le_bytes() {
            if b == 0 {
                return String::from_utf8_lossy(&raw).into_owned();
            }
            raw.push(b);
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

fn exec_model_name(m: u32) -> &'static str {
    match m {
        0 => "Vertex",
        1 => "TessellationControl",
        2 => "TessellationEvaluation",
        3 => "Geometry",
        4 => "Fragment",
        5 => "GLCompute",
        6 => "Kernel",
        _ => "UnknownStage",
    }
}

fn storage_class_glsl(sc: u32) -> &'static str {
    match sc {
        1 => "in",
        2 => "uniform",
        3 => "out",
        4 => "shared",
        9 => "uniform_push",
        12 => "buffer",
        _ => "",
    }
}

fn builtin_name(b: u32) -> &'static str {
    match b {
        0 => "gl_Position",
        1 => "gl_PointSize",
        15 => "gl_FragCoord",
        24 => "gl_WorkGroupID",
        26 => "gl_LocalInvocationID",
        28 => "gl_GlobalInvocationID",
        42 => "gl_VertexIndex",
        43 => "gl_InstanceIndex",
        _ => "gl_BuiltIn",
    }
}

fn parse_dxbc(bytes: &[u8]) -> Result<SpirvReport> {
    ensure!(
        bytes.len() >= 32 && &bytes[..4] == DXBC_MAGIC,
        "invalid DXBC header"
    );
    let total_size = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
    let chunk_count = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
    ensure!(
        chunk_count <= 256 && 32 + chunk_count * 4 <= bytes.len(),
        "truncated DXBC chunks"
    );
    let mut chunks = Vec::with_capacity(chunk_count);
    let mut shdr_insns = 0usize;
    for i in 0..chunk_count {
        let off = u32::from_le_bytes(bytes[32 + i * 4..36 + i * 4].try_into().unwrap()) as usize;
        if off + 8 <= bytes.len() {
            let fourcc = String::from_utf8_lossy(&bytes[off..off + 4]).into_owned();
            let csize = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
            if (fourcc == "SHDR" || fourcc == "SHEX")
                && off + 8 + csize <= bytes.len()
                && csize >= 8
            {
                let words = decode_dxbc_dwords(&bytes[off + 8..off + 8 + csize]);
                shdr_insns = shdr_insns.max(count_sm4_insns(&words));
            }
            chunks.push(format!("{fourcc} ({csize}B)"));
        }
    }
    Ok(SpirvReport {
        status: "complete",
        kind: "dxbc",
        version: format!("DXBC ({total_size}B)"),
        id_bound: 0,
        instruction_count: shdr_insns.max(chunks.len()),
        entry_points: Vec::new(),
        dxbc_chunks: chunks,
        message: None,
    })
}

fn decode_dxbc_dwords(data: &[u8]) -> Vec<u32> {
    data.chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn count_sm4_insns(words: &[u32]) -> usize {
    let mut pos = 2usize;
    let mut count = 0usize;
    while pos < words.len() {
        let tok = words[pos];
        let len = ((tok >> 24) & 0x7f) as usize;
        if len == 0 || pos + len > words.len() {
            break;
        }
        count += 1;
        pos += len;
    }
    count
}

fn format_sm4_mask(mask4: u32) -> String {
    let mut s = String::new();
    for (bit, ch) in [(1, 'x'), (2, 'y'), (4, 'z'), (8, 'w')] {
        if (mask4 & bit) != 0 {
            s.push(ch);
        }
    }
    s
}

fn format_sm4_swizzle(swz: u32) -> String {
    const CH: [char; 4] = ['x', 'y', 'z', 'w'];
    let x = CH[(swz & 3) as usize];
    let y = CH[((swz >> 2) & 3) as usize];
    let z = CH[((swz >> 4) & 3) as usize];
    let w = CH[((swz >> 6) & 3) as usize];
    if x == y && y == z && z == w {
        x.to_string()
    } else if x == 'x' && y == 'y' && z == 'z' && w == 'w' {
        String::new()
    } else {
        format!("{x}{y}{z}{w}")
    }
}

fn decode_sm4_operand(words: &[u32], pos: &mut usize) -> String {
    let Some(&tok) = words.get(*pos) else {
        return "0".to_owned();
    };
    *pos += 1;
    let num_comps = tok & 3;
    let sel_mode = (tok >> 2) & 3;
    let mut suffix = String::new();
    if num_comps == 2 {
        match sel_mode {
            0 => {
                let m = format_sm4_mask((tok >> 4) & 0xf);
                if !m.is_empty() && m != "xyzw" {
                    suffix = format!(".{m}");
                }
            }
            1 => {
                let swz = format_sm4_swizzle((tok >> 4) & 0xff);
                if !swz.is_empty() {
                    suffix = format!(".{swz}");
                }
            }
            2 => {
                const CH: [char; 4] = ['x', 'y', 'z', 'w'];
                suffix = format!(".{}", CH[((tok >> 4) & 3) as usize]);
            }
            _ => {}
        }
    }
    let op_type = (tok >> 12) & 0xff;
    let idx_dim = (tok >> 20) & 3;
    let extended = ((tok >> 31) & 1) != 0;
    let mut neg = false;
    let mut abs_v = false;
    if extended {
        if let Some(&ext) = words.get(*pos) {
            *pos += 1;
            let mod_bits = (ext >> 6) & 3;
            neg = (mod_bits & 1) != 0;
            abs_v = (mod_bits & 2) != 0;
        }
    }

    let base = match op_type {
        4 => {
            // D3D10_SB_OPERAND_TYPE_IMMEDIATE32
            if num_comps == 1 {
                let w = *words.get(*pos).unwrap_or(&0);
                *pos += 1;
                format!("{:.4}", f32::from_bits(w))
            } else {
                let mut vals = Vec::with_capacity(4);
                for _ in 0..4 {
                    let w = *words.get(*pos).unwrap_or(&0);
                    *pos += 1;
                    vals.push(format!("{:.4}", f32::from_bits(w)));
                }
                format!("vec4({})", vals.join(", "))
            }
        }
        _ => {
            let mut idxs = Vec::with_capacity(idx_dim as usize);
            for _ in 0..idx_dim {
                idxs.push(*words.get(*pos).unwrap_or(&0));
                *pos += 1;
            }
            let r = match op_type {
                0 => format!("r{}", idxs.first().copied().unwrap_or(0)),
                1 => format!("in_v{}", idxs.first().copied().unwrap_or(0)),
                2 => format!("out_o{}", idxs.first().copied().unwrap_or(0)),
                6 => format!("s{}", idxs.first().copied().unwrap_or(0)),
                7 => format!("t{}", idxs.first().copied().unwrap_or(0)),
                8 => format!(
                    "cb{}[{}]",
                    idxs.first().copied().unwrap_or(0),
                    idxs.get(1).copied().unwrap_or(0)
                ),
                12 => "null_reg".to_owned(),
                _ => format!(
                    "op{op_type}_{}",
                    idxs.iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join("_")
                ),
            };
            format!("{r}{suffix}")
        }
    };

    let wrapped = if abs_v { format!("abs({base})") } else { base };
    if neg {
        format!("-({wrapped})")
    } else {
        wrapped
    }
}

fn decompile_dxbc_shader(bytes: &[u8]) -> Result<SpirvDecompilation> {
    let rep = parse_dxbc(bytes)?;
    let chunk_count = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
    let mut shdr_slice: Option<&[u8]> = None;
    for i in 0..chunk_count {
        let off = u32::from_le_bytes(bytes[32 + i * 4..36 + i * 4].try_into().unwrap()) as usize;
        if off + 8 <= bytes.len()
            && (&bytes[off..off + 4] == b"SHDR" || &bytes[off..off + 4] == b"SHEX")
        {
            let csize = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
            if off + 8 + csize <= bytes.len() && csize >= 8 {
                shdr_slice = Some(&bytes[off + 8..off + 8 + csize]);
                break;
            }
        }
    }
    let shdr = shdr_slice.context("DXBC container has no SHDR/SHEX shader bytecode chunk")?;
    let words = decode_dxbc_dwords(shdr);
    ensure!(words.len() >= 2, "truncated DXBC SHDR chunk");
    let ver_tok = words[0];
    let prog_kind = match (ver_tok >> 16) & 0xffff {
        0 => "Pixel",
        1 => "Vertex",
        2 => "Geometry",
        3 => "Hull",
        4 => "Domain",
        5 => "Compute",
        _ => "Shader",
    };
    let major = (ver_tok >> 4) & 0xf;
    let minor = ver_tok & 0xf;

    let mut decls = Vec::new();
    let mut body = Vec::new();
    let mut insn_count = 0usize;
    let mut indent = 1usize;
    let mut pos = 2usize;

    while pos < words.len() {
        let tok = words[pos];
        let opcode = tok & 0x7ff;
        let len = ((tok >> 24) & 0x7f) as usize;
        if len == 0 || pos + len > words.len() {
            break;
        }
        let next_pos = pos + len;
        let mut p = pos + 1;
        if ((tok >> 11) & 1) != 0 && (tok & 0x8000_0000) != 0 && p < next_pos {
            p += 1; // skip extended opcode control token when present
        }
        insn_count += 1;
        let pad = "  ".repeat(indent);

        match opcode {
            103 if p < next_pos => {
                let n = words[p].clamp(1, 32);
                for ri in 0..n {
                    decls.push(format!("vec4 r{ri};"));
                }
            }
            98 | 100 => {
                let dst = decode_sm4_operand(&words, &mut p);
                decls.push(format!(
                    "in vec4 {};",
                    dst.split('.').next().unwrap_or(&dst)
                ));
            }
            101 | 102 => {
                let dst = decode_sm4_operand(&words, &mut p);
                decls.push(format!(
                    "out vec4 {};",
                    dst.split('.').next().unwrap_or(&dst)
                ));
            }
            86 => {
                let dst = decode_sm4_operand(&words, &mut p);
                decls.push(format!("uniform sampler2D {};", dst));
            }
            88 => {
                let dst = decode_sm4_operand(&words, &mut p);
                decls.push(format!("uniform sampler {};", dst));
            }
            60 | 35 | 36 | 52 => {
                // mov / ftoi / ftou / itof
                let dst = decode_sm4_operand(&words, &mut p);
                let src = decode_sm4_operand(&words, &mut p);
                body.push(format!("{pad}{dst} = {src};"));
            }
            0 | 18 | 62 | 58 | 59 => {
                // add / div / mul / min / max
                let dst = decode_sm4_operand(&words, &mut p);
                let a = decode_sm4_operand(&words, &mut p);
                let b = decode_sm4_operand(&words, &mut p);
                let expr = match opcode {
                    0 => format!("({a} + {b})"),
                    18 => format!("({a} / {b})"),
                    62 => format!("({a} * {b})"),
                    58 => format!("min({a}, {b})"),
                    _ => format!("max({a}, {b})"),
                };
                body.push(format!("{pad}{dst} = {expr};"));
            }
            57 | 44 => {
                // mad / imad
                let dst = decode_sm4_operand(&words, &mut p);
                let a = decode_sm4_operand(&words, &mut p);
                let b = decode_sm4_operand(&words, &mut p);
                let c = decode_sm4_operand(&words, &mut p);
                body.push(format!("{pad}{dst} = (({a} * {b}) + {c});"));
            }
            19 | 20 | 21 => {
                // dp2 / dp3 / dp4
                let dst = decode_sm4_operand(&words, &mut p);
                let a = decode_sm4_operand(&words, &mut p);
                let b = decode_sm4_operand(&words, &mut p);
                let dim = if opcode == 19 {
                    "xyz"
                } else if opcode == 20 {
                    "xyz"
                } else {
                    "xyzw"
                };
                let _ = dim;
                body.push(format!("{pad}{dst} = dot({a}, {b});"));
            }
            74 | 81 | 34 | 33 | 54 => {
                // rsq / sqrt / frc / exp / log
                let dst = decode_sm4_operand(&words, &mut p);
                let a = decode_sm4_operand(&words, &mut p);
                let fn_nm = match opcode {
                    74 => "inversesqrt",
                    81 => "sqrt",
                    34 => "fract",
                    33 => "exp2",
                    _ => "log2",
                };
                body.push(format!("{pad}{dst} = {fn_nm}({a});"));
            }
            75 | 78 => {
                // sample / sample_l
                let dst = decode_sm4_operand(&words, &mut p);
                let coord = decode_sm4_operand(&words, &mut p);
                let tex = decode_sm4_operand(&words, &mut p);
                let _samp = decode_sm4_operand(&words, &mut p);
                body.push(format!("{pad}{dst} = texture({tex}, {coord}.xy);"));
            }
            17 => {
                body.push(format!("{pad}discard;"));
            }
            39 => {
                let cond = decode_sm4_operand(&words, &mut p);
                body.push(format!("{pad}if ({cond} != 0.0) {{"));
                indent += 1;
            }
            22 => {
                indent = indent.saturating_sub(1).max(1);
                let ep = "  ".repeat(indent);
                body.push(format!("{ep}}} else {{"));
                indent += 1;
            }
            25 => {
                indent = indent.saturating_sub(1).max(1);
                let ep = "  ".repeat(indent);
                body.push(format!("{ep}}}"));
            }
            68 => body.push(format!("{pad}return;")),
            _ => {}
        }
        pos = next_pos;
    }

    ensure!(
        !body.is_empty(),
        "DXBC {prog_kind} SM{major}.{minor} SHDR chunk decoded zero executable instructions"
    );

    decls.sort();
    decls.dedup();
    let mut glsl = format!(
        "#version 450\n// Decompiled DXBC {prog_kind} SM{major}.{minor} ({})\n",
        rep.dxbc_chunks.join(", ")
    );
    for d in decls {
        glsl.push_str(&d);
        glsl.push('\n');
    }
    glsl.push_str("\nvoid main() {\n");
    for line in body {
        glsl.push_str(&line);
        glsl.push('\n');
    }
    glsl.push_str("}\n");

    Ok(SpirvDecompilation {
        version: format!("DXBC SM{major}.{minor} ({prog_kind})"),
        entry_points: Vec::new(),
        glsl,
        instruction_count: insn_count,
    })
}

fn decode_spirv_stream(bytes: &[u8]) -> Result<(String, u32, Vec<SpvInsn>)> {
    ensure!(
        bytes.len() <= MAX_SPIRV_BYTES,
        "SPIR-V exceeds 64 MiB limit"
    );
    ensure!(
        bytes.len() >= 20 && bytes.len() % 4 == 0,
        "invalid SPIR-V size"
    );
    let le = bytes[..4] == SPIRV_MAGIC_LE;
    ensure!(le || bytes[..4] == SPIRV_MAGIC_BE, "invalid SPIR-V magic");

    let w_at = |idx: usize| -> u32 {
        let s: [u8; 4] = bytes[idx * 4..idx * 4 + 4].try_into().unwrap();
        if le {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        }
    };

    let word_count = bytes.len() / 4;
    let raw_ver = w_at(1);
    let version = format!("{}.{}", (raw_ver >> 16) & 0xff, (raw_ver >> 8) & 0xff);
    let bound = w_at(3);
    ensure!(bound <= 4_194_304, "SPIR-V ID bound exceeds limit");

    let mut insns = Vec::new();
    let mut idx = 5usize;
    while idx < word_count {
        let first = w_at(idx);
        let wc = (first >> 16) as usize;
        let op = (first & 0xffff) as u16;
        ensure!(
            wc >= 1 && idx + wc <= word_count,
            "malformed SPIR-V word count"
        );
        let words = (idx..idx + wc).map(&w_at).collect();
        insns.push(SpvInsn { op, words });
        idx += wc;
    }
    Ok((version, bound, insns))
}

pub fn inspect(bytes: &[u8]) -> SpirvReport {
    if bytes.starts_with(DXBC_MAGIC) {
        return match parse_dxbc(bytes) {
            Ok(r) => r,
            Err(e) => SpirvReport {
                status: "failed",
                kind: "dxbc",
                version: String::new(),
                id_bound: 0,
                instruction_count: 0,
                entry_points: Vec::new(),
                dxbc_chunks: Vec::new(),
                message: Some(format!("{e:#}")),
            },
        };
    }

    match decode_spirv_stream(bytes) {
        Ok((version, bound, insns)) => {
            let mut eps = Vec::new();
            for ins in &insns {
                if ins.op == 15 && ins.words.len() >= 4 {
                    // OpEntryPoint Model Id Name...
                    eps.push(SpirvEntryPointInfo {
                        execution_model: exec_model_name(ins.words[1]).to_owned(),
                        id: ins.words[2],
                        name: read_str_words(&ins.words[3..]),
                    });
                }
            }
            SpirvReport {
                status: "complete",
                kind: "spirv",
                version,
                id_bound: bound,
                instruction_count: insns.len(),
                entry_points: eps,
                dxbc_chunks: Vec::new(),
                message: None,
            }
        }
        Err(e) => SpirvReport {
            status: "failed",
            kind: "spirv",
            version: String::new(),
            id_bound: 0,
            instruction_count: 0,
            entry_points: Vec::new(),
            dxbc_chunks: Vec::new(),
            message: Some(format!("{e:#}")),
        },
    }
}

pub fn decompile(bytes: &[u8]) -> Result<SpirvDecompilation> {
    if bytes.starts_with(DXBC_MAGIC) {
        return decompile_dxbc_shader(bytes);
    }

    let (version, _bound, insns) = decode_spirv_stream(bytes)?;
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    let mut member_names: BTreeMap<(u32, u32), String> = BTreeMap::new();
    let mut locations: BTreeMap<u32, u32> = BTreeMap::new();
    let mut bindings: BTreeMap<u32, u32> = BTreeMap::new();
    let mut sets: BTreeMap<u32, u32> = BTreeMap::new();
    let mut builtins: BTreeMap<u32, u32> = BTreeMap::new();
    let mut types: BTreeMap<u32, SpvType> = BTreeMap::new();
    let mut consts: BTreeMap<u32, String> = BTreeMap::new();
    let mut globals: Vec<(u32, u32, u32)> = Vec::new(); // (type_id, id, storage_class)
    let mut entry_points = Vec::new();

    for ins in &insns {
        match ins.op {
            5 if ins.words.len() >= 3 => {
                // OpName Target Name
                let nm = read_str_words(&ins.words[2..]);
                if !nm.is_empty() {
                    names.insert(ins.words[1], nm);
                }
            }
            6 if ins.words.len() >= 4 => {
                // OpMemberName Type Member Name
                let nm = read_str_words(&ins.words[3..]);
                if !nm.is_empty() {
                    member_names.insert((ins.words[1], ins.words[2]), nm);
                }
            }
            15 if ins.words.len() >= 4 => {
                entry_points.push(SpirvEntryPointInfo {
                    execution_model: exec_model_name(ins.words[1]).to_owned(),
                    id: ins.words[2],
                    name: read_str_words(&ins.words[3..]),
                });
            }
            71 if ins.words.len() >= 3 => {
                // OpDecorate Target Decoration [Literals...]
                match (ins.words[2], ins.words.get(3).copied()) {
                    (11, Some(b)) => {
                        builtins.insert(ins.words[1], b);
                    }
                    (30, Some(loc)) => {
                        locations.insert(ins.words[1], loc);
                    }
                    (33, Some(bnd)) => {
                        bindings.insert(ins.words[1], bnd);
                    }
                    (34, Some(ds)) => {
                        sets.insert(ins.words[1], ds);
                    }
                    _ => {}
                }
            }
            19 if ins.words.len() >= 2 => {
                types.insert(ins.words[1], SpvType::Void);
            }
            20 if ins.words.len() >= 2 => {
                types.insert(ins.words[1], SpvType::Bool);
            }
            21 if ins.words.len() >= 4 => {
                types.insert(
                    ins.words[1],
                    SpvType::Int {
                        bits: ins.words[2],
                        signed: ins.words[3] != 0,
                    },
                );
            }
            22 if ins.words.len() >= 3 => {
                types.insert(ins.words[1], SpvType::Float { bits: ins.words[2] });
            }
            23 if ins.words.len() >= 4 => {
                types.insert(
                    ins.words[1],
                    SpvType::Vector {
                        elem: ins.words[2],
                        count: ins.words[3],
                    },
                );
            }
            24 if ins.words.len() >= 4 => {
                types.insert(
                    ins.words[1],
                    SpvType::Matrix {
                        col: ins.words[2],
                        count: ins.words[3],
                    },
                );
            }
            25 if ins.words.len() >= 2 => {
                types.insert(ins.words[1], SpvType::Image);
            }
            26 if ins.words.len() >= 2 => {
                types.insert(ins.words[1], SpvType::Sampler);
            }
            27 if ins.words.len() >= 2 => {
                types.insert(ins.words[1], SpvType::SampledImage);
            }
            28 if ins.words.len() >= 4 => {
                types.insert(
                    ins.words[1],
                    SpvType::Array {
                        elem: ins.words[2],
                        len_id: ins.words[3],
                    },
                );
            }
            30 if ins.words.len() >= 2 => {
                types.insert(ins.words[1], SpvType::Struct(ins.words[2..].to_vec()));
            }
            32 if ins.words.len() >= 4 => {
                types.insert(
                    ins.words[1],
                    SpvType::Pointer {
                        storage: ins.words[2],
                        pointee: ins.words[3],
                    },
                );
            }
            33 if ins.words.len() >= 3 => {
                types.insert(
                    ins.words[1],
                    SpvType::Function {
                        ret: ins.words[2],
                        params: ins.words[3..].to_vec(),
                    },
                );
            }
            41 if ins.words.len() >= 3 => {
                consts.insert(ins.words[2], "true".to_owned());
            }
            42 if ins.words.len() >= 3 => {
                consts.insert(ins.words[2], "false".to_owned());
            }
            43 if ins.words.len() >= 4 => {
                let ty = types.get(&ins.words[1]);
                let formatted = match ty {
                    Some(SpvType::Float { bits: 32 }) => {
                        let f = f32::from_bits(ins.words[3]);
                        if f.fract() == 0.0 {
                            format!("{f:.1}")
                        } else {
                            format!("{f}")
                        }
                    }
                    Some(SpvType::Int { signed: true, .. }) => format!("{}", ins.words[3] as i32),
                    _ => format!("{}", ins.words[3]),
                };
                consts.insert(ins.words[2], formatted);
            }
            44 if ins.words.len() >= 4 => {
                let tn = format_glsl_type(&types, ins.words[1]);
                let elems: Vec<String> = ins.words[3..]
                    .iter()
                    .take(64)
                    .map(|id| consts.get(id).cloned().unwrap_or_else(|| format!("c_{id}")))
                    .collect();
                let rendered = format!("{tn}({})", elems.join(", "));
                let capped = if rendered.len() > 512 {
                    format!("c_{}", ins.words[2])
                } else {
                    rendered
                };
                consts.insert(ins.words[2], capped);
            }
            _ => {}
        }
    }

    // Separate global OpVariables (outside functions) and per-function streams.
    let mut in_func = false;
    let mut functions: Vec<Vec<&SpvInsn>> = Vec::new();
    let mut cur_func: Vec<&SpvInsn> = Vec::new();
    for ins in &insns {
        match ins.op {
            54 if ins.words.len() >= 3 => {
                in_func = true;
                cur_func = vec![ins];
            }
            56 if in_func => {
                cur_func.push(ins);
                functions.push(cur_func);
                cur_func = Vec::new();
                in_func = false;
            }
            59 if !in_func && ins.words.len() >= 4 => {
                globals.push((ins.words[1], ins.words[2], ins.words[3]));
            }
            _ if in_func => cur_func.push(ins),
            _ => {}
        }
    }

    let mut glsl =
        format!("#version 450\n// Decompiled from SPIR-V {version} by Cuts Anything\n\n");
    for (ptr_ty, id, sc) in &globals {
        if let Some(&b) = builtins.get(id) {
            names
                .entry(*id)
                .or_insert_with(|| builtin_name(b).to_owned());
            continue;
        }
        let pointee = match types.get(ptr_ty) {
            Some(SpvType::Pointer { pointee, .. }) => *pointee,
            _ => *ptr_ty,
        };
        let nm = names
            .entry(*id)
            .or_insert_with(|| format!("var_{id}"))
            .clone();
        let sc_kw = storage_class_glsl(*sc);
        let ty_str = format_glsl_type(&types, pointee);
        let mut layout_parts = Vec::new();
        if let Some(loc) = locations.get(id) {
            layout_parts.push(format!("location = {loc}"));
        }
        if let Some(ds) = sets.get(id) {
            layout_parts.push(format!("set = {ds}"));
        }
        if let Some(bnd) = bindings.get(id) {
            layout_parts.push(format!("binding = {bnd}"));
        }
        let layout = if layout_parts.is_empty() {
            String::new()
        } else {
            format!("layout({}) ", layout_parts.join(", "))
        };
        if !sc_kw.is_empty() {
            glsl.push_str(&format!("{layout}{sc_kw} {ty_str} {nm};\n"));
        }
    }
    if !globals.is_empty() {
        glsl.push('\n');
    }

    let ep_names: BTreeMap<u32, String> = entry_points
        .iter()
        .map(|e| (e.id, e.name.clone()))
        .collect();

    for f_insns in functions {
        render_spirv_function(
            &f_insns,
            &ep_names,
            &names,
            &member_names,
            &types,
            &consts,
            &mut glsl,
        );
        glsl.push('\n');
    }

    Ok(SpirvDecompilation {
        version,
        entry_points,
        glsl,
        instruction_count: insns.len(),
    })
}

fn format_glsl_type(types: &BTreeMap<u32, SpvType>, tid: u32) -> String {
    format_glsl_type_depth(types, tid, 0)
}

fn format_glsl_type_depth(types: &BTreeMap<u32, SpvType>, tid: u32, depth: usize) -> String {
    if depth > 16 {
        return format!("t_{tid}");
    }
    match types.get(&tid) {
        Some(SpvType::Void) => "void".to_owned(),
        Some(SpvType::Bool) => "bool".to_owned(),
        Some(SpvType::Int { signed: true, .. }) => "int".to_owned(),
        Some(SpvType::Int { signed: false, .. }) => "uint".to_owned(),
        Some(SpvType::Float { bits: 64 }) => "double".to_owned(),
        Some(SpvType::Float { .. }) => "float".to_owned(),
        Some(SpvType::Vector { elem, count }) => {
            let prefix = match types.get(elem) {
                Some(SpvType::Int { signed: true, .. }) => "i",
                Some(SpvType::Int { signed: false, .. }) => "u",
                Some(SpvType::Bool) => "b",
                _ => "",
            };
            format!("{prefix}vec{count}")
        }
        Some(SpvType::Matrix { col, count }) => {
            let rows = match types.get(col) {
                Some(SpvType::Vector { count: r, .. }) => *r,
                _ => *count,
            };
            if rows == *count {
                format!("mat{count}")
            } else {
                format!("mat{count}x{rows}")
            }
        }
        Some(SpvType::SampledImage) => "sampler2D".to_owned(),
        Some(SpvType::Pointer { pointee, .. }) => {
            format_glsl_type_depth(types, *pointee, depth + 1)
        }
        Some(SpvType::Struct(_)) => format!("struct_{tid}"),
        _ => format!("t_{tid}"),
    }
}

fn glsl_std_450_name(op: u32) -> &'static str {
    match op {
        4 => "abs",
        6 => "sign",
        8 => "floor",
        10 => "ceil",
        11 => "fract",
        13 => "sin",
        14 => "cos",
        26 => "pow",
        27 => "exp",
        28 => "log",
        31 => "sqrt",
        32 => "inversesqrt",
        37 => "fmin",
        38 => "fmin",
        40 => "max",
        41 => "max",
        43 => "clamp",
        46 => "mix",
        49 => "smoothstep",
        50 => "fma",
        66 => "length",
        67 => "distance",
        68 => "cross",
        69 => "normalize",
        71 => "reflect",
        _ => "glsl_ext",
    }
}

fn render_spirv_function(
    insns: &[&SpvInsn],
    ep_names: &BTreeMap<u32, String>,
    names: &BTreeMap<u32, String>,
    member_names: &BTreeMap<(u32, u32), String>,
    types: &BTreeMap<u32, SpvType>,
    consts: &BTreeMap<u32, String>,
    out: &mut String,
) {
    const MAX_GLSL_BYTES: usize = 1024 * 1024;
    if insns.is_empty() || out.len() >= MAX_GLSL_BYTES {
        return;
    }
    let head = insns[0];
    if head.words.len() < 3 {
        return;
    }
    let ret_ty = format_glsl_type(types, head.words[1]);
    let fn_id = head.words[2];
    let fn_name = ep_names
        .get(&fn_id)
        .or_else(|| names.get(&fn_id))
        .cloned()
        .unwrap_or_else(|| format!("func_{fn_id}"));

    let mut params = Vec::new();
    let mut vals: BTreeMap<u32, String> = BTreeMap::new();
    for (id, nm) in names {
        vals.insert(*id, nm.clone());
    }
    for (id, c) in consts {
        vals.insert(*id, c.clone());
    }

    for ins in insns.iter().skip(1) {
        if ins.op == 55 && ins.words.len() >= 3 {
            // OpFunctionParameter ty id
            let pt = format_glsl_type(types, ins.words[1]);
            let pn = names
                .get(&ins.words[2])
                .cloned()
                .unwrap_or_else(|| format!("p_{}", ins.words[2]));
            vals.insert(ins.words[2], pn.clone());
            params.push(format!("{pt} {pn}"));
        }
    }

    out.push_str(&format!("{ret_ty} {fn_name}({}) {{\n", params.join(", ")));

    let val_of = |vals: &BTreeMap<u32, String>, id: u32| -> String {
        vals.get(&id).cloned().unwrap_or_else(|| format!("v_{id}"))
    };

    // Structured SPIR-V block decoder honoring OpSelectionMerge / OpBranchConditional / OpLoopMerge
    let mut blocks: BTreeMap<u32, Vec<&SpvInsn>> = BTreeMap::new();
    let mut block_order = Vec::new();
    let mut cur_label = 0u32;
    for ins in insns.iter().skip(1) {
        if ins.op == 248 && ins.words.len() >= 2 {
            cur_label = ins.words[1];
            if let std::collections::btree_map::Entry::Vacant(slot) = blocks.entry(cur_label) {
                block_order.push(cur_label);
                slot.insert(Vec::new());
            }
        } else if cur_label != 0 && ins.op != 56 {
            if let Some(blk) = blocks.get_mut(&cur_label) {
                blk.push(ins);
            }
        }
    }

    let mut indent = 1usize;
    let mut merge_ends: Vec<(u32, Option<u32>)> = Vec::new(); // (merge_block, optional else_block)
    let mut pending_merge: Option<u32> = None;
    let mut visited_else = BTreeSet::new();

    let store_val = |vals: &mut BTreeMap<u32, String>, id: u32, expr: String| {
        if expr.len() > 256 {
            vals.insert(id, format!("v_{id}"));
        } else {
            vals.insert(id, expr);
        }
    };

    for lbl in block_order {
        if out.len() >= MAX_GLSL_BYTES {
            break;
        }
        if let Some((merge_id, else_id)) = merge_ends.last().copied() {
            if Some(lbl) == else_id && !visited_else.contains(&lbl) {
                visited_else.insert(lbl);
                let pad = "  ".repeat(indent.saturating_sub(1).min(32));
                out.push_str(&format!("{pad}}} else {{\n"));
            } else if lbl == merge_id {
                merge_ends.pop();
                indent = indent.saturating_sub(1);
                let pad = "  ".repeat(indent.min(32));
                out.push_str(&format!("{pad}}}\n"));
            }
        }

        let Some(blk) = blocks.get(&lbl) else {
            continue;
        };
        for ins in blk {
            if out.len() >= MAX_GLSL_BYTES {
                break;
            }
            let pad = "  ".repeat(indent.min(32));
            match ins.op {
                // Extended OpExtInst (GLSL.std.450)
                12 if ins.words.len() >= 5 => {
                    let ext_op = glsl_std_450_name(ins.words[4]);
                    let args: Vec<String> = ins.words[5..]
                        .iter()
                        .take(16)
                        .map(|id| val_of(&vals, *id))
                        .collect();
                    store_val(
                        &mut vals,
                        ins.words[2],
                        format!("{ext_op}({})", args.join(", ")),
                    );
                }
                61 if ins.words.len() >= 4 => {
                    // OpLoad ty id ptr
                    let ptr = val_of(&vals, ins.words[3]);
                    store_val(&mut vals, ins.words[2], ptr);
                }
                62 if ins.words.len() >= 3 => {
                    // OpStore ptr obj
                    let ptr = val_of(&vals, ins.words[1]);
                    let obj = val_of(&vals, ins.words[2]);
                    out.push_str(&format!("{pad}{ptr} = {obj};\n"));
                }
                65 if ins.words.len() >= 4 => {
                    // OpAccessChain ty id base indices...
                    let mut expr = val_of(&vals, ins.words[3]);
                    for &idx_id in ins.words[4..].iter().take(16) {
                        let idx_s = val_of(&vals, idx_id);
                        expr = format!("{expr}[{idx_s}]");
                    }
                    store_val(&mut vals, ins.words[2], expr);
                }
                79 if ins.words.len() >= 5 => {
                    // OpVectorShuffle ty id v1 v2 comps...
                    let v1 = val_of(&vals, ins.words[3]);
                    let mut swiz = String::new();
                    for &c in ins.words[5..].iter().take(16) {
                        swiz.push(match c {
                            0 => 'x',
                            1 => 'y',
                            2 => 'z',
                            3 => 'w',
                            _ => 'x',
                        });
                    }
                    store_val(&mut vals, ins.words[2], format!("{v1}.{swiz}"));
                }
                80 if ins.words.len() >= 4 => {
                    // OpCompositeConstruct
                    let tn = format_glsl_type(types, ins.words[1]);
                    let args: Vec<String> = ins.words[3..]
                        .iter()
                        .take(16)
                        .map(|id| val_of(&vals, *id))
                        .collect();
                    store_val(
                        &mut vals,
                        ins.words[2],
                        format!("{tn}({})", args.join(", ")),
                    );
                }
                81 if ins.words.len() >= 5 => {
                    // OpCompositeExtract ty id composite idx
                    let comp = val_of(&vals, ins.words[3]);
                    let idx = ins.words[4];
                    let sw = match idx {
                        0 => ".x",
                        1 => ".y",
                        2 => ".z",
                        3 => ".w",
                        _ => "",
                    };
                    if sw.is_empty() {
                        store_val(&mut vals, ins.words[2], format!("{comp}[{idx}]"));
                    } else {
                        store_val(&mut vals, ins.words[2], format!("{comp}{sw}"));
                    }
                }
                87 if ins.words.len() >= 4 => {
                    let arg = val_of(&vals, ins.words[3]);
                    let args: Vec<String> = ins.words[4..]
                        .iter()
                        .take(16)
                        .map(|id| val_of(&vals, *id))
                        .collect();
                    store_val(
                        &mut vals,
                        ins.words[2],
                        format!("texture({arg}, {})", args.join(", ")),
                    );
                }
                127 if ins.words.len() >= 4 => {
                    let expr = format!("-{}", val_of(&vals, ins.words[3]));
                    store_val(&mut vals, ins.words[2], expr);
                }
                128 | 129 | 131 | 133 | 136 | 138 | 142 | 144 | 145 if ins.words.len() >= 5 => {
                    let sym = match ins.op {
                        128 | 129 => "+",
                        131 => "-",
                        133 | 142 | 144 | 145 => "*",
                        136 => "/",
                        _ => "+",
                    };
                    let l = val_of(&vals, ins.words[3]);
                    let r = val_of(&vals, ins.words[4]);
                    store_val(&mut vals, ins.words[2], format!("({l} {sym} {r})"));
                }
                148 if ins.words.len() >= 5 => {
                    // OpDot
                    let l = val_of(&vals, ins.words[3]);
                    let r = val_of(&vals, ins.words[4]);
                    store_val(&mut vals, ins.words[2], format!("dot({l}, {r})"));
                }
                168 if ins.words.len() >= 6 => {
                    let cond = val_of(&vals, ins.words[3]);
                    let t = val_of(&vals, ins.words[4]);
                    let f = val_of(&vals, ins.words[5]);
                    store_val(&mut vals, ins.words[2], format!("({cond} ? {t} : {f})"));
                }
                170..=191 if ins.words.len() >= 5 => {
                    let sym = match ins.op {
                        170 | 180 => "==",
                        171 | 182 => "!=",
                        172 | 173 | 184 => ">",
                        174 | 175 | 186 => ">=",
                        176 | 177 | 188 => "<",
                        178 | 179 | 190 => "<=",
                        _ => "==",
                    };
                    let l = val_of(&vals, ins.words[3]);
                    let r = val_of(&vals, ins.words[4]);
                    store_val(&mut vals, ins.words[2], format!("({l} {sym} {r})"));
                }
                194 | 195 | 196 | 197 | 198 | 199 if ins.words.len() >= 5 => {
                    let sym = match ins.op {
                        194 | 196 | 198 => "&",
                        195 => "|",
                        197 => "^",
                        _ => "<<",
                    };
                    let l = val_of(&vals, ins.words[3]);
                    let r = val_of(&vals, ins.words[4]);
                    store_val(&mut vals, ins.words[2], format!("({l} {sym} {r})"));
                }
                247 if ins.words.len() >= 2 => {
                    // OpSelectionMerge
                    pending_merge = Some(ins.words[1]);
                }
                246 if ins.words.len() >= 2 => {
                    // OpLoopMerge
                    pending_merge = Some(ins.words[1]);
                }
                250 if ins.words.len() >= 4 => {
                    // OpBranchConditional cond true_lbl false_lbl
                    let cond = val_of(&vals, ins.words[1]);
                    let t_lbl = ins.words[2];
                    let f_lbl = ins.words[3];
                    out.push_str(&format!("{pad}if ({cond}) {{\n"));
                    indent = (indent + 1).min(32);
                    let merge = pending_merge.take().unwrap_or(f_lbl);
                    let else_opt = if f_lbl != merge { Some(f_lbl) } else { None };
                    merge_ends.push((merge, else_opt));
                    let _ = t_lbl;
                }
                253 => out.push_str(&format!("{pad}return;\n")),
                254 if ins.words.len() >= 2 => {
                    out.push_str(&format!("{pad}return {};\n", val_of(&vals, ins.words[1])));
                }
                _ => {
                    // Handle OpDot (148) or OpFSub (131) / OpFMul (133) explicitly via clear match above; catch-all for any extra math ops
                    if ins.op == 148 && ins.words.len() >= 5 {
                        let l = val_of(&vals, ins.words[3]);
                        let r = val_of(&vals, ins.words[4]);
                        vals.insert(ins.words[2], format!("dot({l}, {r})"));
                    } else if ins.op == 131 && ins.words.len() >= 5 {
                        let l = val_of(&vals, ins.words[3]);
                        let r = val_of(&vals, ins.words[4]);
                        vals.insert(ins.words[2], format!("({l} - {r})"));
                    } else if ins.op == 133 && ins.words.len() >= 5 {
                        let l = val_of(&vals, ins.words[3]);
                        let r = val_of(&vals, ins.words[4]);
                        vals.insert(ins.words[2], format!("({l} * {r})"));
                    } else if ins.op == 184 && ins.words.len() >= 5 {
                        // OpFOrdGreaterThan
                        let l = val_of(&vals, ins.words[3]);
                        let r = val_of(&vals, ins.words[4]);
                        vals.insert(ins.words[2], format!("({l} > {r})"));
                    }
                }
            }
        }
    }

    while let Some((_, _)) = merge_ends.pop() {
        indent = indent.saturating_sub(1);
        out.push_str(&format!("{}}}\n", "  ".repeat(indent)));
    }
    let _ = member_names;
    out.push_str("}\n");
}

#[cfg(test)]
pub(crate) fn build_sample_spirv_fragment() -> Vec<u8> {
    let mut words = vec![
        0x0723_0203u32, // magic LE
        0x0001_0000,    // SPIR-V 1.0
        0,              // generator
        40,             // bound
        0,              // schema
    ];
    let mut push_op = |op: u16, operands: &[u32]| {
        let wc = (1 + operands.len()) as u32;
        words.push((wc << 16) | u32::from(op));
        words.extend_from_slice(operands);
    };
    let str_words = |s: &str| -> Vec<u32> {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b.chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    };

    // ExtInstImport 1 = "GLSL.std.450"
    let mut ext_w = vec![1u32];
    ext_w.extend(str_words("GLSL.std.450"));
    push_op(11, &ext_w);
    // EntryPoint Fragment 4 "main" 8 9 10
    let mut ep_w = vec![4u32, 4];
    ep_w.extend(str_words("main"));
    ep_w.extend_from_slice(&[8, 9, 10]);
    push_op(15, &ep_w);
    // Names
    for (id, nm) in [
        (4, "main"),
        (8, "vNormal"),
        (9, "uLightDir"),
        (10, "fragColor"),
    ] {
        let mut nw = vec![id];
        nw.extend(str_words(nm));
        push_op(5, &nw);
    }
    push_op(71, &[8, 30, 0]); // location 0
    push_op(71, &[9, 30, 1]); // location 1
    push_op(71, &[10, 30, 0]); // location 0 out
    // Types: 2=void, 3=fn(void), 5=float32, 6=vec3, 7=vec4, 11=ptr_in_vec3, 12=ptr_out_vec4, 13=bool
    push_op(19, &[2]);
    push_op(33, &[3, 2]);
    push_op(22, &[5, 32]);
    push_op(23, &[6, 5, 3]);
    push_op(23, &[7, 5, 4]);
    push_op(32, &[11, 1, 6]);
    push_op(32, &[12, 3, 7]);
    push_op(20, &[13]);
    // Constants: 14=0.0f, 15=1.0f, 16=vec4(0.1,0.1,0.1,1.0)
    push_op(43, &[5, 14, 0.0f32.to_bits()]);
    push_op(43, &[5, 15, 1.0f32.to_bits()]);
    push_op(43, &[5, 17, 0.1f32.to_bits()]);
    push_op(44, &[7, 16, 17, 17, 17, 15]);
    // Globals
    push_op(59, &[11, 8, 1]);
    push_op(59, &[11, 9, 1]);
    push_op(59, &[12, 10, 3]);

    // Function main()
    push_op(54, &[2, 4, 0, 3]);
    push_op(248, &[20]); // entry
    push_op(61, &[6, 21, 8]); // Load vNormal
    push_op(61, &[6, 22, 9]); // Load uLightDir
    push_op(148, &[5, 23, 21, 22]); // OpDot -> 23
    push_op(12, &[5, 24, 1, 41, 23, 14]); // GLSL.max(dot, 0.0) -> 24
    push_op(184, &[13, 25, 24, 14]); // OpFOrdGreaterThan(24, 0.0) -> 25
    push_op(247, &[28, 0]); // OpSelectionMerge 28
    push_op(250, &[25, 26, 27]); // OpBranchConditional
    push_op(248, &[26]); // then block
    push_op(80, &[7, 29, 24, 24, 24, 15]); // vec4(ndotl, ndotl, ndotl, 1.0)
    push_op(62, &[10, 29]); // fragColor = vec4(...)
    push_op(249, &[28]);
    push_op(248, &[27]); // else block
    push_op(62, &[10, 16]); // fragColor = ambient
    push_op(249, &[28]);
    push_op(248, &[28]); // merge block
    push_op(253, &[]);
    push_op(56, &[]);

    words.into_iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spirv_decompiler_recovers_glsl_shader() {
        let spv = build_sample_spirv_fragment();
        assert!(is_spirv(&spv));
        let dec = decompile(&spv).unwrap();
        assert!(dec.glsl.contains("#version 450"));
        assert!(dec.glsl.contains("layout(location = 0) in vec3 vNormal;"));
        assert!(dec.glsl.contains("void main()"));
        assert!(dec.glsl.contains("max(dot(vNormal, uLightDir), 0.0)"));
        assert!(
            dec.glsl
                .contains("if ((max(dot(vNormal, uLightDir), 0.0) > 0.0)) {")
        );
        assert!(dec.glsl.contains("fragColor = vec4("));
    }
}

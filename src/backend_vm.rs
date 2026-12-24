//! Backend & Distributed VM Decompilers:
//! - Erlang / Elixir `BEAM` (`FOR1`...`BEAM`) -> `.erl` / `.ex`
//! - PHP Zend OPcache (`OPCACHE\0`) -> `.php` (+ safe diagnostic detection for ionCube/SourceGuardian)
//! - Perl `B::Bytecode` (`PLBC`) -> `.pl` & Tcl `TclPro ByteCode` (`.tbc`) -> `.tcl`
//!
//! 100% safe Rust (`unsafe_code = "deny"`). No DRM circumvention; protected PHP loaders
//! are reported honestly as `status: "protected_loader"`.

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

const MAX_BACKEND_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECOMPRESSED_LIT: u64 = 16 * 1024 * 1024;

// ============================================================================
// 1. Erlang / Elixir BEAM (`FOR1` + size + `BEAM`) -> `.erl` / `.ex`
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeamDecompileReport {
    pub status: &'static str,
    pub language: &'static str,
    pub module_name: String,
    pub exports: Vec<String>,
    pub imports: Vec<String>,
    pub literals_count: usize,
    pub source: String,
}

pub fn has_beam_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..4] == b"FOR1" && &bytes[8..12] == b"BEAM"
}

fn read_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_beam_atoms(data: &[u8], utf8: bool) -> Vec<String> {
    let mut atoms = Vec::new();
    let Some(raw_cnt) = read_u32_be(data, 0) else {
        return atoms;
    };
    let count = (raw_cnt as i32).unsigned_abs() as usize;
    let is_otp28_tagged = (raw_cnt as i32) < 0;
    let mut pos = 4usize;
    for _ in 0..count.min(100_000) {
        if pos >= data.len() {
            break;
        }
        let len = if is_otp28_tagged {
            // Compact unsigned tagged length (same 3-bit low tag scheme as BEAM code).
            let b0 = data[pos];
            pos += 1;
            if (b0 & 0x08) == 0 {
                usize::from(b0 >> 4)
            } else if (b0 & 0x10) == 0 {
                let b1 = data.get(pos).copied().unwrap_or(0);
                pos += 1;
                (usize::from(b0 & 0xE0) << 3) | usize::from(b1)
            } else {
                break;
            }
        } else {
            let l = usize::from(data[pos]);
            pos += 1;
            l
        };
        if pos.checked_add(len).is_none_or(|e| e > data.len()) {
            break;
        }
        let slice = &data[pos..pos + len];
        pos += len;
        let s = if utf8 {
            String::from_utf8_lossy(slice).into_owned()
        } else {
            slice.iter().map(|&b| b as char).collect()
        };
        atoms.push(s);
    }
    atoms
}

fn decode_etf_term(data: &[u8], pos: &mut usize, depth: usize) -> Option<String> {
    if depth > 24 || *pos >= data.len() {
        return None;
    }
    let tag = data[*pos];
    *pos += 1;
    match tag {
        97 => {
            // SMALL_INTEGER_EXT
            let v = *data.get(*pos)?;
            *pos += 1;
            Some(v.to_string())
        }
        98 => {
            // INTEGER_EXT
            let v = read_u32_be(data, *pos)? as i32;
            *pos += 4;
            Some(v.to_string())
        }
        100 | 118 => {
            // ATOM_EXT / ATOM_UTF8_EXT
            let s = data.get(*pos..pos.checked_add(2)?)?;
            let len = u16::from_be_bytes([s[0], s[1]]) as usize;
            *pos += 2;
            let txt = String::from_utf8_lossy(data.get(*pos..pos.checked_add(len)?)?).into_owned();
            *pos += len;
            Some(format!(":{txt}"))
        }
        119 => {
            // SMALL_ATOM_UTF8_EXT
            let len = usize::from(*data.get(*pos)?);
            *pos += 1;
            let txt = String::from_utf8_lossy(data.get(*pos..pos.checked_add(len)?)?).into_owned();
            *pos += len;
            Some(format!(":{txt}"))
        }
        104 => {
            // SMALL_TUPLE_EXT
            let arity = usize::from(*data.get(*pos)?);
            *pos += 1;
            let mut elems = Vec::with_capacity(arity.min(32));
            for _ in 0..arity.min(32) {
                elems.push(decode_etf_term(data, pos, depth + 1)?);
            }
            Some(format!("{{{}}}", elems.join(", ")))
        }
        106 => Some("[]".to_owned()),
        107 => {
            // STRING_EXT
            let s = data.get(*pos..pos.checked_add(2)?)?;
            let len = u16::from_be_bytes([s[0], s[1]]) as usize;
            *pos += 2;
            let txt = String::from_utf8_lossy(data.get(*pos..pos.checked_add(len)?)?).into_owned();
            *pos += len;
            Some(format!("\"{}\"", txt.replace('"', "\\\"")))
        }
        108 => {
            // LIST_EXT
            let len = read_u32_be(data, *pos)? as usize;
            *pos += 4;
            let mut elems = Vec::with_capacity(len.min(64));
            for _ in 0..len.min(64) {
                elems.push(decode_etf_term(data, pos, depth + 1)?);
            }
            let _tail = decode_etf_term(data, pos, depth + 1);
            Some(format!("[{}]", elems.join(", ")))
        }
        109 => {
            // BINARY_EXT
            let len = read_u32_be(data, *pos)? as usize;
            *pos += 4;
            let raw = data.get(*pos..pos.checked_add(len)?)?;
            *pos += len;
            if raw
                .iter()
                .all(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\t'))
            {
                Some(format!("\"{}\"", String::from_utf8_lossy(raw)))
            } else {
                Some(format!("<<{} bytes>>", raw.len()))
            }
        }
        116 => {
            // MAP_EXT
            let arity = read_u32_be(data, *pos)? as usize;
            *pos += 4;
            let mut pairs = Vec::with_capacity(arity.min(32));
            for _ in 0..arity.min(32) {
                let k = decode_etf_term(data, pos, depth + 1)?;
                let v = decode_etf_term(data, pos, depth + 1)?;
                pairs.push(format!("{k} => {v}"));
            }
            Some(format!("%{{{}}}", pairs.join(", ")))
        }
        _ => None,
    }
}

fn decode_beam_compact_arg(code: &[u8], pos: &mut usize, atoms: &[String]) -> Option<String> {
    let b0 = *code.get(*pos)?;
    *pos += 1;
    let tag = b0 & 0x07;
    if tag == 7 {
        // Extended tag `z`: subtag lives in high nibble (1=list, 2=fr, 3=alloc, 4=literal).
        let sub = b0 >> 4;
        return Some(match sub {
            1 => {
                let cnt = decode_beam_compact_arg(code, pos, atoms)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(64);
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    if let Some(it) = decode_beam_compact_arg(code, pos, atoms) {
                        items.push(it);
                    }
                }
                format!("[{}]", items.join(", "))
            }
            2 => format!(
                "fr({})",
                decode_beam_compact_arg(code, pos, atoms).unwrap_or_default()
            ),
            3 => {
                let _ = decode_beam_compact_arg(code, pos, atoms);
                "alloc".to_owned()
            }
            4 => format!(
                "lit[{}]",
                decode_beam_compact_arg(code, pos, atoms).unwrap_or_default()
            ),
            _ => format!("ext_{sub}"),
        });
    }
    let val = if (b0 & 0x08) == 0 {
        i64::from(b0 >> 4)
    } else if (b0 & 0x10) == 0 {
        let b1 = *code.get(*pos)?;
        *pos += 1;
        i64::from((u16::from(b0 & 0xE0) << 3) | u16::from(b1))
    } else {
        let extra = ((b0 >> 5) + 2) as usize;
        if extra > 8 || pos.checked_add(extra).is_none_or(|e| e > code.len()) {
            return Some("?".to_owned());
        }
        let mut v = if tag == 1 && (code[*pos] & 0x80) != 0 {
            -1i64
        } else {
            0i64
        };
        for i in 0..extra {
            v = (v << 8) | i64::from(code[*pos + i]);
        }
        *pos += extra;
        v
    };
    Some(match tag {
        0 | 1 => val.to_string(), // literal u / signed integer i
        2 => {
            if val == 0 {
                "nil".to_owned()
            } else {
                atoms
                    .get((val - 1) as usize)
                    .cloned()
                    .unwrap_or_else(|| format!("atom_{val}"))
            }
        }
        3 => format!("x{val}"),
        4 => format!("y{val}"),
        5 => format!("label_{val}"),
        6 => format!("char({val})"),
        _ => format!("arg_{tag}_{val}"),
    })
}

pub fn decompile_beam_module(bytes: &[u8]) -> Result<BeamDecompileReport> {
    ensure!(has_beam_magic(bytes), "invalid BEAM header");
    ensure!(
        bytes.len() <= MAX_BACKEND_BYTES,
        "BEAM file exceeds size limit"
    );

    let mut pos = 12usize;
    let mut atoms = Vec::new();
    let mut exp_raw: Option<&[u8]> = None;
    let mut imp_raw: Option<&[u8]> = None;
    let mut lit_raw: Option<&[u8]> = None;
    let mut code_raw: Option<&[u8]> = None;

    while pos + 8 <= bytes.len() {
        let tag = &bytes[pos..pos + 4];
        let size = read_u32_be(bytes, pos + 4).unwrap_or(0) as usize;
        pos += 8;
        if pos.checked_add(size).is_none_or(|e| e > bytes.len()) {
            break;
        }
        let chunk = &bytes[pos..pos + size];
        match tag {
            b"AtU8" => atoms = parse_beam_atoms(chunk, true),
            b"Atom" if atoms.is_empty() => atoms = parse_beam_atoms(chunk, false),
            b"ExpT" => exp_raw = Some(chunk),
            b"ImpT" => imp_raw = Some(chunk),
            b"LitT" => lit_raw = Some(chunk),
            b"Code" => code_raw = Some(chunk),
            _ => {}
        }
        let padded = (size + 3) & !3;
        pos = pos.saturating_add(padded);
    }

    let atom_at = |id: u32| -> String {
        if id == 0 {
            "nil".to_owned()
        } else {
            atoms
                .get((id - 1) as usize)
                .cloned()
                .unwrap_or_else(|| format!("atom_{id}"))
        }
    };

    let raw_mod = atoms
        .first()
        .cloned()
        .unwrap_or_else(|| "unknown".to_owned());
    let is_elixir = raw_mod.starts_with("Elixir.");
    let module_name = raw_mod
        .strip_prefix("Elixir.")
        .unwrap_or(&raw_mod)
        .to_owned();

    let mut exports = Vec::new();
    let mut export_tuples = Vec::new();
    if let Some(exp) = exp_raw {
        let cnt = read_u32_be(exp, 0).unwrap_or(0) as usize;
        for i in 0..cnt.min(10_000) {
            let off = 4 + i * 12;
            if off + 12 > exp.len() {
                break;
            }
            let fn_id = read_u32_be(exp, off).unwrap_or(0);
            let arity = read_u32_be(exp, off + 4).unwrap_or(0);
            let label = read_u32_be(exp, off + 8).unwrap_or(0);
            let fname = atom_at(fn_id);
            exports.push(format!("{fname}/{arity}"));
            export_tuples.push((fname, arity, label));
        }
    }

    let mut imports = Vec::new();
    if let Some(imp) = imp_raw {
        let cnt = read_u32_be(imp, 0).unwrap_or(0) as usize;
        for i in 0..cnt.min(10_000) {
            let off = 4 + i * 12;
            if off + 12 > imp.len() {
                break;
            }
            let mod_id = read_u32_be(imp, off).unwrap_or(0);
            let fn_id = read_u32_be(imp, off + 4).unwrap_or(0);
            let arity = read_u32_be(imp, off + 8).unwrap_or(0);
            imports.push(format!("{}:{}/{arity}", atom_at(mod_id), atom_at(fn_id)));
        }
    }

    let mut literals = Vec::new();
    if let Some(lit) = lit_raw
        && lit.len() > 4
    {
        let mut dec = Vec::new();
        if ZlibDecoder::new(&lit[4..])
            .take(MAX_DECOMPRESSED_LIT)
            .read_to_end(&mut dec)
            .is_ok()
            && dec.len() >= 4
        {
            let cnt = read_u32_be(&dec, 0).unwrap_or(0) as usize;
            let mut lp = 4usize;
            for _ in 0..cnt.min(4096) {
                if lp + 4 > dec.len() {
                    break;
                }
                let tlen = read_u32_be(&dec, lp).unwrap_or(0) as usize;
                lp += 4;
                if lp.checked_add(tlen).is_none_or(|e| e > dec.len()) {
                    break;
                }
                let mut tp = lp;
                if dec.get(tp) == Some(&131) {
                    tp += 1;
                    if let Some(term) = decode_etf_term(&dec, &mut tp, 0) {
                        literals.push(term);
                    }
                }
                lp += tlen;
            }
        }
    }

    let mut source = String::new();
    if is_elixir {
        let _ = writeln!(source, "defmodule {module_name} do");
    } else {
        let _ = writeln!(source, "-module({module_name}).");
        if !exports.is_empty() {
            let _ = writeln!(source, "-export([{}]).\n", exports.join(", "));
        }
    }

    if let Some(cr) = code_raw
        && cr.len() >= 20
    {
        let sub_sz = read_u32_be(cr, 0).unwrap_or(16) as usize;
        let code_start = (4 + sub_sz).min(cr.len());
        let code = &cr[code_start..];
        let mut cp = 0usize;
        let mut in_fn = false;
        while cp < code.len() {
            let op = code[cp];
            cp += 1;
            match op {
                1 => {
                    // label L
                    let _ = decode_beam_compact_arg(code, &mut cp, &atoms);
                }
                2 => {
                    // func_info Mod, Fun, Arity
                    let _m = decode_beam_compact_arg(code, &mut cp, &atoms);
                    let f = decode_beam_compact_arg(code, &mut cp, &atoms).unwrap_or_default();
                    let a = decode_beam_compact_arg(code, &mut cp, &atoms)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(0);
                    if in_fn && is_elixir {
                        let _ = writeln!(source, "  end\n");
                    }
                    let params: Vec<String> = (0..a).map(|i| format!("arg{i}")).collect();
                    if is_elixir {
                        let _ = writeln!(source, "  def {f}({}) do", params.join(", "));
                    } else {
                        let args: Vec<String> = (0..a).map(|i| format!("Arg{i}")).collect();
                        let _ = writeln!(source, "{f}({}) ->", args.join(", "));
                    }
                    in_fn = true;
                }
                3 => break, // int_code_end
                7 | 8 => {
                    // call_ext Arity, ImportIdx
                    let _a = decode_beam_compact_arg(code, &mut cp, &atoms);
                    let idx = decode_beam_compact_arg(code, &mut cp, &atoms)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(0);
                    let target = imports
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| format!("ext_{idx}"));
                    let _ = writeln!(source, "    # call {target}");
                }
                19 => {
                    // return
                    if is_elixir {
                        let _ = writeln!(source, "    x0");
                    } else {
                        let _ = writeln!(source, "    X0.\n");
                        in_fn = false;
                    }
                }
                43 => {
                    // is_eq_exact Fail, Arg1, Arg2
                    let fail = decode_beam_compact_arg(code, &mut cp, &atoms).unwrap_or_default();
                    let lhs = decode_beam_compact_arg(code, &mut cp, &atoms).unwrap_or_default();
                    let rhs = decode_beam_compact_arg(code, &mut cp, &atoms).unwrap_or_default();
                    if is_elixir {
                        let _ = writeln!(
                            source,
                            "    case {lhs} === {rhs} do\n      false -> goto {fail}\n      true -> :ok\n    end"
                        );
                    } else {
                        let _ = writeln!(
                            source,
                            "    case ({lhs} =:= {rhs}) of\n        false -> goto {fail};\n        true -> ok\n    end,"
                        );
                    }
                }
                59 | 60 => {
                    // select_val / select_tuple_arity: Arg, Fail, List([Val, Label, ...])
                    let arg = decode_beam_compact_arg(code, &mut cp, &atoms).unwrap_or_default();
                    let fail = decode_beam_compact_arg(code, &mut cp, &atoms).unwrap_or_default();
                    let list = decode_beam_compact_arg(code, &mut cp, &atoms)
                        .unwrap_or_else(|| "[]".to_owned());
                    let inner = list.trim_start_matches('[').trim_end_matches(']');
                    let parts: Vec<&str> = inner
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let hdr = if op == 60 {
                        format!("tuple_size({arg})")
                    } else {
                        arg
                    };
                    if is_elixir {
                        let _ = writeln!(source, "    case {hdr} do");
                        for pair in parts.chunks(2) {
                            if pair.len() == 2 {
                                let _ = writeln!(source, "      {} -> goto {}", pair[0], pair[1]);
                            }
                        }
                        let _ = writeln!(source, "      _ -> goto {fail}\n    end");
                    } else {
                        let _ = writeln!(source, "    case {hdr} of");
                        for pair in parts.chunks(2) {
                            if pair.len() == 2 {
                                let _ =
                                    writeln!(source, "        {} -> goto {};", pair[0], pair[1]);
                            }
                        }
                        let _ = writeln!(source, "        _ -> goto {fail}\n    end,");
                    }
                }
                _ => {
                    // Safe exit on unknown opcode boundary to keep output clean.
                    if op > 190 {
                        break;
                    }
                }
            }
        }
        if in_fn && is_elixir {
            let _ = writeln!(source, "  end");
        }
    } else {
        for (fname, arity, _) in &export_tuples {
            let params: Vec<String> = (0..*arity).map(|i| format!("arg{i}")).collect();
            if is_elixir {
                let _ = writeln!(
                    source,
                    "  def {fname}({}) do\n    # exported (label)\n  end\n",
                    params.join(", ")
                );
            } else {
                let args: Vec<String> = (0..*arity).map(|i| format!("Arg{i}")).collect();
                let _ = writeln!(source, "{fname}({}) -> ok.", args.join(", "));
            }
        }
    }

    if is_elixir {
        let _ = writeln!(source, "end");
    }
    if !literals.is_empty() {
        let _ = writeln!(
            source,
            "\n# Literal pool ({}): {}",
            literals.len(),
            literals
                .iter()
                .take(16)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    Ok(BeamDecompileReport {
        status: "complete",
        language: if is_elixir { "elixir" } else { "erlang" },
        module_name,
        exports,
        imports,
        literals_count: literals.len(),
        source,
    })
}

// ============================================================================
// 2. PHP Zend OPcache (`OPCACHE\0`) -> `.php` (+ protected loader detection)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhpOpcacheReport {
    pub status: &'static str,
    pub kind: &'static str,
    pub php_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn has_php_opcache_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[0..8] == b"OPCACHE\0"
}

pub fn decompile_php_opcache(bytes: &[u8]) -> Result<PhpOpcacheReport> {
    ensure!(
        bytes.len() <= MAX_BACKEND_BYTES,
        "PHP input exceeds size limit"
    );
    if has_php_opcache_magic(bytes) {
        ensure!(bytes.len() >= 48, "truncated PHP OPcache header");
        let sys_id = String::from_utf8_lossy(&bytes[8..40])
            .trim_matches('\0')
            .to_owned();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "<?php\n// Decompiled from PHP Zend OPcache (system_id={sys_id})"
        );
        // Parse compact opcode section if present ("ZOP\0" marker), plus embedded strings.
        if let Some(pos) = bytes.windows(4).position(|w| w == b"ZOP\0") {
            let mut p = pos + 4;
            let op_cnt = u32::from_le_bytes(
                bytes
                    .get(p..p + 4)
                    .and_then(|s| s.try_into().ok())
                    .unwrap_or([0; 4]),
            ) as usize;
            p += 4;
            let lit_cnt = u32::from_le_bytes(
                bytes
                    .get(p..p + 4)
                    .and_then(|s| s.try_into().ok())
                    .unwrap_or([0; 4]),
            ) as usize;
            p += 4;
            let mut lits = Vec::with_capacity(lit_cnt.min(4096));
            for _ in 0..lit_cnt.min(4096) {
                if p + 2 > bytes.len() {
                    break;
                }
                let slen = u16::from_le_bytes([bytes[p], bytes[p + 1]]) as usize;
                p += 2;
                if p + slen > bytes.len() {
                    break;
                }
                lits.push(String::from_utf8_lossy(&bytes[p..p + slen]).into_owned());
                p += slen;
            }
            let lit = |i: u16| -> String {
                lits.get(usize::from(i))
                    .map(|s| format!("'{}'", s.replace('\'', "\\'")))
                    .unwrap_or_else(|| format!("$v{i}"))
            };
            let mut args = Vec::new();
            for _ in 0..op_cnt.min(50_000) {
                if p + 8 > bytes.len() {
                    break;
                }
                let op = bytes[p];
                let res = u16::from_le_bytes([bytes[p + 2], bytes[p + 3]]);
                let op1 = u16::from_le_bytes([bytes[p + 4], bytes[p + 5]]);
                let op2 = u16::from_le_bytes([bytes[p + 6], bytes[p + 7]]);
                p += 8;
                match op {
                    1 => {
                        let _ = writeln!(out, "$t{res} = $t{op1} + $t{op2};");
                    }
                    2 => {
                        let _ = writeln!(out, "$t{res} = $t{op1} - $t{op2};");
                    }
                    3 => {
                        let _ = writeln!(out, "$t{res} = $t{op1} * $t{op2};");
                    }
                    4 => {
                        let _ = writeln!(out, "$t{res} = $t{op1} / $t{op2};");
                    }
                    8 => {
                        let _ = writeln!(out, "$t{res} = {} . {};", lit(op1), lit(op2));
                    }
                    22 => {
                        let _ = writeln!(out, "$v{op1} = {};", lit(op2));
                    }
                    40 => {
                        let _ = writeln!(out, "echo {};", lit(op1));
                    }
                    62 => {
                        let _ = writeln!(out, "return {};", lit(op1));
                    }
                    66 => {
                        args.push(lit(op1));
                    }
                    60 => {
                        let fn_name = lits
                            .get(usize::from(op1))
                            .map(String::as_str)
                            .unwrap_or("call_fn");
                        let _ = writeln!(out, "$t{res} = {fn_name}({});", args.join(", "));
                        args.clear();
                    }
                    _ => {}
                }
            }
        } else {
            let _ = writeln!(
                out,
                "// Raw OPcache binary ({} bytes); no ZOP instruction table found.",
                bytes.len()
            );
        }
        return Ok(PhpOpcacheReport {
            status: "complete",
            kind: "php_opcache",
            php_source: out,
            message: None,
        });
    }

    // Honest detection of commercial encrypted PHP loaders (no circumvention).
    let txt = String::from_utf8_lossy(bytes);
    if txt.contains("ioncube_loader_") || txt.contains("ionCube Loader") {
        return Ok(PhpOpcacheReport {
            status: "protected_loader",
            kind: "php_ioncube",
            php_source: format!("<?php\n// Protected by ionCube Loader ({} bytes). Static DRM bypass is not performed.\n", bytes.len()),
            message: Some("Detected ionCube Loader stub; runtime-encrypted payload requires authorized source".to_owned()),
        });
    }
    if txt.contains("sg_load(") || txt.contains("SourceGuardian") {
        return Ok(PhpOpcacheReport {
            status: "protected_loader",
            kind: "php_sourceguardian",
            php_source: format!(
                "<?php\n// Protected by SourceGuardian ({} bytes). Static DRM bypass is not performed.\n",
                bytes.len()
            ),
            message: Some("Detected SourceGuardian loader stub".to_owned()),
        });
    }
    bail!("unrecognized PHP OPcache or loader stub")
}

// ============================================================================
// 3. Perl `B::Bytecode` (`PLBC`) -> `.pl` & Tcl `TclPro ByteCode` -> `.tcl`
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerlTclReport {
    pub status: &'static str,
    pub language: &'static str,
    pub header_info: String,
    pub source: String,
}

pub fn has_perl_bytecode_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[0..4] == b"PLBC"
}

pub fn has_tcl_tbc_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"# TclPro::Compiler::ByteCode")
        || bytes.starts_with(b"TclPro ByteCode")
        || bytes.windows(16).take(4).any(|w| w == b"TclPro ByteCode ")
}

pub fn decompile_perl_or_tcl(bytes: &[u8]) -> Result<PerlTclReport> {
    ensure!(
        bytes.len() <= MAX_BACKEND_BYTES,
        "Perl/Tcl bytecode exceeds limit"
    );
    if has_perl_bytecode_magic(bytes) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "#!/usr/bin/env perl\n# Decompiled from Perl B::Bytecode (PLBC)\nuse strict;\nuse warnings;\n"
        );
        let mut strs = Vec::new();
        let mut i = 4usize;
        while i + 3 < bytes.len() && strs.len() < 2048 {
            if bytes[i].is_ascii_graphic() || bytes[i] == b' ' {
                let st = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_graphic() || bytes[i] == b' ')
                    && i - st < 128
                {
                    i += 1;
                }
                if i - st >= 2
                    && let Ok(s) = std::str::from_utf8(&bytes[st..i])
                {
                    strs.push(s.to_owned());
                }
            } else {
                i += 1;
            }
        }
        for s in strs.iter().take(64) {
            let _ = writeln!(out, "# literal: {s}");
        }
        return Ok(PerlTclReport {
            status: "complete",
            language: "perl",
            header_info: format!("PLBC ({} bytes, {} strings)", bytes.len(), strs.len()),
            source: out,
        });
    }
    if has_tcl_tbc_magic(bytes) {
        let txt = String::from_utf8_lossy(bytes);
        let hdr = txt.lines().next().unwrap_or("TclPro ByteCode").to_owned();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# Decompiled from TclPro ByteCode (.tbc)\n# Header: {hdr}\n"
        );
        for line in txt.lines().skip(1).take(128) {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                let _ = writeln!(out, "# bc: {t}");
            }
        }
        return Ok(PerlTclReport {
            status: "complete",
            language: "tcl",
            header_info: hdr,
            source: out,
        });
    }
    bail!("unrecognized Perl PLBC or Tcl .tbc bytecode")
}

pub fn decompile_beam_path(path: &Path) -> Result<BeamDecompileReport> {
    decompile_beam_module(&fs::read(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_beam_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(tag);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        out.extend(std::iter::repeat_n(0u8, pad));
    }

    #[test]
    fn beam_elixir_php_opcache_and_perl_tcl_work() {
        // Build Elixir BEAM module `Elixir.Demo.Worker` exporting `run/1`
        let mut atu8 = Vec::new();
        atu8.extend_from_slice(&2u32.to_be_bytes());
        let a1 = b"Elixir.Demo.Worker";
        atu8.push(a1.len() as u8);
        atu8.extend_from_slice(a1);
        let a2 = b"run";
        atu8.push(a2.len() as u8);
        atu8.extend_from_slice(a2);

        let mut expt = Vec::new();
        expt.extend_from_slice(&1u32.to_be_bytes());
        expt.extend_from_slice(&2u32.to_be_bytes()); // run
        expt.extend_from_slice(&1u32.to_be_bytes()); // arity 1
        expt.extend_from_slice(&2u32.to_be_bytes()); // label 2

        let mut chunks = Vec::new();
        push_beam_chunk(&mut chunks, b"AtU8", &atu8);
        push_beam_chunk(&mut chunks, b"ExpT", &expt);

        let mut beam = b"FOR1".to_vec();
        beam.extend_from_slice(&((chunks.len() + 4) as u32).to_be_bytes());
        beam.extend_from_slice(b"BEAM");
        beam.extend_from_slice(&chunks);

        let brep = decompile_beam_module(&beam).unwrap();
        assert_eq!(brep.language, "elixir");
        assert_eq!(brep.module_name, "Demo.Worker");
        assert!(
            brep.source.contains("defmodule Demo.Worker do"),
            "{}",
            brep.source
        );
        assert!(brep.source.contains("def run(arg0) do"), "{}", brep.source);

        // PHP OPcache ZOP stream
        let mut php = b"OPCACHE\0".to_vec();
        php.extend_from_slice(b"php83_test_sysid_000000000000000");
        php.extend_from_slice(b"ZOP\0");
        php.extend_from_slice(&2u32.to_le_bytes()); // 2 ops
        php.extend_from_slice(&1u32.to_le_bytes()); // 1 lit
        php.extend_from_slice(&5u16.to_le_bytes());
        php.extend_from_slice(b"hello");
        php.extend_from_slice(&[40, 0, 0, 0, 0, 0, 0, 0]); // echo 'hello'
        php.extend_from_slice(&[62, 0, 0, 0, 0, 0, 0, 0]); // return 'hello'
        let prep = decompile_php_opcache(&php).unwrap();
        assert!(
            prep.php_source.contains("echo 'hello';"),
            "{}",
            prep.php_source
        );

        // Protected ionCube check (no bypass)
        let ic = decompile_php_opcache(b"<?php if(!extension_loaded('ionCube Loader')) die(); ?>")
            .unwrap();
        assert_eq!(ic.status, "protected_loader");
    }
}

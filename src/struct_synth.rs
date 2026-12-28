//! Whole-Program Stripped Struct & VTable Synthesizer (`cuts struct-synth`).
//!
//! Recovers merged C `typedef struct` layouts and polymorphic vtables across `.c` pseudocode
//! and stripped native PE/ELF/Mach-O binaries by tracking `*(TYPE *)(ptr + 0xOFF)` accesses,
//! propagating field usage across call edges (fixed-point bounded to 4 passes), inserting
//! explicit `_pad_0xHH` byte gaps, and emitting `synthesized_structs.h` +
//! `STRUCT_SYNTH_REPORT.md`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls. Zero untrusted execution.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use crate::store;

const MAX_FUNCTIONS_CAP: usize = 256;
const MAX_PROPAGATION_PASSES: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesizedField {
    pub offset: u64,
    pub c_type: String,
    pub size_bytes: u64,
    pub name: String,
    pub observed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesizedStruct {
    pub name: String,
    pub total_size_bytes: u64,
    pub source_functions: Vec<String>,
    pub fields: Vec<SynthesizedField>,
    pub is_vtable: bool,
    pub c_typedef: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructSynthReport {
    pub status: &'static str,
    pub input_kind: &'static str,
    pub functions_analyzed: usize,
    pub structs_synthesized: usize,
    pub vtables_synthesized: usize,
    pub cross_call_merges: usize,
    pub structs: Vec<SynthesizedStruct>,
    pub written_files: Vec<String>,
}

#[derive(Debug, Default, Clone)]
struct FieldHint {
    c_type: String,
    size_bytes: u64,
    count: usize,
}

#[derive(Debug, Default)]
struct FnUsage {
    name: String,
    params: Vec<String>,
    /// param_or_var -> (offset -> FieldHint)
    accesses: BTreeMap<String, BTreeMap<u64, FieldHint>>,
    /// (callee_name, Vec<arg_ident>)
    calls: Vec<(String, Vec<String>)>,
    /// vtable_slot_offsets observed via double-deref `*( *(ptr) + 0xOFF )`
    vtable_slots: BTreeMap<String, BTreeSet<u64>>,
}

fn c_type_size(ty: &str) -> u64 {
    let t = ty.trim();
    if t.contains('*') {
        8
    } else if matches!(t, "uint8_t" | "int8_t" | "char" | "bool" | "unsigned char") {
        1
    } else if matches!(t, "uint16_t" | "int16_t" | "short" | "unsigned short") {
        2
    } else if matches!(t, "uint32_t" | "int32_t" | "int" | "unsigned int" | "float") {
        4
    } else {
        8
    }
}

fn parse_hex_or_dec(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn split_c_functions(raw_c: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut buf = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut depth = 0i32;

    for line in raw_c.lines() {
        let t = line.trim();
        if cur_name.is_none() {
            if t.ends_with('{')
                && t.contains('(')
                && t.contains(')')
                && !t.starts_with("if ")
                && !t.starts_with("for ")
                && !t.starts_with("while ")
                && !t.starts_with("switch ")
                && !t.starts_with("struct ")
            {
                let open = t.find('(').unwrap();
                let before = t[..open].trim();
                let fname = before
                    .split_whitespace()
                    .last()
                    .unwrap_or("func")
                    .trim_start_matches('*')
                    .to_owned();
                if is_ident(&fname) {
                    cur_name = Some(fname);
                    depth = 1;
                    buf.push(line.to_owned());
                }
            }
            continue;
        }
        buf.push(line.to_owned());
        for ch in t.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        if depth <= 0 {
            if let Some(name) = cur_name.take() {
                out.push((name, buf.join("\n")));
            }
            buf.clear();
            depth = 0;
        }
    }
    if out.is_empty() && !raw_c.trim().is_empty() {
        out.push(("entry_fn".to_owned(), raw_c.to_owned()));
    }
    out
}

fn extract_param_names(body: &str) -> Vec<String> {
    let Some(sig) = body.lines().find(|l| l.contains('(') && l.contains(')')) else {
        return Vec::new();
    };
    let (Some(o), Some(c)) = (sig.find('('), sig.rfind(')')) else {
        return Vec::new();
    };
    let inner = sig[o + 1..c].trim();
    if inner.is_empty() || inner == "void" {
        return Vec::new();
    }
    let mut params = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        let tok = p
            .split(|ch: char| ch.is_ascii_whitespace() || ch == '*')
            .rfind(|t| !t.is_empty())
            .unwrap_or("");
        if is_ident(tok) {
            params.push(tok.to_owned());
        }
    }
    params
}

fn scan_deref_offsets(line: &str, usage: &mut FnUsage) {
    // Match `*(TYPE *)(BASE + 0xOFF)` and `*(TYPE*)(BASE + 0xOFF)`.
    let mut cur = 0usize;
    while let Some(rel) = line[cur..].find("*(") {
        let pos = cur + rel;
        let after = &line[pos + 2..];
        cur = pos + 2;
        let Some(ty_end) = after.find(')') else {
            break;
        };
        let ty_raw = after[..ty_end].trim();
        let Some(ty_base) = ty_raw.strip_suffix('*').map(str::trim) else {
            continue;
        };
        if ty_base.is_empty() || ty_base.len() > 32 {
            continue;
        }
        let rest = after[ty_end + 1..].trim_start();
        if let Some(inner) = rest.strip_prefix('(')
            && let Some(expr_end) = inner.find(')')
        {
            let expr = inner[..expr_end].trim();
            if let Some((base_raw, off_raw)) = expr.split_once('+') {
                let base = base_raw.trim();
                if is_ident(base)
                    && !matches!(base, "rsp" | "rbp" | "sp" | "rip" | "esp" | "ebp")
                    && let Some(off) = parse_hex_or_dec(off_raw)
                    && off <= 0x4000
                {
                    let c_ty = if ty_base.starts_with("void") {
                        "void *".to_owned()
                    } else {
                        ty_base.to_owned()
                    };
                    let sz = c_type_size(&c_ty);
                    let entry = usage
                        .accesses
                        .entry(base.to_owned())
                        .or_default()
                        .entry(off)
                        .or_insert_with(|| FieldHint {
                            c_type: c_ty.clone(),
                            size_bytes: sz,
                            count: 0,
                        });
                    entry.count += 1;
                    if sz > entry.size_bytes {
                        entry.c_type = c_ty;
                        entry.size_bytes = sz;
                    }
                }
            } else if is_ident(expr)
                && !matches!(expr, "rsp" | "rbp" | "sp" | "rip" | "esp" | "ebp")
            {
                let c_ty = if ty_base.starts_with("void") {
                    "void *".to_owned()
                } else {
                    ty_base.to_owned()
                };
                let sz = c_type_size(&c_ty);
                let entry = usage
                    .accesses
                    .entry(expr.to_owned())
                    .or_default()
                    .entry(0)
                    .or_insert_with(|| FieldHint {
                        c_type: c_ty,
                        size_bytes: sz,
                        count: 0,
                    });
                entry.count += 1;
            }
        }
    }
    // Detect vtable pattern `(*(*(void **)(ptr)) + 0xOFF)` or `vtable` deref `*(ptr->vtable + 0xOFF)`
    if let Some(vt_pos) = line.find("vtable")
        && let Some(plus_rel) = line[vt_pos..].find("+ 0x")
    {
        let off_s = &line[vt_pos + plus_rel + 2..];
        let hlen = off_s
            .bytes()
            .skip(2)
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        if hlen > 0
            && let Some(off) = parse_hex_or_dec(&off_s[..2 + hlen])
            && off <= 0x1000
            && off % 8 == 0
        {
            usage
                .vtable_slots
                .entry("vtable".to_owned())
                .or_default()
                .insert(off);
        }
    }
    // Direct double-deref `**ptr + 0xOFF` or `(*(uintptr_t*)ptr) + 0xOFF`
    if (line.contains("(*(") || line.contains("(**"))
        && let Some(plus_rel) = line.find(" + 0x")
    {
        let after = &line[plus_rel + 3..];
        let hlen = after
            .bytes()
            .skip(2)
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        if hlen > 0
            && let Some(off) = parse_hex_or_dec(&after[..2 + hlen])
            && off <= 0x800
            && off % 8 == 0
            && (line.contains("(**") || line.contains("(*)("))
        {
            let target = usage
                .params
                .first()
                .cloned()
                .unwrap_or_else(|| "this".to_owned());
            usage.vtable_slots.entry(target).or_default().insert(off);
        }
    }
}

fn scan_calls(line: &str, known_fns: &BTreeSet<String>, usage: &mut FnUsage) {
    let t = line.trim();
    if t.ends_with('{') || t.starts_with("//") || t.starts_with("/*") {
        return;
    }
    let bytes = t.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &t[start..i];
            if known_fns.contains(ident)
                && ident != usage.name
                && bytes.get(i) == Some(&b'(')
                && let Some(end_rel) = t[i + 1..].find(')')
            {
                let args_s = &t[i + 1..i + 1 + end_rel];
                let args: Vec<String> = args_s
                    .split(',')
                    .map(|a| a.trim().trim_start_matches('&').trim().to_owned())
                    .collect();
                usage.calls.push((ident.to_owned(), args));
                i = i + 1 + end_rel + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn render_struct_typedef(name: &str, fields: &[SynthesizedField], is_vtable: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "typedef struct {name} {{");
    let mut cursor = 0u64;
    for f in fields {
        if f.offset > cursor {
            let gap = f.offset - cursor;
            let _ = writeln!(out, "    uint8_t _pad_0x{cursor:x}[0x{gap:x}];");
        }
        if is_vtable {
            let _ = writeln!(
                out,
                "    uintptr_t (*{})(void *self); /* +0x{:x} (hits: {}) */",
                f.name, f.offset, f.observed_count
            );
        } else {
            let _ = writeln!(
                out,
                "    {} {}; /* +0x{:x} (hits: {}) */",
                f.c_type, f.name, f.offset, f.observed_count
            );
        }
        cursor = f.offset.saturating_add(f.size_bytes.max(1));
    }
    let _ = writeln!(out, "}} {name};");
    out
}

fn render_synth_markdown(rep: &StructSynthReport) -> String {
    let mut out = format!(
        "# Synthesized Structs & VTables\n\n- Input kind: `{}`\n- Functions analyzed: `{}`\n- Structs synthesized: `{}`\n- VTables synthesized: `{}`\n- Cross-call merges: `{}`\n\n",
        rep.input_kind,
        rep.functions_analyzed,
        rep.structs_synthesized,
        rep.vtables_synthesized,
        rep.cross_call_merges
    );
    for s in &rep.structs {
        let _ = writeln!(
            out,
            "## `{}` ({} bytes, sources: `{}`)\n\n```c\n{}```\n",
            s.name,
            s.total_size_bytes,
            s.source_functions.join(", "),
            s.c_typedef
        );
    }
    out
}

/// Synthesize merged stripped struct layouts & vtables from a `.c` file or native binary.
pub fn synthesize_structs_path(
    input_path: &Path,
    out_dir: Option<&Path>,
    max_functions: usize,
) -> Result<StructSynthReport> {
    let max_fns = max_functions.clamp(1, MAX_FUNCTIONS_CAP);
    let raw_bytes =
        fs::read(input_path).with_context(|| format!("read {}", input_path.display()))?;
    let is_c_text = input_path
        .extension()
        .is_some_and(|e| matches!(e.to_str(), Some("c" | "C" | "h" | "H" | "txt")));

    let (input_kind, fn_sources): (&'static str, Vec<(String, String)>) = if is_c_text
        || object::File::parse(raw_bytes.as_slice()).is_err()
    {
        let txt = String::from_utf8_lossy(&raw_bytes);
        let fns = split_c_functions(&txt).into_iter().take(max_fns).collect();
        ("c_source", fns)
    } else {
        let td = crate::oss_resolver::create_scoped_temp_dir("struct_synth")?;
        let store_dir = td.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let snap = store::snapshot_input(input_path, &store_dir, store::default_max_input_bytes())?;
        let bid = snap.binary_id.clone();
        let open = || {
            let p = store::open_snapshot(&store_dir, &bid)?;
            let opened = crate::lookup::open_image_in_store(&store_dir, &bid)?;
            Ok((p, opened))
        };
        let cache = IndexCache::default();
        let mut session = Session::new(&store_dir, &bid, &open);
        session.cache = Some(&cache);
        session.budget = Budget::unbounded();
        let mut collected = Vec::new();
        if let Ok(Ok(idx)) = session.functions(0, 1) {
            let scan = idx.len().min(max_fns.saturating_mul(2).saturating_add(16));
            for ord in 0..scan {
                if collected.len() >= max_fns {
                    break;
                }
                let f = idx.function(ord);
                let va = f.address;
                let nm = idx
                    .function_name(&f)
                    .map(|n| n.name.to_owned())
                    .unwrap_or_else(|| format!("sub_{va:x}"));
                if let Ok(val) = onecall::decompile(
                    &session,
                    &Subject::Address(va),
                    DecompileOptions {
                        offset: 0,
                        max_bytes: onecall::MAX_DECOMPILE_BYTES,
                        with_evidence: false,
                        compact_evidence: false,
                        assume_entry: false,
                        tables_first: false,
                    },
                ) && let Some(pseudo) = val["pseudocode"].as_str()
                {
                    collected.push((nm, pseudo.to_owned()));
                }
            }
        }
        ("native_binary", collected)
    };

    let known_fns: BTreeSet<String> = fn_sources.iter().map(|(n, _)| n.clone()).collect();
    let mut usages: BTreeMap<String, FnUsage> = BTreeMap::new();
    for (fname, body) in &fn_sources {
        let mut u = FnUsage {
            name: fname.clone(),
            params: extract_param_names(body),
            ..FnUsage::default()
        };
        for line in body.lines() {
            scan_deref_offsets(line, &mut u);
            scan_calls(line, &known_fns, &mut u);
        }
        usages.insert(fname.clone(), u);
    }

    // Cross-call parameter propagation (fixed-point, bounded).
    let mut cross_call_merges = 0usize;
    let fn_keys: Vec<String> = usages.keys().cloned().collect();
    for _ in 0..MAX_PROPAGATION_PASSES {
        let mut changed = false;
        for caller_name in &fn_keys {
            let calls = usages[caller_name].calls.clone();
            for (callee_name, args) in calls {
                let Some(callee) = usages.get(&callee_name) else {
                    continue;
                };
                let callee_params = callee.params.clone();
                let mut to_merge: Vec<(String, u64, FieldHint)> = Vec::new();
                for (arg_idx, arg_nm) in args.iter().enumerate() {
                    if let Some(cp) = callee_params.get(arg_idx)
                        && let Some(cfields) = callee.accesses.get(cp)
                        && is_ident(arg_nm)
                    {
                        for (&off, fh) in cfields {
                            to_merge.push((arg_nm.clone(), off, fh.clone()));
                        }
                    }
                }
                if let Some(caller_u) = usages.get_mut(caller_name) {
                    for (arg_nm, off, fh) in to_merge {
                        let fentry = caller_u.accesses.entry(arg_nm).or_default();
                        match fentry.get_mut(&off) {
                            Some(existing) => {
                                if fh.size_bytes > existing.size_bytes {
                                    existing.c_type = fh.c_type;
                                    existing.size_bytes = fh.size_bytes;
                                    changed = true;
                                    cross_call_merges += 1;
                                }
                            }
                            None => {
                                fentry.insert(off, fh);
                                changed = true;
                                cross_call_merges += 1;
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Deduplicate identical offset-set layouts into canonical structs.
    let mut layout_groups: BTreeMap<Vec<u64>, (BTreeMap<u64, FieldHint>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut vtable_groups: BTreeMap<String, (BTreeSet<u64>, BTreeSet<String>)> = BTreeMap::new();

    for u in usages.values() {
        for (var, fmap) in &u.accesses {
            if fmap.is_empty() {
                continue;
            }
            // Only emit pointers with >= 2 distinct offsets or merged from cross-call params.
            if fmap.len() < 2 && !u.params.contains(var) {
                continue;
            }
            let sig_key: Vec<u64> = fmap.keys().copied().collect();
            let grp = layout_groups
                .entry(sig_key)
                .or_insert_with(|| (BTreeMap::new(), BTreeSet::new()));
            grp.1.insert(format!("{}::{var}", u.name));
            for (&off, fh) in fmap {
                let ent = grp.0.entry(off).or_insert_with(|| fh.clone());
                ent.count = ent.count.saturating_add(fh.count);
                if fh.size_bytes > ent.size_bytes {
                    ent.c_type = fh.c_type.clone();
                    ent.size_bytes = fh.size_bytes;
                }
            }
        }
        for (vt_key, slots) in &u.vtable_slots {
            if slots.is_empty() {
                continue;
            }
            let grp = vtable_groups
                .entry(vt_key.clone())
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            grp.0.extend(slots.iter().copied());
            grp.1.insert(u.name.clone());
        }
    }

    let mut structs = Vec::new();
    for (idx, (_, (fmap, srcs))) in layout_groups.into_iter().enumerate() {
        let name = format!("CutsSynthStruct_{idx}");
        let fields: Vec<SynthesizedField> = fmap
            .into_iter()
            .map(|(off, fh)| SynthesizedField {
                offset: off,
                c_type: fh.c_type,
                size_bytes: fh.size_bytes,
                name: format!("field_0x{off:x}"),
                observed_count: fh.count.max(1),
            })
            .collect();
        let total_size_bytes = fields
            .last()
            .map(|f| f.offset.saturating_add(f.size_bytes))
            .unwrap_or(0);
        let c_typedef = render_struct_typedef(&name, &fields, false);
        structs.push(SynthesizedStruct {
            name,
            total_size_bytes,
            source_functions: srcs.into_iter().take(12).collect(),
            fields,
            is_vtable: false,
            c_typedef,
        });
    }

    let mut vtables_synthesized = 0usize;
    for (idx, (_, (slots, srcs))) in vtable_groups.into_iter().enumerate() {
        let name = format!("CutsVtable_{idx}");
        let fields: Vec<SynthesizedField> = slots
            .into_iter()
            .map(|off| SynthesizedField {
                offset: off,
                c_type: "uintptr_t (*)(void *)".to_owned(),
                size_bytes: 8,
                name: format!("slot_0x{off:x}"),
                observed_count: 1,
            })
            .collect();
        let total_size_bytes = fields
            .last()
            .map(|f| f.offset.saturating_add(f.size_bytes))
            .unwrap_or(0);
        let c_typedef = render_struct_typedef(&name, &fields, true);
        vtables_synthesized += 1;
        structs.push(SynthesizedStruct {
            name,
            total_size_bytes,
            source_functions: srcs.into_iter().take(12).collect(),
            fields,
            is_vtable: true,
            c_typedef,
        });
    }

    let mut rep = StructSynthReport {
        status: "complete",
        input_kind,
        functions_analyzed: usages.len(),
        structs_synthesized: structs.len(),
        vtables_synthesized,
        cross_call_merges,
        structs,
        written_files: Vec::new(),
    };

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let mut header = String::from(
            "// Generated by cuts struct-synth (whole-program stripped layout recovery)\n#pragma once\n#include <stdbool.h>\n#include <stdint.h>\n\n",
        );
        for s in &rep.structs {
            header.push_str(&s.c_typedef);
            header.push('\n');
        }
        let h_path = dir.join("synthesized_structs.h");
        let md_path = dir.join("STRUCT_SYNTH_REPORT.md");
        fs::write(&h_path, header)?;
        fs::write(&md_path, render_synth_markdown(&rep))?;
        rep.written_files.push(h_path.display().to_string());
        rep.written_files.push(md_path.display().to_string());
    }
    Ok(rep)
}

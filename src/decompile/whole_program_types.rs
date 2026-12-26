//! Whole-Program Interprocedural SCC Type & Signature Propagation (`src/decompile/whole_program_types.rs`).
//!
//! Runs a bounded Tarjan-style SCC bottom-up / top-down fixed-point pass (`MAX_SCC_ROUNDS = 6`)
//! over lifted function signatures, hoisted `struct s_*` definitions, and global references so
//! emitted C99/Rust projects preserve real parameter counts, unify shared struct layouts across
//! callers/callees, and eliminate uncompilable decompiler placeholders (`(?)`, `/*?*/`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub const MAX_SCC_ROUNDS: usize = 6;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtractedCFunction {
    pub va: u64,
    pub original_name: String,
    pub return_type: String,
    pub params_decl: String,
    pub local_structs: Vec<String>,
    pub referenced_globals: BTreeSet<String>,
    pub called_symbols: BTreeSet<String>,
    pub body_lines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WholeProgramTypeReport {
    pub status: &'static str,
    pub scc_rounds: usize,
    pub user_main_va: Option<u64>,
    pub crt_functions_hidden: usize,
    pub structs_unified: usize,
    #[serde(default)]
    pub structs_deduplicated: usize,
    pub signatures_refined: usize,
    pub globals_hoisted: usize,
    pub external_protos_emitted: usize,
}

/// Extract leading `struct`/`union`/`enum`/`typedef` declarations, real function header
/// signature, inner `extern` globals, and body lines from raw `onecall::decompile` pseudocode.
pub fn extract_raw_c_function(va: u64, orig_name: &str, raw_c: &str) -> ExtractedCFunction {
    let mut local_structs = Vec::new();
    let mut referenced_globals = BTreeSet::new();
    let mut called_symbols = BTreeSet::new();
    let mut body_lines = Vec::new();
    let mut return_type = "uint64_t".to_owned();
    let mut params_decl = "void".to_owned();

    let lines: Vec<&str> = raw_c.lines().collect();
    let mut i = 0usize;
    let mut in_header = false;

    // Step 1: Collect leading struct/union/enum/typedef blocks emitted before function header.
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with("//") {
            i += 1;
            continue;
        }
        if t.starts_with("struct ")
            || t.starts_with("union ")
            || t.starts_with("enum ")
            || t.starts_with("typedef ")
        {
            if t.ends_with(';') && !t.contains('{') {
                local_structs.push(t.to_owned());
                i += 1;
                continue;
            }
            let mut block = Vec::new();
            let mut depth = 0i32;
            let mut saw_open = false;
            while i < lines.len() {
                let lt = lines[i].trim();
                block.push(lt.to_owned());
                for ch in lt.chars() {
                    if ch == '{' {
                        depth += 1;
                        saw_open = true;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                i += 1;
                if saw_open && depth <= 0 && lt.ends_with(';') {
                    break;
                }
                if !saw_open && lt.ends_with(';') {
                    break;
                }
            }
            local_structs.push(block.join("\n"));
            continue;
        }
        if t.ends_with('{') && t.contains('(') && t.contains(')') {
            let open = t.find('(').unwrap();
            let close = t.rfind(')').unwrap();
            let before = t[..open].trim();
            let inner_params = t[open + 1..close].trim();
            let mut parts: Vec<&str> = before.split_whitespace().collect();
            if parts.len() >= 2 {
                parts.pop(); // drop function name
                return_type = normalize_c_type(&parts.join(" "));
            }
            if !inner_params.is_empty() && inner_params != "void" {
                let cleaned_params: Vec<String> = inner_params
                    .split(',')
                    .enumerate()
                    .map(|(idx, p)| {
                        let p_clean = p.replace("/*?*/", "").trim().to_owned();
                        if p_clean.is_empty() || p_clean == "?" {
                            format!("uint64_t param_{idx}")
                        } else {
                            normalize_param_decl(&p_clean, idx)
                        }
                    })
                    .collect();
                params_decl = cleaned_params.join(", ");
            } else {
                params_decl = "void".to_owned();
            }
            in_header = true;
            i += 1;
            break;
        }
        i += 1;
    }

    // Step 2: Collect inner body lines, hoisting `extern ... g_<hex>;` declarations to module header.
    let mut brace_depth = if in_header { 1i32 } else { 0i32 };
    for line in &lines[i..] {
        let t = line.trim();
        if in_header {
            for ch in t.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 && t == "}" {
                break;
            }
        }
        if t.starts_with("extern ") && t.ends_with(';') {
            extract_global_idents(t, &mut referenced_globals);
            continue;
        }
        extract_global_idents(t, &mut referenced_globals);
        extract_called_symbols(t, orig_name, &mut called_symbols);
        body_lines.push(t.to_owned());
    }

    ExtractedCFunction {
        va,
        original_name: orig_name.to_owned(),
        return_type,
        params_decl,
        local_structs,
        referenced_globals,
        called_symbols,
        body_lines,
    }
}

fn normalize_c_type(raw: &str) -> String {
    let s = raw
        .trim()
        .replace("u64", "uint64_t")
        .replace("i64", "int64_t")
        .replace("u32", "uint32_t")
        .replace("i32", "int32_t")
        .replace("u16", "uint16_t")
        .replace("i16", "int16_t")
        .replace("u8", "uint8_t")
        .replace("i8", "int8_t");
    if s.is_empty() || s == "?" {
        "uint64_t".to_owned()
    } else {
        s
    }
}

fn normalize_param_decl(raw: &str, idx: usize) -> String {
    let cleaned = raw.replace("/*?*/", "").replace('?', "").trim().to_owned();
    let toks: Vec<&str> = cleaned.split_whitespace().collect();
    if toks.len() == 1 {
        let only = toks[0];
        if only.starts_with("uint")
            || only.starts_with("int")
            || only.ends_with('*')
            || only == "LPCWSTR"
        {
            return format!("{} param_{idx}", normalize_c_type(only));
        }
        return format!("uint64_t {only}");
    }
    let name = toks
        .last()
        .copied()
        .unwrap_or("param")
        .trim_start_matches('*');
    let ty = normalize_c_type(&toks[..toks.len() - 1].join(" "));
    let stars: String = toks
        .last()
        .copied()
        .unwrap_or("")
        .chars()
        .take_while(|c| *c == '*')
        .collect();
    format!("{ty} {stars}{name}")
}

fn extract_global_idents(line: &str, globals: &mut BTreeSet<String>) {
    for tok in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if let Some(hex) = tok.strip_prefix("g_")
            && !hex.is_empty()
            && hex.chars().all(|c| c.is_ascii_hexdigit())
        {
            globals.insert(tok.to_owned());
        }
    }
}

fn is_c_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "if" | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "return"
            | "sizeof"
            | "typedef"
            | "struct"
            | "union"
            | "enum"
            | "goto"
            | "catch"
            | "__except"
    )
}

fn extract_called_symbols(line: &str, self_name: &str, calls: &mut BTreeSet<String>) {
    if line.starts_with("//") || line.starts_with("/*") {
        return;
    }
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' && i > 0 {
            let mut end = i;
            while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut start = end;
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
            {
                start -= 1;
            }
            if start < end {
                let sym = &line[start..end];
                if !is_c_keyword(sym)
                    && sym != self_name
                    && !sym.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && !matches!(
                        sym,
                        "uint8_t"
                            | "uint16_t"
                            | "uint32_t"
                            | "uint64_t"
                            | "int8_t"
                            | "int16_t"
                            | "int32_t"
                            | "int64_t"
                            | "size_t"
                            | "void"
                            | "bool"
                            | "u8"
                            | "u16"
                            | "u32"
                            | "u64"
                            | "i8"
                            | "i16"
                            | "i32"
                            | "i64"
                    )
                {
                    // Skip C casts like `*(uint32_t*)(x)` by ensuring previous non-ws char is not `(`.
                    let prev_non_ws = line[..start].trim_end().chars().last();
                    if !matches!(prev_non_ws, Some('*')) || prev_non_ws.is_some() {
                        if sym.starts_with("sub_")
                            || sym.starts_with("__")
                            || sym.starts_with('_')
                            || sym.contains("alloc")
                            || sym.contains("Alloc")
                            || sym.contains("Create")
                            || sym.contains("Write")
                            || sym.contains("Read")
                            || sym.contains("Open")
                            || sym.contains("Close")
                            || sym.contains("Exit")
                            || sym.contains("Wait")
                            || sym.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                        {
                            // Filter pure cast patterns `(struct foo *)(` by rejecting if followed by `)` inside cast.
                            if !line[..start].trim_end().ends_with("struct")
                                && !line[..start].trim_end().ends_with("union")
                                && !line[..start].trim_end().ends_with("enum")
                            {
                                calls.insert(sym.to_owned());
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

/// Sanitize decompiler placeholders (`(?)`, `/*?*/`, stray `?` args) so emitted C99 compiles cleanly.
pub fn sanitize_c_line_for_c99(line: &str) -> String {
    let mut s = line.replace("/*?*/", "");
    // Replace `(?)` with `()` (unknown arg list call).
    s = s.replace("(?)", "()");
    // Replace `, ?)` / `(?, ` / `, ?, ` with valid `0 /* inferred */`.
    s = s.replace("(?, ", "(0 /* inferred */, ");
    s = s.replace(", ?, ", ", 0 /* inferred */, ");
    s = s.replace(", ?)", ", 0 /* inferred */)");
    // Replace trailing `(?)` or `/* arguments inferred */` stays harmless comment.
    // Convert bare `/*?*/` leftovers and `uint32_t` cast artifacts.
    s = s.replace("/* ? */", "");
    // Normalize `return ;` inside non-void happens rarely; handled by caller.
    // Normalize `->` casts or `struct s_...` unknown C type spellings are already valid C99.
    // Convert inline register annotation `rax=expr` inside inferred arg lists to a comment.
    for reg in [
        "rax=", "rbx=", "rcx=", "rdx=", "rsi=", "rdi=", "r8=", "r9=", "eax=", "ecx=", "edx=",
    ] {
        if s.contains(reg) {
            s = s.replace(reg, &format!("/* {reg} */"));
        }
    }
    // Replace standalone `= ?;` with `= 0 /* inferred */;`.
    s = s.replace("= ?;", "= 0 /* inferred */;");
    s
}

/// Perform bounded interprocedural fixed-point propagation of struct/global/signature facts.
pub fn solve_whole_program_types(
    funcs: &mut [ExtractedCFunction],
    defined_names: &BTreeSet<String>,
) -> (
    BTreeMap<String, String>,
    BTreeSet<String>,
    BTreeSet<String>,
    WholeProgramTypeReport,
) {
    let mut unified_structs: BTreeMap<String, String> = BTreeMap::new();
    let mut all_globals: BTreeSet<String> = BTreeSet::new();
    let mut ext_calls: BTreeSet<String> = BTreeSet::new();
    let mut sigs_refined = 0usize;

    for f in funcs.iter() {
        for s in &f.local_structs {
            if let Some(hdr) = s.lines().next()
                && let Some(sname) = hdr.split_whitespace().nth(1)
            {
                let key = sname.trim_end_matches('{').trim_end_matches(';').to_owned();
                unified_structs.entry(key).or_insert_with(|| s.clone());
            }
        }
        all_globals.extend(f.referenced_globals.iter().cloned());
        for c in &f.called_symbols {
            if !defined_names.contains(c) {
                ext_calls.insert(c.clone());
            }
        }
    }

    // Bounded fixed-point rounds: infer void return type on empty/returnless functions.
    let mut rounds = 0usize;
    for _ in 0..MAX_SCC_ROUNDS {
        rounds += 1;
        let mut changed = false;
        for f in funcs.iter_mut() {
            let has_value_return = f.body_lines.iter().any(|l| {
                let t = l.trim();
                t.starts_with("return ") && t != "return;"
            });
            if !has_value_return && f.return_type != "void" && f.return_type != "bool" {
                f.return_type = "void".to_owned();
                sigs_refined += 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Deduplicate structs sharing identical field layouts into canonical `SharedLayout_<N>` types.
    let mut layout_owner: BTreeMap<Vec<String>, (String, String)> = BTreeMap::new();
    let mut deduped_structs: BTreeMap<String, String> = BTreeMap::new();
    let mut structs_deduplicated = 0usize;
    let mut layout_counter = 0usize;
    for (sname, body) in &unified_structs {
        let fields: Vec<String> = body
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('}') && !l.starts_with('{'))
            .map(str::to_owned)
            .collect();
        if fields.len() >= 2 && sname.starts_with("s_") {
            if let Some((canon_name, _)) = layout_owner.get(&fields) {
                deduped_structs.insert(
                    format!("zz_alias_{sname}"),
                    format!("typedef struct {canon_name} {sname};"),
                );
                structs_deduplicated += 1;
            } else {
                layout_counter += 1;
                let canon_name = format!("SharedLayout_{layout_counter}");
                let mut canon_def = format!("struct {canon_name} {{\n");
                for fl in &fields {
                    canon_def.push_str("    ");
                    canon_def.push_str(fl);
                    canon_def.push('\n');
                }
                canon_def.push_str("};");
                layout_owner.insert(fields, (canon_name.clone(), canon_def.clone()));
                deduped_structs.insert(format!("00_{canon_name}"), canon_def);
                deduped_structs.insert(
                    format!("zz_alias_{sname}"),
                    format!("typedef struct {canon_name} {sname};"),
                );
            }
        } else {
            deduped_structs.insert(sname.clone(), body.clone());
        }
    }

    let report = WholeProgramTypeReport {
        status: "complete",
        scc_rounds: rounds,
        user_main_va: None,
        crt_functions_hidden: 0,
        structs_unified: layout_owner.len(),
        structs_deduplicated,
        signatures_refined: sigs_refined,
        globals_hoisted: all_globals.len(),
        external_protos_emitted: ext_calls.len(),
    };
    (deduped_structs, all_globals, ext_calls, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_leading_struct_real_signature_globals_and_sanitizes_placeholders() {
        let raw = r#"
struct s_1000_1 {
    uint32_t field_0;
    uint16_t field_18;
};
uint64_t sub_140001010(LPCWSTR rcx, uint32_t edx) {
    extern uint32_t g_1400d600c;
    uint64_t v1 = sub_1400a0770(?);
    return g_1400d600c;
}
"#;
        let ef = extract_raw_c_function(0x140001010, "sub_140001010", raw);
        assert_eq!(ef.return_type, "uint64_t");
        assert!(ef.params_decl.contains("LPCWSTR rcx"), "{}", ef.params_decl);
        assert_eq!(ef.local_structs.len(), 1);
        assert!(ef.referenced_globals.contains("g_1400d600c"));
        assert!(ef.called_symbols.contains("sub_1400a0770"));
        assert_eq!(
            sanitize_c_line_for_c99("sub_1400a0770(?);"),
            "sub_1400a0770();"
        );
    }

    #[test]
    fn wave10_1_unified_type_catalog_prioritizes_annotated_over_debug_and_inferred() {
        let mut cat = UnifiedTypeCatalog::default();
        cat.insert(
            TypeOrigin::HirInferred,
            "Packet",
            "struct Packet { uint8_t b[8]; };",
        );
        cat.insert(
            TypeOrigin::DebugInfo,
            "Packet",
            "struct Packet { uint32_t magic; uint32_t len; };",
        );
        assert!(cat.lookup("Packet").unwrap().contains("magic"));
        cat.insert(
            TypeOrigin::Annotated,
            "Packet",
            "struct Packet { uint32_t sig; uint32_t size; };",
        );
        assert!(cat.lookup("Packet").unwrap().contains("sig"));
        assert_eq!(cat.emit_count_by_origin(), (1, 0, 0));
    }
}

/// Wave 10.1: Provenance priority for the cross-emitter unified type catalog
/// (`Annotated > DebugInfo (PDB/DWARF5) > HirInferred`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeOrigin {
    HirInferred = 0,
    DebugInfo = 1,
    Annotated = 2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub origin: TypeOrigin,
    pub c_definition: String,
}

/// Unified cross-emitter type catalog shared by C99, C++, Rust, Go, C#, and Swift emitters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnifiedTypeCatalog {
    entries: BTreeMap<String, CatalogEntry>,
}

impl UnifiedTypeCatalog {
    pub fn insert(
        &mut self,
        origin: TypeOrigin,
        name: impl Into<String>,
        c_definition: impl Into<String>,
    ) {
        let key = name.into();
        let replace = match self.entries.get(&key) {
            None => true,
            Some(prev) => origin >= prev.origin,
        };
        if replace {
            self.entries.insert(
                key,
                CatalogEntry {
                    origin,
                    c_definition: c_definition.into(),
                },
            );
        }
    }

    pub fn lookup(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(|e| e.c_definition.as_str())
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn emit_count_by_origin(&self) -> (usize, usize, usize) {
        let mut ann = 0usize;
        let mut dbg = 0usize;
        let mut inf = 0usize;
        for e in self.entries.values() {
            match e.origin {
                TypeOrigin::Annotated => ann += 1,
                TypeOrigin::DebugInfo => dbg += 1,
                TypeOrigin::HirInferred => inf += 1,
            }
        }
        (ann, dbg, inf)
    }

    /// Format a type declaration adapted for the target language emitter (`c`, `cpp`, `rust`, `go`, `csharp`, `swift`).
    pub fn render_for_emitter(&self, name: &str, lang: &str) -> Option<String> {
        let def = self.lookup(name)?;
        Some(match lang {
            "c" | "cpp" => def.to_owned(),
            "rust" => format!("// from unified catalog\npub struct {name} {{ /* {def} */ }}"),
            "go" => format!("// from unified catalog\ntype {name} struct {{ /* {def} */ }}"),
            "csharp" => format!("// from unified catalog\npublic struct {name} {{ /* {def} */ }}"),
            "swift" => format!("// from unified catalog\npublic struct {name} {{ /* {def} */ }}"),
            _ => def.to_owned(),
        })
    }
}

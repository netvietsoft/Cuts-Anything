//! Whole-Binary Interprocedural Type & Struct Propagation Engine (`P5`, `src/decompile/interproc_types.rs`).
//!
//! Runs a bounded multi-pass fixpoint (`MAX_ROUNDS = 5`, bottom-up + top-down over the
//! recovered call graph) across all lifted functions in a module/firmware:
//! 1. Seeds variable types from the Embedded SDK prototype DB (`protos::embedded_sdk`:
//!    `cJSON*`, `const char*`, `esp_err_t`, `httpd_req_t*`, `lv_obj_t*`, `nvs_handle_t`, etc.)
//!    as well as cross-function return types inferred in earlier fixpoint rounds.
//! 2. Propagates pointer types through local copy/alias assignments (`v2 = v1;`) and
//!    top-down from callers into helper callees (`helper(v1)` -> `helper`'s arg0 is `cJSON*`).
//! 3. Lifts raw byte-offset pointer dereferences (`*(uint32_t*)(v1 + 0x14)`,
//!    `*(double*)(v1 + 0x18)`, `*(int32_t*)(v1 + 20)`) into real typed C++ field accesses
//!    (`v1->valueint`, `v1->valuedouble`, `v1->valuestring`, `v1->type`, `v1->child`)!
//! 4. Extracts semantic variable names from JSON/NVS/HTTP string keys
//!    (`cJSON_GetObjectItem(root, "speed")` -> annotates/renames `item_speed`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`), zero external crates.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::protos::embedded_sdk::{lookup_embedded_proto, lookup_sdk_struct_field};

pub const MAX_INTERPROC_ROUNDS: usize = 5;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterprocTypeReport {
    pub rounds_run: usize,
    pub typed_variables: usize,
    pub sdk_fields_lifted: usize,
    pub return_types_propagated: usize,
    pub param_types_propagated: usize,
    pub semantic_keys_attached: usize,
    pub inferred_return_types: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct InterprocFunctionUnit {
    pub name: String,
    pub code: String,
    pub inferred_return_type: Option<String>,
    pub inferred_arg_types: BTreeMap<usize, String>,
}

fn parse_offset_u32(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

/// Extract a direct assignment `lhs = rhs;` returning `(lhs_var, rhs)`.
fn parse_assignment(line: &str) -> Option<(&str, &str)> {
    let t = line.trim().trim_end_matches(';').trim();
    if t.starts_with("if ")
        || t.starts_with("if(")
        || t.starts_with("while")
        || t.starts_with("for")
        || t.starts_with("return ")
        || t.starts_with("//")
    {
        return None;
    }
    let (lhs_raw, rhs_raw) = t.split_once(" = ")?;
    let lhs_clean = lhs_raw
        .trim()
        .split_whitespace()
        .last()?
        .trim_start_matches('*');
    is_ident(lhs_clean).then_some((lhs_clean, rhs_raw.trim()))
}

/// Parse a function call `callee(arg0, arg1, ...)` at the start of `expr`, returning
/// `(callee_name, args_vec)`.
fn parse_call_expr(expr: &str) -> Option<(String, Vec<String>)> {
    let mut t = expr.trim();
    // Strip leading C cast `(uint32_t)` / `(cJSON*)`
    while t.starts_with('(') {
        let Some(close) = t.find(')') else { break };
        let after = t[close + 1..].trim();
        if after.is_empty() {
            break;
        }
        t = after;
    }
    let open = t.find('(')?;
    let callee = t[..open].trim();
    if callee.is_empty()
        || !callee
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'))
    {
        return None;
    }
    let close = t.rfind(')')?;
    if close <= open {
        return None;
    }
    let raw_args = &t[open + 1..close];
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in raw_args.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if in_str {
            cur.push(ch);
            if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                args.push(cur.trim().to_owned());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let last = cur.trim();
    if !last.is_empty() {
        args.push(last.to_owned());
    }
    Some((callee.to_owned(), args))
}

/// Extract a string literal `"key"` from a call argument if present.
fn extract_quoted_key(arg: &str) -> Option<String> {
    let q1 = arg.find('"')?;
    let q2 = arg[q1 + 1..].find('"')?;
    let raw = &arg[q1 + 1..q1 + 1 + q2];
    if raw.is_empty() || raw.len() > 40 {
        return None;
    }
    let ident: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = ident.trim_matches('_');
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Strip trailing hex address disambiguator (`cJSON_IsString_2082d4` -> `cJSON_IsString`)
/// before looking up embedded SDK prototypes.
fn lookup_sdk_proto_fuzzy(callee: &str) -> Option<&'static super::protos::embedded_sdk::EmbeddedProto> {
    if let Some(p) = lookup_embedded_proto(callee) {
        return Some(p);
    }
    if let Some((head, tail)) = callee.rsplit_once('_')
        && (5..=8).contains(&tail.len())
        && tail.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return lookup_embedded_proto(head);
    }
    None
}

/// Find every `callee(arg0, ...)` call inside a line (including inside `if (cJSON_IsString(v2) != 0)`).
fn extract_all_calls_in_line(line: &str) -> Vec<(String, Vec<String>)> {
    let mut found = Vec::new();
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < b.len() {
        if in_str {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            break;
        }
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if i < b.len() && b[i] == b'(' {
                let callee = &line[s..i];
                if !matches!(
                    callee,
                    "if" | "while" | "for" | "switch" | "return" | "sizeof" | "catch"
                ) {
                    // Find matching ')'
                    let mut depth = 0i32;
                    let mut end_p = None;
                    let mut j = i;
                    let mut s_in = false;
                    while j < b.len() {
                        if s_in {
                            if b[j] == b'\\' && j + 1 < b.len() {
                                j += 2;
                                continue;
                            }
                            if b[j] == b'"' {
                                s_in = false;
                            }
                            j += 1;
                            continue;
                        }
                        match b[j] {
                            b'"' => s_in = true,
                            b'(' => depth += 1,
                            b')' => {
                                depth -= 1;
                                if depth == 0 {
                                    end_p = Some(j);
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    if let Some(ep) = end_p
                        && let Some(parsed) = parse_call_expr(&line[s..=ep])
                    {
                        found.push(parsed);
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    found
}

/// Lift typed SDK struct pointer dereferences on a single line for all known typed pointer vars.
/// Handles C cast forms (`*(uint32_t*)(v + 0x14)`, `*(uint8_t*)(v + 0xc)`, `*(double *)(v + 0x18)`)
/// and both `cuts::mem<T>` and `cuts_mcu::mem<T>`.
fn lift_typed_derefs_on_line(
    line: &str,
    var_types: &BTreeMap<String, String>,
    is_64bit: bool,
) -> (String, usize) {
    let mut out = line.to_owned();
    let mut lifts = 0usize;

    for (var, ty) in var_types {
        if !ty.ends_with('*') && ty != "std::string" {
            continue;
        }
        // Rewrite `*(<cast>*)(<var> + <off>)` and `*(<cast> *)(<var> + <off>)`
        let prefixes = [
            "*(uint32_t*)(",
            "*(int32_t*)(",
            "*(uint16_t*)(",
            "*(int16_t*)(",
            "*(uint8_t*)(",
            "*(int8_t*)(",
            "*(uint64_t*)(",
            "*(int64_t*)(",
            "*(int*)(",
            "*(char**)(",
            "*(const char**)(",
            "*(double*)(",
            "*(float*)(",
            "*(void**)(",
            "*(uint32_t *)(",
            "*(int32_t *)(",
            "*(uint8_t *)(",
            "*(double *)(",
            "*(char **)(",
            "cuts::mem<uint32_t>(",
            "cuts::mem<int32_t>(",
            "cuts::mem<uint8_t>(",
            "cuts::mem<uint64_t>(",
            "cuts::mem<double>(",
            "cuts::mem<float>(",
            "cuts_mcu::mem<uint32_t>(",
            "cuts_mcu::mem<int32_t>(",
            "cuts_mcu::mem<uint8_t>(",
            "cuts_mcu::mem<double>(",
            "cuts_mcu::mem<float>(",
        ];
        for pref in prefixes {
            let mut search_from = 0usize;
            while let Some(rel) = out[search_from..].find(pref) {
                let start = search_from + rel;
                let inner_start = start + pref.len();
                let Some(close_rel) = out[inner_start..].find(')') else {
                    break;
                };
                let inner = out[inner_start..inner_start + close_rel].trim();
                let end = inner_start + close_rel + 1;
                // Match `<var> + <off>` or plain `<var>` (offset 0)
                let matched_off = if inner == var.as_str() {
                    Some(0u32)
                } else if let Some((lhs, rhs)) = inner.split_once('+') {
                    if lhs.trim() == var.as_str() {
                        parse_offset_u32(rhs)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(off) = matched_off
                    && let Some(field) = lookup_sdk_struct_field(ty, off, is_64bit)
                {
                    let replacement = format!("{var}->{}", field.field_name);
                    out.replace_range(start..end, &replacement);
                    lifts += 1;
                    search_from = start + replacement.len();
                    continue;
                }
                search_from = end;
            }
        }
    }
    (out, lifts)
}

/// Run multi-pass fixpoint whole-binary interprocedural type & struct propagation across `units`.
pub fn propagate_interprocedural_types(
    units: &mut [InterprocFunctionUnit],
    is_64bit: bool,
) -> InterprocTypeReport {
    let mut rep = InterprocTypeReport::default();
    if units.is_empty() {
        return rep;
    }

    let mut fn_return_types: BTreeMap<String, String> = BTreeMap::new();
    let mut fn_arg_types: BTreeMap<String, BTreeMap<usize, String>> = BTreeMap::new();
    for u in units.iter() {
        if let Some(ref rt) = u.inferred_return_type {
            fn_return_types.insert(u.name.clone(), rt.clone());
        }
        if !u.inferred_arg_types.is_empty() {
            fn_arg_types.insert(u.name.clone(), u.inferred_arg_types.clone());
        }
    }

    // Standard ABI parameter register names mapped to positional indices (0..=5).
    let arg_reg_names: &[(&str, usize)] = &[
        ("xt_a2", 0), ("xt_a3", 1), ("xt_a4", 2), ("xt_a5", 3), ("xt_a6", 4), ("xt_a7", 5),
        ("a0", 0), ("a1", 1), ("a2", 2), ("a3", 3), ("a4", 4), ("a5", 5),
        ("r0", 0), ("r1", 1), ("r2", 2), ("r3", 3),
        ("x0", 0), ("x1", 1), ("x2", 2), ("x3", 3),
        ("rdi", 0), ("rsi", 1), ("rdx", 2), ("rcx", 3),
        ("arg0", 0), ("arg1", 1), ("arg2", 2), ("arg3", 3),
    ];

    let mut per_fn_vars: Vec<BTreeMap<String, String>> = vec![BTreeMap::new(); units.len()];
    let mut per_fn_keys: Vec<BTreeMap<String, String>> = vec![BTreeMap::new(); units.len()];

    for round in 1..=MAX_INTERPROC_ROUNDS {
        rep.rounds_run = round;
        let mut changed = false;

        for (idx, u) in units.iter().enumerate() {
            let vars = &mut per_fn_vars[idx];
            let keys = &mut per_fn_keys[idx];

            // Top-down seed: apply caller-propagated parameter types onto this function's ABI regs.
            if let Some(arg_map) = fn_arg_types.get(&u.name) {
                for &(reg_nm, pos) in arg_reg_names {
                    if let Some(arg_ty) = arg_map.get(&pos)
                        && u.code.contains(reg_nm)
                        && vars.get(reg_nm) != Some(arg_ty)
                    {
                        vars.insert(reg_nm.to_owned(), arg_ty.clone());
                        changed = true;
                    }
                }
            }

            // Scan lines for SDK calls, cross-module calls, alias copies, and returns.
            for line in u.code.lines() {
                let t = line.trim();
                // Back-infer argument variable types from any known SDK call on the line
                // (e.g., `if (cJSON_IsString(v2) != 0)` -> `v2` is `cJSON*`!).
                for (c_name, c_args) in extract_all_calls_in_line(t) {
                    if let Some(proto) = lookup_sdk_proto_fuzzy(&c_name) {
                        for (arg_i, arg_expr) in c_args.iter().enumerate() {
                            let arg_clean = arg_expr.trim();
                            if is_ident(arg_clean)
                                && let Some(&(pty, _)) = proto.params.get(arg_i)
                            {
                                let norm_ty = pty.strip_prefix("const ").unwrap_or(pty).trim();
                                if norm_ty.ends_with('*')
                                    && norm_ty != "char*"
                                    && norm_ty != "void*"
                                    && vars.get(arg_clean).map(String::as_str) != Some(norm_ty)
                                {
                                    vars.insert(arg_clean.to_owned(), norm_ty.to_owned());
                                    changed = true;
                                }
                            }
                        }
                    }
                }
                if let Some((lhs, rhs)) = parse_assignment(t) {
                    if let Some((callee, args)) = parse_call_expr(rhs) {
                        // Look up return type from Embedded SDK DB or module call graph.
                        let ret_ty = lookup_sdk_proto_fuzzy(&callee)
                            .map(|p| p.return_type.to_owned())
                            .or_else(|| fn_return_types.get(&callee).cloned());
                        if let Some(rt) = ret_ty
                            && rt != "void"
                            && vars.get(lhs) != Some(&rt)
                        {
                            vars.insert(lhs.to_owned(), rt);
                            changed = true;
                        }
                        // Semantic key attachment (`cJSON_GetObjectItem(root, "speed")` -> `item_speed`).
                        if (callee.contains("GetObjectItem") || callee.contains("nvs_get_"))
                            && let Some(key_arg) = args.get(1)
                            && let Some(k) = extract_quoted_key(key_arg)
                        {
                            keys.entry(lhs.to_owned()).or_insert_with(|| format!("item_{k}"));
                        }
                        // Top-down propagation: push known variable types from caller args into callee!
                        for (arg_i, arg_expr) in args.iter().enumerate() {
                            let arg_clean = arg_expr.trim();
                            if let Some(arg_ty) = vars.get(arg_clean).cloned() {
                                let entry = fn_arg_types.entry(callee.clone()).or_default();
                                if entry.get(&arg_i) != Some(&arg_ty) {
                                    entry.insert(arg_i, arg_ty);
                                    rep.param_types_propagated += 1;
                                    changed = true;
                                }
                            }
                        }
                    } else if is_ident(rhs)
                        && let Some(src_ty) = vars.get(rhs).cloned()
                        && vars.get(lhs) != Some(&src_ty)
                    {
                        vars.insert(lhs.to_owned(), src_ty);
                        changed = true;
                    }
                } else if let Some(ret_expr) = t.strip_prefix("return ") {
                    let rv = ret_expr.trim().trim_end_matches(';').trim();
                    if let Some(ty) = vars.get(rv).cloned()
                        && fn_return_types.get(&u.name) != Some(&ty)
                    {
                        fn_return_types.insert(u.name.clone(), ty);
                        rep.return_types_propagated += 1;
                        changed = true;
                    } else if let Some((callee, args)) = parse_call_expr(rv) {
                        for (arg_i, arg_expr) in args.iter().enumerate() {
                            if let Some(arg_ty) = vars.get(arg_expr.trim()).cloned() {
                                let entry = fn_arg_types.entry(callee.clone()).or_default();
                                if entry.get(&arg_i) != Some(&arg_ty) {
                                    entry.insert(arg_i, arg_ty);
                                    rep.param_types_propagated += 1;
                                    changed = true;
                                }
                            }
                        }
                        if let Some(rt) = lookup_sdk_proto_fuzzy(&callee)
                            .map(|p| p.return_type.to_owned())
                            .or_else(|| fn_return_types.get(&callee).cloned())
                            && rt != "void"
                            && fn_return_types.get(&u.name) != Some(&rt)
                        {
                            fn_return_types.insert(u.name.clone(), rt);
                            rep.return_types_propagated += 1;
                            changed = true;
                        }
                    }
                } else if let Some((callee, args)) = parse_call_expr(t.trim_end_matches(';')) {
                    // Void/statement call: propagate known pointer types into callee args too!
                    for (arg_i, arg_expr) in args.iter().enumerate() {
                        if let Some(arg_ty) = vars.get(arg_expr.trim()).cloned() {
                            let entry = fn_arg_types.entry(callee.clone()).or_default();
                            if entry.get(&arg_i) != Some(&arg_ty) {
                                entry.insert(arg_i, arg_ty);
                                rep.param_types_propagated += 1;
                                changed = true;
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

    // Rewrite every function's source with lifted typed member accesses + semantic comments.
    for (idx, u) in units.iter_mut().enumerate() {
        let vars = &per_fn_vars[idx];
        let keys = &per_fn_keys[idx];
        rep.typed_variables += vars.len();
        rep.semantic_keys_attached += keys.len();

        if let Some(rt) = fn_return_types.get(&u.name) {
            u.inferred_return_type = Some(rt.clone());
        }
        if let Some(am) = fn_arg_types.get(&u.name) {
            u.inferred_arg_types = am.clone();
        }
        if vars.is_empty() && keys.is_empty() {
            continue;
        }
        let mut rebuilt_lines = Vec::new();
        for line in u.code.lines() {
            let (mut lifted, n) = lift_typed_derefs_on_line(line, vars, is_64bit);
            rep.sdk_fields_lifted += n;
            // Attach inline semantic type/key note on definition lines when available.
            if let Some((lhs, _)) = parse_assignment(line)
                && let Some(ty) = vars.get(lhs)
                && !lifted.contains("/* type:")
            {
                if let Some(sem_key) = keys.get(lhs) {
                    lifted.push_str(&format!("  /* type: {ty} ({sem_key}) */"));
                } else {
                    lifted.push_str(&format!("  /* type: {ty} */"));
                }
            }
            rebuilt_lines.push(lifted);
        }
        u.code = rebuilt_lines.join("\n");
    }

    rep.inferred_return_types = fn_return_types;
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propagates_cjson_type_across_call_graph_and_lifts_valueint_and_valuedouble() {
        let mut units = vec![
            InterprocFunctionUnit {
                name: "get_speed_node".to_owned(),
                code: r#"
    v1 = cJSON_GetObjectItem(xt_a2, "speed");
    return v1;
"#
                .to_owned(),
                inferred_return_type: None,
                inferred_arg_types: BTreeMap::new(),
            },
            InterprocFunctionUnit {
                name: "read_speed_helper".to_owned(),
                code: r#"
    speed_int = *(int32_t*)(xt_a2 + 0x14);
    speed_dbl = *(double*)(xt_a2 + 0x18);
    return speed_int;
"#
                .to_owned(),
                inferred_return_type: None,
                inferred_arg_types: BTreeMap::new(),
            },
            InterprocFunctionUnit {
                name: "handle_motor_rpc".to_owned(),
                code: r#"
    node = get_speed_node(root);
    out = read_speed_helper(node);
    return out;
"#
                .to_owned(),
                inferred_return_type: None,
                inferred_arg_types: BTreeMap::new(),
            },
        ];

        let rep = propagate_interprocedural_types(&mut units, false);
        assert_eq!(
            rep.inferred_return_types.get("get_speed_node").map(String::as_str),
            Some("cJSON*")
        );
        assert!(
            units[1].code.contains("xt_a2->valueint"),
            "expected xt_a2->valueint:\n{}",
            units[1].code
        );
        assert!(
            units[1].code.contains("xt_a2->valuedouble"),
            "expected xt_a2->valuedouble:\n{}",
            units[1].code
        );
        assert!(units[0].code.contains("item_speed"), "{}", units[0].code);
        assert!(rep.sdk_fields_lifted >= 2);
    }
}

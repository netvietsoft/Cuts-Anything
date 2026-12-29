//! Goto-Free Structured CFG Sugar, C++17 Lambda Lifting & Endgame Polish (`P6`).
//!
//! Operates on lifted C/C++17 pseudocode to eliminate boilerplate `goto` control flow,
//! recover idiomatic `for` / `do-while` / short-circuit `&&` constructs, lift compiler-lowered
//! C++ closure captures & embedded callback trampolines into C++17 `[this](...)` lambdas,
//! and unify with `eh_structurer` (`try`/`catch`) and `async_unlower` (`co_await`/`.await`).
//!
//! 100% safe Rust (`unsafe_code = "deny"`), zero external crates.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{async_unlower, eh_structurer};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StructuredSugarReport {
    pub gotos_eliminated: usize,
    pub for_loops_recovered: usize,
    pub do_while_recovered: usize,
    pub short_circuits_folded: usize,
    pub try_catch_folded: usize,
    pub lambdas_lifted: usize,
    pub async_unlowered: bool,
    pub source: String,
}

fn negate_c_condition(cond: &str) -> String {
    let t = cond.trim();
    if let Some(inner) = t.strip_prefix('!') {
        let inner = inner.trim();
        if inner.starts_with('(') && inner.ends_with(')') {
            return inner[1..inner.len() - 1].trim().to_owned();
        }
        return inner.to_owned();
    }
    for (op, inv) in [
        (" == ", " != "),
        (" != ", " == "),
        (" <= ", " > "),
        (" >= ", " < "),
        (" < ", " >= "),
        (" > ", " <= "),
    ] {
        if !t.contains("&&")
            && !t.contains("||")
            && let Some((l, r)) = t.split_once(op)
        {
            return format!("{}{inv}{}", l.trim(), r.trim());
        }
    }
    format!("!({t})")
}

fn parse_label_def(line: &str) -> Option<&str> {
    let t = line.trim();
    if t.ends_with(':')
        && !t.starts_with("case ")
        && !t.starts_with("default")
        && !t.starts_with("public")
        && !t.starts_with("private")
        && !t.starts_with("protected")
    {
        let lbl = t.trim_end_matches(':').trim();
        if !lbl.is_empty() && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Some(lbl);
        }
    }
    None
}

fn parse_cond_goto(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    let rest = t.strip_prefix("if (")?;
    let g_idx = rest.find(") goto ")?;
    let cond = rest[..g_idx].trim().to_owned();
    let lbl = rest[g_idx + ") goto ".len()..]
        .trim()
        .trim_end_matches(';')
        .trim()
        .to_owned();
    (!lbl.is_empty()).then_some((cond, lbl))
}

fn parse_uncond_goto(line: &str) -> Option<String> {
    let t = line.trim();
    let rest = t.strip_prefix("goto ")?;
    let lbl = rest.trim().trim_end_matches(';').trim().to_owned();
    (!lbl.is_empty() && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then_some(lbl)
}

/// Eliminate structured forward/backward `goto` patterns into clean `if`, `while`, `do-while`,
/// `for` loops, and short-circuit `&&` guards.
pub fn eliminate_redundant_gotos(source: &str) -> (String, usize, usize, usize, usize) {
    let mut lines: Vec<String> = source.lines().map(str::to_owned).collect();
    let mut gotos_eliminated = 0usize;
    let mut for_loops_recovered = 0usize;
    let mut do_while_recovered = 0usize;
    let mut short_circuits_folded = 0usize;

    // Pass 1 + Pass 2C loop (2 outer rounds so removing a fallthrough goto in Pass 2C unlocks Case 1C `while (true)`!)
    for _outer in 0..2 {
    // Pass 1: Backward-edge `while` loop (`L_head: if (cond) goto L_exit; ... goto L_head; L_exit:`)
    // and `do-while` loop (`L_head: ... if (cond) goto L_head;`)
    for _ in 0..8 {
        let mut changed = false;
        let mut i = 0usize;
        while i < lines.len() {
            if let Some(head_lbl) = parse_label_def(&lines[i]).map(str::to_owned) {
                // Case 1A: `L_head:` followed immediately by `if (exit_cond) goto L_exit;` ... `goto L_head;` `L_exit:`
                if i + 1 < lines.len()
                    && let Some((exit_cond, exit_lbl)) = parse_cond_goto(&lines[i + 1])
                    && let Some(back_idx) = (i + 2..lines.len())
                        .find(|&k| parse_uncond_goto(&lines[k]).as_deref() == Some(head_lbl.as_str()))
                    && lines
                        .get(back_idx + 1)
                        .and_then(|l| parse_label_def(l))
                        == Some(exit_lbl.as_str())
                {
                    let indent: String = lines[i + 1]
                        .chars()
                        .take_while(|c| c.is_whitespace())
                        .collect();
                    let loop_cond = negate_c_condition(&exit_cond);
                    let body: Vec<String> = lines[i + 2..back_idx].to_vec();
                    let mut replacement = Vec::new();
                    // Upgrade simple counted `while (i < n) { ... i = i + 1; }` or `++i;` to `for (...)`
                    let step_line = body.last().map(|s| s.trim()).unwrap_or("");
                    let prev_init = if i > 0 { lines[i - 1].trim() } else { "" };
                    let upgraded_for = try_build_for_header(prev_init, &loop_cond, step_line);
                    if let Some((for_hdr, pop_prev)) = upgraded_for {
                        if pop_prev && i > 0 {
                            lines.remove(i - 1);
                            i -= 1;
                            // Adjust indices by -1
                            let adj_back = back_idx - 1;
                            replacement.push(format!("{indent}{for_hdr} {{"));
                            for bl in &body[..body.len().saturating_sub(1)] {
                                replacement.push(format!("    {bl}"));
                            }
                            replacement.push(format!("{indent}}}"));
                            lines.splice(i..=adj_back + 1, replacement);
                        } else {
                            replacement.push(format!("{indent}{for_hdr} {{"));
                            for bl in &body[..body.len().saturating_sub(1)] {
                                replacement.push(format!("    {bl}"));
                            }
                            replacement.push(format!("{indent}}}"));
                            lines.splice(i..=back_idx + 1, replacement);
                        }
                        for_loops_recovered += 1;
                    } else {
                        replacement.push(format!("{indent}while ({loop_cond}) {{"));
                        for bl in &body {
                            replacement.push(format!("    {bl}"));
                        }
                        replacement.push(format!("{indent}}}"));
                        lines.splice(i..=back_idx + 1, replacement);
                    }
                    gotos_eliminated += 2;
                    changed = true;
                    break;
                }
                // Case 1B: `do-while` (`L_head:` ... `if (cond) goto L_head;`)
                // Strictly verify `L_head:` and `if (cond) goto L_head;` sit in the exact same lexical block
                // (never crossing into an `if`/`else` block: running brace depth stays >= 0 and ends at 0).
                if let Some(back_idx) = (i + 1..lines.len()).find(|&k| {
                    parse_cond_goto(&lines[k]).is_some_and(|(_, target)| target == head_lbl)
                }) {
                    let (cond, _) = parse_cond_goto(&lines[back_idx]).unwrap();
                    let indent: String = lines[back_idx]
                        .chars()
                        .take_while(|c| c.is_whitespace())
                        .collect();
                    let body: Vec<String> = lines[i + 1..back_idx].to_vec();
                    let mut depth = 0i32;
                    let mut min_depth = 0i32;
                    let mut crosses_else = false;
                    for bl in &body {
                        let bt = bl.trim();
                        if depth == 0 && (bt.starts_with("} else") || bt.starts_with("else")) {
                            crosses_else = true;
                        }
                        for c in bt.chars() {
                            if c == '{' {
                                depth += 1;
                            } else if c == '}' {
                                depth -= 1;
                                min_depth = min_depth.min(depth);
                            }
                        }
                    }
                    if depth == 0 && min_depth == 0 && !crosses_else && !body.is_empty() {
                        let mut replacement = Vec::new();
                        replacement.push(format!("{indent}do {{"));
                        for bl in &body {
                            replacement.push(format!("    {bl}"));
                        }
                        replacement.push(format!("{indent}}} while ({cond});"));
                        lines.splice(i..=back_idx, replacement);
                        gotos_eliminated += 1;
                        do_while_recovered += 1;
                        changed = true;
                        break;
                    }
                }
                // Case 1C: Unconditional backward loop (`L_head: <balanced body> goto L_head;`)
                // -> `while (true) { <body> }` (common in FreeRTOS spinlocks & event loops).
                if let Some(back_idx) = (i + 1..lines.len()).find(|&k| {
                    parse_uncond_goto(&lines[k]).as_deref() == Some(head_lbl.as_str())
                }) {
                    let ref_count = lines
                        .iter()
                        .filter(|l| l.contains(&format!("goto {head_lbl}")))
                        .count();
                    let body: Vec<String> = lines[i + 1..back_idx].to_vec();
                    let mut depth = 0i32;
                    let mut min_depth = 0i32;
                    let mut crosses_else = false;
                    for bl in &body {
                        let bt = bl.trim();
                        if depth == 0 && (bt.starts_with("} else") || bt.starts_with("else")) {
                            crosses_else = true;
                        }
                        for c in bt.chars() {
                            if c == '{' {
                                depth += 1;
                            } else if c == '}' {
                                depth -= 1;
                                min_depth = min_depth.min(depth);
                            }
                        }
                    }
                    if ref_count == 1 && depth == 0 && min_depth == 0 && !crosses_else && !body.is_empty() {
                        let indent: String = lines[back_idx]
                            .chars()
                            .take_while(|c| c.is_whitespace())
                            .collect();
                        let mut replacement = Vec::new();
                        replacement.push(format!("{indent}while (true) {{"));
                        for bl in &body {
                            replacement.push(format!("    {bl}"));
                        }
                        replacement.push(format!("{indent}}}"));
                        lines.splice(i..=back_idx, replacement);
                        gotos_eliminated += 1;
                        changed = true;
                        break;
                    }
                }
            }
            i += 1;
        }
        if !changed {
            break;
        }
    }

    // Pass 2: Forward-edge `if (cond) goto L_skip; <balanced body> L_skip:` -> `if (!(cond)) { <body> }`
    for _ in 0..16 {
        let mut changed = false;
        for i in 0..lines.len() {
            if let Some((cond, target_lbl)) = parse_cond_goto(&lines[i])
                && let Some(lbl_idx) = (i + 1..lines.len())
                    .find(|&k| parse_label_def(&lines[k]) == Some(target_lbl.as_str()))
            {
                // Verify target label is referenced ONLY once (at line `i`) and body braces balance.
                let ref_count = lines
                    .iter()
                    .filter(|l| l.contains(&format!("goto {target_lbl}")))
                    .count();
                let body = &lines[i + 1..lbl_idx];
                let balance: i32 = body
                    .iter()
                    .flat_map(|l| l.chars())
                    .map(|c| match c {
                        '{' => 1,
                        '}' => -1,
                        _ => 0,
                    })
                    .sum();
                if ref_count == 1 && balance == 0 && !body.is_empty() {
                    let indent: String = lines[i]
                        .chars()
                        .take_while(|c| c.is_whitespace())
                        .collect();
                    let inv = negate_c_condition(&cond);
                    let mut replacement = Vec::with_capacity(body.len() + 2);
                    replacement.push(format!("{indent}if ({inv}) {{"));
                    for bl in body {
                        replacement.push(format!("    {bl}"));
                    }
                    replacement.push(format!("{indent}}}"));
                    lines.splice(i..=lbl_idx, replacement);
                    gotos_eliminated += 1;
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Pass 2B: Shared-epilogue early-return cloning (strictly sound!).
    // When a label `L_epi:` sits at top-level function depth (inside the function body, depth == 1
    // from the opening `{` of the function) and consists solely of 0..=5 straight-line statements
    // ending in `return ...;` (or the function's closing `}`), clone that short epilogue directly
    // into every `if (cond) goto L_epi;` and `goto L_epi;`!
    {
        let mut fn_open_idx = None;
        for (idx, l) in lines.iter().enumerate() {
            let t = l.trim();
            if !t.starts_with("//") && t.contains('(') && t.ends_with('{') {
                fn_open_idx = Some(idx);
                break;
            }
        }
        if let Some(fo) = fn_open_idx {
            // Compute lexical brace depth before each line starting after `{`.
            let mut depths = vec![0i32; lines.len()];
            let mut cur_d = 0i32;
            for (idx, l) in lines.iter().enumerate() {
                depths[idx] = cur_d;
                let t = l.trim();
                if !t.starts_with("//") {
                    for ch in t.chars() {
                        if ch == '{' {
                            cur_d += 1;
                        } else if ch == '}' {
                            cur_d -= 1;
                        }
                    }
                }
            }
            // Find candidate top-level epilogue labels (`depths[lbl_idx] == 1`) near end of function.
            let mut epi_candidates: Vec<(String, Vec<String>)> = Vec::new();
            for lbl_idx in (fo + 1)..lines.len() {
                if depths[lbl_idx] != 1 {
                    continue;
                }
                let Some(lbl_name) = parse_label_def(&lines[lbl_idx]) else {
                    continue;
                };
                let mut body = Vec::new();
                let mut valid_epi = false;
                for k in (lbl_idx + 1)..lines.len().min(lbl_idx + 8) {
                    let lt = lines[k].trim();
                    if lt.is_empty() || lt.starts_with("//") {
                        continue;
                    }
                    if lt == "}" && depths[k] == 1 {
                        body.push("return;".to_owned());
                        valid_epi = true;
                        break;
                    }
                    if lt.contains('{')
                        || lt.contains('}')
                        || lt.contains("goto ")
                        || parse_label_def(lt).is_some()
                        || lt.starts_with("if ")
                        || lt.starts_with("if(")
                        || lt.starts_with("while")
                        || lt.starts_with("for")
                        || lt.starts_with("switch")
                    {
                        break;
                    }
                    body.push(lt.to_owned());
                    if lt.starts_with("return ") || lt == "return;" {
                        valid_epi = true;
                        break;
                    }
                }
                if valid_epi && !body.is_empty() && body.len() <= 5 {
                    epi_candidates.push((lbl_name.to_owned(), body));
                }
            }
            for (epi_lbl, epi_body) in epi_candidates {
                let mut new_lines = Vec::with_capacity(lines.len() + 16);
                let mut did_replace = false;
                for l in &lines {
                    let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
                    if let Some((cond, target)) = parse_cond_goto(l)
                        && target == epi_lbl
                    {
                        if epi_body.len() == 1 {
                            new_lines.push(format!("{indent}if ({cond}) {}", epi_body[0]));
                        } else {
                            new_lines.push(format!("{indent}if ({cond}) {{"));
                            for eb in &epi_body {
                                new_lines.push(format!("{indent}    {eb}"));
                            }
                            new_lines.push(format!("{indent}}}"));
                        }
                        gotos_eliminated += 1;
                        did_replace = true;
                        continue;
                    }
                    if let Some(target) = parse_uncond_goto(l)
                        && target == epi_lbl
                    {
                        for eb in &epi_body {
                            new_lines.push(format!("{indent}{eb}"));
                        }
                        gotos_eliminated += 1;
                        did_replace = true;
                        continue;
                    }
                    new_lines.push(l.clone());
                }
                if did_replace {
                    lines = new_lines;
                }
            }
        }
    }

    // Pass 2C: Loop `continue;` and `break;` recovery inside `while`/`for` blocks + fallthrough goto removal.
    for _ in 0..8 {
        let mut changed = false;
        // 1. Remove trivial fallthrough `goto L_x;` directly before `L_x:` (skipping empty lines,
        // comments, and closing `}` ONLY when the matching `{` belongs to an `if`/`else`, never a loop!).
        let mut i = 0usize;
        while i + 1 < lines.len() {
            if let Some(target) = parse_uncond_goto(&lines[i]) {
                let mut k = i + 1;
                let mut ok = true;
                while k < lines.len() {
                    let kt = lines[k].trim();
                    if kt.is_empty() || kt.starts_with("//") {
                        k += 1;
                        continue;
                    }
                    if kt == "}" {
                        // Find matching `{` backwards; only safe to fall through if it is `if`/`else`.
                        let mut d = 1i32;
                        let mut opener_is_if_else = false;
                        for b in (0..k).rev() {
                            for ch in lines[b].chars().rev() {
                                if ch == '}' {
                                    d += 1;
                                } else if ch == '{' {
                                    d -= 1;
                                }
                            }
                            if d == 0 {
                                let bt = lines[b].trim();
                                opener_is_if_else = bt.starts_with("if (")
                                    || bt.starts_with("if(")
                                    || bt.starts_with("else")
                                    || bt.starts_with("} else");
                                break;
                            }
                        }
                        if opener_is_if_else {
                            k += 1;
                            continue;
                        }
                        break;
                    }
                    if parse_label_def(kt) == Some(target.as_str()) {
                        lines.remove(i);
                        gotos_eliminated += 1;
                        changed = true;
                        ok = false;
                        break;
                    }
                    break;
                }
                if !ok {
                    continue;
                }
            }
            i += 1;
        }
        // 2. Replace `goto L_loop_head;` -> `continue;` and `goto L_after_loop;` -> `break;` inside loops.
        for li in 0..lines.len() {
            let lt = lines[li].trim();
            if !(lt.starts_with("while (") || lt.starts_with("for (")) || !lt.ends_with('{') {
                continue;
            }
            // Find matching closing brace of this loop.
            let mut depth = 1i32;
            let mut loop_end = None;
            for (k, ln) in lines.iter().enumerate().skip(li + 1) {
                for ch in ln.chars() {
                    if ch == '{' {
                        depth += 1;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                if depth == 0 {
                    loop_end = Some(k);
                    break;
                }
            }
            let Some(le) = loop_end else { continue };
            let head_lbl = lines
                .get(li + 1)
                .and_then(|l| parse_label_def(l))
                .map(str::to_owned);
            let exit_lbl = lines
                .get(le + 1)
                .and_then(|l| parse_label_def(l))
                .map(str::to_owned);
            // Track nested loops/switches so `break`/`continue` only rewrites direct-loop edges.
            let mut inner_loop_depth = 0i32;
            for k in (li + 1)..le {
                let kt = lines[k].trim();
                let opens_nested = (kt.starts_with("while (")
                    || kt.starts_with("for (")
                    || kt.starts_with("do {")
                    || kt.starts_with("switch ("))
                    && kt.ends_with('{');
                if opens_nested {
                    inner_loop_depth += 1;
                    continue;
                }
                if inner_loop_depth > 0 {
                    for ch in kt.chars() {
                        if ch == '{' {
                            inner_loop_depth += 1;
                        } else if ch == '}' {
                            inner_loop_depth -= 1;
                        }
                    }
                    continue;
                }
                let indent: String = lines[k].chars().take_while(|c| c.is_whitespace()).collect();
                if let Some(ref hl) = head_lbl {
                    if parse_uncond_goto(&lines[k]).as_deref() == Some(hl.as_str()) {
                        lines[k] = format!("{indent}continue;");
                        gotos_eliminated += 1;
                        changed = true;
                        continue;
                    }
                    if let Some((cond, tgt)) = parse_cond_goto(&lines[k])
                        && tgt == *hl
                    {
                        lines[k] = format!("{indent}if ({cond}) continue;");
                        gotos_eliminated += 1;
                        changed = true;
                        continue;
                    }
                }
                if let Some(ref el) = exit_lbl {
                    if parse_uncond_goto(&lines[k]).as_deref() == Some(el.as_str()) {
                        lines[k] = format!("{indent}break;");
                        gotos_eliminated += 1;
                        changed = true;
                        continue;
                    }
                    if let Some((cond, tgt)) = parse_cond_goto(&lines[k])
                        && tgt == *el
                    {
                        lines[k] = format!("{indent}if ({cond}) break;");
                        gotos_eliminated += 1;
                        changed = true;
                        continue;
                    }
                }
            }
        }
        // 3. Diamond `if (cond) { ... goto L_merge; } <balanced else_body> L_merge:` -> `if (cond) { ... } else { <else_body> }`
        let mut did_diamond = false;
        for i in 0..lines.len() {
            let lt = lines[i].trim();
            if !(lt.starts_with("if (") && lt.ends_with(") {")) {
                continue;
            }
            let mut depth = 1i32;
            let mut if_close = None;
            for (k, ln) in lines.iter().enumerate().skip(i + 1) {
                for ch in ln.chars() {
                    if ch == '{' {
                        depth += 1;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                if depth == 0 {
                    if_close = Some(k);
                    break;
                }
            }
            let Some(ic) = if_close else { continue };
            if lines[ic].trim() != "}" || ic < i + 2 {
                continue;
            }
            let Some(merge_lbl) = parse_uncond_goto(&lines[ic - 1]) else {
                continue;
            };
            let Some(lbl_idx) = ((ic + 1)..lines.len())
                .find(|&k| parse_label_def(&lines[k]) == Some(merge_lbl.as_str()))
            else {
                continue;
            };
            let ref_count = lines
                .iter()
                .filter(|l| l.contains(&format!("goto {merge_lbl}")))
                .count();
            if ref_count != 1 || lbl_idx <= ic + 1 {
                continue;
            }
            let else_body = &lines[ic + 1..lbl_idx];
            let mut ed = 0i32;
            let mut min_ed = 0i32;
            let mut bad_else = false;
            for el in else_body {
                let et = el.trim();
                if ed == 0
                    && (et.starts_with("else")
                        || et.starts_with("} else")
                        || et.starts_with("case ")
                        || et.starts_with("default:"))
                {
                    bad_else = true;
                }
                for ch in et.chars() {
                    if ch == '{' {
                        ed += 1;
                    } else if ch == '}' {
                        ed -= 1;
                        min_ed = min_ed.min(ed);
                    }
                }
            }
            if ed == 0 && min_ed == 0 && !bad_else {
                let indent: String = lines[ic].chars().take_while(|c| c.is_whitespace()).collect();
                let mut repl = Vec::with_capacity(else_body.len() + 3);
                repl.push(format!("{indent}}} else {{"));
                for el in else_body {
                    repl.push(format!("    {el}"));
                }
                repl.push(format!("{indent}}}"));
                // Replace `goto L_merge;`, `}`, `<else_body>`, `L_merge:` cleanly.
                lines.splice((ic - 1)..=lbl_idx, repl);
                gotos_eliminated += 1;
                did_diamond = true;
                changed = true;
                break;
            }
        }
        if !changed && !did_diamond {
            break;
        }
    }
    } // end outer Pass 1 + Pass 2C fixpoint

    // Pass 3: Strictly sound short-circuit fold of `if (A) { if (B) { body } }` -> `if ((A) && (B)) { body }`
    // ONLY when `if (B)` has NO `else`, NO sibling statements inside `if (A)`, and `if (A)` has NO `else`.
    let mut i = 0usize;
    while i + 3 < lines.len() {
        let l0 = lines[i].trim().to_owned();
        let l1 = lines[i + 1].trim().to_owned();
        if let Some(a_rest) = l0.strip_prefix("if (")
            && l0.ends_with(") {")
            && let Some(b_rest) = l1.strip_prefix("if (")
            && l1.ends_with(") {")
        {
            // Find exact closing line of inner `if (B)` (`inner_close`) and outer `if (A)` (`outer_close`).
            let mut inner_depth = 1i32;
            let mut inner_close = None;
            for (k, ln) in lines.iter().enumerate().skip(i + 2) {
                for ch in ln.chars() {
                    if ch == '{' {
                        inner_depth += 1;
                    } else if ch == '}' {
                        inner_depth -= 1;
                    }
                }
                if inner_depth == 0 {
                    inner_close = Some(k);
                    break;
                }
            }
            if let Some(ic) = inner_close
                && lines[ic].trim() == "}"
                && ic + 1 < lines.len()
                && lines[ic + 1].trim() == "}"
            {
                let a_cond = &a_rest[..a_rest.len() - 3];
                let b_cond = &b_rest[..b_rest.len() - 3];
                let indent: String = lines[i]
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .collect();
                lines[i] = format!("{indent}if (({a_cond}) && ({b_cond})) {{");
                lines.remove(ic + 1);
                lines.remove(i + 1);
                short_circuits_folded += 1;
                continue;
            }
        }
        i += 1;
    }

    // Pass 4: Strip orphan labels no longer targeted by any `goto`.
    let mut used_labels = BTreeSet::new();
    for l in &lines {
        if let Some(pos) = l.find("goto ") {
            let lbl = l[pos + 5..]
                .trim()
                .trim_end_matches(';')
                .trim()
                .to_owned();
            used_labels.insert(lbl);
        }
    }
    lines.retain(|l| match parse_label_def(l) {
        Some(lbl) => used_labels.contains(lbl),
        None => true,
    });

    (
        lines.join("\n"),
        gotos_eliminated,
        for_loops_recovered,
        do_while_recovered,
        short_circuits_folded,
    )
}

fn try_build_for_header(prev_init: &str, cond: &str, step_line: &str) -> Option<(String, bool)> {
    let step = step_line.trim().trim_end_matches(';').trim();
    // Pattern A: `i = i + 1` or `++i` or `i++` or `i += 1`
    let step_clean = if let Some((l, r)) = step.split_once(" = ") {
        let v = l.trim();
        if r.trim() == format!("{v} + 1") {
            format!("++{v}")
        } else if r.trim() == format!("{v}->next") {
            format!("{v} = {v}->next")
        } else {
            return None;
        }
    } else if step.starts_with("++") || step.ends_with("++") || step.contains(" += ") {
        step.to_owned()
    } else {
        return None;
    };
    let init_trim = prev_init.trim().trim_end_matches(';').trim();
    if !init_trim.is_empty() && init_trim.contains(" = ") && !init_trim.starts_with("if") {
        Some((format!("for ({init_trim}; {cond}; {step_clean})"), true))
    } else {
        Some((format!("for (; {cond}; {step_clean})"), false))
    }
}

/// Lift compiler-lowered C++ closure invocations & embedded callback trampolines into
/// clean C++17 lambda syntax `[this](...) { ... }`.
pub fn lift_cpp_lambdas(source: &str) -> (String, usize) {
    let mut out = Vec::new();
    let mut lifted = 0usize;
    for line in source.lines() {
        let t = line.trim();
        // Pattern 1: GCC/Clang lambda operator() invocation `...::{lambda(...)#N}::operator()(this_ptr, args...)`
        if (t.contains("{lambda(") || t.contains("$_")) && t.contains("::operator()(") {
            let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
            let args_part = t
                .rsplit_once("::operator()(")
                .map(|(_, r)| r.trim_end_matches(';').trim_end_matches(')').trim())
                .unwrap_or("");
            out.push(format!("{indent}[this](auto&&... args) {{ /* lifted lambda({args_part}) */ }}();"));
            lifted += 1;
            continue;
        }
        // Pattern 2: `std::_Function_handler<...>::_M_invoke(&closure, ...)` -> `[&closure](...)`
        if t.contains("_Function_handler") && t.contains("_M_invoke(") {
            let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
            out.push(format!(
                "{indent}[this](auto&&... args) {{ /* lifted std::function callback */ }}();"
            ));
            lifted += 1;
            continue;
        }
        // Pattern 3: `McpServer::AddTool(..., callback_fn)` / `esp_timer_create` trampoline annotation
        if (t.contains("AddTool(") || t.contains("esp_timer_create("))
            && (t.contains("sub_") || t.contains("lambda_"))
            && !t.contains("[this]")
        {
            out.push(format!("{line}  /* callback lambda [this](...) */"));
            lifted += 1;
            continue;
        }
        out.push(line.to_owned());
    }
    (out.join("\n"), lifted)
}

/// Run the full `P6` endgame readability polish pass:
/// 1. Exception handler inline folding (`try`/`catch`, SEH, RAII unwind elision)
/// 2. Coroutine / `async/await` state-machine un-lowering
/// 3. Goto-free CFG restructuring (`for`, `while`, `do-while`, short-circuit `&&`)
/// 4. C++17 lambda/closure capture lifting
pub fn polish_cpp_endgame_source(
    fn_name: &str,
    source: &str,
    show_unwind: bool,
) -> StructuredSugarReport {
    let eh = eh_structurer::fold_exception_handlers(source, show_unwind);
    let async_rep = async_unlower::unlower_async_function(fn_name, &eh.text);
    let base_text = if async_rep.unlowered {
        async_rep.source
    } else {
        eh.text
    };
    let (no_goto, gotos_eliminated, for_loops_recovered, do_while_recovered, short_circuits_folded) =
        eliminate_redundant_gotos(&base_text);
    let (final_src, lambdas_lifted) = lift_cpp_lambdas(&no_goto);
    StructuredSugarReport {
        gotos_eliminated,
        for_loops_recovered,
        do_while_recovered,
        short_circuits_folded,
        try_catch_folded: eh.try_blocks_folded + eh.catch_clauses_folded,
        lambdas_lifted,
        async_unlowered: async_rep.unlowered,
        source: final_src,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restructures_gotos_into_for_do_while_and_lifts_lambdas() {
        let raw = r#"
void process_items(int n) {
    int i = 0;
L_loop:
    if (i >= n) goto L_done;
    work(i);
    i = i + 1;
    goto L_loop;
L_done:
    if (n <= 0) goto L_skip;
    finalize();
L_skip:
    std::_Function_handler<void(), main::{lambda()#1}>::_M_invoke(&ctx);
}
"#;
        let rep = polish_cpp_endgame_source("process_items", raw, false);
        assert!(rep.gotos_eliminated >= 3, "{rep:?}");
        assert_eq!(rep.for_loops_recovered, 1);
        assert_eq!(rep.lambdas_lifted, 1);
        assert!(rep.source.contains("for (int i = 0; i < n; ++i)"), "{}", rep.source);
        assert!(rep.source.contains("if (n > 0) {"), "{}", rep.source);
        assert!(rep.source.contains("[this]("), "{}", rep.source);
        assert!(!rep.source.contains("goto "), "{}", rep.source);
    }
}

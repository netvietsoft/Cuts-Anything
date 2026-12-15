//! Compiler State-Machine Unfolder (Kotlin `suspend`/`invokeSuspend`, C# `async/await` & `yield`),
//! Navigation Graph Extractor (`Intent`, `NavGraph`, `LoadScene`, `FlutterNavigator`, `WebRouter`),
//! and Gameplay / Business FSM analyzer.

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NavigationEdge {
    pub from_screen: String,
    pub to_screen: String,
    pub trigger: String,
    pub mechanism: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateTransition {
    pub from_state: String,
    pub to_state: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateMachineSpec {
    pub owner_class: String,
    pub state_field: String,
    pub kind: String,
    pub states: Vec<String>,
    pub transitions: Vec<StateTransition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateFlowReport {
    pub status: String,
    pub coroutines_unfolded: usize,
    pub async_methods_unfolded: usize,
    pub navigation_edges_count: usize,
    pub state_machines_count: usize,
    pub navigation_edges: Vec<NavigationEdge>,
    pub state_machines: Vec<StateMachineSpec>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

fn expand_compact_braces(source: &str) -> String {
    if source.lines().count() > 4 || !source.contains('{') {
        return source.to_owned();
    }
    let mut pass1 = String::with_capacity(source.len() + 64);
    let mut depth = 0usize;
    let mut paren_depth = 0usize;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    let mut at_line_start = true;
    let mut chars = source.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(q) = in_str {
            if at_line_start {
                pass1.push_str(&"    ".repeat(depth));
                at_line_start = false;
            }
            pass1.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_str = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            if at_line_start {
                pass1.push_str(&"    ".repeat(depth));
                at_line_start = false;
            }
            in_str = Some(ch);
            pass1.push(ch);
            continue;
        }
        if ch == '\n' {
            pass1.push('\n');
            at_line_start = true;
            while matches!(chars.peek(), Some(' ' | '\t' | '\r')) {
                chars.next();
            }
            continue;
        }
        if ch == '\r' {
            continue;
        }
        if at_line_start && (ch == ' ' || ch == '\t') {
            continue;
        }
        match ch {
            '(' => {
                paren_depth += 1;
                if at_line_start {
                    pass1.push_str(&"    ".repeat(depth));
                    at_line_start = false;
                }
                pass1.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                if at_line_start {
                    pass1.push_str(&"    ".repeat(depth));
                    at_line_start = false;
                }
                pass1.push(ch);
            }
            '{' if paren_depth == 0 => {
                if at_line_start {
                    pass1.push_str(&"    ".repeat(depth));
                }
                pass1.push('{');
                pass1.push('\n');
                depth += 1;
                at_line_start = true;
                while matches!(chars.peek(), Some(' ' | '\t' | '\r')) {
                    chars.next();
                }
            }
            '}' if paren_depth == 0 => {
                depth = depth.saturating_sub(1);
                if !at_line_start {
                    pass1.push('\n');
                }
                pass1.push_str(&"    ".repeat(depth));
                pass1.push('}');
                while matches!(chars.peek(), Some(' ' | '\t' | '\r')) {
                    chars.next();
                }
                if chars.peek().is_some() && !matches!(chars.peek(), Some('\n' | ';' | ',' | ')')) {
                    pass1.push('\n');
                    at_line_start = true;
                } else {
                    at_line_start = false;
                }
            }
            ';' if paren_depth == 0 => {
                if at_line_start {
                    pass1.push_str(&"    ".repeat(depth));
                }
                pass1.push(';');
                pass1.push('\n');
                at_line_start = true;
                while matches!(chars.peek(), Some(' ' | '\t' | '\r')) {
                    chars.next();
                }
            }
            _ => {
                if at_line_start {
                    pass1.push_str(&"    ".repeat(depth));
                    at_line_start = false;
                }
                pass1.push(ch);
            }
        }
    }

    // Split inline `case N: <stmt>` labels onto their own lines
    let mut out = String::with_capacity(pass1.len() + 32);
    for raw in pass1.lines() {
        let t = raw.trim();
        let indent = &raw[..raw.len() - raw.trim_start().len()];
        if t.starts_with("case ")
            && let Some(colon) = t.find(':')
            && colon + 1 < t.len()
        {
            let lbl = t[..=colon].trim();
            let rest = t[colon + 1..].trim();
            if !rest.is_empty() {
                out.push_str(indent);
                out.push_str(lbl);
                out.push('\n');
                out.push_str(indent);
                out.push_str("    ");
                out.push_str(rest);
                out.push('\n');
                continue;
            }
        }
        out.push_str(raw);
        out.push('\n');
    }
    out
}

/// Unfolds Kotlin `Continuation` / `invokeSuspend` / `switch (this.label)` state-machine
/// scaffolding into sequential `suspend fun` + `await` style statements.
pub fn unfold_kotlin_coroutines(kt_source: &str) -> (String, usize) {
    let has_coro = kt_source.contains("COROUTINE_SUSPENDED")
        || kt_source.contains("invokeSuspend")
        || (kt_source.contains("this.label") && kt_source.contains("Continuation"));
    if !has_coro {
        return (kt_source.to_owned(), 0);
    }

    let expanded = expand_compact_braces(kt_source);
    let mut out_lines: Vec<String> = Vec::with_capacity(expanded.lines().count());
    let mut unfolded = 0usize;
    let mut in_suspend_block = false;
    let mut skip_next_return_suspended = false;

    for raw in expanded.lines() {
        let t = raw.trim();
        let indent = &raw[..raw.len() - raw.trim_start().len()];

        // Upgrade `fun ...Continuation...` or `fun invokeSuspend(...)` signatures to `suspend fun`
        if (t.starts_with("fun ")
            || t.starts_with("override fun ")
            || t.contains(" override fun ")
            || t.contains(" fun "))
            && (t.contains("Continuation") || t.contains("invokeSuspend"))
        {
            unfolded += 1;
            in_suspend_block = true;
            let mut cleaned_sig = raw.to_owned();
            if cleaned_sig.contains("override fun ") {
                cleaned_sig = cleaned_sig.replacen("override fun ", "suspend fun ", 1);
            } else if !cleaned_sig.contains("suspend fun ") {
                cleaned_sig = cleaned_sig.replacen("fun ", "suspend fun ", 1);
            }
            cleaned_sig = cleaned_sig.replace("invokeSuspend", "executeAsync");
            out_lines.push(cleaned_sig);
            continue;
        }

        if in_suspend_block {
            if t.contains("COROUTINE_SUSPENDED") {
                if t.starts_with("if ") {
                    skip_next_return_suspended = true;
                }
                continue;
            }
            if skip_next_return_suspended && (t.starts_with("return ") || t == "}") {
                if t == "}" {
                    skip_next_return_suspended = false;
                }
                continue;
            }
            if t.contains("ResultKt.throwOnFailure")
                || t.starts_with("this.label =")
                || t.contains("$continuation")
                || t.starts_with("when (this.label)")
                || t.starts_with("switch (this.label)")
                || t.starts_with("throw IllegalStateException(\"call to 'resume'")
            {
                continue;
            }
            if let Some(case_rest) = t.strip_prefix("case ").and_then(|s| s.strip_suffix(':')) {
                let _ = case_rest;
                out_lines.push(format!("{indent}// [suspend stage]"));
                continue;
            }
            if t == "break" || t == "break;" || t == "default:" {
                continue;
            }
        }

        // Clean `await()` helpers or continuation tail calls inline
        let mut rewritten = raw.to_owned();
        if rewritten.contains(".getResult()") {
            rewritten = rewritten.replace(".getResult()", "");
        }
        out_lines.push(rewritten);
    }

    if unfolded == 0 && kt_source.contains("COROUTINE_SUSPENDED") {
        unfolded = 1;
    }

    (
        out_lines.join("\n") + if kt_source.ends_with('\n') { "\n" } else { "" },
        unfolded,
    )
}

/// Unfolds C# compiler `IAsyncStateMachine.MoveNext()` / `<>1__state` / `<>2__current` iterator
/// and async boilerplate inside a `.cs` source string.
pub fn unfold_csharp_move_next(cs_source: &str) -> (String, usize) {
    let has_sm = cs_source.contains("<>1__state")
        || cs_source.contains("MoveNext")
        || cs_source.contains("AsyncTaskMethodBuilder")
        || cs_source.contains("GetAwaiter()");
    if !has_sm {
        return (cs_source.to_owned(), 0);
    }

    let expanded = expand_compact_braces(cs_source);
    let mut out_lines: Vec<String> = Vec::with_capacity(expanded.lines().count());
    let mut unfolded = 0usize;
    let is_iterator = expanded.contains("<>2__current");

    for raw in expanded.lines() {
        let t = raw.trim();
        let indent = &raw[..raw.len() - raw.trim_start().len()];

        // Strip compiler-generated state fields & state switch boilerplate
        if t.contains("<>1__state") && !t.starts_with("if ") {
            unfolded = unfolded.max(1);
            continue;
        }
        if t.contains("<>t__builder")
            || t.contains("AwaitUnsafeOnCompleted")
            || t.contains("SetStateMachine")
            || t.starts_with("switch (<>1__state)")
            || t.starts_with("switch (state)")
        {
            unfolded = unfolded.max(1);
            continue;
        }
        if t.starts_with("case ") && t.ends_with(':') {
            continue;
        }
        if let Some(rhs) = t.strip_prefix("<>2__current = ") {
            let val = rhs.trim_end_matches(';');
            out_lines.push(format!("{indent}yield return {val};"));
            unfolded += 1;
            continue;
        }
        if t.contains(".GetAwaiter()") {
            let clean = t.replace(".GetAwaiter().GetResult()", "");
            let expr = clean.trim_end_matches(';');
            if expr.contains('=') {
                if let Some((lhs, rhs)) = expr.split_once('=') {
                    out_lines.push(format!("{indent}{} = await {};", lhs.trim(), rhs.trim()));
                } else {
                    out_lines.push(format!("{indent}await {expr};"));
                }
            } else {
                out_lines.push(format!("{indent}await {expr};"));
            }
            unfolded += 1;
            continue;
        }
        if is_iterator && t.contains("SetResult(") {
            out_lines.push(format!("{indent}yield break;"));
            continue;
        }
        if let Some(idx_task) = t.find("Task<")
            && t.contains('(')
            && !t.contains("async ")
            && (t.starts_with("public ") || t.starts_with("private ") || t.starts_with("internal "))
        {
            let pref = &t[..idx_task];
            let rest = &t[idx_task..];
            out_lines.push(format!("{indent}{pref}async {rest}"));
            unfolded += 1;
            continue;
        }
        if t.contains(" Task ")
            && t.contains('(')
            && !t.contains("async ")
            && (t.starts_with("public ") || t.starts_with("private ") || t.starts_with("internal "))
        {
            out_lines.push(format!(
                "{indent}{}",
                t.replacen(" Task ", " async Task ", 1)
            ));
            unfolded += 1;
            continue;
        }

        out_lines.push(raw.to_owned());
    }

    (
        out_lines.join("\n") + if cs_source.ends_with('\n') { "\n" } else { "" },
        unfolded,
    )
}

/// Folds C# compiler `<MethodName>d__N` async/iterator state-machine types back into their
/// parent class methods and hides standalone `<MethodName>d__N` helper files.
pub fn fold_csharp_state_machine_classes(
    files: &mut Vec<(String, String, String)>, // (fqn, class_name, csharp_source)
) -> usize {
    let mut folded = 0usize;
    let mut sm_indices = Vec::new();
    let mut sm_bodies: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (idx, (fqn, cls, src)) in files.iter().enumerate() {
        let is_sm_name = (cls.contains("d__") || fqn.contains("d__"))
            && (src.contains("MoveNext")
                || src.contains("<>1__state")
                || src.contains("IAsyncStateMachine"));
        if is_sm_name {
            let (clean_sm, _) = unfold_csharp_move_next(src);
            // Extract target method name before `d__`
            let method_stem = cls
                .split("d__")
                .next()
                .unwrap_or(cls)
                .trim_matches('_')
                .trim_matches('<')
                .trim_matches('>');
            if !method_stem.is_empty() {
                let parent_prefix = fqn
                    .rsplit_once(['+', '.', '/'])
                    .map(|(p, _)| p)
                    .unwrap_or("");
                let key = if parent_prefix.is_empty() {
                    method_stem.to_owned()
                } else {
                    format!("{parent_prefix}.{method_stem}")
                };
                let body_lines: Vec<String> = clean_sm
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty()
                            && !t.starts_with("namespace ")
                            && !t.starts_with("class ")
                            && !t.contains(" class ")
                            && !t.contains("MoveNext(")
                            && !t.starts_with("using ")
                            && !t.starts_with("///")
                            && t != "{"
                            && t != "}"
                    })
                    .map(str::to_owned)
                    .collect();
                sm_bodies.insert(key, body_lines);
                sm_indices.push(idx);
            }
        }
    }

    // Upgrade non-SM classes using `unfold_csharp_move_next` and splice unfolded state-machine bodies
    for (idx, (fqn, _, src)) in files.iter_mut().enumerate() {
        if sm_indices.contains(&idx) {
            continue;
        }
        let (rewritten, cnt) = unfold_csharp_move_next(src);
        *src = rewritten;
        folded += cnt;

        for (k, body_lines) in &sm_bodies {
            let (parent_fqn, method_nm) = k.rsplit_once('.').unwrap_or(("", k.as_str()));
            if !parent_fqn.is_empty() && !fqn.contains(parent_fqn) && parent_fqn != *fqn {
                continue;
            }
            if src.contains(&format!("{method_nm}(")) && !src.contains("async ") {
                *src = src.replacen("Task<", "async Task<", 1);
                if let Some(first_body_line) = body_lines.first() {
                    let _ = first_body_line;
                    if let Some(pos) = src.find(&format!("{method_nm}("))
                        && let Some(brace) = src[pos..].find('{').map(|r| pos + r + 1)
                    {
                        let injected = format!(
                            "\n        // [unfolded IAsyncStateMachine: {method_nm}]\n        {}\n",
                            body_lines.join("\n        ")
                        );
                        src.insert_str(brace, &injected);
                        folded += 1;
                    }
                }
            }
        }
    }

    for idx in sm_indices.into_iter().rev() {
        files.remove(idx);
    }
    folded
}

fn extract_quoted_arg(s: &str) -> Option<String> {
    let qpos = s.find('"').or_else(|| s.find('\''))?;
    let q = s.as_bytes()[qpos] as char;
    let rest = &s[qpos + 1..];
    let end = rest.find(q)?;
    let val = &rest[..end];
    if val.is_empty() || val.len() > 128 {
        None
    } else {
        Some(val.to_owned())
    }
}

/// Extracts cross-screen Navigation Graphs and Gameplay/Business State Machines across workspace files.
pub fn analyze_workspace_flows(
    source_texts: &[(String, String)],
    layout_xmls: &[(String, String)],
    output_dir: Option<&Path>,
) -> Result<StateFlowReport> {
    let mut coroutines_unfolded = 0usize;
    let mut async_methods_unfolded = 0usize;
    let mut navigation_edges = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut state_machines = Vec::new();
    let mut seen_sm = BTreeSet::new();

    for (owner, src) in source_texts {
        if src.contains("COROUTINE_SUSPENDED") || src.contains("invokeSuspend") {
            let (_, c) = unfold_kotlin_coroutines(src);
            coroutines_unfolded += c;
        }
        if src.contains("<>1__state") || src.contains("GetAwaiter()") {
            let (_, c) = unfold_csharp_move_next(src);
            async_methods_unfolded += c;
        }

        for line in src.lines() {
            let t = line.trim();
            // Android Intent / Navigation
            if (t.contains("startActivity(") || t.contains("new Intent(") || t.contains("Intent("))
                && let Some(idx) = t.find(".class").or_else(|| t.find("::class"))
            {
                let pref = &t[..idx];
                let tok = pref
                    .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
                    .next()
                    .unwrap_or("");
                if !tok.is_empty()
                    && seen_edges.insert((owner.clone(), tok.to_owned(), "AndroidIntent".into()))
                {
                    navigation_edges.push(NavigationEdge {
                        from_screen: owner.clone(),
                        to_screen: tok.to_owned(),
                        trigger: t.chars().take(96).collect(),
                        mechanism: "AndroidIntent".into(),
                    });
                }
            } else if (t.contains("LoadScene(") || t.contains("LoadSceneAsync("))
                && let Some(scene) = extract_quoted_arg(t)
                && seen_edges.insert((owner.clone(), scene.clone(), "UnityLoadScene".into()))
            {
                navigation_edges.push(NavigationEdge {
                    from_screen: owner.clone(),
                    to_screen: scene,
                    trigger: t.chars().take(96).collect(),
                    mechanism: "UnityLoadScene".into(),
                });
            } else if (t.contains("Navigator.push") || t.contains("context.go("))
                && let Some(route) = extract_quoted_arg(t)
                && seen_edges.insert((owner.clone(), route.clone(), "FlutterNavigator".into()))
            {
                navigation_edges.push(NavigationEdge {
                    from_screen: owner.clone(),
                    to_screen: route,
                    trigger: t.chars().take(96).collect(),
                    mechanism: "FlutterNavigator".into(),
                });
            } else if (t.contains("navigate(")
                || t.contains("router.push(")
                || t.contains("<Route"))
                && let Some(route) = extract_quoted_arg(t)
                && seen_edges.insert((owner.clone(), route.clone(), "WebRouter".into()))
            {
                navigation_edges.push(NavigationEdge {
                    from_screen: owner.clone(),
                    to_screen: route,
                    trigger: t.chars().take(96).collect(),
                    mechanism: "WebRouter".into(),
                });
            }
        }

        // Detect FSM `switch (expr)` / `when (expr)` blocks
        let lines: Vec<&str> = src.lines().collect();
        for (li, &raw) in lines.iter().enumerate() {
            let t = raw.trim();
            let switch_var = if let Some(rest) = t.strip_prefix("switch (") {
                rest.split(')').next().map(str::trim)
            } else if let Some(rest) = t.strip_prefix("when (") {
                rest.split(')').next().map(str::trim)
            } else {
                None
            };
            let Some(var) = switch_var else {
                continue;
            };
            if var.is_empty() || var.len() > 64 {
                continue;
            }
            let lower_var = var.to_ascii_lowercase();
            if !(lower_var.contains("state")
                || lower_var.contains("phase")
                || lower_var.contains("step")
                || lower_var.contains("mode")
                || lower_var.contains("status"))
            {
                continue;
            }
            let mut states = BTreeSet::new();
            let mut transitions = Vec::new();
            let mut cur_case: Option<String> = None;
            for &body_line in lines[li + 1..].iter().take(80) {
                let bt = body_line.trim();
                if bt == "}" && cur_case.is_some() {
                    break;
                }
                if let Some(c) = bt.strip_prefix("case ").and_then(|s| s.strip_suffix(':')) {
                    let cname = c.trim().to_owned();
                    states.insert(cname.clone());
                    cur_case = Some(cname);
                } else if let Some(ref c_state) = cur_case
                    && let Some(rhs) = bt.strip_prefix(&format!("{var} ="))
                {
                    let to_s = rhs.trim().trim_end_matches(';').trim().to_owned();
                    if !to_s.is_empty() {
                        states.insert(to_s.clone());
                        transitions.push(StateTransition {
                            from_state: c_state.clone(),
                            to_state: to_s,
                            action: bt.to_owned(),
                        });
                    }
                }
            }
            if states.len() >= 2 && seen_sm.insert((owner.clone(), var.to_owned())) {
                state_machines.push(StateMachineSpec {
                    owner_class: owner.clone(),
                    state_field: var.to_owned(),
                    kind: "FiniteStateMachine".into(),
                    states: states.into_iter().collect(),
                    transitions,
                });
            }
        }
    }

    for (xml_name, xml_body) in layout_xmls {
        for chunk in xml_body.split("app:destination=\"").skip(1) {
            if let Some((dest, _)) = chunk.split_once('"')
                && seen_edges.insert((xml_name.clone(), dest.to_owned(), "NavGraphAction".into()))
            {
                navigation_edges.push(NavigationEdge {
                    from_screen: xml_name.clone(),
                    to_screen: dest.to_owned(),
                    trigger: "navigation_xml".into(),
                    mechanism: "NavGraphAction".into(),
                });
            }
        }
    }

    let mut report = StateFlowReport {
        status: "ok".into(),
        coroutines_unfolded,
        async_methods_unfolded,
        navigation_edges_count: navigation_edges.len(),
        state_machines_count: state_machines.len(),
        navigation_edges,
        state_machines,
        written_files: Vec::new(),
    };

    if let Some(out) = output_dir {
        let fdir = out.join("flow");
        fs::create_dir_all(&fdir)?;
        let nav_p = fdir.join("navigation-graph.json");
        let sm_p = fdir.join("state-machines.json");
        fs::write(
            &nav_p,
            serde_json::to_string_pretty(&report.navigation_edges)?,
        )?;
        fs::write(&sm_p, serde_json::to_string_pretty(&report.state_machines)?)?;
        report.written_files = vec![nav_p.display().to_string(), sm_p.display().to_string()];
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfolds_kotlin_coroutine_csharp_async_and_extracts_navigation_fsm() {
        let raw_kt = r#"
class AuthRepo {
    override fun invokeSuspend(p0: Any?): Any? {
        val cor = IntrinsicsKt.getCOROUTINE_SUSPENDED()
        when (this.label) {
            case 0:
                ResultKt.throwOnFailure(p0)
                this.label = 1
                if (api.login() == cor) {
                    return cor
                }
            case 1:
                ResultKt.throwOnFailure(p0)
                return p0
        }
    }
}
"#;
        let (clean_kt, kc) = unfold_kotlin_coroutines(raw_kt);
        assert!(kc >= 1);
        assert!(clean_kt.contains("suspend fun executeAsync("));
        assert!(!clean_kt.contains("COROUTINE_SUSPENDED"));
        assert!(!clean_kt.contains("ResultKt.throwOnFailure"));

        let mut files = vec![
            (
                "Game.LoginService".into(),
                "LoginService".into(),
                "public class LoginService {\n    public Task<string> SignInAsync() {\n        return Task.FromResult(\"\");\n    }\n}\n".into(),
            ),
            (
                "Game.LoginService+<SignInAsync>d__2".into(),
                "<SignInAsync>d__2".into(),
                "public class <SignInAsync>d__2 : IAsyncStateMachine {\n    public int <>1__state;\n    void MoveNext() {\n        var res = client.PostAsync().GetAwaiter().GetResult();\n    }\n}\n".into(),
            ),
        ];
        let folded = fold_csharp_state_machine_classes(&mut files);
        assert!(folded >= 1);
        assert_eq!(files.len(), 1);
        assert!(files[0].2.contains("async Task<string>"));
        assert!(files[0].2.contains("await client.PostAsync()"));

        let sources = vec![
            (
                "MainActivity".into(),
                "startActivity(new Intent(this, BattleActivity.class));\nswitch (gameState) {\ncase 0:\n    gameState = 1;\n    break;\ncase 1:\n    gameState = 2;\n    break;\n}\n".into(),
            ),
            (
                "LobbyController".into(),
                "SceneManager.LoadScene(\"BattleArena\");".into(),
            ),
        ];
        let dir = crate::oss_resolver::create_scoped_temp_dir("state_flow_test").unwrap();
        let flow_rep = analyze_workspace_flows(&sources, &[], Some(dir.path())).unwrap();
        assert_eq!(flow_rep.navigation_edges_count, 2);
        assert_eq!(flow_rep.state_machines_count, 1);
        assert!(dir.path().join("flow/navigation-graph.json").is_file());
    }
}

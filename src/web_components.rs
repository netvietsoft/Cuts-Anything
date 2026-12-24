//! Web / Electron (`app.asar`) Webpack/Vite De-bundler, React JSX/TSX, Vue SFC,
//! and Redux/Zustand State Container reconstructor.

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::asar;
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;

const MAX_BUNDLE_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_WEB_MODULES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebComponentKind {
    ReactComponent,
    VueSfc,
    StateStore,
    Module,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebComponentRecord {
    pub name: String,
    pub relative_path: String,
    pub kind: WebComponentKind,
    #[serde(default)]
    pub hooks: Vec<String>,
    #[serde(default)]
    pub child_components: Vec<String>,
    #[serde(default)]
    pub ipc_channels: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebUnbundleReport {
    pub status: String,
    pub bundles_scanned: usize,
    pub modules_extracted: usize,
    pub react_components: usize,
    pub vue_components: usize,
    pub state_containers: usize,
    pub components: Vec<WebComponentRecord>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

fn sanitize_web_path(raw: &str) -> String {
    let stripped = raw
        .trim_start_matches("webpack:///")
        .trim_start_matches("./")
        .trim_start_matches('/');
    let mut parts = Vec::new();
    for seg in stripped.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        let clean: String = seg
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if !clean.is_empty() {
            parts.push(clean);
        }
    }
    if parts.is_empty() {
        "module.js".into()
    } else {
        parts.join("/")
    }
}

/// Lifts `React.createElement(Tag, {props}, ...children)` and `_jsx(Tag, {children: ...})` patterns into JSX.
/// Lifts innermost calls first so nested `React.createElement(...)` arguments expand into nested JSX.
pub fn lift_create_element_to_jsx(js: &str) -> String {
    let mut out = js.to_owned();
    const PATS: [&str; 4] = [
        "React.createElement(",
        "react__WEBPACK_IMPORTED_MODULE_0__.createElement(",
        "_jsxRuntime.jsx(",
        "_jsxRuntime.jsxs(",
    ];
    let mut search_end = out.len();
    for _ in 0..512 {
        let best = PATS
            .iter()
            .filter_map(|pat| out[..search_end].rfind(pat).map(|pos| (pos, *pat)))
            .max_by_key(|(pos, _)| *pos);
        let Some((call_start, pat)) = best else {
            break;
        };
        let args_start = call_start + pat.len();
        if let Some((end_paren, args_str)) = extract_balanced_parens(&out, args_start - 1)
            && let Some(jsx) = convert_create_element_args(args_str)
        {
            out.replace_range(call_start..=end_paren, &jsx);
            search_end = out.len();
        } else {
            search_end = call_start;
        }
    }
    out
}

fn extract_balanced_parens(s: &str, open_pos: usize) -> Option<(usize, &str)> {
    let bytes = s.as_bytes();
    if bytes.get(open_pos) != Some(&b'(') {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str: Option<u8> = None;
    let mut esc = false;
    for (idx, &b) in bytes[open_pos..].iter().enumerate().take(4096) {
        if esc {
            esc = false;
            continue;
        }
        if let Some(q) = in_str {
            if b == b'\\' {
                esc = true;
            } else if b == q {
                in_str = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => in_str = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    let close_pos = open_pos + idx;
                    return Some((close_pos, &s[open_pos + 1..close_pos]));
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth_p = 0i32;
    let mut depth_b = 0i32;
    let mut in_str: Option<u8> = None;
    let mut esc = false;
    let mut last = 0usize;
    for (i, &b) in s.as_bytes().iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if let Some(q) = in_str {
            if b == b'\\' {
                esc = true;
            } else if b == q {
                in_str = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => in_str = Some(b),
            b'(' | b'[' => depth_p += 1,
            b')' | b']' => depth_p -= 1,
            b'{' => depth_b += 1,
            b'}' => depth_b -= 1,
            b',' if depth_p == 0 && depth_b == 0 => {
                parts.push(s[last..i].trim());
                last = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[last..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn convert_create_element_args(args_str: &str) -> Option<String> {
    let parts = split_top_level_commas(args_str);
    let raw_tag = (*parts.first()?).trim();
    let tag = if (raw_tag.starts_with('"') && raw_tag.ends_with('"'))
        || (raw_tag.starts_with('\'') && raw_tag.ends_with('\''))
    {
        &raw_tag[1..raw_tag.len() - 1]
    } else if raw_tag
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
    {
        raw_tag
    } else {
        return None;
    };
    if tag.is_empty() || tag.len() > 64 {
        return None;
    }

    let mut attrs_out = String::new();
    if let Some(&props) = parts.get(1)
        && props != "null"
        && props != "undefined"
        && props.starts_with('{')
        && props.ends_with('}')
    {
        let inner = &props[1..props.len() - 1];
        for kv in split_top_level_commas(inner) {
            if let Some((k, v)) = kv.split_once(':') {
                let kclean = k.trim().trim_matches('"').trim_matches('\'');
                let vclean = v.trim();
                if kclean == "children" || kclean.is_empty() {
                    continue;
                }
                if vclean.starts_with('"') && vclean.ends_with('"') {
                    attrs_out.push_str(&format!(" {kclean}={vclean}"));
                } else {
                    attrs_out.push_str(&format!(" {kclean}={{{vclean}}}"));
                }
            }
        }
    }

    if parts.len() <= 2 {
        Some(format!("<{tag}{attrs_out} />"))
    } else {
        let mut children = String::new();
        for ch in &parts[2..] {
            let c = ch.trim();
            if ((c.starts_with('"') && c.ends_with('"'))
                || (c.starts_with('\'') && c.ends_with('\'')))
                && c.len() >= 2
            {
                children.push_str(&c[1..c.len() - 1]);
            } else if c.starts_with('<')
                && c.ends_with('>')
                && c.as_bytes()
                    .get(1)
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'/' || *b == b'>')
            {
                children.push_str(c);
            } else {
                children.push_str(&format!("{{{c}}}"));
            }
        }
        Some(format!("<{tag}{attrs_out}>{children}</{tag}>"))
    }
}

fn try_extract_inline_sourcemap(js: &str) -> Vec<(String, String)> {
    const MARKER: &str = "sourceMappingURL=data:application/json";
    let Some(mpos) = js.find(MARKER) else {
        return Vec::new();
    };
    let tail = &js[mpos + MARKER.len()..];
    let Some(b64_start) = tail.find("base64,") else {
        return Vec::new();
    };
    let rest = &tail[b64_start + 7..];
    let b64_end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '*')
        .unwrap_or(rest.len());
    let Ok(raw_json) = B64.decode(&rest[..b64_end]) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw_json) else {
        return Vec::new();
    };
    let Some(sources) = val.get("sources").and_then(Value::as_array) else {
        return Vec::new();
    };
    let Some(contents) = val.get("sourcesContent").and_then(Value::as_array) else {
        return Vec::new();
    };
    sources
        .iter()
        .zip(contents.iter())
        .filter_map(|(s, c)| Some((s.as_str()?.to_owned(), c.as_str()?.to_owned())))
        .take(MAX_WEB_MODULES)
        .collect()
}

fn extract_webpack_modules(js: &str) -> Vec<(String, String)> {
    let mut mods = Vec::new();
    // Pattern 1: `__webpack_modules__ = { ... }` or `push([[chunk], { id: function(...) { ... } }])`
    let anchors = ["__webpack_modules__", ".push([[", "define(\"modules\""];
    for anchor in anchors {
        if let Some(apos) = js.find(anchor) {
            if let Some(bopen) = js[apos..].find('{').map(|r| apos + r) {
                let bytes = js.as_bytes();
                let mut pos = bopen + 1;
                while pos < bytes.len() && mods.len() < MAX_WEB_MODULES {
                    while pos < bytes.len()
                        && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',')
                    {
                        pos += 1;
                    }
                    if pos >= bytes.len() || bytes[pos] == b'}' {
                        break;
                    }
                    let key_start = pos;
                    if bytes[pos] == b'"' || bytes[pos] == b'\'' {
                        let q = bytes[pos];
                        pos += 1;
                        while pos < bytes.len() && bytes[pos] != q {
                            pos += 1;
                        }
                        if pos < bytes.len() {
                            pos += 1;
                        }
                    } else {
                        while pos < bytes.len()
                            && (bytes[pos].is_ascii_alphanumeric()
                                || matches!(bytes[pos], b'_' | b'-' | b'$'))
                        {
                            pos += 1;
                        }
                    }
                    let mod_id = js[key_start..pos]
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_owned();
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if pos >= bytes.len() || bytes[pos] != b':' {
                        pos += 1;
                        continue;
                    }
                    pos += 1;
                    let fn_start = pos;
                    let mut found_body = None;
                    if let Some(body_open) = js[pos..].find('{').map(|r| pos + r) {
                        let mut depth = 0i32;
                        let mut in_str: Option<u8> = None;
                        let mut esc = false;
                        for (rel, &ch) in bytes[body_open..].iter().enumerate().take(65_536) {
                            if esc {
                                esc = false;
                                continue;
                            }
                            if let Some(q) = in_str {
                                if ch == b'\\' {
                                    esc = true;
                                } else if ch == q {
                                    in_str = None;
                                }
                                continue;
                            }
                            match ch {
                                b'\'' | b'"' | b'`' => in_str = Some(ch),
                                b'{' => depth += 1,
                                b'}' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        let body_end = body_open + rel + 1;
                                        found_body = Some(body_end);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Some(end) = found_body {
                        let snippet = js[fn_start..end].trim().to_owned();
                        if !mod_id.is_empty() && !snippet.is_empty() {
                            mods.push((mod_id, snippet));
                        }
                        pos = end;
                    } else {
                        break;
                    }
                }
            }
            if !mods.is_empty() {
                break;
            }
        }
    }
    mods
}

fn classify_and_lift_web_module(raw_id: &str, raw_js: &str) -> WebComponentRecord {
    let mut hooks = Vec::new();
    for h in [
        "useState",
        "useEffect",
        "useContext",
        "useSelector",
        "useDispatch",
        "useMemo",
        "useRef",
    ] {
        if raw_js.contains(h) {
            hooks.push(h.to_owned());
        }
    }
    let mut ipc_channels = Vec::new();
    for marker in [
        "ipcRenderer.invoke(",
        "ipcRenderer.send(",
        "ipcRenderer.on(",
        "ipcMain.handle(",
        "ipcMain.on(",
    ] {
        let mut c = 0usize;
        while let Some(rel) = raw_js[c..].find(marker) {
            let s = c + rel + marker.len();
            if let Some(q) = raw_js.as_bytes().get(s).copied()
                && (q == b'"' || q == b'\'' || q == b'`')
                && let Some(end) = raw_js[s + 1..].find(q as char)
            {
                let ch = raw_js[s + 1..s + 1 + end].trim();
                if !ch.is_empty() && ch.len() <= 128 && !ipc_channels.contains(&ch.to_owned()) {
                    ipc_channels.push(ch.to_owned());
                }
            }
            c = s;
        }
    }
    if raw_js.contains("contextBridge.exposeInMainWorld(") {
        let mut c = 0usize;
        while let Some(rel) = raw_js[c..].find("contextBridge.exposeInMainWorld(") {
            let s = c + rel + "contextBridge.exposeInMainWorld(".len();
            if let Some(q) = raw_js.as_bytes().get(s).copied()
                && (q == b'"' || q == b'\'')
                && let Some(end) = raw_js[s + 1..].find(q as char)
            {
                let tag = format!("contextBridge:{}", &raw_js[s + 1..s + 1 + end]);
                if !ipc_channels.contains(&tag) {
                    ipc_channels.push(tag);
                }
            }
            c = s;
        }
    }
    for sp in ["child_process.spawn(", "spawn(", "execFile("] {
        let mut c = 0usize;
        while let Some(rel) = raw_js[c..].find(sp) {
            let s = c + rel + sp.len();
            if let Some(q) = raw_js.as_bytes().get(s).copied()
                && (q == b'"' || q == b'\'')
                && let Some(end) = raw_js[s + 1..].find(q as char)
            {
                let target = raw_js[s + 1..s + 1 + end].trim();
                if (target.ends_with(".exe")
                    || target.contains("python")
                    || target.contains("uvicorn")
                    || target.contains("node"))
                    && !target.contains('\n')
                {
                    let tag = format!("spawn:{target}");
                    if !ipc_channels.contains(&tag) {
                        ipc_channels.push(tag);
                    }
                }
            }
            c = s;
        }
    }

    let is_vue = raw_js.contains("_sfc_main")
        || raw_js.contains("defineComponent")
        || raw_id.ends_with(".vue");
    let is_store = raw_js.contains("createStore")
        || raw_js.contains("configureStore")
        || raw_js.contains("createSlice")
        || raw_js.contains("zustand")
        || raw_id.to_ascii_lowercase().contains("store");
    let is_react = raw_js.contains("React.createElement")
        || raw_js.contains("_jsxRuntime")
        || raw_js.contains("jsx(")
        || raw_js.contains("jsxs(")
        || raw_js.contains("jsxDEV(")
        || raw_js.contains("react/jsx-runtime")
        || raw_js.contains("createElement(")
        || !hooks.is_empty()
        || raw_id.ends_with(".tsx")
        || raw_id.ends_with(".jsx");

    let mut lifted = lift_create_element_to_jsx(raw_js);
    let mut child_components = Vec::new();
    let mut seen_ch = BTreeSet::new();
    for chunk in lifted.split('<').skip(1) {
        let tag_end = chunk
            .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
            .unwrap_or(chunk.len());
        let tag = &chunk[..tag_end];
        if !tag.is_empty()
            && tag.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
            && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
            && seen_ch.insert(tag.to_owned())
        {
            child_components.push(tag.to_owned());
        }
    }

    let (kind, folder, ext) = if is_vue {
        let base_vue = format!(
            "<template>\n  <!-- Reconstructed Vue SFC from {raw_id} -->\n  <div class=\"sfc-root\" />\n</template>\n\n<script>\n{lifted}\n</script>\n"
        );
        lifted = base_vue;
        (WebComponentKind::VueSfc, "web/src/components", "vue")
    } else if is_store {
        (WebComponentKind::StateStore, "web/src/containers", "ts")
    } else if is_react {
        (
            WebComponentKind::ReactComponent,
            "web/src/components",
            "tsx",
        )
    } else {
        (WebComponentKind::Module, "web/src/modules", "js")
    };

    let sanitized = sanitize_web_path(raw_id);
    let base_stem = Path::new(&sanitized)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "mod".into());
    let name = if base_stem.chars().all(|c| c.is_ascii_digit()) {
        match kind {
            WebComponentKind::StateStore => format!("StoreContainer_{base_stem}"),
            WebComponentKind::ReactComponent => format!("Component_{base_stem}"),
            WebComponentKind::VueSfc => format!("VueComponent_{base_stem}"),
            WebComponentKind::Module => format!("Module_{base_stem}"),
        }
    } else {
        base_stem
    };
    let rel_path = format!("{folder}/{name}.{ext}");

    WebComponentRecord {
        name,
        relative_path: rel_path,
        kind,
        hooks,
        child_components,
        ipc_channels,
        source: lifted,
    }
}

fn extract_vite_esm_components(js: &str) -> Vec<(String, String)> {
    let mut comps = Vec::new();
    let mut seen = BTreeSet::new();
    if !(js.contains("jsx(")
        || js.contains("jsxs(")
        || js.contains("jsxDEV(")
        || js.contains("createElement("))
    {
        return comps;
    }
    let mut pos = 0usize;
    while let Some(rel) = js[pos..].find("function ") {
        let start = pos + rel;
        let after = start + "function ".len();
        let name_end = js[after..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .map(|r| after + r)
            .unwrap_or(js.len());
        let name = &js[after..name_end];
        pos = name_end.max(start + 9);
        if name.len() < 2
            || !name.as_bytes()[0].is_ascii_uppercase()
            || !js[name_end..].trim_start().starts_with('(')
        {
            continue;
        }
        if let Some(brace_rel) = js[name_end..name_end.saturating_add(256).min(js.len())].find('{')
        {
            let brace_pos = name_end + brace_rel;
            let end = js[brace_pos..brace_pos.saturating_add(4096).min(js.len())]
                .find("\nfunction ")
                .map(|r| brace_pos + r)
                .unwrap_or(brace_pos.saturating_add(1200).min(js.len()));
            let body = &js[start..end];
            if (body.contains("jsx(")
                || body.contains("jsxs(")
                || body.contains("jsxDEV(")
                || body.contains("createElement("))
                && seen.insert(name.to_owned())
            {
                comps.push((name.to_owned(), body.to_owned()));
                if comps.len() >= 128 {
                    break;
                }
            }
        }
    }
    comps
}

pub fn unbundle_web_artifacts(
    input: &Path,
    output_dir: Option<&Path>,
) -> Result<WebUnbundleReport> {
    let mut js_blobs: Vec<(String, String)> = Vec::new();

    if input.is_file() {
        let head = {
            let mut f =
                File::open(input).with_context(|| format!("opening {}", input.display()))?;
            let mut h = [0u8; 16];
            let n = std::io::Read::read(&mut f, &mut h)?;
            h[..n].to_vec()
        };
        if asar::has_magic(&head) {
            if let Ok(entries) =
                asar::read_asar_text_files(input, true, MAX_BUNDLE_SCAN_BYTES * 2, MAX_WEB_MODULES)
            {
                js_blobs.extend(entries);
            }
        } else if let Ok(vc) = crate::desktop_installer::VirtualDesktopContainer::open(input)
            && let Some(hit) = vc
                .entries
                .iter()
                .find(|e| e.virtual_path.to_ascii_lowercase().ends_with("app.asar"))
            && let Ok(asar_bytes) = vc.read_entry(&hit.virtual_path)
            && let Ok(td) = crate::oss_resolver::create_scoped_temp_dir("web_installer_asar")
        {
            let p = td.path().join("app.asar");
            if fs::write(&p, asar_bytes).is_ok()
                && let Ok(entries) =
                    asar::read_asar_text_files(&p, true, MAX_BUNDLE_SCAN_BYTES * 2, MAX_WEB_MODULES)
            {
                js_blobs.extend(entries);
            }
        } else {
            let raw = fs::read(input)?;
            if raw.len() <= MAX_BUNDLE_SCAN_BYTES {
                let nm = input
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "bundle.js".into());
                js_blobs.push((nm, String::from_utf8_lossy(&raw).into_owned()));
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
                    if p.file_name().is_some_and(|n| n == "node_modules") {
                        continue;
                    }
                    stack.push(p);
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "js" | "mjs" | "cjs" | "jsx" | "tsx" | "vue")
                    && let Ok(raw) = fs::read(&p)
                    && raw.len() <= MAX_BUNDLE_SCAN_BYTES
                {
                    let rel = p
                        .strip_prefix(input)
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| p.display().to_string());
                    js_blobs.push((rel, String::from_utf8_lossy(&raw).into_owned()));
                }
            }
        }
    } else {
        bail!("Web input not found: {}", input.display());
    }

    let bundles_scanned = js_blobs.len();
    let mut components = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for (bname, btext) in &js_blobs {
        let inline_sm = try_extract_inline_sourcemap(btext);
        if !inline_sm.is_empty() {
            for (spath, scontent) in inline_sm {
                if spath.contains("node_modules") {
                    continue;
                }
                let rec = classify_and_lift_web_module(&spath, &scontent);
                if seen_paths.insert(rec.relative_path.clone()) {
                    components.push(rec);
                }
            }
            continue;
        }
        let wp = extract_webpack_modules(btext);
        if !wp.is_empty() {
            for (mid, mcode) in wp {
                let mut rec = classify_and_lift_web_module(&mid, &mcode);
                while !seen_paths.insert(rec.relative_path.clone()) {
                    rec.relative_path = rec.relative_path.replacen('.', "_dup.", 1);
                }
                components.push(rec);
            }
            continue;
        }
        // Wave 7.3: Extract Vite / Rollup ESM React components (`function Foo(...) { return jsx(...) }`)
        let vite_comps = extract_vite_esm_components(btext);
        if !vite_comps.is_empty() {
            for (cname, csrc) in vite_comps {
                let mut rec = classify_and_lift_web_module(&format!("{cname}.jsx"), &csrc);
                rec.name = cname;
                while !seen_paths.insert(rec.relative_path.clone()) {
                    rec.relative_path = rec.relative_path.replacen('.', "_dup.", 1);
                }
                components.push(rec);
            }
            continue;
        }
        let rec = classify_and_lift_web_module(bname, btext);
        if seen_paths.insert(rec.relative_path.clone()) {
            components.push(rec);
        }
    }

    let react_components = components
        .iter()
        .filter(|c| c.kind == WebComponentKind::ReactComponent)
        .count();
    let vue_components = components
        .iter()
        .filter(|c| c.kind == WebComponentKind::VueSfc)
        .count();
    let state_containers = components
        .iter()
        .filter(|c| c.kind == WebComponentKind::StateStore)
        .count();
    let modules_extracted = components.len();

    let mut report = WebUnbundleReport {
        status: "ok".into(),
        bundles_scanned,
        modules_extracted,
        react_components,
        vue_components,
        state_containers,
        components,
        written_files: Vec::new(),
    };

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        let mut written = Vec::new();
        for c in &report.components {
            let dest = out.join(&c.relative_path);
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&dest, &c.source)?;
            written.push(dest.display().to_string());
        }
        let pkg_p = out.join("web/package.json");
        if let Some(p) = pkg_p.parent() {
            fs::create_dir_all(p)?;
        }
        let mut pkg_file = File::create(&pkg_p)?;
        writeln!(
            pkg_file,
            "{{\n  \"name\": \"reconstructed-web-app\",\n  \"private\": true,\n  \"dependencies\": {{\n    \"react\": \"^18.2.0\",\n    \"react-dom\": \"^18.2.0\"\n  }}\n}}"
        )?;
        written.push(pkg_p.display().to_string());

        let meta_p = out.join("web/web-components.json");
        fs::write(&meta_p, serde_json::to_string_pretty(&report)?)?;
        written.push(meta_p.display().to_string());
        report.written_files = written;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbundles_webpack_asar_and_lifts_react_jsx_and_redux_store() {
        let bundle = r#"
var __webpack_modules__ = {
  101: function(module, exports, __webpack_require__) {
    const [count, setCount] = React.useState(0);
    return React.createElement("div", { className: "hud" }, React.createElement(StatusBadge, { level: 5 }), "Score");
  },
  102: function(module, exports) {
    const store = configureStore({ reducer: {} });
    ipcRenderer.invoke("game:syncScore");
  }
};
"#;
        let dir = crate::oss_resolver::create_scoped_temp_dir("web_comp_test").unwrap();
        let js_path = dir.path().join("renderer.bundle.js");
        fs::write(&js_path, bundle).unwrap();

        let rep = unbundle_web_artifacts(&js_path, Some(&dir.path().join("out")))
            .expect("unbundle webpack js");
        assert_eq!(rep.modules_extracted, 2);
        assert_eq!(rep.react_components, 1);
        assert_eq!(rep.state_containers, 1);
        let rc = rep
            .components
            .iter()
            .find(|c| c.kind == WebComponentKind::ReactComponent)
            .unwrap();
        assert!(rc.source.contains("<div className=\"hud\">"));
        assert!(rc.source.contains("<StatusBadge level={5} />"));
        assert_eq!(rc.child_components, vec!["StatusBadge"]);
        let sc = rep
            .components
            .iter()
            .find(|c| c.kind == WebComponentKind::StateStore)
            .unwrap();
        assert_eq!(sc.ipc_channels, vec!["game:syncScore"]);
    }
}

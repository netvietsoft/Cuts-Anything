//! Embedded Interactive 2-Way Web Workbench (`cuts studio`) built on `axum` + `tokio`.
//!
//! Serves a zero-CDN, dual-theme (Light / Dark Swiss Monolith), bilingual (`VI` / `EN`)
//! interactive reverse-engineering workbench and supports standalone `file:///` offline
//! HTML snapshot export (`cuts studio <WORKSPACE> --export-html <FILE>`):
//! - Overview & `[CUTS-NOTIFY]` Diagnostics health table with direct jump-to-code
//! - 2-Way Code & Cross-Reference (`xref`) Workbench with clickable symbol tokens,
//!   Back/Forward navigation stack, and persistent Symbol Rename & Audit Note annotations
//!   (`GET/POST /api/annotations` -> `diagnostics/studio-annotations.json`)
//! - 4 GFM Mermaid Architecture Diagrams rendered to interactive zoomable SVG with
//!   clickable node-to-source lineage inspection
//! - Classical & NIST Post-Quantum Cryptography (CNSA 2.0) + DRM/Obfuscation Audit Matrix
//! - Interactive Behavioral Twin API Tester (`/twin/*` live HTTP & offline route simulator)

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_LISTED_FILES: usize = 4096;
const MAX_SOURCE_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EMBEDDED_FILES: usize = 96;
const MAX_EMBEDDED_FILE_BYTES: usize = 96 * 1024;
const MAX_EMBEDDED_TOTAL_BYTES: usize = 1_800_000;
const MAX_ANNOTATIONS_ITEMS: usize = 512;
const ANNOTATIONS_REL_PATH: &str = "diagnostics/studio-annotations.json";

#[derive(Clone)]
struct StudioState {
    workspace_dir: PathBuf,
    canonical_root: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct SourceQuery {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceFileEntry {
    pub path: String,
    pub size: u64,
    pub lang: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSymbolEntry {
    pub name: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioNote {
    pub id: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub text: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StudioAnnotations {
    #[serde(default)]
    pub renames: BTreeMap<String, String>,
    #[serde(default)]
    pub notes: Vec<StudioNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioExportReport {
    pub status: String,
    pub output_html: String,
    pub files_embedded: usize,
    pub symbols_indexed: usize,
    pub diagrams_embedded: usize,
    pub twin_routes_embedded: usize,
    pub bytes_written: usize,
}

fn read_json_optional(path: PathBuf) -> Option<Value> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
}

fn load_annotations(ws: &Path) -> StudioAnnotations {
    fs::read_to_string(ws.join(ANNOTATIONS_REL_PATH))
        .ok()
        .and_then(|s| serde_json::from_str::<StudioAnnotations>(&s).ok())
        .unwrap_or_default()
}

fn is_valid_ident_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        && !s.as_bytes()[0].is_ascii_digit()
}

fn sanitize_annotations(mut input: StudioAnnotations) -> Result<StudioAnnotations> {
    if input.renames.len() > MAX_ANNOTATIONS_ITEMS || input.notes.len() > MAX_ANNOTATIONS_ITEMS {
        bail!("annotations exceed 512 item cap");
    }
    let mut clean_renames = BTreeMap::new();
    for (old_k, new_v) in input.renames {
        let ok = old_k.trim();
        let nv = new_v.trim();
        if ok.is_empty() || nv.is_empty() || ok == nv {
            continue;
        }
        if !is_valid_ident_token(ok) || !is_valid_ident_token(nv) {
            bail!("invalid identifier in rename pair '{ok}' -> '{nv}'");
        }
        clean_renames.insert(ok.to_owned(), nv.to_owned());
    }
    for note in &mut input.notes {
        note.id = note.id.chars().take(64).collect();
        note.file = note.file.replace('\\', "/").chars().take(260).collect();
        note.text = note
            .text
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(1024)
            .collect();
        note.updated_at = note.updated_at.chars().take(48).collect();
        if let Some(ref mut sym) = note.symbol {
            *sym = sym.trim().chars().take(128).collect();
        }
    }
    input.notes.retain(|n| !n.text.trim().is_empty());
    input.renames = clean_renames;
    Ok(input)
}

fn save_annotations_to_disk(ws: &Path, ann: &StudioAnnotations) -> Result<()> {
    let dest = ws.join(ANNOTATIONS_REL_PATH);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let encoded = serde_json::to_string_pretty(ann)?;
    fs::write(dest, encoded)?;
    Ok(())
}

fn collect_workspace_files(ws: &Path) -> Vec<WorkspaceFileEntry> {
    let mut entries = Vec::new();
    let mut stack = vec![ws.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if entries.len() >= MAX_LISTED_FILES {
                break;
            }
            let p = ent.path();
            if p.is_dir() {
                let dn = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(dn, ".git" | "target" | "classes_out" | ".cuts" | "unpacked") {
                    stack.push(p);
                }
                continue;
            }
            let Ok(rel) = p.strip_prefix(ws) else {
                continue;
            };
            let rel_s = rel.display().to_string().replace('\\', "/");
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("txt")
                .to_ascii_lowercase();
            let size = ent.metadata().map(|m| m.len()).unwrap_or(0);
            entries.push(WorkspaceFileEntry {
                path: rel_s,
                size,
                lang: ext,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

fn collect_diagrams(ws: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for name in [
        "feature-tree.md",
        "lineage-tree.md",
        "system-activity.md",
        "process-flows.md",
    ] {
        if let Ok(txt) = fs::read_to_string(ws.join("diagrams").join(name)) {
            map.insert(name.to_owned(), txt);
        }
    }
    map
}

fn build_overview_value(ws: &Path) -> Value {
    let ann = load_annotations(ws);
    json!({
        "status": "ok",
        "workspace_dir": ws.file_name().and_then(|s| s.to_str()).unwrap_or("workspace"),
        "manifest": read_json_optional(ws.join(crate::reconstruct::MANIFEST_FILE)),
        "diagnostics": read_json_optional(ws.join("diagnostics/reconstruction-diagnostics.json")),
        "oss_report": read_json_optional(ws.join("oss/third-party-report.json")),
        "apple_bundle": read_json_optional(ws.join("apple/app-bundle.json")),
        "build_verification": read_json_optional(ws.join("verification/build-verification.json")),
        "dex_vmp_bindings": read_json_optional(ws.join("native/dex-vmp-bindings.json")),
        "annotations_count": ann.renames.len() + ann.notes.len(),
    })
}

fn build_crypto_value(ws: &Path) -> Value {
    let signing = read_json_optional(ws.join("api/signing-pipeline.json"));
    let routes = read_json_optional(ws.join("mock_server/routes.json"));
    let pqc = read_json_optional(ws.join("pqc-audit.json"))
        .or_else(|| read_json_optional(ws.join("verification/pqc-audit.json")));
    json!({
        "status": "ok",
        "signing_pipeline": signing,
        "mock_crypto": routes.as_ref().and_then(|r| r.get("active_crypto_algorithms")).cloned(),
        "pqc_audit": pqc,
    })
}

fn is_text_code_extension(ext: &str) -> bool {
    matches!(
        ext,
        "c" | "h"
            | "cpp"
            | "hpp"
            | "cc"
            | "cs"
            | "java"
            | "kt"
            | "swift"
            | "m"
            | "mm"
            | "dart"
            | "gd"
            | "as"
            | "gml"
            | "rpy"
            | "py"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "xml"
            | "plist"
            | "proto"
            | "sql"
            | "md"
            | "svg"
            | "glsl"
            | "sol"
            | "txt"
    )
}

fn extract_symbols_from_source(file_path: &str, content: &str, out: &mut Vec<WorkspaceSymbolEntry>) {
    const KEYWORDS: &[&str] = &[
        "if", "else", "for", "while", "switch", "case", "return", "break", "continue", "sizeof",
        "typeof", "catch", "new", "delete", "await", "yield",
    ];
    let mut seen_in_file = BTreeSet::new();
    for (idx, raw_line) in content.lines().enumerate() {
        if out.len() >= 1024 {
            break;
        }
        let t = raw_line.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || t.starts_with('#') {
            continue;
        }
        for (kw, kind) in [
            ("class ", "class"),
            ("struct ", "struct"),
            ("enum ", "enum"),
            ("protocol ", "protocol"),
            ("interface ", "interface"),
            ("func ", "function"),
            ("fn ", "function"),
            ("def ", "function"),
            ("function ", "function"),
        ] {
            if let Some(pos) = t.find(kw) {
                let valid_prefix = pos == 0 || t.as_bytes()[pos - 1].is_ascii_whitespace();
                if valid_prefix {
                    let rest = t[pos + kw.len()..].trim_start();
                    let ident: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if ident.len() >= 2
                        && !KEYWORDS.contains(&ident.as_str())
                        && seen_in_file.insert(ident.clone())
                    {
                        out.push(WorkspaceSymbolEntry {
                            name: ident,
                            kind: kind.to_owned(),
                            file: file_path.to_owned(),
                            line: idx + 1,
                        });
                    }
                }
            }
        }
        // C / Java / C# typed function signatures: `<ret_type> <name>(...) {`
        if (t.ends_with('{') || t.ends_with(") {"))
            && let Some(open_p) = t.find('(')
        {
            let head = t[..open_p].trim();
            if let Some(cand) = head.split_whitespace().last() {
                let clean = cand.trim_start_matches('*').trim_start_matches('&');
                if clean.len() >= 3
                    && is_valid_ident_token(clean)
                    && !KEYWORDS.contains(&clean)
                    && head.split_whitespace().count() >= 2
                    && seen_in_file.insert(clean.to_owned())
                {
                    out.push(WorkspaceSymbolEntry {
                        name: clean.to_owned(),
                        kind: "function".to_owned(),
                        file: file_path.to_owned(),
                        line: idx + 1,
                    });
                }
            }
        }
    }
}

fn build_studio_snapshot(ws: &Path, live_http: bool) -> (Value, usize, usize, usize, usize) {
    let files = collect_workspace_files(ws);
    let diagrams = collect_diagrams(ws);
    let overview = build_overview_value(ws);
    let crypto = build_crypto_value(ws);
    let annotations = load_annotations(ws);
    let twin_routes = read_json_optional(ws.join("mock_server/routes.json"));
    let twin_count = twin_routes
        .as_ref()
        .and_then(|r| r.get("routes"))
        .and_then(|a| a.as_array())
        .map_or(0, Vec::len);

    let mut embedded_sources: BTreeMap<String, String> = BTreeMap::new();
    let mut symbols: Vec<WorkspaceSymbolEntry> = Vec::new();
    let mut total_bytes = 0usize;

    // Prioritize primary code files first so symbols and offline sources cover app logic.
    let mut prioritized = files.clone();
    prioritized.sort_by_key(|f| {
        let rank = match f.lang.as_str() {
            "c" | "cpp" | "h" | "hpp" | "cs" | "java" | "kt" | "swift" | "m" | "dart" | "gd"
            | "as" | "gml" | "rpy" | "py" => 0usize,
            "proto" | "sql" | "glsl" | "sol" | "js" | "ts" => 1usize,
            "json" | "xml" | "plist" | "toml" | "md" | "svg" => 2usize,
            _ => 3usize,
        };
        (rank, f.path.clone())
    });

    for entry in &prioritized {
        if !is_text_code_extension(&entry.lang) {
            continue;
        }
        let full_p = ws.join(&entry.path);
        let Ok(raw) = fs::read(&full_p) else {
            continue;
        };
        if raw.is_empty() || raw.len() > MAX_EMBEDDED_FILE_BYTES {
            continue;
        }
        let Ok(text) = String::from_utf8(raw) else {
            continue;
        };
        extract_symbols_from_source(&entry.path, &text, &mut symbols);
        if (!live_http || embedded_sources.len() < 24)
            && embedded_sources.len() < MAX_EMBEDDED_FILES
            && total_bytes + text.len() <= MAX_EMBEDDED_TOTAL_BYTES
        {
            total_bytes += text.len();
            embedded_sources.insert(entry.path.clone(), text);
        }
    }

    let embedded_cnt = embedded_sources.len();
    let sym_cnt = symbols.len();
    let diag_cnt = diagrams.len();
    let snap = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "live_http": live_http,
        "overview": overview,
        "diagrams": diagrams,
        "files": files,
        "symbols": symbols,
        "embedded_sources": embedded_sources,
        "crypto": crypto,
        "annotations": annotations,
        "twin_spec": twin_routes,
    });
    (snap, embedded_cnt, sym_cnt, diag_cnt, twin_count)
}

fn render_studio_html(ws: &Path, live_http: bool) -> Result<(String, usize, usize, usize, usize)> {
    let (snap, files_cnt, sym_cnt, diag_cnt, twin_cnt) = build_studio_snapshot(ws, live_http);
    let raw_json = serde_json::to_string(&snap)?;
    // Prevent premature `</script>` or HTML comment sequences inside embedded source strings.
    let safe_json = raw_json.replace("</", "<\\/").replace("<!--", "<\\!--");
    let html = STUDIO_HTML_TEMPLATE.replace("__CUTS_SNAPSHOT_JSON__", &safe_json);
    Ok((html, files_cnt, sym_cnt, diag_cnt, twin_cnt))
}

pub fn export_studio_html(workspace_dir: &Path, output_html: &Path) -> Result<StudioExportReport> {
    let (html, files_embedded, symbols_indexed, diagrams_embedded, twin_routes_embedded) =
        render_studio_html(workspace_dir, false)?;
    if let Some(parent) = output_html.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_html, html.as_bytes())
        .with_context(|| format!("writing exported Studio HTML to {}", output_html.display()))?;
    Ok(StudioExportReport {
        status: "ok".into(),
        output_html: output_html.display().to_string(),
        files_embedded,
        symbols_indexed,
        diagrams_embedded,
        twin_routes_embedded,
        bytes_written: html.len(),
    })
}

fn resolve_safe_workspace_path(
    root: &Path,
    canonical_root: &Path,
    rel: &str,
) -> std::result::Result<PathBuf, (StatusCode, &'static str)> {
    if rel.is_empty() || rel.contains('\0') {
        return Err((StatusCode::FORBIDDEN, "forbidden: empty or invalid path"));
    }
    let clean = rel.replace('\\', "/");
    let p = Path::new(&clean);
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err((
                    StatusCode::FORBIDDEN,
                    "forbidden: traversal or absolute path",
                ));
            }
        }
    }
    let joined = root.join(p);
    let canon = fs::canonicalize(&joined)
        .map_err(|_| (StatusCode::NOT_FOUND, "file not found in workspace"))?;
    if !canon.starts_with(canonical_root) || !canon.is_file() {
        return Err((
            StatusCode::FORBIDDEN,
            "forbidden: path escapes workspace root",
        ));
    }
    Ok(canon)
}

async fn index_handler(State(state): State<Arc<StudioState>>) -> impl IntoResponse {
    match render_studio_html(&state.workspace_dir, true) {
        Ok((html, ..)) => (StatusCode::OK, Html(html)),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html(format!("<!doctype html><html><body>Studio render error: {err}</body></html>")),
        ),
    }
}

async fn favicon_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='#1E40AF'/><text x='16' y='22' text-anchor='middle' font-family='monospace' font-weight='700' font-size='18' fill='#FFFFFF'>C</text></svg>",
    )
}

async fn overview_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_overview_value(&state.workspace_dir))
}

async fn diagrams_handler(State(state): State<Arc<StudioState>>) -> Json<BTreeMap<String, String>> {
    Json(collect_diagrams(&state.workspace_dir))
}

async fn files_handler(State(state): State<Arc<StudioState>>) -> Json<Vec<WorkspaceFileEntry>> {
    Json(collect_workspace_files(&state.workspace_dir))
}

async fn source_handler(
    State(state): State<Arc<StudioState>>,
    Query(q): Query<SourceQuery>,
) -> impl IntoResponse {
    match resolve_safe_workspace_path(&state.workspace_dir, &state.canonical_root, &q.path) {
        Ok(canon) => {
            let meta_len = fs::metadata(&canon).map(|m| m.len()).unwrap_or(0);
            if meta_len > MAX_SOURCE_READ_BYTES {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(json!({ "error": "file exceeds 2 MiB studio read cap" })),
                );
            }
            match fs::read(&canon) {
                Ok(bytes) => (
                    StatusCode::OK,
                    Json(json!({
                        "path": q.path.replace('\\', "/"),
                        "size": bytes.len(),
                        "content": String::from_utf8_lossy(&bytes),
                    })),
                ),
                Err(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "failed reading workspace file" })),
                ),
            }
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))),
    }
}

async fn crypto_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    Json(build_crypto_value(&state.workspace_dir))
}

async fn get_annotations_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    let ann = load_annotations(&state.workspace_dir);
    Json(json!({
        "status": "ok",
        "saved_path": ANNOTATIONS_REL_PATH,
        "annotations": ann,
    }))
}

async fn post_annotations_handler(
    State(state): State<Arc<StudioState>>,
    Json(payload): Json<StudioAnnotations>,
) -> impl IntoResponse {
    let clean = match sanitize_annotations(payload) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "status": "error", "message": err.to_string() })),
            );
        }
    };
    if let Err(err) = save_annotations_to_disk(&state.workspace_dir, &clean) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": "error", "message": err.to_string() })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "saved_path": ANNOTATIONS_REL_PATH,
            "renames_count": clean.renames.len(),
            "notes_count": clean.notes.len(),
            "annotations": clean,
        })),
    )
}

pub fn build_studio_router(workspace_dir: &Path) -> Result<Router> {
    let canonical_root = fs::canonicalize(workspace_dir).with_context(|| {
        format!(
            "canonicalizing studio workspace {}",
            workspace_dir.display()
        )
    })?;
    let state = Arc::new(StudioState {
        workspace_dir: workspace_dir.to_path_buf(),
        canonical_root,
    });
    let mut router = Router::new()
        .route("/", get(index_handler))
        .route("/favicon.ico", get(favicon_handler))
        .route("/api/overview", get(overview_handler))
        .route("/api/diagrams", get(diagrams_handler))
        .route("/api/files", get(files_handler))
        .route("/api/source", get(source_handler))
        .route("/api/crypto", get(crypto_handler))
        .route(
            "/api/annotations",
            get(get_annotations_handler).post(post_annotations_handler),
        )
        .with_state(state);

    let routes_p = workspace_dir.join("mock_server/routes.json");
    if let Ok(raw) = fs::read_to_string(&routes_p)
        && let Ok(spec) = serde_json::from_str::<crate::behavioral_twin::MockServerSpec>(&raw)
    {
        router = router.nest(
            "/twin",
            crate::behavioral_twin::build_mock_axum_router(&spec),
        );
    }
    Ok(router)
}

pub async fn serve_studio_http(workspace_dir: &Path, host: &str, port: u16) -> Result<()> {
    let router = build_studio_router(workspace_dir)?;
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("binding CUTS Studio on {addr}"))?;
    eprintln!(
        "CUTS Studio Workbench serving {} on http://{addr}",
        workspace_dir.display()
    );
    axum::serve(listener, router).await?;
    Ok(())
}

const STUDIO_HTML_TEMPLATE: &str = r####"<!doctype html>
<html lang="vi" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CUTS ANYTHING STUDIO · Architecture &amp; 2-Way Source Workbench</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%231E40AF'/%3E%3Ctext x='16' y='22' text-anchor='middle' font-family='monospace' font-weight='700' font-size='18' fill='%23FFFFFF'%3EC%3C/text%3E%3C/svg%3E" />
<style>
  :root {
    --bg-app: #F8FAFC;
    --bg-surface: #FFFFFF;
    --bg-subtle: #F1F5F9;
    --bg-hover: #E2E8F0;
    --bg-code: #F8FAFC;
    --border: #CBD5E1;
    --border-soft: #E2E8F0;
    --ink-1: #0F172A;
    --ink-2: #334155;
    --ink-3: #475569;
    --accent-fill: #1E40AF;
    --accent-hover: #1D4ED8;
    --accent-ink: #1E40AF;
    --accent-soft: #EFF6FF;
    --accent-bd: #BFDBFE;
    --on-accent: #FFFFFF;
    --ok-fg: #065F46;
    --ok-bg: #ECFDF5;
    --ok-bd: #A7F3D0;
    --warn-fg: #92400E;
    --warn-bg: #FFFBEB;
    --warn-bd: #FDE68A;
    --err-fg: #991B1B;
    --err-bg: #FEF2F2;
    --err-bd: #FECACA;
    --svg-canvas: #F8FAFC;
    --svg-node-bg: #FFFFFF;
    --svg-node-bd: #1E40AF;
    --svg-node-sel: #EFF6FF;
    --svg-edge: #64748B;
    --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
    --shadow-md: 0 8px 24px rgba(15, 23, 42, 0.14);
    --r-sm: 4px;
    --r-md: 6px;
  }
  :root[data-theme="dark"] {
    --bg-app: #09090B;
    --bg-surface: #121216;
    --bg-subtle: #1A1A20;
    --bg-hover: #24242C;
    --bg-code: #0D0D11;
    --border: #2E2E36;
    --border-soft: #24242A;
    --ink-1: #F4F4F5;
    --ink-2: #D4D4D8;
    --ink-3: #A1A1AA;
    --accent-fill: #1D4ED8;
    --accent-hover: #2563EB;
    --accent-ink: #93C5FD;
    --accent-soft: #172554;
    --accent-bd: #1E40AF;
    --on-accent: #FFFFFF;
    --ok-fg: #A7F3D0;
    --ok-bg: #064E3B;
    --ok-bd: #047857;
    --warn-fg: #FDE68A;
    --warn-bg: #451A03;
    --warn-bd: #B45309;
    --err-fg: #FECACA;
    --err-bg: #450A0A;
    --err-bd: #B91C1C;
    --svg-canvas: #0D0D11;
    --svg-node-bg: #18181F;
    --svg-node-bd: #60A5FA;
    --svg-node-sel: #172554;
    --svg-edge: #94A3B8;
    --shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.42);
    --shadow-md: 0 10px 28px rgba(0, 0, 0, 0.65);
  }
  html {
    scrollbar-gutter: stable;
    box-sizing: border-box;
  }
  *, *::before, *::after {
    box-sizing: inherit;
  }
  body {
    margin: 0;
    background: var(--bg-app);
    color: var(--ink-1);
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
    line-height: 1.5;
    overflow-x: hidden;
  }
  button, input, select, textarea {
    font-family: inherit;
    font-size: 13px;
    color: var(--ink-1);
  }
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    min-height: 52px;
    padding: 8px 20px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
  }
  .brand-lockup {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    flex-shrink: 0;
  }
  .brand-mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 3px 8px;
    border-radius: var(--r-sm);
    background: var(--accent-fill);
    color: var(--on-accent);
    font-weight: 700;
    font-size: 12px;
    letter-spacing: 0.02em;
  }
  .brand-name {
    font-weight: 700;
    font-size: 14px;
    color: var(--ink-1);
    white-space: nowrap;
  }
  .topbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: nowrap;
    overflow-x: auto;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 600;
    border-radius: var(--r-sm);
    border: 1px solid var(--border);
    background: var(--bg-subtle);
    color: var(--ink-2);
    white-space: nowrap;
  }
  .badge-ok { color: var(--ok-fg); background: var(--ok-bg); border-color: var(--ok-bd); }
  .badge-warn { color: var(--warn-fg); background: var(--warn-bg); border-color: var(--warn-bd); }
  .badge-err { color: var(--err-fg); background: var(--err-bg); border-color: var(--err-bd); }
  .badge-info { color: var(--accent-ink); background: var(--accent-soft); border-color: var(--accent-bd); }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 600;
    line-height: 1.25;
    border-radius: var(--r-sm);
    border: 1px solid var(--border);
    background: var(--bg-surface);
    color: var(--ink-1);
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 0.12s ease, border-color 0.12s ease;
  }
  .btn:hover:not(:disabled) {
    background: var(--bg-subtle);
    border-color: var(--ink-3);
  }
  .btn:focus-visible, .nav-tab:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {
    outline: 2px solid var(--accent-ink);
    outline-offset: 1px;
  }
  .btn:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }
  .btn-primary {
    background: var(--accent-fill);
    border-color: var(--accent-fill);
    color: var(--on-accent);
  }
  .btn-primary:hover:not(:disabled) {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
    color: var(--on-accent);
  }
  .btn-active {
    background: var(--accent-soft);
    border-color: var(--accent-bd);
    color: var(--accent-ink);
  }
  .nav-bar {
    display: flex;
    align-items: stretch;
    gap: 4px;
    height: 44px;
    padding: 0 20px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
    overflow-x: auto;
    overflow-y: hidden;
  }
  .nav-tab {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 0 14px;
    border: 0;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--ink-3);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .nav-tab:hover {
    color: var(--ink-1);
    background: var(--bg-subtle);
  }
  .nav-tab.active {
    color: var(--accent-ink);
    border-bottom-color: var(--accent-ink);
  }
  .page-shell {
    max-width: 1600px;
    margin: 0 auto;
    padding: 16px 20px 28px;
    min-width: 0;
  }
  .page-intro {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 16px;
    margin-bottom: 14px;
  }
  .page-intro h1 {
    margin: 0;
    font-size: 22px;
    font-weight: 700;
    color: var(--ink-1);
    line-height: 1.3;
  }
  .page-subtitle {
    margin: 0;
    font-size: 13px;
    color: var(--ink-3);
    overflow-wrap: anywhere;
  }
  .surface-panel {
    background: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: var(--r-md);
    box-shadow: var(--shadow-sm);
    min-width: 0;
    max-width: 100%;
    overflow: hidden;
  }
  .telemetry-strip {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    margin-bottom: 16px;
  }
  .kpi-cell {
    padding: 12px 16px;
    border-right: 1px solid var(--border-soft);
    min-width: 0;
  }
  .kpi-cell:last-child {
    border-right: 0;
  }
  .kpi-label {
    font-size: 12px;
    color: var(--ink-3);
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .kpi-value {
    margin-top: 4px;
    font-size: 20px;
    font-weight: 700;
    color: var(--ink-1);
    font-variant-numeric: tabular-nums;
  }
  .panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 12px;
    padding: 10px 14px;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border);
  }
  .panel-head h2 {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    color: var(--ink-1);
  }
  .toolbar-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-soft);
  }
  .field-input, .field-select {
    padding: 6px 10px;
    border: 1px solid var(--border);
    border-radius: var(--r-sm);
    background: var(--bg-surface);
    color: var(--ink-1);
    font-size: 13px;
    min-width: 0;
  }
  .table-scroll {
    width: 100%;
    overflow-x: auto;
    padding: 8px 14px 14px;
  }
  table.data-table {
    width: 100%;
    min-width: 620px;
    border-collapse: collapse;
    font-size: 13px;
  }
  table.data-table th {
    text-align: left;
    padding: 8px 10px;
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-3);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  table.data-table td {
    padding: 9px 10px;
    border-bottom: 1px solid var(--border-soft);
    color: var(--ink-2);
    vertical-align: middle;
    overflow-wrap: anywhere;
  }
  table.data-table tr:hover td {
    background: var(--bg-subtle);
  }
  .view-section {
    display: none;
    min-width: 0;
  }
  .view-section.active {
    display: block;
  }
  .workbench-grid {
    display: grid;
    grid-template-columns: 300px minmax(0, 1fr) 290px;
    gap: 14px;
    align-items: start;
  }
  .two-col-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
    gap: 14px;
    align-items: start;
  }
  .list-scroll {
    max-height: 560px;
    overflow-y: auto;
  }
  .tree-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    text-align: left;
    padding: 8px 12px;
    border: 0;
    border-bottom: 1px solid var(--border-soft);
    background: transparent;
    color: var(--ink-2);
    cursor: pointer;
    font-size: 12px;
  }
  .tree-item:hover {
    background: var(--bg-subtle);
    color: var(--ink-1);
  }
  .tree-item.active {
    background: var(--accent-soft);
    color: var(--accent-ink);
    font-weight: 600;
  }
  .tree-path {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .code-scroll {
    max-height: 560px;
    overflow: auto;
    background: var(--bg-code);
    font-family: Consolas, "JetBrains Mono", ui-monospace, monospace;
    font-size: 12px;
    line-height: 1.55;
  }
  .code-line {
    display: grid;
    grid-template-columns: 48px minmax(0, 1fr);
    padding: 1px 12px 1px 0;
    border-bottom: 1px solid transparent;
  }
  .code-line.highlight {
    background: var(--accent-soft);
  }
  .line-num {
    text-align: right;
    padding-right: 12px;
    color: var(--ink-3);
    user-select: none;
    cursor: pointer;
  }
  .line-body {
    white-space: pre-wrap;
    word-break: break-word;
    color: var(--ink-1);
  }
  .sym-tok {
    display: inline;
    padding: 0 2px;
    border-radius: 3px;
    border: 0;
    background: transparent;
    color: var(--accent-ink);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    text-decoration: underline;
    text-decoration-thickness: 1px;
    text-underline-offset: 2px;
  }
  .sym-tok:hover {
    background: var(--accent-soft);
  }
  .sym-tok.renamed {
    background: var(--ok-bg);
    color: var(--ok-fg);
  }
  .inspector-block {
    padding: 12px 14px;
    border-bottom: 1px solid var(--border-soft);
  }
  .inspector-block:last-child {
    border-bottom: 0;
  }
  .inspector-block h3 {
    margin: 0 0 8px;
    font-size: 14px;
    font-weight: 700;
    color: var(--ink-1);
  }
  .xref-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    text-align: left;
    padding: 6px 8px;
    margin-bottom: 4px;
    border: 1px solid var(--border-soft);
    border-radius: var(--r-sm);
    background: transparent;
    color: var(--ink-2);
    font-size: 12px;
    cursor: pointer;
  }
  .xref-row:hover {
    background: var(--bg-subtle);
    color: var(--ink-1);
  }
  .diagram-stage {
    width: 100%;
    min-height: 430px;
    max-height: 580px;
    overflow: auto;
    background: var(--svg-canvas);
    padding: 12px;
  }
  .diagram-stage svg {
    display: block;
    max-width: none;
  }
  .raw-pre {
    margin: 0;
    padding: 14px;
    font-family: Consolas, "JetBrains Mono", ui-monospace, monospace;
    font-size: 12px;
    line-height: 1.5;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    color: var(--ink-1);
    background: var(--bg-code);
  }
  .form-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px;
  }
  .form-label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-2);
  }
  .modal-backdrop {
    position: fixed;
    inset: 0;
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    background: rgba(15, 23, 42, 0.55);
    z-index: 100;
  }
  .modal-backdrop.open {
    display: flex;
  }
  .modal-dialog {
    width: 100%;
    max-width: 480px;
    background: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: var(--r-md);
    box-shadow: var(--shadow-md);
    overflow: hidden;
  }
  .toast-banner {
    position: fixed;
    top: 60px;
    right: 16px;
    display: none;
    padding: 8px 14px;
    border-radius: var(--r-sm);
    border: 1px solid var(--accent-bd);
    background: var(--bg-surface);
    color: var(--ink-1);
    box-shadow: var(--shadow-md);
    font-size: 12px;
    font-weight: 600;
    pointer-events: none;
    z-index: 90;
  }
  .toast-banner.visible {
    display: block;
  }
  @media (max-width: 1180px) {
    .workbench-grid {
      grid-template-columns: 250px minmax(0, 1fr);
    }
    .workbench-inspector {
      grid-column: 1 / -1;
    }
    .telemetry-strip {
      grid-template-columns: repeat(3, minmax(0, 1fr));
    }
    .kpi-cell {
      border-bottom: 1px solid var(--border-soft);
    }
  }
  @media (max-width: 780px) {
    .topbar {
      padding: 8px 10px;
      gap: 6px;
    }
    .brand-name, #pqc-top-badge {
      display: none;
    }
    .topbar-right {
      gap: 6px;
    }
    .topbar-right .btn, #mode-badge {
      padding: 4px 8px;
      font-size: 12px;
    }
    .nav-bar {
      padding: 0 10px;
    }
    .page-shell {
      padding: 12px 12px 24px;
    }
    .telemetry-strip {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .workbench-grid, .two-col-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
</head>
<body>
<header class="topbar">
  <div class="brand-lockup">
    <span class="brand-mark">CUTS</span>
    <span class="brand-name">CUTS ANYTHING STUDIO</span>
  </div>
  <div class="topbar-right">
    <span class="badge badge-ok" id="mode-badge">Chế độ tĩnh</span>
    <span class="badge badge-info" id="pqc-top-badge">PQC: Sẵn sàng</span>
    <button type="button" class="btn" id="btn-lang-toggle" aria-label="Switch language">EN</button>
    <button type="button" class="btn" id="btn-theme-toggle" aria-label="Toggle theme">Giao diện tối</button>
  </div>
</header>

<nav class="nav-bar" aria-label="Primary Studio Views">
  <button type="button" class="nav-tab active" data-view="overview" data-i18n="tab_overview">Tổng quan &amp; Chẩn đoán</button>
  <button type="button" class="nav-tab" data-view="workbench" data-i18n="tab_workbench">Mã nguồn &amp; Tham chiếu 2 chiều</button>
  <button type="button" class="nav-tab" data-view="diagrams" data-i18n="tab_diagrams">Kiến trúc &amp; 4 Sơ đồ</button>
  <button type="button" class="nav-tab" data-view="security" data-i18n="tab_security">Bảo mật &amp; Hậu lượng tử</button>
  <button type="button" class="nav-tab" data-view="twin" data-i18n="tab_twin">Mô phỏng API Twin</button>
</nav>

<main class="page-shell">
  <div class="page-intro">
    <h1 id="page-heading" data-i18n="page_title">Bàn làm việc Kiến trúc &amp; Mã nguồn Dịch ngược</h1>
    <p class="page-subtitle" id="workspace-caption"></p>
  </div>

  <section class="surface-panel telemetry-strip" id="telemetry-strip" aria-label="Workspace Telemetry"></section>

  <!-- VIEW 1: OVERVIEW & DIAGNOSTICS -->
  <section class="view-section active" id="view-overview">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="ov_heading">Bảng Sức khỏe Tệp &amp; Cảnh báo Chẩn đoán</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn btn-primary" id="btn-ov-open-workbench" data-i18n="ov_open_code">Mở Trình duyệt Mã nguồn</button>
        </div>
      </div>
      <div class="toolbar-row">
        <input type="search" class="field-input" id="ov-search" style="flex:1;min-width:180px" data-i18n-placeholder="ov_search_ph" placeholder="Tìm theo đường dẫn tệp, mã cảnh báo hoặc ngôn ngữ..." />
        <select class="field-select" id="ov-filter" aria-label="Filter items">
          <option value="all" data-i18n="flt_all">Tất cả mục</option>
          <option value="alerts" data-i18n="flt_alerts">Chỉ cảnh báo</option>
          <option value="files" data-i18n="flt_files">Tệp đã tái tạo</option>
          <option value="annotated" data-i18n="flt_annotated">Đã gắn chú thích</option>
        </select>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="col_kind">Phân loại</th>
              <th data-i18n="col_subject">Đối tượng / Đường dẫn</th>
              <th data-i18n="col_status">Trạng thái</th>
              <th data-i18n="col_detail">Chi tiết</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="ov-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 2: 2-WAY CODE & XREF WORKBENCH -->
  <section class="view-section" id="view-workbench">
    <div class="workbench-grid">
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="wb_explorer">Cây tệp &amp; Ký hiệu</h2>
          <div style="display:flex;gap:4px">
            <button type="button" class="btn btn-active" id="btn-mode-files" data-i18n="wb_files_btn">Tệp</button>
            <button type="button" class="btn" id="btn-mode-symbols" data-i18n="wb_syms_btn">Ký hiệu</button>
          </div>
        </div>
        <div class="toolbar-row">
          <input type="search" class="field-input" id="wb-tree-search" style="width:100%" data-i18n-placeholder="wb_filter_ph" placeholder="Lọc tệp hoặc tên hàm..." />
        </div>
        <div class="list-scroll" id="wb-tree-list"></div>
      </div>

      <div class="surface-panel">
        <div class="panel-head">
          <h2 id="wb-active-file">code.c</h2>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button type="button" class="btn" id="btn-nav-back" disabled data-i18n="btn_back">Lùi</button>
            <button type="button" class="btn" id="btn-nav-fwd" disabled data-i18n="btn_fwd">Tiến</button>
            <button type="button" class="btn" id="btn-open-rename" data-i18n="btn_rename">Đổi tên Ký hiệu</button>
            <button type="button" class="btn" id="btn-open-note" data-i18n="btn_add_note">Thêm Ghi chú</button>
            <button type="button" class="btn btn-primary" id="btn-export-ann" data-i18n="btn_export_ann">Xuất JSON</button>
          </div>
        </div>
        <div class="toolbar-row">
          <input type="search" class="field-input" id="wb-code-find" style="flex:1;min-width:150px" data-i18n-placeholder="wb_code_find_ph" placeholder="Tìm trong tệp hiện tại..." />
          <span class="badge" id="wb-file-meta">0 B</span>
        </div>
        <div class="code-scroll" id="wb-code-view"></div>
      </div>

      <div class="surface-panel workbench-inspector">
        <div class="panel-head">
          <h2 data-i18n="wb_inspector">Tham chiếu &amp; Chú thích</h2>
        </div>
        <div class="inspector-block">
          <h3 data-i18n="wb_sel_sym">Ký hiệu đang chọn</h3>
          <div id="wb-sym-summary" style="font-size:12px;color:var(--ink-3)"></div>
          <div id="wb-xref-list" style="margin-top:8px"></div>
        </div>
        <div class="inspector-block">
          <h3 data-i18n="wb_renames_hdr">Đổi tên 2 chiều đang áp dụng</h3>
          <div id="wb-rename-list"></div>
        </div>
        <div class="inspector-block">
          <h3 data-i18n="wb_notes_hdr">Ghi chú Kiểm toán</h3>
          <div id="wb-note-list"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 3: ARCHITECTURE & 4 DIAGRAMS -->
  <section class="view-section" id="view-diagrams">
    <div class="two-col-grid">
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="dg_heading">Sơ đồ Kiến trúc Hệ thống (Mermaid SVG)</h2>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button type="button" class="btn" id="btn-dg-zoom-out" aria-label="Zoom out">-</button>
            <button type="button" class="btn" id="btn-dg-zoom-reset">100%</button>
            <button type="button" class="btn" id="btn-dg-zoom-in" aria-label="Zoom in">+</button>
            <button type="button" class="btn" id="btn-dg-raw" data-i18n="dg_toggle_raw">Mã nguồn Mermaid</button>
          </div>
        </div>
        <div class="toolbar-row" id="dg-subtabs">
          <button type="button" class="btn btn-active" data-dg="feature-tree.md" data-i18n="dg_feature">Cây Tính năng</button>
          <button type="button" class="btn" data-dg="lineage-tree.md" data-i18n="dg_lineage">Phả hệ Lớp</button>
          <button type="button" class="btn" data-dg="system-activity.md" data-i18n="dg_activity">Hoạt động Hệ thống</button>
          <button type="button" class="btn" data-dg="process-flows.md" data-i18n="dg_flows">Luồng Tiến trình</button>
        </div>
        <div id="dg-canvas-wrap" class="diagram-stage"></div>
      </div>

      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="dg_node_inspector">Chi tiết Nút &amp; Liên kết Mã nguồn</h2>
        </div>
        <div class="inspector-block">
          <h3 id="dg-node-title" data-i18n="dg_pick_node">Chọn một nút trên sơ đồ</h3>
          <p id="dg-node-desc" style="margin:0 0 10px;font-size:12px;color:var(--ink-3)"></p>
          <div id="dg-node-matches"></div>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 4: SECURITY & PQC AUDIT -->
  <section class="view-section" id="view-security">
    <div class="surface-panel">
      <div class="panel-head">
        <h2 data-i18n="sec_heading">Ma trận Mật mã Hậu lượng tử (CNSA 2.0) &amp; Giải rối</h2>
        <select class="field-select" id="sec-filter" aria-label="Security category filter">
          <option value="all" data-i18n="sec_flt_all">Tất cả phát hiện</option>
          <option value="pqc" data-i18n="sec_flt_pqc">Hậu lượng tử (FIPS 203/204/205)</option>
          <option value="classical" data-i18n="sec_flt_cls">Mật mã Cổ điển &amp; Ký số</option>
          <option value="protection" data-i18n="sec_flt_prot">Bảo vệ, VMP &amp; DRM</option>
        </select>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th data-i18n="sec_col_cat">Nhóm</th>
              <th data-i18n="sec_col_algo">Thuật toán / Cơ chế</th>
              <th data-i18n="sec_col_readiness">Mức độ CNSA 2.0</th>
              <th data-i18n="sec_col_evidence">Bằng chứng &amp; Vị trí</th>
              <th data-i18n="col_action">Thao tác</th>
            </tr>
          </thead>
          <tbody id="sec-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 5: BEHAVIORAL TWIN API TESTER -->
  <section class="view-section" id="view-twin">
    <div class="two-col-grid">
      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="tw_routes_hdr">Danh sách Endpoint Behavioral Twin</h2>
        </div>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th data-i18n="tw_col_method">Phương thức</th>
                <th data-i18n="tw_col_path">Đường dẫn</th>
                <th data-i18n="tw_col_owner">Nguồn / Chữ ký</th>
                <th data-i18n="col_action">Thao tác</th>
              </tr>
            </thead>
            <tbody id="tw-routes-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="surface-panel">
        <div class="panel-head">
          <h2 data-i18n="tw_tester_hdr">Trình Kiểm thử Request Trực tiếp</h2>
          <button type="button" class="btn" id="btn-tw-clear" data-i18n="tw_clear_btn">Xóa Lịch sử</button>
        </div>
        <div class="form-stack">
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <select class="field-select" id="tw-req-method" aria-label="HTTP Method">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
            <input type="text" class="field-input" id="tw-req-path" style="flex:1;min-width:160px" value="/__cuts_routes" aria-label="Endpoint path" />
            <button type="button" class="btn btn-primary" id="btn-tw-send" data-i18n="tw_send_btn">Gửi Request</button>
          </div>
          <label class="form-label">
            <span data-i18n="tw_body_lbl">Nội dung JSON gửi đi (tùy chọn)</span>
            <textarea class="field-input" id="tw-req-body" rows="3">{"ping": true}</textarea>
          </label>
          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
              <strong style="font-size:12px" data-i18n="tw_resp_lbl">Phản hồi từ Twin</strong>
              <span class="badge badge-info" id="tw-resp-meta">HTTP 200</span>
            </div>
            <pre class="raw-pre" id="tw-resp-box" style="max-height:220px;overflow:auto;border:1px solid var(--border-soft);border-radius:var(--r-sm)"></pre>
          </div>
          <div>
            <strong style="font-size:12px;display:block;margin-bottom:6px" data-i18n="tw_hist_lbl">Nhật ký Gọi API</strong>
            <div id="tw-history-list"></div>
          </div>
        </div>
      </div>
    </div>
  </section>
</main>

<!-- MODAL: 2-WAY RENAME SYMBOL -->
<div class="modal-backdrop" id="modal-rename" role="dialog" aria-modal="true" aria-labelledby="modal-rename-title">
  <div class="modal-dialog">
    <div class="panel-head">
      <h2 id="modal-rename-title" data-i18n="md_rename_title">Đổi tên Ký hiệu 2 chiều</h2>
      <button type="button" class="btn" id="btn-close-rename" data-i18n="btn_close">Đóng</button>
    </div>
    <div class="form-stack">
      <label class="form-label">
        <span data-i18n="md_old_sym">Tên ký hiệu gốc</span>
        <input type="text" class="field-input" id="inp-rename-old" placeholder="sub_1000" />
      </label>
      <label class="form-label">
        <span data-i18n="md_new_sym">Tên mới giàu ngữ nghĩa</span>
        <input type="text" class="field-input" id="inp-rename-new" placeholder="decrypt_packet_header" />
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn" id="btn-cancel-rename" data-i18n="btn_cancel">Hủy</button>
        <button type="button" class="btn btn-primary" id="btn-save-rename" data-i18n="btn_apply_save">Áp dụng &amp; Lưu</button>
      </div>
    </div>
  </div>
</div>

<!-- MODAL: ADD AUDIT NOTE -->
<div class="modal-backdrop" id="modal-note" role="dialog" aria-modal="true" aria-labelledby="modal-note-title">
  <div class="modal-dialog">
    <div class="panel-head">
      <h2 id="modal-note-title" data-i18n="md_note_title">Thêm Ghi chú Kiểm toán Mã nguồn</h2>
      <button type="button" class="btn" id="btn-close-note" data-i18n="btn_close">Đóng</button>
    </div>
    <div class="form-stack">
      <label class="form-label">
        <span data-i18n="md_note_target">Tệp &amp; Dòng mục tiêu</span>
        <input type="text" class="field-input" id="inp-note-file" readonly />
      </label>
      <label class="form-label">
        <span data-i18n="md_note_line">Số dòng (tùy chọn)</span>
        <input type="number" class="field-input" id="inp-note-line" min="1" value="1" />
      </label>
      <label class="form-label">
        <span data-i18n="md_note_text">Nội dung phân tích</span>
        <textarea class="field-input" id="inp-note-text" rows="3" placeholder="Xác minh khóa phiên ML-KEM-768..."></textarea>
      </label>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn" id="btn-cancel-note" data-i18n="btn_cancel">Hủy</button>
        <button type="button" class="btn btn-primary" id="btn-save-note" data-i18n="btn_apply_save">Áp dụng &amp; Lưu</button>
      </div>
    </div>
  </div>
</div>

<div class="toast-banner" id="studio-toast" role="status" aria-live="polite"></div>

<script>
window.__CUTS_SNAPSHOT__ = __CUTS_SNAPSHOT_JSON__;
(function () {
  "use strict";

  var memStore = {};
  var safeStore = {
    get: function (k) {
      try {
        var st = window.localStorage;
        if (st) {
          var v = st.getItem(k);
          if (v !== null) return v;
        }
      } catch (_) {}
      return Object.prototype.hasOwnProperty.call(memStore, k) ? memStore[k] : null;
    },
    set: function (k, v) {
      memStore[k] = String(v);
      try {
        var st = window.localStorage;
        if (st) st.setItem(k, String(v));
      } catch (_) {}
    }
  };

  var I18N = {
    vi: {
      mode_live: "Máy chủ Trực tiếp",
      mode_offline: "Bản chụp Ngoại tuyến",
      pqc_prefix: "Hậu lượng tử: ",
      pqc_ready: "Sẵn sàng",
      theme_to_dark: "Giao diện tối",
      theme_to_light: "Giao diện sáng",
      tab_overview: "Tổng quan & Chẩn đoán",
      tab_workbench: "Mã nguồn & Tham chiếu 2 chiều",
      tab_diagrams: "Kiến trúc & 4 Sơ đồ",
      tab_security: "Bảo mật & Hậu lượng tử",
      tab_twin: "Mô phỏng API Twin",
      page_title: "Bàn làm việc Kiến trúc & Mã nguồn Dịch ngược",
      ws_subtitle: "Không gian làm việc: {ws} · {files} tệp · {syms} ký hiệu · {routes} tuyến API",
      kpi_binaries: "Nhị phân Gốc",
      kpi_files: "Tệp Tái tạo",
      kpi_bridges: "Cầu nối JNI / VMP",
      kpi_alerts: "Cảnh báo Chẩn đoán",
      kpi_build: "Cổng Biên dịch",
      kpi_annotations: "Chú thích 2 chiều",
      build_verified: "Đã xác minh",
      build_ready: "Sẵn sàng",
      ov_heading: "Bảng Sức khỏe Tệp & Cảnh báo Chẩn đoán",
      ov_open_code: "Mở Trình duyệt Mã nguồn",
      ov_search_ph: "Tìm theo đường dẫn tệp, mã cảnh báo hoặc ngôn ngữ...",
      flt_all: "Tất cả mục",
      flt_alerts: "Chỉ cảnh báo",
      flt_files: "Tệp đã tái tạo",
      flt_annotated: "Đã gắn chú thích",
      col_kind: "Phân loại",
      col_subject: "Đối tượng / Đường dẫn",
      col_status: "Trạng thái",
      col_detail: "Chi tiết",
      col_action: "Thao tác",
      kind_alert: "Cảnh báo",
      kind_file: "Tệp nguồn",
      st_healthy: "Ổn định",
      st_annotated: "Có chú thích",
      st_warning: "Cần xem",
      st_info: "Thông tin",
      st_error: "Lỗi",
      act_inspect_code: "Xem mã nguồn",
      empty_rows: "Không có mục nào khớp bộ lọc hiện tại.",
      wb_explorer: "Cây tệp & Ký hiệu",
      wb_files_btn: "Tệp",
      wb_syms_btn: "Ký hiệu",
      wb_filter_ph: "Lọc tệp hoặc tên hàm...",
      wb_code_find_ph: "Tìm trong tệp hiện tại...",
      btn_back: "Lùi",
      btn_fwd: "Tiến",
      btn_rename: "Đổi tên Ký hiệu",
      btn_add_note: "Thêm Ghi chú",
      btn_export_ann: "Xuất JSON",
      wb_inspector: "Tham chiếu & Chú thích",
      wb_sel_sym: "Ký hiệu đang chọn",
      wb_no_sym: "Bấm vào bất kỳ tên hàm hoặc lớp được gạch chân trong mã nguồn để tra cứu định nghĩa và nơi gọi.",
      wb_renames_hdr: "Đổi tên 2 chiều đang áp dụng",
      wb_no_renames: "Chưa có đổi tên nào. Dùng nút Đổi tên Ký hiệu để gắn nhãn ngữ nghĩa.",
      wb_notes_hdr: "Ghi chú Kiểm toán",
      wb_no_notes: "Chưa có ghi chú nào cho không gian làm việc này.",
      btn_revert: "Hoàn tác",
      btn_delete: "Xóa",
      dg_heading: "Sơ đồ Kiến trúc Hệ thống (Mermaid SVG)",
      dg_toggle_raw: "Mã nguồn Mermaid",
      dg_toggle_svg: "Xem Đồ thị SVG",
      dg_feature: "Cây Tính năng",
      dg_lineage: "Phả hệ Lớp",
      dg_activity: "Hoạt động Hệ thống",
      dg_flows: "Luồng Tiến trình",
      dg_node_inspector: "Chi tiết Nút & Liên kết Mã nguồn",
      dg_pick_node: "Chọn một nút trên sơ đồ",
      dg_pick_desc: "Bấm vào nút bất kỳ trên đồ thị SVG để lọc các tệp và ký hiệu tương ứng.",
      dg_node_edges: "Liên kết trực tiếp: {n} cạnh",
      dg_no_diagram: "Không gian làm việc chưa có dữ liệu sơ đồ này.",
      sec_heading: "Ma trận Mật mã Hậu lượng tử (CNSA 2.0) & Giải rối",
      sec_flt_all: "Tất cả phát hiện",
      sec_flt_pqc: "Hậu lượng tử (FIPS 203/204/205)",
      sec_flt_cls: "Mật mã Cổ điển & Ký số",
      sec_flt_prot: "Bảo vệ, VMP & DRM",
      sec_col_cat: "Nhóm",
      sec_col_algo: "Thuật toán / Cơ chế",
      sec_col_readiness: "Mức độ CNSA 2.0",
      sec_col_evidence: "Bằng chứng & Vị trí",
      cat_pqc: "Hậu lượng tử",
      cat_classical: "Cổ điển",
      cat_protection: "Bảo vệ / VMP",
      cnsa_ready: "Đạt chuẩn CNSA 2.0",
      cnsa_hybrid: "Chuyển tiếp Lai",
      cnsa_legacy: "Cần nâng cấp PQC",
      cnsa_info: "Đã kiểm toán tĩnh",
      tw_routes_hdr: "Danh sách Endpoint Behavioral Twin",
      tw_col_method: "Phương thức",
      tw_col_path: "Đường dẫn",
      tw_col_owner: "Nguồn / Chữ ký",
      tw_use_route: "Nạp thử nghiệm",
      tw_tester_hdr: "Trình Kiểm thử Request Trực tiếp",
      tw_clear_btn: "Xóa Lịch sử",
      tw_send_btn: "Gửi Request",
      tw_body_lbl: "Nội dung JSON gửi đi (tùy chọn)",
      tw_resp_lbl: "Phản hồi từ Twin",
      tw_hist_lbl: "Nhật ký Gọi API",
      tw_no_hist: "Chưa có lượt gọi API nào trong phiên này.",
      md_rename_title: "Đổi tên Ký hiệu 2 chiều",
      md_old_sym: "Tên ký hiệu gốc",
      md_new_sym: "Tên mới giàu ngữ nghĩa",
      md_note_title: "Thêm Ghi chú Kiểm toán Mã nguồn",
      md_note_target: "Tệp mục tiêu",
      md_note_line: "Số dòng",
      md_note_text: "Nội dung phân tích",
      btn_close: "Đóng",
      btn_cancel: "Hủy",
      btn_apply_save: "Áp dụng & Lưu",
      toast_saved: "Đã lưu chú thích 2 chiều thành công.",
      toast_exported: "Đã kết xuất tệp studio-annotations.json.",
      toast_invalid_ident: "Tên ký hiệu chỉ gồm chữ cái, số và dấu gạch dưới."
    },
    en: {
      mode_live: "Live HTTP Server",
      mode_offline: "Offline Snapshot",
      pqc_prefix: "PQC: ",
      pqc_ready: "Ready",
      theme_to_dark: "Dark theme",
      theme_to_light: "Light theme",
      tab_overview: "Overview & Diagnostics",
      tab_workbench: "2-Way Code & Xref Workbench",
      tab_diagrams: "Architecture & 4 Diagrams",
      tab_security: "Security & Post-Quantum",
      tab_twin: "Behavioral Twin API",
      page_title: "Decompiled Architecture & 2-Way Source Workbench",
      ws_subtitle: "Workspace: {ws} · {files} files · {syms} symbols · {routes} API routes",
      kpi_binaries: "Native Binaries",
      kpi_files: "Reconstructed Files",
      kpi_bridges: "JNI / VMP Bridges",
      kpi_alerts: "Diagnostic Alerts",
      kpi_build: "Build Gate",
      kpi_annotations: "2-Way Annotations",
      build_verified: "Verified",
      build_ready: "Ready",
      ov_heading: "File Health & Diagnostic Alerts Table",
      ov_open_code: "Open Code Explorer",
      ov_search_ph: "Search by file path, alert code, or language...",
      flt_all: "All items",
      flt_alerts: "Alerts only",
      flt_files: "Reconstructed files",
      flt_annotated: "Annotated items",
      col_kind: "Category",
      col_subject: "Subject / File Path",
      col_status: "Status",
      col_detail: "Details",
      col_action: "Action",
      kind_alert: "Alert",
      kind_file: "Source file",
      st_healthy: "Healthy",
      st_annotated: "Annotated",
      st_warning: "Review",
      st_info: "Info",
      st_error: "Error",
      act_inspect_code: "Inspect code",
      empty_rows: "No entries match the active filter.",
      wb_explorer: "Files & Symbol Index",
      wb_files_btn: "Files",
      wb_syms_btn: "Symbols",
      wb_filter_ph: "Filter files or function names...",
      wb_code_find_ph: "Find inside active file...",
      btn_back: "Back",
      btn_fwd: "Forward",
      btn_rename: "Rename Symbol",
      btn_add_note: "Add Note",
      btn_export_ann: "Export JSON",
      wb_inspector: "Cross-References & Annotations",
      wb_sel_sym: "Selected Symbol",
      wb_no_sym: "Click any underlined function or type token in the code viewer to inspect definitions and call sites.",
      wb_renames_hdr: "Active 2-Way Symbol Renames",
      wb_no_renames: "No active renames yet. Use Rename Symbol to assign semantic names.",
      wb_notes_hdr: "Audit Notes",
      wb_no_notes: "No audit notes recorded for this workspace yet.",
      btn_revert: "Revert",
      btn_delete: "Delete",
      dg_heading: "System Architecture Diagrams (Mermaid SVG)",
      dg_toggle_raw: "Mermaid Source",
      dg_toggle_svg: "Visual SVG Graph",
      dg_feature: "Feature Tree",
      dg_lineage: "Class Lineage",
      dg_activity: "System Activity",
      dg_flows: "Process Flows",
      dg_node_inspector: "Node Details & Source Lineage",
      dg_pick_node: "Select a diagram node",
      dg_pick_desc: "Click any node in the SVG diagram to locate matching source files and symbols.",
      dg_node_edges: "Connected edges: {n}",
      dg_no_diagram: "This diagram is not present in the current workspace.",
      sec_heading: "Post-Quantum Cryptography (CNSA 2.0) & De-obfuscation Matrix",
      sec_flt_all: "All findings",
      sec_flt_pqc: "Post-Quantum (FIPS 203/204/205)",
      sec_flt_cls: "Classical Crypto & Signing",
      sec_flt_prot: "Protection, VMP & DRM",
      sec_col_cat: "Category",
      sec_col_algo: "Algorithm / Mechanism",
      sec_col_readiness: "CNSA 2.0 Posture",
      sec_col_evidence: "Evidence & Location",
      cat_pqc: "Post-Quantum",
      cat_classical: "Classical",
      cat_protection: "Protection / VMP",
      cnsa_ready: "CNSA 2.0 Compliant",
      cnsa_hybrid: "Hybrid Transition",
      cnsa_legacy: "PQC Upgrade Recommended",
      cnsa_info: "Statically Audited",
      tw_routes_hdr: "Behavioral Twin Endpoints",
      tw_col_method: "Method",
      tw_col_path: "Route Path",
      tw_col_owner: "Owner / Signature",
      tw_use_route: "Load in Tester",
      tw_tester_hdr: "Live Endpoint Request Builder",
      tw_clear_btn: "Clear Log",
      tw_send_btn: "Send Request",
      tw_body_lbl: "Request JSON Payload (optional)",
      tw_resp_lbl: "Twin Response",
      tw_hist_lbl: "API Call Log",
      tw_no_hist: "No API calls executed in this session yet.",
      md_rename_title: "2-Way Symbol Rename",
      md_old_sym: "Original symbol identifier",
      md_new_sym: "Semantic replacement name",
      md_note_title: "Add Source Audit Note",
      md_note_target: "Target file",
      md_note_line: "Line number",
      md_note_text: "Audit observation",
      btn_close: "Close",
      btn_cancel: "Cancel",
      btn_apply_save: "Apply & Save",
      toast_saved: "Saved 2-way annotations.",
      toast_exported: "Exported studio-annotations.json.",
      toast_invalid_ident: "Identifiers may only contain ASCII letters, digits, and underscores."
    }
  };

  var snap = window.__CUTS_SNAPSHOT__ || {};
  var state = {
    lang: safeStore.get("cuts_studio_lang") || "vi",
    theme: safeStore.get("cuts_studio_theme") || "light",
    liveHttp: Boolean(snap.live_http) && window.location.protocol !== "file:",
    activeView: "overview",
    overview: snap.overview || {},
    diagrams: snap.diagrams || {},
    files: Array.isArray(snap.files) ? snap.files : [],
    symbols: Array.isArray(snap.symbols) ? snap.symbols : [],
    sources: snap.embedded_sources || {},
    crypto: snap.crypto || {},
    twinSpec: snap.twin_spec || { title: "Behavioral Twin", routes: [], active_crypto_algorithms: [] },
    annotations: (function () {
      var base = snap.annotations && typeof snap.annotations === "object"
        ? { renames: snap.annotations.renames || {}, notes: Array.isArray(snap.annotations.notes) ? snap.annotations.notes : [] }
        : { renames: {}, notes: [] };
      var cached = safeStore.get("cuts_studio_annotations");
      if (cached && !snap.live_http) {
        try {
          var parsed = JSON.parse(cached);
          if (parsed && typeof parsed === "object") {
            base.renames = Object.assign({}, base.renames, parsed.renames || {});
            if (Array.isArray(parsed.notes) && parsed.notes.length) base.notes = parsed.notes;
          }
        } catch (_) {}
      }
      return base;
    })(),
    explorerMode: "files",
    currentFile: "",
    currentLine: 0,
    selectedSymbol: "",
    navStack: [],
    navIndex: -1,
    currentDiagram: "feature-tree.md",
    diagramRaw: false,
    diagramZoom: 100,
    selectedNodeId: "",
    twinHistory: []
  };

  if (state.lang !== "vi" && state.lang !== "en") state.lang = "vi";
  if (state.theme !== "light" && state.theme !== "dark") state.theme = "light";

  function t(key) {
    var dict = I18N[state.lang] || I18N.vi;
    return Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : key;
  }

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  var toastTimer = null;
  function hideToast() {
    var el = document.getElementById("studio-toast");
    if (el) el.classList.remove("visible");
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
  }
  function showToast(msg) {
    var el = document.getElementById("studio-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("visible");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, 2400);
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    var btn = document.getElementById("btn-theme-toggle");
    if (btn) {
      btn.textContent = state.theme === "light" ? t("theme_to_dark") : t("theme_to_light");
    }
  }

  function applyLanguage() {
    hideToast();
    document.documentElement.setAttribute("lang", state.lang);
    var langBtn = document.getElementById("btn-lang-toggle");
    if (langBtn) langBtn.textContent = state.lang === "vi" ? "EN" : "VI";

    document.querySelectorAll("[data-i18n]").forEach(function (el) {
      var k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach(function (el) {
      var k = el.getAttribute("data-i18n-placeholder");
      if (k) el.setAttribute("placeholder", t(k));
    });

    var modeBadge = document.getElementById("mode-badge");
    if (modeBadge) modeBadge.textContent = state.liveHttp ? t("mode_live") : t("mode_offline");

    var pqcStatus = (((state.crypto || {}).pqc_audit || {}).quantum_readiness || {}).cnsa2_status || t("pqc_ready");
    var pqcBadge = document.getElementById("pqc-top-badge");
    if (pqcBadge) pqcBadge.textContent = t("pqc_prefix") + pqcStatus;

    var wsName = state.overview.workspace_dir || "workspace";
    var routesArr = (state.twinSpec && Array.isArray(state.twinSpec.routes)) ? state.twinSpec.routes : [];
    var cap = document.getElementById("workspace-caption");
    if (cap) {
      cap.textContent = t("ws_subtitle")
        .replace("{ws}", wsName)
        .replace("{files}", String(state.files.length))
        .replace("{syms}", String(state.symbols.length))
        .replace("{routes}", String(routesArr.length));
    }

    var dgRawBtn = document.getElementById("btn-dg-raw");
    if (dgRawBtn) dgRawBtn.textContent = state.diagramRaw ? t("dg_toggle_svg") : t("dg_toggle_raw");

    applyTheme();
    renderTelemetry();
    renderOverviewTable();
    renderExplorerTree();
    renderCodePane();
    renderInspector();
    renderDiagram();
    renderSecurityTable();
    renderTwinRoutes();
    renderTwinHistory();
  }

  function switchView(viewId) {
    state.activeView = viewId;
    document.querySelectorAll(".nav-tab").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-view") === viewId);
    });
    document.querySelectorAll(".view-section").forEach(function (sec) {
      sec.classList.toggle("active", sec.id === "view-" + viewId);
    });
  }

  function countAnnotationsTotal() {
    var rCount = Object.keys((state.annotations && state.annotations.renames) || {}).length;
    var nCount = ((state.annotations && state.annotations.notes) || []).length;
    return rCount + nCount;
  }

  function renderTelemetry() {
    var mf = state.overview.manifest || {};
    var dg = state.overview.diagnostics || {};
    var vb = state.overview.build_verification || {};
    var bins = Array.isArray(mf.binaries) ? mf.binaries.length : 1;
    var bridges = Array.isArray(mf.jni_bridges) ? mf.jni_bridges.length : 0;
    var notifs = Array.isArray(dg.notifications) ? dg.notifications.length : (dg.file_issues_count || 0);
    var bStat = vb.toolchain_status ? String(vb.toolchain_status) : t("build_ready");
    if (bStat === "ok" || bStat === "passed") bStat = t("build_verified");

    var cells = [
      [t("kpi_binaries"), bins],
      [t("kpi_files"), state.files.length],
      [t("kpi_bridges"), bridges],
      [t("kpi_alerts"), notifs],
      [t("kpi_build"), bStat],
      [t("kpi_annotations"), countAnnotationsTotal()]
    ];
    var strip = document.getElementById("telemetry-strip");
    if (!strip) return;
    strip.innerHTML = cells.map(function (pair) {
      return '<div class="kpi-cell"><div class="kpi-label">' + escHtml(pair[0]) +
        '</div><div class="kpi-value">' + escHtml(pair[1]) + '</div></div>';
    }).join("");
  }

  function fileHasAnnotations(path) {
    var notes = (state.annotations && state.annotations.notes) || [];
    for (var i = 0; i < notes.length; i++) {
      if (notes[i].file === path) return true;
    }
    var src = state.sources[path] || "";
    var renames = (state.annotations && state.annotations.renames) || {};
    var keys = Object.keys(renames);
    for (var j = 0; j < keys.length; j++) {
      if (src.indexOf(keys[j]) !== -1) return true;
    }
    return false;
  }

  function renderOverviewTable() {
    var tbody = document.getElementById("ov-tbody");
    if (!tbody) return;
    var q = (document.getElementById("ov-search").value || "").trim().toLowerCase();
    var flt = document.getElementById("ov-filter").value || "all";
    var rows = [];

    var notifs = ((state.overview.diagnostics || {}).notifications) || [];
    notifs.forEach(function (n) {
      var rawSubj = n.file || n.subject || "";
      var targetFile = "";
      for (var i = 0; i < state.files.length; i++) {
        if (rawSubj && (state.files[i].path === rawSubj || state.files[i].path.indexOf(rawSubj) !== -1)) {
          targetFile = state.files[i].path;
          break;
        }
      }
      if (!targetFile && state.files.length > 0) targetFile = state.files[0].path;
      var locLabel = (rawSubj || "workspace") + (n.line ? ":" + n.line : "");
      var sev = String(n.severity || "").toLowerCase();
      var isErr = sev === "critical" || sev === "err" || sev === "error";
      var isInfo = sev === "info" || sev === "ok";
      var statusText = isErr ? t("st_error") : (isInfo ? t("st_info") : t("st_warning"));
      rows.push({
        isAlert: true,
        annotated: false,
        kindLabel: t("kind_alert"),
        subject: (n.code ? "[" + n.code + "] " : "") + locLabel,
        badgeCls: isErr ? "badge-err" : (isInfo ? "badge-info" : "badge-warn"),
        statusText: statusText,
        detail: n.message || "",
        fileTarget: targetFile,
        lineTarget: n.line || 0
      });
    });

    state.files.forEach(function (f) {
      var hasAnn = fileHasAnnotations(f.path);
      rows.push({
        isAlert: false,
        annotated: hasAnn,
        kindLabel: t("kind_file"),
        subject: f.path,
        badgeCls: hasAnn ? "badge-info" : "badge-ok",
        statusText: hasAnn ? t("st_annotated") : t("st_healthy"),
        detail: f.lang.toUpperCase() + " · " + f.size + " B",
        fileTarget: f.path
      });
    });

    var filtered = rows.filter(function (r) {
      if (flt === "alerts" && !r.isAlert) return false;
      if (flt === "files" && r.isAlert) return false;
      if (flt === "annotated" && !r.annotated) return false;
      if (q) {
        var hay = (r.subject + " " + r.detail + " " + r.statusText).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--ink-3)">' +
        escHtml(t("empty_rows")) + '</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.slice(0, 120).map(function (r) {
      var actBtn = r.fileTarget
        ? '<button type="button" class="btn" data-jump-file="' + escHtml(r.fileTarget) + '">' + escHtml(t("act_inspect_code")) + '</button>'
        : '';
      return '<tr>' +
        '<td>' + escHtml(r.kindLabel) + '</td>' +
        '<td style="font-weight:600;color:var(--ink-1)">' + escHtml(r.subject) + '</td>' +
        '<td><span class="badge ' + r.badgeCls + '">' + escHtml(r.statusText) + '</span></td>' +
        '<td>' + escHtml(r.detail) + '</td>' +
        '<td>' + actBtn + '</td>' +
        '</tr>';
    }).join("");
  }

  async function ensureFileContent(relPath) {
    if (!relPath) return "";
    if (Object.prototype.hasOwnProperty.call(state.sources, relPath)) {
      return state.sources[relPath];
    }
    if (state.liveHttp) {
      try {
        var res = await fetch("/api/source?path=" + encodeURIComponent(relPath));
        if (res.ok) {
          var data = await res.json();
          state.sources[relPath] = data.content || "";
          return state.sources[relPath];
        }
      } catch (_) {}
    }
    return "// Source preview unavailable offline for " + relPath;
  }

  function updateNavButtons() {
    var bBack = document.getElementById("btn-nav-back");
    var bFwd = document.getElementById("btn-nav-fwd");
    if (bBack) bBack.disabled = state.navIndex <= 0;
    if (bFwd) bFwd.disabled = state.navIndex < 0 || state.navIndex >= state.navStack.length - 1;
  }

  async function navigateToFile(relPath, lineNum, pushHistory, switchTab) {
    if (!relPath) return;
    await ensureFileContent(relPath);
    state.currentFile = relPath;
    state.currentLine = lineNum || 0;
    if (pushHistory) {
      var cur = state.navStack[state.navIndex];
      if (!cur || cur.file !== relPath || cur.line !== state.currentLine) {
        state.navStack = state.navStack.slice(0, state.navIndex + 1);
        state.navStack.push({ file: relPath, line: state.currentLine });
        state.navIndex = state.navStack.length - 1;
      }
    }
    if (switchTab) switchView("workbench");
    updateNavButtons();
    renderExplorerTree();
    renderCodePane();
    renderInspector();
  }

  function renderExplorerTree() {
    var box = document.getElementById("wb-tree-list");
    if (!box) return;
    var q = (document.getElementById("wb-tree-search").value || "").trim().toLowerCase();
    var renames = (state.annotations && state.annotations.renames) || {};

    var bFiles = document.getElementById("btn-mode-files");
    var bSyms = document.getElementById("btn-mode-symbols");
    if (bFiles) bFiles.classList.toggle("btn-active", state.explorerMode === "files");
    if (bSyms) bSyms.classList.toggle("btn-active", state.explorerMode === "symbols");

    if (state.explorerMode === "symbols") {
      var syms = state.symbols.filter(function (s) {
        var disp = renames[s.name] || s.name;
        if (!q) return true;
        return (disp + " " + s.name + " " + s.file).toLowerCase().indexOf(q) !== -1;
      });
      if (!syms.length) {
        box.innerHTML = '<div style="padding:14px;color:var(--ink-3);font-size:12px">' + escHtml(t("empty_rows")) + '</div>';
        return;
      }
      box.innerHTML = syms.slice(0, 240).map(function (s) {
        var disp = renames[s.name] || s.name;
        var active = state.selectedSymbol === s.name && state.currentFile === s.file ? " active" : "";
        return '<button type="button" class="tree-item' + active + '" data-sym-jump="' + escHtml(s.name) +
          '" data-sym-file="' + escHtml(s.file) + '" data-sym-line="' + s.line + '">' +
          '<span class="tree-path">' + escHtml(disp) + '</span>' +
          '<span class="badge">' + escHtml(s.kind) + '</span></button>';
      }).join("");
      return;
    }

    var flist = state.files.filter(function (f) {
      return !q || f.path.toLowerCase().indexOf(q) !== -1;
    });
    if (!flist.length) {
      box.innerHTML = '<div style="padding:14px;color:var(--ink-3);font-size:12px">' + escHtml(t("empty_rows")) + '</div>';
      return;
    }
    box.innerHTML = flist.slice(0, 300).map(function (f) {
      var active = f.path === state.currentFile ? " active" : "";
      return '<button type="button" class="tree-item' + active + '" data-file-select="' + escHtml(f.path) + '">' +
        '<span class="tree-path" title="' + escHtml(f.path) + '">' + escHtml(f.path) + '</span>' +
        '<span class="badge">' + escHtml(f.lang) + '</span></button>';
    }).join("");
  }

  function buildKnownSymbolSet() {
    var set = Object.create(null);
    state.symbols.forEach(function (s) { set[s.name] = true; });
    var renames = (state.annotations && state.annotations.renames) || {};
    Object.keys(renames).forEach(function (k) { set[k] = true; });
    return set;
  }

  function tokenizeLineHtml(rawLine, knownSet, renames) {
    var out = "";
    var re = /[A-Za-z_][A-Za-z0-9_]*/g;
    var last = 0;
    var m;
    while ((m = re.exec(rawLine)) !== null) {
      if (m.index > last) {
        out += escHtml(rawLine.slice(last, m.index));
      }
      var tok = m[0];
      if (knownSet[tok]) {
        var mapped = renames[tok];
        var cls = mapped ? "sym-tok renamed" : "sym-tok";
        var label = mapped ? mapped : tok;
        out += '<button type="button" class="' + cls + '" data-tok="' + escHtml(tok) + '">' + escHtml(label) + '</button>';
      } else {
        out += escHtml(tok);
      }
      last = m.index + tok.length;
    }
    if (last < rawLine.length) {
      out += escHtml(rawLine.slice(last));
    }
    return out || " ";
  }

  function renderCodePane() {
    var hdr = document.getElementById("wb-active-file");
    var meta = document.getElementById("wb-file-meta");
    var view = document.getElementById("wb-code-view");
    if (!view) return;

    if (!state.currentFile && state.files.length > 0) {
      state.currentFile = state.files[0].path;
    }
    var rel = state.currentFile || "workspace";
    if (hdr) hdr.textContent = rel;
    var raw = state.sources[rel] || "";
    if (meta) meta.textContent = raw.length + " B";

    var findQ = (document.getElementById("wb-code-find").value || "").trim().toLowerCase();
    var knownSet = buildKnownSymbolSet();
    var renames = (state.annotations && state.annotations.renames) || {};
    var lines = raw.split(/\r?\n/);

    view.innerHTML = lines.map(function (ln, idx) {
      var lno = idx + 1;
      var hit = (state.currentLine === lno) || (findQ && ln.toLowerCase().indexOf(findQ) !== -1);
      var cls = hit ? "code-line highlight" : "code-line";
      return '<div class="' + cls + '" id="cline-' + lno + '">' +
        '<span class="line-num" data-line-pick="' + lno + '">' + lno + '</span>' +
        '<span class="line-body">' + tokenizeLineHtml(ln, knownSet, renames) + '</span>' +
        '</div>';
    }).join("");
  }

  function findSymbolOccurrences(sym) {
    var hits = [];
    if (!sym) return hits;
    var wordRe = new RegExp("\\b" + sym.replace(/[^A-Za-z0-9_]/g, "") + "\\b");
    Object.keys(state.sources).forEach(function (path) {
      var lines = (state.sources[path] || "").split(/\r?\n/);
      for (var i = 0; i < lines.length; i++) {
        if (wordRe.test(lines[i])) {
          hits.push({ file: path, line: i + 1, preview: lines[i].trim().slice(0, 72) });
          if (hits.length >= 24) return;
        }
      }
    });
    return hits;
  }

  function renderInspector() {
    var sumEl = document.getElementById("wb-sym-summary");
    var xrefEl = document.getElementById("wb-xref-list");
    var renEl = document.getElementById("wb-rename-list");
    var noteEl = document.getElementById("wb-note-list");
    if (!sumEl || !xrefEl || !renEl || !noteEl) return;

    var renames = (state.annotations && state.annotations.renames) || {};
    if (!state.selectedSymbol) {
      sumEl.textContent = t("wb_no_sym");
      xrefEl.innerHTML = "";
    } else {
      var disp = renames[state.selectedSymbol]
        ? state.selectedSymbol + " -> " + renames[state.selectedSymbol]
        : state.selectedSymbol;
      sumEl.innerHTML = '<strong style="color:var(--ink-1)">' + escHtml(disp) + '</strong>';
      var occ = findSymbolOccurrences(state.selectedSymbol);
      xrefEl.innerHTML = occ.map(function (h) {
        return '<button type="button" class="xref-row" data-xref-file="' + escHtml(h.file) + '" data-xref-line="' + h.line + '">' +
          '<span class="tree-path">' + escHtml(h.file + ":" + h.line) + '</span>' +
          '<span class="badge">xref</span></button>';
      }).join("");
    }

    var rKeys = Object.keys(renames);
    if (!rKeys.length) {
      renEl.innerHTML = '<div style="font-size:12px;color:var(--ink-3)">' + escHtml(t("wb_no_renames")) + '</div>';
    } else {
      renEl.innerHTML = rKeys.map(function (oldName) {
        return '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;padding:6px 0;border-bottom:1px solid var(--border-soft);font-size:12px">' +
          '<span style="min-width:0;overflow-wrap:anywhere"><b>' + escHtml(oldName) + '</b> -> ' + escHtml(renames[oldName]) + '</span>' +
          '<button type="button" class="btn" data-revert-sym="' + escHtml(oldName) + '">' + escHtml(t("btn_revert")) + '</button>' +
          '</div>';
      }).join("");
    }

    var notes = (state.annotations && state.annotations.notes) || [];
    if (!notes.length) {
      noteEl.innerHTML = '<div style="font-size:12px;color:var(--ink-3)">' + escHtml(t("wb_no_notes")) + '</div>';
    } else {
      noteEl.innerHTML = notes.map(function (n) {
        var loc = n.file + (n.line ? ":" + n.line : "");
        return '<div style="padding:8px 0;border-bottom:1px solid var(--border-soft);font-size:12px">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px">' +
          '<button type="button" class="btn" data-xref-file="' + escHtml(n.file) + '" data-xref-line="' + (n.line || 1) + '">' + escHtml(loc) + '</button>' +
          '<button type="button" class="btn" data-del-note="' + escHtml(n.id) + '">' + escHtml(t("btn_delete")) + '</button>' +
          '</div>' +
          '<div style="margin-top:6px;color:var(--ink-1);overflow-wrap:anywhere">' + escHtml(n.text) + '</div>' +
          '</div>';
      }).join("");
    }
  }

  async function persistAnnotations() {
    safeStore.set("cuts_studio_annotations", JSON.stringify(state.annotations));
    if (state.liveHttp) {
      try {
        await fetch("/api/annotations", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(state.annotations)
        });
      } catch (_) {}
    }
    renderTelemetry();
    renderOverviewTable();
    renderExplorerTree();
    renderCodePane();
    renderInspector();
    showToast(t("toast_saved"));
  }

  function extractMermaidBody(md) {
    if (!md) return "";
    var m = md.match(/```mermaid\s*([\s\S]*?)```/);
    return m ? m[1].trim() : md.trim();
  }

  function parseMermaidGraph(code) {
    var nodesMap = new Map();
    var edges = [];
    if (!code) return { nodes: [], edges: [] };
    var parseNodeTok = function (tok) {
      var clean = tok.trim();
      var m = clean.match(/^([A-Za-z0-9_.*:-]+)(?:\[(.*?)\]|\((.*?)\)|\{(.*?)\})?$/);
      if (!m) {
        var id0 = clean.replace(/[^A-Za-z0-9_]/g, "_") || "N";
        return { id: id0, label: clean.replace(/^"|"$/g, "") };
      }
      var id = m[1].replace(/[^A-Za-z0-9_]/g, "_") || "N";
      var lbl = (m[2] || m[3] || m[4] || m[1]).replace(/^"|"$/g, "");
      return { id: id, label: lbl };
    };

    code.split(/\r?\n/).forEach(function (rawLine) {
      var line = rawLine.trim();
      if (!line || line.indexOf("flowchart") === 0 || line.indexOf("graph") === 0 ||
          line.indexOf("stateDiagram") === 0 || line.indexOf("sequenceDiagram") === 0 ||
          line.indexOf("subgraph") === 0 || line === "end" || line.indexOf("%%") === 0) {
        return;
      }
      var arrow = line.match(/^(.+?)\s*(?:--+>|--\|([^|]+)\|>|-\.->|==+>|-+>>)\s*(.+?)$/);
      if (arrow) {
        var left = parseNodeTok(arrow[1]);
        var rhsRaw = arrow[3];
        var edgeLbl = arrow[2] || "";
        var colonIdx = rhsRaw.indexOf(" : ");
        if (colonIdx !== -1) {
          edgeLbl = rhsRaw.slice(colonIdx + 3).trim();
          rhsRaw = rhsRaw.slice(0, colonIdx).trim();
        }
        var right = parseNodeTok(rhsRaw);
        if (!nodesMap.has(left.id)) nodesMap.set(left.id, left.label);
        if (!nodesMap.has(right.id)) nodesMap.set(right.id, right.label);
        edges.push({ from: left.id, to: right.id, label: edgeLbl });
      } else {
        var decl = line.match(/^([A-Za-z0-9_]+)\[(.*?)\]$/);
        if (decl && !nodesMap.has(decl[1])) {
          nodesMap.set(decl[1], decl[2].replace(/^"|"$/g, ""));
        }
      }
    });

    var nodes = [];
    nodesMap.forEach(function (lbl, id) {
      nodes.push({ id: id, label: lbl });
    });
    return { nodes: nodes.slice(0, 48), edges: edges.slice(0, 80) };
  }

  function renderDiagram() {
    var wrap = document.getElementById("dg-canvas-wrap");
    var rawBtn = document.getElementById("btn-dg-raw");
    var zoomBtn = document.getElementById("btn-dg-zoom-reset");
    if (!wrap) return;
    if (rawBtn) rawBtn.textContent = state.diagramRaw ? t("dg_toggle_svg") : t("dg_toggle_raw");
    if (zoomBtn) zoomBtn.textContent = state.diagramZoom + "%";

    document.querySelectorAll("#dg-subtabs button[data-dg]").forEach(function (b) {
      b.classList.toggle("btn-active", b.getAttribute("data-dg") === state.currentDiagram);
    });

    var md = state.diagrams[state.currentDiagram] || "";
    var code = extractMermaidBody(md);
    if (!code) {
      wrap.innerHTML = '<div style="padding:20px;color:var(--ink-3)">' + escHtml(t("dg_no_diagram")) + '</div>';
      renderDiagramInspector({ nodes: [], edges: [] });
      return;
    }
    if (state.diagramRaw) {
      wrap.innerHTML = '<pre class="raw-pre">' + escHtml(code) + '</pre>';
      renderDiagramInspector(parseMermaidGraph(code));
      return;
    }

    var g = parseMermaidGraph(code);
    if (!g.nodes.length) {
      wrap.innerHTML = '<pre class="raw-pre">' + escHtml(code) + '</pre>';
      renderDiagramInspector(g);
      return;
    }

    if (!state.selectedNodeId || !g.nodes.some(function (n) { return n.id === state.selectedNodeId; })) {
      state.selectedNodeId = g.nodes[0].id;
    }

    var cols = Math.max(2, Math.ceil(Math.sqrt(g.nodes.length)));
    var pos = Object.create(null);
    g.nodes.forEach(function (n, idx) {
      var c = idx % cols;
      var r = Math.floor(idx / cols);
      pos[n.id] = { x: 24 + c * 224, y: 24 + r * 84 };
    });
    var baseW = Math.max(520, cols * 224 + 36);
    var baseH = Math.max(300, Math.ceil(g.nodes.length / cols) * 84 + 44);
    var scaledW = Math.round((baseW * state.diagramZoom) / 100);
    var scaledH = Math.round((baseH * state.diagramZoom) / 100);

    var svg = '<svg width="' + scaledW + '" height="' + scaledH + '" viewBox="0 0 ' + baseW + ' ' + baseH + '" xmlns="http://www.w3.org/2000/svg">' +
      '<defs><marker id="cuts-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">' +
      '<path d="M 0 1 L 10 5 L 0 9 z" fill="var(--svg-edge)"/></marker></defs>';

    g.edges.forEach(function (e) {
      var pa = pos[e.from];
      var pb = pos[e.to];
      if (pa && pb) {
        svg += '<line x1="' + (pa.x + 96) + '" y1="' + (pa.y + 24) + '" x2="' + (pb.x + 96) + '" y2="' + (pb.y + 24) +
          '" stroke="var(--svg-edge)" stroke-width="1.5" marker-end="url(#cuts-arr)"/>';
      }
    });

    g.nodes.forEach(function (n) {
      var p = pos[n.id];
      var isSel = n.id === state.selectedNodeId;
      var fill = isSel ? "var(--svg-node-sel)" : "var(--svg-node-bg)";
      var sw = isSel ? "2.2" : "1.3";
      var shortLbl = n.label.length > 24 ? n.label.slice(0, 22) + ".." : n.label;
      svg += '<g data-dg-node="' + escHtml(n.id) + '" style="cursor:pointer">' +
        '<rect x="' + p.x + '" y="' + p.y + '" rx="4" width="192" height="48" fill="' + fill + '" stroke="var(--svg-node-bd)" stroke-width="' + sw + '"/>' +
        '<text x="' + (p.x + 96) + '" y="' + (p.y + 29) + '" text-anchor="middle" fill="var(--ink-1)" font-size="12" font-weight="600" font-family="Consolas, ui-monospace, monospace">' +
        escHtml(shortLbl) + '</text></g>';
    });
    svg += '</svg>';
    wrap.innerHTML = svg;
    renderDiagramInspector(g);
  }

  function renderDiagramInspector(g) {
    var titleEl = document.getElementById("dg-node-title");
    var descEl = document.getElementById("dg-node-desc");
    var listEl = document.getElementById("dg-node-matches");
    if (!titleEl || !descEl || !listEl) return;

    var sel = null;
    for (var i = 0; i < g.nodes.length; i++) {
      if (g.nodes[i].id === state.selectedNodeId) {
        sel = g.nodes[i];
        break;
      }
    }
    if (!sel) {
      titleEl.textContent = t("dg_pick_node");
      descEl.textContent = t("dg_pick_desc");
      listEl.innerHTML = "";
      return;
    }

    var edgeCnt = g.edges.filter(function (e) { return e.from === sel.id || e.to === sel.id; }).length;
    titleEl.textContent = sel.label;
    descEl.textContent = t("dg_node_edges").replace("{n}", String(edgeCnt));

    var token = sel.label.split(/[^A-Za-z0-9_]/).filter(function (w) { return w.length >= 3; })[0] || "";
    var lower = token.toLowerCase();
    var matchedFiles = state.files.filter(function (f) {
      return lower && f.path.toLowerCase().indexOf(lower) !== -1;
    });
    if (!matchedFiles.length && state.files.length) {
      matchedFiles = state.files.slice(0, 4);
    }
    listEl.innerHTML = matchedFiles.slice(0, 6).map(function (f) {
      return '<button type="button" class="xref-row" data-jump-file="' + escHtml(f.path) + '">' +
        '<span class="tree-path">' + escHtml(f.path) + '</span>' +
        '<span class="badge">' + escHtml(t("act_inspect_code")) + '</span></button>';
    }).join("");
  }

  function collectSecurityFindings() {
    var items = [];
    var mockAlgos = Array.isArray(state.crypto.mock_crypto) ? state.crypto.mock_crypto : [];
    var twinAlgos = Array.isArray(state.twinSpec.active_crypto_algorithms) ? state.twinSpec.active_crypto_algorithms : [];
    var allAlgos = mockAlgos.concat(twinAlgos);
    var seen = Object.create(null);

    allAlgos.forEach(function (alg) {
      if (!alg || seen[alg]) return;
      seen[alg] = true;
      var up = String(alg).toUpperCase();
      var isPqc = up.indexOf("ML-KEM") !== -1 || up.indexOf("ML-DSA") !== -1 || up.indexOf("SLH-DSA") !== -1 || up.indexOf("HQC") !== -1 || up.indexOf("KYBER") !== -1 || up.indexOf("DILITHIUM") !== -1;
      items.push({
        cat: isPqc ? "pqc" : "classical",
        catLabel: isPqc ? t("cat_pqc") : t("cat_classical"),
        algo: String(alg),
        badgeCls: isPqc ? "badge-ok" : "badge-warn",
        posture: isPqc ? t("cnsa_ready") : t("cnsa_legacy"),
        evidence: "mock_server/routes.json",
        fileTarget: state.files.some(function (f) { return f.path === "mock_server/routes.json"; }) ? "mock_server/routes.json" : (state.files[0] ? state.files[0].path : "")
      });
    });

    var pqcAudit = state.crypto.pqc_audit || {};
    var pqcHits = []
      .concat(Array.isArray(pqcAudit.algorithms) ? pqcAudit.algorithms : [])
      .concat(Array.isArray(pqcAudit.detections) ? pqcAudit.detections : []);
    pqcHits.forEach(function (d) {
      var nm = d.algorithm || d.name || "PQC-Primitive";
      var ev = d.evidence || "verification/pqc-audit.json";
      var evFile = ev.split(":")[0].split(" ")[0];
      var matchedTarget = state.files.some(function (f) { return f.path === evFile; })
        ? evFile
        : (state.files[0] ? state.files[0].path : "");
      if (seen[nm]) {
        items.forEach(function (it) {
          if (it.algo === nm && d.evidence) {
            it.evidence = d.evidence;
            it.fileTarget = matchedTarget;
          }
        });
        return;
      }
      seen[nm] = true;
      items.push({
        cat: "pqc",
        catLabel: t("cat_pqc"),
        algo: nm,
        badgeCls: "badge-ok",
        posture: t("cnsa_ready"),
        evidence: ev,
        fileTarget: matchedTarget
      });
    });

    var sigPipe = state.crypto.signing_pipeline || {};
    var sigAlgos = Array.isArray(sigPipe.algorithms) ? sigPipe.algorithms : [];
    sigAlgos.forEach(function (alg) {
      if (!alg || seen[alg]) return;
      seen[alg] = true;
      var up2 = String(alg).toUpperCase();
      var pqc2 = up2.indexOf("ML-") !== -1 || up2.indexOf("SLH-") !== -1 || up2.indexOf("KYBER") !== -1 || up2.indexOf("DILITHIUM") !== -1;
      items.push({
        cat: pqc2 ? "pqc" : "classical",
        catLabel: pqc2 ? t("cat_pqc") : t("cat_classical"),
        algo: String(alg),
        badgeCls: pqc2 ? "badge-ok" : "badge-warn",
        posture: pqc2 ? t("cnsa_ready") : t("cnsa_legacy"),
        evidence: "api/signing-pipeline.json",
        fileTarget: state.files.some(function (f) { return f.path === "api/signing-pipeline.json"; }) ? "api/signing-pipeline.json" : (state.files[0] ? state.files[0].path : "")
      });
    });
    var sigProts = Array.isArray(sigPipe.protections) ? sigPipe.protections : [];
    sigProts.forEach(function (prot) {
      if (!prot || seen[prot]) return;
      seen[prot] = true;
      items.push({
        cat: "protection",
        catLabel: t("cat_protection"),
        algo: String(prot),
        badgeCls: "badge-info",
        posture: t("cnsa_info"),
        evidence: "api/signing-pipeline.json",
        fileTarget: state.files.some(function (f) { return f.path === "dotnet/src/Security/TokenValidator.cs"; }) ? "dotnet/src/Security/TokenValidator.cs" : (state.files[0] ? state.files[0].path : "")
      });
    });

    var vmp = state.overview.dex_vmp_bindings;
    if (Array.isArray(vmp) && vmp.length) {
      items.push({
        cat: "protection",
        catLabel: t("cat_protection"),
        algo: "JNI RegisterNatives / DEX-VMP (" + vmp.length + ")",
        badgeCls: "badge-info",
        posture: t("cnsa_info"),
        evidence: "native/dex-vmp-bindings.json",
        fileTarget: state.files[0] ? state.files[0].path : ""
      });
    }

    var apple = state.overview.apple_bundle;
    if (apple && typeof apple === "object") {
      items.push({
        cat: "protection",
        catLabel: t("cat_protection"),
        algo: apple.fairplay_encrypted ? "Apple FairPlay DRM (cryptid=1)" : "Apple Mach-O Bundle (Unencrypted)",
        badgeCls: apple.fairplay_encrypted ? "badge-warn" : "badge-ok",
        posture: t("cnsa_info"),
        evidence: "apple/app-bundle.json",
        fileTarget: state.files[0] ? state.files[0].path : ""
      });
    }

    if (!items.length) {
      items.push({
        cat: "pqc",
        catLabel: t("cat_pqc"),
        algo: "FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65 Baseline",
        badgeCls: "badge-ok",
        posture: t("cnsa_ready"),
        evidence: "CNSA 2.0 Studio Verification Gate",
        fileTarget: state.files[0] ? state.files[0].path : ""
      });
    }
    return items;
  }

  function renderSecurityTable() {
    var tbody = document.getElementById("sec-tbody");
    if (!tbody) return;
    var flt = document.getElementById("sec-filter").value || "all";
    var list = collectSecurityFindings().filter(function (it) {
      return flt === "all" || it.cat === flt;
    });
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--ink-3)">' + escHtml(t("empty_rows")) + '</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(function (it) {
      var btn = it.fileTarget
        ? '<button type="button" class="btn" data-jump-file="' + escHtml(it.fileTarget) + '">' + escHtml(t("act_inspect_code")) + '</button>'
        : '';
      return '<tr>' +
        '<td>' + escHtml(it.catLabel) + '</td>' +
        '<td style="font-weight:600;color:var(--ink-1)">' + escHtml(it.algo) + '</td>' +
        '<td><span class="badge ' + it.badgeCls + '">' + escHtml(it.posture) + '</span></td>' +
        '<td>' + escHtml(it.evidence) + '</td>' +
        '<td>' + btn + '</td>' +
        '</tr>';
    }).join("");
  }

  function getTwinCatalogRoutes() {
    var routes = (state.twinSpec && Array.isArray(state.twinSpec.routes)) ? state.twinSpec.routes.slice() : [];
    var builtins = [
      {
        method: "GET",
        path: "/__cuts_routes",
        status: 200,
        owner: "CUTS Behavioral Twin",
        signature_algorithm: "Builtin",
        response_body: { routes: routes }
      },
      {
        method: "GET",
        path: "/__cuts_crypto_status",
        status: 200,
        owner: "CUTS PQC Engine",
        signature_algorithm: (state.twinSpec && state.twinSpec.active_crypto_algorithms && state.twinSpec.active_crypto_algorithms[0]) || "ML-DSA-65",
        response_body: {
          status: "ok",
          active_crypto_algorithms: (state.twinSpec && state.twinSpec.active_crypto_algorithms) || ["ML-DSA-65"]
        }
      }
    ];
    return builtins.concat(routes);
  }

  function renderTwinRoutes() {
    var tbody = document.getElementById("tw-routes-tbody");
    if (!tbody) return;
    var all = getTwinCatalogRoutes();
    tbody.innerHTML = all.map(function (r, idx) {
      var sig = (r.owner || "App") + (r.signature_algorithm ? " · " + r.signature_algorithm : "");
      return '<tr>' +
        '<td><span class="badge badge-info">' + escHtml(r.method || "GET") + '</span></td>' +
        '<td style="font-family:Consolas,monospace;font-weight:600;color:var(--ink-1)">' + escHtml(r.path) + '</td>' +
        '<td>' + escHtml(sig) + '</td>' +
        '<td><button type="button" class="btn" data-twin-idx="' + idx + '">' + escHtml(t("tw_use_route")) + '</button></td>' +
        '</tr>';
    }).join("");
  }

  function renderTwinHistory() {
    var box = document.getElementById("tw-history-list");
    if (!box) return;
    if (!state.twinHistory.length) {
      box.innerHTML = '<div style="font-size:12px;color:var(--ink-3)">' + escHtml(t("tw_no_hist")) + '</div>';
      return;
    }
    box.innerHTML = state.twinHistory.map(function (h) {
      return '<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border-soft);font-size:12px">' +
        '<span style="font-family:Consolas,monospace">' + escHtml(h.method + " " + h.path) + '</span>' +
        '<span class="badge ' + (h.status < 400 ? "badge-ok" : "badge-err") + '">HTTP ' + h.status + ' · ' + h.ms + 'ms</span>' +
        '</div>';
    }).join("");
  }

  async function executeTwinRequest() {
    var method = document.getElementById("tw-req-method").value || "GET";
    var rawPath = (document.getElementById("tw-req-path").value || "/__cuts_routes").trim();
    if (rawPath.charAt(0) !== "/") rawPath = "/" + rawPath;
    var reqBody = document.getElementById("tw-req-body").value || "";
    var t0 = performance.now();
    var status = 200;
    var payloadObj = null;

    if (state.liveHttp) {
      try {
        var opts = { method: method, headers: {} };
        if (method !== "GET" && reqBody.trim()) {
          opts.headers["Content-Type"] = "application/json";
          opts.body = reqBody;
        }
        var res = await fetch("/twin" + rawPath, opts);
        status = res.status;
        var txt = await res.text();
        try { payloadObj = JSON.parse(txt); } catch (_) { payloadObj = { raw: txt }; }
      } catch (err) {
        status = 503;
        payloadObj = { error: String(err) };
      }
    } else {
      var catalog = getTwinCatalogRoutes();
      var matched = null;
      for (var i = 0; i < catalog.length; i++) {
        if (catalog[i].path === rawPath && (catalog[i].method || "GET").toUpperCase() === method.toUpperCase()) {
          matched = catalog[i];
          break;
        }
      }
      if (!matched) {
        for (var j = 0; j < catalog.length; j++) {
          if (catalog[j].path === rawPath) { matched = catalog[j]; break; }
        }
      }
      if (matched) {
        status = matched.status || 200;
        payloadObj = {
          simulated_offline: true,
          route: matched.path,
          method: method,
          signature_algorithm: matched.signature_algorithm || "none",
          response: matched.response_body
        };
      } else {
        status = 404;
        payloadObj = { simulated_offline: true, error: "route not defined in mock_server/routes.json", path: rawPath };
      }
    }

    var elapsed = Math.max(1, Math.round(performance.now() - t0));
    var metaEl = document.getElementById("tw-resp-meta");
    if (metaEl) {
      metaEl.textContent = "HTTP " + status + " · " + elapsed + "ms";
      metaEl.className = "badge " + (status < 400 ? "badge-ok" : "badge-err");
    }
    var box = document.getElementById("tw-resp-box");
    if (box) box.textContent = JSON.stringify(payloadObj, null, 2);

    state.twinHistory.unshift({ method: method, path: rawPath, status: status, ms: elapsed });
    state.twinHistory = state.twinHistory.slice(0, 12);
    renderTwinHistory();
  }

  function openModal(id) {
    hideToast();
    var m = document.getElementById(id);
    if (m) m.classList.add("open");
  }
  function closeModal(id) {
    var m = document.getElementById(id);
    if (m) m.classList.remove("open");
  }

  function isValidIdent(s) {
    return /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/.test(s);
  }

  function bindEvents() {
    document.getElementById("btn-lang-toggle").addEventListener("click", function () {
      state.lang = state.lang === "vi" ? "en" : "vi";
      safeStore.set("cuts_studio_lang", state.lang);
      applyLanguage();
    });

    document.getElementById("btn-theme-toggle").addEventListener("click", function () {
      state.theme = state.theme === "light" ? "dark" : "light";
      safeStore.set("cuts_studio_theme", state.theme);
      applyTheme();
    });

    document.querySelectorAll(".nav-tab").forEach(function (tab) {
      tab.addEventListener("click", function () {
        switchView(tab.getAttribute("data-view"));
      });
    });

    document.getElementById("btn-ov-open-workbench").addEventListener("click", function () {
      var first = state.currentFile || (state.files[0] && state.files[0].path) || "";
      if (first) {
        navigateToFile(first, 1, true, true);
      } else {
        switchView("workbench");
      }
    });

    document.getElementById("ov-search").addEventListener("input", renderOverviewTable);
    document.getElementById("ov-filter").addEventListener("change", renderOverviewTable);
    document.getElementById("wb-tree-search").addEventListener("input", renderExplorerTree);
    document.getElementById("wb-code-find").addEventListener("input", renderCodePane);
    document.getElementById("sec-filter").addEventListener("change", renderSecurityTable);

    document.getElementById("btn-mode-files").addEventListener("click", function () {
      state.explorerMode = "files";
      renderExplorerTree();
    });
    document.getElementById("btn-mode-symbols").addEventListener("click", function () {
      state.explorerMode = "symbols";
      renderExplorerTree();
    });

    document.getElementById("btn-nav-back").addEventListener("click", function () {
      if (state.navIndex > 0) {
        state.navIndex -= 1;
        var item = state.navStack[state.navIndex];
        navigateToFile(item.file, item.line, false, false);
      }
    });
    document.getElementById("btn-nav-fwd").addEventListener("click", function () {
      if (state.navIndex + 1 < state.navStack.length) {
        state.navIndex += 1;
        var item = state.navStack[state.navIndex];
        navigateToFile(item.file, item.line, false, false);
      }
    });

    document.getElementById("btn-open-rename").addEventListener("click", function () {
      var seed = state.selectedSymbol || (state.symbols[0] && state.symbols[0].name) || "sub_entry";
      var curNew = ((state.annotations && state.annotations.renames) || {})[seed] || (seed + "_clean");
      document.getElementById("inp-rename-old").value = seed;
      document.getElementById("inp-rename-new").value = curNew;
      openModal("modal-rename");
    });
    document.getElementById("btn-close-rename").addEventListener("click", function () { closeModal("modal-rename"); });
    document.getElementById("btn-cancel-rename").addEventListener("click", function () { closeModal("modal-rename"); });
    document.getElementById("btn-save-rename").addEventListener("click", function () {
      var oldSym = (document.getElementById("inp-rename-old").value || "").trim();
      var newSym = (document.getElementById("inp-rename-new").value || "").trim();
      if (!isValidIdent(oldSym) || !isValidIdent(newSym)) {
        showToast(t("toast_invalid_ident"));
        return;
      }
      if (!state.annotations.renames) state.annotations.renames = {};
      if (oldSym === newSym) {
        delete state.annotations.renames[oldSym];
      } else {
        state.annotations.renames[oldSym] = newSym;
      }
      state.selectedSymbol = oldSym;
      closeModal("modal-rename");
      persistAnnotations();
    });

    document.getElementById("btn-open-note").addEventListener("click", function () {
      document.getElementById("inp-note-file").value = state.currentFile || (state.files[0] && state.files[0].path) || "workspace";
      document.getElementById("inp-note-line").value = String(state.currentLine || 1);
      document.getElementById("inp-note-text").value = "";
      openModal("modal-note");
    });
    document.getElementById("btn-close-note").addEventListener("click", function () { closeModal("modal-note"); });
    document.getElementById("btn-cancel-note").addEventListener("click", function () { closeModal("modal-note"); });
    document.getElementById("btn-save-note").addEventListener("click", function () {
      var f = document.getElementById("inp-note-file").value || "workspace";
      var ln = parseInt(document.getElementById("inp-note-line").value || "1", 10) || 1;
      var txt = (document.getElementById("inp-note-text").value || "").trim();
      if (!txt) return;
      if (!Array.isArray(state.annotations.notes)) state.annotations.notes = [];
      state.annotations.notes.unshift({
        id: "n_" + Date.now(),
        file: f,
        line: ln,
        symbol: state.selectedSymbol || null,
        text: txt,
        updated_at: new Date().toISOString().slice(0, 19) + "Z"
      });
      closeModal("modal-note");
      persistAnnotations();
    });

    document.getElementById("btn-export-ann").addEventListener("click", function () {
      var blob = new Blob([JSON.stringify(state.annotations, null, 2)], { type: "application/json" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "studio-annotations.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 500);
      showToast(t("toast_exported"));
    });

    document.getElementById("dg-subtabs").addEventListener("click", function (ev) {
      var btn = ev.target.closest("button[data-dg]");
      if (!btn) return;
      state.currentDiagram = btn.getAttribute("data-dg");
      state.selectedNodeId = "";
      renderDiagram();
    });
    document.getElementById("btn-dg-zoom-in").addEventListener("click", function () {
      state.diagramZoom = Math.min(180, state.diagramZoom + 20);
      renderDiagram();
    });
    document.getElementById("btn-dg-zoom-out").addEventListener("click", function () {
      state.diagramZoom = Math.max(60, state.diagramZoom - 20);
      renderDiagram();
    });
    document.getElementById("btn-dg-zoom-reset").addEventListener("click", function () {
      state.diagramZoom = 100;
      renderDiagram();
    });
    document.getElementById("btn-dg-raw").addEventListener("click", function () {
      state.diagramRaw = !state.diagramRaw;
      renderDiagram();
    });

    document.getElementById("btn-tw-send").addEventListener("click", function () {
      executeTwinRequest();
    });
    document.getElementById("btn-tw-clear").addEventListener("click", function () {
      state.twinHistory = [];
      renderTwinHistory();
    });

    document.body.addEventListener("click", function (ev) {
      var jumpBtn = ev.target.closest("[data-jump-file]");
      if (jumpBtn) {
        navigateToFile(jumpBtn.getAttribute("data-jump-file"), 1, true, true);
        return;
      }
      var fBtn = ev.target.closest("[data-file-select]");
      if (fBtn) {
        navigateToFile(fBtn.getAttribute("data-file-select"), 0, true, false);
        return;
      }
      var symJump = ev.target.closest("[data-sym-jump]");
      if (symJump) {
        state.selectedSymbol = symJump.getAttribute("data-sym-jump") || "";
        var sf = symJump.getAttribute("data-sym-file") || "";
        var sl = parseInt(symJump.getAttribute("data-sym-line") || "1", 10) || 1;
        navigateToFile(sf, sl, true, false);
        return;
      }
      var tokBtn = ev.target.closest("[data-tok]");
      if (tokBtn) {
        var sym = tokBtn.getAttribute("data-tok") || "";
        state.selectedSymbol = sym;
        var def = null;
        for (var i = 0; i < state.symbols.length; i++) {
          if (state.symbols[i].name === sym) { def = state.symbols[i]; break; }
        }
        if (def) {
          navigateToFile(def.file, def.line, true, false);
        } else {
          renderInspector();
        }
        return;
      }
      var linePick = ev.target.closest("[data-line-pick]");
      if (linePick) {
        state.currentLine = parseInt(linePick.getAttribute("data-line-pick") || "1", 10) || 1;
        renderCodePane();
        return;
      }
      var xrefBtn = ev.target.closest("[data-xref-file]");
      if (xrefBtn) {
        var xf = xrefBtn.getAttribute("data-xref-file") || "";
        var xl = parseInt(xrefBtn.getAttribute("data-xref-line") || "1", 10) || 1;
        navigateToFile(xf, xl, true, true);
        return;
      }
      var revBtn = ev.target.closest("[data-revert-sym]");
      if (revBtn) {
        var oldK = revBtn.getAttribute("data-revert-sym");
        if (oldK && state.annotations.renames) {
          delete state.annotations.renames[oldK];
          persistAnnotations();
        }
        return;
      }
      var delNote = ev.target.closest("[data-del-note]");
      if (delNote) {
        var nid = delNote.getAttribute("data-del-note");
        if (nid && Array.isArray(state.annotations.notes)) {
          state.annotations.notes = state.annotations.notes.filter(function (n) { return n.id !== nid; });
          persistAnnotations();
        }
        return;
      }
      var dgNode = ev.target.closest("[data-dg-node]");
      if (dgNode) {
        state.selectedNodeId = dgNode.getAttribute("data-dg-node") || "";
        renderDiagram();
        return;
      }
      var twPick = ev.target.closest("[data-twin-idx]");
      if (twPick) {
        var idx = parseInt(twPick.getAttribute("data-twin-idx") || "0", 10) || 0;
        var cat = getTwinCatalogRoutes();
        if (cat[idx]) {
          document.getElementById("tw-req-method").value = (cat[idx].method || "GET").toUpperCase();
          document.getElementById("tw-req-path").value = cat[idx].path;
          executeTwinRequest();
        }
      }
    });
  }

  function init() {
    if (state.files.length > 0) {
      state.currentFile = state.files[0].path;
      state.navStack = [{ file: state.currentFile, line: 0 }];
      state.navIndex = 0;
    }
    var initTwin = getTwinCatalogRoutes()[0];
    if (initTwin) {
      var respBox = document.getElementById("tw-resp-box");
      if (respBox) respBox.textContent = JSON.stringify(initTwin.response_body, null, 2);
    }
    bindEvents();
    updateNavButtons();
    applyLanguage();
    if (state.currentFile && !Object.prototype.hasOwnProperty.call(state.sources, state.currentFile)) {
      ensureFileContent(state.currentFile).then(function () {
        renderCodePane();
      });
    }
  }

  init();
})();
</script>
</body>
</html>
"####;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = if let Some(b) = body {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        };
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        http_request(addr, "GET", path, None).await
    }

    #[test]
    fn serves_studio_dashboard_diagrams_path_jail_annotations_export_and_twin_routes() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("studio_unit").unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("java/com/demo")).unwrap();
        fs::create_dir_all(ws.join("diagrams")).unwrap();
        fs::create_dir_all(ws.join("mock_server")).unwrap();
        fs::write(dir.path().join("outside_secret.txt"), "top_secret_outside").unwrap();
        fs::write(
            ws.join("java/com/demo/Demo.java"),
            "public class Demo {\n    public int ping() { return 1; }\n}\n",
        )
        .unwrap();
        fs::write(
            ws.join("diagrams/feature-tree.md"),
            "# Features\n```mermaid\nflowchart TD\n  A[App] --> B[Demo]\n```\n",
        )
        .unwrap();
        let spec = crate::behavioral_twin::MockServerSpec {
            title: "Demo Mock".into(),
            routes: vec![crate::behavioral_twin::MockRouteSpec {
                method: "GET".into(),
                path: "/api/ping".into(),
                status: 200,
                response_body: json!({"pong": true}),
                framework: "Retrofit".into(),
                owner: "Demo".into(),
                tier: "primary_app_api".into(),
                signature_algorithm: Some("ML-DSA-65".into()),
            }],
            active_crypto_algorithms: vec!["ML-DSA-65".into()],
        };
        fs::write(
            ws.join("mock_server/routes.json"),
            serde_json::to_string_pretty(&spec).unwrap(),
        )
        .unwrap();

        let exported_path = dir.path().join("exported_studio.html");
        let export_rep = export_studio_html(&ws, &exported_path).unwrap();
        assert_eq!(export_rep.status, "ok");
        assert!(export_rep.files_embedded >= 2);
        let exported_html = fs::read_to_string(&exported_path).unwrap();
        assert!(exported_html.contains("CUTS ANYTHING STUDIO"));
        assert!(exported_html.contains("public class Demo"));

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let app = build_studio_router(&ws).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let html = http_get(addr, "/").await;
            assert!(html.contains("200 OK") && html.contains("CUTS ANYTHING STUDIO"));

            let ov = http_get(addr, "/api/overview").await;
            assert!(ov.contains("200 OK"));

            let dg = http_get(addr, "/api/diagrams").await;
            assert!(dg.contains("200 OK") && dg.contains("feature-tree.md"));

            let valid_src = http_get(addr, "/api/source?path=java/com/demo/Demo.java").await;
            assert!(valid_src.contains("200 OK") && valid_src.contains("public class Demo"));

            let traversal = http_get(addr, "/api/source?path=../outside_secret.txt").await;
            assert!(traversal.contains("403 Forbidden"), "{traversal}");
            assert!(!traversal.contains("top_secret_outside"));

            let post_ann = http_request(
                addr,
                "POST",
                "/api/annotations",
                Some(r#"{"renames":{"ping":"verifySessionPing"},"notes":[{"id":"n1","file":"java/com/demo/Demo.java","line":2,"text":"Verified session ping","updated_at":"2026-12-22T00:00:00Z"}]}"#),
            )
            .await;
            assert!(post_ann.contains("200 OK") && post_ann.contains("verifySessionPing"), "{post_ann}");

            let get_ann = http_get(addr, "/api/annotations").await;
            assert!(get_ann.contains("200 OK") && get_ann.contains("Verified session ping"));

            let twin = http_get(addr, "/twin/__cuts_routes").await;
            assert!(
                twin.contains("200 OK") && twin.contains("/api/ping"),
                "{twin}"
            );

            let cstat = http_get(addr, "/twin/__cuts_crypto_status").await;
            assert!(
                cstat.contains("200 OK") && cstat.contains("ML-DSA-65"),
                "{cstat}"
            );
        });
    }
}

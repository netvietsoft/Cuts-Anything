//! Embedded Interactive Web UI Inspector (`cuts studio`) built on `axum` + `tokio`.
//!
//! Serves a zero-CDN, dark-mode interactive SPA inspecting:
//! - Workspace manifest & 7-language decompiled source tree (with strict canonical path-jail)
//! - 4 GFM Mermaid architecture/flow diagrams with built-in offline vanilla-JS SVG renderer
//! - Clickable `[CUTS-NOTIFY]` diagnostics, PQC CNSA 2.0 Quantum Readiness matrix, and SDK/build status
//! - Nested `/twin/*` live Behavioral Twin HTTP mock endpoints

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_LISTED_FILES: usize = 4096;
const MAX_SOURCE_READ_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
struct StudioState {
    workspace_dir: PathBuf,
    canonical_root: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct SourceQuery {
    pub path: String,
}

#[derive(Debug, Serialize)]
struct WorkspaceFileEntry {
    path: String,
    size: u64,
    lang: String,
}

const STUDIO_HTML: &str = r####"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CUTS Anything Studio — Architecture &amp; Source Inspector</title>
<style>
  :root {
    --bg: #0b0f17; --panel: #131a26; --panel-2: #182132; --border: #25324a;
    --text: #e6edf7; --muted: #8ea0bd; --accent: #38bdf8; --ok: #22c55e;
    --warn: #f59e0b; --err: #ef4444; --pqc: #a78bfa;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  header { display: flex; justify-content: space-between; align-items: center; padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--panel); }
  header h1 { margin: 0; font-size: 16px; letter-spacing: .04em; }
  .badges { display: flex; gap: 8px; flex-wrap: wrap; }
  .badge { font-size: 12px; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border); background: var(--panel-2); }
  .badge.ok { border-color: var(--ok); color: var(--ok); }
  .badge.pqc { border-color: var(--pqc); color: var(--pqc); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; padding: 16px 20px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .card .lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }
  .card .val { font-size: 22px; font-weight: 700; margin-top: 4px; color: var(--accent); }
  .tabs { display: flex; gap: 8px; padding: 0 20px; border-bottom: 1px solid var(--border); }
  .tab { padding: 10px 14px; cursor: pointer; font-size: 13px; color: var(--muted); border-bottom: 2px solid transparent; }
  .tab.active { color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }
  .main { display: grid; grid-template-columns: 1.2fr 1fr; gap: 16px; padding: 16px 20px; min-height: 560px; }
  @media (max-width: 980px) { .main { grid-template-columns: 1fr; } }
  .box { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; display: flex; flex-direction: column; overflow: hidden; }
  .box-head { padding: 10px 14px; border-bottom: 1px solid var(--border); font-size: 13px; font-weight: 600; display: flex; justify-content: space-between; align-items: center; background: var(--panel-2); }
  .box-body { padding: 12px; overflow: auto; flex: 1; max-height: 620px; }
  .split { display: grid; grid-template-columns: 240px 1fr; height: 540px; }
  .file-list { border-right: 1px solid var(--border); overflow: auto; font-size: 12px; }
  .file-item { padding: 6px 10px; cursor: pointer; border-bottom: 1px solid #1b2436; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .file-item:hover, .file-item.active { background: #1e293b; color: var(--accent); }
  pre { margin: 0; font-family: ui-monospace, Consolas, monospace; font-size: 12px; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
  svg { width: 100%; min-height: 360px; background: #090d14; border-radius: 8px; }
  .notif-row { padding: 8px 10px; margin-bottom: 6px; border-radius: 6px; border-left: 3px solid var(--warn); background: #161f30; font-size: 12px; }
  .notif-row.err, .notif-row.critical { border-left-color: var(--err); }
</style>
</head>
<body>
<header>
  <h1>CUTS ANYTHING STUDIO</h1>
  <div class="badges" id="header-badges">
    <span class="badge ok">Pure-Rust SAR Inspector</span>
    <span class="badge pqc" id="pqc-badge">PQC: scanning...</span>
    <span class="badge" id="twin-badge"><a href="/twin/__cuts_routes" style="color:inherit;text-decoration:none">/twin Mock API</a></span>
  </div>
</header>
<section class="grid" id="kpi-grid"></section>
<nav class="tabs" id="diagram-tabs">
  <div class="tab active" data-tab="feature-tree.md">Feature Tree</div>
  <div class="tab" data-tab="lineage-tree.md">Lineage Tree</div>
  <div class="tab" data-tab="system-activity.md">System Activity</div>
  <div class="tab" data-tab="process-flows.md">Process Flows</div>
  <div class="tab" data-tab="diagnostics">[CUTS-NOTIFY] Diagnostics</div>
</nav>
<section class="main">
  <div class="box">
    <div class="box-head"><span id="left-title">Diagram / Diagnostics</span><button onclick="toggleRawDiagram()" style="background:#233149;color:#e6edf7;border:1px solid #354768;border-radius:6px;padding:3px 8px;cursor:pointer;font-size:11px">Toggle Mermaid Source</button></div>
    <div class="box-body" id="left-pane"></div>
  </div>
  <div class="box">
    <div class="box-head"><span>Decompiled Workspace Explorer</span><span id="active-file" style="color:var(--muted);font-weight:400"></span></div>
    <div class="split">
      <div class="file-list" id="file-tree"></div>
      <div class="box-body"><pre id="source-view">Select a file to inspect...</pre></div>
    </div>
  </div>
</section>
<script>
let overviewData = {}, diagramsData = {}, currentTab = "feature-tree.md", showRaw = false;

function extractMermaidCode(md) {
  const m = md.match(/```mermaid\s*([\s\S]*?)```/);
  return m ? m[1] : md;
}

function renderMermaidToSvg(code) {
  const edges = [];
  const labels = new Map();
  for (const rawLine of code.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("flowchart") || line.startsWith("graph") || line.startsWith("stateDiagram") || line.startsWith("%%")) continue;
    const arrow = line.match(/^([A-Za-z0-9_\[\]()"'.:\-\/*]+)\s*(?:--+>|--\|([^|]+)\|>|-\.->)\s*([A-Za-z0-9_\[\]()"'.:\-\/*]+)(?:\s*:\s*(.+))?$/);
    if (arrow) {
      const parseNode = (tok) => {
        const m = tok.match(/^([A-Za-z0-9_.*]+)(?:\[(.*?)\]|\((.*?)\)|\{(.*?)\})?$/);
        if (!m) return { id: tok.replace(/[^A-Za-z0-9_]/g, "_"), lbl: tok };
        const id = m[1].replace(/[^A-Za-z0-9_]/g, "_") || "N";
        const lbl = (m[2] || m[3] || m[4] || m[1]).replace(/^"|"$/g, "");
        return { id, lbl };
      };
      const a = parseNode(arrow[1]), b = parseNode(arrow[3]);
      if (!labels.has(a.id)) labels.set(a.id, a.lbl);
      if (!labels.has(b.id)) labels.set(b.id, b.lbl);
      edges.push([a.id, b.id, arrow[2] || arrow[4] || ""]);
    } else {
      const decl = line.match(/^([A-Za-z0-9_]+)\[(.*?)\]$/);
      if (decl && !labels.has(decl[1])) labels.set(decl[1], decl[2].replace(/^"|"$/g, ""));
    }
  }
  const nodes = Array.from(labels.entries()).slice(0, 48);
  if (nodes.length === 0) return "<pre>" + code.replace(/</g, "&lt;") + "</pre>";
  const cols = Math.max(2, Math.ceil(Math.sqrt(nodes.length)));
  const pos = new Map();
  nodes.forEach(([id], idx) => {
    const c = idx % cols, r = Math.floor(idx / cols);
    pos.set(id, { x: 24 + c * 210, y: 24 + r * 78 });
  });
  const w = Math.max(660, cols * 210 + 40);
  const h = Math.max(360, Math.ceil(nodes.length / cols) * 78 + 50);
  let svg = `<svg viewBox="0 0 ${w} ${h}" xmlns="http://www.w3.org/2000/svg"><defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/></marker></defs>`;
  for (const [a, b] of edges.slice(0, 80)) {
    const pa = pos.get(a), pb = pos.get(b);
    if (pa && pb) {
      svg += `<line x1="${pa.x+90}" y1="${pa.y+22}" x2="${pb.x+90}" y2="${pb.y+22}" stroke="#475569" stroke-width="1.4" marker-end="url(#arr)"/>`;
    }
  }
  for (const [id, lbl] of nodes) {
    const p = pos.get(id);
    const short = lbl.length > 26 ? lbl.slice(0, 24) + ".." : lbl;
    svg += `<rect x="${p.x}" y="${p.y}" rx="6" width="180" height="44" fill="#182132" stroke="#38bdf8" stroke-width="1.2"/>`;
    svg += `<text x="${p.x+90}" y="${p.y+26}" text-anchor="middle" fill="#e6edf7" font-size="11" font-family="ui-monospace,monospace">${short.replace(/&/g,"&amp;").replace(/</g,"&lt;")}</text>`;
  }
  svg += "</svg>";
  return svg;
}

function renderLeftPane() {
  const pane = document.getElementById("left-pane");
  if (currentTab === "diagnostics") {
    const notifs = (overviewData.diagnostics && overviewData.diagnostics.notifications) || [];
    if (!notifs.length) {
      pane.innerHTML = "<div class='notif-row'>No diagnostic warnings recorded.</div>";
      return;
    }
    pane.innerHTML = notifs.map(n => `<div class="notif-row ${n.severity || ""}"><b>[${n.code}]</b> ${n.subject || ""}<br/><span>${n.message || ""}</span></div>`).join("");
    return;
  }
  const md = diagramsData[currentTab] || "No diagram available.";
  const code = extractMermaidCode(md);
  pane.innerHTML = showRaw ? `<pre>${code.replace(/</g, "&lt;")}</pre>` : renderMermaidToSvg(code);
}

function toggleRawDiagram() { showRaw = !showRaw; renderLeftPane(); }

async function loadSource(relPath, el) {
  document.querySelectorAll(".file-item").forEach(n => n.classList.remove("active"));
  if (el) el.classList.add("active");
  document.getElementById("active-file").textContent = relPath;
  const res = await fetch("/api/source?path=" + encodeURIComponent(relPath));
  if (!res.ok) {
    document.getElementById("source-view").textContent = "Error loading file: HTTP " + res.status;
    return;
  }
  const data = await res.json();
  document.getElementById("source-view").textContent = data.content || "";
}

async function boot() {
  const [ovR, dgR, flR, crR] = await Promise.all([
    fetch("/api/overview"), fetch("/api/diagrams"), fetch("/api/files"), fetch("/api/crypto")
  ]);
  overviewData = ovR.ok ? await ovR.json() : {};
  diagramsData = dgR.ok ? await dgR.json() : {};
  const files = flR.ok ? await flR.json() : [];
  const crypto = crR.ok ? await crR.json() : {};

  const mf = overviewData.manifest || {};
  const dg = overviewData.diagnostics || {};
  const vb = overviewData.build_verification || {};
  const kpis = [
    ["Native Binaries", (mf.binaries || []).length],
    ["Generated Files", (mf.generated_files || []).length || files.length],
    ["JNI / VMP Bridges", (mf.jni_bridges || []).length],
    ["File Alerts", dg.file_issues_count || 0],
    ["Build Gate", vb.toolchain_status || "pending"],
    ["Stubs Synthesized", vb.stubs_emitted || 0]
  ];
  document.getElementById("kpi-grid").innerHTML = kpis.map(([k,v]) => `<div class="card"><div class="lbl">${k}</div><div class="val">${v}</div></div>`).join("");
  if (crypto && crypto.quantum_readiness && crypto.quantum_readiness.cnsa2_status) {
    document.getElementById("pqc-badge").textContent = "PQC: " + crypto.quantum_readiness.cnsa2_status;
  } else {
    document.getElementById("pqc-badge").textContent = "PQC: Ready";
  }

  const tree = document.getElementById("file-tree");
  tree.innerHTML = "";
  for (const f of files.slice(0, 400)) {
    const div = document.createElement("div");
    div.className = "file-item";
    div.textContent = f.path;
    div.onclick = () => loadSource(f.path, div);
    tree.appendChild(div);
  }
  document.querySelectorAll(".tab").forEach(t => {
    t.onclick = () => {
      document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
      t.classList.add("active");
      currentTab = t.dataset.tab;
      renderLeftPane();
    };
  });
  renderLeftPane();
  if (files.length > 0) loadSource(files[0].path, tree.firstChild);
}
boot();
</script>
</body>
</html>
"####;

fn read_json_optional(path: PathBuf) -> Option<Value> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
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
            Component::Normal(_) => {}
            Component::CurDir => {}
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

async fn index_handler() -> Html<&'static str> {
    Html(STUDIO_HTML)
}

async fn overview_handler(State(state): State<Arc<StudioState>>) -> Json<Value> {
    let ws = &state.workspace_dir;
    Json(json!({
        "status": "ok",
        "workspace_dir": ws.display().to_string(),
        "manifest": read_json_optional(ws.join(crate::reconstruct::MANIFEST_FILE)),
        "diagnostics": read_json_optional(ws.join("diagnostics/reconstruction-diagnostics.json")),
        "oss_report": read_json_optional(ws.join("oss/third-party-report.json")),
        "apple_bundle": read_json_optional(ws.join("apple/app-bundle.json")),
        "build_verification": read_json_optional(ws.join("verification/build-verification.json")),
        "dex_vmp_bindings": read_json_optional(ws.join("native/dex-vmp-bindings.json")),
    }))
}

async fn diagrams_handler(State(state): State<Arc<StudioState>>) -> Json<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for name in [
        "feature-tree.md",
        "lineage-tree.md",
        "system-activity.md",
        "process-flows.md",
    ] {
        if let Ok(txt) = fs::read_to_string(state.workspace_dir.join("diagrams").join(name)) {
            map.insert(name.to_owned(), txt);
        }
    }
    Json(map)
}

async fn files_handler(State(state): State<Arc<StudioState>>) -> Json<Vec<WorkspaceFileEntry>> {
    let mut entries = Vec::new();
    let mut stack = vec![state.workspace_dir.clone()];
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
            let Ok(rel) = p.strip_prefix(&state.workspace_dir) else {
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
    Json(entries)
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
    let ws = &state.workspace_dir;
    let signing = read_json_optional(ws.join("api/signing-pipeline.json"));
    let routes = read_json_optional(ws.join("mock_server/routes.json"));
    let pqc = read_json_optional(ws.join("pqc-audit.json"))
        .or_else(|| read_json_optional(ws.join("verification/pqc-audit.json")));
    Json(json!({
        "status": "ok",
        "signing_pipeline": signing,
        "mock_crypto": routes.as_ref().and_then(|r| r.get("active_crypto_algorithms")).cloned(),
        "pqc_audit": pqc,
    }))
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
        .route("/api/overview", get(overview_handler))
        .route("/api/diagrams", get(diagrams_handler))
        .route("/api/files", get(files_handler))
        .route("/api/source", get(source_handler))
        .route("/api/crypto", get(crypto_handler))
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
        "CUTS Studio Inspector serving {} on http://{addr}",
        workspace_dir.display()
    );
    axum::serve(listener, router).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn serves_studio_dashboard_diagrams_path_jail_and_twin_routes() {
        let dir = crate::oss_resolver::create_scoped_temp_dir("studio_unit").unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("java/com/demo")).unwrap();
        fs::create_dir_all(ws.join("diagrams")).unwrap();
        fs::create_dir_all(ws.join("mock_server")).unwrap();
        fs::write(dir.path().join("outside_secret.txt"), "top_secret_outside").unwrap();
        fs::write(
            ws.join("java/com/demo/Demo.java"),
            "public class Demo { public int ping() { return 1; } }\n",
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

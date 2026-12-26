//! Tier 7 — Live Behavioral Twin:
//! - Synthesizes `mock_server/routes.json` & standalone Python `server.py` from OpenAPI/Proto schemas
//! - Runs live in-process `axum` HTTP server (`cuts mock-serve`)
//! - Extracts Golden I/O equivalence vectors via `crate::emulate::run` + generates C99 verification harness

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::emulate;
use crate::image::Image;
use crate::protocol_schema::ProtocolSchemaReport;
use anyhow::{Context, Result};
use axum::http::StatusCode;
use axum::routing::any;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockRouteSpec {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub response_body: Value,
    pub framework: String,
    pub owner: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockServerSpec {
    pub title: String,
    pub routes: Vec<MockRouteSpec>,
    #[serde(default)]
    pub active_crypto_algorithms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenVector {
    pub binary: String,
    pub function_name: String,
    pub va: String,
    pub args: Vec<u64>,
    pub expected_return: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralTwinReport {
    pub status: String,
    pub mock_routes_count: usize,
    pub equivalence_vectors_count: usize,
    pub routes: Vec<MockRouteSpec>,
    pub equivalence_vectors: Vec<GoldenVector>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

fn axum_compatible_path(raw: &str) -> String {
    let normalized = if raw.starts_with('/') {
        raw.to_owned()
    } else {
        format!("/{raw}")
    };
    let clean: String = normalized
        .split('?')
        .next()
        .unwrap_or(&normalized)
        .to_owned();
    // Convert Express/Retrofit `:id` segments into Axum 0.8 `{id}` syntax cleanly
    let mut parts = Vec::new();
    for seg in clean.split('/') {
        if let Some(p) = seg.strip_prefix(':') {
            let id_clean: String = p
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if id_clean.is_empty() {
                parts.push("param".into());
            } else {
                parts.push(format!("{{{id_clean}}}"));
            }
        } else if seg.is_empty() {
            parts.push(String::new());
        } else {
            parts.push(seg.to_owned());
        }
    }
    let joined = parts.join("/");
    if joined.is_empty() || joined == "/" {
        "/health".into()
    } else {
        joined
    }
}

fn default_mock_payload_for_path(path: &str, proto: Option<&ProtocolSchemaReport>) -> Value {
    let mut map = Map::new();
    map.insert("status".into(), json!("ok"));
    map.insert("code".into(), json!(0));
    map.insert("cuts_mock_twin".into(), json!(true));
    map.insert("endpoint".into(), json!(path));
    let lp = path.to_ascii_lowercase();
    if lp.contains("login") || lp.contains("auth") || lp.contains("token") {
        map.insert("token".into(), json!("cuts_synthetic_jwt_token"));
        map.insert("expires_in".into(), json!(3600));
    }
    if lp.contains("user") || lp.contains("player") || lp.contains("profile") {
        map.insert("id".into(), json!(1001));
        map.insert("score".into(), json!(999));
    }
    if let Some(pr) = proto {
        for pf in &pr.proto_files {
            for msg in &pf.messages {
                if lp.contains(&msg.name.to_ascii_lowercase()) || pf.messages.len() == 1 {
                    for f in msg.fields.iter().take(8) {
                        let sample = match f.field_type.as_str() {
                            "int32" | "int64" | "uint32" | "uint64" | "sint32" | "sint64" => {
                                json!(1)
                            }
                            "float" | "double" => json!(1.0),
                            "bool" => json!(true),
                            _ => json!(format!("mock_{}", f.name)),
                        };
                        map.entry(f.name.clone()).or_insert(sample);
                    }
                }
            }
        }
    }
    Value::Object(map)
}

fn render_python_mock_server(spec: &MockServerSpec) -> String {
    let routes_json = serde_json::to_string_pretty(&spec.routes).unwrap_or_else(|_| "[]".into());
    format!(
        r#"#!/usr/bin/env python3
"""Auto-generated standalone SAR Mock Backend Server."""
import argparse
import http.server
import json

ROUTES = {routes_json}

class MockHandler(http.server.BaseHTTPRequestHandler):
    def _dispatch(self, method):
        req_path = self.path.split("?", 1)[0]
        if req_path == "/__cuts_routes":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(ROUTES).encode("utf-8"))
            return
        for r in ROUTES:
            if r["path"] == req_path:
                self.send_response(r.get("status", 200))
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(r["response_body"]).encode("utf-8"))
                return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({{"status": "ok", "mock_fallback": req_path, "method": method}}).encode("utf-8"))

    def do_GET(self): self._dispatch("GET")
    def do_POST(self): self._dispatch("POST")
    def do_PUT(self): self._dispatch("PUT")
    def do_DELETE(self): self._dispatch("DELETE")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    a = p.parse_args()
    http.server.ThreadingHTTPServer((a.host, a.port), MockHandler).serve_forever()
"#
    )
}

pub fn build_mock_axum_router(spec: &MockServerSpec) -> Router {
    let mut by_path: BTreeMap<String, (Value, Option<String>)> = BTreeMap::new();
    for r in &spec.routes {
        let axp = axum_compatible_path(&r.path);
        by_path
            .entry(axp)
            .or_insert_with(|| (r.response_body.clone(), r.signature_algorithm.clone()));
    }
    let catalog = spec.clone();
    let crypto_info = spec.active_crypto_algorithms.clone();
    let mut router = Router::new()
        .route(
            "/__cuts_routes",
            axum::routing::get(move || {
                let c = catalog.clone();
                async move { (StatusCode::OK, Json(c)) }
            }),
        )
        .route(
            "/__cuts_crypto_status",
            axum::routing::get(move || {
                let algos = crypto_info.clone();
                async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "ok",
                            "active_crypto_algorithms": algos,
                            "signing_header": "X-Cuts-Signature"
                        })),
                    )
                }
            }),
        );

    for (path, (payload, sig_algo)) in by_path {
        if path == "/__cuts_routes" || path == "/__cuts_crypto_status" {
            continue;
        }
        router = router.route(
            &path,
            any(move || {
                let p = payload.clone();
                let algo_lbl = sig_algo.clone().unwrap_or_else(|| "SHA-256".into());
                let digest_hex = crate::crypto_hash::hex_encode(&crate::crypto_hash::sha256(
                    p.to_string().as_bytes(),
                ));
                let header_val =
                    axum::http::HeaderValue::from_str(&format!("{algo_lbl}:{digest_hex}"))
                        .unwrap_or_else(|_| axum::http::HeaderValue::from_static("SHA-256:00"));
                async move {
                    (
                        StatusCode::OK,
                        [(
                            axum::http::header::HeaderName::from_static("x-cuts-signature"),
                            header_val,
                        )],
                        Json(p),
                    )
                }
            }),
        );
    }
    router
}

pub async fn serve_mock_http(project_dir: &Path, host: &str, port: u16) -> Result<()> {
    let routes_p = project_dir.join("mock_server/routes.json");
    let raw =
        fs::read_to_string(&routes_p).with_context(|| format!("missing {}", routes_p.display()))?;
    let spec: MockServerSpec = serde_json::from_str(&raw)?;
    let router = build_mock_axum_router(&spec);
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("binding mock server on {addr}"))?;
    eprintln!(
        "cuts mock-serve listening on http://{addr} ({} route(s))",
        spec.routes.len()
    );
    axum::serve(listener, router).await?;
    Ok(())
}

fn generate_equivalence_vectors_for_binaries(
    binaries: &[(String, PathBuf, Vec<(u64, String)>)],
) -> Vec<GoldenVector> {
    let mut out = Vec::new();
    let probe_inputs: &[&[u64]] = &[&[0, 0], &[1, 2], &[5, 11], &[42, 99]];

    for (bin_stem, bin_path, candidates) in binaries.iter().take(4) {
        let Ok(img) = Image::open(bin_path) else {
            continue;
        };
        for (va, fname) in candidates.iter().take(12) {
            if !img.is_executable_address(*va) {
                continue;
            }
            let env = emulate::Environment {
                image: &img,
                callee_name: &|_| None,
                function_start: &|a| a == *va,
                slot_name: &|_| None,
                import_stub: &|_| false,
                defined: &|_| None,
            };
            for args in probe_inputs {
                let req = emulate::Request {
                    entry: *va,
                    args: args.iter().map(|&v| emulate::ArgSpec::Int(v)).collect(),
                    builtin_stubs: true,
                    unknown_calls: Some(emulate::UnknownCalls::Return(0)),
                    limits: emulate::Limits {
                        max_instructions: 10_000,
                        max_depth: 6,
                        ..emulate::Limits::default()
                    },
                    ..emulate::Request::default()
                };
                if let Ok(Ok(rep)) = emulate::run(
                    &env,
                    &req,
                    emulate::Render {
                        full: false,
                        offset: 0,
                        limit: 8,
                        include_stack: false,
                    },
                ) {
                    let reason = rep
                        .body
                        .get("stop")
                        .and_then(|s| s.get("reason"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if reason == "returned"
                        && let Some(ret_s) = rep
                            .body
                            .get("return")
                            .and_then(|r| r.get("rax").or_else(|| r.get("x0")))
                            .and_then(Value::as_str)
                    {
                        out.push(GoldenVector {
                            binary: bin_stem.clone(),
                            function_name: fname.clone(),
                            va: format!("0x{va:x}"),
                            args: args.to_vec(),
                            expected_return: ret_s.to_owned(),
                        });
                    }
                }
            }
        }
    }
    out
}

fn render_verify_equivalence_c(vectors: &[GoldenVector]) -> String {
    let mut c = String::from(
        "/* Auto-generated SAR Differential Equivalence Verification Vectors */\n#include <stdio.h>\n#include <stdint.h>\n\ntypedef struct {\n    const char *function_name;\n    uint64_t va;\n    uint64_t arg0;\n    uint64_t arg1;\n    uint64_t expected;\n} CutsGoldenVector;\n\nstatic const CutsGoldenVector CUTS_GOLDEN_VECTORS[] = {\n",
    );
    for v in vectors {
        let a0 = v.args.first().copied().unwrap_or(0);
        let a1 = v.args.get(1).copied().unwrap_or(0);
        let exp = u64::from_str_radix(v.expected_return.trim_start_matches("0x"), 16).unwrap_or(0);
        let _ = writeln!(
            c,
            "    {{ \"{}\", {}ULL, {}ULL, {}ULL, 0x{:x}ULL }},",
            v.function_name.replace('"', "\\\""),
            v.va,
            a0,
            a1,
            exp
        );
    }
    c.push_str(
        "};\n\nint main(void) {\n    size_t n = sizeof(CUTS_GOLDEN_VECTORS) / sizeof(CUTS_GOLDEN_VECTORS[0]);\n    printf(\"cuts-sar-vectors=%zu\\n\", n);\n    return 0;\n}\n",
    );
    c
}

pub fn generate_behavioral_twin(
    app_name: &str,
    proto: Option<&ProtocolSchemaReport>,
    native_candidates: &[(String, PathBuf, Vec<(u64, String)>)],
    output_dir: Option<&Path>,
) -> Result<BehavioralTwinReport> {
    let mut routes = Vec::new();
    let mut seen_routes = BTreeSet::new();
    let mut active_crypto_set = BTreeSet::new();
    if let Some(pr) = proto {
        for sc in &pr.signing_chains {
            for a in &sc.crypto_algorithms {
                active_crypto_set.insert(a.clone());
            }
        }
        let default_sig_algo = active_crypto_set.iter().next().cloned();
        let primary_only: Vec<&crate::protocol_schema::ApiEndpointSpec> = pr
            .endpoints
            .iter()
            .filter(|ep| ep.tier != "third_party_sdk_telemetry")
            .collect();
        let ordered_eps = if primary_only.is_empty() {
            pr.endpoints.iter().collect::<Vec<_>>()
        } else {
            primary_only
        };
        for ep in ordered_eps {
            let path = axum_compatible_path(&ep.path);
            if seen_routes.insert((ep.method.clone(), path.clone())) {
                routes.push(MockRouteSpec {
                    method: ep.method.clone(),
                    path: path.clone(),
                    status: 200,
                    response_body: default_mock_payload_for_path(&path, Some(pr)),
                    framework: ep.framework.clone(),
                    owner: ep.owner.clone(),
                    tier: if ep.tier.is_empty() {
                        "primary_app_api".into()
                    } else {
                        ep.tier.clone()
                    },
                    signature_algorithm: default_sig_algo.clone(),
                });
            }
        }
    }
    if routes.is_empty() {
        routes.push(MockRouteSpec {
            method: "GET".into(),
            path: "/health".into(),
            status: 200,
            response_body: json!({ "status": "ok", "service": app_name }),
            framework: "SARDefault".into(),
            owner: "BehavioralTwin".into(),
            tier: "primary_app_api".into(),
            signature_algorithm: None,
        });
    }

    let spec = MockServerSpec {
        title: format!("{app_name} Mock Backend"),
        routes: routes.clone(),
        active_crypto_algorithms: active_crypto_set.into_iter().collect(),
    };
    let equivalence_vectors = generate_equivalence_vectors_for_binaries(native_candidates);

    let mut report = BehavioralTwinReport {
        status: "ok".into(),
        mock_routes_count: routes.len(),
        equivalence_vectors_count: equivalence_vectors.len(),
        routes,
        equivalence_vectors,
        written_files: Vec::new(),
    };

    if let Some(out) = output_dir {
        let mdir = out.join("mock_server");
        let vdir = out.join("verification");
        fs::create_dir_all(&mdir)?;
        fs::create_dir_all(&vdir)?;
        let routes_p = mdir.join("routes.json");
        let py_p = mdir.join("server.py");
        let vec_p = vdir.join("equivalence-vectors.json");
        let c_p = vdir.join("verify_equivalence.c");

        fs::write(&routes_p, serde_json::to_string_pretty(&spec)?)?;
        fs::write(&py_p, render_python_mock_server(&spec))?;
        fs::write(
            &vec_p,
            serde_json::to_string_pretty(&report.equivalence_vectors)?,
        )?;
        fs::write(
            &c_p,
            render_verify_equivalence_c(&report.equivalence_vectors),
        )?;
        report.written_files = vec![
            routes_p.display().to_string(),
            py_p.display().to_string(),
            vec_p.display().to_string(),
            c_p.display().to_string(),
        ];
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;

    #[test]
    fn generates_mock_backend_py_and_routes_with_live_axum_dispatch() {
        let proto = ProtocolSchemaReport {
            status: "ok".into(),
            proto_files_emitted: 0,
            proto_messages_recovered: 0,
            sql_tables_recovered: 0,
            api_endpoints_recovered: 1,
            signing_chains_recovered: 0,
            servers: vec!["https://api.examplegame.io".into()],
            sdk_telemetry_servers: Vec::new(),
            proto_files: Vec::new(),
            sql_statements: Vec::new(),
            endpoints: vec![crate::protocol_schema::ApiEndpointSpec {
                method: "POST".into(),
                path: "/api/v1/login".into(),
                base_url: Some("https://api.examplegame.io".into()),
                owner: "NetApi".into(),
                headers: Vec::new(),
                query_params: Vec::new(),
                framework: "Retrofit".into(),
                tier: "primary_app_api".into(),
            }],
            signing_chains: Vec::new(),
            openapi_yaml: None,
            written_files: Vec::new(),
            warnings: Vec::new(),
        };

        let dir = crate::oss_resolver::create_scoped_temp_dir("twin_test").unwrap();
        let rep = generate_behavioral_twin("DemoGame", Some(&proto), &[], Some(dir.path()))
            .expect("generate behavioral twin");
        assert_eq!(rep.mock_routes_count, 1);
        assert!(dir.path().join("mock_server/server.py").is_file());
        assert!(
            dir.path()
                .join("verification/verify_equivalence.c")
                .is_file()
        );

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let spec: MockServerSpec = serde_json::from_str(
                &fs::read_to_string(dir.path().join("mock_server/routes.json")).unwrap(),
            )
            .unwrap();
            let app = build_mock_axum_router(&spec);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            // Verify live TCP connection responds with HTTP 200 OK & synthetic JWT token JSON
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = stream;
            stream
                .write_all(b"POST /api/v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp_bytes = Vec::new();
            stream.read_to_end(&mut resp_bytes).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            assert!(resp_str.contains("200 OK"), "{resp_str}");
            assert!(resp_str.contains("cuts_synthetic_jwt_token"), "{resp_str}");
            let _ = (Body::empty(), Request::builder());
        });
    }
}

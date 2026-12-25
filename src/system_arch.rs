//! Tier 6 — Cross-Platform `component-graph.json`, C4 Domain Subsystem Classifier
//! (`c4-model.json` & `SYSTEM_ARCHITECTURE.md`), End-to-End Cross-Language Flow Tracer,
//! and Ecosystem-Specific Toolchain Container Generator (`Dockerfile` / `docker-compose.yml`).

#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity)]

use crate::android_components::AndroidComponentsReport;
use crate::dart_ast::DartAstReport;
use crate::protocol_schema::ProtocolSchemaReport;
use crate::state_flow::StateFlowReport;
use crate::unity_scene::UnityProjectReport;
use crate::web_components::WebUnbundleReport;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedContainer {
    pub id: String,
    pub kind: String,
    pub ecosystem: String,
    pub name: String,
    #[serde(default)]
    pub child_components: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedComponent {
    pub id: String,
    pub kind: String,
    pub ecosystem: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentBinding {
    pub from_id: String,
    pub mechanism: String,
    pub to_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentGraphReport {
    pub containers: Vec<UnifiedContainer>,
    pub components: Vec<UnifiedComponent>,
    pub bindings: Vec<ComponentBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C4SubsystemNode {
    pub name: String,
    pub responsibility: String,
    pub domain: String,
    pub ecosystems: Vec<String>,
    pub items_count: usize,
    pub sample_items: Vec<String>,
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossBoundaryFlow {
    pub flow_id: String,
    pub ui_trigger: String,
    pub managed_handler: String,
    pub ffi_bridge: String,
    pub native_target: String,
    pub sink_kind: String,
    pub sink_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemArchReport {
    pub status: String,
    pub containers_count: usize,
    pub components_count: usize,
    pub bindings_count: usize,
    pub c4_subsystems_count: usize,
    pub cross_boundary_flows_count: usize,
    pub component_graph: ComponentGraphReport,
    pub subsystems: Vec<C4SubsystemNode>,
    pub cross_boundary_flows: Vec<CrossBoundaryFlow>,
    pub architecture_markdown: String,
    #[serde(default)]
    pub docker_files_emitted: Vec<String>,
    #[serde(default)]
    pub written_files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ArchSynthesisInput<'a> {
    pub app_name: &'a str,
    pub unity: Option<&'a UnityProjectReport>,
    pub android: Option<&'a AndroidComponentsReport>,
    pub web: Option<&'a WebUnbundleReport>,
    pub dart: Option<&'a DartAstReport>,
    pub state_flow: Option<&'a StateFlowReport>,
    pub protocol: Option<&'a ProtocolSchemaReport>,
    pub jni_links: &'a [(String, String, String, Option<String>, Option<String>)],
    pub native_binaries: &'a [(String, Vec<String>)], // (bin_name, exported/crypto tags)
    pub oss_libraries: &'a [String],
    pub emit_docker: bool,
}

fn classify_domain(symbol_or_lib: &str) -> (&'static str, &'static str) {
    let lower = symbol_or_lib.to_ascii_lowercase();
    if lower.contains("vmp")
        || lower.contains("metasec")
        || lower.contains("envguard")
        || lower.contains("shadowhook")
        || lower.contains("bytehook")
        || lower.contains("root")
        || lower.contains("frida")
        || lower.contains("anticheat")
    {
        (
            "Security_AntiTamper_VMP",
            "RASP, hooking protection, integrity & VM hardening",
        )
    } else if lower.contains("sign")
        || lower.contains("crypto")
        || lower.contains("aes")
        || lower.contains("hmac")
        || lower.contains("sha")
        || lower.contains("auth")
        || lower.contains("login")
        || lower.contains("oauth")
        || lower.contains("token")
    {
        (
            "Crypto_Auth_Signing",
            "Session identity, cryptographic request signing & key custody",
        )
    } else if lower.contains("billing")
        || lower.contains("iap")
        || lower.contains("purchase")
        || lower.contains("payment")
        || lower.contains("storekit")
        || lower.contains("wallet")
    {
        (
            "Billing_IAP",
            "In-app purchases, receipts & storefront entitlements",
        )
    } else if lower.contains("http")
        || lower.contains("okhttp")
        || lower.contains("retrofit")
        || lower.contains("grpc")
        || lower.contains("proto")
        || lower.contains("socket")
        || lower.contains("curl")
        || lower.contains("network")
        || lower.contains("dio")
    {
        (
            "Network_Protocol",
            "REST/RPC transport, serialization & API endpoint clients",
        )
    } else if lower.contains("sqlite")
        || lower.contains("room")
        || lower.contains("realm")
        || lower.contains("dao")
        || lower.contains("prefs")
        || lower.contains("database")
        || lower.contains("table")
    {
        (
            "Persistence_Database",
            "Local database tables, caching & persistent storage",
        )
    } else if lower.contains("admob")
        || lower.contains("applovin")
        || lower.contains("ironsource")
        || lower.contains("firebase")
        || lower.contains("analytics")
        || lower.contains("appsflyer")
        || lower.contains("ads")
    {
        (
            "ThirdParty_Ads_Analytics",
            "Ad mediation, telemetry & attribution SDKs",
        )
    } else if lower.contains("activity")
        || lower.contains("fragment")
        || lower.contains("layout")
        || lower.contains("widget")
        || lower.contains("canvas")
        || lower.contains("scene")
        || lower.contains("eventsystem")
        || lower.contains("react")
        || lower.contains("vue")
    {
        (
            "UI_Presentation",
            "Screens, scenes, layouts, widgets & view state containers",
        )
    } else {
        (
            "Core_Domain_Gameplay",
            "Primary business logic, game simulation & orchestration",
        )
    }
}

fn render_architecture_md(
    app_name: &str,
    cg: &ComponentGraphReport,
    subsystems: &[C4SubsystemNode],
    flows: &[CrossBoundaryFlow],
    proto: Option<&ProtocolSchemaReport>,
    state_flow: Option<&StateFlowReport>,
) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# System Architecture Reconstruction — {app_name}\n");
    let _ = writeln!(
        md,
        "> Auto-reconstructed by Cuts Anything System Architecture Reconstructor (SAR)."
    );
    let _ = writeln!(
        md,
        "> Tiers covered: Containers/Components ({} containers, {} components) | State/Nav Flows | Protocol/Schema | C4 Subsystems ({}) | Cross-Language Flows ({})\n",
        cg.containers.len(),
        cg.components.len(),
        subsystems.len(),
        flows.len()
    );

    md.push_str("## C4 Model — Level 2 Container & Domain Subsystem Topology\n\n");
    md.push_str("```mermaid\nflowchart TD\n");
    let mut emitted_edges = BTreeSet::new();
    for s in subsystems {
        let safe_id = s.name.replace(['-', ' ', '/'], "_");
        let _ = writeln!(
            md,
            "    {safe_id}[\"{} ({} items)\"]",
            s.name, s.items_count
        );
        for dep in &s.depends_on {
            let safe_dep = dep.replace(['-', ' ', '/'], "_");
            if emitted_edges.insert((safe_id.clone(), safe_dep.clone())) {
                let _ = writeln!(md, "    {safe_id} --> {safe_dep}");
            }
        }
    }
    if emitted_edges.is_empty() && subsystems.len() >= 2 {
        for pair in subsystems.windows(2) {
            let a = pair[0].name.replace(['-', ' ', '/'], "_");
            let b = pair[1].name.replace(['-', ' ', '/'], "_");
            let _ = writeln!(md, "    {a} --> {b}");
        }
    }
    md.push_str("```\n\n");

    md.push_str("## Domain Subsystems Inventory\n\n");
    md.push_str("| Subsystem | Ecosystems | Items | Responsibility |\n");
    md.push_str("|---|---|---:|---|\n");
    for s in subsystems {
        let _ = writeln!(
            md,
            "| **{}** | {} | {} | {} |",
            s.name,
            if s.ecosystems.is_empty() {
                "Multi".to_owned()
            } else {
                s.ecosystems.join(", ")
            },
            s.items_count,
            s.responsibility
        );
    }
    md.push('\n');

    if !flows.is_empty() {
        md.push_str("## Cross-Language End-to-End Execution Flows\n\n");
        md.push_str("```mermaid\nflowchart LR\n");
        for fl in flows.iter().take(12) {
            let fid = fl.flow_id.replace(['-', ' '], "_");
            let _ = writeln!(
                md,
                "    {fid}_ui[\"{}\"] --> {fid}_mgr[\"{}\"] --> {fid}_ffi[\"{}\"] --> {fid}_nat[\"{}\"] --> {fid}_sink[\"{}: {}\"]",
                fl.ui_trigger.replace('"', "'"),
                fl.managed_handler.replace('"', "'"),
                fl.ffi_bridge.replace('"', "'"),
                fl.native_target.replace('"', "'"),
                fl.sink_kind,
                fl.sink_detail.replace('"', "'")
            );
        }
        md.push_str("```\n\n");
    }

    if let Some(pr) = proto {
        md.push_str("## Protocol, Database & API Summary\n\n");
        let _ = writeln!(
            md,
            "- **Protobuf Schemas:** {} file(s), {} message(s)\n- **SQL DDL Tables/Indexes:** {}\n- **OpenAPI Endpoints:** {} (Servers: {})\n- **Signing Chains:** {}\n",
            pr.proto_files_emitted,
            pr.proto_messages_recovered,
            pr.sql_tables_recovered,
            pr.api_endpoints_recovered,
            if pr.servers.is_empty() {
                "none".to_owned()
            } else {
                pr.servers.join(", ")
            },
            pr.signing_chains_recovered
        );
        if !pr.endpoints.is_empty() {
            md.push_str("| Method | Path | Auth / Headers | Framework |\n");
            md.push_str("|---|---|---|---|\n");
            for ep in pr.endpoints.iter().take(64) {
                let hdrs = if ep.headers.is_empty() {
                    "—".to_owned()
                } else {
                    ep.headers.join(", ")
                };
                let _ = writeln!(
                    md,
                    "| `{}` | `{}` | {} | {} |",
                    ep.method, ep.path, hdrs, ep.framework
                );
            }
            md.push('\n');
        }
    }

    // Wave 7.3: 4-part Hybrid Desktop Architecture Summary (IPC <-> Python/Node backends <-> Native .pyd <-> API).
    let ipc_edges: Vec<(String, String)> = cg
        .components
        .iter()
        .filter(|c| c.ecosystem == "Web/Electron")
        .flat_map(|c| {
            c.metadata
                .get("ipc_channels")
                .map(|s| {
                    s.split(',')
                        .filter(|t| !t.is_empty())
                        .map(|t| (c.name.clone(), t.to_owned()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .collect();
    if !ipc_edges.is_empty() {
        md.push_str("## Hybrid Desktop IPC & Local Backend Map\n\n");
        md.push_str("| Component | Bridge / Process Target |\n");
        md.push_str("|---|---|\n");
        for (src_comp, ch) in ipc_edges.iter().take(64) {
            let _ = writeln!(md, "| `{src_comp}` | `{ch}` |");
        }
        md.push('\n');
    }

    if let Some(sf) = state_flow {
        md.push_str("## State Machine & Navigation Summary\n\n");
        let _ = writeln!(
            md,
            "- **Coroutines/Async Unfolded:** Kotlin `{}` | C# `{}`\n- **Navigation Edges:** {}\n- **Finite State Machines:** {}\n",
            sf.coroutines_unfolded,
            sf.async_methods_unfolded,
            sf.navigation_edges_count,
            sf.state_machines_count
        );
    }

    md
}

fn build_docker_artifacts(input: &ArchSynthesisInput<'_>) -> (String, String) {
    let has_android = input.android.is_some();
    let has_unity = input.unity.is_some();
    let has_web = input.web.is_some();

    let mut dockerfile =
        String::from("# Auto-generated SAR Multi-Ecosystem Build & Verification Container\n");
    if has_web {
        dockerfile.push_str("FROM node:20-bookworm AS web-builder\nWORKDIR /workspace\nCOPY . .\nRUN if [ -f web/package.json ]; then cd web && echo \"Web bundle staged\"; fi\n\n");
    }
    if has_android {
        dockerfile.push_str("FROM eclipse-temurin:17-jdk AS jvm-builder\nWORKDIR /workspace\nCOPY . .\nRUN mkdir -p build && javac -version\n\n");
    }
    if has_unity {
        dockerfile.push_str("FROM mcr.microsoft.com/dotnet/sdk:8.0 AS dotnet-builder\nWORKDIR /workspace\nCOPY . .\nRUN if ls dotnet/*.csproj 1>/dev/null 2>&1; then dotnet --info; fi\n\n");
    }
    dockerfile.push_str("FROM ubuntu:24.04 AS runtime\nRUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake python3 && rm -rf /var/lib/apt/lists/*\nWORKDIR /workspace\nCOPY . .\nEXPOSE 8080\nCMD [\"python3\", \"mock_server/server.py\"]\n");

    let compose = r#"services:
  sar-app-workspace:
    build: .
    working_dir: /workspace
    depends_on:
      - sar-mock-backend
  sar-mock-backend:
    image: python:3.12-slim
    working_dir: /workspace
    volumes:
      - .:/workspace:ro
    ports:
      - "8080:8080"
    command: ["python3", "mock_server/server.py", "--host", "0.0.0.0", "--port", "8080"]
"#
    .to_owned();
    (dockerfile, compose)
}

pub fn build_system_architecture(
    input: &ArchSynthesisInput<'_>,
    output_dir: Option<&Path>,
) -> Result<SystemArchReport> {
    let mut containers = Vec::new();
    let mut components = Vec::new();
    let mut bindings = Vec::new();
    let mut domain_buckets: BTreeMap<
        (&'static str, &'static str),
        (BTreeSet<String>, Vec<String>),
    > = BTreeMap::new();

    let mut add_domain_item = |eco: &str, item: &str| {
        let dom = classify_domain(item);
        let entry = domain_buckets
            .entry(dom)
            .or_insert_with(|| (BTreeSet::new(), Vec::new()));
        entry.0.insert(eco.to_owned());
        if entry.1.len() < 24 && !entry.1.contains(&item.to_owned()) {
            entry.1.push(item.to_owned());
        }
    };

    if let Some(u) = input.unity {
        for go in &u.hierarchy {
            let cid = format!("unity_go:{}", go.path_id);
            let mut ch = Vec::new();
            for comp in &go.components {
                let comp_id = format!("unity_comp:{}", comp.path_id);
                ch.push(comp_id.clone());
                let name = comp.script_fqn.clone().unwrap_or_else(|| comp.kind.clone());
                let mut meta = BTreeMap::new();
                if let Some(ref g) = comp.script_guid {
                    meta.insert("guid".into(), g.clone());
                }
                components.push(UnifiedComponent {
                    id: comp_id,
                    kind: comp.kind.clone(),
                    ecosystem: "Unity".into(),
                    name: name.clone(),
                    container_id: Some(cid.clone()),
                    metadata: meta,
                });
                add_domain_item("Unity", &name);
            }
            containers.push(UnifiedContainer {
                id: cid,
                kind: if go.source_asset.starts_with("level") {
                    "UnitySceneGameObject".into()
                } else {
                    "UnityPrefabGameObject".into()
                },
                ecosystem: "Unity".into(),
                name: go.name.clone(),
                child_components: ch,
            });
            add_domain_item("Unity", &go.name);
        }
    }

    if let Some(a) = input.android {
        for lay in &a.layouts {
            let cid = format!("android_layout:{}", lay.layout_name);
            containers.push(UnifiedContainer {
                id: cid.clone(),
                kind: format!("Android_{}", lay.kind),
                ecosystem: "Android".into(),
                name: lay.archive_path.clone(),
                child_components: lay.view_ids.clone(),
            });
            add_domain_item("Android", &lay.layout_name);
        }
        for ab in &a.activity_bindings {
            let comp_id = format!("android_ui:{}", ab.component_class);
            components.push(UnifiedComponent {
                id: comp_id.clone(),
                kind: "AndroidActivityOrFragment".into(),
                ecosystem: "Android".into(),
                name: ab.component_class.clone(),
                container_id: ab
                    .bound_layouts
                    .first()
                    .map(|l| format!("android_layout:{l}")),
                metadata: BTreeMap::new(),
            });
            for lay in &ab.bound_layouts {
                bindings.push(ComponentBinding {
                    from_id: comp_id.clone(),
                    mechanism: "AndroidViewBinding".into(),
                    to_target: format!("android_layout:{lay}"),
                });
            }
            add_domain_item("Android", &ab.component_class);
        }
        for di in &a.di_bindings {
            containers.push(UnifiedContainer {
                id: format!("android_di:{}", di.provider_class),
                kind: di.container_framework.clone(),
                ecosystem: "Android".into(),
                name: di.provider_class.clone(),
                child_components: vec![di.implementation_type.clone()],
            });
            add_domain_item("Android", &di.provider_class);
        }
    }

    if let Some(w) = input.web {
        for wc in &w.components {
            let kind_s = format!("{:?}", wc.kind);
            if matches!(wc.kind, crate::web_components::WebComponentKind::StateStore) {
                containers.push(UnifiedContainer {
                    id: format!("web_store:{}", wc.name),
                    kind: kind_s,
                    ecosystem: "Web/Electron".into(),
                    name: wc.name.clone(),
                    child_components: wc.child_components.clone(),
                });
            } else {
                let mut md_map = BTreeMap::new();
                if !wc.ipc_channels.is_empty() {
                    md_map.insert("ipc_channels".into(), wc.ipc_channels.join(","));
                }
                components.push(UnifiedComponent {
                    id: format!("web_comp:{}", wc.name),
                    kind: kind_s,
                    ecosystem: "Web/Electron".into(),
                    name: wc.name.clone(),
                    container_id: None,
                    metadata: md_map,
                });
            }
            add_domain_item("Web/Electron", &wc.name);
        }
    }

    if let Some(d) = input.dart {
        for wt in &d.widget_trees {
            let cid = format!("flutter_tree:{}", wt.screen_class);
            containers.push(UnifiedContainer {
                id: cid.clone(),
                kind: format!("Flutter_{}", wt.state_container),
                ecosystem: "Flutter".into(),
                name: wt.root_widget.clone(),
                child_components: wt.child_widgets.clone(),
            });
            for ch in &wt.bound_channels {
                bindings.push(ComponentBinding {
                    from_id: cid.clone(),
                    mechanism: "FlutterMethodChannel".into(),
                    to_target: ch.clone(),
                });
            }
            add_domain_item("Flutter", &wt.screen_class);
        }
    }

    for (bin_name, tags) in input.native_binaries {
        let cid = format!("native_bin:{bin_name}");
        components.push(UnifiedComponent {
            id: cid,
            kind: "NativeBinaryModule".into(),
            ecosystem: "Native C/C++".into(),
            name: bin_name.clone(),
            container_id: None,
            metadata: BTreeMap::new(),
        });
        add_domain_item("Native C/C++", bin_name);
        for t in tags {
            add_domain_item("Native C/C++", t);
        }
    }

    for lib in input.oss_libraries {
        add_domain_item("OSS", lib);
    }

    if let Some(pr) = input.protocol {
        for ep in &pr.endpoints {
            add_domain_item(
                "Protocol",
                &format!("{} {} {}", ep.framework, ep.method, ep.path),
            );
        }
        for sc in &pr.signing_chains {
            add_domain_item(
                "Security",
                &format!("Sign:{}->{}", sc.header_or_param, sc.managed_caller),
            );
        }
        if pr.sql_tables_recovered > 0 {
            add_domain_item("Database", "sqlite_schema");
        }
    }

    // Build C4 subsystem nodes + inter-subsystem edges
    let present_domains: BTreeSet<&'static str> = domain_buckets.keys().map(|(k, _)| *k).collect();
    let mut subsystems = Vec::new();
    for ((dom, resp), (ecos, samples)) in domain_buckets {
        let mut depends_on = Vec::new();
        match dom {
            "UI_Presentation" => {
                for tgt in ["Core_Domain_Gameplay", "Network_Protocol", "Billing_IAP"] {
                    if present_domains.contains(tgt) {
                        depends_on.push(tgt.to_owned());
                    }
                }
            }
            "Core_Domain_Gameplay" => {
                for tgt in [
                    "Network_Protocol",
                    "Persistence_Database",
                    "Crypto_Auth_Signing",
                ] {
                    if present_domains.contains(tgt) {
                        depends_on.push(tgt.to_owned());
                    }
                }
            }
            "Network_Protocol" => {
                if present_domains.contains("Crypto_Auth_Signing") {
                    depends_on.push("Crypto_Auth_Signing".into());
                }
            }
            "Crypto_Auth_Signing" => {
                if present_domains.contains("Security_AntiTamper_VMP") {
                    depends_on.push("Security_AntiTamper_VMP".into());
                }
            }
            _ => {}
        }
        subsystems.push(C4SubsystemNode {
            name: dom.to_owned(),
            responsibility: resp.to_owned(),
            domain: dom.to_owned(),
            ecosystems: ecos.into_iter().collect(),
            items_count: samples.len(),
            sample_items: samples,
            depends_on,
        });
    }

    // Build end-to-end cross-boundary flows
    let mut flows = Vec::new();
    let default_ui = input
        .android
        .and_then(|a| {
            a.activity_bindings
                .first()
                .map(|b| b.component_class.clone())
        })
        .or_else(|| {
            input
                .unity
                .and_then(|u| u.hierarchy.first().map(|g| g.name.clone()))
        })
        .or_else(|| {
            input
                .web
                .and_then(|w| w.components.first().map(|c| c.name.clone()))
        })
        .unwrap_or_else(|| "AppEntryUI".into());

    if let Some(pr) = input.protocol {
        for (fi, sc) in pr.signing_chains.iter().enumerate() {
            let ep = pr
                .endpoints
                .first()
                .map(|e| format!("{} {}", e.method, e.path))
                .unwrap_or_else(|| sc.header_or_param.clone());
            flows.push(CrossBoundaryFlow {
                flow_id: format!("flow_sign_{fi}"),
                ui_trigger: default_ui.clone(),
                managed_handler: sc.managed_caller.clone(),
                ffi_bridge: sc
                    .ffi_symbol
                    .clone()
                    .unwrap_or_else(|| "DirectManaged".into()),
                native_target: sc
                    .native_library
                    .clone()
                    .unwrap_or_else(|| "native_crypto".into()),
                sink_kind: "SignedNetworkAPI".into(),
                sink_detail: ep,
            });
        }
    }

    for (ji, (jcls, jm, jsym, lib, va)) in input.jni_links.iter().take(16).enumerate() {
        let managed = format!("{jcls}.{jm}");
        if flows.iter().any(|f| f.managed_handler == managed) {
            continue;
        }
        let matching_ui = input
            .android
            .and_then(|a| {
                a.activity_bindings
                    .iter()
                    .find(|ab| ab.component_class.contains(jcls))
                    .and_then(|ab| ab.bound_layouts.first().cloned())
            })
            .unwrap_or_else(|| default_ui.clone());
        flows.push(CrossBoundaryFlow {
            flow_id: format!("flow_jni_{ji}"),
            ui_trigger: matching_ui,
            managed_handler: managed,
            ffi_bridge: format!("JNI:{jsym}"),
            native_target: format!(
                "{}@{}",
                lib.as_deref().unwrap_or("native.so"),
                va.as_deref().unwrap_or("0x0")
            ),
            sink_kind: "NativeExecution".into(),
            sink_detail: jsym.clone(),
        });
    }

    if let Some(d) = input.dart {
        for (di, ch) in d.method_channels.iter().enumerate() {
            flows.push(CrossBoundaryFlow {
                flow_id: format!("flow_flutter_{di}"),
                ui_trigger: d
                    .widget_trees
                    .first()
                    .map(|w| w.root_widget.clone())
                    .unwrap_or_else(|| "FlutterWidget".into()),
                managed_handler: ch.channel.clone(),
                ffi_bridge: ch.kind.clone(),
                native_target: input
                    .native_binaries
                    .first()
                    .map(|b| b.0.clone())
                    .unwrap_or_else(|| "PlatformPlugin".into()),
                sink_kind: "PlatformChannelBridge".into(),
                sink_detail: ch.evidence.clone(),
            });
        }
    }

    let cg = ComponentGraphReport {
        containers,
        components,
        bindings,
    };
    let arch_md = render_architecture_md(
        input.app_name,
        &cg,
        &subsystems,
        &flows,
        input.protocol,
        input.state_flow,
    );

    let containers_count = cg.containers.len();
    let components_count = cg.components.len();
    let bindings_count = cg.bindings.len();
    let c4_subsystems_count = subsystems.len();
    let cross_boundary_flows_count = flows.len();

    let mut report = SystemArchReport {
        status: "ok".into(),
        containers_count,
        components_count,
        bindings_count,
        c4_subsystems_count,
        cross_boundary_flows_count,
        component_graph: cg,
        subsystems,
        cross_boundary_flows: flows,
        architecture_markdown: arch_md,
        docker_files_emitted: Vec::new(),
        written_files: Vec::new(),
    };

    if let Some(out) = output_dir {
        let adir = out.join("architecture");
        fs::create_dir_all(&adir)?;
        let cg_p = adir.join("component-graph.json");
        let c4_p = adir.join("c4-model.json");
        let md_p = adir.join("SYSTEM_ARCHITECTURE.md");
        let fl_p = adir.join("cross-boundary-flows.json");
        fs::write(
            &cg_p,
            serde_json::to_string_pretty(&report.component_graph)?,
        )?;
        fs::write(&c4_p, serde_json::to_string_pretty(&report.subsystems)?)?;
        fs::write(&md_p, &report.architecture_markdown)?;
        fs::write(
            &fl_p,
            serde_json::to_string_pretty(&report.cross_boundary_flows)?,
        )?;
        let mut written = vec![
            cg_p.display().to_string(),
            c4_p.display().to_string(),
            md_p.display().to_string(),
            fl_p.display().to_string(),
        ];

        if input.emit_docker {
            let (df, dc) = build_docker_artifacts(input);
            let df_p = out.join("Dockerfile");
            let dc_p = out.join("docker-compose.yml");
            fs::write(&df_p, df)?;
            fs::write(&dc_p, dc)?;
            report.docker_files_emitted =
                vec![df_p.display().to_string(), dc_p.display().to_string()];
            written.extend(report.docker_files_emitted.clone());
        }
        report.written_files = written;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_c4_subsystems_cross_boundary_flows_and_dockerfiles() {
        let ac = AndroidComponentsReport {
            status: "ok".into(),
            resource_ids_mapped: 1,
            layouts_decoded: 1,
            values_files_emitted: 1,
            activity_bindings_count: 1,
            di_bindings_count: 0,
            layouts: Vec::new(),
            activity_bindings: vec![crate::android_components::ActivityLayoutBinding {
                component_class: "MainActivity".into(),
                bound_layouts: vec!["activity_main".into()],
                bound_view_ids: vec!["btn_play".into()],
            }],
            di_bindings: Vec::new(),
            written_files: Vec::new(),
        };
        let proto = ProtocolSchemaReport {
            status: "ok".into(),
            proto_files_emitted: 1,
            proto_messages_recovered: 1,
            sql_tables_recovered: 1,
            api_endpoints_recovered: 1,
            signing_chains_recovered: 1,
            servers: vec!["https://api.examplegame.io".into()],
            sdk_telemetry_servers: Vec::new(),
            proto_files: Vec::new(),
            sql_statements: Vec::new(),
            endpoints: vec![crate::protocol_schema::ApiEndpointSpec {
                method: "POST".into(),
                path: "/api/v1/login".into(),
                base_url: Some("https://api.examplegame.io".into()),
                owner: "NetApi".into(),
                headers: vec!["X-Sign".into()],
                query_params: Vec::new(),
                framework: "Retrofit".into(),
                tier: "primary_app_api".into(),
            }],
            signing_chains: vec![crate::protocol_schema::SigningChainRecord {
                header_or_param: "X-Sign".into(),
                managed_caller: "NetApi.login".into(),
                ffi_symbol: Some("Java_com_demo_NetApi_sign".into()),
                native_library: Some("libsign.so".into()),
                native_va: Some("0x1000".into()),
                crypto_algorithms: vec!["SHA-256".into()],
                canonical_inputs: Vec::new(),
            }],
            openapi_yaml: None,
            written_files: Vec::new(),
            warnings: Vec::new(),
        };

        let dir = crate::oss_resolver::create_scoped_temp_dir("sys_arch_test").unwrap();
        let rep = build_system_architecture(
            &ArchSynthesisInput {
                app_name: "DemoSarApp",
                android: Some(&ac),
                protocol: Some(&proto),
                emit_docker: true,
                ..Default::default()
            },
            Some(dir.path()),
        )
        .expect("build system architecture");

        assert!(rep.c4_subsystems_count >= 3);
        assert_eq!(rep.cross_boundary_flows_count, 1);
        assert!(rep.architecture_markdown.contains("```mermaid"));
        assert!(
            dir.path()
                .join("architecture/SYSTEM_ARCHITECTURE.md")
                .is_file()
        );
        assert!(dir.path().join("Dockerfile").is_file());
        assert!(dir.path().join("docker-compose.yml").is_file());
    }
}

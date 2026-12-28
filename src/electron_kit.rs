//! 1-Touch Electron application unpacker (`cuts electron-unpack`).
//!
//! Handles four input shapes without executing any untrusted code:
//! 1. Standalone `.asar` archive
//! 2. Unpacked Electron directory (`resources/app.asar` or `resources/app/package.json`)
//! 3. macOS `.app` bundle (`Contents/Resources/app.asar`)
//! 4. Windows installer `.exe` (`NSIS` / `7z` / `Squirrel`, including nested `app-64.7z` / `app-32.7z`)
//!
//! Extracts `package.json` metadata, inventories `.jsc` (V8 cached bytecode) and `.pak` sidecars,
//! unpacks bounded `.js`/`.json`/`.html` sources into `<out_dir>/asar_src/`, and runs
//! `crate::js_deobf_unpack::deobfuscate_and_unpack_js` on the main entry and top bundled scripts
//! into `<out_dir>/deobfuscated_js/`.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::asar;
use crate::desktop_installer::VirtualDesktopContainer;
use crate::js_deobf_unpack;
use crate::oss_resolver;

const MAX_DEFAULT_EXTRACT_FILES: usize = 256;
const MAX_JS_INPUT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElectronJsDeobfSummary {
    pub file: String,
    pub bundle_kind: String,
    pub string_escapes_folded: usize,
    pub boolean_idioms_folded: usize,
    pub string_array_lookups_folded: usize,
    pub modules_extracted: usize,
    #[serde(default)]
    pub sourcemap_files_recovered: usize,
    pub output_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElectronUnpackReport {
    pub status: &'static str,
    pub input_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_entry: Option<String>,
    pub dependencies_count: usize,
    pub asar_files_extracted: usize,
    #[serde(default)]
    pub sourcemap_files_recovered: usize,
    pub v8_jsc_sidecars: Vec<String>,
    pub chromium_pak_sidecars: Vec<String>,
    pub deobfuscated_js: Vec<ElectronJsDeobfSummary>,
    pub output_dir: String,
    pub written_files: Vec<String>,
}

fn collect_sidecars_recursive(
    root: &Path,
    depth: usize,
    jsc_out: &mut Vec<String>,
    pak_out: &mut Vec<String>,
) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_sidecars_recursive(&p, depth + 1, jsc_out, pak_out);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let low = ext.to_ascii_lowercase();
            if low == "jsc" && jsc_out.len() < 128 {
                jsc_out.push(p.display().to_string());
            } else if low == "pak" && pak_out.len() < 128 {
                pak_out.push(p.display().to_string());
            }
        }
    }
}

fn find_asar_inside_installer(
    path: &Path,
    jsc_out: &mut Vec<String>,
    pak_out: &mut Vec<String>,
) -> Result<(PathBuf, Option<oss_resolver::ScopedTempDir>)> {
    let vc = VirtualDesktopContainer::open(path)?;
    for e in &vc.entries {
        let low = e.virtual_path.to_ascii_lowercase();
        if low.ends_with(".jsc") && jsc_out.len() < 128 {
            jsc_out.push(e.virtual_path.clone());
        } else if low.ends_with(".pak") && pak_out.len() < 128 {
            pak_out.push(e.virtual_path.clone());
        }
    }
    // Case 1: direct `app.asar` (or any `.asar`) inside the outer archive.
    if let Some(hit) = vc
        .entries
        .iter()
        .find(|e| e.virtual_path.to_ascii_lowercase().ends_with("app.asar"))
        .or_else(|| {
            vc.entries
                .iter()
                .find(|e| e.virtual_path.to_ascii_lowercase().ends_with(".asar"))
        })
    {
        let bytes = vc.read_entry(&hit.virtual_path)?;
        let td = oss_resolver::create_scoped_temp_dir("electron_asar")?;
        let out_asar = td.path().join("app.asar");
        fs::write(&out_asar, bytes)?;
        return Ok((out_asar, Some(td)));
    }
    // Case 2: nested `app-64.7z` / `app-32.7z` inside NSIS electron-builder container.
    if let Some(nested) = vc.entries.iter().find(|e| {
        let l = e.virtual_path.to_ascii_lowercase();
        l.ends_with("app-64.7z") || l.ends_with("app-32.7z") || l.ends_with(".7z")
    }) {
        let nested_bytes = vc.read_entry(&nested.virtual_path)?;
        let td = oss_resolver::create_scoped_temp_dir("electron_nested_7z")?;
        let nested_path = td.path().join("nested_app.7z");
        fs::write(&nested_path, nested_bytes)?;
        let inner_vc = VirtualDesktopContainer::open(&nested_path)?;
        for ie in &inner_vc.entries {
            let low = ie.virtual_path.to_ascii_lowercase();
            if low.ends_with(".jsc") && jsc_out.len() < 128 {
                jsc_out.push(format!("{}::{}", nested.virtual_path, ie.virtual_path));
            } else if low.ends_with(".pak") && pak_out.len() < 128 {
                pak_out.push(format!("{}::{}", nested.virtual_path, ie.virtual_path));
            }
        }
        if let Some(hit) = inner_vc
            .entries
            .iter()
            .find(|e| e.virtual_path.to_ascii_lowercase().ends_with("app.asar"))
            .or_else(|| {
                inner_vc
                    .entries
                    .iter()
                    .find(|e| e.virtual_path.to_ascii_lowercase().ends_with(".asar"))
            })
        {
            let asar_bytes = inner_vc.read_entry(&hit.virtual_path)?;
            let out_asar = td.path().join("app.asar");
            fs::write(&out_asar, asar_bytes)?;
            return Ok((out_asar, Some(td)));
        }
    }
    bail!(
        "no app.asar archive found inside installer '{}'",
        path.display()
    )
}

fn parse_package_json(pkg_path: &Path) -> (Option<String>, Option<String>, Option<String>, usize) {
    let Ok(text) = fs::read_to_string(pkg_path) else {
        return (None, None, None, 0);
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return (None, None, None, 0);
    };
    let name = v.get("name").and_then(Value::as_str).map(str::to_owned);
    let version = v.get("version").and_then(Value::as_str).map(str::to_owned);
    let main = v.get("main").and_then(Value::as_str).map(str::to_owned);
    let deps = v
        .get("dependencies")
        .and_then(Value::as_object)
        .map_or(0, |m| m.len())
        + v.get("devDependencies")
            .and_then(Value::as_object)
            .map_or(0, |m| m.len());
    (name, version, main, deps)
}

fn collect_js_candidates(root: &Path, main_entry: Option<&str>, max_js: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Some(m) = main_entry {
        let norm = m.trim_start_matches("./").replace('\\', "/");
        let p = root.join(norm);
        if p.is_file() {
            found.push(p);
        }
    }
    fn walk(dir: &Path, depth: usize, out: &mut Vec<(u64, PathBuf)>) {
        if depth > 4 || out.len() >= 128 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                if let Some(nm) = p.file_name().and_then(|n| n.to_str())
                    && nm == "node_modules"
                {
                    continue;
                }
                walk(&p, depth + 1, out);
            } else if let Some(ext) = p.extension().and_then(|e| e.to_str())
                && matches!(ext.to_ascii_lowercase().as_str(), "js" | "cjs" | "mjs")
                && let Ok(meta) = p.metadata()
                && meta.len() > 0
                && meta.len() as usize <= MAX_JS_INPUT_BYTES
            {
                out.push((meta.len(), p));
            }
        }
    }
    let mut all_js = Vec::new();
    walk(root, 0, &mut all_js);
    all_js.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, p) in all_js {
        if found.len() >= max_js {
            break;
        }
        if !found.contains(&p) {
            found.push(p);
        }
    }
    found
}

/// 1-touch Electron unpacker: extracts `app.asar` from `.asar`, unpacked directory,
/// macOS `.app`, or Windows `.exe` installer, then runs `js-webcrack` on main & top scripts.
pub fn unpack_electron_target(
    target: &Path,
    out_dir: &Path,
    max_js: usize,
) -> Result<ElectronUnpackReport> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create output dir {}", out_dir.display()))?;
    let src_dir = out_dir.join("asar_src");
    let deobf_root = out_dir.join("deobfuscated_js");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&deobf_root)?;

    let mut v8_jsc_sidecars = Vec::new();
    let mut chromium_pak_sidecars = Vec::new();
    let mut written_files = Vec::new();

    let (input_kind, src_root_for_js, asar_files_extracted, _guard) = if target.is_dir() {
        collect_sidecars_recursive(target, 0, &mut v8_jsc_sidecars, &mut chromium_pak_sidecars);
        let mac_asar = target.join("Contents/Resources/app.asar");
        let win_asar = target.join("resources/app.asar");
        let unpacked_app = target.join("resources/app");
        if mac_asar.is_file() {
            let rep = asar::extract_asar_to_dir(&mac_asar, &src_dir, true)?;
            written_files.extend(
                rep.written_files
                    .into_iter()
                    .take(MAX_DEFAULT_EXTRACT_FILES),
            );
            (
                "macos_app_bundle",
                src_dir.clone(),
                rep.extracted_entries,
                None,
            )
        } else if win_asar.is_file() {
            let rep = asar::extract_asar_to_dir(&win_asar, &src_dir, true)?;
            written_files.extend(
                rep.written_files
                    .into_iter()
                    .take(MAX_DEFAULT_EXTRACT_FILES),
            );
            (
                "electron_dir_asar",
                src_dir.clone(),
                rep.extracted_entries,
                None,
            )
        } else if unpacked_app.join("package.json").is_file() {
            ("electron_dir_unpacked", unpacked_app, 0, None)
        } else if target.join("package.json").is_file() {
            ("electron_dir_unpacked", target.to_path_buf(), 0, None)
        } else {
            bail!(
                "directory '{}' contains no app.asar or package.json",
                target.display()
            );
        }
    } else if asar::is_asar_file(target) {
        let rep = asar::extract_asar_to_dir(target, &src_dir, true)?;
        written_files.extend(
            rep.written_files
                .into_iter()
                .take(MAX_DEFAULT_EXTRACT_FILES),
        );
        ("asar", src_dir.clone(), rep.extracted_entries, None)
    } else {
        let (asar_path, guard) =
            find_asar_inside_installer(target, &mut v8_jsc_sidecars, &mut chromium_pak_sidecars)?;
        let rep = asar::extract_asar_to_dir(&asar_path, &src_dir, true)?;
        written_files.extend(
            rep.written_files
                .into_iter()
                .take(MAX_DEFAULT_EXTRACT_FILES),
        );
        (
            "installer_exe",
            src_dir.clone(),
            rep.extracted_entries,
            guard,
        )
    };

    collect_sidecars_recursive(
        &src_root_for_js,
        0,
        &mut v8_jsc_sidecars,
        &mut chromium_pak_sidecars,
    );
    v8_jsc_sidecars.sort();
    v8_jsc_sidecars.dedup();
    chromium_pak_sidecars.sort();
    chromium_pak_sidecars.dedup();

    let (app_name, app_version, main_entry, dependencies_count) =
        parse_package_json(&src_root_for_js.join("package.json"));

    let js_targets =
        collect_js_candidates(&src_root_for_js, main_entry.as_deref(), max_js.clamp(1, 32));
    let mut deobfuscated_js = Vec::new();
    let mut sourcemap_files_recovered = 0usize;
    for (idx, js_path) in js_targets.iter().enumerate() {
        let slug = js_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("script");
        let sub_out = deobf_root.join(format!("{idx:02}_{slug}"));
        if let Ok(rep) = js_deobf_unpack::deobfuscate_and_unpack_js_path(js_path, Some(&sub_out)) {
            sourcemap_files_recovered =
                sourcemap_files_recovered.saturating_add(rep.sourcemap_files_recovered);
            written_files.extend(rep.written_files.iter().take(32).cloned());
            deobfuscated_js.push(ElectronJsDeobfSummary {
                file: js_path.display().to_string(),
                bundle_kind: rep.bundle_kind.to_owned(),
                string_escapes_folded: rep.string_escapes_folded,
                boolean_idioms_folded: rep.boolean_idioms_folded,
                string_array_lookups_folded: rep.string_array_lookups_folded,
                modules_extracted: rep.modules_extracted,
                sourcemap_files_recovered: rep.sourcemap_files_recovered,
                output_dir: sub_out.display().to_string(),
            });
        }
    }

    let manifest_path = out_dir.join("electron-unpack-report.json");
    let report = ElectronUnpackReport {
        status: "complete",
        input_kind,
        app_name,
        app_version,
        main_entry,
        dependencies_count,
        asar_files_extracted,
        sourcemap_files_recovered,
        v8_jsc_sidecars,
        chromium_pak_sidecars,
        deobfuscated_js,
        output_dir: out_dir.display().to_string(),
        written_files,
    };
    fs::write(&manifest_path, serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

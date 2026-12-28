//! Reproducible Android Gadget packaging using local apktool and Android SDK tools.
//! The source package is never modified. All external commands receive argument
//! vectors (no shell), and every split is signed with the same configured key.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::ZipArchive;
use zip::write::SimpleFileOptions;

const MAX_APK: u64 = 768 * 1024 * 1024;
const MAX_XAPK_TOTAL: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct GadgetOptions {
    pub abi: String,
    pub gadget: PathBuf,
    pub apktool_jar: PathBuf,
    pub zipalign: PathBuf,
    pub apksigner: PathBuf,
    pub keystore: PathBuf,
    pub keystore_password_env: String,
    pub output: PathBuf,
    pub hook: Option<PathBuf>,
    pub adb: Option<PathBuf>,
    pub device: Option<String>,
    pub install: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GadgetReport {
    pub status: &'static str,
    pub input: String,
    pub output: String,
    pub package: String,
    pub application: String,
    pub abi: String,
    pub gadget_sha256: String,
    pub signed_apks: Vec<String>,
    pub hook_path: String,
    pub device: Option<String>,
    pub installed: bool,
    pub launched: bool,
    pub script_target: &'static str,
    pub log_target: String,
    pub next: &'static str,
}

struct WorkDir(PathBuf);
impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_workdir(parent: &Path) -> Result<WorkDir> {
    let tick = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = parent.join(format!(".cuts-gadget-{}-{tick}", std::process::id()));
    fs::create_dir(&path)?;
    Ok(WorkDir(path))
}

fn run(program: &Path, args: &[&std::ffi::OsStr]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("launch {}", program.display()))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    bail!(
        "{} exited {}: {}",
        program.display(),
        output.status,
        stderr.chars().take(1000).collect::<String>()
    )
}

fn normal_zip_path(name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    ensure!(!path.is_absolute(), "absolute ZIP member path");
    ensure!(
        path.components()
            .all(|part| matches!(part, Component::Normal(_))),
        "unsafe ZIP member path: {name}"
    );
    ensure!(
        !name.contains('\\') && !name.contains(':'),
        "unsafe ZIP member path"
    );
    Ok(path.to_path_buf())
}

fn extract_xapk(input: &Path, dest: &Path) -> Result<Vec<PathBuf>> {
    let mut zip = ZipArchive::new(File::open(input)?)?;
    let mut total = 0u64;
    let mut apks = Vec::new();
    for idx in 0..zip.len() {
        let mut entry = zip.by_index(idx)?;
        let entry_name = entry.name()?.into_owned();
        let rel = normal_zip_path(&entry_name)?;
        if entry.is_dir() {
            continue;
        }
        total = total.saturating_add(entry.size());
        ensure!(total <= MAX_XAPK_TOTAL, "XAPK expanded-size limit exceeded");
        ensure!(
            entry.size() <= MAX_APK || !entry_name.ends_with(".apk"),
            "APK too large"
        );
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut target = File::create(&path)?;
        std::io::copy(&mut entry, &mut target)?;
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("apk"))
        {
            apks.push(path);
        }
    }
    ensure!(!apks.is_empty(), "XAPK contains no APK");
    Ok(apks)
}

fn choose_base_apk(apks: &[PathBuf]) -> Result<&Path> {
    apks.iter()
        .filter(|path| {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            !name.starts_with("config.")
                && !name.contains("assetpack")
                && !name.contains("asset_pack")
        })
        .max_by_key(|path| fs::metadata(path).map(|m| m.len()).unwrap_or(0))
        .or_else(|| {
            apks.iter()
                .max_by_key(|path| fs::metadata(path).map(|m| m.len()).unwrap_or(0))
        })
        .map(PathBuf::as_path)
        .context("choose base APK")
}

fn manifest_identity(xml: &str) -> Result<(String, String)> {
    let mut reader = Reader::from_str(xml);
    let mut package = None;
    let mut application = None;
    loop {
        match reader.read_event()? {
            Event::Start(element) | Event::Empty(element) => {
                let tag = element.name();
                for attribute in element.attributes().flatten() {
                    let key = attribute.key.as_ref();
                    let val = String::from_utf8_lossy(attribute.value.as_ref()).into_owned();
                    if tag.as_ref() == b"manifest" && key == b"package" {
                        package = Some(val);
                    } else if tag.as_ref() == b"application" && key == b"android:name" {
                        application = Some(val);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    let package = package.context("manifest package missing")?;
    let app = application.context("custom Application class missing")?;
    let app = if app.starts_with('.') {
        format!("{package}{app}")
    } else if app.contains('.') {
        app
    } else {
        format!("{package}.{app}")
    };
    ensure!(
        !package.contains("..")
            && package
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_'),
        "unsafe manifest package"
    );
    ensure!(
        !app.contains("..")
            && app
                .bytes()
                .all(|b| { b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'$' }),
        "unsafe Application class name"
    );
    Ok((package, app))
}

fn patch_smali(source: &str) -> Result<String> {
    if source.contains("\"frida-gadget\"") {
        return Ok(source.to_owned());
    }
    let method_start = source
        .lines()
        .enumerate()
        .find(|(_, line)| line.starts_with(".method ") && line.contains(" onCreate()V"))
        .map(|(idx, _)| idx);
    let mut lines: Vec<String> = source.lines().map(str::to_owned).collect();
    if let Some(start) = method_start {
        let end = lines[start..]
            .iter()
            .position(|line| line.trim() == ".end method")
            .map(|relative| start + relative)
            .context("unterminated onCreate method")?;
        let locals = (start + 1..end)
            .find(|&idx| lines[idx].trim_start().starts_with(".locals "))
            .context("onCreate has no .locals directive; .registers requires manual handling")?;
        let count: usize = lines[locals]
            .trim()
            .trim_start_matches(".locals ")
            .parse()?;
        ensure!(count < 255, "onCreate register limit");
        lines[locals] = format!("    .locals {}", count + 1);
        lines.insert(
            locals + 1,
            format!("    const-string v{count}, \"frida-gadget\""),
        );
        lines.insert(
            locals + 2,
            format!("    invoke-static {{v{count}}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V"),
        );
    } else {
        let super_class = source
            .lines()
            .find_map(|line| line.strip_prefix(".super "))
            .context("smali .super missing")?;
        lines.extend([
            ".method public onCreate()V".to_owned(),
            "    .locals 1".to_owned(),
            format!("    invoke-super {{p0}}, {super_class}->onCreate()V"),
            "    const-string v0, \"frida-gadget\"".to_owned(),
            "    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V"
                .to_owned(),
            "    return-void".to_owned(),
            ".end method".to_owned(),
        ]);
    }
    Ok(lines.join("\n") + "\n")
}

fn patch_apktool_yml(path: &Path) -> Result<()> {
    let text = fs::read_to_string(path)?;
    let mut lines: Vec<&str> = text.lines().collect();
    let pos = lines.iter().position(|line| *line == "doNotCompress:");
    if let Some(pos) = pos {
        let end = (pos + 1..lines.len())
            .find(|&idx| !lines[idx].starts_with("- ") && !lines[idx].is_empty())
            .unwrap_or(lines.len());
        if !lines[pos + 1..end].iter().any(|line| line.trim() == "- so") {
            lines.insert(pos + 1, "- so");
        }
    } else {
        lines.push("doNotCompress:");
        lines.push("- so");
    }
    fs::write(path, lines.join("\n") + "\n")?;
    Ok(())
}

fn repackage_xapk(root: &Path, output: &Path) -> Result<()> {
    let file = File::create(output)?;
    let mut writer = zip::ZipWriter::new(file);
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    for path in files {
        let rel = path.strip_prefix(root)?;
        let name = rel.to_string_lossy().replace('\\', "/");
        writer.start_file(name, SimpleFileOptions::default())?;
        std::io::copy(&mut File::open(&path)?, &mut writer)?;
    }
    writer.finish()?;
    Ok(())
}

fn default_hook(package: &str) -> Result<String> {
    ensure!(
        !package.is_empty()
            && package
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_'),
        "unsafe package name for hook"
    );
    Ok(format!(
        r#"'use strict';
var PKG = '{package}';
var SRC = '/data/data/' + PKG + '/Updates/packs/installed';
var DST = '/sdcard/Android/data/' + PKG + '/files/dump/packs';
var LOGF = '/sdcard/Android/data/' + PKG + '/files/frida_log.txt';
function log(message) {{
  try {{
    var file = new File(LOGF, 'a');
    file.write(message + '\n');
    file.close();
  }} catch (e) {{ console.log(message + ' (file log failed: ' + e + ')'); }}
}}
function dumpPacks() {{
  try {{
    Java.performNow(function () {{
      var rt = Java.use('java.lang.Runtime').getRuntime();
      var mk = rt.exec('mkdir -p ' + DST);
      var mkExit = mk.waitFor();
      if (mkExit !== 0) {{ log('mkdir exit=' + mkExit); return; }}
      var cp = rt.exec('cp -r -f ' + SRC + ' ' + DST + '/');
      log('cp exit=' + cp.waitFor() + ' at ' + Date.now());
    }});
  }} catch (e) {{ log('dump error=' + e); }}
}}
Java.perform(function () {{
  log('Java.perform entered at ' + Date.now());
  setTimeout(dumpPacks, 5000);
  setInterval(dumpPacks, 30000);
}});
"#
    ))
}

fn validate_gadget_abi(path: &Path, abi: &str) -> Result<()> {
    let mut file = File::open(path)?;
    let mut head = [0u8; 20];
    file.read_exact(&mut head)
        .context("read Gadget ELF header")?;
    ensure!(&head[..4] == b"\x7fELF", "Gadget is not ELF");
    ensure!(head[5] == 1, "Gadget ELF must be little-endian");
    let expected_class = if abi == "arm" { 1 } else { 2 };
    ensure!(
        head[4] == expected_class,
        "Gadget ELF class does not match --abi {abi}"
    );
    let machine = u16::from_le_bytes([head[18], head[19]]);
    let expected = if abi == "arm" { 40 } else { 183 };
    ensure!(
        machine == expected,
        "Gadget ELF e_machine {machine} does not match --abi {abi}"
    );
    Ok(())
}

fn run_adb(adb: &Path, device: &str, args: &[&std::ffi::OsStr]) -> Result<()> {
    let mut command = Command::new(adb);
    command.arg("-s").arg(device).args(args);
    let output = command
        .output()
        .with_context(|| format!("launch {}", adb.display()))?;
    if output.status.success() {
        return Ok(());
    }
    bail!(
        "adb failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(1000)
            .collect::<String>()
    )
}

/// Build and sign a patched APK/XAPK. This does not install or launch it.
pub fn inject_gadget(input: &Path, options: &GadgetOptions) -> Result<GadgetReport> {
    ensure!(
        matches!(options.abi.as_str(), "arm" | "arm64"),
        "ABI must be arm or arm64"
    );
    ensure!(options.output != input, "output must differ from source");
    ensure!(
        !options.install || options.device.is_some(),
        "--install requires --device"
    );
    ensure!(
        options
            .keystore_password_env
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "invalid password env name"
    );
    ensure!(
        std::env::var_os(&options.keystore_password_env).is_some(),
        "keystore password env var is unset"
    );
    for path in [
        &options.gadget,
        &options.apktool_jar,
        &options.zipalign,
        &options.apksigner,
        &options.keystore,
    ] {
        ensure!(
            path.is_file(),
            "required tool/input missing: {}",
            path.display()
        );
    }
    validate_gadget_abi(&options.gadget, &options.abi)?;
    let parent = options
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    ensure!(
        !options.output.exists(),
        "output already exists: {}",
        options.output.display()
    );
    let hook_path = options.output.with_extension("hook.js");
    ensure!(
        !hook_path.exists(),
        "hook output already exists: {}",
        hook_path.display()
    );
    if let Some(hook) = &options.hook {
        ensure!(hook.is_file(), "hook script missing: {}", hook.display());
    }
    let work = fresh_workdir(parent)?;
    let package_dir = work.0.join("package");
    fs::create_dir(&package_dir)?;
    let extension = input
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let apks = if extension == "apk" {
        let name = input.file_name().context("APK filename missing")?;
        let target = package_dir.join(name);
        fs::copy(input, &target)?;
        vec![target]
    } else if extension == "xapk" || extension == "apks" {
        extract_xapk(input, &package_dir)?
    } else {
        bail!("inject-gadget accepts .apk, .xapk or .apks");
    };
    let base = choose_base_apk(&apks)?.to_path_buf();
    let abi_marker = if options.abi == "arm" {
        "armeabi_v7a"
    } else {
        "arm64_v8a"
    };
    let split_abis: Vec<_> = apks
        .iter()
        .filter_map(|p| p.file_name())
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .filter(|name| {
            name.starts_with("config.") && (name.contains("armeabi") || name.contains("arm64"))
        })
        .collect();
    ensure!(
        split_abis.is_empty() || split_abis.iter().any(|name| name.contains(abi_marker)),
        "selected ABI has no matching split APK"
    );
    let decoded = work.0.join("decoded");
    run(
        Path::new("java"),
        &[
            "-jar".as_ref(),
            options.apktool_jar.as_os_str(),
            "d".as_ref(),
            "-f".as_ref(),
            base.as_os_str(),
            "-o".as_ref(),
            decoded.as_os_str(),
        ],
    )?;
    let manifest_path = decoded.join("AndroidManifest.xml");
    let mut manifest = fs::read_to_string(&manifest_path)?;
    let (package, application) = manifest_identity(&manifest)?;
    if manifest.contains("android:extractNativeLibs=\"false\"") {
        manifest = manifest.replace(
            "android:extractNativeLibs=\"false\"",
            "android:extractNativeLibs=\"true\"",
        );
    } else if !manifest.contains("android:extractNativeLibs=") {
        manifest = manifest.replacen(
            "<application ",
            "<application android:extractNativeLibs=\"true\" ",
            1,
        );
    }
    fs::write(manifest_path, manifest)?;
    patch_apktool_yml(&decoded.join("apktool.yml"))?;
    let class_rel = format!("{}.smali", application.replace('.', "/"));
    let mut smali_files = Vec::new();
    for entry in fs::read_dir(&decoded)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("smali") && entry.path().is_dir() {
            let candidate = entry.path().join(&class_rel);
            if candidate.is_file() {
                smali_files.push(candidate);
            }
        }
    }
    ensure!(
        smali_files.len() == 1,
        "expected one Application smali, found {}",
        smali_files.len()
    );
    let smali = &smali_files[0];
    fs::write(smali, patch_smali(&fs::read_to_string(smali)?)?)?;
    let abi_dir = if options.abi == "arm" {
        "armeabi-v7a"
    } else {
        "arm64-v8a"
    };
    let lib_dir = decoded.join("lib").join(abi_dir);
    fs::create_dir_all(&lib_dir)?;
    fs::copy(&options.gadget, lib_dir.join("libfrida-gadget.so"))?;
    fs::write(
        lib_dir.join("libfrida-gadget.config.so"),
        b"{\"interaction\":{\"type\":\"script\",\"path\":\"/data/local/tmp/hook.js\"}}",
    )?;
    let gadget_hash = format!("{:x}", Sha256::digest(fs::read(&options.gadget)?));
    let rebuilt = work.0.join("rebuilt.apk");
    run(
        Path::new("java"),
        &[
            "-jar".as_ref(),
            options.apktool_jar.as_os_str(),
            "b".as_ref(),
            decoded.as_os_str(),
            "-o".as_ref(),
            rebuilt.as_os_str(),
        ],
    )?;
    let mut signed = Vec::new();
    for apk in &apks {
        let source = if *apk == base { &rebuilt } else { apk };
        let aligned = work.0.join(format!("aligned-{}.apk", signed.len()));
        let signed_path = work.0.join(format!("signed-{}.apk", signed.len()));
        run(
            &options.zipalign,
            &[
                "-f".as_ref(),
                "4".as_ref(),
                source.as_os_str(),
                aligned.as_os_str(),
            ],
        )?;
        let pass = format!("env:{}", options.keystore_password_env);
        run(
            &options.apksigner,
            &[
                "sign".as_ref(),
                "--ks".as_ref(),
                options.keystore.as_os_str(),
                "--ks-pass".as_ref(),
                pass.as_ref(),
                "--out".as_ref(),
                signed_path.as_os_str(),
                aligned.as_os_str(),
            ],
        )?;
        run(
            &options.apksigner,
            &[
                "verify".as_ref(),
                "--verbose".as_ref(),
                signed_path.as_os_str(),
            ],
        )?;
        fs::copy(signed_path, apk)?;
        signed.push(
            apk.strip_prefix(&package_dir)?
                .to_string_lossy()
                .to_string(),
        );
    }
    if extension == "apk" {
        fs::copy(&apks[0], &options.output)?;
    } else {
        repackage_xapk(&package_dir, &options.output)?;
    }
    if let Some(hook) = &options.hook {
        fs::copy(hook, &hook_path)?;
    } else {
        fs::write(&hook_path, default_hook(&package)?)?;
    }
    let mut installed = false;
    let mut launched = false;
    if options.install {
        let adb = options.adb.as_deref().unwrap_or(Path::new("adb"));
        let device = options.device.as_deref().context("device missing")?;
        run_adb(
            adb,
            device,
            &[
                "push".as_ref(),
                hook_path.as_os_str(),
                "/data/local/tmp/hook.js".as_ref(),
            ],
        )?;
        let mut install_args: Vec<&std::ffi::OsStr> = if apks.len() == 1 {
            vec!["install".as_ref(), "-r".as_ref()]
        } else {
            vec!["install-multiple".as_ref(), "-r".as_ref()]
        };
        for apk in &apks {
            install_args.push(apk.as_os_str());
        }
        run_adb(adb, device, &install_args)?;
        installed = true;
        run_adb(
            adb,
            device,
            &[
                "shell".as_ref(),
                "monkey".as_ref(),
                "-p".as_ref(),
                package.as_ref(),
                "1".as_ref(),
            ],
        )?;
        launched = true;
    }
    Ok(GadgetReport {
        status: if launched {
            "installed_launched"
        } else {
            "built_signed"
        },
        input: input.display().to_string(),
        output: options.output.display().to_string(),
        package: package.clone(),
        application,
        abi: options.abi.clone(),
        gadget_sha256: gadget_hash,
        signed_apks: signed,
        hook_path: hook_path.display().to_string(),
        device: options.device.clone(),
        installed,
        launched,
        script_target: "/data/local/tmp/hook.js",
        log_target: format!("/sdcard/Android/data/{package}/files/frida_log.txt"),
        next: "Confirm Gadget hook logs and pull app-owned dump/packs/installed after the game has downloaded packs.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_existing_oncreate_with_fresh_local() {
        let source = ".class public Lx/App;\n.super Landroid/app/Application;\n.method public onCreate()V\n    .locals 1\n    return-void\n.end method\n";
        let patched = patch_smali(source).unwrap();
        assert!(patched.contains(".locals 2"));
        assert!(patched.contains("const-string v1, \"frida-gadget\""));
        assert_eq!(patch_smali(&patched).unwrap(), patched);
    }

    #[test]
    fn resolves_relative_application() {
        let xml = r#"<manifest package="a.b"><application android:name=".App"/></manifest>"#;
        assert_eq!(
            manifest_identity(xml).unwrap(),
            ("a.b".to_owned(), "a.b.App".to_owned())
        );
    }

    #[test]
    fn rejects_zip_traversal() {
        assert!(normal_zip_path("../evil.apk").is_err());
        assert!(normal_zip_path("/evil.apk").is_err());
        assert!(normal_zip_path("C:\\evil.apk").is_err());
    }
}

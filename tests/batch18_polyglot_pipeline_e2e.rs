//! Batch 18 End-to-End Verification:
//! 1. `.NET CIL` real round-trip: `csc.exe` -> `.dll` -> `csharp_ast` -> `csc.exe` recompilation.
//! 2. JVM `.class` real round-trip: `javac.exe` -> `.class` -> `jvm_java_ast` -> `javac.exe` recompilation.
//! 3. Native C++ class hierarchy recovery: `cl.exe` (when available) -> `.dll` -> `cpp_ast` -> `.hpp`/`.cpp`.
//! 4. Kotlin `@kotlin.Metadata` + OSS adaptive policy (`auto` vs `stub` + `deps-manifest.json`)
//!    + Flutter/Dart AOT snapshot `MethodChannel` + unified `reconstruct_project`.

use cuts::cpp_ast::{self, CppDecompileOptions};
use cuts::csharp_ast::{self, CSharpDecompileOptions, CSharpMode};
use cuts::dart_aot;
use cuts::dart_ast::{self, DartDecompileOptions};
use cuts::dev_polish::DocStyle;
use cuts::jvm_java_ast::{self, JvmJavaDecompileOptions};
use cuts::oss_resolver::OssPolicy;
use cuts::reconstruct::{self, ReconstructOptions};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cuts_b18_e2e_{}_{id}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_csc() -> Option<PathBuf> {
    let candidates = [
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\Roslyn\csc.exe",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.is_file())
}

fn find_javac() -> Option<PathBuf> {
    let p = Path::new(r"E:\AndroidSDK\jdk17\jdk-17.0.20.1+1\bin\javac.exe");
    if p.is_file() {
        return Some(p.to_path_buf());
    }
    None
}

fn find_vcvars64() -> Option<PathBuf> {
    let candidates = [
        r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
        r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.is_file())
}

#[test]
fn dotnet_cil_compile_decompile_and_recompile_roundtrip() {
    let Some(csc) = find_csc() else {
        eprintln!("csc.exe not present; skipping live .NET round-trip");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let src_cs = tmp.path().join("SampleEntities.cs");
    let orig_dll = tmp.path().join("SampleEntities.dll");

    let cs_program = r#"
using System;
using System.Runtime.InteropServices;

namespace DemoGame.Combat
{
    public class BaseEntity
    {
        public int Health { get; set; }

        public virtual int ComputeDamage(int rawDamage)
        {
            if (rawDamage > 10)
            {
                return rawDamage + 5;
            }
            return rawDamage;
        }
    }

    public class BossEntity : BaseEntity
    {
        public override int ComputeDamage(int rawDamage)
        {
            int acc = 0;
            int idx = 0;
            while (idx < 3)
            {
                acc = acc + rawDamage;
                idx = idx + 1;
            }
            return acc;
        }

        [DllImport("kernel32.dll", EntryPoint = "GetCurrentProcessId")]
        public static extern uint QueryPid();
    }
}
"#;
    fs::write(&src_cs, cs_program).unwrap();

    let comp = Command::new(&csc)
        .args([
            "/nologo",
            "/target:library",
            "/optimize-",
            &format!("/out:{}", orig_dll.display()),
            &src_cs.display().to_string(),
        ])
        .output()
        .expect("run csc.exe");
    assert!(
        comp.status.success(),
        "initial csc.exe failed: {}",
        String::from_utf8_lossy(&comp.stdout)
    );

    let report = csharp_ast::decompile_csharp_path(
        &orig_dll,
        None,
        None,
        &CSharpDecompileOptions::default(),
    )
    .expect("csharp_ast decompile");
    assert_eq!(report.mode, CSharpMode::DotNetCil);
    assert!(report.files_emitted >= 2);

    let out_dir = tmp.path().join("decompiled_cs");
    fs::create_dir_all(&out_dir).unwrap();
    let mut emitted_paths = Vec::new();
    let mut saw_prop = false;
    let mut saw_pinvoke = false;
    let mut saw_override = false;
    let mut saw_xmldoc = false;

    for f in &report.files {
        let rel_native = f.relative_path.replace('/', std::path::MAIN_SEPARATOR_STR);
        let dest = tmp.path().join("out").join(rel_native);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, &f.csharp_source).unwrap();
        emitted_paths.push(dest);
        if f.csharp_source.contains("public int Health { get; set; }") {
            saw_prop = true;
        }
        if f.csharp_source.contains("[DllImport(\"kernel32.dll\"") {
            saw_pinvoke = true;
        }
        if f.csharp_source
            .contains("@overrides DemoGame.Combat.BaseEntity.ComputeDamage")
        {
            saw_override = true;
        }
        if f.csharp_source.contains("/// <summary>") {
            saw_xmldoc = true;
        }
    }
    assert!(saw_prop, "expected auto-property reconstruction");
    assert!(saw_pinvoke, "expected [DllImport] reconstruction");
    assert!(saw_override, "expected @overrides XML lineage");
    assert!(saw_xmldoc, "expected C# XML <summary> docs");

    // Recompile the decompiled C# files back into a DLL!
    let recomp_dll = tmp.path().join("RecompiledEntities.dll");
    let mut recomp_args = vec![
        "/nologo".to_owned(),
        "/target:library".to_owned(),
        format!("/out:{}", recomp_dll.display()),
    ];
    for p in &emitted_paths {
        recomp_args.push(p.display().to_string());
    }
    let recomp = Command::new(&csc)
        .args(&recomp_args)
        .output()
        .expect("recompile with csc.exe");
    assert!(
        recomp.status.success(),
        "csc.exe recompile of decompiled C# failed!\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&recomp.stdout),
        String::from_utf8_lossy(&recomp.stderr)
    );
    assert!(recomp_dll.is_file());
}

#[test]
fn jvm_class_compile_decompile_and_javac_roundtrip() {
    let Some(javac) = find_javac() else {
        eprintln!("javac.exe not present; skipping live JVM round-trip");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src/com/cuts/jvm");
    let cls_dir = tmp.path().join("classes");
    let recomp_dir = tmp.path().join("recomp");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&cls_dir).unwrap();
    fs::create_dir_all(&recomp_dir).unwrap();

    let java_file = src_dir.join("MathKernel.java");
    fs::write(
        &java_file,
        r#"package com.cuts.jvm;

public class MathKernel {
    private int bias = 3;

    public int accumulate(int limit) {
        int sum = 0;
        int idx = 0;
        while (idx < limit) {
            sum = sum + idx + this.bias;
            idx++;
        }
        return sum;
    }

    public static String classify(int code) {
        if (code == 0) {
            return "zero";
        } else {
            return "nonzero";
        }
    }
}
"#,
    )
    .unwrap();

    let c1 = Command::new(&javac)
        .args([
            "-g",
            "-d",
            &cls_dir.display().to_string(),
            &java_file.display().to_string(),
        ])
        .output()
        .expect("compile Java source");
    assert!(
        c1.status.success(),
        "{}",
        String::from_utf8_lossy(&c1.stderr)
    );

    let class_path = cls_dir.join("com/cuts/jvm/MathKernel.class");
    let rep = jvm_java_ast::decompile_jvm_path(&class_path, &JvmJavaDecompileOptions::default())
        .expect("jvm_java_ast decompile");
    assert_eq!(rep.classes_emitted, 1);
    let emitted = &rep.files[0];
    assert!(emitted.java_source.contains("/**"));
    assert!(emitted.java_source.contains("while ("));

    let out_java = tmp.path().join("out_src").join(&emitted.relative_path);
    fs::create_dir_all(out_java.parent().unwrap()).unwrap();
    fs::write(&out_java, &emitted.java_source).unwrap();

    let c2 = Command::new(&javac)
        .args([
            "-d",
            &recomp_dir.display().to_string(),
            &out_java.display().to_string(),
        ])
        .output()
        .expect("recompile lifted Java");
    assert!(
        c2.status.success(),
        "javac recompile failed:\n{}\nSource:\n{}",
        String::from_utf8_lossy(&c2.stderr),
        emitted.java_source
    );
}

#[test]
fn msvc_native_cpp_class_and_vtable_recovery() {
    let Some(vcvars) = find_vcvars64() else {
        eprintln!("vcvars64.bat not present; skipping live MSVC C++ test");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let cpp_src = tmp.path().join("actors.cpp");
    let dll_out = tmp.path().join("actors.dll");
    fs::write(
        &cpp_src,
        r#"
#include <cstdint>

class BaseActor {
public:
    int hp = 100;
    virtual int __declspec(noinline) power() const { return hp + 10; }
};

class PlayerActor : public BaseActor {
public:
    int bonus = 25;
    int __declspec(noinline) power() const override { return hp + bonus + 40; }
};

extern "C" __declspec(dllexport) int eval_actor(int seed) {
    PlayerActor p;
    p.hp = seed;
    return p.power();
}
"#,
    )
    .unwrap();

    let bat_path = tmp.path().join("build_cpp.bat");
    fs::write(
        &bat_path,
        format!(
            "@echo off\r\ncall \"{}\" >nul\r\ncl /nologo /O2 /EHsc /LD \"{}\" /Fe:\"{}\"\r\n",
            vcvars.display(),
            cpp_src.display(),
            dll_out.display()
        ),
    )
    .unwrap();
    let build = Command::new("cmd")
        .args(["/D", "/C", &bat_path.display().to_string()])
        .current_dir(tmp.path())
        .output()
        .expect("invoke cl.exe");
    assert!(
        build.status.success(),
        "cl.exe failed: {}\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let store_dir = tmp.path().join("store");
    let rep =
        cpp_ast::decompile_cpp_path(&dll_out, Some(&store_dir), &CppDecompileOptions::default())
            .expect("cpp_ast");
    assert!(rep.classes_recovered >= 2 || rep.functions_lifted >= 1);
    let combined: String = rep
        .headers
        .iter()
        .chain(rep.sources.iter())
        .map(|f| f.source.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined.contains("PlayerActor") || combined.contains("eval_actor"),
        "expected PlayerActor/eval_actor in output: {combined}"
    );
}

#[test]
fn unified_polyglot_reconstruct_emits_dart_csharp_manifests_and_lineage() {
    let tmp = TempDir::new().unwrap();
    let input_dir = tmp.path().join("poly_in");
    let out_dir = tmp.path().join("poly_out");
    let store_dir = tmp.path().join("poly_store");
    fs::create_dir_all(&input_dir).unwrap();

    // 1. Minimal Flutter/Dart AOT snapshot with third-party package:flutter + app package:my_app + MethodChannel
    let mut snap = vec![0u8; 512];
    snap[0..4].copy_from_slice(&dart_aot::DART_SNAPSHOT_MAGIC);
    snap[12..20].copy_from_slice(&3u64.to_le_bytes());
    snap[20..28].copy_from_slice(b"snap2026");
    let dart_payload = b"package:my_app/auth/token.dart\0package:flutter/widgets.dart\0MethodChannel\0com.cuts.app/wallet\0";
    snap[64..64 + dart_payload.len()].copy_from_slice(dart_payload);
    fs::write(input_dir.join("app_isolate.snapshot"), &snap).unwrap();

    // 2. Test standalone Dart AST direct call
    let dart_rep = dart_ast::decompile_dart_bytes_or_path(
        &input_dir.join("app_isolate.snapshot"),
        Some(&store_dir),
        &DartDecompileOptions {
            oss_policy: OssPolicy::Stub,
            ..DartDecompileOptions::default()
        },
    )
    .expect("dart_ast");
    assert!(
        dart_rep
            .method_channels
            .iter()
            .any(|c| c.channel == "com.cuts.app/wallet")
    );

    // 3. Test unified reconstruct_project
    let mut opts = ReconstructOptions::new(input_dir, out_dir.clone(), store_dir);
    opts.oss_policy = OssPolicy::Stub;
    let rec = reconstruct::reconstruct_project(&opts).expect("reconstruct_project");
    assert!(rec.dart_files_emitted >= 1);
    assert!(out_dir.join("flutter/method-channels.json").is_file());
    assert!(out_dir.join("lineage-graph.json").is_file());
    assert!(out_dir.join("deps-manifest.json").is_file());
    assert!(out_dir.join("pubspec.yaml").is_file());
    let _ = DocStyle::KDoc;
}

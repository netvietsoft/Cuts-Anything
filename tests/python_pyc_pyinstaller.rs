//! End-to-end integration tests for Python `.pyc`, `.pyz`, and PyInstaller `.exe` CArchive support.

use std::process::Command;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[path = "common/mod.rs"]
mod common;

#[test]
fn pyinstaller_exe_inspect_materialize_and_pyc_dump_end_to_end() {
    let scratch = fixtures::Scratch::new("pyinstaller-e2e");
    let exe_path = scratch.0.join("packed_app.exe");
    let store_dir = scratch.0.join("store");
    let out_dir = scratch.0.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    // Realistic minimal PE binary carrying a PyInstaller CArchive (`MEI`) with `'s'` script + `'z'` `PYZ-00.pyz`.
    let pe_pyinstaller = common::corpus::pyinstaller_seeds()
        .into_iter()
        .find(|s| s.name == "pyinstaller-pe")
        .expect("pyinstaller-pe seed")
        .bytes;
    std::fs::write(&exe_path, &pe_pyinstaller).unwrap();

    // 1. Inspect via library and CLI: remains ArtifactKind::Pe AND populates `pyinstaller`.
    let info = cuts::artifact::inspect(&exe_path, 16).unwrap();
    assert_eq!(info.kind, cuts::artifact::ArtifactKind::Pe);
    let pyi = info.pyinstaller.expect("expected pyinstaller report on PE");
    assert_eq!(pyi.python_version, "3.13");
    assert_eq!(pyi.script_count, 1);
    assert_eq!(pyi.pyz_count, 1);

    // 2. Materialize TOC entry 0 (`main_app` script `'s'`) -> synthesized valid `.pyc`.
    let mat_script =
        cuts::artifact::materialize_entry(&exe_path, 0, &out_dir, 1024 * 1024).unwrap();
    assert_eq!(mat_script.kind, cuts::artifact::ArtifactKind::Pyc);
    assert!(mat_script.entry_name.ends_with(".pyc"));
    assert!(
        mat_script
            .pyinstaller_member
            .as_ref()
            .is_some_and(|m| m.synthesized_pyc_header)
    );

    // 3. Materialize TOC entry 1 (`PYZ-00.pyz`) -> `Pyz`, then materialize module 0 from PYZ -> `Pyc`.
    let mat_pyz = cuts::artifact::materialize_entry(&exe_path, 1, &out_dir, 1024 * 1024).unwrap();
    assert_eq!(mat_pyz.kind, cuts::artifact::ArtifactKind::Pyz);
    let pyz_mod = cuts::artifact::materialize_entry(
        std::path::Path::new(&mat_pyz.path),
        0,
        &out_dir,
        1024 * 1024,
    )
    .unwrap();
    assert_eq!(pyz_mod.kind, cuts::artifact::ArtifactKind::Pyc);

    // 4. One-call CLI `cuts pyc-dump <exe> --text` extracts & decompiles both `'s'` script and `PYZ` modules.
    let dump_out = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .arg("pyc-dump")
        .arg(&exe_path)
        .arg("--store")
        .arg(&store_dir)
        .arg("--text")
        .output()
        .expect("running cuts pyc-dump");
    assert!(
        dump_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dump_out.stderr)
    );
    let text = String::from_utf8_lossy(&dump_out.stdout);
    assert!(
        text.contains("Module: main_app (carchive_script)"),
        "{text}"
    );
    assert!(text.contains("Module: hello_mod (carchive_pyz)"), "{text}");
    assert!(text.contains("def f(a, b):"), "{text}");
    assert!(text.contains("x = a + b"), "{text}");
    assert!(text.contains("return x"), "{text}");

    // 5. Incremental CLI workflow: import -> pyc-sweep-prepare -> pyc-sweep-run -> pyc-sweep-modules -> pyc-sweep-page -> pyc-read-decompilation.
    let imported = cuts::store::snapshot_input(&exe_path, &store_dir, 64 * 1024 * 1024).unwrap();
    let prep = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .args(["pyc-sweep-prepare", &imported.binary_id, "--store"])
        .arg(&store_dir)
        .output()
        .unwrap();
    assert!(
        prep.status.success(),
        "{}",
        String::from_utf8_lossy(&prep.stderr)
    );
    let prep_json: serde_json::Value = serde_json::from_slice(&prep.stdout).unwrap();
    let sweep_id = prep_json["sweep_id"].as_str().unwrap();

    let run = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .args(["pyc-sweep-run", &imported.binary_id, sweep_id, "--store"])
        .arg(&store_dir)
        .args(["--max-methods", "16"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(run_json["pending"], 0, "{run_json}");
    assert_eq!(run_json["complete"], 2, "{run_json}");

    let mods = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .args([
            "pyc-sweep-modules",
            &imported.binary_id,
            sweep_id,
            "--store",
        ])
        .arg(&store_dir)
        .output()
        .unwrap();
    assert!(mods.status.success());
    let mods_json: serde_json::Value = serde_json::from_slice(&mods.stdout).unwrap();
    assert_eq!(mods_json["entries"].as_array().unwrap().len(), 2);

    let page = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .args(["pyc-sweep-page", &imported.binary_id, sweep_id, "--store"])
        .arg(&store_dir)
        .output()
        .unwrap();
    assert!(page.status.success());
    let page_json: serde_json::Value = serde_json::from_slice(&page.stdout).unwrap();
    let first = &page_json["entries"][0];
    let mod_id = first["module_binary_id"].as_str().unwrap();
    let art_id = first["result"]["artifact_id"].as_str().unwrap();

    let read_back = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .args(["pyc-read-decompilation", mod_id, "0", art_id, "--store"])
        .arg(&store_dir)
        .output()
        .unwrap();
    assert!(
        read_back.status.success(),
        "{}",
        String::from_utf8_lossy(&read_back.stderr)
    );
    let read_json: serde_json::Value = serde_json::from_slice(&read_back.stdout).unwrap();
    assert!(!read_json["lines"].as_array().unwrap().is_empty());
}

#[test]
fn real_python313_compiled_pyc_decompiles_cleanly() {
    let python = std::path::Path::new(r"E:\ProgramFile\Python\python.exe");
    if !python.is_file() {
        return;
    }
    let scratch = fixtures::Scratch::new("real-py313");
    let py_path = scratch.0.join("sample_target.py");
    let pyc_path = scratch.0.join("sample_target.pyc");
    let store_dir = scratch.0.join("store");

    let source = r#"import os
from sys import argv

class Greeter:
    def __init__(self, prefix="Hi"):
        self.prefix = prefix

    def greet(self, names):
        out = []
        for n in names:
            if n and len(n) > 2:
                out.append(f"{self.prefix}, {n}!")
            else:
                out.append("skip")
        try:
            return ", ".join(out)
        except Exception as e:
            return str(e)
"#;
    std::fs::write(&py_path, source).unwrap();
    let compile = Command::new(python)
        .arg("-c")
        .arg(format!(
            "import py_compile; py_compile.compile(r'{}', cfile=r'{}')",
            py_path.display(),
            pyc_path.display()
        ))
        .output()
        .expect("compiling sample.py with host Python");
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let output = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .arg("pyc-dump")
        .arg(&pyc_path)
        .arg("--store")
        .arg(&store_dir)
        .arg("--text")
        .output()
        .expect("running cuts pyc-dump on real 3.13 pyc");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("import os"), "{text}");
    assert!(text.contains("from sys import argv"), "{text}");
    assert!(text.contains("class Greeter"), "{text}");
    assert!(text.contains("def __init__(self, prefix):"), "{text}");
    assert!(text.contains("self.prefix = prefix"), "{text}");
    assert!(text.contains("def greet(self, names):"), "{text}");
    assert!(text.contains("for n in names:"), "{text}");
    assert!(text.contains("out.append("), "{text}");
    assert!(text.contains("try:"), "{text}");
    assert!(text.contains("except Exception as e:"), "{text}");
}

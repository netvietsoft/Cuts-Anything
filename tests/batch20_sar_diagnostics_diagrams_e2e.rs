//! Batch 20 End-to-End Verification Suite:
//! - File integrity & partial/missing classification (`empty`, `truncated`, `missing_dependency`, `undecodable`, `partial_decode`, `healthy`)
//! - Function/feature health classification (`obfuscated`, `non_functional`, `misbehaving`, `degraded_partial`, `healthy`)
//! - Automated inter-function & cross-layer process connectivity self-tests (`Passed` vs `Failed`) + automatic `[CUTS-NOTIFY]`
//! - 4 visual Mermaid diagrams (`feature-tree.md`, `lineage-tree.md`, `system-activity.md`, `process-flows.md`) & `DIAGNOSTIC_REPORT.md`

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use cuts::android_axml;
use cuts::dev_polish::{ClassNode, LineageGraph};
use cuts::oss_resolver::create_scoped_temp_dir;
use cuts::reconstruct::{self, ReconstructOptions};
use cuts::sar_diagnostics::{
    self, FileIssueKind, FunctionHealthKind, ProcessTestStatus, SarDiagnosticsInput,
    SarDiagnosticsReport,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn push_elf64_sym(
    symtab: &mut Vec<u8>,
    strtab: &mut Vec<u8>,
    name: &str,
    value: u64,
    size: u64,
    shndx: u16,
    info: u8,
) {
    let name_off = if name.is_empty() {
        0u32
    } else {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        off
    };
    symtab.extend_from_slice(&name_off.to_le_bytes());
    symtab.push(info);
    symtab.push(0);
    symtab.extend_from_slice(&shndx.to_le_bytes());
    symtab.extend_from_slice(&value.to_le_bytes());
    symtab.extend_from_slice(&size.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn push_elf64_shdr(
    buf: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    buf.extend_from_slice(&sh_name.to_le_bytes());
    buf.extend_from_slice(&sh_type.to_le_bytes());
    buf.extend_from_slice(&sh_flags.to_le_bytes());
    buf.extend_from_slice(&sh_addr.to_le_bytes());
    buf.extend_from_slice(&sh_offset.to_le_bytes());
    buf.extend_from_slice(&sh_size.to_le_bytes());
    buf.extend_from_slice(&sh_link.to_le_bytes());
    buf.extend_from_slice(&sh_info.to_le_bytes());
    buf.extend_from_slice(&sh_addralign.to_le_bytes());
    buf.extend_from_slice(&sh_entsize.to_le_bytes());
}

/// Builds a valid 4096-byte AArch64 ELF64 `.so` with 5 exported/symbolized functions:
/// - `0x200` `healthy_add`: `add x0, x0, x1; ret` (Healthy)
/// - `0x220` `broken_trap`: `brk #0` (NonFunctional)
/// - `0x240` `null_fault`: `mov x9, #0; ldr x0, [x9]; ret` (Misbehaving - emulation `memory_fault`)
/// - `0x260` `call_healthy_chain`: calls `0x200` and returns cleanly (Passed process chain)
/// - `0x280` `call_broken_chain`: calls `0x220` broken trap (Failed process chain)
fn build_diagnostic_aarch64_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 4096];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELF64
    elf[5] = 1; // LE
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x200u64.to_le_bytes()); // entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&0x380u64.to_le_bytes()); // e_shoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
    elf[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum = 5
    elf[62..64].copy_from_slice(&4u16.to_le_bytes()); // e_shstrndx = 4

    // PT_LOAD covering [0..4096] PF_R | PF_X
    let p = 64usize;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
    elf[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&4096u64.to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // 0x200: add x0, x0, x1; ret
    elf[0x200..0x204].copy_from_slice(&0x8b01_0000u32.to_le_bytes());
    elf[0x204..0x208].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    // 0x220: brk #0
    elf[0x220..0x224].copy_from_slice(&0xd420_0000u32.to_le_bytes());

    // 0x240: mov x9, #0x8000; ldr x0, [x9]; ret (reads unmapped 0x8000 -> memory_fault)
    elf[0x240..0x244].copy_from_slice(&0xd290_0009u32.to_le_bytes());
    elf[0x244..0x248].copy_from_slice(&0xf940_0120u32.to_le_bytes());
    elf[0x248..0x24c].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    // 0x260: stp x29, x30, [sp, #-16]!; bl 0x200 (-0x64 = 0x97ffffe7); ldp x29, x30, [sp], #16; ret
    elf[0x260..0x264].copy_from_slice(&0xa9bf_7bfdu32.to_le_bytes());
    elf[0x264..0x268].copy_from_slice(&0x97ff_ffe7u32.to_le_bytes());
    elf[0x268..0x26c].copy_from_slice(&0xa8c1_7bfdu32.to_le_bytes());
    elf[0x26c..0x270].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    // 0x280: stp x29, x30, [sp, #-16]!; bl 0x220 (-0x64 = 0x97ffffe7); ldp x29, x30, [sp], #16; ret
    elf[0x280..0x284].copy_from_slice(&0xa9bf_7bfdu32.to_le_bytes());
    elf[0x284..0x288].copy_from_slice(&0x97ff_ffe7u32.to_le_bytes());
    elf[0x288..0x28c].copy_from_slice(&0xa8c1_7bfdu32.to_le_bytes());
    elf[0x28c..0x290].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let mut strtab = vec![0u8];
    let mut symtab = Vec::new();
    push_elf64_sym(&mut symtab, &mut strtab, "", 0, 0, 0, 0);
    push_elf64_sym(&mut symtab, &mut strtab, "healthy_add", 0x200, 8, 1, 0x12);
    push_elf64_sym(&mut symtab, &mut strtab, "broken_trap", 0x220, 4, 1, 0x12);
    push_elf64_sym(&mut symtab, &mut strtab, "null_fault", 0x240, 12, 1, 0x12);
    push_elf64_sym(
        &mut symtab,
        &mut strtab,
        "call_healthy_chain",
        0x260,
        16,
        1,
        0x12,
    );
    push_elf64_sym(
        &mut symtab,
        &mut strtab,
        "call_broken_chain",
        0x280,
        16,
        1,
        0x12,
    );

    let shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let off_sym = 0x600usize;
    let off_str = 0x800usize;
    let off_shstr = 0xa00usize;
    elf[off_sym..off_sym + symtab.len()].copy_from_slice(&symtab);
    elf[off_str..off_str + strtab.len()].copy_from_slice(&strtab);
    elf[off_shstr..off_shstr + shstrtab.len()].copy_from_slice(&shstrtab);

    let mut shdrs = Vec::new();
    push_elf64_shdr(&mut shdrs, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_elf64_shdr(&mut shdrs, 1, 1, 6, 0x200, 0x200, 0x100, 0, 0, 4, 0);
    push_elf64_shdr(
        &mut shdrs,
        7,
        2,
        0,
        0,
        off_sym as u64,
        symtab.len() as u64,
        3,
        1,
        8,
        24,
    );
    push_elf64_shdr(
        &mut shdrs,
        15,
        3,
        0,
        0,
        off_str as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    push_elf64_shdr(
        &mut shdrs,
        23,
        3,
        0,
        0,
        off_shstr as u64,
        shstrtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    elf[0x380..0x380 + shdrs.len()].copy_from_slice(&shdrs);
    elf
}

fn build_truncated_elf() -> Vec<u8> {
    let mut b = vec![0u8; 120];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[64 + 32..64 + 40].copy_from_slice(&8192u64.to_le_bytes());
    b
}

#[test]
fn damaged_and_obfuscated_apk_triggers_all_classifications_selftests_and_4_diagrams_e2e() {
    let dir = create_scoped_temp_dir("b20_diag_apk_e2e").unwrap();
    let apk_in = dir.path().join("faulty_demo.apk");
    let out_dir = dir.path().join("sar_out");
    let store_dir = dir.path().join("store");

    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.diag.demo">
  <application android:name=".DemoApp">
    <activity android:name=".MainActivity"/>
  </application>
</manifest>"#;
    let layout_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="match_parent">
  <Button android:id="@0x7f080001" android:text="Go"/>
</LinearLayout>"#;

    let manifest_axml = android_axml::encode_xml_to_axml(manifest_xml).unwrap();
    let layout_axml = android_axml::encode_xml_to_axml(layout_xml).unwrap();
    let elf_good_and_faulty = build_diagnostic_aarch64_elf();
    let elf_trunc = build_truncated_elf();

    {
        let mut zw = ZipWriter::new(File::create(&apk_in).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("AndroidManifest.xml", opts).unwrap();
        zw.write_all(&manifest_axml).unwrap();
        zw.start_file("res/layout/activity_main.xml", opts).unwrap();
        zw.write_all(&layout_axml).unwrap();
        zw.start_file("lib/arm64-v8a/libempty.so", opts).unwrap();
        zw.write_all(b"").unwrap();
        zw.start_file("lib/arm64-v8a/libtruncated.so", opts)
            .unwrap();
        zw.write_all(&elf_trunc).unwrap();
        zw.start_file("assets/bin/Data/sharedassets0.assets.split0", opts)
            .unwrap();
        zw.write_all(b"partial_split_0").unwrap();
        zw.start_file("classes2.dex", opts).unwrap();
        zw.write_all(&vec![0x77u8; 256]).unwrap();
        zw.start_file("lib/arm64-v8a/libbridge.so", opts).unwrap();
        zw.write_all(&elf_good_and_faulty).unwrap();
        zw.finish().unwrap();
    }

    let mut ropts = ReconstructOptions::new(apk_in.clone(), out_dir.clone(), store_dir);
    ropts.max_functions = 16;
    let prep =
        reconstruct::run_full_pipeline(&ropts).expect("run pipeline with Tier 8 diagnostics");
    assert!(prep.stage5_reconstruct.file_issues_count >= 4);
    assert!(prep.stage5_reconstruct.function_issues_count >= 2);
    assert!(prep.stage5_reconstruct.process_tests_passed >= 1);
    assert!(prep.stage5_reconstruct.process_tests_failed >= 1);
    assert_eq!(prep.stage5_reconstruct.diagrams_emitted, 4);

    let diag: SarDiagnosticsReport = serde_json::from_str(
        &fs::read_to_string(out_dir.join("diagnostics/reconstruction-diagnostics.json")).unwrap(),
    )
    .unwrap();
    assert!(diag.file_counts.empty >= 1);
    assert!(diag.file_counts.truncated >= 1);
    assert!(diag.file_counts.missing_dependency >= 1);
    assert!(diag.file_counts.undecodable >= 1);
    assert!(diag.file_counts.healthy >= 1);

    assert!(diag.function_counts.healthy >= 1);
    assert!(diag.function_counts.non_functional >= 1);
    assert!(diag.function_counts.misbehaving >= 1);
    assert!(
        diag.functions
            .iter()
            .any(|f| f.name == "broken_trap" && f.category == FunctionHealthKind::NonFunctional)
    );
    assert!(
        diag.functions
            .iter()
            .any(|f| f.name == "null_fault" && f.category == FunctionHealthKind::Misbehaving)
    );
    assert!(
        diag.process_tests
            .iter()
            .any(|t| t.status == ProcessTestStatus::Passed)
    );
    assert!(
        diag.process_tests
            .iter()
            .any(|t| t.status == ProcessTestStatus::Failed)
    );

    // Also verify obfuscated C/Java + multi-tier inheritance LineageGraph + 4 Mermaid diagram outputs
    let mut lg = LineageGraph::new();
    lg.register_class(ClassNode {
        fqn: "com.demo.BaseController".into(),
        simple_name: "BaseController".into(),
        language: "java".into(),
        super_fqn: Some("android.app.Activity".into()),
        interfaces: Vec::new(),
        direct_subclasses: Vec::new(),
        vtable_va: None,
        estimated_size: None,
        methods: Vec::new(),
        oss_deps: Vec::new(),
    });
    lg.register_class(ClassNode {
        fqn: "com.demo.AuthController".into(),
        simple_name: "AuthController".into(),
        language: "java".into(),
        super_fqn: Some("com.demo.BaseController".into()),
        interfaces: Vec::new(),
        direct_subclasses: Vec::new(),
        vtable_va: None,
        estimated_size: None,
        methods: Vec::new(),
        oss_deps: Vec::new(),
    });
    lg.finalize();

    let rich_sources = vec![(
        "AuthController".into(),
        "public class AuthController extends BaseController {\n\
           static { System.loadLibrary(\"missing_cipher\"); }\n\
           public native void signMissing();\n\
           public void obfDispatcher() { switch (_pc) { case 0: __opaque(7); break; case 1: break; } }\n\
           public void badStub() { throw new UnsupportedOperationException(); }\n\
         }\n".into(),
    )];
    let poly_out = dir.path().join("poly_diag");
    let rich_rep = sar_diagnostics::run_sar_diagnostics_and_diagrams(&SarDiagnosticsInput {
        app_name: "DiagRichApp",
        input_path: &apk_in,
        peeled: &[],
        binaries: &[],
        workspace_links: &[],
        jni_bridges: &[],
        collected_sources: &rich_sources,
        lineage: Some(&lg),
        unity: None,
        android: None,
        web: None,
        dart: None,
        state_flow: None,
        protocol: None,
        system_arch: None,
        behavioral_twin: None,
        max_functions: 16,
        output_dir: Some(&poly_out),
    })
    .unwrap();
    assert!(rich_rep.function_counts.obfuscated >= 1);
    assert!(rich_rep.function_counts.non_functional >= 2);
    assert!(rich_rep.files.iter().any(
        |f| f.category == FileIssueKind::MissingDependency && f.path.contains("missing_cipher")
    ));
    assert!(
        rich_rep
            .notifications
            .iter()
            .any(|n| n.code == "CUTS-FN-OBFUSCATED")
    );
    assert!(
        rich_rep
            .notifications
            .iter()
            .any(|n| n.code == "CUTS-FN-BROKEN")
    );
    assert!(
        rich_rep
            .notifications
            .iter()
            .any(|n| n.code == "CUTS-FLOW-BROKEN")
    );

    let ft = fs::read_to_string(poly_out.join("diagrams/feature-tree.md")).unwrap();
    let lt = fs::read_to_string(poly_out.join("diagrams/lineage-tree.md")).unwrap();
    let sa = fs::read_to_string(poly_out.join("diagrams/system-activity.md")).unwrap();
    let pf = fs::read_to_string(poly_out.join("diagrams/process-flows.md")).unwrap();
    let rp = fs::read_to_string(poly_out.join("diagnostics/DIAGNOSTIC_REPORT.md")).unwrap();

    assert!(ft.contains("```mermaid") && ft.contains("flowchart TD"));
    assert!(
        lt.contains("```mermaid") && lt.contains("AuthController") && lt.contains("BaseController")
    );
    assert!(
        sa.contains("```mermaid") && sa.contains("stateDiagram-v2") && sa.contains("flowchart TD")
    );
    assert!(
        pf.contains("```mermaid") && pf.contains("flowchart LR") && pf.contains("sequenceDiagram")
    );
    assert!(!rp.is_empty() && rp.contains("feature-tree.md"));
}

#[test]
fn cli_arch_diagnose_and_pipeline_emit_automatic_cuts_notifications_e2e() {
    let dir = create_scoped_temp_dir("b20_cli_notify_e2e").unwrap();
    let elf_path = dir.path().join("diag_sample.so");
    let out_dir = dir.path().join("cli_out");
    let store_dir = dir.path().join("store");
    fs::write(&elf_path, build_diagnostic_aarch64_elf()).unwrap();

    let cuts = PathBuf::from(env!("CARGO_BIN_EXE_cuts"));
    let out = Command::new(&cuts)
        .args(["arch-reconstruct"])
        .arg(&elf_path)
        .arg("--output")
        .arg(&out_dir)
        .arg("--store")
        .arg(&store_dir)
        .args(["--max-functions", "12"])
        .output()
        .expect("run cuts arch-reconstruct");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must remain valid JSON");
    assert_eq!(stdout_json["stage5_reconstruct"]["diagrams_emitted"], 4);

    let stderr_txt = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_txt.contains("[CUTS-NOTIFY]"),
        "stderr missing [CUTS-NOTIFY]: {stderr_txt}"
    );
    assert!(stderr_txt.contains("Process Connectivity Self-Tests:"));

    let diag_cmd = Command::new(&cuts)
        .args(["diagnose"])
        .arg(&out_dir)
        .output()
        .expect("run cuts diagnose");
    assert!(
        diag_cmd.status.success(),
        "{}",
        String::from_utf8_lossy(&diag_cmd.stderr)
    );
    let diag_out = String::from_utf8_lossy(&diag_cmd.stdout);
    assert!(diag_out.contains("[CUTS-NOTIFY]"));
    assert!(out_dir.join("diagrams/feature-tree.md").is_file());
    assert!(out_dir.join("diagrams/lineage-tree.md").is_file());
    assert!(out_dir.join("diagrams/system-activity.md").is_file());
    assert!(out_dir.join("diagrams/process-flows.md").is_file());
}

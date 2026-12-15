//! Batch 22 End-to-End Verification Suite:
//! - Read-only Split-APK bundle ingestion (`.apks` -> `base.apk` + `split_config.<abi>.apk`)
//! - Unbounded Multi-DEX global indexing & App-First priority AST scheduling (`classes2.dex` over `classes.dex`)
//! - Cross-layer JNI bridge resolution across Split APKs & `verify_build` Gate (`javac`)
//! - Container/entropy/VM-boundary diagnostics (`CUTS-SPLIT-MISSING-ABI`, `PairipVM(v2)`, `EncryptedBase64`, `ASN.1/DER`, `CUTS-VM-ENTRY`)

use std::fs::{self, File};
use std::io::Write;

use base64::Engine as _;
use cuts::android_axml;
use cuts::oss_resolver::create_scoped_temp_dir;
use cuts::reconstruct::{self, ReconstructOptions};
use cuts::sar_diagnostics::{FileIssueKind, FunctionHealthKind, SarDiagnosticsReport};
use cuts::verify_build;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn align4(pos: &mut usize) {
    while !pos.is_multiple_of(4) {
        *pos += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn write_dex_strings_and_header(
    dex: &mut [u8],
    str_vals: &[&str],
    tmap: &[u32],
    type_off: usize,
    proto_off: usize,
    num_protos: usize,
    field_off: usize,
    num_fields: usize,
    meth_off: usize,
    num_methods: usize,
    cls_off: usize,
    num_classes: usize,
    mut data_at: usize,
) -> usize {
    let data_start = data_at;
    let str_off = 0x70usize;
    for (i, s) in str_vals.iter().enumerate() {
        let at = str_off + i * 4;
        dex[at..at + 4].copy_from_slice(&(data_at as u32).to_le_bytes());
        let mut uleb = Vec::new();
        push_uleb(&mut uleb, s.encode_utf16().count() as u32);
        dex[data_at..data_at + uleb.len()].copy_from_slice(&uleb);
        data_at += uleb.len();
        dex[data_at..data_at + s.len()].copy_from_slice(s.as_bytes());
        data_at += s.len();
        dex[data_at] = 0;
        data_at += 1;
    }
    align4(&mut data_at);
    for (i, &si) in tmap.iter().enumerate() {
        let at = type_off + i * 4;
        dex[at..at + 4].copy_from_slice(&si.to_le_bytes());
    }
    dex[..8].copy_from_slice(b"dex\n039\0");
    dex[36..40].copy_from_slice(&0x70u32.to_le_bytes());
    dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    dex[56..60].copy_from_slice(&(str_vals.len() as u32).to_le_bytes());
    dex[60..64].copy_from_slice(&(str_off as u32).to_le_bytes());
    dex[64..68].copy_from_slice(&(tmap.len() as u32).to_le_bytes());
    dex[68..72].copy_from_slice(&(type_off as u32).to_le_bytes());
    dex[72..76].copy_from_slice(&(num_protos as u32).to_le_bytes());
    dex[76..80]
        .copy_from_slice(&(if num_protos == 0 { 0 } else { proto_off } as u32).to_le_bytes());
    dex[80..84].copy_from_slice(&(num_fields as u32).to_le_bytes());
    dex[84..88]
        .copy_from_slice(&(if num_fields == 0 { 0 } else { field_off } as u32).to_le_bytes());
    dex[88..92].copy_from_slice(&(num_methods as u32).to_le_bytes());
    dex[92..96]
        .copy_from_slice(&(if num_methods == 0 { 0 } else { meth_off } as u32).to_le_bytes());
    dex[96..100].copy_from_slice(&(num_classes as u32).to_le_bytes());
    dex[100..104]
        .copy_from_slice(&(if num_classes == 0 { 0 } else { cls_off } as u32).to_le_bytes());
    dex[108..112].copy_from_slice(&(data_start as u32).to_le_bytes());
    data_at
}

fn finalize_dex(dex: &mut Vec<u8>, data_start: usize, mut data_at: usize) {
    align4(&mut data_at);
    let map_off = data_at;
    dex[map_off..map_off + 4].copy_from_slice(&1u32.to_le_bytes());
    data_at += 16;
    let file_size = (data_at + 15) & !3;
    dex.truncate(file_size);
    dex[32..36].copy_from_slice(&(file_size as u32).to_le_bytes());
    dex[52..56].copy_from_slice(&(map_off as u32).to_le_bytes());
    let data_size = file_size - data_start;
    dex[104..108].copy_from_slice(&(data_size as u32).to_le_bytes());
}

fn assemble_androidx_stubs_dex() -> Vec<u8> {
    let str_vals = [
        "Landroidx/customview/Stub0;",
        "Landroidx/customview/Stub1;",
        "Landroidx/customview/Stub2;",
        "Ljava/lang/Object;",
        "V",
    ];
    let tmap = [0u32, 1, 2, 3, 4];
    let str_off = 0x70usize;
    let type_off = str_off + str_vals.len() * 4;
    let proto_off = type_off + tmap.len() * 4;
    let cls_off = proto_off;
    let mut data_at = cls_off + 3 * 32;
    align4(&mut data_at);
    let data_start = data_at;
    let mut dex = vec![0u8; 2048];
    data_at = write_dex_strings_and_header(
        &mut dex, &str_vals, &tmap, type_off, proto_off, 0, proto_off, 0, proto_off, 0, cls_off, 3,
        data_at,
    );
    for ci in 0..3usize {
        let off = cls_off + ci * 32;
        dex[off..off + 4].copy_from_slice(&(ci as u32).to_le_bytes());
        dex[off + 4..off + 8].copy_from_slice(&1u32.to_le_bytes());
        dex[off + 8..off + 12].copy_from_slice(&3u32.to_le_bytes());
        dex[off + 16..off + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    finalize_dex(&mut dex, data_start, data_at);
    dex
}

fn assemble_core_engine_dex() -> Vec<u8> {
    let str_vals = [
        "I",                                // 0
        "II",                               // 1
        "Lcom/acme/platformer/CoreEngine;", // 2
        "Ljava/lang/Object;",               // 3
        "step",                             // 4
    ];
    let tmap = [0u32, 2, 3]; // 0:I, 1:CoreEngine, 2:Object
    let str_off = 0x70usize;
    let type_off = str_off + str_vals.len() * 4;
    let proto_off = type_off + tmap.len() * 4;
    let meth_off = proto_off + 12;
    let cls_off = meth_off + 8;
    let mut data_at = cls_off + 32;
    align4(&mut data_at);
    let data_start = data_at;
    let mut dex = vec![0u8; 2048];
    data_at = write_dex_strings_and_header(
        &mut dex, &str_vals, &tmap, type_off, proto_off, 1, proto_off, 0, meth_off, 1, cls_off, 1,
        data_at,
    );
    let tl_int = data_at;
    dex[data_at..data_at + 4].copy_from_slice(&1u32.to_le_bytes());
    dex[data_at + 4..data_at + 6].copy_from_slice(&0u16.to_le_bytes());
    data_at += 8;

    dex[proto_off..proto_off + 4].copy_from_slice(&1u32.to_le_bytes());
    dex[proto_off + 4..proto_off + 8].copy_from_slice(&0u32.to_le_bytes());
    dex[proto_off + 8..proto_off + 12].copy_from_slice(&(tl_int as u32).to_le_bytes());

    dex[meth_off..meth_off + 2].copy_from_slice(&1u16.to_le_bytes());
    dex[meth_off + 2..meth_off + 4].copy_from_slice(&0u16.to_le_bytes());
    dex[meth_off + 4..meth_off + 8].copy_from_slice(&4u32.to_le_bytes());

    let class_data_off = data_at;
    let mut cd = Vec::new();
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 1);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0x0109); // public static native
    push_uleb(&mut cd, 0);
    dex[data_at..data_at + cd.len()].copy_from_slice(&cd);
    data_at += cd.len();

    dex[cls_off..cls_off + 4].copy_from_slice(&1u32.to_le_bytes());
    dex[cls_off + 4..cls_off + 8].copy_from_slice(&1u32.to_le_bytes());
    dex[cls_off + 8..cls_off + 12].copy_from_slice(&2u32.to_le_bytes());
    dex[cls_off + 16..cls_off + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    dex[cls_off + 24..cls_off + 28].copy_from_slice(&(class_data_off as u32).to_le_bytes());

    finalize_dex(&mut dex, data_start, data_at);
    dex
}

fn assemble_vm_launcher_dex() -> Vec<u8> {
    let str_vals = [
        "LLL",                          // 0
        "Lcom/pairip/StartupLauncher;", // 1
        "Lcom/pairip/VMRunner;",        // 2
        "Ljava/lang/Object;",           // 3
        "Ljava/lang/String;",           // 4
        "V",                            // 5
        "[Ljava/lang/Object;",          // 6
        "ab12cd34ef56gh78",             // 7
        "invoke",                       // 8
        "launch",                       // 9
    ];
    let tmap = [1u32, 2, 3, 4, 5, 6]; // 0:Launcher, 1:VMRunner, 2:Object, 3:String, 4:V, 5:[Object
    let str_off = 0x70usize;
    let type_off = str_off + str_vals.len() * 4;
    let proto_off = type_off + tmap.len() * 4;
    let meth_off = proto_off + 2 * 12;
    let cls_off = meth_off + 2 * 8;
    let mut data_at = cls_off + 32;
    align4(&mut data_at);
    let data_start = data_at;
    let mut dex = vec![0u8; 2048];
    data_at = write_dex_strings_and_header(
        &mut dex, &str_vals, &tmap, type_off, proto_off, 2, proto_off, 0, meth_off, 2, cls_off, 1,
        data_at,
    );

    let tl_str_arr = data_at;
    dex[data_at..data_at + 4].copy_from_slice(&2u32.to_le_bytes());
    dex[data_at + 4..data_at + 6].copy_from_slice(&3u16.to_le_bytes());
    dex[data_at + 6..data_at + 8].copy_from_slice(&5u16.to_le_bytes());
    data_at += 8;

    // Proto 0: ()V, Proto 1: (String, Object[])Object
    dex[proto_off..proto_off + 4].copy_from_slice(&5u32.to_le_bytes());
    dex[proto_off + 4..proto_off + 8].copy_from_slice(&4u32.to_le_bytes());
    let p1 = proto_off + 12;
    dex[p1..p1 + 4].copy_from_slice(&0u32.to_le_bytes());
    dex[p1 + 4..p1 + 8].copy_from_slice(&2u32.to_le_bytes());
    dex[p1 + 8..p1 + 12].copy_from_slice(&(tl_str_arr as u32).to_le_bytes());

    // Method 0: Launcher.launch()V, Method 1: VMRunner.invoke(String, Object[])Object
    dex[meth_off..meth_off + 2].copy_from_slice(&0u16.to_le_bytes());
    dex[meth_off + 2..meth_off + 4].copy_from_slice(&0u16.to_le_bytes());
    dex[meth_off + 4..meth_off + 8].copy_from_slice(&9u32.to_le_bytes());
    let m1 = meth_off + 8;
    dex[m1..m1 + 2].copy_from_slice(&1u16.to_le_bytes());
    dex[m1 + 2..m1 + 4].copy_from_slice(&1u16.to_le_bytes());
    dex[m1 + 4..m1 + 8].copy_from_slice(&8u32.to_le_bytes());

    align4(&mut data_at);
    let code_off = data_at;
    let units: [u16; 7] = [
        0x001a, 7,      // const-string v0, "ab12cd34ef56gh78"
        0x0112, // const/4 v1, 0
        0x2071, 1, 0x0010, // invoke-static {v0, v1}, VMRunner.invoke
        0x000e, // return-void
    ];
    dex[data_at..data_at + 2].copy_from_slice(&2u16.to_le_bytes());
    dex[data_at + 2..data_at + 4].copy_from_slice(&0u16.to_le_bytes());
    dex[data_at + 4..data_at + 6].copy_from_slice(&2u16.to_le_bytes());
    dex[data_at + 12..data_at + 16].copy_from_slice(&(units.len() as u32).to_le_bytes());
    data_at += 16;
    for &u in &units {
        dex[data_at..data_at + 2].copy_from_slice(&u.to_le_bytes());
        data_at += 2;
    }

    let class_data_off = data_at;
    let mut cd = Vec::new();
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 1);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0x0009); // public static
    push_uleb(&mut cd, code_off as u32);
    dex[data_at..data_at + cd.len()].copy_from_slice(&cd);
    data_at += cd.len();

    dex[cls_off..cls_off + 4].copy_from_slice(&0u32.to_le_bytes());
    dex[cls_off + 4..cls_off + 8].copy_from_slice(&1u32.to_le_bytes());
    dex[cls_off + 8..cls_off + 12].copy_from_slice(&2u32.to_le_bytes());
    dex[cls_off + 16..cls_off + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    dex[cls_off + 24..cls_off + 28].copy_from_slice(&(class_data_off as u32).to_le_bytes());

    finalize_dex(&mut dex, data_start, data_at);
    dex
}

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

fn build_aarch64_jni_elf(sym_name: &str) -> Vec<u8> {
    let mut elf = vec![0u8; 4096];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x200u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[40..48].copy_from_slice(&0x380u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&5u16.to_le_bytes());
    elf[62..64].copy_from_slice(&4u16.to_le_bytes());

    let p = 64usize;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&4096u64.to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // 0x200: add w0, w2, #1; ret
    elf[0x200..0x204].copy_from_slice(&0x1100_0440u32.to_le_bytes());
    elf[0x204..0x208].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let mut strtab = vec![0u8];
    let mut symtab = Vec::new();
    push_elf64_sym(&mut symtab, &mut strtab, "", 0, 0, 0, 0);
    push_elf64_sym(&mut symtab, &mut strtab, sym_name, 0x200, 8, 1, 0x12);

    let shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let off_sym = 0x600usize;
    let off_str = 0x800usize;
    let off_shstr = 0xa00usize;
    elf[off_sym..off_sym + symtab.len()].copy_from_slice(&symtab);
    elf[off_str..off_str + strtab.len()].copy_from_slice(&strtab);
    elf[off_shstr..off_shstr + shstrtab.len()].copy_from_slice(&shstrtab);

    let mut shdrs = Vec::new();
    push_elf64_shdr(&mut shdrs, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_elf64_shdr(&mut shdrs, 1, 1, 6, 0x200, 0x200, 0x20, 0, 0, 4, 0);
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

#[test]
fn split_apks_bundle_multidex_app_first_and_jni_stitching() {
    let dir = create_scoped_temp_dir("b22_split_bundle_e2e").unwrap();
    let base_apk = dir.path().join("base.apk");
    let split_apk = dir.path().join("split_config.arm64_v8a.apk");
    let bundle_apks = dir.path().join("bundle.apks");
    let out_dir = dir.path().join("sar_ws");
    let store_dir = dir.path().join("store");

    let base_manifest = android_axml::encode_xml_to_axml(
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.platformer.app">
  <application android:label="Platformer"/>
</manifest>"#,
    )
    .unwrap();
    let split_manifest = android_axml::encode_xml_to_axml(
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.platformer.app" android:split="config.arm64_v8a"/>"#,
    )
    .unwrap();

    let dex1 = assemble_androidx_stubs_dex();
    let dex2 = assemble_core_engine_dex();
    let elf = build_aarch64_jni_elf("Java_com_acme_platformer_CoreEngine_step");

    let zip_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    {
        let mut zw = ZipWriter::new(File::create(&base_apk).unwrap());
        zw.start_file("AndroidManifest.xml", zip_opts).unwrap();
        zw.write_all(&base_manifest).unwrap();
        zw.start_file("classes.dex", zip_opts).unwrap();
        zw.write_all(&dex1).unwrap();
        zw.start_file("classes2.dex", zip_opts).unwrap();
        zw.write_all(&dex2).unwrap();
        zw.finish().unwrap();
    }
    {
        let mut zw = ZipWriter::new(File::create(&split_apk).unwrap());
        zw.start_file("AndroidManifest.xml", zip_opts).unwrap();
        zw.write_all(&split_manifest).unwrap();
        zw.start_file("lib/arm64-v8a/libengine_demo.so", zip_opts)
            .unwrap();
        zw.write_all(&elf).unwrap();
        zw.finish().unwrap();
    }
    {
        let mut zw = ZipWriter::new(File::create(&bundle_apks).unwrap());
        zw.start_file("split_config.arm64_v8a.apk", zip_opts)
            .unwrap();
        zw.write_all(&fs::read(&split_apk).unwrap()).unwrap();
        zw.start_file("base.apk", zip_opts).unwrap();
        zw.write_all(&fs::read(&base_apk).unwrap()).unwrap();
        zw.finish().unwrap();
    }

    let mut ropts = ReconstructOptions::new(bundle_apks, out_dir.clone(), store_dir);
    ropts.max_functions = 1;
    let rep = reconstruct::reconstruct_project(&ropts).expect("reconstruct split .apks");
    assert_eq!(rep.native_binary_count, 1);
    assert!(rep.jni_bridges_count >= 1, "expected JNI bridge: {rep:?}");
    assert!(
        rep.lineage_classes >= 4,
        "expected both DEXs indexed globally (got {})",
        rep.lineage_classes
    );
    let core_java = out_dir.join("java/com/acme/platformer/CoreEngine.java");
    assert!(
        core_java.is_file(),
        "App-First scheduler must prioritize CoreEngine.java in classes2.dex over androidx in classes.dex"
    );
    let core_src = fs::read_to_string(&core_java).unwrap();
    assert!(core_src.contains("libengine_demo.so"), "{core_src}");

    let vrep = verify_build::verify_workspace_build(&out_dir).unwrap();
    assert_eq!(vrep.status, "ok", "{vrep:?}");
}

#[test]
fn split_missing_abi_pairip_vm_and_encrypted_asset_diagnostics() {
    let dir = create_scoped_temp_dir("b22_diag_containers_e2e").unwrap();
    let apk_in = dir.path().join("base_only.apk");
    let out_dir = dir.path().join("sar_ws");
    let store_dir = dir.path().join("store");

    let base_manifest = android_axml::encode_xml_to_axml(
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.vmdemo" android:requiredSplitTypes="base__abi,base__density">
  <application android:label="VmDemo"/>
</manifest>"#,
    )
    .unwrap();

    let launcher_dex = assemble_vm_launcher_dex();
    let mut iap_blob = b"\x00IAP\x02\x00\x00\x00".to_vec();
    iap_blob.extend_from_slice(&vec![0x5au8; 256]);

    let mut raw_cipher = Vec::with_capacity(300);
    let mut seed: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..300 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        raw_cipher.push((seed >> 56) as u8);
    }
    let enc_b64 = base64::engine::general_purpose::STANDARD
        .encode(&raw_cipher)
        .into_bytes();

    let mut der_pub = vec![0x30u8, 0x10u8];
    der_pub.extend_from_slice(&[0x04u8; 16]);

    {
        let zip_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let mut zw = ZipWriter::new(File::create(&apk_in).unwrap());
        zw.start_file("AndroidManifest.xml", zip_opts).unwrap();
        zw.write_all(&base_manifest).unwrap();
        zw.start_file("classes.dex", zip_opts).unwrap();
        zw.write_all(&launcher_dex).unwrap();
        zw.start_file("assets/ab12cd34ef56gh78", zip_opts).unwrap();
        zw.write_all(&iap_blob).unwrap();
        zw.start_file("assets/payload_release.bin", zip_opts)
            .unwrap();
        zw.write_all(&enc_b64).unwrap();
        zw.start_file("assets/pubk.bin", zip_opts).unwrap();
        zw.write_all(&der_pub).unwrap();
        zw.finish().unwrap();
    }

    let mut ropts = ReconstructOptions::new(apk_in, out_dir.clone(), store_dir);
    ropts.max_functions = 16;
    let _ = reconstruct::reconstruct_project(&ropts).expect("reconstruct base_only.apk");

    let diag: SarDiagnosticsReport = serde_json::from_str(
        &fs::read_to_string(out_dir.join("diagnostics/reconstruction-diagnostics.json")).unwrap(),
    )
    .unwrap();

    assert!(
        diag.notifications
            .iter()
            .any(|n| n.code == "CUTS-SPLIT-MISSING-ABI"),
        "expected CUTS-SPLIT-MISSING-ABI notification: {:?}",
        diag.notifications
    );
    assert!(
        diag.notifications.iter().any(|n| n.code == "CUTS-VM-ENTRY"),
        "expected CUTS-VM-ENTRY notification: {:?}",
        diag.notifications
    );
    assert!(
        diag.files
            .iter()
            .any(|f| f.path == "assets/ab12cd34ef56gh78"
                && f.detected_format == "PairipVM(v2)"
                && f.category == FileIssueKind::Undecodable),
        "{:?}",
        diag.files
    );
    assert!(
        diag.files
            .iter()
            .any(|f| f.path == "assets/payload_release.bin"
                && f.detected_format == "EncryptedBase64"
                && f.category == FileIssueKind::Undecodable),
        "{:?}",
        diag.files
    );
    assert!(
        diag.files.iter().any(|f| f.path == "assets/pubk.bin"
            && f.detected_format == "ASN.1/DER"
            && f.category == FileIssueKind::Healthy),
        "{:?}",
        diag.files
    );
    assert!(
        diag.functions.iter().any(|fnr| {
            fnr.name == "launch"
                && fnr.category == FunctionHealthKind::Obfuscated
                && fnr
                    .evidence
                    .iter()
                    .any(|e| e.contains("[virtualized-entry: ab12cd34ef56gh78]"))
        }),
        "{:?}",
        diag.functions
    );
}

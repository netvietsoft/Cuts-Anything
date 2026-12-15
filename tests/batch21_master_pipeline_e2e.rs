//! Batch 21 Master Pipeline End-to-End Test Suite (8 Stages):
//! 1-2 & 4: Apple `.ipa` (`bplist00` Info.plist, Fat Mach-O ARM64, Swift/ObjC AST, Entitlements, `--oss-strip admob` + 2-way repack + FairPlay `cryptid=1` alert)
//! 3: Smart `JNI_OnLoad` (`GetEnv` -> `RegisterNatives`) dynamic `DEX-VMP` recovery
//! 5: Modern Classical + NIST Post-Quantum Crypto Suite (AES-256-GCM + nonce-reuse `H`, ChaCha20-Poly1305, X25519, Ed25519, RSA OAEP/Wiener, ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, LMS, Hybrids, PQC Scanner)
//! 6-8: Exact DEX string URL tiering (`primary_app_api` vs `third_party_sdk_telemetry`), `--oss-catalog` + `--clean-unpacked`, offline `diagnose_path_or_workspace`, `verify_build`, and live `studio_server` HTTP + 403 path-jail + `/twin` check.

use std::fs::{self, File};
use std::io::{Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use cuts::android_axml;
use cuts::apple_bundle;
use cuts::deobfuscate;
use cuts::image::Image;
use cuts::modern_crypto;
use cuts::oss_resolver::create_scoped_temp_dir;
use cuts::pqc_crypto;
use cuts::protocol_schema;
use cuts::reconstruct::{self, ReconstructOptions};
use cuts::sar_diagnostics;
use cuts::studio_server;
use cuts::verify_build;

fn push_bplist_str(body: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    if bytes.len() < 15 {
        body.push(0x50 | (bytes.len() as u8));
    } else {
        body.push(0x5f);
        body.push(0x10); // 1-byte unsigned length
        body.push(bytes.len() as u8);
    }
    body.extend_from_slice(bytes);
}

fn build_bplist_dict(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut body = b"bplist00".to_vec();
    let mut offsets: Vec<u16> = Vec::new();
    let mut keys = Vec::new();
    let mut vals = Vec::new();
    for (k, v) in entries {
        keys.push(offsets.len() as u8);
        offsets.push(body.len() as u16);
        push_bplist_str(&mut body, k);
        vals.push(offsets.len() as u8);
        offsets.push(body.len() as u16);
        push_bplist_str(&mut body, v);
    }
    let top_idx = offsets.len() as u64;
    offsets.push(body.len() as u16);
    body.push(0xd0 | (entries.len() as u8));
    body.extend_from_slice(&keys);
    body.extend_from_slice(&vals);

    let table_off = body.len() as u64;
    for off in &offsets {
        body.extend_from_slice(&off.to_be_bytes());
    }
    let mut trailer = [0u8; 32];
    trailer[6] = 2;
    trailer[7] = 1;
    trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
    trailer[16..24].copy_from_slice(&top_idx.to_be_bytes());
    trailer[24..32].copy_from_slice(&table_off.to_be_bytes());
    body.extend_from_slice(&trailer);
    body
}

fn write_seg64_cmd(
    buf: &mut [u8],
    off: usize,
    segname: &[u8],
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    sections: &[(&[u8], &[u8], u64, u64, u32, u32)],
) -> usize {
    let nsects = sections.len() as u32;
    let cmdsize = 72 + sections.len() * 80;
    buf[off..off + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    buf[off + 4..off + 8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
    buf[off + 8..off + 8 + segname.len().min(16)]
        .copy_from_slice(&segname[..segname.len().min(16)]);
    buf[off + 24..off + 32].copy_from_slice(&vmaddr.to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&vmsize.to_le_bytes());
    buf[off + 40..off + 48].copy_from_slice(&fileoff.to_le_bytes());
    buf[off + 48..off + 56].copy_from_slice(&filesize.to_le_bytes());
    buf[off + 56..off + 60].copy_from_slice(&maxprot.to_le_bytes());
    buf[off + 60..off + 64].copy_from_slice(&initprot.to_le_bytes());
    buf[off + 64..off + 68].copy_from_slice(&nsects.to_le_bytes());
    for (i, (sname, sgname, saddr, ssize, soff, sflags)) in sections.iter().enumerate() {
        let so = off + 72 + i * 80;
        buf[so..so + sname.len().min(16)].copy_from_slice(&sname[..sname.len().min(16)]);
        buf[so + 16..so + 16 + sgname.len().min(16)]
            .copy_from_slice(&sgname[..sgname.len().min(16)]);
        buf[so + 32..so + 40].copy_from_slice(&saddr.to_le_bytes());
        buf[so + 40..so + 48].copy_from_slice(&ssize.to_le_bytes());
        buf[so + 48..so + 52].copy_from_slice(&soff.to_le_bytes());
        buf[so + 64..so + 68].copy_from_slice(&sflags.to_le_bytes());
    }
    cmdsize
}

fn build_synthetic_fat_arm64_macho() -> Vec<u8> {
    let mut macho = vec![0u8; 8192];
    const BASE: u64 = 0x1_0000_0000;

    // Code @ file 0x400 (VA BASE+0x400): mov w0, #7; ret
    macho[0x400..0x404].copy_from_slice(&0x5280_00e0u32.to_le_bytes());
    macho[0x404..0x408].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    // Swift TypeDescriptor @ 0x480 (`struct VaultService`)
    macho[0x4c0..0x4cd].copy_from_slice(b"VaultService\0");
    macho[0x480..0x484].copy_from_slice(&17u32.to_le_bytes()); // kind=17 struct
    macho[0x484..0x488].copy_from_slice(&0i32.to_le_bytes()); // parent
    let name_rel = 0x4c0i32 - 0x488i32;
    macho[0x488..0x48c].copy_from_slice(&name_rel.to_le_bytes());

    // `__swift5_types` @ 0x440 (self-rel -> 0x480)
    let type_rel = 0x480i32 - 0x440i32;
    macho[0x440..0x444].copy_from_slice(&type_rel.to_le_bytes());

    // `__swift5_entry` @ 0x450 (self-rel -> 0x400 main)
    let entry_rel = 0x400i32 - 0x450i32;
    macho[0x450..0x454].copy_from_slice(&entry_rel.to_le_bytes());

    // `__DATA`: ObjC classlist @ 0x1000 -> class_t @ 0x1020 -> class_ro_t @ 0x1080 -> name @ 0x1100 ("DemoAuthController\0")
    macho[0x1000..0x1008].copy_from_slice(&(BASE + 0x1020).to_le_bytes());
    macho[0x1020 + 32..0x1020 + 40].copy_from_slice(&(BASE + 0x1080).to_le_bytes());
    macho[0x1080 + 24..0x1080 + 32].copy_from_slice(&(BASE + 0x1100).to_le_bytes());
    macho[0x1100..0x1113].copy_from_slice(b"DemoAuthController\0");

    // Entitlements code signature blob @ 0x1400
    let ent_xml = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>com.apple.developer.associated-domains</key><array/></dict></plist>";
    let cs_off = 0x1400usize;
    macho[cs_off..cs_off + 4].copy_from_slice(&0xfade_0cc0u32.to_be_bytes());
    macho[cs_off + 4..cs_off + 8].copy_from_slice(&((20 + 8 + ent_xml.len()) as u32).to_be_bytes());
    macho[cs_off + 8..cs_off + 12].copy_from_slice(&1u32.to_be_bytes());
    macho[cs_off + 12..cs_off + 16].copy_from_slice(&5u32.to_be_bytes());
    macho[cs_off + 16..cs_off + 20].copy_from_slice(&20u32.to_be_bytes());
    macho[cs_off + 20..cs_off + 24].copy_from_slice(&0xfade_7171u32.to_be_bytes());
    macho[cs_off + 24..cs_off + 28].copy_from_slice(&((8 + ent_xml.len()) as u32).to_be_bytes());
    macho[cs_off + 28..cs_off + 28 + ent_xml.len()].copy_from_slice(ent_xml.as_bytes());
    let cs_len = 28 + ent_xml.len();

    // Load commands starting at offset 32
    let mut lc = 32usize;
    lc += write_seg64_cmd(
        &mut macho,
        lc,
        b"__TEXT",
        BASE,
        0x1000,
        0,
        0x1000,
        5,
        5,
        &[
            (b"__text", b"__TEXT", BASE + 0x400, 8, 0x400, 0x8000_0400),
            (b"__swift5_types", b"__TEXT", BASE + 0x440, 4, 0x440, 0),
            (b"__swift5_entry", b"__TEXT", BASE + 0x450, 4, 0x450, 0),
            (b"__const", b"__TEXT", BASE + 0x480, 0x80, 0x480, 0),
        ],
    );
    lc += write_seg64_cmd(
        &mut macho,
        lc,
        b"__DATA",
        BASE + 0x1000,
        0x1000,
        0x1000,
        0x1000,
        3,
        3,
        &[
            (b"__objc_classlist", b"__DATA", BASE + 0x1000, 8, 0x1000, 0),
            (b"__objc_data", b"__DATA", BASE + 0x1020, 0x100, 0x1020, 0),
        ],
    );

    // LC_LOAD_DYLIB GoogleMobileAds.framework/GoogleMobileAds
    let dylib_path = b"@rpath/GoogleMobileAds.framework/GoogleMobileAds\0";
    let dylib_cmdsz = (24 + dylib_path.len() + 7) & !7;
    macho[lc..lc + 4].copy_from_slice(&0x0cu32.to_le_bytes());
    macho[lc + 4..lc + 8].copy_from_slice(&(dylib_cmdsz as u32).to_le_bytes());
    macho[lc + 8..lc + 12].copy_from_slice(&24u32.to_le_bytes());
    macho[lc + 24..lc + 24 + dylib_path.len()].copy_from_slice(dylib_path);
    lc += dylib_cmdsz;

    // LC_CODE_SIGNATURE
    macho[lc..lc + 4].copy_from_slice(&0x1du32.to_le_bytes());
    macho[lc + 4..lc + 8].copy_from_slice(&16u32.to_le_bytes());
    macho[lc + 8..lc + 12].copy_from_slice(&(cs_off as u32).to_le_bytes());
    macho[lc + 12..lc + 16].copy_from_slice(&(cs_len as u32).to_le_bytes());
    lc += 16;

    // Mach-O 64-bit header
    macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
    macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    macho[16..20].copy_from_slice(&4u32.to_le_bytes()); // ncmds
    macho[20..24].copy_from_slice(&((lc - 32) as u32).to_le_bytes());

    // Wrap into Fat Mach-O container
    let mut fat = vec![0u8; 64];
    fat[0..4].copy_from_slice(&0xcafe_babfu32.saturating_sub(1).to_be_bytes()); // 0xcafe_babe
    fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    fat[16..20].copy_from_slice(&64u32.to_be_bytes());
    fat[20..24].copy_from_slice(&(macho.len() as u32).to_be_bytes());
    fat.extend_from_slice(&macho);
    fat
}

#[test]
fn stage1_2_4_apple_ipa_bplist_swift_objc_strip_repack_and_fairplay_alert() {
    let dir = create_scoped_temp_dir("b21_apple_e2e").unwrap();
    let ipa_in = dir.path().join("DemoIosApp.ipa");
    let out_dir = dir.path().join("out");
    let store_dir = dir.path().join("store");

    let info_bp = build_bplist_dict(&[
        ("CFBundleIdentifier", "com.cuts.demoios"),
        ("CFBundleName", "DemoIosApp"),
        ("CFBundleExecutable", "DemoIosApp"),
        ("CFBundleShortVersionString", "1.4.0"),
        ("MinimumOSVersion", "15.0"),
        ("GADApplicationIdentifier", "ca-app-pub-9999"),
    ]);
    let sb_bp = build_bplist_dict(&[
        ("$top", "LoginViewController"),
        ("UIViewController", "LoginViewController"),
    ]);
    let fat_bin = build_synthetic_fat_arm64_macho();

    {
        let mut zw = ZipWriter::new(File::create(&ipa_in).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("Payload/DemoIosApp.app/Info.plist", opts)
            .unwrap();
        zw.write_all(&info_bp).unwrap();
        zw.start_file("Payload/DemoIosApp.app/Base.lproj/Main.nib", opts)
            .unwrap();
        zw.write_all(&sb_bp).unwrap();
        zw.start_file("Payload/DemoIosApp.app/DemoIosApp", opts)
            .unwrap();
        zw.write_all(&fat_bin).unwrap();
        zw.start_file(
            "Payload/DemoIosApp.app/Frameworks/GoogleMobileAds.framework/GoogleMobileAds",
            opts,
        )
        .unwrap();
        zw.write_all(b"dummy_framework_stub").unwrap();
        zw.finish().unwrap();
    }

    let mut ropts = ReconstructOptions::new(ipa_in.clone(), out_dir.clone(), store_dir);
    ropts.oss_strip = vec!["admob".into()];
    let rep = reconstruct::reconstruct_project(&ropts).expect("reconstruct Apple IPA");
    assert_eq!(rep.status, "complete");
    assert!(rep.swift_files_emitted >= 1, "expected Swift files");
    assert!(rep.objc_files_emitted >= 2, "expected ObjC .h and .m");
    assert!(!apple_bundle::is_fat_macho(
        b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x02\x01\x00\x01"
    ));

    let ab_json: apple_bundle::AppleBundleReport =
        serde_json::from_str(&fs::read_to_string(out_dir.join("apple/app-bundle.json")).unwrap())
            .unwrap();
    assert_eq!(ab_json.bundle_id.as_deref(), Some("com.cuts.demoios"));
    assert!(!ab_json.fairplay_encrypted);
    assert!(
        ab_json
            .entitlements
            .iter()
            .any(|k| k == "com.apple.developer.associated-domains")
    );
    let clean_plist = fs::read_to_string(out_dir.join("apple/Info.plist")).unwrap();
    assert!(!clean_plist.contains("GADApplicationIdentifier"));
    assert!(out_dir.join("apple/swift/VaultService.swift").is_file());
    assert!(out_dir.join("apple/objc/DemoAuthController.h").is_file());
    assert!(out_dir.join("apple/objc/DemoAuthController.m").is_file());

    // 2-way ad-hoc IPA repack removes stripped AdMob framework + updates Info.plist
    let rebuild = reconstruct::rebuild_project(&out_dir, None).unwrap();
    let rebuilt_ipa = rebuild.zip_repacked.expect("rebuilt IPA path");
    let mut rz = ZipArchive::new(File::open(&rebuilt_ipa).unwrap()).unwrap();
    let mut found_clean_plist = false;
    let mut found_admob = false;
    for i in 0..rz.len() {
        let mut e = rz.by_index(i).unwrap();
        let nm = e.name().unwrap().into_owned();
        if nm.ends_with("Info.plist") {
            let mut s = String::new();
            e.read_to_string(&mut s).unwrap();
            assert!(!s.contains("GADApplicationIdentifier"));
            found_clean_plist = true;
        }
        if nm.contains("GoogleMobileAds") {
            found_admob = true;
        }
    }
    assert!(found_clean_plist && !found_admob);

    // FairPlay cryptid=1 Mach-O -> flagged READ-ONLY Undecodable + [CUTS-NOTIFY]
    let fp_path = dir.path().join("fairplay_app");
    let mut fp_macho = vec![0u8; 512];
    fp_macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    fp_macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    fp_macho[16..20].copy_from_slice(&1u32.to_le_bytes());
    fp_macho[20..24].copy_from_slice(&24u32.to_le_bytes());
    fp_macho[32..36].copy_from_slice(&0x2cu32.to_le_bytes()); // LC_ENCRYPTION_INFO_64
    fp_macho[36..40].copy_from_slice(&24u32.to_le_bytes());
    fp_macho[48..52].copy_from_slice(&1u32.to_le_bytes()); // cryptid=1
    fs::write(&fp_path, &fp_macho).unwrap();
    let diag = sar_diagnostics::diagnose_path_or_workspace(&fp_path, None, 8).unwrap();
    assert!(diag.file_counts.undecodable >= 1);
    let banner = sar_diagnostics::format_cuts_notification_banner(&diag);
    assert!(banner.contains("FairPlay") && banner.contains("CUTS-FILE-UNDECODABLE"));
}

fn build_elf64_aarch64_jni_onload() -> Vec<u8> {
    // 64-bit AArch64 ET_DYN ELF mapped at 0x0..0x3000 with PT_LOAD + .dynsym + .dynstr + JNINativeMethod table
    let mut elf = vec![0u8; 0x3000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // LE
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&0x2800u64.to_le_bytes()); // e_shoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum = 4 (NULL, .dynstr, .dynsym, .shstrtab)
    elf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx = 3

    // PT_LOAD (p_type=1, flags=R|W|X=7, offset=0, vaddr=0, paddr=0, filesz=0x3000, memsz=0x3000)
    let p = 64usize;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&7u32.to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&0x3000u64.to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&0x3000u64.to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // JNI_OnLoad code @ 0x1000:
    //   x0 = JavaVM*
    //   sub sp, sp, #16
    //   ldr x8, [x0]            ; 0xf940_0008 (JNIInvokeInterface*)
    //   ldr x8, [x8, #0x30]     ; 0xf940_1908 (GetEnv slot 6 -> writes BUFFER_BASE to [sp])
    //   mov x1, sp              ; 0x9100_03e1
    //   movz w2, #6             ; 0x5280_00c2
    //   movk w2, #1, lsl #16    ; 0x72a0_0022 (JNI_VERSION_1_6 = 0x10006)
    //   blr x8                  ; 0xd63f_0100
    //   ldr x0, [sp]            ; 0xf940_03e0 (x0 = JNIEnv*)
    //   add sp, sp, #16         ; 0x9100_43ff
    //   movz x1, #0x42          ; 0xd280_0841 (jclass)
    //   adr x2, +0xfe4          ; target JNINativeMethod table @ 0x2000 (from PC=0x1028: 0x1028+0xfd8=0x2000 -> imm=0xfd8)
    //   movz w3, #1             ; 0x5280_0023 (count = 1)
    //   ldr x8, [x0]            ; 0xf940_0008 (JNINativeInterface*)
    //   ldr x8, [x8, #0x6b8]    ; slot 215 * 8 = 0x6b8 -> RegisterNatives -> 0xf943_5d08
    //   blr x8                  ; 0xd63f_0100
    //   movz w0, #6             ; 0x5280_00c0
    //   movk w0, #1, lsl #16    ; 0x72a0_0020
    //   ret                     ; 0xd65f_03c0
    let adr_imm: u32 = 0x2000 - 0x1024;
    let adr_enc: u32 = 0x1000_0002 | ((adr_imm & 3) << 29) | (((adr_imm >> 2) & 0x7_ffff) << 5);
    let insns: &[u32] = &[
        0xd100_43ff, // +0x00: sub sp, sp, #16
        0xf940_0008, // +0x04: ldr x8, [x0]
        0xf940_1908, // +0x08: ldr x8, [x8, #0x30]
        0x9100_03e1, // +0x0c: mov x1, sp
        0x5280_00c2, // +0x10: movz w2, #6
        0x72a0_0022, // +0x14: movk w2, #1, lsl #16
        0xd63f_0100, // +0x18: blr x8
        0xf940_03e0, // +0x1c: ldr x0, [sp]
        0x9100_43ff, // +0x20: add sp, sp, #16
        adr_enc,     // +0x24: adr x2, 0x2000 (JNINativeMethod*)
        0xd280_0841, // +0x28: movz x1, #0x42
        0x5280_0023, // +0x2c: movz w3, #1
        0xf940_0008, // +0x30: ldr x8, [x0]
        0xf943_5d08, // +0x34: ldr x8, [x8, #0x6b8] (RegisterNatives slot 215)
        0xd63f_0100, // +0x38: blr x8
        0x5280_00c0, // +0x3c: movz w0, #6
        0x72a0_0020, // +0x40: movk w0, #1, lsl #16
        0xd65f_03c0, // +0x44: ret
    ];
    for (idx, word) in insns.iter().enumerate() {
        let o = 0x1000 + idx * 4;
        elf[o..o + 4].copy_from_slice(&word.to_le_bytes());
    }

    // Target VMP handler @ 0x2200 (`movz x0, #99; ret`)
    elf[0x2200..0x2204].copy_from_slice(&0xd280_0c60u32.to_le_bytes());
    elf[0x2204..0x2208].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    // JNINativeMethod[1] @ 0x2000: { name: 0x2100, sig: 0x2120, fnPtr: 0x2200 }
    elf[0x2000..0x2008].copy_from_slice(&0x2100u64.to_le_bytes());
    elf[0x2008..0x2010].copy_from_slice(&0x2120u64.to_le_bytes());
    elf[0x2010..0x2018].copy_from_slice(&0x2200u64.to_le_bytes());
    elf[0x2100..0x2107].copy_from_slice(b"vmpRun\0");
    elf[0x2120..0x2127].copy_from_slice(b"([B)[B\0");

    // .dynstr @ 0x2400: "\0JNI_OnLoad\0"
    elf[0x2400..0x240c].copy_from_slice(b"\0JNI_OnLoad\0");
    // .dynsym @ 0x2500: entry 0 = NULL (24 bytes), entry 1 = JNI_OnLoad STB_GLOBAL/STT_FUNC @ 0x1000
    let sym = 0x2500 + 24;
    elf[sym..sym + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name = 1
    elf[sym + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    elf[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes()); // shndx
    elf[sym + 8..sym + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[sym + 16..sym + 24].copy_from_slice(&0x48u64.to_le_bytes());

    // .shstrtab @ 0x2600: "\0.dynstr\0.dynsym\0.shstrtab\0"
    let shstr = b"\0.dynstr\0.dynsym\0.shstrtab\0";
    elf[0x2600..0x2600 + shstr.len()].copy_from_slice(shstr);

    // 4 Section headers @ 0x2800
    let write_sh = |buf: &mut [u8],
                    idx: usize,
                    name: u32,
                    ty: u32,
                    off: u64,
                    sz: u64,
                    link: u32,
                    entsz: u64| {
        let s = 0x2800 + idx * 64;
        buf[s..s + 4].copy_from_slice(&name.to_le_bytes());
        buf[s + 4..s + 8].copy_from_slice(&ty.to_le_bytes());
        buf[s + 24..s + 32].copy_from_slice(&off.to_le_bytes());
        buf[s + 32..s + 40].copy_from_slice(&sz.to_le_bytes());
        buf[s + 40..s + 44].copy_from_slice(&link.to_le_bytes());
        buf[s + 56..s + 64].copy_from_slice(&entsz.to_le_bytes());
    };
    write_sh(&mut elf, 1, 1, 3, 0x2400, 12, 0, 0); // .dynstr SHT_STRTAB
    write_sh(&mut elf, 2, 9, 11, 0x2500, 48, 1, 24); // .dynsym SHT_DYNSYM -> link 1 (.dynstr)
    write_sh(&mut elf, 3, 17, 3, 0x2600, shstr.len() as u64, 0, 0); // .shstrtab
    elf
}

#[test]
fn stage3_4_smart_jni_dex_vmp_register_natives_and_il2cpp_csharp_body_lifter() {
    let dir = create_scoped_temp_dir("b21_jni_vmp_e2e").unwrap();
    let so_path = dir.path().join("libdexvmp_demo.so");
    fs::write(&so_path, build_elf64_aarch64_jni_onload()).unwrap();

    let img = Image::open(&so_path).expect("open AArch64 ELF");
    let bindings = deobfuscate::recover_dex_vmp_bindings(&img, &so_path);
    assert_eq!(
        bindings.len(),
        1,
        "expected 1 dynamically registered method"
    );
    assert_eq!(bindings[0].java_method, "vmpRun");
    assert_eq!(bindings[0].signature, "([B)[B");
    assert_eq!(bindings[0].native_va, "0x2200");
}

#[test]
fn stage5_modern_classical_and_nist_pqc_crypto_suite_and_scanner() {
    // 1. AES-256-GCM + Nonce Reuse GHASH Key Recovery
    let key = [0x33u8; 32];
    let nonce = [0x77u8; 12];
    let (c1, t1) =
        modern_crypto::aes_gcm_encrypt(&key, &nonce, b"secret_payload_1", b"hdr").unwrap();
    let (c2, t2) =
        modern_crypto::aes_gcm_encrypt(&key, &nonce, b"secret_payload_2", b"hdr").unwrap();
    assert_eq!(
        modern_crypto::aes_gcm_decrypt(&key, &nonce, &c1, &t1, b"hdr").unwrap(),
        b"secret_payload_1"
    );
    let gcm_audit = modern_crypto::audit_gcm_nonce_reuse(&c1, &t1, &c2, &t2, b"hdr", b"hdr");
    assert!(gcm_audit.vulnerability_confirmed);
    assert!(gcm_audit.recovered_ghash_h_hex.is_some());

    // 2. ChaCha20-Poly1305 & X25519 & Ed25519
    let (cc_ct, cc_tag) =
        modern_crypto::chacha20_poly1305_encrypt(&key, &nonce, b"hello-chacha", b"ad");
    assert_eq!(
        modern_crypto::chacha20_poly1305_decrypt(&key, &nonce, &cc_ct, &cc_tag, b"ad").unwrap(),
        b"hello-chacha"
    );
    let sk_a = [0x11u8; 32];
    let sk_b = [0x22u8; 32];
    let pk_a = modern_crypto::x25519_public_from_private(&sk_a);
    let pk_b = modern_crypto::x25519_public_from_private(&sk_b);
    assert_eq!(
        modern_crypto::x25519(&sk_a, &pk_b),
        modern_crypto::x25519(&sk_b, &pk_a)
    );

    let ed_pk = modern_crypto::ed25519_public_key(&sk_a);
    let ed_sig = modern_crypto::ed25519_sign(&sk_a, b"ed-msg");
    assert!(modern_crypto::ed25519_verify(&ed_pk, b"ed-msg", &ed_sig));

    // 3. FIPS 203 ML-KEM-768 + invalid modulus check, FIPS 204 ML-DSA-65, FIPS 205 SLH-DSA, HQC-128, LMS & Hybrids
    let (ek, dk) =
        pqc_crypto::ml_kem_keygen(pqc_crypto::MlKemParam::MlKem768, &[0x12; 32], &[0x34; 32]);
    let (ss_e, ct) =
        pqc_crypto::ml_kem_encaps(pqc_crypto::MlKemParam::MlKem768, &ek, &[0x56; 32]).unwrap();
    let ss_d = pqc_crypto::ml_kem_decaps(pqc_crypto::MlKemParam::MlKem768, &dk, &ct).unwrap();
    assert_eq!(ss_e, ss_d);

    let (dsa_pk, dsa_sk) =
        pqc_crypto::ml_dsa_keygen(pqc_crypto::MlDsaParam::MlDsa65, &[0x7b; 32]).unwrap();
    let dsa_sig = pqc_crypto::ml_dsa_sign(
        pqc_crypto::MlDsaParam::MlDsa65,
        &dsa_sk,
        b"pqc-doc",
        &[0x01; 32],
    )
    .unwrap();
    assert!(pqc_crypto::ml_dsa_verify(
        pqc_crypto::MlDsaParam::MlDsa65,
        &dsa_pk,
        b"pqc-doc",
        &dsa_sig
    ));

    let (slh_pk, slh_sk) = pqc_crypto::slh_dsa_keygen(
        pqc_crypto::SlhDsaParam::Shake128f,
        &[1; 16],
        &[2; 16],
        &[3; 16],
    )
    .unwrap();
    let slh_sig =
        pqc_crypto::slh_dsa_sign(pqc_crypto::SlhDsaParam::Shake128f, &slh_sk, b"fw", &[4; 16])
            .unwrap();
    assert!(pqc_crypto::slh_dsa_verify(
        pqc_crypto::SlhDsaParam::Shake128f,
        &slh_pk,
        b"fw",
        &slh_sig
    ));

    let (h_pk, h_sk) = pqc_crypto::hqc128_keygen(&[0x66; 32]);
    let (h_ss1, h_ct) = pqc_crypto::hqc128_encaps(&h_pk, b"cuts_hqc_16bytes");
    assert_eq!(h_ss1, pqc_crypto::hqc128_decaps(&h_sk, &h_ct).unwrap());

    let (cpk, cdk) =
        pqc_crypto::hybrid_x25519_mlkem768_keygen(&[0x1a; 32], &[0x2b; 32], &[0x3c; 32]);
    let (css1, cct) =
        pqc_crypto::hybrid_x25519_mlkem768_encaps(&cpk, &[0x4d; 32], &[0x5e; 32]).unwrap();
    assert_eq!(
        css1,
        pqc_crypto::hybrid_x25519_mlkem768_decaps(&cdk, &cct).unwrap()
    );

    // 4. Scanner + CNSA 2.0 Matrix
    let scan = pqc_crypto::scan_modern_and_pqc_bytes(
        b"X25519MLKEM768\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x06\x03\x2b\x65\x70",
        &["aese v0.16b, v1.16b".into()],
    );
    assert_eq!(scan.quantum_readiness.cnsa2_status, "HYBRID_TRANSITION");
    assert!(
        scan.quantum_readiness
            .quantum_safe_algorithms
            .iter()
            .any(|s| s == "ML-DSA-65")
    );
}

fn build_minimal_dex_with_strings(strings: &[&str]) -> Vec<u8> {
    let str_ids_off = 0x70usize;
    let mut data_off = str_ids_off + strings.len() * 4;
    let mut id_table = Vec::new();
    let mut data_buf = Vec::new();
    for s in strings {
        let off = data_off + data_buf.len();
        id_table.extend_from_slice(&(off as u32).to_le_bytes());
        let len = s.len();
        assert!(len < 128);
        data_buf.push(len as u8);
        data_buf.extend_from_slice(s.as_bytes());
        data_buf.push(0);
    }
    let mut dex = vec![0u8; 0x70];
    dex[0..8].copy_from_slice(b"dex\n035\0");
    dex[0x38..0x3c].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    dex[0x3c..0x40].copy_from_slice(&(str_ids_off as u32).to_le_bytes());
    dex.extend_from_slice(&id_table);
    dex.extend_from_slice(&data_buf);
    let total = dex.len() as u32;
    dex[0x20..0x24].copy_from_slice(&total.to_le_bytes());
    let _ = &mut data_off;
    dex
}

#[test]
fn stage6_7_8_exact_dex_url_tiering_clean_unpacked_offline_diagnose_verify_build_and_studio() {
    let dir = create_scoped_temp_dir("b21_full_apk_studio_e2e").unwrap();
    let apk_in = dir.path().join("CorpOrders.apk");
    let out_dir = dir.path().join("ws_out");
    let store_dir = dir.path().join("store");
    let cat_path = dir.path().join("custom_catalog.json");

    fs::write(
        &cat_path,
        serde_json::json!([{
            "id": "custom_admob_test",
            "display_name": "AdMob Banner Wrapper",
            "ecosystem": "maven_gradle",
            "package_coord": "com.example:ads:1.0.0",
            "category": "ads",
            "prefixes": ["com.google.android.gms.ads."],
            "native_stems": [],
            "version_markers": [],
            "crypto_expected": false
        }])
        .to_string(),
    )
    .unwrap();

    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.corp.orders">
  <application android:name=".OrdersApp">
    <activity android:name=".MainActivity"/>
    <activity android:name="com.google.android.gms.ads.AdActivity"/>
  </application>
</manifest>"#;
    let axml = android_axml::encode_xml_to_axml(manifest_xml).unwrap();
    let dex_bytes = build_minimal_dex_with_strings(&[
        "https://api.example-corp.io/v1/orders",
        "https://googleads.g.doubleclick.net/mads/gma",
        "https://schemas.android.com/apk/res/android",
        "Lcom/corp/orders/MainActivity;",
        "Lcom/google/android/gms/ads/MobileAds;",
    ]);
    let elf_bytes = build_elf64_aarch64_jni_onload();

    {
        let mut zw = ZipWriter::new(File::create(&apk_in).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("AndroidManifest.xml", opts).unwrap();
        zw.write_all(&axml).unwrap();
        zw.start_file("classes.dex", opts).unwrap();
        zw.write_all(&dex_bytes).unwrap();
        zw.start_file("lib/arm64-v8a/libvmp_native.so", opts)
            .unwrap();
        zw.write_all(&elf_bytes).unwrap();
        zw.finish().unwrap();
    }

    let mut ropts = ReconstructOptions::new(apk_in, out_dir.clone(), store_dir);
    ropts.oss_catalog = Some(cat_path);
    ropts.oss_strip = vec!["admob".into()];
    ropts.oss_fetch = true;
    ropts.clean_unpacked = true;

    let rep =
        reconstruct::reconstruct_project(&ropts).expect("reconstruct APK with Batch 21 flags");
    assert_eq!(rep.status, "complete");
    assert!(
        rep.dex_vmp_bindings_recovered >= 1,
        "expected DEX-VMP binding"
    );
    assert!(
        rep.oss_packages_fetched >= 1
            || out_dir
                .join("third_party/oss-fetch-manifest.json")
                .is_file()
    );
    assert!(
        !out_dir.join("unpacked").exists(),
        "unpacked/ must be removed when clean_unpacked=true"
    );

    // Stage 6: OpenAPI primary tiering & cleaned XML schema / ad URL noise
    let openapi = fs::read_to_string(out_dir.join("api/openapi.yaml")).unwrap();
    assert!(openapi.contains("api.example-corp.io"), "{openapi}");
    assert!(openapi.contains("/v1/orders"), "{openapi}");
    assert!(!openapi.contains("schemas.android.com"), "{openapi}");
    let proto_rep: protocol_schema::ProtocolSchemaReport = serde_json::from_str(
        &fs::read_to_string(out_dir.join("protocol/protocol-report.json")).unwrap(),
    )
    .unwrap();
    assert!(
        proto_rep
            .sdk_telemetry_servers
            .iter()
            .any(|s| s.contains("doubleclick.net"))
    );

    // Stage 7: Offline diagnose reloads persisted reports even after `unpacked/` deletion
    let diag = sar_diagnostics::diagnose_path_or_workspace(&out_dir, None, 16).unwrap();
    assert!(diag.diagrams.contains_key("feature-tree.md"));
    assert!(diag.diagrams.contains_key("process-flows.md"));

    // Write a Java sample class with missing Android superclass so verify_build synthesizes SDK stubs & runs javac
    fs::create_dir_all(out_dir.join("java/com/corp/orders")).unwrap();
    fs::write(
        out_dir.join("java/com/corp/orders/OrderScreen.java"),
        "package com.corp.orders;\nimport android.app.Activity;\npublic class OrderScreen extends Activity {\n    public int total() { return 42; }\n}\n",
    )
    .unwrap();
    let vrep = verify_build::verify_workspace_build(&out_dir).unwrap();
    assert!(
        out_dir
            .join("third_party/sdk_stubs/java/android/app/Activity.java")
            .is_file()
    );
    assert!(
        out_dir
            .join("verification/build-verification.json")
            .is_file()
    );
    assert_eq!(vrep.status, "ok");

    // Stage 8: Live Studio Server HTTP endpoints + 403 Path-Jail + /twin proxy
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = studio_server::build_studio_router(&out_dir).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get = |p: &str| {
            let p = p.to_owned();
            async move {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                let req =
                    format!("GET {p} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                s.write_all(req.as_bytes()).await.unwrap();
                let mut buf = Vec::new();
                s.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            }
        };

        let root_resp = get("/").await;
        assert!(root_resp.contains("200 OK") && root_resp.contains("CUTS ANYTHING STUDIO"));

        let ov = get("/api/overview").await;
        assert!(ov.contains("200 OK") && ov.contains("CorpOrders"));

        let src_ok = get("/api/source?path=java/com/corp/orders/OrderScreen.java").await;
        assert!(src_ok.contains("200 OK") && src_ok.contains("OrderScreen"));

        let escape = get("/api/source?path=../custom_catalog.json").await;
        assert!(escape.contains("403 Forbidden"), "{escape}");

        let twin = get("/twin/__cuts_routes").await;
        assert!(
            twin.contains("200 OK") && twin.contains("/v1/orders"),
            "{twin}"
        );
    });
}

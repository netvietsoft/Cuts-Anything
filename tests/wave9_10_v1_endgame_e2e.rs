//! Synthetic End-to-End Integration Suite for Wave 9 (`9.1 -> 9.4`) & Wave 10 (`10.1 -> 10.5`).
//!
//! 100% neutral synthetic fixtures generated in memory/scoped temp directories.
//! Zero real third-party binaries, zero proprietary names, zero network calls.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Write};

use base64::Engine as _;
use cuts::classes::{self, Abi, Class, ClassModel, SlotTarget, Source, Vtable};
use cuts::dalvik_decrypt::{self, DalvikSandboxVm, SandboxVal};
use cuts::dart_aot;
use cuts::decompile::container_recovery;
use cuts::decompile::whole_program_types::{TypeOrigin, UnifiedTypeCatalog};
use cuts::desktop_installer::{self, InstallerKind};
use cuts::game_formats;
use cuts::il2cpp;
use cuts::msi_cab;
use cuts::rar_inspect;
use cuts::split_apk;
use cuts::swift::{SwiftField, SwiftMetadata, SwiftMethod, SwiftType, TypeName};
use cuts::swift_ast::{self, SwiftDecompileOptions};
use cuts::types::live_retype;
use cuts::verify_syntax;
use cuts::vm_devirt::{self, VmTraceConfig};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn make_zip(items: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opt = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (n, data) in items {
            zw.start_file(*n, opt).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

#[test]
fn wave9_end_to_end_mobile_installers_dart_and_ccz() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("w9_e2e").unwrap();

    // 1. W9.1: GMEV encryption triage report
    let mut gmev = b"GMEV\x01\x00\x00\x00".to_vec();
    gmev.resize(512, 0x33);
    let enc = il2cpp::inspect_metadata_encryption(&gmev, None);
    assert_eq!(enc.kind, il2cpp::Il2CppEncryptionKind::GmevContainer);

    // 2. W9.2: Single APK unification + hook audit + engine hint
    let apk_bytes = make_zip(&[
        ("AndroidManifest.xml", b"MANIFEST"),
        ("classes.dex", b"dex\n035\0"),
        ("assets/ui.pvr.ccz", b"CCZ!"),
        ("lib/arm64-v8a/libdobby.so", b"\x7fELF"),
        ("lib/arm64-v8a/libmenu.so", b"\x7fELF"),
    ]);
    let apk_p = td.path().join("single_game.apk");
    fs::write(&apk_p, &apk_bytes).unwrap();
    let srep = split_apk::inspect_split_apk(&apk_p).unwrap();
    assert_eq!(srep.container_kind, "apk");
    assert_eq!(
        srep.protection_audit.engine_hint.as_deref(),
        Some("cocos2d_ccz")
    );
    assert!(
        srep.protection_audit
            .native_hooks
            .contains(&"Dobby".to_owned())
    );

    // 3. W9.3: RAR4 + MSI 6-bit name + BZip2 + Inno zlb\x1a
    let mut rar4 = rar_inspect::RAR4_MAGIC.to_vec();
    rar4.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]);
    let rrep = rar_inspect::inspect_rar_bytes(&rar4, false, None).unwrap();
    assert_eq!(rrep.format, "rar4");
    assert_eq!(rrep.status, "complete");

    let mut zlb = b"zlb\x1a".to_vec();
    let payload = b"setup_header_payload";
    let mut crc = flate2::Crc::new();
    crc.update(payload);
    zlb.extend_from_slice(&crc.sum().to_le_bytes());
    zlb.extend_from_slice(payload);
    assert_eq!(
        desktop_installer::strip_inno_crc_chunks(&zlb).unwrap(),
        payload
    );
    assert_eq!(InstallerKind::WixBurn.as_str(), "wix_burn");
    assert_eq!(msi_cab::decode_msi_name(&[0x4840]), "!");

    // 4. W9.4: CCZ! zlib + Dart 3.7 CID profile
    let inner = b"\x89PNG\r\n\x1a\nDEMO";
    let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
    z.write_all(inner).unwrap();
    let zdata = z.finish().unwrap();
    let mut ccz = b"CCZ!".to_vec();
    ccz.extend_from_slice(&0u16.to_be_bytes());
    ccz.extend_from_slice(&2u16.to_be_bytes());
    ccz.extend_from_slice(&0u32.to_be_bytes());
    ccz.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    ccz.extend_from_slice(&zdata);
    let (crep, cbytes) = game_formats::inspect_or_unpack_ccz(&ccz, None).unwrap();
    assert_eq!(crep.inner_format, "png");
    assert_eq!(cbytes.unwrap(), inner);

    let mut snap = vec![0u8; 52];
    snap[0..4].copy_from_slice(&dart_aot::DART_SNAPSHOT_MAGIC);
    snap[4..12].copy_from_slice(&256u64.to_le_bytes());
    snap[12..20].copy_from_slice(&3u64.to_le_bytes());
    snap[20..52].copy_from_slice(b"8484f362d9f7b72d44557703034e3e29");
    snap.extend_from_slice(b"product compressed-pointers\0");
    snap.extend_from_slice(&[129, 132, 129, 128 + 34, 128 + 8]);
    let drep = dart_aot::inspect_standalone_snapshot(&snap);
    assert_eq!(drep.cluster_summary.unwrap().object_pool_entries, 8);
}

#[test]
fn wave10_end_to_end_retype_swift_vtable_stl_vm_and_dalvik_sandbox() {
    // 1. W10.1: Live retype preview + UnifiedTypeCatalog priority
    let diff = live_retype::preview_retype_diff(
        "typedef struct Frame { uint32_t tag; uint32_t len; } Frame;",
        "uint32_t a = *(uint32_t*)(p + 0x0);\nuint32_t b = *(uint32_t*)(p + 0x4);",
    );
    assert_eq!(diff.status, "complete");
    assert!(diff.after_snippet.contains("tag") && diff.after_snippet.contains("len"));
    let mut cat = UnifiedTypeCatalog::default();
    cat.insert(
        TypeOrigin::DebugInfo,
        "Frame",
        "struct Frame { uint32_t old; };",
    );
    cat.insert(
        TypeOrigin::Annotated,
        "Frame",
        "struct Frame { uint32_t tag; };",
    );
    assert!(cat.lookup("Frame").unwrap().contains("tag"));

    // 2. W10.2: Swift AST + verify_swift_source
    let mut meta = SwiftMetadata::default();
    meta.types.push(SwiftType {
        address: 0x1000,
        kind: "class",
        name: Some("AuthClient".to_owned()),
        qualified_name: Some("NetKit.AuthClient".to_owned()),
        flags: 0,
        generic: false,
        access_function: None,
        superclass: None,
        fields: vec![SwiftField {
            name: "session".to_owned(),
            type_name: Some(TypeName {
                mangled: "SSSg".to_owned(),
                demangled: Some("Swift.Optional<Swift.String>".to_owned()),
                state: "swift",
            }),
            is_var: true,
            indirect_case: false,
        }],
        field_descriptor: None,
        vtable: vec![SwiftMethod {
            kind: "load",
            instance: true,
            dynamic: false,
            is_async: true,
            implementation: Some(0x2000),
        }],
        overrides: Vec::new(),
        status: cuts::macho_meta::MetaStatus::Complete,
        problems: Vec::new(),
    });
    let mut bodies = BTreeMap::new();
    bodies.insert(
        0x2000,
        vec![
            "swift_retain(x20);".to_owned(),
            "swift_task_switch(x22, &resume);".to_owned(),
            "if (x21 != 0) { return x21; }".to_owned(),
        ],
    );
    let sw = swift_ast::emit_swift_from_metadata(&meta, &bodies, &SwiftDecompileOptions::default());
    assert!(sw.syntax_report.as_ref().unwrap().valid);
    assert!(sw.files[0].source.contains("String?"));
    assert!(verify_syntax::verify_swift_source(&sw.files[0].source, true).valid);

    // 3. W10.3: Vtable devirtualization + STL container hints
    let mut cm = ClassModel {
        format: "elf".to_owned(),
        architecture: "x86_64".to_owned(),
        abi: Abi::Itanium,
        classes: vec![Class {
            name: "PhysicsBody".to_owned(),
            raw_name: None,
            demangled: true,
            source: Source::ItaniumRtti,
            type_info: None,
            kind: Some("class"),
            hierarchy: None,
            bases: Vec::new(),
            bases_partial: false,
            vtables: vec![0],
            derived: Vec::new(),
            constructors: Vec::new(),
            destructors: Vec::new(),
            methods: Vec::new(),
        }],
        vtables: vec![Vtable {
            address: 0x3000,
            class: Some(0),
            offset: 0,
            header: None,
            slots: vec![SlotTarget::Code(0x4000)],
            end: "non_code_word",
            source: Source::ItaniumRtti,
            stores: Vec::new(),
        }],
        slot_functions: std::collections::HashMap::new(),
        by_address: BTreeMap::new(),
        by_name: std::collections::HashMap::new(),
        partial_reasons: Vec::new(),
        stores_read: true,
        base_only: 0,
        unsupported: None,
    };
    let vc = classes::resolve_polymorphic_vcall(&cm, 0x9000, 0, 0, 0).unwrap();
    assert_eq!(vc.confidence, "exact_single");
    cm.classes.clear();
    let stl = container_recovery::recover_inline_containers(
        "std::shared_ptr<A>; std::unordered_map<int,int>;",
    );
    assert!(stl.len() >= 2);

    // 4. W10.4: Concolic VM tracer + DalvikSandboxVm string decryptor
    let vm_res = vm_devirt::lift_vm_dispatcher_trace_ops(
        0x5000,
        &[
            ("rsi".to_owned(), "rsi + 1".to_owned()),
            ("r12".to_owned(), "r12 - 8".to_owned()),
            ("rax".to_owned(), "(x ^ y) + 2 * (x & y)".to_owned()),
        ],
        &VmTraceConfig {
            entry_va: "0x5000".to_owned(),
            max_trace_insns: 100,
            max_handlers: 16,
            use_triton_sidecar: false,
        },
    );
    assert_eq!(vm_res.vip_register.as_deref(), Some("rsi"));
    assert_eq!(vm_res.vsp_register.as_deref(), Some("r12"));

    let mut dvm = DalvikSandboxVm::new(8);
    assert!(
        dvm.invoke_whitelisted("java/io/File->delete()Z", &[])
            .is_err()
    );
    let plain = b"https://sync.example.invalid/api";
    let enc_b: Vec<u8> = plain.iter().map(|b| b ^ 0x33).collect();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&enc_b);
    let src = format!("String u = Decryptor.s(\"{b64}\", 0x33);");
    let drep = dalvik_decrypt::decrypt_strings_in_dex_or_source(src.as_bytes());
    assert_eq!(drep.strings_decrypted, 1);
    assert_eq!(drep.mappings[0].1, "https://sync.example.invalid/api");
    let _ = SandboxVal::Int(0);
}

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

#[test]
fn real_byte_regressions_reloc_over_4k_fake_7z_and_inno_setup0() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("real_byte_reg").unwrap();

    // 1. RelocOverlay reads DT_RELA tables > 4,096 B (320 rows = 7,680 B).
    let row_cnt = 320usize;
    let rela_sz = row_cnt * 24;
    let mut elf = vec![0u8; 0x8000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&3u16.to_le_bytes());
    let write_ph = |b: &mut [u8], idx: usize, pt: u32, fl: u32, off: u64, va: u64, sz: u64| {
        let p = 64 + idx * 56;
        b[p..p + 4].copy_from_slice(&pt.to_le_bytes());
        b[p + 4..p + 8].copy_from_slice(&fl.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
        b[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
        b[p + 24..p + 32].copy_from_slice(&va.to_le_bytes());
        b[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
        b[p + 40..p + 48].copy_from_slice(&sz.to_le_bytes());
        b[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    write_ph(&mut elf, 0, 1, 5, 0x1000, 0x1000, 0x1000);
    write_ph(&mut elf, 1, 1, 6, 0x2000, 0x2000, 0x6000);
    write_ph(&mut elf, 2, 2, 6, 0x2000, 0x2000, 0x100);
    let dyn_entries: [(u64, u64); 4] = [(7, 0x3000), (8, rela_sz as u64), (9, 24), (0, 0)];
    for (i, (tag, val)) in dyn_entries.iter().enumerate() {
        let b = 0x2000 + i * 16;
        elf[b..b + 8].copy_from_slice(&tag.to_le_bytes());
        elf[b + 8..b + 16].copy_from_slice(&val.to_le_bytes());
    }
    for i in 0..row_cnt {
        let b = 0x3000 + i * 24;
        let slot = 0x5000u64 + (i as u64) * 8;
        let tgt = 0x1100u64 + (i as u64) * 4;
        elf[b..b + 8].copy_from_slice(&slot.to_le_bytes());
        elf[b + 8..b + 16].copy_from_slice(&1027u64.to_le_bytes());
        elf[b + 16..b + 24].copy_from_slice(&tgt.to_le_bytes());
    }
    let so_p = td.path().join("libil2cpp.so");
    fs::write(&so_p, &elf).unwrap();
    let img = cuts::image::Image::open(&so_p).unwrap();
    let ov = il2cpp::RelocOverlay::from_image(&img);
    assert_eq!(ov.reloc_source, "elf_rela");
    assert_eq!(ov.ptr_patches.len(), row_cnt);
    assert_eq!(ov.lookup(0x5000 + 319 * 8), Some(0x1100 + 319 * 4));

    // 2. Skip fake 6-byte 7z SFX code literal and locate valid .rsrc StartHeader.
    let mut rsrc = vec![0u8; 128];
    rsrc[4..10].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
    let mut valid_7z = [0u8; 32];
    valid_7z[0..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
    valid_7z[7] = 4;
    valid_7z[28..32].copy_from_slice(&crc32_bytes(&[]).to_le_bytes());
    let scrc = crc32_bytes(&valid_7z[12..32]);
    valid_7z[8..12].copy_from_slice(&scrc.to_le_bytes());
    assert!(!desktop_installer::is_valid_7z_start_header(&rsrc[4..36]));
    assert!(desktop_installer::is_valid_7z_start_header(&valid_7z));
    rsrc[32..64].copy_from_slice(&valid_7z);

    let build_pe = |rsrc_data: &[u8], overlay: &[u8]| -> Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
        pe[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
        let sh = 0x80 + 24 + 0xE0;
        pe[sh..sh + 5].copy_from_slice(b".rsrc");
        let rsz = ((rsrc_data.len() + 0x1FF) & !0x1FF).max(0x200) as u32;
        pe[sh + 16..sh + 20].copy_from_slice(&rsz.to_le_bytes());
        pe[sh + 20..sh + 24].copy_from_slice(&0x400u32.to_le_bytes());
        let mut sec = vec![0u8; rsz as usize];
        sec[..rsrc_data.len()].copy_from_slice(rsrc_data);
        pe.extend_from_slice(&sec);
        let cert_off = (pe.len() + overlay.len()) as u32;
        pe.extend_from_slice(overlay);
        if !overlay.is_empty() {
            let dd4 = 0x80 + 24 + 96 + 32;
            pe[dd4..dd4 + 4].copy_from_slice(&cert_off.to_le_bytes());
            pe[dd4 + 4..dd4 + 8].copy_from_slice(&16u32.to_le_bytes());
            pe.extend_from_slice(&[0u8; 16]);
        }
        pe
    };

    let pe7 = td.path().join("rsrc_7z.exe");
    fs::write(&pe7, build_pe(&rsrc, &[0xAA; 8])).unwrap();
    let r7 = desktop_installer::inspect_or_unpack_installer(&pe7, None, true).unwrap();
    assert_eq!(r7.kind, InstallerKind::SevenZip);
    assert_eq!(r7.embedded_archive_offset, Some(0x400 + 32));

    // 3. Inno Setup.0 TCompressedBlockReader UTF-16LE `{app}\tool.exe` extraction.
    let mut inno_ov = b"Inno Setup Setup Data (6.3.0)".to_vec();
    inno_ov.resize(64, 0);
    let mut u16_payload = Vec::new();
    for ch in "{app}\\tool.exe\0".encode_utf16() {
        u16_payload.extend_from_slice(&ch.to_le_bytes());
    }
    let mut stream = Vec::new();
    stream.extend_from_slice(&crc32_bytes(&u16_payload).to_le_bytes());
    stream.extend_from_slice(&u16_payload);
    let mut bh = [0u8; 9];
    bh[4..8].copy_from_slice(&(stream.len() as u32).to_le_bytes());
    bh[8] = 0;
    let bcrc = crc32_bytes(&bh[4..9]);
    bh[0..4].copy_from_slice(&bcrc.to_le_bytes());
    inno_ov.extend_from_slice(&bh);
    inno_ov.extend_from_slice(&stream);
    let pe_inno = td.path().join("inno_setup0.exe");
    fs::write(&pe_inno, build_pe(&[0u8; 16], &inno_ov)).unwrap();
    let ri = desktop_installer::inspect_or_unpack_installer(&pe_inno, None, true).unwrap();
    assert_eq!(ri.kind, InstallerKind::InnoSetup);
    assert_eq!(ri.status, "complete");
    assert!(
        ri.entries
            .iter()
            .any(|e| e.virtual_path == "{app}/tool.exe"),
        "{:?}",
        ri.entries
    );

    // 4. Authenticode verify succeeds when SignerInfo includes trailing `[1] IMPLICIT unsignedAttrs` (tag 0xA1).
    let (cert_pem, key_pem) =
        cuts::authenticode::generate_ephemeral_dev_p256_cert_pem("cuts-e2e").unwrap();
    let unsigned_pe = build_pe(&[0u8; 16], &[]);
    let (mut signed_pe, srep) = cuts::authenticode::authenticode_sign(
        &unsigned_pe,
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
    )
    .unwrap();
    // Append a trailing `[1] IMPLICIT` (0xA1) node onto SignerInfo inside the PKCS#7 DER.
    let coff = srep.cert_table_offset as usize;
    let csz = srep.cert_size as usize;
    let cms = &signed_pe[coff + 8..coff + csz];
    let der_tlv = |tag: u8, val: &[u8]| -> Vec<u8> {
        let mut o = vec![tag];
        let n = val.len();
        if n < 0x80 {
            o.push(n as u8);
        } else if n <= 0xFF {
            o.push(0x81);
            o.push(n as u8);
        } else {
            o.push(0x82);
            o.extend_from_slice(&(n as u16).to_be_bytes());
        }
        o.extend_from_slice(val);
        o
    };
    let read_tlv = |b: &[u8], off: usize| -> (u8, usize, usize) {
        let t = b[off];
        let l0 = b[off + 1];
        if l0 & 0x80 == 0 {
            (t, off + 2, off + 2 + l0 as usize)
        } else {
            let nb = (l0 & 0x7F) as usize;
            let mut vl = 0usize;
            for i in 0..nb {
                vl = (vl << 8) | b[off + 2 + i] as usize;
            }
            (t, off + 2 + nb, off + 2 + nb + vl)
        }
    };
    let (_, ci_s, _ci_e) = read_tlv(cms, 0);
    let (_, o_s, o_e) = read_tlv(cms, ci_s);
    let oid_raw = &cms[ci_s..o_e];
    let _ = o_s;
    let (_, a0_s, a0_e) = read_tlv(cms, o_e);
    let (_, sd_s, sd_e) = read_tlv(cms, a0_s);
    assert!(a0_e >= sd_e);
    let mut sd_parts: Vec<(u8, &[u8], &[u8])> = Vec::new();
    let mut p = sd_s;
    while p < sd_e {
        let (t, vs, ve) = read_tlv(cms, p);
        sd_parts.push((t, &cms[p..ve], &cms[vs..ve]));
        p = ve;
    }
    let (_, si_vs, si_ve) = read_tlv(sd_parts.last().unwrap().2, 0);
    let mut new_si_body = sd_parts.last().unwrap().2[si_vs..si_ve].to_vec();
    new_si_body.extend_from_slice(&der_tlv(0xA1, &der_tlv(0x30, &[])));
    let new_si_set = der_tlv(0x31, &der_tlv(0x30, &new_si_body));
    let mut new_sd_body = Vec::new();
    for part in &sd_parts[..sd_parts.len() - 1] {
        new_sd_body.extend_from_slice(part.1);
    }
    new_sd_body.extend_from_slice(&new_si_set);
    let mut new_ci_body = oid_raw.to_vec();
    new_ci_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x30, &new_sd_body)));
    let new_cms = der_tlv(0x30, &new_ci_body);
    let raw_len = 8 + new_cms.len();
    let aligned_len = (raw_len + 7) & !7;
    let mut wc = Vec::with_capacity(aligned_len);
    wc.extend_from_slice(&(aligned_len as u32).to_le_bytes());
    wc.extend_from_slice(&0x0200u16.to_le_bytes());
    wc.extend_from_slice(&0x0002u16.to_le_bytes());
    wc.extend_from_slice(&new_cms);
    wc.resize(aligned_len, 0);
    signed_pe.truncate(coff);
    signed_pe.extend_from_slice(&wc);
    let sec_dd = 0x80 + 24 + 96 + 32;
    signed_pe[sec_dd + 4..sec_dd + 8].copy_from_slice(&(aligned_len as u32).to_le_bytes());
    let v_ok =
        cuts::authenticode::authenticode_verify(&signed_pe, Some(cert_pem.as_bytes())).unwrap();
    assert!(
        v_ok.valid_pe_digest && v_ok.valid_message_digest_attr && v_ok.valid_signature,
        "{v_ok:?}"
    );
}

#[test]
fn wave11_regressions_il2cpp_v24_v39_rar_stream_7z_bcj2_wix_and_cff() {
    use std::io::Write as _;

    // 1. IL2CPP v24 92-byte TypeDefinition: `+0x1c = -1` (genericContainerIndex) must NOT set interface flag (`0x20`).
    let mut md24 = vec![0u8; 640];
    md24[0..4].copy_from_slice(&0xFA_B1_1B_AFu32.to_le_bytes());
    md24[4..8].copy_from_slice(&24u32.to_le_bytes());
    let s24 = b"Assembly-CSharp.dll\0Demo\0PlayerActor\0value__\0Idle\0Run\0";
    md24[0x100..0x100 + s24.len()].copy_from_slice(s24);
    md24[0x18..0x1c].copy_from_slice(&0x100u32.to_le_bytes());
    md24[0x1c..0x20].copy_from_slice(&(s24.len() as u32).to_le_bytes());
    // TypeDefinition stride 92 at 0x160: PlayerActor (`flags = 0x102001` at `+0x20`, `+0x1c = 0xFFFF_FFFF`).
    let t0 = 0x160usize;
    md24[t0..t0 + 4].copy_from_slice(&25u32.to_le_bytes());
    md24[t0 + 4..t0 + 8].copy_from_slice(&20u32.to_le_bytes());
    md24[t0 + 0x14..t0 + 0x18].copy_from_slice(&(-1i32).to_le_bytes());
    md24[t0 + 0x1c..t0 + 0x20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    md24[t0 + 0x20..t0 + 0x24].copy_from_slice(&0x0010_2001u32.to_le_bytes());
    md24[t0 + 92 - 8..t0 + 92 - 4].copy_from_slice(&0x0c00u32.to_le_bytes());
    md24[0xa0..0xa4].copy_from_slice(&(t0 as u32).to_le_bytes());
    md24[0xa4..0xa8].copy_from_slice(&92u32.to_le_bytes());
    // Minimal 1-method table so stride pickers succeed cleanly.
    let m0 = 0x1e0usize;
    md24[m0..m0 + 4].copy_from_slice(&25u32.to_le_bytes());
    md24[0x30..0x34].copy_from_slice(&(m0 as u32).to_le_bytes());
    md24[0x34..0x38].copy_from_slice(&32u32.to_le_bytes());
    let parsed24 = cuts::il2cpp::parse_metadata(&md24).expect("parse v24");
    assert_eq!(parsed24.types.len(), 1);
    assert_eq!(
        parsed24.types[0].flags & 0x20,
        0,
        "v24 normal class misclassified as interface!"
    );

    // 2. IL2CPP v39 76-byte TypeDefinition (`bitfield = 0xc13` -> enum) + `fieldDefaultValues` (`10B`) + `method.flags`.
    let mut md39 = vec![0u8; 768];
    md39[0..4].copy_from_slice(&0xFA_B1_1B_AFu32.to_le_bytes());
    md39[4..8].copy_from_slice(&39u32.to_le_bytes());
    let s39 = b"Demo.dll\0Demo\0Mode\0value__\0Fast\0GetMode\0";
    md39[0x120..0x120 + s39.len()].copy_from_slice(s39);
    // stringLiteral (2 offsets = 1 lit) & data
    md39[0x08..0x14].copy_from_slice(&[0x10, 0x01, 0, 0, 8, 0, 0, 0, 2, 0, 0, 0]);
    md39[0x14..0x20].copy_from_slice(&[0x18, 0x01, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]);
    md39[0x20..0x24].copy_from_slice(&0x120u32.to_le_bytes());
    md39[0x24..0x28].copy_from_slice(&(s39.len() as u32).to_le_bytes());
    md39[0x28..0x2c].copy_from_slice(&6u32.to_le_bytes());
    // method[0] (30B) at 0x160 (`flags = 0x0091` at +22)
    let mv = 0x160usize;
    md39[mv..mv + 4].copy_from_slice(&32u32.to_le_bytes());
    md39[mv + 18..mv + 22].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    md39[mv + 22..mv + 24].copy_from_slice(&0x0091u16.to_le_bytes());
    md39[0x44..0x48].copy_from_slice(&(mv as u32).to_le_bytes());
    md39[0x48..0x4c].copy_from_slice(&30u32.to_le_bytes());
    md39[0x4c..0x50].copy_from_slice(&1u32.to_le_bytes());
    // fieldDefaultValues (10B) at 0x190 -> field 1 = 42
    let fdv = 0x190usize;
    md39[fdv..fdv + 4].copy_from_slice(&1u32.to_le_bytes());
    md39[fdv + 6..fdv + 10].copy_from_slice(&0i32.to_le_bytes());
    md39[0x5c..0x60].copy_from_slice(&(fdv as u32).to_le_bytes());
    md39[0x60..0x64].copy_from_slice(&10u32.to_le_bytes());
    md39[0x64..0x68].copy_from_slice(&1u32.to_le_bytes());
    // Compressed signed int32 (`42` -> zig-zag `84 = 0x54`, encoded as 2-byte `0x80, 0x54`).
    md39[0x1a0..0x1a2].copy_from_slice(&[0x80, 0x54]);
    md39[0x68..0x6c].copy_from_slice(&0x1a0u32.to_le_bytes());
    md39[0x6c..0x70].copy_from_slice(&2u32.to_le_bytes());
    md39[0x70..0x74].copy_from_slice(&2u32.to_le_bytes());
    // fields (2 * 10B) at 0x1b0
    let fl = 0x1b0usize;
    md39[fl..fl + 4].copy_from_slice(&19u32.to_le_bytes());
    md39[fl + 10..fl + 14].copy_from_slice(&27u32.to_le_bytes());
    md39[0x8c..0x90].copy_from_slice(&(fl as u32).to_le_bytes());
    md39[0x90..0x94].copy_from_slice(&20u32.to_le_bytes());
    md39[0x94..0x98].copy_from_slice(&2u32.to_le_bytes());
    // types (1 * 76B) at 0x1d0
    let tv = 0x1d0usize;
    md39[tv..tv + 4].copy_from_slice(&14u32.to_le_bytes());
    md39[tv + 4..tv + 8].copy_from_slice(&9u32.to_le_bytes());
    md39[tv + 0x0c..tv + 0x0e].copy_from_slice(&u16::MAX.to_le_bytes());
    md39[tv + 0x10..tv + 0x14].copy_from_slice(&0x0101u32.to_le_bytes());
    md39[tv + 0x14..tv + 0x18].copy_from_slice(&0u32.to_le_bytes());
    md39[tv + 0x18..tv + 0x1c].copy_from_slice(&0u32.to_le_bytes());
    md39[tv + 0x34..tv + 0x36].copy_from_slice(&1u16.to_le_bytes());
    md39[tv + 0x38..tv + 0x3a].copy_from_slice(&2u16.to_le_bytes());
    md39[tv + 76 - 8..tv + 76 - 4].copy_from_slice(&0x0c13u32.to_le_bytes());
    md39[0xec..0xf0].copy_from_slice(&(tv as u32).to_le_bytes());
    md39[0xf0..0xf4].copy_from_slice(&76u32.to_le_bytes());
    md39[0xf4..0xf8].copy_from_slice(&1u32.to_le_bytes());
    // images (1 * 36B) at 0x220
    let iv = 0x220usize;
    md39[iv..iv + 4].copy_from_slice(&0u32.to_le_bytes());
    md39[iv + 8..iv + 10].copy_from_slice(&0u16.to_le_bytes());
    md39[iv + 10..iv + 12].copy_from_slice(&1u16.to_le_bytes());
    md39[0xf8..0xfc].copy_from_slice(&(iv as u32).to_le_bytes());
    md39[0xfc..0x100].copy_from_slice(&36u32.to_le_bytes());
    md39[0x100..0x104].copy_from_slice(&1u32.to_le_bytes());
    let parsed39 = cuts::il2cpp::parse_metadata(&md39).expect("parse v39");
    assert!(parsed39.types[0].is_enum);
    assert_eq!(
        parsed39.types[0].fields[1].const_value.as_deref(),
        Some("42")
    );
    assert_eq!(parsed39.methods[0].flags, 0x0091);

    // 3. Streaming RAR4 walk past huge skipped payload + spreadsheet wrapper detection.
    let td = cuts::oss_resolver::create_scoped_temp_dir("wave11_e2e").unwrap();
    let rar_p = td.path().join("multi.rar");
    {
        let mut f = std::fs::File::create(&rar_p).unwrap();
        f.write_all(&cuts::rar_inspect::RAR4_MAGIC).unwrap();
        f.write_all(&[0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        for (nm, pay_len) in [("first.bin", 128 * 1024usize), ("second.msi", 64usize)] {
            let nb = nm.as_bytes();
            let hsz = (32 + nb.len()) as u16;
            let mut fh = vec![0u8; hsz as usize];
            fh[2] = 0x74;
            fh[3..5].copy_from_slice(&0x8000u16.to_le_bytes());
            fh[5..7].copy_from_slice(&hsz.to_le_bytes());
            fh[7..11].copy_from_slice(&(pay_len as u32).to_le_bytes());
            fh[11..15].copy_from_slice(&(pay_len as u32).to_le_bytes());
            fh[25] = 0x30;
            fh[26..28].copy_from_slice(&(nb.len() as u16).to_le_bytes());
            fh[32..32 + nb.len()].copy_from_slice(nb);
            f.write_all(&fh).unwrap();
            f.write_all(&vec![0xAAu8; pay_len]).unwrap();
        }
        f.write_all(&[0, 0, 0x7B, 0, 0, 7, 0]).unwrap();
    }
    let rar_rep = cuts::rar_inspect::inspect_rar_path(&rar_p).expect("stream rar4");
    assert_eq!(rar_rep.entry_count, 2);
    assert_eq!(rar_rep.entries[1].name, "second.msi");

    let wrap_p = td.path().join("wrapper.exe");
    std::fs::write(&wrap_p, b"MZ..Runtime Module is not installed..xlsrtm").unwrap();
    let ws = cuts::rar_inspect::detect_commercial_wrapper(&wrap_p).expect("spreadsheet wrapper");
    assert_eq!(ws.kind, "spreadsheet_wrapper");

    // 4. WiX Burn `+28` attached container offset & BCJ2 passthrough roundtrip.
    let mut wb_sec = vec![0u8; 64];
    wb_sec[0..4].copy_from_slice(&0x00F1_4300u32.to_le_bytes());
    wb_sec[4..8].copy_from_slice(&2u32.to_le_bytes());
    wb_sec[24..28].copy_from_slice(&0x1000u32.to_le_bytes());
    wb_sec[28..32].copy_from_slice(&0x5000u32.to_le_bytes());
    wb_sec[44..48].copy_from_slice(&2u32.to_le_bytes());
    wb_sec[48..52].copy_from_slice(&0x2000u32.to_le_bytes());
    wb_sec[52..56].copy_from_slice(&0x8000u32.to_le_bytes());
    let (ver, stub_sz, att_off, sizes) =
        cuts::msi_cab::parse_wixburn_section(&wb_sec).expect("wixburn +28");
    assert_eq!((ver, stub_sz, att_off, sizes.len()), (2, 0x1000, 0x5000, 2));

    let plain_x86 = b"\x55\x89\xe5\x90\x90\xc3";
    let bcj_out =
        cuts::desktop_installer::decode_bcj2(plain_x86, &[], &[], &[0; 5], plain_x86.len())
            .expect("bcj2 passthrough");
    assert_eq!(bcj_out, plain_x86);

    // 5. OLLVM binary-search `if (state == K)` CFF dispatcher collapsing.
    let cff_if = "\
int foo(int x) {
    int st = 10;
    while (1) {
        if (st == 10) {
            x += 1;
            st = 20;
        } else if (st == 20) {
            x *= 2;
            st = 30;
        } else if (st == 30) {
            return x;
        }
    }
}
";
    let (unflat, ok, nstates) = cuts::deobfuscate::unflatten_cff_source(cff_if);
    assert!(
        ok && nstates >= 3,
        "expected if-else CFF unflatten: ok={ok} n={nstates} out={unflat}"
    );
    assert!(!unflat.contains("while (1)"), "{unflat}");

    // 6. Synthetic 28-diamond Dalvik CFG with per-diamond throw exits must stay O(N).
    let push_uleb = |out: &mut Vec<u8>, mut val: u32| {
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
    };
    let str_vals = [
        "<init>",
        "I",
        "II",
        "Ldemo/Diamonds;",
        "Ljava/lang/IllegalStateException;",
        "Ljava/lang/Object;",
        "V",
        "eval",
    ];
    let mut dex = vec![0u8; 4096];
    dex[..8].copy_from_slice(b"dex\n039\0");
    dex[36..40].copy_from_slice(&0x70u32.to_le_bytes());
    dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

    let str_off = 0x70usize;
    let type_off = str_off + str_vals.len() * 4;
    let proto_off = type_off + 5 * 4;
    let meth_off = proto_off + 2 * 12;
    let cls_off = meth_off + 2 * 8;
    let mut data_at = (cls_off + 32 + 3) & !3;
    let data_start = data_at;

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
    while !data_at.is_multiple_of(4) {
        data_at += 1;
    }

    for (i, &si) in [1u32, 3, 4, 5, 6].iter().enumerate() {
        let at = type_off + i * 4;
        dex[at..at + 4].copy_from_slice(&si.to_le_bytes());
    }

    let tl_int = data_at;
    dex[data_at..data_at + 4].copy_from_slice(&1u32.to_le_bytes());
    dex[data_at + 4..data_at + 6].copy_from_slice(&0u16.to_le_bytes());
    data_at += 8;

    let proto_defs = [(2u32, 0u32, tl_int), (6, 4, 0)];
    for (i, &(sh, rt, po)) in proto_defs.iter().enumerate() {
        let at = proto_off + i * 12;
        dex[at..at + 4].copy_from_slice(&sh.to_le_bytes());
        dex[at + 4..at + 8].copy_from_slice(&rt.to_le_bytes());
        dex[at + 8..at + 12].copy_from_slice(&(po as u32).to_le_bytes());
    }

    let m_defs = [(1u16, 0u16, 7u32), (2, 1, 0)];
    for (i, &(c, p, n)) in m_defs.iter().enumerate() {
        let at = meth_off + i * 8;
        dex[at..at + 2].copy_from_slice(&c.to_le_bytes());
        dex[at + 2..at + 4].copy_from_slice(&p.to_le_bytes());
        dex[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
    }

    let mut units: Vec<u16> = Vec::with_capacity(1 + 28 * 16 + 1);
    units.push(0x0012); // const/4 v0, 0
    for d in 0u16..28 {
        units.extend_from_slice(&[
            0x0113, d, // const/16 v1, d
            0x1233, 12, // if-ne v2, v1, +12 -> else
            0x00d8, 0x0100, // add-int/lit8 v0, v0, 1
            0x003b, 10, // if-gez v0, +10 -> join
            0x0122, 2, // new-instance v1, IllegalStateException
            0x1070, 1, 1,      // invoke-direct {v1}, <init>()V
            0x0127, // throw v1
            0x00d8, 0x0200, // add-int/lit8 v0, v0, 2 (else)
        ]);
    }
    units.push(0x000f); // return v0

    let code_off = data_at;
    dex[data_at..data_at + 2].copy_from_slice(&3u16.to_le_bytes());
    dex[data_at + 2..data_at + 4].copy_from_slice(&1u16.to_le_bytes());
    dex[data_at + 4..data_at + 6].copy_from_slice(&1u16.to_le_bytes());
    dex[data_at + 6..data_at + 8].copy_from_slice(&0u16.to_le_bytes());
    dex[data_at + 8..data_at + 12].copy_from_slice(&0u32.to_le_bytes());
    dex[data_at + 12..data_at + 16].copy_from_slice(&(units.len() as u32).to_le_bytes());
    data_at += 16;
    for &u in &units {
        dex[data_at..data_at + 2].copy_from_slice(&u.to_le_bytes());
        data_at += 2;
    }
    while !data_at.is_multiple_of(4) {
        data_at += 1;
    }

    let class_data_off = data_at;
    let mut cd = Vec::new();
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 1);
    push_uleb(&mut cd, 0);
    push_uleb(&mut cd, 0x0009);
    push_uleb(&mut cd, code_off as u32);
    dex[data_at..data_at + cd.len()].copy_from_slice(&cd);
    data_at += cd.len();
    while !data_at.is_multiple_of(4) {
        data_at += 1;
    }

    let map_off = data_at;
    dex[map_off..map_off + 4].copy_from_slice(&1u32.to_le_bytes());
    data_at += 16;

    dex[cls_off..cls_off + 4].copy_from_slice(&1u32.to_le_bytes());
    dex[cls_off + 4..cls_off + 8].copy_from_slice(&1u32.to_le_bytes());
    dex[cls_off + 8..cls_off + 12].copy_from_slice(&3u32.to_le_bytes());
    dex[cls_off + 16..cls_off + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    dex[cls_off + 24..cls_off + 28].copy_from_slice(&(class_data_off as u32).to_le_bytes());

    let file_size = (data_at + 3) & !3;
    dex.truncate(file_size);
    dex[32..36].copy_from_slice(&(file_size as u32).to_le_bytes());
    dex[52..56].copy_from_slice(&(map_off as u32).to_le_bytes());
    dex[56..60].copy_from_slice(&(str_vals.len() as u32).to_le_bytes());
    dex[60..64].copy_from_slice(&(str_off as u32).to_le_bytes());
    dex[64..68].copy_from_slice(&5u32.to_le_bytes());
    dex[68..72].copy_from_slice(&(type_off as u32).to_le_bytes());
    dex[72..76].copy_from_slice(&2u32.to_le_bytes());
    dex[76..80].copy_from_slice(&(proto_off as u32).to_le_bytes());
    dex[88..92].copy_from_slice(&2u32.to_le_bytes());
    dex[92..96].copy_from_slice(&(meth_off as u32).to_le_bytes());
    dex[96..100].copy_from_slice(&1u32.to_le_bytes());
    dex[100..104].copy_from_slice(&(cls_off as u32).to_le_bytes());
    let data_size = file_size - data_start;
    dex[104..108].copy_from_slice(&(data_size as u32).to_le_bytes());
    dex[108..112].copy_from_slice(&(data_start as u32).to_le_bytes());

    let t0 = std::time::Instant::now();
    let drep = cuts::dalvik_java::decompile_dex_bytes(
        &dex,
        &cuts::dalvik_java::JavaDecompileOptions::default(),
        &cuts::dalvik_java::JavaLinkContext::default(),
    )
    .expect("decompile 28-diamond throw dex");
    let elapsed = t0.elapsed();
    assert_eq!(drep.classes_emitted, 1);
    assert_eq!(
        drep.fallback_dispatch_methods, 0,
        "{}",
        drep.classes[0].source
    );
    assert!(
        drep.classes[0].source.len() < 16_384,
        "unexpected blowup: {} bytes",
        drep.classes[0].source.len()
    );
    assert!(elapsed.as_millis() < 500, "took {}ms", elapsed.as_millis());
}

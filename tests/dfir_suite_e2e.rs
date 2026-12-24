//! End-to-end tests for Cuts Anything v0.3.x DFIR, Malware Triage, CTI, Memory,
//! Firmware & Taint Suite. Uses 100% synthetic, benign fixtures and RFC 5737
//! documentation IP addresses (`192.0.2.0/24`). Zero real malware or live IOCs.

use std::fs;
use std::io::Write;
use std::process::Command;

use anyhow::Result;
use cuts::{
    api_hash, auto_unpack, capa_map, config_extract, deobfuscate_dse, dropper_triage, ioc_db,
    iot_fs, malware_triage, mem_triage, quarantine_zip, sim_index, stix2_export, string_decode,
    taint_audit, uefi_triage, yara_scan,
};

#[path = "common/mod.rs"]
mod common;
use common::Scratch;

fn make_synthetic_pe(payload: &[u8]) -> Vec<u8> {
    let mut pe = vec![0u8; 512 + payload.len()];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let stub = b"This program cannot be run in DOS mode.";
    pe[0x4E..0x4E + stub.len()].copy_from_slice(stub);
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // PE32+ opt header
    pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+ magic
    let sec = 0x80 + 24 + 0xF0;
    pe[sec..sec + 5].copy_from_slice(b".text");
    let sz = payload.len() as u32;
    pe[sec + 8..sec + 12].copy_from_slice(&sz.to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&sz.to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&512u32.to_le_bytes());
    pe[512..512 + payload.len()].copy_from_slice(payload);
    pe
}

#[test]
fn dfir_suite_end_to_end_with_synthetic_fixtures() -> Result<()> {
    let scratch = Scratch::new("dfir_suite_e2e");

    // 1. Offline Infoblox-style CC BY 4.0 IOC DB build & O(log N) lookup.
    let ioc_csv = scratch.file(
        "intel.csv",
        b"indicator,type,feed\n192.0.2.55,ip,synthetic-feed\nc2-demo.invalid,domain,synthetic-feed\n",
    );
    let ioc_bin = scratch.path().join("intel.cuts-ioc");
    let hdr = ioc_db::build_ioc_db(&ioc_csv, &ioc_bin, Some("Synthetic Test Feed (CC BY 4.0)"))?;
    assert!(hdr.attribution.contains("CC BY 4.0"));

    // 2. Synthetic benign PE containing RFC 5737 IOCs, API hash, YARA marker, config JSON, and XOR string.
    let xor_url: Vec<u8> = b"http://192.0.2.77/beacon"
        .iter()
        .map(|b| b ^ 0x42)
        .collect();
    let mut body = Vec::new();
    body.extend_from_slice(
        b"CUTS_SYNTHETIC_DFIR_MARKER UPX0 UPX1 VirtualAllocEx WriteProcessMemory \
          CurrentVersion\\Run http://192.0.2.55/cfg c2-demo.invalid \
          {\"c2\":\"192.0.2.55\",\"url\":\"http://192.0.2.55/cfg\",\"mutex\":\"Global\\\\CutsE2E\"} ",
    );
    body.extend_from_slice(&xor_url);
    body.push(0);
    // Embed ROR13 hash for VirtualAlloc (0x91AFCA54) as little-endian u32.
    body.extend_from_slice(&0x91AF_CA54u32.to_le_bytes());
    let pe_bytes = make_synthetic_pe(&body);
    let pe_path = scratch.file("synthetic_sample.exe", &pe_bytes);

    // 3. Quarantine ZIP loader check.
    let zip_path = scratch.path().join("quarantine.zip");
    {
        let f = fs::File::create(&zip_path)?;
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file(
            "synthetic_sample.exe",
            zip::write::SimpleFileOptions::default(),
        )?;
        zw.write_all(&pe_bytes)?;
        zw.finish()?;
    }
    let (_zname, zbytes) = quarantine_zip::load_input_bytes_maybe_zip(&zip_path, None, None)?;
    assert_eq!(zbytes.len(), pe_bytes.len());

    // 4. malware-triage + offline IOC match + STIX 2.1 validation.
    let triage = malware_triage::triage_path(&pe_path, None, None, Some(&ioc_bin))?;
    assert_eq!(triage.hashes.sha256.len(), 64);
    assert!(triage.iocs.ipv4.iter().any(|ip| ip == "192.0.2.55"));
    assert!(
        triage
            .offline_matches
            .iter()
            .any(|m| m.indicator == "192.0.2.55")
    );

    let capa = capa_map::map_path(&pe_path, None, None)?;
    assert!(capa.matches.iter().any(|m| m.technique_id == "T1547"));

    let attacks: Vec<(String, String)> = capa
        .matches
        .iter()
        .map(|m| (m.technique_id.clone(), m.name.clone()))
        .collect();
    let input = stix2_export::StixExportInput {
        sample_name: triage.sample_name.clone(),
        md5: triage.hashes.md5.clone(),
        sha1: triage.hashes.sha1.clone(),
        sha256: triage.hashes.sha256.clone(),
        imphash: triage.hashes.imphash.clone(),
        tlsh: triage.hashes.tlsh.clone(),
        ipv4s: vec!["192.0.2.55".to_owned()],
        domains: vec!["c2-demo.invalid".to_owned()],
        urls: vec!["http://192.0.2.55/cfg".to_owned()],
        yara_rules: Vec::new(),
        attack_techniques: attacks,
        offline_attributions: Vec::new(),
    };
    let bundle = stix2_export::build_stix2_bundle(&input);
    let stix_path = scratch.file(
        "bundle.stix2.json",
        serde_json::to_string_pretty(&bundle)?.as_bytes(),
    );
    let val_script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/validate_stix2.py");
    let py = Command::new("python")
        .arg(&val_script)
        .arg(&stix_path)
        .output();
    if let Ok(out) = py {
        assert!(
            out.status.success(),
            "validate_stix2.py failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 5. api-hash-resolve, string-decode, yara-scan, config-extract, auto-unpack, DSE.
    let ah = api_hash::resolve_api_hashes_bytes(
        &pe_bytes,
        "synthetic_sample.exe",
        &[],
        api_hash::HashAlgo::all(),
    )?;
    assert!(ah.candidates_scanned > 0);
    let _sd = string_decode::decode_strings_bytes(&pe_bytes, "synthetic_sample.exe")?;
    let ys = yara_scan::scan_yara_bytes(&pe_bytes, "synthetic_sample.exe", None, true, true)?;
    assert!(ys.matches.iter().any(|m| m.rule == "Packer_UPX"));
    assert!(ys.draft_rule.is_some());

    let cfg = config_extract::extract_config_bytes("synthetic_sample.exe", &pe_bytes, None)?;
    assert!(cfg.c2_urls.iter().any(|u| u.contains("192.0.2.55/cfg")));
    let _unp = auto_unpack::unpack_bytes("synthetic_sample.exe", &pe_bytes, None)?;
    let (cleaned, removed) = deobfuscate_dse::eliminate_dead_c_assignments(
        "{\n  int junk_1 = 123;\n  int x = 5;\n  return x;\n}\n",
    );
    assert!(removed >= 1 && !cleaned.contains("junk_1"), "{cleaned}");

    // 6. similarity index, dropper, memory dump, taint audit, UEFI, IoT FS.
    let mut sidx = sim_index::SimIndex::new();
    sidx.insert("sample_1.exe".to_owned(), &pe_bytes);
    let srep = sidx.query("query.exe", &pe_bytes, 0.5, 5);
    assert_eq!(
        srep.matches.first().map(|m| m.id.as_str()),
        Some("sample_1.exe")
    );

    let drop = dropper_triage::triage_bytes(
        "lure.hta",
        b"<script>CreateObject('WScript.Shell').Run('http://192.0.2.8')</script>",
    )?;
    assert_eq!(drop.file_kind, "hta");

    let mut mdmp = vec![0u8; 64];
    mdmp[0..4].copy_from_slice(b"MDMP");
    mdmp[12..16].copy_from_slice(&32u32.to_le_bytes());
    let mem = mem_triage::triage_memory_bytes("crash.dmp", &mdmp)?;
    assert_eq!(mem.format, "minidump_mdmp");

    let tnt = taint_audit::audit_text_flows("app.c", "recv(s, buf, 64, 0);\nsystem(buf);\n");
    assert!(!tnt.findings.is_empty());

    let mut rom = vec![0xFFu8; 128];
    rom[0x20..0x28].copy_from_slice(&128u64.to_le_bytes());
    rom[0x28..0x2C].copy_from_slice(b"_FVH");
    rom[0x30..0x32].copy_from_slice(&0x0048u16.to_le_bytes());
    let uefi = uefi_triage::triage_uefi_bytes("bios.rom", &rom)?;
    assert_eq!(uefi.volumes.len(), 1);

    let mut sq = vec![0u8; 96];
    sq[0..4].copy_from_slice(b"hsqs");
    sq[12..16].copy_from_slice(&131_072u32.to_le_bytes());
    sq[28..30].copy_from_slice(&4u16.to_le_bytes());
    let iot = iot_fs::inspect_iot_bytes("fw.bin", &sq)?;
    assert_eq!(iot.images[0].fs_type, "squashfs_v4");

    Ok(())
}

//! Fast standalone integration test suite for the Cuts Anything IoT & MCU Endgame Suite.
//! Runs in seconds via `cargo test --test iot_mcu_suite_e2e`.

use std::fs;
use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

#[test]
fn xtensa_zero_overhead_loop_completes_without_partial() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("xtensa_loop_e2e").unwrap();
    // Xtensa windowed function:
    //   0x4000_0000: entry a1, 32        (36 41 00)
    //   0x4000_0003: loopnez a2, +4+2    (76 92 02) -> LEND = 0x4000_0003 + 4 + 2 = 0x4000_0009
    //   0x4000_0006: addi a3, a3, 1      (32 c3 01) -> len 3 -> next = 0x4000_0009
    //   0x4000_0009: retw.n              (1d f0)
    let code: Vec<u8> = vec![
        0x36, 0x41, 0x00, // entry a1, 32
        0x76, 0x92, 0x02, // loopnez a2, 0x4000_0009
        0x32, 0xc3, 0x01, // addi a3, a3, 1
        0x1d, 0xf0, // retw.n
        0x00,
    ];
    let elf = cuts::mcu_reconstruct::synthesize_flat_elf32(
        &code,
        0x4000_0000,
        0x4000_0000,
        94, // EM_XTENSA
        0x300,
        &[("loop_fn".to_owned(), 0x4000_0000)],
    );
    let elf_p = td.path().join("loop.elf");
    fs::write(&elf_p, &elf).unwrap();

    let img = cuts::image::Image::open(&elf_p).unwrap();
    let graph = cuts::analysis::analyze_function(
        &img,
        0x4000_0000,
        cuts::analysis::Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
    )
    .unwrap();
    assert_eq!(
        graph.status,
        cuts::analysis::AnalysisStatus::Complete,
        "Xtensa loopnez function should finish Complete, not Partial: {:?}",
        graph.warnings
    );
    let has_loop = graph
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .any(|i| i.text.starts_with("loopnez"));
    assert!(has_loop, "expected loopnez instruction in graph");
}

#[test]
fn cortex_m_auto_base_and_1shot_mcu_reconstruct() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("cortex_m_e2e").unwrap();
    // Build raw headerless STM32 Cortex-M4 image (base = 0x0800_0000, 512 bytes)
    let mut fw = vec![0x00u8; 512];
    // Vector 0: Initial SP = 0x2002_0000 (STM32F4 SRAM)
    fw[0..4].copy_from_slice(&0x2002_0000u32.to_le_bytes());
    // Vector 1: Reset_Handler = 0x0800_0101 (Thumb bit set!)
    fw[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
    // Vector 2: NMI_Handler = 0x0800_0111
    fw[8..12].copy_from_slice(&0x0800_0111u32.to_le_bytes());
    // Vector 3: HardFault_Handler = 0x0800_0111
    fw[12..16].copy_from_slice(&0x0800_0111u32.to_le_bytes());
    // Vector 15: SysTick_Handler = 0x0800_0121
    fw[60..64].copy_from_slice(&0x0800_0121u32.to_le_bytes());

    // Reset_Handler at +0x100: PUSH {r4, lr} (0xB510), MOVS r0, #1 (0x2001), POP {r4, pc} (0xBD10)
    fw[0x100..0x106].copy_from_slice(&[0x10, 0xB5, 0x01, 0x20, 0x10, 0xBD]);
    // NMI / HardFault at +0x110: BX LR (0x4770)
    fw[0x110..0x112].copy_from_slice(&[0x70, 0x47]);
    // SysTick_Handler at +0x120: MOVS r0, #0 (0x2000), BX LR (0x4770)
    fw[0x120..0x124].copy_from_slice(&[0x00, 0x20, 0x70, 0x47]);

    let vt = cuts::mcu_reconstruct::detect_cortex_m_vector_table(&fw).unwrap();
    assert_eq!(vt.inferred_base, 0x0800_0000);
    assert_eq!(vt.reset_handler, 0x0800_0100);
    assert!(vt.vectors.iter().any(|v| v.name == "Reset_Handler"));
    assert!(vt.vectors.iter().any(|v| v.name == "SysTick_Handler"));

    let fw_path = td.path().join("stm32_washer.bin");
    fs::write(&fw_path, &fw).unwrap();
    let out_dir = td.path().join("rebuilt_ws");
    let rep = cuts::mcu_reconstruct::reconstruct_mcu_firmware(&fw_path, None, Some(&out_dir), 16)
        .unwrap();
    assert_eq!(rep.status, "ok");
    assert_eq!(rep.detected_arch, "thumb");
    assert_eq!(rep.base_address_hex, "0x08000000");
    assert!(rep.decompiled_functions_count >= 1);
    assert!(out_dir.join("reconstructed.elf").is_file());
    assert!(out_dir.join("src/reconstructed_firmware.cpp").is_file());
    assert!(out_dir.join("cuts_reconstruct_report.json").is_file());
}

#[test]
fn lvgl_v9_and_v8_png_round_trip_exact_pixels() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("lvgl_rt_e2e").unwrap();
    // Create a 2x2 LVGL v9 ARGB8888 image -> decode to PNG -> re-encode to LVGL v9 ARGB8888 & v8 RGB565 -> decode back!
    let mut lv9 = vec![0u8; 12 + 4 * 4];
    lv9[0] = cuts::iot_ecosystem::LVGL_V9_IMAGE_MAGIC;
    lv9[1] = 0x10; // ARGB8888 (BGRA LE)
    lv9[4..6].copy_from_slice(&2u16.to_le_bytes());
    lv9[6..8].copy_from_slice(&2u16.to_le_bytes());
    lv9[8..10].copy_from_slice(&8u16.to_le_bytes());
    // Pixels: Red, Green, Blue, White
    lv9[12..16].copy_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
    lv9[16..20].copy_from_slice(&[0x00, 0xFF, 0x00, 0xFF]);
    lv9[20..24].copy_from_slice(&[0xFF, 0x00, 0x00, 0xFF]);
    lv9[24..28].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0x80]);

    let png1 = td.path().join("orig.png");
    let dec1 = cuts::iot_ecosystem::decode_lvgl_binary_bytes(&lv9, Some(&png1)).unwrap();
    assert_eq!((dec1.width, dec1.height), (2, 2));

    let png1_bytes = fs::read(&png1).unwrap();
    let (re_lv9, enc9) =
        cuts::iot_modding::encode_png_to_lvgl_bytes(&png1_bytes, "argb8888", 9).unwrap();
    assert_eq!(enc9.lvgl_version, "v9");
    assert_eq!(re_lv9, lv9, "LVGL v9 ARGB8888 round-trip must be bit-exact");

    let (re_lv8, enc8) =
        cuts::iot_modding::encode_png_to_lvgl_bytes(&png1_bytes, "rgb565", 8).unwrap();
    assert_eq!(enc8.lvgl_version, "v8");
    let png2 = td.path().join("from_v8.png");
    let dec8 = cuts::iot_ecosystem::decode_lvgl_binary_bytes(&re_lv8, Some(&png2)).unwrap();
    assert_eq!(dec8.version, "v8");
    let (w, h, rgba) = cuts::iot_modding::decode_png_to_rgba8(&fs::read(&png2).unwrap()).unwrap();
    assert_eq!((w, h), (2, 2));
    assert_eq!(rgba[0], 255); // Red pixel R=255
    assert_eq!(rgba[5], 255); // Green pixel G=255
}

#[test]
fn littlefs_v2_round_trip_and_spiffs_and_nvs_edit() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("lfs_spiffs_nvs_e2e").unwrap();

    // 1. LittleFS v2 pack (inline + multi-block CTZ file > 5 KB) -> unpack -> verify byte-exact
    let src_dir = td.path().join("lfs_in");
    fs::create_dir_all(&src_dir).unwrap();
    let cfg_body = b"{\"wifi\":\"CutsLab\",\"ota\":\"https://ota.local\"}";
    let big_body: Vec<u8> = (0..6000).map(|i| (i % 251) as u8).collect();
    fs::write(src_dir.join("config.json"), cfg_body).unwrap();
    fs::write(src_dir.join("webapp.js"), &big_body).unwrap();

    let lfs_bin = td.path().join("littlefs.bin");
    let pk = cuts::iot_modding::pack_littlefs_v2_dir(&src_dir, &lfs_bin, 4096, 16).unwrap();
    assert_eq!(pk.files.len(), 2);

    let lfs_out = td.path().join("lfs_out");
    let unp =
        cuts::iot_modding::unpack_littlefs_v2_bytes(&fs::read(&lfs_bin).unwrap(), Some(&lfs_out))
            .unwrap();
    assert_eq!(unp.files.len(), 2);
    assert_eq!(fs::read(lfs_out.join("config.json")).unwrap(), cfg_body);
    assert_eq!(fs::read(lfs_out.join("webapp.js")).unwrap(), big_body);

    // 2. SPIFFS synthetic unpack
    let mut spiffs = vec![0xFFu8; 256 * 4];
    // Page 0: Index header (obj_id = 0x8001, span_ix = 0, flags = 0xFA -> used=0, deleted=1, index=0)
    spiffs[0..2].copy_from_slice(&0x8001u16.to_le_bytes());
    spiffs[2..4].copy_from_slice(&0u16.to_le_bytes());
    spiffs[4] = 0xFA;
    spiffs[8..12].copy_from_slice(&11u32.to_le_bytes()); // size = 11
    spiffs[12] = 1; // file
    spiffs[13..22].copy_from_slice(b"hello.txt");
    spiffs[22] = 0;
    // Page 1: Data page (obj_id = 0x0001, span_ix = 0, flags = 0xFE -> used=0, deleted=1, data=1)
    spiffs[256..258].copy_from_slice(&0x0001u16.to_le_bytes());
    spiffs[258..260].copy_from_slice(&0u16.to_le_bytes());
    spiffs[260] = 0xFE;
    spiffs[261..272].copy_from_slice(b"HelloSPIFFS");
    let sp_out = td.path().join("spiffs_out");
    let sp_rep = cuts::iot_modding::unpack_spiffs_bytes(&spiffs, 256, Some(&sp_out)).unwrap();
    assert_eq!(sp_rep.files.len(), 1);
    assert_eq!(fs::read(sp_out.join("hello.txt")).unwrap(), b"HelloSPIFFS");

    // 3. ESP-IDF NVS Edit & verify with esp_idf::parse_nvs_bytes
    let blank_nvs = vec![0xFFu8; 4096 * 2];
    let (edited_nvs, edit_rep) = cuts::iot_modding::edit_esp_nvs_bytes(
        &blank_nvs,
        &[
            ("wifi".into(), "ssid".into(), "SmartHome5G".into()),
            ("device".into(), "baud".into(), "u32:115200".into()),
            ("device".into(), "ota_url".into(), "https://my.local/ota".into()),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(edit_rep.operations_applied.len(), 3);
    let parsed_nvs = cuts::esp_idf::parse_nvs_bytes(&edited_nvs).unwrap();
    assert!(parsed_nvs
        .entries
        .iter()
        .any(|e| e.namespace == "wifi" && e.key == "ssid" && e.value == "SmartHome5G"));
    assert!(parsed_nvs
        .entries
        .iter()
        .any(|e| e.namespace == "device" && e.key == "baud" && e.value == 115200));
    assert!(parsed_nvs
        .entries
        .iter()
        .any(|e| e.namespace == "device" && e.key == "ota_url" && e.value == "https://my.local/ota"));
}

#[test]
fn esp_sr_models_and_xiaozhi_p3_audio() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("sr_p3_e2e").unwrap();
    // Synthetic srmodels.bin: 1 model "wn9_nihaoxiaozhi_tts", 1 file "_MODEL_INFO_"
    let mut sr = Vec::new();
    sr.extend_from_slice(&1u32.to_le_bytes()); // model_num
    let mut mname = [0u8; 32];
    mname[..20].copy_from_slice(b"wn9_nihaoxiaozhi_tts");
    sr.extend_from_slice(&mname);
    sr.extend_from_slice(&1u32.to_le_bytes()); // file_num
    let mut fname = [0u8; 32];
    fname[..12].copy_from_slice(b"_MODEL_INFO_");
    sr.extend_from_slice(&fname);
    let data_off = (4 + 36 + 40) as u32;
    let info_txt = b"WakeNet9: Ni Hao Xiao Zhi";
    sr.extend_from_slice(&data_off.to_le_bytes());
    sr.extend_from_slice(&(info_txt.len() as u32).to_le_bytes());
    sr.extend_from_slice(info_txt);

    let sr_rep = cuts::iot_modding::inspect_esp_sr_models(&sr).unwrap();
    assert_eq!(sr_rep.model_count, 1);
    assert_eq!(sr_rep.models[0].model_name, "wn9_nihaoxiaozhi_tts");
    assert!(sr_rep.model_info_snippets[0].contains("WakeNet9"));

    // Synthetic Xiaozhi .p3 (5 Opus frames of 40 bytes each)
    let mut p3 = Vec::new();
    for i in 0..5u8 {
        p3.extend_from_slice(&[0x00, 0x00, 0x00, 40]);
        p3.extend_from_slice(&vec![0xA0 + i; 40]);
    }
    let opus_p = td.path().join("voice.opus");
    let wav_p = td.path().join("preview.wav");
    let pkt_p = td.path().join("packets.json");
    let p3_rep = cuts::iot_modding::inspect_p3_audio_bytes(
        &p3,
        Some(&opus_p),
        Some(&wav_p),
        Some(&pkt_p),
    )
    .unwrap();
    assert_eq!(p3_rep.frame_count, 5);
    assert_eq!(p3_rep.estimated_duration_ms_60ms_frame, 300);
    let ogg_bytes = fs::read(&opus_p).unwrap();
    assert!(ogg_bytes.starts_with(b"OggS"));
    // Lossless round-trip: Ogg Opus -> Xiaozhi .p3 must match original byte-for-byte!
    let (repacked_p3, pk_rep) = cuts::iot_modding::pack_ogg_opus_to_p3_bytes(&ogg_bytes).unwrap();
    assert_eq!(pk_rep.frame_count, 5);
    assert_eq!(repacked_p3, p3, "lossless .p3 <-> .opus round-trip must be byte-exact");
    assert!(fs::read(&wav_p).unwrap().starts_with(b"RIFF"));
    assert!(pkt_p.is_file());
}

#[test]
fn iot_fs_extracts_jffs2_zlib_uboot_uimage_fit_and_android_ota_crau() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("iot_fs_e2e").unwrap();

    // 1. JFFS2 with DIRENT ("rc.local") + ZLIB-compressed INODE ("echo ok\n")
    let mut jffs = Vec::new();
    // DIRENT node (48 bytes)
    let mut d = vec![0u8; 48];
    d[0..2].copy_from_slice(&0x1985u16.to_le_bytes());
    d[2..4].copy_from_slice(&0xE001u16.to_le_bytes());
    d[4..8].copy_from_slice(&48u32.to_le_bytes());
    d[12..16].copy_from_slice(&1u32.to_le_bytes()); // pino
    d[20..24].copy_from_slice(&7u32.to_le_bytes()); // ino = 7
    d[36] = 8; // nsize
    d[40..48].copy_from_slice(b"rc.local");
    jffs.extend_from_slice(&d);
    // ZLIB compressed INODE node for ino = 7
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(b"echo ok\n").unwrap();
    let zdata = zenc.finish().unwrap();
    let mut ino_node = vec![0u8; 68 + zdata.len()];
    let totlen = ino_node.len() as u32;
    ino_node[0..2].copy_from_slice(&0x1985u16.to_le_bytes());
    ino_node[2..4].copy_from_slice(&0xE002u16.to_le_bytes());
    ino_node[4..8].copy_from_slice(&totlen.to_le_bytes());
    ino_node[12..16].copy_from_slice(&7u32.to_le_bytes()); // ino = 7
    ino_node[16..20].copy_from_slice(&1u32.to_le_bytes()); // version = 1
    ino_node[44..48].copy_from_slice(&0u32.to_le_bytes()); // offset = 0
    ino_node[48..52].copy_from_slice(&(zdata.len() as u32).to_le_bytes()); // csize
    ino_node[52..56].copy_from_slice(&8u32.to_le_bytes()); // dsize
    ino_node[56] = 6; // JFFS2_COMPR_ZLIB
    ino_node[68..].copy_from_slice(&zdata);
    jffs.extend_from_slice(&ino_node);

    let j_path = td.path().join("flash.jffs2");
    fs::write(&j_path, &jffs).unwrap();
    let j_out = td.path().join("j_out");
    let j_rep = cuts::iot_fs::unpack_iot_path(&j_path, None, Some(&j_out)).unwrap();
    assert!(j_rep.images.iter().any(|i| i.fs_type == "jffs2"));
    assert_eq!(fs::read(j_out.join("jffs2_0/rc.local")).unwrap(), b"echo ok\n");

    // 2. U-Boot Legacy uImage
    let mut ui = vec![0u8; 64 + 16];
    ui[0..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
    ui[12..16].copy_from_slice(&16u32.to_be_bytes());
    ui[32..44].copy_from_slice(b"Linux-5.15.0");
    ui[64..80].copy_from_slice(b"KERNEL_PAYLOAD!!");
    let ui_path = td.path().join("uImage");
    fs::write(&ui_path, &ui).unwrap();
    let ui_out = td.path().join("ui_out");
    let ui_rep = cuts::iot_fs::unpack_iot_path(&ui_path, None, Some(&ui_out)).unwrap();
    assert!(ui_rep.images.iter().any(|i| i.fs_type == "uboot_uimage"));
    assert_eq!(
        fs::read(ui_out.join("uimage_0_payload.bin")).unwrap(),
        b"KERNEL_PAYLOAD!!"
    );

    // 3. Android / Smart-TV OTA payload.bin (`CrAU`)
    // Protobuf manifest: field 13 (tag 0x6A), submessage field 1 (tag 0x0A, len 4, "boot")
    let manifest = vec![0x6A, 0x06, 0x0A, 0x04, b'b', b'o', b'o', b't'];
    let mut ota = Vec::new();
    ota.extend_from_slice(b"CrAU");
    ota.extend_from_slice(&2u64.to_be_bytes()); // version 2
    ota.extend_from_slice(&(manifest.len() as u64).to_be_bytes());
    ota.extend_from_slice(&0u32.to_be_bytes()); // meta sig len
    ota.extend_from_slice(&manifest);
    let ota_rep = cuts::iot_fs::inspect_iot_bytes("payload.bin", &ota).unwrap();
    let crau = ota_rep
        .images
        .iter()
        .find(|i| i.fs_type == "android_ota_crau")
        .unwrap();
    assert!(crau.recovered_names.iter().any(|n| n == "boot"));
}

#[test]
fn mcs51_8051_appliance_disasm_and_c_lifter() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("mcs51_e2e").unwrap();
    // 8051 washing-machine relay firmware:
    //   0x0000: LJMP 0x0030       (02 00 30)
    //   0x0030: MOV TMOD, #0x01   (75 89 01)
    //   0x0033: SETB P1.0         (D2 90)
    //   0x0035: LCALL 0x0040      (12 00 40)
    //   0x0038: RET               (22)
    //   0x0040: MOV R7, #0x10     (7F 10)
    //   0x0042: DJNZ R7, 0x0042   (DF FE)
    //   0x0044: RET               (22)
    let mut bin = vec![0xFFu8; 0x50];
    bin[0x00..0x03].copy_from_slice(&[0x02, 0x00, 0x30]);
    bin[0x30..0x39].copy_from_slice(&[0x75, 0x89, 0x01, 0xD2, 0x90, 0x12, 0x00, 0x40, 0x22]);
    bin[0x40..0x45].copy_from_slice(&[0x7F, 0x10, 0xDF, 0xFE, 0x22]);

    let p = td.path().join("washer_stc8.bin");
    fs::write(&p, &bin).unwrap();
    let out_c = td.path().join("washer.c");
    let rep = cuts::mcs51::decompile_mcs51_path(&p, Some(&out_c)).unwrap();
    assert_eq!(rep.status, "ok");
    assert!(rep.functions.len() >= 2);
    assert!(rep.c_source.contains("TMOD = 0x01;"), "{}", rep.c_source);
    assert!(rep.c_source.contains("P1_b0 = 1;"), "{}", rep.c_source);
    assert!(rep.c_source.contains("sub_0040();"), "{}", rep.c_source);
    assert!(rep.c_source.contains("if (--R7 != 0) goto L_0042;"), "{}", rep.c_source);
}

#[test]
fn fw_diff_and_studio_iot_workbench_export() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("fw_diff_studio_e2e").unwrap();
    let v1 = td.path().join("fw_v1.bin");
    let v2 = td.path().join("fw_v2.bin");
    let mut b1 = vec![0u8; 8192];
    b1[0..64].copy_from_slice(b"ESP-IDF esp_wifi https://v1.example.com/ota cmnd/lamp/POWER     ");
    let mut b2 = b1.clone();
    b2[4096..4160].copy_from_slice(b"ESP-IDF esp_wifi https://v2.example.com/ota cmnd/lamp/BRIGHT    ");
    fs::write(&v1, &b1).unwrap();
    fs::write(&v2, &b2).unwrap();

    let diff = cuts::fw_diff::diff_firmware_paths(&v1, &v2).unwrap();
    assert!(!diff.identical);
    assert_eq!(diff.total_4k_pages, 2);
    assert_eq!(diff.changed_4k_pages, 1);
    assert!(diff.added_endpoints.iter().any(|u| u.contains("v2.example.com")));
    assert!(diff.added_mqtt_topics.iter().any(|t| t == "cmnd/lamp/BRIGHT"));

    // Write fw_diff.json into a Studio workspace and verify `/api/iot` payload & offline HTML export
    let ws = td.path().join("studio_ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("fw_diff.json"), serde_json::to_string_pretty(&diff).unwrap()).unwrap();
    let iot_val = cuts::studio_server::build_iot_value(&ws);
    assert_eq!(iot_val["live"], true);
    assert_eq!(iot_val["fw_diff"]["changed_4k_pages"], 1);

    let html_out = td.path().join("studio.html");
    let exp = cuts::studio_server::export_studio_html(&ws, &html_out).unwrap();
    assert_eq!(exp.status, "ok");
    let html = fs::read_to_string(&html_out).unwrap();
    assert!(html.contains("id=\"view-iot\""));
    assert!(html.contains("renderIotView"));
}

#[test]
fn xtensa_longcalls_resolve_complete_and_capture_call_target() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("xtensa_longcall_e2e").unwrap();
    // Layout at 0x4200_0000:
    //   0x4200_0000: literal pool word = 0x4000_0548 (ESP32-S3 esp_rom_printf!)
    //   0x4200_0004: entry a1, 32       (36 41 00)
    //   0x4200_0007: l32r a8, 0x42000000
    //     PC=0x42000007 -> ((PC+3)&!3) = 0x42000008; offset = -8 -> imm16 = -2 = 0xFFFE
    //     l32r encoding: op0=1, t=8 -> byte0 = 0x81, imm16 LE = 0xFE, 0xFF
    //   0x4200_000A: callx8 a8          (e0 08 00)
    //   0x4200_000D: retw.n             (1d f0)
    let mut code = Vec::new();
    code.extend_from_slice(&0x4000_0548u32.to_le_bytes()); // 0x42000000
    code.extend_from_slice(&[
        0x36, 0x41, 0x00, // 0x42000004: entry a1, 32
        0x81, 0xFE, 0xFF, // 0x42000007: l32r a8, 0x42000000
        0xE0, 0x08, 0x00, // 0x4200000A: callx8 a8
        0x1D, 0xF0, // 0x4200000D: retw.n
        0x00,
    ]);
    let elf = cuts::mcu_reconstruct::synthesize_flat_elf32(
        &code,
        0x4200_0000,
        0x4200_0004,
        94, // EM_XTENSA
        0x300,
        &[("longcall_fn".to_owned(), 0x4200_0004)],
    );
    let elf_p = td.path().join("longcall.elf");
    fs::write(&elf_p, &elf).unwrap();

    let img = cuts::image::Image::open(&elf_p).unwrap();
    let graph = cuts::analysis::analyze_function(
        &img,
        0x4200_0004,
        cuts::analysis::Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
    )
    .unwrap();
    assert_eq!(
        graph.status,
        cuts::analysis::AnalysisStatus::Complete,
        "Xtensa -mlongcalls (l32r+callx8) must resolve Complete: {:?}",
        graph.warnings
    );
    assert!(
        graph.call_targets.contains(&0x4000_0548),
        "expected resolved ROM target 0x40000548 in call_targets: {:?}",
        graph.call_targets
    );
}

#[test]
fn hardware_bridge_probe_and_safe_dry_run_validation() {
    let probe = cuts::hw_bridge::probe_hardware_bridge();
    assert_eq!(probe.status, "ok");
    assert!(probe.tools.iter().any(|t| t.name == "esptool"));

    let td = cuts::oss_resolver::create_scoped_temp_dir("hw_bridge_e2e").unwrap();
    let dump_plan = cuts::hw_bridge::run_hw_dump(&cuts::hw_bridge::HwDumpParams {
        tool: "esptool".into(),
        port: Some("COM3".into()),
        chip: "esp32s3".into(),
        baud: 460800,
        offset: 0x0,
        size: 0x400000,
        out_path: td.path().join("dump.bin"),
        auto_reconstruct: None,
        confirm: false,
    })
    .unwrap();
    assert_eq!(dump_plan.status, "dry_run");
    assert!(dump_plan.dry_run);
    assert!(dump_plan.command_preview.contains("read_flash 0x0 0x400000"));

    // Unsafe shell metacharacters in port must be rejected!
    let bad = cuts::hw_bridge::run_hw_dump(&cuts::hw_bridge::HwDumpParams {
        tool: "esptool".into(),
        port: Some("COM3;calc".into()),
        chip: "esp32s3".into(),
        baud: 460800,
        offset: 0x0,
        size: 0x1000,
        out_path: td.path().join("x.bin"),
        auto_reconstruct: None,
        confirm: false,
    });
    assert!(bad.is_err(), "shell metacharacters in port must be rejected");

    let fw = td.path().join("assets.bin");
    fs::write(&fw, b"DUMMY_ASSET").unwrap();
    let flash_plan = cuts::hw_bridge::run_hw_flash(&cuts::hw_bridge::HwFlashParams {
        tool: "esptool".into(),
        port: Some("COM3".into()),
        chip: "esp32s3".into(),
        baud: 460800,
        offset: 0x800000,
        input_path: fw,
        confirm: false,
    })
    .unwrap();
    assert_eq!(flash_plan.status, "dry_run");
    assert!(flash_plan.command_preview.contains("write_flash 0x800000"));
}

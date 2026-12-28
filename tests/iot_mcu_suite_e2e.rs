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

#[test]
fn esp32_s31_riscv32_header_and_elf_conversion() {
    // Synthesize a valid ESP32-S31 (chip_id = 32, dual-core RISC-V32) 0xE9 app image
    let mut img = vec![0u8; 24];
    img[0] = cuts::esp_idf::ESP_IMAGE_HEADER_MAGIC;
    img[1] = 1; // 1 segment
    img[2] = 2; // DIO
    img[3] = 0x20; // 4 MB flash
    img[4..8].copy_from_slice(&0x4200_0000u32.to_le_bytes()); // entry
    img[12..14].copy_from_slice(&32u16.to_le_bytes()); // chip_id = 32 (ESP32-S31!)
    img[23] = 0; // no trailing sha256

    // Segment 0: IROM @ 0x4200_0000, 16 bytes of RISC-V32 code (`addi sp,sp,-16; ret`)
    let seg_data: [u8; 16] = [
        0x13, 0x01, 0x01, 0xFF, // addi sp, sp, -16
        0x13, 0x01, 0x01, 0x01, // addi sp, sp, 16
        0x67, 0x80, 0x00, 0x00, // ret
        0x13, 0x00, 0x00, 0x00, // nop
    ];
    img.extend_from_slice(&0x4200_0000u32.to_le_bytes());
    img.extend_from_slice(&(seg_data.len() as u32).to_le_bytes());
    img.extend_from_slice(&seg_data);
    let mut chk = 0xEFu8;
    for &b in &seg_data {
        chk ^= b;
    }
    while (img.len() + 1) % 16 != 0 {
        img.push(0);
    }
    img.push(chk);

    assert!(cuts::esp_idf::has_esp_idf_image_header(&img));
    let (elf, rep) = cuts::esp_idf::convert_esp_image_to_elf(&img).unwrap();
    assert_eq!(rep.chip.chip_id, 32);
    assert_eq!(rep.chip.chip_name, "ESP32-S31");
    assert_eq!(rep.chip.elf_machine, 243); // EM_RISCV
    assert!(rep.checksum_valid);
    assert!(elf.starts_with(b"\x7fELF"));
    assert_eq!(u16::from_le_bytes([elf[18], elf[19]]), 243);
}

#[test]
fn esp_symbols_rom_and_sdk_auto_naming_with_call_depth() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("esp_sym_depth_e2e").unwrap();
    // Build a minimal ESP32-S3 0xE9 firmware with 2 segments:
    //   Seg 0 (DROM @ 0x3C00_0000): "nvs_open\0" @ 0x3C00_0000, "otto_servo_walk\0" @ 0x3C00_0020
    //   Seg 1 (IROM @ 0x4200_0000):
    //     0x4200_0000: lit0 = 0x3C00_0020 ("otto_servo_walk")
    //     0x4200_0004: lit1 = 0x4000_11E8 (ESP32-S3 Mask ROM `memset`!)
    //     0x4200_0008: lit2 = 0x4200_0030 (pure-math helper function with NO strings!)
    //     0x4200_000C: fn_main: entry a1, 32 (36 41 00); l32r a10, 0x4200_0000; l32r a8, 0x4200_0004; callx8 a8; l32r a8, 0x4200_0008; callx8 a8; retw.n
    //     0x4200_0030: fn_helper (NO strings!): entry a1, 16 (36 21 00); addi a2, a2, 7; retw.n
    let mut drom = vec![0u8; 64];
    drom[0..9].copy_from_slice(b"nvs_open\0");
    drom[32..48].copy_from_slice(b"otto_servo_walk\0");

    let mut irom = vec![0u8; 0x60];
    irom[0x00..0x04].copy_from_slice(&0x3C00_0020u32.to_le_bytes()); // lit0
    irom[0x04..0x08].copy_from_slice(&0x4000_11E8u32.to_le_bytes()); // lit1 -> memset
    irom[0x08..0x0C].copy_from_slice(&0x4200_0030u32.to_le_bytes()); // lit2 -> helper
    // fn_main @ 0x4200_000C:
    //   0x0C: entry a1, 32           (36 41 00)
    //   0x0F: l32r a10, 0x4200_0000  (PC=0x0F -> ((0x0F+3)&!3)=0x10; off=-16 -> imm16=-4=0xFFFC -> a1 fc ff)
    //   0x12: l32r a8, 0x4200_0004   (PC=0x12 -> ((0x12+3)&!3)=0x14; off=-16 -> imm16=-4=0xFFFC -> 81 fc ff)
    //   0x15: callx8 a8              (e0 08 00)
    //   0x18: l32r a8, 0x4200_0008   (PC=0x18 -> ((0x18+3)&!3)=0x18; off=-16 -> imm16=-4=0xFFFC -> 81 fc ff)
    //   0x1B: callx8 a8              (e0 08 00)
    //   0x1E: retw.n                 (1d f0)
    irom[0x0C..0x20].copy_from_slice(&[
        0x36, 0x41, 0x00, 0xA1, 0xFC, 0xFF, 0x81, 0xFC, 0xFF, 0xE0, 0x08, 0x00, 0x81, 0xFC, 0xFF,
        0xE0, 0x08, 0x00, 0x1D, 0xF0,
    ]);
    // fn_helper @ 0x4200_0030 (zero strings!):
    //   0x30: entry a1, 16           (36 21 00)
    //   0x33: addi a2, a2, 7         (22 c2 07)
    //   0x36: retw.n                 (1d f0)
    irom[0x30..0x38].copy_from_slice(&[0x36, 0x21, 0x00, 0x22, 0xC2, 0x07, 0x1D, 0xF0]);

    let mut img = vec![0u8; 24];
    img[0] = cuts::esp_idf::ESP_IMAGE_HEADER_MAGIC;
    img[1] = 2;
    img[2] = 2;
    img[3] = 0x20;
    img[4..8].copy_from_slice(&0x4200_000Cu32.to_le_bytes());
    img[12..14].copy_from_slice(&9u16.to_le_bytes()); // ESP32-S3
    img.extend_from_slice(&0x3C00_0000u32.to_le_bytes());
    img.extend_from_slice(&(drom.len() as u32).to_le_bytes());
    img.extend_from_slice(&drom);
    img.extend_from_slice(&0x4200_0000u32.to_le_bytes());
    img.extend_from_slice(&(irom.len() as u32).to_le_bytes());
    img.extend_from_slice(&irom);
    let mut chk = 0xEFu8;
    for &b in drom.iter().chain(irom.iter()) {
        chk ^= b;
    }
    while (img.len() + 1) % 16 != 0 {
        img.push(0);
    }
    img.push(chk);

    let fw_p = td.path().join("esp32s3_otto.bin");
    fs::write(&fw_p, &img).unwrap();
    let opts = cuts::mcu_reconstruct::McuReconstructOptions {
        arch_hint: Some("auto".into()),
        out_dir: Some(td.path().join("out")),
        max_functions: 16,
        filter: Some("otto".into()),
        call_depth: 2,
        extract_web_ui: false,
        ..Default::default()
    };
    let rep = cuts::mcu_reconstruct::reconstruct_mcu_firmware_with_options(&fw_p, &opts).unwrap();
    assert_eq!(rep.detected_chip, "ESP32-S3");
    assert_eq!(rep.decompiled_functions_count, 2, "must pull in both otto_servo_walk AND its stringless helper via call_depth=2");
    assert!(rep.functions.iter().any(|f| f.address == 0x4200_0030), "missing stringless helper 0x4200_0030");
    let main_fn = rep.functions.iter().find(|f| f.address == 0x4200_000C).unwrap();
    assert!(
        main_fn.c_code.contains("memset(") || rep.rom_symbols_matched.iter().any(|r| r.contains("memset")),
        "expected ESP32-S3 Mask ROM memset resolution: {}",
        main_fn.c_code
    );
    assert!(
        main_fn.c_code.contains("\"otto_servo_walk\""),
        "expected native Rust DROM string inlining: {}",
        main_fn.c_code
    );
}

#[test]
fn xiaozhi_cbin_font_and_154_board_engine_detection() {
    // 1. Build a valid Xiaozhi cbin_font (`lv_font_t` + `lv_font_fmt_txt_dsc_t` + 1 ASCII cmap)
    let mut font = vec![0u8; 0x90];
    // line_height = 25, base_line = 9, under_pos = -2, under_thick = 1, dsc_off = 0x24
    font[12..16].copy_from_slice(&25i32.to_le_bytes());
    font[16..20].copy_from_slice(&9i32.to_le_bytes());
    font[21] = (-2i8) as u8;
    font[22] = 1;
    font[24..28].copy_from_slice(&0x24u32.to_le_bytes());
    // At dsc_off = 0x24: bitmap_rel = 0x24, gdsc_rel = 0x34, cmaps_rel = 0x44
    font[0x24..0x28].copy_from_slice(&0x24u32.to_le_bytes());
    font[0x28..0x2C].copy_from_slice(&0x34u32.to_le_bytes());
    font[0x2C..0x30].copy_from_slice(&0x44u32.to_le_bytes());
    font[0x34..0x36].copy_from_slice(&16u16.to_le_bytes()); // kern_scale = 16
    // cmap_num = 1, bpp = 4 -> (4 << 9) | 1 = 0x0801
    font[0x36..0x38].copy_from_slice(&0x0801u16.to_le_bytes());
    // cmap[0] @ 0x24 + 0x44 = 0x68: range_start = 0x20, range_length = 95, gid_start = 1, type = 2
    font[0x68..0x6C].copy_from_slice(&0x20u32.to_le_bytes());
    font[0x6C..0x6E].copy_from_slice(&95u16.to_le_bytes());
    font[0x6E..0x70].copy_from_slice(&1u16.to_le_bytes());
    font[0x7A] = 2;

    assert!(cuts::iot_ecosystem::has_cbin_font_header(&font));
    let dec = cuts::iot_ecosystem::decode_lvgl_binary_bytes(&font, None).unwrap();
    assert_eq!(dec.kind, "xiaozhi_cbin_font");
    assert_eq!(dec.color_format, "A4");
    let finfo = dec.font_info.unwrap();
    assert_eq!(finfo["bpp"], 4);
    assert_eq!(finfo["cmap_count"], 1);
    assert_eq!(finfo["glyph_count"], 96);

    // 2. Profile Xiaozhi v2.5.2 board firmware with AfeAudioEngine, glyph-push, Tavily & waveshare board
    let td = cuts::oss_resolver::create_scoped_temp_dir("xiaozhi_154_e2e").unwrap();
    let fw = td.path().join("xz_waveshare.bin");
    fs::write(
        &fw,
        b"ESP32-S3 xiaozhi AfeAudioEngine esp_afe_sr mqtt_protocol udp wss://api.tenclass.net/xiaozhi/v1/ text_glyph_payload tavily main/boards/waveshare/esp32-s3-touch-amoled-1.8/board.cc",
    )
    .unwrap();
    let prof = cuts::iot_ecosystem::profile_iot_firmware_path(&fw, None).unwrap();
    let xm = prof.xiaozhi_matrix.expect("expected xiaozhi_matrix");
    assert!(xm.audio_engine.contains("AfeAudioEngine"));
    assert_eq!(xm.matched_board_dir.as_deref(), Some("waveshare/esp32-s3-touch-amoled-1.8"));
    assert!(xm.extensions.iter().any(|e| e.contains("glyph-push")));
    assert!(xm.extensions.iter().any(|e| e.contains("Tavily")));
}

#[test]
fn embedded_nn_extracts_tflite_and_hrobot_rl_policy_weights() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("robotics_nn_e2e").unwrap();
    let mut fw = Vec::new();
    // 1. Metadata strings mimicking `dejanb/hrobot-firmware` (20-DOF humanoid on ESP32-S3)
    fw.extend_from_slice(
        b"ESP32-S3 hrobot_policy policy_walk.h default_joint_pos action_scale obs_mean obs_std \
          xTaskCreatePinnedToCore 1000Hz 50Hz 20ms imu.cpp ICM42688 dynamixel_bus.cpp XL330 SYNC_READ SYNC_WRITE 1000000\0\0\0\0",
    );
    // 2. Real Dynamixel Protocol 2.0 SYNC_WRITE packet header (FF FF FD 00 ID LEN_L LEN_H 0x83)
    fw.extend_from_slice(&[0xFF, 0xFF, 0xFD, 0x00, 0xFE, 0x0A, 0x00, 0x83]);
    while fw.len() % 16 != 0 {
        fw.push(0);
    }
    // 3. Synthetic TFLite Micro (`TFL3`) FlatBuffers block
    let tfl_base = fw.len();
    let mut tfl = vec![0u8; 64];
    tfl[0..4].copy_from_slice(&24u32.to_le_bytes()); // root table at +24
    tfl[4..8].copy_from_slice(b"TFL3");
    // vtable at +16 (len=8, obj_size=8, field0_off=4)
    tfl[16..18].copy_from_slice(&8u16.to_le_bytes());
    tfl[18..20].copy_from_slice(&8u16.to_le_bytes());
    tfl[20..22].copy_from_slice(&4u16.to_le_bytes());
    // root table at +24: vtable_rel = 24 - 16 = 8, field0 (version) = 3
    tfl[24..28].copy_from_slice(&8i32.to_le_bytes());
    tfl[28..32].copy_from_slice(&3u32.to_le_bytes());
    tfl[36..51].copy_from_slice(b"FULLY_CONNECTED");
    fw.extend_from_slice(&tfl);
    assert!(fw[tfl_base + 4..tfl_base + 8] == *b"TFL3");
    // Separator
    fw.extend_from_slice(&[0xFF; 32]);
    // 4. Static C-array `float32` MLP policy weights (512 weights = 32x16, zero-centered)
    for k in 0..512usize {
        let w = ((k as f32 * 0.37).sin()) * 0.45;
        fw.extend_from_slice(&w.to_le_bytes());
    }
    fw.extend_from_slice(&[0xFF; 32]);

    let fw_p = td.path().join("hrobot_s3.bin");
    fs::write(&fw_p, &fw).unwrap();
    let nn_out = td.path().join("nn_out");
    let nn = cuts::robotics_ai::extract_embedded_nn_weights_path(&fw_p, Some(&nn_out)).unwrap();
    assert_eq!(nn.tflite_models.len(), 1);
    assert!(nn.tflite_models[0].detected_operators.iter().any(|o| o == "FULLY_CONNECTED"));
    assert!(!nn.weight_blocks.is_empty(), "expected recovered float32 MLP policy weight block");
    assert_eq!(nn.weight_blocks[0].element_count, 512);
    assert!(nn_out.join("recovered_policy_weights.h").is_file());
    assert!(nn_out.join("model_00.tflite").is_file());

    let rob = cuts::robotics_ai::inspect_robotics_firmware_path(&fw_p, None).unwrap();
    assert!(rob.dynamixel_protocol_2.detected);
    assert!(rob.dynamixel_protocol_2.sync_read_or_write_detected);
    assert!(rob.dynamixel_protocol_2.header_packet_hits >= 1);
    assert!(rob.dual_core_control.freertos_pinned_cores_detected);
    assert!(rob.sensors_and_imus.iter().any(|s| s.name.contains("ICM42688")));
    assert!(rob.robot_archetype.contains("Humanoid"));
}

#[test]
fn xtensa_salt_bf_and_pie_soft_lift_eliminates_unknown_continuation() {
    let td = cuts::oss_resolver::create_scoped_temp_dir("xtensa_s3_pie_e2e").unwrap();
    // Xtensa ESP32-S3 function containing:
    //   0x4200_0000: entry a1, 16       (36 21 00)
    //   0x4200_0003: saltu a9, a9, a8   (80 99 62) -> ESP32-S3 LX7 SALT option!
    //   0x4200_0006: salt a8, a8, a5    (50 88 72)
    //   0x4200_0009: ee.pie.ld          (34 32 ed) -> ESP32-S3 PIE SIMD op0=4, op2=0xE!
    //   0x4200_000C: olt.s b1, f2, f3   (30 12 4b) -> FP compare -> b1
    //   0x4200_000F: bf b1, 0x4200_0015 (76 01 02) -> PC=0x0F -> +4+2=0x15
    //   0x4200_0012: addi a2, a2, 1     (22 c2 01)
    //   0x4200_0015: retw.n             (1d f0)
    let code: Vec<u8> = vec![
        0x36, 0x21, 0x00, // entry a1, 16
        0x80, 0x99, 0x62, // saltu a9, a9, a8
        0x50, 0x88, 0x72, // salt a8, a8, a5
        0x34, 0x32, 0xED, // ee.pie.ld (ESP32-S3 PIE SIMD)
        0x30, 0x12, 0x4B, // olt.s b1, f2, f3
        0x76, 0x01, 0x02, // bf b1, 0x4200_0015
        0x22, 0xC2, 0x01, // addi a2, a2, 1
        0x1D, 0xF0, // retw.n
        0x00,
    ];
    let elf = cuts::mcu_reconstruct::synthesize_flat_elf32(
        &code,
        0x4200_0000,
        0x4200_0000,
        94,
        0x300,
        &[("s3_pie_salt_fn".to_owned(), 0x4200_0000)],
    );
    let elf_p = td.path().join("s3_pie.elf");
    fs::write(&elf_p, &elf).unwrap();

    let img = cuts::image::Image::open(&elf_p).unwrap();
    let graph = cuts::analysis::analyze_function(
        &img,
        0x4200_0000,
        cuts::analysis::Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
    )
    .unwrap();
    assert_eq!(
        graph.status,
        cuts::analysis::AnalysisStatus::Complete,
        "ESP32-S3 salt/saltu/ee.pie/olt.s/bf must analyze Complete: {:?}",
        graph.warnings
    );
    let rec = cuts::mcu_reconstruct::reconstruct_mcu_firmware(&elf_p, None, None, 4).unwrap();
    assert_eq!(rec.complete_functions_count, 1);
    let text = &rec.functions[0].c_code;
    assert!(
        !text.contains("__unknown_continuation"),
        "must not emit __unknown_continuation on salt/ee.pie/bf:\n{text}"
    );
}

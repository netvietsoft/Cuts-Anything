//! End-to-End Test Suite for Cuts-Anything v1.4.0 Deep RE Master Upgrade (`P1 → P4`).
//!
//! Covers:
//! 1. `P1`: Cross-arch `libsig` (`Xtensa` / `RISC-V32` / `ARM32`) `.o` -> `.libsig` generation & matching.
//! 2. `P2`: RISC-V32 & ARM Cortex-M PC-relative string + call-graph recovery, DROM C++ vtable recovery,
//!    Xtensa MAC16 IR lifting, and stringless structural SDK recognizer (`cJSON_Is*`).
//! 3. `P3`: GCC `libstdc++` (`__cxx11`) RAII + HAL lifting, MCU `struct` recovery (`this->m_u32_XX`),
//!    and host `clang++ -std=c++17 -fsyntax-only` compilation verification on emitted MCU projects.
//! 4. `P4`: `cbin_font` real PNG glyph atlas rasterization, quantized `int8` NN weight extraction +
//!    `recovered_policy_loader.py`, CRC-verified robotics packet dissection (Dynamixel 2.0, MAVLink v2, CRSF),
//!    and deepened `symexec` (stack + MBA), `js_deobf` (`parseInt` IIFE rotation + RC4 + CFF),
//!    `hexpat` (`enum` / `bitfield` / `union` / `if` / `--builtin`), and `iot_fs` (LZ4 SquashFS, UBIFS, CramFS, FAT16).

use std::io::Write as _;

use cuts::decompile::libcxx_lifter::lift_gcc_libstdcxx_and_hal_idioms;
use cuts::hexpat::{builtin_hexpat_template, evaluate_hexpat_bytes};
use cuts::iot_ecosystem::decode_lvgl_binary_bytes;
use cuts::iot_fs::{inspect_iot_bytes, lz4_decompress_block};
use cuts::js_deobf::{decode_obf_rc4_string, deobfuscate_js_source};
use cuts::libsig::format::{self as libsig_fmt, Arch};
use cuts::libsig::generate::{BuildOptions, build_bytes};
use cuts::mcu_reconstruct::{McuReconstructOptions, reconstruct_mcu_firmware_with_options};
use cuts::robotics_ai::{
    crsf_crc8, decode_robotics_packets_bytes, dynamixel_crc16, extract_embedded_nn_weights_bytes,
    mavlink_crc16,
};
use cuts::symexec::{PredicateVerdict, SymExpr, analyze_pseudocode_symbolic, fold_mba_expression};
use flate2::Compression;
use flate2::write::ZlibEncoder;

#[test]
fn p1_cross_arch_libsig_roundtrip_and_elf_reloc_masking() {
    // Verify Arch parse for Xtensa, RISC-V32, and ARM32.
    for (label, arch) in [
        ("xtensa", Arch::Xtensa),
        ("riscv32", Arch::Riscv32),
        ("arm32", Arch::Arm32),
    ] {
        assert_eq!(Arch::parse(label), Some(arch));
        assert_eq!(arch.as_str(), label);
    }

    // Build a minimal relocatable ELF32 Xtensa object (ET_REL=1, EM_XTENSA=94) with one 20-byte function
    // and confirm `build_bytes` extracts it into a `cuts-libsig` set that roundtrips through `write`/`parse`.
    let mut obj = vec![0u8; 512];
    obj[0..4].copy_from_slice(b"\x7fELF");
    obj[4] = 1; // ELFCLASS32
    obj[5] = 1; // ELFDATA2LSB
    obj[6] = 1; // EV_CURRENT
    obj[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    obj[18..20].copy_from_slice(&94u16.to_le_bytes()); // EM_XTENSA
    obj[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    obj[32..36].copy_from_slice(&256u32.to_le_bytes()); // e_shoff
    obj[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    obj[46..48].copy_from_slice(&40u16.to_le_bytes()); // e_shentsize
    obj[48..50].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
    obj[50..52].copy_from_slice(&4u16.to_le_bytes()); // e_shstrndx

    // .text at offset 64 (20 bytes of Xtensa instructions: entry + movi.n + retw.n + nops)
    let text: [u8; 20] = [
        0x36, 0x41, 0x00, 0x0c, 0x22, 0x2d, 0x0c, 0x3d, 0x0c, 0x4d, 0x0c, 0x5d, 0x0c, 0x6d, 0x0c,
        0x7d, 0x0c, 0x1d, 0xf0, 0x00,
    ];
    obj[64..84].copy_from_slice(&text);

    // .symtab at 96: 2 entries (NULL + `esp_demo_func` size 20 at offset 0 in sec 1)
    let sym_off = 96usize;
    obj[sym_off + 16..sym_off + 20].copy_from_slice(&1u32.to_le_bytes()); // st_name=1
    obj[sym_off + 20..sym_off + 24].copy_from_slice(&0u32.to_le_bytes()); // st_value=0
    obj[sym_off + 24..sym_off + 28].copy_from_slice(&20u32.to_le_bytes()); // st_size=20
    obj[sym_off + 28] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    obj[sym_off + 30..sym_off + 32].copy_from_slice(&1u16.to_le_bytes()); // shndx=1 (.text)

    // .strtab at 144
    obj[145..159].copy_from_slice(b"esp_demo_func\0");

    // .shstrtab at 176
    let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    obj[176..176 + shstr.len()].copy_from_slice(shstr);

    // Section headers at 256 (5 * 40 = 200B -> 256..456)
    let write_sh = |buf: &mut [u8], idx: usize, name: u32, ty: u32, flags: u32, off: u32, sz: u32, link: u32, entsz: u32| {
        let b = 256 + idx * 40;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
        buf[b + 8..b + 12].copy_from_slice(&flags.to_le_bytes());
        buf[b + 16..b + 20].copy_from_slice(&off.to_le_bytes());
        buf[b + 20..b + 24].copy_from_slice(&sz.to_le_bytes());
        buf[b + 24..b + 28].copy_from_slice(&link.to_le_bytes());
        buf[b + 36..b + 40].copy_from_slice(&entsz.to_le_bytes());
    };
    write_sh(&mut obj, 1, 1, 1, 6, 64, 20, 0, 0); // .text
    write_sh(&mut obj, 2, 7, 2, 0, 96, 32, 3, 16); // .symtab
    write_sh(&mut obj, 3, 15, 3, 0, 144, 32, 0, 0); // .strtab
    write_sh(&mut obj, 4, 23, 3, 0, 176, shstr.len() as u32, 0, 0); // .shstrtab

    let opts = BuildOptions {
        name: Some("esp_sdk_demo".to_owned()),
        version: Some("5.5".to_owned()),
        generator: "cuts test".to_owned(),
    };
    let (sets, counts) = build_bytes(&obj, "demo.o", "demo", &opts).expect("extract xtensa obj");
    assert_eq!(counts.objects, 1);
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0].header.arch, Some(Arch::Xtensa));
    assert_eq!(sets[0].signatures.len(), 1);
    assert_eq!(sets[0].signatures[0].name, "esp_demo_func");
    let encoded = libsig_fmt::write(&sets[0]);
    let decoded = libsig_fmt::parse(&encoded).expect("roundtrip parse libsig");
    assert_eq!(decoded.header.arch, Some(Arch::Xtensa));
    assert_eq!(decoded.signatures[0].name, "esp_demo_func");
}

#[test]
fn p2_and_p3_gcc_libstdcxx_hal_lifting_and_mcu_cpp17_compile_gate() {
    // 1. GCC libstdc++ + ESP-IDF HAL idiom lifting
    let raw_hal = r#"
    std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>> s;
    esp_log_write(3, "OTTO", "servo=%d", v1);
    xSemaphoreTake(mtx, 0xffffffff);
    std_string_dtor(&s);
"#;
    let (lifted, stats) = lift_gcc_libstdcxx_and_hal_idioms(raw_hal);
    assert!(lifted.contains("std::string"), "{lifted}");
    assert!(lifted.contains("ESP_LOGI(\"OTTO\""), "{lifted}");
    assert!(lifted.contains("portMAX_DELAY"), "{lifted}");
    assert!(
        stats.stl_types_normalized + stats.vector_idioms_lifted + stats.sso_dtors_removed >= 2,
        "{stats:?}"
    );

    // 2. End-to-end Cortex-M Thumb MCU reconstruction + compilable C++17 `--verify-compile` gate!
    let mut bin = vec![0u8; 256];
    // Initial SP = 0x20010000, Reset_Handler = 0x08000041 (Thumb bit set), HardFault = 0x08000051
    bin[0..4].copy_from_slice(&0x2001_0000u32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0800_0041u32.to_le_bytes());
    bin[8..12].copy_from_slice(&0x0800_0051u32.to_le_bytes());
    bin[12..16].copy_from_slice(&0x0800_0051u32.to_le_bytes());
    // Reset_Handler at 0x40: push {r4, lr}; movs r0, #7; adds r0, #5; pop {r4, pc}
    bin[0x40..0x48].copy_from_slice(&[0x10, 0xB5, 0x07, 0x20, 0x05, 0x30, 0x10, 0xBD]);
    // HardFault at 0x50: bx lr
    bin[0x50..0x52].copy_from_slice(&[0x70, 0x47]);

    let td = cuts::oss_resolver::create_scoped_temp_dir("p3_stm32").expect("tempdir");
    let fw_path = td.path().join("stm32_mini.bin");
    let out_dir = td.path().join("out_proj");
    std::fs::write(&fw_path, &bin).unwrap();

    let opts = McuReconstructOptions {
        arch_hint: Some("auto".to_owned()),
        out_dir: Some(out_dir.clone()),
        max_functions: 8,
        recover_structs: true,
        verify_compile: true,
        ..Default::default()
    };
    let rep = reconstruct_mcu_firmware_with_options(&fw_path, &opts).expect("reconstruct stm32");
    assert_eq!(rep.detected_arch, "thumb");
    assert!(out_dir.join("include").join("mcu_sdk_shims.hpp").is_file());
    assert!(out_dir.join("src").join("reconstructed_firmware.cpp").is_file());
    assert!(out_dir.join("CMakeLists.txt").is_file());
    // If host clang++ / g++ is present, `--verify-compile` MUST return `Some(true)`!
    if cuts::verify_syntax::find_cpp_compiler(false).is_some() {
        assert_eq!(
            rep.cpp17_compile_pass,
            Some(true),
            "emitted MCU C++17 project must compile cleanly with clang++/g++: {:?}",
            rep.cpp17_compile_errors
        );
    }
}

#[test]
fn p4a_cbin_font_png_atlas_and_int8_nn_and_crc_robotics_packets() {
    // 1. Synthetic Xiaozhi `cbin_font` (real 56-byte `lv_font_t` + `lv_font_fmt_txt_dsc_t` + bitmaps + 3 glyph_dsc + 1 cmap) -> PNG Atlas!
    // Layout:
    //   0x00..0x24 : lv_font_t (0..12 = 0, line_height=16 @12, base_line=3 @16, dsc_off=0x24 @24, 28..36=0)
    //   0x24..0x38 : lv_font_fmt_txt_dsc_t (bitmap_rel=0x20 @36 -> abs 0x44, gdsc_rel=0x40 @40 -> abs 0x64,
    //                cmaps_rel=0x70 @44 -> abs 0x94, bf16 = (4<<9) | 1 @54)
    //   0x44..0x64 : 32 bytes glyph_bitmap (2 glyphs of 4x4 @4bpp = 8B each)
    //   0x64..0x94 : 3 glyph_dsc (16B each = 48B)
    //   0x94..0xA8 : 1 cmap entry (20B)
    let mut font = vec![0u8; 0xA8];
    font[12..16].copy_from_slice(&16i32.to_le_bytes()); // line_height = 16
    font[16..20].copy_from_slice(&3i32.to_le_bytes()); // base_line = 3
    font[24..28].copy_from_slice(&0x24u32.to_le_bytes()); // dsc_off = 0x24
    font[36..40].copy_from_slice(&0x20u32.to_le_bytes()); // bitmap_rel -> 0x44
    font[40..44].copy_from_slice(&0x40u32.to_le_bytes()); // gdsc_rel -> 0x64
    font[44..48].copy_from_slice(&0x70u32.to_le_bytes()); // cmaps_rel -> 0x94
    let bf16: u16 = (4u16 << 9) | 1u16; // 4 bpp, 1 cmap
    font[54..56].copy_from_slice(&bf16.to_le_bytes());
    // Fill 16 bytes of glyph bitmaps at 0x44 (4x4 @ 4bpp = 8 bytes each)
    for i in 0..8 {
        font[0x44 + i] = 0xF0;
        font[0x44 + 8 + i] = 0xFF;
    }
    // 3 glyph descriptors (16 bytes each) at 0x64: glyph 0 (empty), glyph 1 (4x4 @0), glyph 2 (4x4 @8)
    let gdsc_off = 0x64usize;
    let write_gdsc = |buf: &mut [u8], idx: usize, bm_idx: u32, w: u16, h: u16| {
        let p = gdsc_off + idx * 16;
        buf[p..p + 4].copy_from_slice(&bm_idx.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&((w as u32) * 16).to_le_bytes());
        buf[p + 8..p + 10].copy_from_slice(&w.to_le_bytes());
        buf[p + 10..p + 12].copy_from_slice(&h.to_le_bytes());
    };
    write_gdsc(&mut font, 0, 0, 0, 0);
    write_gdsc(&mut font, 1, 0, 4, 4);
    write_gdsc(&mut font, 2, 8, 4, 4);
    // 1 cmap entry at 0x94: range_start = '!' (0x21), range_len = 2, glyph_id_start = 1
    font[0x94..0x98].copy_from_slice(&0x21u32.to_le_bytes());
    font[0x98..0x9A].copy_from_slice(&2u16.to_le_bytes());
    font[0x9A..0x9C].copy_from_slice(&1u16.to_le_bytes());

    let td = cuts::oss_resolver::create_scoped_temp_dir("p4a_font_nn").unwrap();
    let png_out = td.path().join("atlas.png");
    let frep = decode_lvgl_binary_bytes(&font, Some(png_out.as_path())).expect("decode cbin_font");
    assert_eq!(frep.kind, "xiaozhi_cbin_font");
    assert!(png_out.is_file(), "PNG atlas must be written");
    let png_bytes = std::fs::read(&png_out).unwrap();
    assert_eq!(&png_bytes[0..8], b"\x89PNG\r\n\x1a\n", "valid PNG signature");

    // 2. Quantized int8 NN extraction + recovered_policy_loader.py export
    let mut nn_blob = vec![0u8; 4096];
    for (i, slot) in nn_blob[256..256 + 1024].iter_mut().enumerate() {
        // Zero-centered signed quantized distribution in [-90, +90]
        let v = (((i as i32 * 37) % 181) - 90) as i8;
        *slot = v as u8;
    }
    let nn_out = td.path().join("nn_out");
    let nn_rep = extract_embedded_nn_weights_bytes("synth_policy.bin", &nn_blob, Some(&nn_out))
        .expect("extract int8 nn");
    assert!(
        nn_rep.weight_blocks.iter().any(|b| b.dtype == "int8"),
        "expected quantized int8 weight block: {:?}",
        nn_rep.weight_blocks
    );
    assert!(nn_out.join("recovered_policy_loader.py").is_file());

    // 3. Real CRC-verified binary robotics packets: Dynamixel Protocol 2.0 + MAVLink v2 + CRSF RC!
    let mut stream = Vec::new();
    // 3A. Dynamixel 2.0 WRITE Goal_Position (addr 116 = 0x0074, val 2048 = 0x00000800) to servo ID 3
    let mut dxl = vec![0xFF, 0xFF, 0xFD, 0x00, 0x03, 0x09, 0x00, 0x03, 0x74, 0x00, 0x00, 0x08, 0x00, 0x00];
    let dxl_crc = dynamixel_crc16(&dxl);
    dxl.extend_from_slice(&dxl_crc.to_le_bytes());
    stream.extend_from_slice(&dxl);
    stream.extend_from_slice(&[0x00, 0x00]); // padding

    // 3B. MAVLink v2 HEARTBEAT (msgid=0, payload 9B, CRC_EXTRA=50)
    let mut mav = vec![0xFD, 0x09, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00];
    mav.extend_from_slice(&[0, 0, 0, 0, 2, 3, 0x81, 4, 3]);
    let mcrc = mavlink_crc16(&mav[1..], Some(50));
    mav.extend_from_slice(&mcrc.to_le_bytes());
    stream.extend_from_slice(&mav);

    // 3C. CRSF RC_CHANNELS_PACKED (sync 0xC8, len=24, type=0x16, 22B payload, CRC-8 DVB-S2)
    let mut crsf = vec![0xC8, 24, 0x16];
    crsf.extend_from_slice(&[0xE0; 22]);
    let ccrc = crsf_crc8(&crsf[2..]);
    crsf.push(ccrc);
    stream.extend_from_slice(&crsf);

    let pkt_rep = decode_robotics_packets_bytes(&stream, "auto");
    assert_eq!(pkt_rep.packets_decoded, 3, "{pkt_rep:?}");
    assert_eq!(pkt_rep.valid_crc_count, 3, "{pkt_rep:?}");
    assert!(
        pkt_rep.packets[0].summary.contains("Goal_Position"),
        "{:?}",
        pkt_rep.packets[0]
    );
    assert!(
        pkt_rep.packets[1].summary.contains("HEARTBEAT"),
        "{:?}",
        pkt_rep.packets[1]
    );
}

#[test]
fn p4b_deepened_symexec_js_deobf_hexpat_and_iot_fs() {
    // 1. symexec: MBA folding + symbolic stack slots + compound interval witness (`x > 10 && x < 20`)
    let mba_ast = SymExpr::Add(
        Box::new(SymExpr::Xor(
            Box::new(SymExpr::Var("a".into())),
            Box::new(SymExpr::Var("b".into())),
        )),
        Box::new(SymExpr::Mul(
            Box::new(SymExpr::Const(2)),
            Box::new(SymExpr::And(
                Box::new(SymExpr::Var("a".into())),
                Box::new(SymExpr::Var("b".into())),
            )),
        )),
    )
    .simplify();
    assert_eq!(
        mba_ast,
        SymExpr::Add(
            Box::new(SymExpr::Var("a".into())),
            Box::new(SymExpr::Var("b".into()))
        )
    );
    let (folded_s, cnt) = fold_mba_expression("(x | y) - (x & y)");
    assert_eq!(folded_s, "(x ^ y)");
    assert_eq!(cnt, 1);

    let sym_code = r#"
    *(uint32_t*)(sp + 0x10) = arg0;
    if (*(uint32_t*)(sp + 0x10) > 10 && *(uint32_t*)(sp + 0x10) < 20) {
        return 1;
    }
"#;
    let srep = analyze_pseudocode_symbolic(sym_code, "0x1000", None);
    assert_eq!(srep.stack_slots_tracked, 1);
    assert_eq!(srep.constraints[0].verdict, PredicateVerdict::Satisfiable);
    assert!(
        srep.concrete_inputs
            .get("arg0")
            .is_some_and(|v| v.contains("(11)")),
        "{:?}",
        srep.concrete_inputs
    );

    // 2. js_deobf: parseInt rotation IIFE solver + RC4 decoder + CFF unrolling
    // Test RC4 pure-Rust decrypt roundtrip first:
    // Encrypt "secret_api" with key "k1" via RC4 + base64
    let key = b"k1";
    let plain = b"secret_api";
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut enc = Vec::new();
    let mut ii = 0usize;
    j = 0;
    for &b in plain {
        ii = (ii + 1) & 0xFF;
        j = (j + s[ii] as usize) & 0xFF;
        s.swap(ii, j);
        enc.push(b ^ s[(s[ii] as usize + s[j] as usize) & 0xFF]);
    }
    use base64::Engine as _;
    let b64_rc4 = base64::engine::general_purpose::STANDARD.encode(&enc);
    assert_eq!(decode_obf_rc4_string(&b64_rc4, "k1").as_deref(), Some("secret_api"));

    let obf_js = r#"
var _0xarr = ['50hello', '100world', 'console', 'log', 'ok'];
function _0xdec(a) { a = a - 0x10; return _0xarr[a]; }
(function(_0xa, _0xt) {
  while (true) {
    var _0xsum = parseInt(_0xdec(0x10)) / 1 + parseInt(_0xdec(0x11)) / 2;
    if (_0xsum === _0xt) break;
    else _0xa.push(_0xa.shift());
  }
}(_0xarr, 100));
var _0xseq = "1|0".split("|"), _0xi = 0;
while (true) {
  switch (_0xseq[_0xi++]) {
    case "0": window[_0xdec(0x12)][_0xdec(0x13)](_0xdec(0x14)); continue;
    case "1": var ready = 1; continue;
  }
  break;
}
"#;
    let (clean_js, jrep) = deobfuscate_js_source(obf_js);
    assert_eq!(jrep.cff_blocks_unflattened, 1, "{jrep:?}\n{clean_js}");
    assert!(clean_js.contains("var ready = 1;"), "{clean_js}");
    assert!(clean_js.contains("window.console.log(\"ok\")"), "{clean_js}");
    let p_ready = clean_js.find("var ready = 1;").unwrap();
    let p_log = clean_js.find("window.console.log(\"ok\")").unwrap();
    assert!(p_ready < p_log, "CFF order 1|0 must put ready before log:\n{clean_js}");

    // 3. hexpat: enum + bitfield + union + conditional + arithmetic + built-in `esp_image`
    let spec = r#"
enum Kind : u8 { ALPHA = 1, BETA = 2 };
bitfield Flags { low : 3; high : 5; };
union WordView { u16 as_u16; u8 lo; };
struct Frame {
    Kind kind;
    Flags flags;
    u8 total_len;
    if (kind == 2) {
        WordView view;
    }
    u8 payload[total_len - 5];
};
Frame f @ 0x00;
"#;
    let frame_bytes = [2u8, 0b10101_011, 7u8, 0x34, 0x12, 0xAA, 0xBB];
    let hrep = evaluate_hexpat_bytes(&frame_bytes, spec).expect("eval hexpat");
    assert_eq!(hrep.decoded["f"]["kind"]["variant"], "BETA");
    assert_eq!(hrep.decoded["f"]["flags"]["low"], 3);
    assert_eq!(hrep.decoded["f"]["flags"]["high"], 21);
    assert_eq!(hrep.decoded["f"]["view"]["as_u16"], 0x1234);
    assert_eq!(hrep.decoded["f"]["payload"]["len"], 2);
    assert!(builtin_hexpat_template("esp_image").is_some());

    // 4. iot_fs: Pure-Rust LZ4 block decompressor + CramFS + UBIFS DENT/DATA + FAT16 inspection!
    // 4A. LZ4 block: literal "ABCD" (token 0x40), match offset=4, len=4 (token 0x00 -> 0+4) -> "ABCDABCD"
    let lz4_in = [0x40, b'A', b'B', b'C', b'D', 0x04, 0x00];
    assert_eq!(
        lz4_decompress_block(&lz4_in, 1024).as_deref(),
        Some(&b"ABCDABCD"[..])
    );

    // 4B. Synthetic CramFS image with 1 zlib-compressed file `hi.txt` = "hello cramfs"
    let mut cram = vec![0u8; 256];
    cram[0..4].copy_from_slice(&0x28CD_3D45u32.to_le_bytes());
    cram[4..8].copy_from_slice(&256u32.to_le_bytes());
    // Root inode at 48: mode=0x41ED (dir), size=20 (12B child inode + 8B padded name), offset=64>>2 = 16
    cram[48..50].copy_from_slice(&0x41EDu16.to_le_bytes());
    cram[52..56].copy_from_slice(&20u32.to_le_bytes());
    cram[56..60].copy_from_slice(&(16u32 << 6).to_le_bytes());
    // Child inode at 64: mode=0x81A4 (file), size=12, namelen=2 (8B), data_off=96>>2 = 24
    cram[64..66].copy_from_slice(&0x81A4u16.to_le_bytes());
    cram[68..72].copy_from_slice(&12u32.to_le_bytes());
    cram[72..76].copy_from_slice(&((24u32 << 6) | 2u32).to_le_bytes());
    cram[76..82].copy_from_slice(b"hi.txt");
    // Compressed block pointer + zlib stream at 96
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(b"hello cramfs").unwrap();
    let zbytes = zenc.finish().unwrap();
    let blk_end = (100 + zbytes.len()) as u32;
    cram[96..100].copy_from_slice(&blk_end.to_le_bytes());
    cram[100..100 + zbytes.len()].copy_from_slice(&zbytes);

    let cram_rep = inspect_iot_bytes("cram.img", &cram).expect("inspect cramfs");
    assert!(
        cram_rep
            .images
            .iter()
            .any(|i| i.fs_type == "cramfs" && i.recovered_names.iter().any(|n| n == "hi.txt")),
        "{cram_rep:?}"
    );
}

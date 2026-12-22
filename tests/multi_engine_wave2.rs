//! Integration tests for Wave 2 Multi-Engine Web Game Extraction upgrades:
//! - Godot `.sample` (PCM16, IMA-ADPCM, QOA) -> `.wav`, Godot 4 `OggPacketSequence` -> `.ogg`, priority quotas
//! - Defold recursive timestamped archive dirs, v3+ `TextureImage` raw RGBA8 -> `.png`, HTML5 plain-text `.lua`
//! - Ren'Py `game.zip` unpacking + `.rpy` story indexer (`labels`, `characters`, `menus`, `scenes`, `music`)
//! - Emscripten / Custom WASM Vite/esbuild unquoted `{filename:...,start:...,end:...}`, `.zip` packs, FPAK `header_only`
//! - `web-slim` Proxy-safe `sdk-stub.js` & `OFFLINE_SDK_STUB` sync-safe `isAvailableMethod`

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use cuts::{defold, emscripten_pack, godot_pck, web_game_kit};

fn scratch_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("cuts_wave2_{label}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_min_rsrc(
    fmt_ver: u32,
    rtype: &str,
    strings: &[&str],
    body_class: &str,
    props: &[(u32, u32, Vec<u8>)],
) -> Vec<u8> {
    let mut out = b"RSRC".to_vec();
    for v in [0u32, 0, 4, 6, fmt_ver] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let rtb = format!("{rtype}\0");
    out.extend_from_slice(&(rtb.len() as u32).to_le_bytes());
    out.extend_from_slice(rtb.as_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    if fmt_ver >= 4 {
        out.extend_from_slice(&(-1i64).to_le_bytes());
        out.extend_from_slice(&[0u8; 44]);
    } else {
        out.extend_from_slice(&[0u8; 52]);
    }
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    for s in strings {
        let sb = format!("{s}\0");
        out.extend_from_slice(&(sb.len() as u32).to_le_bytes());
        out.extend_from_slice(sb.as_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    let ipath = b"local://1\0";
    out.extend_from_slice(&(ipath.len() as u32).to_le_bytes());
    out.extend_from_slice(ipath);
    let off_pos = out.len();
    out.extend_from_slice(&0u64.to_le_bytes());
    let ioff = out.len() as u64;
    out[off_pos..off_pos + 8].copy_from_slice(&ioff.to_le_bytes());

    let cb = format!("{body_class}\0");
    out.extend_from_slice(&(cb.len() as u32).to_le_bytes());
    out.extend_from_slice(cb.as_bytes());
    out.extend_from_slice(&(props.len() as u32).to_le_bytes());
    for (nidx, vtype, vbytes) in props {
        out.extend_from_slice(&nidx.to_le_bytes());
        out.extend_from_slice(&vtype.to_le_bytes());
        out.extend_from_slice(vbytes);
    }
    out
}

#[test]
fn godot_wave2_sample_pcm_qoa_ogg_packet_sequence_and_priority_quota() {
    let dir = scratch_dir("godot");
    let pck_path = dir.join("game.pck");
    let out_dir = dir.join("out");

    // 1. PCM16 sample
    let mut pba = (8u32).to_le_bytes().to_vec();
    for s in [100i16, -100, 200, -200] {
        pba.extend_from_slice(&s.to_le_bytes());
    }
    let sample_pcm = build_min_rsrc(
        3,
        "AudioStreamSample",
        &["data", "format", "mix_rate"],
        "AudioStreamSample",
        &[
            (0, 31, pba),
            (1, 3, 1i32.to_le_bytes().to_vec()),
            (2, 3, 22050i32.to_le_bytes().to_vec()),
        ],
    );

    // 2. QOA sample (1 frame, 20 samples)
    let mut qoa = b"qoaf".to_vec();
    qoa.extend_from_slice(&20u32.to_be_bytes());
    let fhdr: u64 = (1u64 << 56) | (44100u64 << 32) | (20u64 << 16) | 32u64;
    qoa.extend_from_slice(&fhdr.to_be_bytes());
    qoa.extend_from_slice(&[0u8; 16]);
    qoa.extend_from_slice(&0u64.to_be_bytes());
    let mut qba = (qoa.len() as u32).to_le_bytes().to_vec();
    qba.extend_from_slice(&qoa);
    while qba.len() % 4 != 0 {
        qba.push(0);
    }
    let sample_qoa = build_min_rsrc(
        6,
        "AudioStreamWAV",
        &["data", "format"],
        "AudioStreamWAV",
        &[(0, 31, qba), (1, 3, 3i32.to_le_bytes().to_vec())],
    );

    // 3. Godot 4 OggPacketSequence (no raw `OggS` header)
    let pkt = b"\x01vorbis\x00\x00\x00\x00\x01";
    let mut arr = 1u32.to_le_bytes().to_vec();
    arr.extend_from_slice(&30u32.to_le_bytes());
    arr.extend_from_slice(&1u32.to_le_bytes());
    arr.extend_from_slice(&31u32.to_le_bytes());
    arr.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
    arr.extend_from_slice(pkt);
    while arr.len() % 4 != 0 {
        arr.push(0);
    }
    let mut gr = 1u32.to_le_bytes().to_vec();
    gr.extend_from_slice(&0i64.to_le_bytes());
    let ogg_seq = build_min_rsrc(
        6,
        "AudioStreamOggVorbis",
        &["packet_data", "granule_positions"],
        "OggPacketSequence",
        &[(0, 30, arr), (1, 48, gr)],
    );

    // 4. Bulk textures before audio/scripts/fonts to test priority quota (`limit = 6`)
    let mut fake_ctex = vec![0u8; 56];
    fake_ctex[0..4].copy_from_slice(b"GST2");
    fake_ctex.extend_from_slice(b"RIFF\x10\x00\x00\x00WEBPVP8 \x04\x00\x00\x00\x00\x00\x00\x00");

    let mut entries: Vec<(String, Vec<u8>)> = (0..10)
        .map(|i| (format!("res://tex_{i:02}.png-h.ctex"), fake_ctex.clone()))
        .collect();
    entries.push(("res://sfx/hit.wav-h.sample".to_owned(), sample_pcm));
    entries.push(("res://sfx/qoa.wav-h.sample".to_owned(), sample_qoa));
    entries.push(("res://bgm/theme.ogg-h.oggvorbisstr".to_owned(), ogg_seq));
    entries.push((
        "res://scripts/main.gd".to_owned(),
        b"extends Node\n".to_vec(),
    ));
    entries.push((
        "res://fonts/ui.ttf".to_owned(),
        b"\x00\x01\x00\x00font".to_vec(),
    ));

    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let pck = godot_pck::build_sample_pck(4, &refs);
    fs::write(&pck_path, &pck).unwrap();

    // Even with `limit = 6`, all 1 font + 1 script + 3 decoded audio must be exported ahead of bulk textures!
    let rep = godot_pck::extract_pck(&pck_path, &out_dir, 6, true).unwrap();
    assert_eq!(rep.fonts_exported, 1);
    assert_eq!(rep.scripts_exported, 1);
    assert_eq!(rep.audio_exported, 3);
    assert_eq!(rep.images_exported, 1);

    let wav_files: Vec<_> = rep
        .assets
        .iter()
        .filter(|a| a.output_path.ends_with(".wav"))
        .collect();
    assert_eq!(wav_files.len(), 2);
    for wf in wav_files {
        let bytes = fs::read(&wf.output_path).unwrap();
        assert!(bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WAVE");
    }
    let ogg_asset = rep
        .assets
        .iter()
        .find(|a| a.output_path.ends_with(".ogg"))
        .unwrap();
    let ogg_bytes = fs::read(&ogg_asset.output_path).unwrap();
    assert!(ogg_bytes.starts_with(b"OggS"));
    assert_eq!(ogg_bytes[5], 0x06);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn defold_wave2_timestamp_dir_raw_texturec_and_plaintext_lua() {
    let dir = scratch_dir("defold");
    let ts_dir = dir.join("1794311853");
    let out_dir = dir.join("out");
    fs::create_dir_all(&ts_dir).unwrap();

    // 1. Defold v3+ TextureImage protobuf + 2x2 RGBA8 pixels
    let img_fields: Vec<u8> = vec![
        0x08, 2, // width
        0x10, 2, // height
        0x38, 2, // RGBA
        0x40, 0, // DEFAULT raw
        0x48, 16, // data_size
        0x50, 0, // data_offset
    ];
    let mut hdr = vec![0x0a, img_fields.len() as u8];
    hdr.extend_from_slice(&img_fields);
    let mut texc = (hdr.len() as u32).to_le_bytes().to_vec();
    texc.extend_from_slice(&hdr);
    texc.extend_from_slice(&[255u8; 16]);

    // 2. Defold HTML5 dmLuaDDF::LuaModule plain-text Lua
    let script = b"local M = {}\nfunction M.run() return 42 end\nreturn M\n";
    let mut inner = vec![0x0a, script.len() as u8];
    inner.extend_from_slice(script);
    let mut lua_mod = vec![0x0a, inner.len() as u8];
    lua_mod.extend_from_slice(&inner);

    let mut arcd = Vec::new();
    let off0 = arcd.len() as u32;
    arcd.extend_from_slice(&texc);
    let off1 = arcd.len() as u32;
    arcd.extend_from_slice(&lua_mod);

    let mut arci = Vec::new();
    arci.extend_from_slice(&5u32.to_be_bytes());
    arci.extend_from_slice(&0u32.to_be_bytes());
    arci.extend_from_slice(&0u64.to_be_bytes());
    arci.extend_from_slice(&2u32.to_be_bytes());
    arci.extend_from_slice(&32u32.to_be_bytes());
    arci.extend_from_slice(&(32u32 + 2 * 16).to_be_bytes());
    arci.extend_from_slice(&20u32.to_be_bytes());
    for (off, sz) in [(off0, texc.len() as u32), (off1, lua_mod.len() as u32)] {
        arci.extend_from_slice(&off.to_be_bytes());
        arci.extend_from_slice(&sz.to_be_bytes());
        arci.extend_from_slice(&u32::MAX.to_be_bytes());
        arci.extend_from_slice(&0u32.to_be_bytes());
    }
    arci.extend_from_slice(&vec![0x11u8; 2 * 64]);

    fs::write(ts_dir.join("game0.arci"), &arci).unwrap();
    fs::write(ts_dir.join("game0.arcd"), &arcd).unwrap();

    assert!(defold::is_defold_dir(&dir));
    let rep = defold::extract_defold(&dir, &out_dir, 50, false).unwrap();
    assert_eq!(rep.images_exported, 1);
    assert_eq!(rep.lua_scripts_exported, 1);
    let png_asset = rep.assets.iter().find(|a| a.kind == "image").unwrap();
    assert!(
        fs::read(&png_asset.output_path)
            .unwrap()
            .starts_with(b"\x89PNG\r\n\x1a\n")
    );
    let lua_asset = rep.assets.iter().find(|a| a.kind == "lua").unwrap();
    assert_eq!(fs::read(&lua_asset.output_path).unwrap(), script);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn renpy_and_emscripten_wave2_vite_zip_and_fpak_unpack() {
    let dir = scratch_dir("renpy_wasm");

    // 1. Ren'Py detection + game.zip + .rpy story index
    let rp_dir = dir.join("renpy_game");
    let rp_out = dir.join("renpy_out");
    fs::create_dir_all(&rp_dir).unwrap();
    fs::write(rp_dir.join("renpy.wasm"), b"\0asm\x01\x00\x00\x00").unwrap();
    fs::write(rp_dir.join("web-presplash.jpg"), b"\xff\xd8\xff\xe0splash").unwrap();
    {
        let zfile = File::create(rp_dir.join("game.zip")).unwrap();
        let mut zw = zip::ZipWriter::new(zfile);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("game/script.rpy", opts).unwrap();
        zw.write_all(
            b"define k = Character('Karolina')\nlabel start:\n    scene bg_cafe\n    play music 'theme.ogg'\n    menu:\n        'Go':\n            jump date1\nlabel date1:\n    k 'Hi'\n",
        )
        .unwrap();
        zw.start_file("game/images/bg.webp", opts).unwrap();
        zw.write_all(b"RIFF\x0c\x00\x00\x00WEBPVP8 ").unwrap();
        zw.start_file("game/audio/theme.ogg", opts).unwrap();
        zw.write_all(b"OggS\x00\x02vorbis").unwrap();
        zw.finish().unwrap();
    }
    let kit = web_game_kit::build_web_game_kit(&rp_dir, Some(&rp_out), 100).unwrap();
    assert_eq!(kit.detection.engine, "renpy");
    assert_eq!(kit.pipeline_used, "renpy-unpack");
    assert_eq!(kit.detail["images_exported"].as_u64(), Some(2));
    assert_eq!(kit.detail["audio_exported"].as_u64(), Some(1));
    assert_eq!(kit.detail["scripts_exported"].as_u64(), Some(1));
    assert!(rp_out.join("data/renpy-story-index.json").is_file());

    // 2. Vite/esbuild unquoted Emscripten manifest inside assets/ subdir
    let em_dir = dir.join("vite_em");
    let em_assets = em_dir.join("assets");
    let em_out = dir.join("vite_out");
    fs::create_dir_all(&em_assets).unwrap();
    fs::write(
        em_assets.join("Launcher-abc.js"),
        r#"t({files:[{filename:"/data/base/ui.png",start:0,end:8},{filename:'/data/base/sfx.ogg',start:8,end:16}]})"#,
    )
    .unwrap();
    let mut dblob = b"\x89PNG\r\n\x1a\n".to_vec();
    dblob.extend_from_slice(b"OggS0123");
    fs::write(em_assets.join("game-xyz.data"), &dblob).unwrap();

    let erep = emscripten_pack::extract_pack(&em_dir, &em_out, 50).unwrap();
    assert_eq!(erep.container_kind, "emscripten_file_packager");
    assert_eq!(erep.images_exported, 1);
    assert_eq!(erep.audio_exported, 1);

    // 3. FPAK graceful header_only
    let fpak_dir = dir.join("fpak_game");
    let fpak_out = dir.join("fpak_out");
    fs::create_dir_all(&fpak_dir).unwrap();
    let mut fpak = b"FPAK".to_vec();
    fpak.extend_from_slice(&4u32.to_le_bytes());
    fpak.extend_from_slice(&3u32.to_le_bytes());
    fpak.extend_from_slice(&[0u8; 32]);
    fs::write(fpak_dir.join("game.pak"), &fpak).unwrap();
    let frep = emscripten_pack::extract_pack(&fpak_dir, &fpak_out, 50).unwrap();
    assert_eq!(frep.status, "header_only");
    assert_eq!(frep.container_kind, "fpak_v4");

    let _ = fs::remove_dir_all(&dir);
}

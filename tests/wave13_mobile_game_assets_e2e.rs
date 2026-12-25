//! Wave 13 synthetic end-to-end tests for mobile/3D game asset decoders:
//! - `BLK\x1a` v3 Zstd + DDS (RGBA32 / DXT3 / ASTC) + `<Frames>` XML slicing + v4/`PLXE` inventory
//! - `BIN1` binary XML decoding + `TextureAtlas` + 9-slice `Insets` + half-mirror detection
//! - `FGUI` (`.fui` v7) + raw ARM `.astc` (`13 ab a1 5c`) slicing + `.blu` voxel blueprint -> `.obj`
//! - Unity external `CAB-*` deduplication, `Sprite.m_Border` 9-slice, and `RectTransform` UI layouts
//! - `YPM\x07` gzipped 11-stream mesh + embedded PNG texture -> binary glTF 2.0 `.glb`

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use cuts::mobile_game_assets::{
    BlkDecodeOutcome, decode_bin1_path, decode_blk_bytes, decode_dds_to_rgba8,
    decode_raw_astc_to_rgba8, decode_ypm_to_glb, unpack_blk_path, unpack_fgui_suite_path,
};
use cuts::unity_media::{ExtractMediaOptions, MediaKindFilter, extract_unity_media};
use cuts::unity_scene::reconstruct_unity_project;
use flate2::Compression;
use flate2::write::GzEncoder;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cuts_w13_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Build a valid RFC 8878 single-raw-block Zstd frame (zero external encoder needed).
fn zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 65_535);
    let mut out = Vec::with_capacity(11 + payload.len());
    out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]); // Zstd magic
    out.push(0x60); // FCS_Flag=1 (2-byte FCS), Single_Segment=1, no dict, no checksum
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    let bh = ((payload.len() as u32) << 3) | 1; // Last_Block=1, Block_Type=0 (Raw)
    out.extend_from_slice(&bh.to_le_bytes()[0..3]);
    out.extend_from_slice(payload);
    out
}

fn build_rgba32_dds(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    let mut dds = vec![0u8; 128 + rgba.len()];
    dds[0..4].copy_from_slice(b"DDS ");
    dds[4..8].copy_from_slice(&124u32.to_le_bytes());
    dds[8..12].copy_from_slice(&0x0000_1007u32.to_le_bytes());
    dds[12..16].copy_from_slice(&h.to_le_bytes());
    dds[16..20].copy_from_slice(&w.to_le_bytes());
    // Pixel format at offset 76 (32 bytes): dwSize=32, flags=DDPF_RGB|DDPF_ALPHAPIXELS (0x41)
    dds[76..80].copy_from_slice(&32u32.to_le_bytes());
    dds[80..84].copy_from_slice(&0x41u32.to_le_bytes());
    dds[88..92].copy_from_slice(&32u32.to_le_bytes());
    dds[92..96].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
    dds[96..100].copy_from_slice(&0x0000_ff00u32.to_le_bytes());
    dds[100..104].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
    dds[104..108].copy_from_slice(&0xff00_0000u32.to_le_bytes());
    dds[128..].copy_from_slice(rgba);
    dds
}

fn push_var(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn push_zig(out: &mut Vec<u8>, v: i64) {
    let z = ((v << 1) ^ (v >> 63)) as u64;
    push_var(out, z);
}

fn push_ypm_text(out: &mut Vec<u8>, s: &str) {
    push_var(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn push_fgui_utf(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

#[test]
fn test_blk_v3_zstd_dds_astc_and_frames_slice() {
    let dir = temp_dir("blk");
    // 4x4 RGBA image: bottom-left 2x2 opaque red, top-right 2x2 transparent.
    let mut px = vec![0u8; 4 * 4 * 4];
    for y in 2..4usize {
        for x in 0..2usize {
            let o = (y * 4 + x) * 4;
            px[o..o + 4].copy_from_slice(&[255, 0, 0, 255]);
        }
    }
    let dds = build_rgba32_dds(4, 4, &px);
    let mid = dds.len() / 2;
    let f0 = zstd_raw_frame(&dds[..mid]);
    let f1 = zstd_raw_frame(&dds[mid..]);
    let hlen = 44u32;
    let eo0 = hlen + f0.len() as u32;
    let pad = ((eo0 + 3) & !3) - eo0;
    let eo1 = eo0 + pad + f1.len() as u32;
    let mut blk = Vec::new();
    blk.extend_from_slice(b"BLK\x1a");
    blk.extend_from_slice(&3u32.to_le_bytes());
    blk.extend_from_slice(&23u32.to_le_bytes());
    blk.extend_from_slice(&(dds.len() as u32).to_le_bytes());
    blk.extend_from_slice(&[0u8; 16]);
    blk.extend_from_slice(&hlen.to_le_bytes());
    blk.extend_from_slice(&eo0.to_le_bytes());
    blk.extend_from_slice(&eo1.to_le_bytes());
    blk.extend_from_slice(&f0);
    blk.resize(blk.len() + pad as usize, 0);
    blk.extend_from_slice(&f1);

    match decode_blk_bytes(&blk).unwrap() {
        BlkDecodeOutcome::Decompressed {
            version,
            frames,
            bytes,
            ..
        } => {
            assert_eq!(version, 3);
            assert_eq!(frames, 2);
            assert_eq!(bytes, dds);
        }
        BlkDecodeOutcome::EncryptedV4 { .. } => panic!("expected v3 decompressed"),
    }

    // DXT3 DDS sanity decode (1 block = 16 bytes -> 4x4 RGBA).
    let mut dxt3 = vec![0u8; 128 + 16];
    dxt3[0..4].copy_from_slice(b"DDS ");
    dxt3[4..8].copy_from_slice(&124u32.to_le_bytes());
    dxt3[12..16].copy_from_slice(&4u32.to_le_bytes());
    dxt3[16..20].copy_from_slice(&4u32.to_le_bytes());
    dxt3[80..84].copy_from_slice(&0x04u32.to_le_bytes());
    dxt3[84..88].copy_from_slice(b"DXT3");
    dxt3[128..136].copy_from_slice(&[0xff; 8]);
    let (dw, dh, dfmt, drgba) = decode_dds_to_rgba8(&dxt3).unwrap();
    assert_eq!((dw, dh, dfmt.as_str()), (4, 4, "DXT3"));
    assert_eq!(drgba[3], 255);

    // Sparse-block ASTC 5x5 DDS sanity decode (dwReserved2 & 0x0004_0000).
    let mut sparse_dds = vec![0u8; 128 + 40];
    sparse_dds[0..4].copy_from_slice(b"DDS ");
    sparse_dds[4..8].copy_from_slice(&124u32.to_le_bytes());
    sparse_dds[12..16].copy_from_slice(&4u32.to_le_bytes());
    sparse_dds[16..20].copy_from_slice(&4u32.to_le_bytes());
    sparse_dds[24..28].copy_from_slice(&1u32.to_le_bytes());
    sparse_dds[80..84].copy_from_slice(&0x04u32.to_le_bytes());
    sparse_dds[84..88].copy_from_slice(b"as55");
    sparse_dds[124..128].copy_from_slice(&0x0004_0000u32.to_le_bytes());
    let mut off = 128usize;
    for v in [9u32, 2, 0, 4, 0x0000_0050, 0] {
        sparse_dds[off..off + 4].copy_from_slice(&v.to_le_bytes());
        off += 4;
    }
    sparse_dds[off..off + 16].copy_from_slice(&[
        0xfc, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x28, 0x28, 0x55, 0x55, 0x67, 0x67, 0xff,
        0xff,
    ]);
    let (sw, sh, sfmt, srgba) = decode_dds_to_rgba8(&sparse_dds).unwrap();
    assert_eq!((sw, sh, sfmt.as_str()), (4, 4, "ASTC_5x5"));
    assert_eq!(srgba[3], 255);

    // Encrypted BLK v4 + PLXE XML + matching <Frames> atlas XML.
    let mut blk_v4 = vec![0u8; 48];
    blk_v4[0..4].copy_from_slice(b"BLK\x1a");
    blk_v4[4..8].copy_from_slice(&4u32.to_le_bytes());
    blk_v4[20] = b'E';
    let in_dir = dir.join("in");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(in_dir.join("ui_atlas.dds"), &blk).unwrap();
    fs::write(in_dir.join("locked.bin"), &blk_v4).unwrap();
    fs::write(in_dir.join("enc.xml"), b"PLXE\x05\x00\x05\x00data").unwrap();
    fs::write(
        in_dir.join("ui_atlas.xml"),
        br#"<?xml version="1.0"?><Frames coords="left-bottom"><frame x="0" y="0" width="2" height="2" id="btn_red" path="ui/btn_red.png"/></Frames>"#,
    )
    .unwrap();

    let rep = unpack_blk_path(&in_dir, Some(&out_dir), 100).unwrap();
    assert_eq!(rep.blk_dds_total, 1);
    assert_eq!(rep.blk_dds_decoded, 1);
    assert_eq!(rep.blk_dds_png_exported, 1);
    assert_eq!(rep.blk_v4_encrypted, 1);
    assert_eq!(rep.plxe_encrypted_xml, 1);
    assert_eq!(rep.atlas_xml_matched, 1);
    assert_eq!(rep.atlas_sprites_sliced, 1);
    assert_eq!(rep.atlases[0].frames[0].non_transparent_pixels, 4);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_bin1_xml_nine_slice_and_half_mirror_detection() {
    let dir = temp_dir("bin1");
    let in_dir = dir.join("in");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_dir).unwrap();

    let mut atlas = b"BIN1".to_vec();
    atlas.extend_from_slice(b"TextureAtlas\0imagePath\0ui.webp\0width\0512\0height\0512\0\0\0");
    atlas.extend_from_slice(b"sprite\0n\0ribbon.png\0x\010\0y\020\0w\0120\0h\060\0\0\0\0\0");
    fs::write(in_dir.join("atlas.xml"), &atlas).unwrap();

    let mut scene = b"BIN1".to_vec();
    scene.extend_from_slice(b"Scene\0\0\0");
    // 9-slice panel frame
    scene.extend_from_slice(b"SceneObject\0name\0frame_bg\0\0\0");
    scene.extend_from_slice(b"Sprite\0filename\0popup_frame.png\0mode\0panel_v2\0\0\0");
    scene.extend_from_slice(b"Insets\0left\016\0right\016\0top\016\0bottom\016\0\0\0\0\0\0");
    // Paired half-mirror ribbon halves sharing ribbon.png
    scene.extend_from_slice(b"SceneObject\0name\0img_ribbon_left\0\0\0");
    scene.extend_from_slice(b"Sprite\0filename\0ribbon.png\0\0\0");
    scene.extend_from_slice(b"Pivot\0anchor\0right\0\0\0\0\0\0");
    scene.extend_from_slice(b"SceneObject\0name\0img_ribbon_right\0\0\0");
    scene.extend_from_slice(b"Sprite\0filename\0ribbon.png\0\0\0");
    scene.extend_from_slice(b"Pivot\0anchor\0left\0\0\0\0\0\0");
    scene.extend_from_slice(b"\0");
    fs::write(in_dir.join("popup.xml"), &scene).unwrap();

    let rep = decode_bin1_path(&in_dir, Some(&out_dir), 100).unwrap();
    assert_eq!(rep.bin1_total, 2);
    assert_eq!(rep.bin1_decoded, 2);
    assert_eq!(rep.bin1_failed, 0);
    assert_eq!(rep.atlases_found, 1);
    assert_eq!(rep.nine_slice_refs, 1);
    assert_eq!(rep.mirror_x_refs, 2);
    assert_eq!(rep.ui_sprite_refs[0].insets, Some([16, 16, 16, 16]));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_fgui_v7_raw_astc_and_blu_blueprint() {
    let dir = temp_dir("fgui");
    let in_dir = dir.join("in");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_dir).unwrap();

    // 1. Raw 4x4 ASTC constant-color opaque block (16-byte header + 16-byte void-extent block).
    let mut astc = vec![0x13, 0xab, 0xa1, 0x5c, 4, 4, 1, 4, 0, 0, 4, 0, 0, 1, 0, 0];
    astc.extend_from_slice(&[
        0xfc, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff,
        0xff,
    ]);
    let (aw, ah, bs, argba) = decode_raw_astc_to_rgba8(&astc).unwrap();
    assert_eq!((aw, ah, bs), (4, 4, (4, 4)));
    assert_eq!(argba[3], 255);
    fs::write(in_dir.join("DemoPkg_atlas0.png"), &astc).unwrap();

    // 2. Minimal FGUI v7 package with 1 Image (scale9Grid) and 1 Sprite referencing atlas0.
    let strs = ["it01", "btn_ok", "/", "atlas0"];
    let mut seg0 = vec![0u8, 0u8]; // 0 deps
    let mut spr_body = Vec::new();
    spr_body.extend_from_slice(&0u16.to_be_bytes()); // item_id = "it01"
    spr_body.extend_from_slice(&3u16.to_be_bytes()); // atlas_id = "atlas0"
    for v in [0i32, 0, 4, 4] {
        spr_body.extend_from_slice(&v.to_be_bytes());
    }
    spr_body.push(0); // rotated = false
    let mut seg2 = Vec::new();
    seg2.extend_from_slice(&1u16.to_be_bytes());
    seg2.extend_from_slice(&(spr_body.len() as u16).to_be_bytes());
    seg2.extend_from_slice(&spr_body);

    let mut item_body = Vec::new();
    item_body.push(0); // Image
    item_body.extend_from_slice(&0u16.to_be_bytes()); // id = "it01"
    item_body.extend_from_slice(&1u16.to_be_bytes()); // name = "btn_ok"
    item_body.extend_from_slice(&2u16.to_be_bytes()); // path = "/"
    item_body.extend_from_slice(&0xfffeu16.to_be_bytes()); // file = null
    item_body.push(1); // exported
    item_body.extend_from_slice(&4i32.to_be_bytes()); // w
    item_body.extend_from_slice(&4i32.to_be_bytes()); // h
    item_body.push(1); // scale_option = scale9Grid
    for v in [1i32, 1, 2, 2] {
        item_body.extend_from_slice(&v.to_be_bytes());
    }
    let mut seg1 = Vec::new();
    seg1.extend_from_slice(&1u16.to_be_bytes());
    seg1.extend_from_slice(&(item_body.len() as u32).to_be_bytes());
    seg1.extend_from_slice(&item_body);

    let mut seg4 = Vec::new();
    seg4.extend_from_slice(&(strs.len() as u32).to_be_bytes());
    for s in strs {
        push_fgui_utf(&mut seg4, s);
    }

    let tbl_len = 2 + 5 * 4;
    let o0 = tbl_len;
    let o1 = o0 + seg0.len();
    let o2 = o1 + seg1.len();
    let o3 = o2 + seg2.len();
    let o4 = o3;
    let mut fui = Vec::new();
    fui.extend_from_slice(b"FGUI");
    fui.extend_from_slice(&7u32.to_be_bytes());
    fui.push(0); // uncompressed
    push_fgui_utf(&mut fui, "demo01");
    push_fgui_utf(&mut fui, "DemoPkg");
    fui.extend_from_slice(&[0u8; 20]);
    fui.push(5); // seg_cnt
    fui.push(0); // use_short = false
    for off in [o0, o1, o2, o3, o4] {
        fui.extend_from_slice(&(off as u32).to_be_bytes());
    }
    seg0.truncate(2);
    fui.extend_from_slice(&seg0);
    fui.extend_from_slice(&seg1);
    fui.extend_from_slice(&seg2);
    fui.extend_from_slice(&seg4);
    fs::write(in_dir.join("DemoPkg.fui"), &fui).unwrap();

    // 3. Two adjacent voxels in .blu -> 10 exposed faces.
    fs::write(
        in_dir.join("tower.blu"),
        b"yoffset : -1\n0 0 0 1\n1 0 0 2\n",
    )
    .unwrap();

    let rep = unpack_fgui_suite_path(&in_dir, Some(&out_dir), 100).unwrap();
    assert_eq!(rep.fui_total, 1);
    assert_eq!(rep.fui_decoded, 1);
    assert_eq!(rep.raw_astc_decoded, 1);
    assert_eq!(rep.fui_sprites_sliced, 1);
    assert_eq!(rep.packages[0].items[0].scale9_grid, Some([1, 1, 2, 2]));
    assert_eq!(rep.blu_decoded, 1);
    let obj_txt = fs::read_to_string(rep.blu_models[0].obj_path.as_ref().unwrap()).unwrap();
    assert_eq!(obj_txt.lines().filter(|l| l.starts_with("f ")).count(), 10);
    let _ = fs::remove_dir_all(&dir);
}

fn build_synthetic_sf_v20(objects: &[(i64, i32, Vec<u8>)], externals: &[&str]) -> Vec<u8> {
    let mut meta = Vec::new();
    meta.extend_from_slice(b"2022.3.10f1\0");
    meta.extend_from_slice(&13i32.to_le_bytes()); // platform Android
    meta.push(0); // enable_type_tree = false
    let mut class_ids: Vec<i32> = Vec::new();
    for &(_, cid, _) in objects {
        if !class_ids.contains(&cid) {
            class_ids.push(cid);
        }
    }
    meta.extend_from_slice(&(class_ids.len() as i32).to_le_bytes());
    for &cid in &class_ids {
        meta.extend_from_slice(&cid.to_le_bytes());
        meta.push(0); // is_stripped
        meta.extend_from_slice(&(-1i16).to_le_bytes()); // script_type_index
        if cid == 114 {
            meta.extend_from_slice(&[0u8; 16]);
        }
        meta.extend_from_slice(&[0u8; 16]); // old_type_hash
    }
    meta.extend_from_slice(&(objects.len() as i32).to_le_bytes());
    while !meta.len().is_multiple_of(4) {
        meta.push(0);
    }
    let mut data = Vec::new();
    for (pid, cid, payload) in objects {
        while !meta.len().is_multiple_of(4) {
            meta.push(0);
        }
        let start = data.len() as u32;
        data.extend_from_slice(payload);
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }
        let tidx = class_ids.iter().position(|&c| c == *cid).unwrap() as i32;
        meta.extend_from_slice(&pid.to_le_bytes());
        meta.extend_from_slice(&start.to_le_bytes());
        meta.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        meta.extend_from_slice(&tidx.to_le_bytes());
    }
    meta.extend_from_slice(&0i32.to_le_bytes()); // script_types
    meta.extend_from_slice(&(externals.len() as i32).to_le_bytes());
    for ext in externals {
        meta.push(0); // tempEmpty
        meta.extend_from_slice(&[0u8; 20]); // guid + type
        meta.extend_from_slice(ext.as_bytes());
        meta.push(0);
    }
    let header_len = 20usize;
    let data_offset = header_len + meta.len();
    let total_len = data_offset + data.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&20u32.to_be_bytes());
    out.extend_from_slice(&(data_offset as u32).to_be_bytes());
    out.push(0); // little-endian
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&meta);
    out.extend_from_slice(&data);
    out
}

fn push_u_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[test]
fn test_unity_external_cab_dedup_sprite_border_and_rect_transform() {
    let dir = temp_dir("unity_ext_cab");
    let in_dir = dir.join("in");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_dir).unwrap();

    // Mesh payload (only name is needed for cross-CAB link indexing).
    let mut mesh_pl = Vec::new();
    push_u_str(&mut mesh_pl, "hero_mesh");
    mesh_pl.extend_from_slice(&0u32.to_le_bytes());

    // Sprite payload with non-zero 9-slice m_Border = [8, 9, 10, 11].
    let mut spr_pl = Vec::new();
    push_u_str(&mut spr_pl, "panel_9s");
    for f in [
        0.0f32, 0.0, 4.0, 4.0, 0.0, 0.0, 8.0, 9.0, 10.0, 11.0, 100.0, 0.5, 0.5,
    ] {
        spr_pl.extend_from_slice(&f.to_le_bytes());
    }
    spr_pl.extend_from_slice(&1u32.to_le_bytes());
    spr_pl.extend_from_slice(&0u32.to_le_bytes());
    spr_pl.extend_from_slice(&[0u8; 24]);
    spr_pl.extend_from_slice(&0u32.to_le_bytes());
    spr_pl.extend_from_slice(&0i32.to_le_bytes());
    spr_pl.extend_from_slice(&0i64.to_le_bytes());
    spr_pl.extend_from_slice(&0i32.to_le_bytes());
    spr_pl.extend_from_slice(&99i64.to_le_bytes());

    // 4x4 RGBA32 Texture2D (Unity 2022.3: prefix=8, has_stripped=true).
    let mut tex_pl = Vec::new();
    push_u_str(&mut tex_pl, "ui_tex");
    tex_pl.extend_from_slice(&0u32.to_le_bytes());
    tex_pl.extend_from_slice(&0u32.to_le_bytes());
    tex_pl.extend_from_slice(&4i32.to_le_bytes());
    tex_pl.extend_from_slice(&4i32.to_le_bytes());
    tex_pl.extend_from_slice(&64u32.to_le_bytes());
    tex_pl.extend_from_slice(&0i32.to_le_bytes()); // mips_stripped
    tex_pl.extend_from_slice(&4i32.to_le_bytes()); // RGBA32
    tex_pl.extend_from_slice(&1i32.to_le_bytes()); // mip_count
    tex_pl.extend_from_slice(&0u32.to_le_bytes());
    push_u_str(&mut tex_pl, "");
    tex_pl.extend_from_slice(&0u32.to_le_bytes());
    tex_pl.extend_from_slice(&0i32.to_le_bytes());
    tex_pl.extend_from_slice(&1i32.to_le_bytes());
    tex_pl.extend_from_slice(&2i32.to_le_bytes());
    for v in [1u32, 1, 0, 1, 1, 1, 6, 1, 0] {
        tex_pl.extend_from_slice(&v.to_le_bytes());
    }
    tex_pl.extend_from_slice(&64u32.to_le_bytes());
    tex_pl.extend(std::iter::repeat_n(255u8, 64));

    let cab_mesh = build_synthetic_sf_v20(
        &[(50, 43, mesh_pl), (60, 213, spr_pl), (99, 28, tex_pl)],
        &[],
    );
    fs::write(in_dir.join("cab-mesh001.assets"), &cab_mesh).unwrap();

    // Prefab CAB referencing cab-mesh001.assets (file_id=1).
    let mut go_pl = Vec::new();
    go_pl.extend_from_slice(&2i32.to_le_bytes()); // 2 components
    go_pl.extend_from_slice(&0i32.to_le_bytes());
    go_pl.extend_from_slice(&20i64.to_le_bytes());
    go_pl.extend_from_slice(&0i32.to_le_bytes());
    go_pl.extend_from_slice(&30i64.to_le_bytes());
    go_pl.extend_from_slice(&5u32.to_le_bytes()); // UI layer
    push_u_str(&mut go_pl, "HudPanel");
    go_pl.extend_from_slice(&0u16.to_le_bytes());
    go_pl.push(1);

    let mut rt_pl = Vec::new();
    rt_pl.extend_from_slice(&0i32.to_le_bytes());
    rt_pl.extend_from_slice(&10i64.to_le_bytes()); // m_GameObject
    for f in [0.0f32, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0, 1.0] {
        rt_pl.extend_from_slice(&f.to_le_bytes());
    }
    rt_pl.extend_from_slice(&0i32.to_le_bytes()); // children count
    rt_pl.extend_from_slice(&0i32.to_le_bytes());
    rt_pl.extend_from_slice(&0i64.to_le_bytes()); // father
    for f in [0.0f32, 0.0, 1.0, 1.0, 10.0, -20.0, 200.0, 80.0, 0.5, 0.5] {
        rt_pl.extend_from_slice(&f.to_le_bytes());
    }

    let mut mf_pl = Vec::new();
    mf_pl.extend_from_slice(&0i32.to_le_bytes());
    mf_pl.extend_from_slice(&10i64.to_le_bytes());
    mf_pl.extend_from_slice(&1i32.to_le_bytes()); // file_id=1 -> cab-mesh001.assets
    mf_pl.extend_from_slice(&50i64.to_le_bytes());

    let cab_prefab = build_synthetic_sf_v20(
        &[(10, 1, go_pl), (20, 224, rt_pl), (30, 33, mf_pl)],
        &["cab-mesh001.assets"],
    );
    fs::write(in_dir.join("cab-prefab001.assets"), &cab_prefab).unwrap();

    let media = extract_unity_media(
        &in_dir,
        Some(&out_dir),
        &ExtractMediaOptions {
            kind: MediaKindFilter::All,
            limit: 64,
            raw_fallback: false,
        },
    )
    .unwrap();
    assert_eq!(media.external_mesh_links_resolved, 1);
    assert_eq!(media.external_mesh_links[0].mesh_name, "hero_mesh");
    assert_eq!(media.ui_rect_nodes_recovered, 1);
    assert_eq!(media.ui_rect_nodes[0].size_delta, [200.0, 80.0]);
    assert_eq!(media.sprites[0].border, [8.0, 9.0, 10.0, 11.0]);
    assert!(media.sprites[0].is_nine_slice);
    let sheet_txt = fs::read_to_string(media.spritesheet_path.unwrap()).unwrap();
    assert!(sheet_txt.contains("\"nineSlice\": true"));

    let proj = reconstruct_unity_project(&in_dir, None, Some(&out_dir), 16).unwrap();
    let mf_comp = proj.hierarchy[0]
        .components
        .iter()
        .find(|c| c.class_id == 33)
        .unwrap();
    assert_eq!(mf_comp.fields["mesh_name"], "hero_mesh");
    let prefab_file = proj
        .files
        .iter()
        .find(|f| f.kind == "unity_prefab")
        .unwrap();
    assert!(prefab_file.content.contains("m_AnchorMax: {x: 1, y: 1}"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ypm07_11_stream_mesh_and_texture_to_glb() {
    let mut s = vec![Vec::<u8>::new(); 11];
    // Embedded minimal 1x1 PNG in Stream 10.
    let png_bytes: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8,
        0xcf, 0xc0, 0xf0, 0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    s[10].extend_from_slice(png_bytes);

    // Stream 0 header: name, normal_bits=12, uv_step=0.001
    push_ypm_text(&mut s[0], "tri_demo");
    s[0].push(12);
    s[0].extend_from_slice(&0.001f32.to_le_bytes());

    // 1 texture
    push_var(&mut s[0], 1);
    push_ypm_text(&mut s[0], "tex0");
    s[0].extend_from_slice(&[1, 2, 0, 0, 1, 1]);
    push_var(&mut s[0], 1);
    push_var(&mut s[0], 1);
    push_var(&mut s[0], png_bytes.len() as u64);

    // 1 material with baseColor slot (mflags=2) -> 26-byte TextureSlot
    push_var(&mut s[0], 1);
    push_ypm_text(&mut s[0], "mat0");
    s[0].extend_from_slice(&[0, 2, 0]);
    s[0].extend_from_slice(&0.5f32.to_le_bytes());
    s[0].push(0);
    for f in [1.0f32, 1.0, 1.0, 1.0, 0.0, 0.5, 0.0, 1.0, 0.0, 0.0, 0.0] {
        s[0].extend_from_slice(&f.to_le_bytes());
    }
    push_var(&mut s[0], 0); // tex index 0
    s[0].push(0); // uv set
    for f in [1.0f32, 1.0, 0.0, 0.0, 0.0, 0.0] {
        s[0].extend_from_slice(&f.to_le_bytes());
    }

    // 1 node with inline mesh (nflg=0x08, mflags=2 -> positions + UV0, is_copy=0)
    push_var(&mut s[0], 1);
    push_ypm_text(&mut s[0], "root");
    push_var(&mut s[0], 0); // parent = -1
    s[0].push(0x08); // has mesh
    s[0].push(2); // mflags = 2 (positions + UV0)
    s[0].extend_from_slice(&1.0f32.to_le_bytes()); // step = 1.0
    s[0].push(0); // is_copy = 0 (plain)
    push_var(&mut s[0], 3); // vc = 3
    push_var(&mut s[0], 3); // pc = 3
    push_var(&mut s[0], 0); // reused = 0
    push_var(&mut s[0], 1); // sm_cnt = 1
    push_var(&mut s[0], 0); // mat 0
    push_var(&mut s[0], 3); // 3 indices
    s[0].push(0); // uv0 mode = 0 (regression check for single stream[0] cursor)

    // Stream 1: corners [0, 1, 2] -> RecentVertices code 0, 0, 0
    for _ in 0..3 {
        push_var(&mut s[1], 0);
    }
    // Stream 2: vpos deltas 0, 0, 0
    for _ in 0..3 {
        push_var(&mut s[2], 0);
    }
    // Streams 3,4,5: parallelogram positions (0,0,0), (1,0,0), (0,1,0)
    // v0 pred=(0,0,0) -> (0,0,0); v1 pred=(0,0,0) -> (1,0,0); v2 pred=((0+1)>>1,0,0)=(0,0,0) -> (-0,1,0)
    push_zig(&mut s[3], 0);
    push_zig(&mut s[4], 0);
    push_zig(&mut s[5], 0);
    push_zig(&mut s[3], 1);
    push_zig(&mut s[4], 0);
    push_zig(&mut s[5], 0);
    push_zig(&mut s[3], 0);
    push_zig(&mut s[4], 1);
    push_zig(&mut s[5], 0);
    // Stream 7: 6 zero zigzags for UV0 (3 verts * 2 components)
    for _ in 0..6 {
        push_zig(&mut s[7], 0);
    }

    let mut raw = Vec::new();
    raw.extend_from_slice(b"YPM\x07");
    push_var(&mut raw, 11);
    for st in &s {
        push_var(&mut raw, st.len() as u64);
    }
    for st in &s {
        raw.extend_from_slice(st);
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&raw).unwrap();
    let compressed = gz.finish().unwrap();

    let decoded = decode_ypm_to_glb("tri_demo.ypm", &compressed).unwrap();
    assert_eq!(decoded.summary.model_name, "tri_demo");
    assert_eq!(decoded.summary.textures, 1);
    assert_eq!(decoded.summary.materials, 1);
    assert_eq!(decoded.summary.total_vertices, 3);
    assert_eq!(decoded.summary.total_triangles, 1);
    assert_eq!(&decoded.glb_bytes[0..4], b"glTF");
    let jlen = u32::from_le_bytes(decoded.glb_bytes[12..16].try_into().unwrap()) as usize;
    let doc: serde_json::Value = serde_json::from_slice(&decoded.glb_bytes[20..20 + jlen]).unwrap();
    assert_eq!(doc["asset"]["version"], "2.0");
    assert_eq!(doc["images"][0]["mimeType"], "image/png");
    assert_eq!(
        doc["materials"][0]["pbrMetallicRoughness"]["baseColorTexture"]["index"],
        0
    );
    assert!(doc["meshes"][0]["primitives"][0]["attributes"]["TEXCOORD_0"].is_number());
}

#[test]
fn test_wave14_p01_blk_supercompressed_r2_no_panic() {
    // Synthetic DDS with FourCC "as44", dwReserved2 hi16 = 0x0401 (offset 126..128), 96B truncated payload.
    let mut dds = vec![0u8; 128 + 96];
    dds[0..4].copy_from_slice(b"DDS ");
    dds[4..8].copy_from_slice(&124u32.to_le_bytes());
    dds[12..16].copy_from_slice(&256u32.to_le_bytes());
    dds[16..20].copy_from_slice(&256u32.to_le_bytes());
    dds[80..84].copy_from_slice(&0x04u32.to_le_bytes());
    dds[84..88].copy_from_slice(b"as44");
    dds[126..128].copy_from_slice(&0x0401u16.to_le_bytes());

    let err = decode_dds_to_rgba8(&dds).unwrap_err().to_string();
    assert!(
        err.contains("supercompressed_r2"),
        "expected supercompressed_r2 error, got: {err}"
    );

    // Wrap in BLK\x1a v3 and ensure unpack_blk_path reports partial + dds_supercompressed_r2 == 1.
    let dir = temp_dir("w14_p01");
    let frame = zstd_raw_frame(&dds);
    let hlen = 40u32;
    let eo0 = hlen + frame.len() as u32;
    let mut blk = Vec::new();
    blk.extend_from_slice(b"BLK\x1a");
    blk.extend_from_slice(&3u32.to_le_bytes());
    blk.extend_from_slice(&0u32.to_le_bytes());
    blk.extend_from_slice(&(dds.len() as u32).to_le_bytes());
    blk.extend_from_slice(&[0u8; 16]);
    blk.extend_from_slice(&hlen.to_le_bytes());
    blk.extend_from_slice(&eo0.to_le_bytes());
    blk.extend_from_slice(&frame);
    fs::write(dir.join("bad_r2.dds"), &blk).unwrap();

    let rep = unpack_blk_path(&dir, None, 10).unwrap();
    assert_eq!(rep.status, "partial");
    assert_eq!(rep.blk_dds_unsupported, 1);
    assert_eq!(rep.dds_supercompressed_r2, 1);
    assert_eq!(rep.dds_supercompressed_samples.len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wave14_p02_ypm_errors_device_meta_and_dummy_grey_strip() {
    use cuts::mobile_game_assets::{
        decode_ypm_path, is_dummy_solid_grey_png, strip_glb_dummy_grey_albedo,
    };
    use cuts::unity_media::encode_rgba8_png;

    let dir = temp_dir("w14_p02");
    fs::write(dir.join("corrupt.ypm"), b"NOT_A_YPM_FILE").unwrap();
    let bad_rep = decode_ypm_path(&dir, None, 10).unwrap();
    assert_eq!(bad_rep.status, "failed");
    assert_eq!(bad_rep.ypm_failed, 1);
    assert_eq!(bad_rep.sample_errors.len(), 1);
    let _ = fs::remove_dir_all(&dir);

    // 4x4 uniform grey PNG (128,128,128,255) must be detected & stripped from GLB baseColorTexture.
    let grey = vec![128u8, 128, 128, 255].repeat(16);
    let grey_png = encode_rgba8_png(4, 4, &grey).unwrap();
    assert!(is_dummy_solid_grey_png(&grey_png));

    let color = vec![240u8, 40, 20, 255].repeat(16);
    let color_png = encode_rgba8_png(4, 4, &color).unwrap();
    assert!(!is_dummy_solid_grey_png(&color_png));

    let mut bin = grey_png.clone();
    while !bin.len().is_multiple_of(4) {
        bin.push(0);
    }
    let doc = serde_json::json!({
        "asset": { "version": "2.0" },
        "buffers": [{ "byteLength": bin.len() }],
        "bufferViews": [{ "buffer": 0, "byteOffset": 0, "byteLength": grey_png.len() }],
        "images": [{ "bufferView": 0, "mimeType": "image/png" }],
        "textures": [{ "source": 0 }],
        "materials": [{
            "name": "toy_shell",
            "pbrMetallicRoughness": {
                "baseColorFactor": [0.9, 0.2, 0.1, 1.0],
                "baseColorTexture": { "index": 0 }
            }
        }]
    });
    let mut jb = serde_json::to_vec(&doc).unwrap();
    while !jb.len().is_multiple_of(4) {
        jb.push(0x20);
    }
    let total = 12 + 8 + jb.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total);
    glb.extend_from_slice(&0x4654_6c67u32.to_le_bytes());
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total as u32).to_le_bytes());
    glb.extend_from_slice(&(jb.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4e4f_534au32.to_le_bytes());
    glb.extend_from_slice(&jb);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004e_4942u32.to_le_bytes());
    glb.extend_from_slice(&bin);

    let (stripped_glb, count) = strip_glb_dummy_grey_albedo(&glb).unwrap();
    assert_eq!(count, 1);
    let sjlen = u32::from_le_bytes(stripped_glb[12..16].try_into().unwrap()) as usize;
    let sdoc: serde_json::Value = serde_json::from_slice(&stripped_glb[20..20 + sjlen]).unwrap();
    assert!(
        sdoc["materials"][0]["pbrMetallicRoughness"]
            .get("baseColorTexture")
            .is_none()
    );
    assert_eq!(
        sdoc["materials"][0]["extras"]["palette_color_required"],
        true
    );
}

#[test]
fn test_wave14_p03_fmod_unpack_fsb5_vorbis_v1_32b_alignment() {
    use cuts::fmod_unpack::{AudioOutputFormat, sample_known_vorbis_crc, unpack_fmod_path};

    let (crc, _entry) = sample_known_vorbis_crc().expect("embedded Vorbis setup");
    let dir = temp_dir("w14_p03");
    let out_dir = dir.join("out");

    // Construct a 2-sample FSB5 v1 bank using mode=15 (Vorbis) with 32-byte sample offset units.
    // Sample 0 at offset 0 (32 B padded), Sample 1 at offset 32 (raw_off=1 -> 1*32=32).
    let pkt = [0x00u8, 0x01, 0x02, 0x03];
    let mut sample_data = Vec::new();
    sample_data.extend_from_slice(&(pkt.len() as u16).to_le_bytes());
    sample_data.extend_from_slice(&pkt);
    sample_data.resize(32, 0);
    sample_data.extend_from_slice(&(pkt.len() as u16).to_le_bytes());
    sample_data.extend_from_slice(&pkt);
    sample_data.resize(64, 0);

    let mut shdr = Vec::new();
    // Sample 0: has_meta=1, freq_idx=8 (44100), ch=0 (1ch), raw_off=0, samples=1024
    let v0: u64 = 1 | (8 << 1) | (1024u64 << 34);
    shdr.extend_from_slice(&v0.to_le_bytes());
    // Meta chunk ctype=11 (vorbis CRC32), csz=4, has_next=0
    let chdr0: u32 = (4 << 1) | (11 << 25);
    shdr.extend_from_slice(&chdr0.to_le_bytes());
    shdr.extend_from_slice(&crc.to_le_bytes());

    // Sample 1: has_meta=1, freq_idx=8 (44100), ch=0 (1ch), raw_off=1 (32B!), samples=1024
    let v1: u64 = 1 | (8 << 1) | (1u64 << 7) | (1024u64 << 34);
    shdr.extend_from_slice(&v1.to_le_bytes());
    shdr.extend_from_slice(&chdr0.to_le_bytes());
    shdr.extend_from_slice(&crc.to_le_bytes());

    let names = b"\x08\x00\x00\x00\x0e\x00\x00\x00sfx_a\0sfx_b\0\0";
    let mut fsb = vec![0u8; 60];
    fsb[0..4].copy_from_slice(b"FSB5");
    fsb[4..8].copy_from_slice(&1u32.to_le_bytes());
    fsb[8..12].copy_from_slice(&2u32.to_le_bytes());
    fsb[12..16].copy_from_slice(&(shdr.len() as u32).to_le_bytes());
    fsb[16..20].copy_from_slice(&(names.len() as u32).to_le_bytes());
    fsb[20..24].copy_from_slice(&(sample_data.len() as u32).to_le_bytes());
    fsb[24..28].copy_from_slice(&15u32.to_le_bytes()); // Vorbis

    let mut bank = b"RIFF\x00\x00\x00\x00FEV ".to_vec();
    bank.extend_from_slice(&fsb);
    bank.extend_from_slice(&shdr);
    bank.extend_from_slice(names);
    bank.extend_from_slice(&sample_data);
    fs::write(dir.join("test.bank"), &bank).unwrap();

    let rep = unpack_fmod_path(&dir, Some(&out_dir), AudioOutputFormat::Native, 10, false).unwrap();
    assert_eq!(rep.samples_total, 2);
    assert_eq!(rep.samples_decoded, 2);
    assert_eq!(rep.ogg_exported, 2);
    let ogg_a = fs::read(out_dir.join("sfx_a.ogg")).unwrap();
    let ogg_b = fs::read(out_dir.join("sfx_b.ogg")).unwrap();
    assert!(ogg_a.starts_with(b"OggS"));
    assert!(ogg_b.starts_with(b"OggS"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wave14_p11_p21_webp_trim_mirror_and_kit_layout() {
    use cuts::mobile_game_assets::{
        ImageExportFlags, decode_png_to_rgba8, encode_rgba8_webp_lossless,
        maybe_mirror_half_ribbon, trim_and_repack_rgba8,
    };
    use cuts::mobile_game_kit::{MobileGameKitOptions, build_mobile_game_kit};
    use cuts::unity_media::encode_rgba8_png;

    // 1. PNG decode round-trip & VP8L lossless WebP header check.
    let mut img = vec![0u8; 8 * 8 * 4];
    for y in 2..6usize {
        for x in 2..6usize {
            let o = (y * 8 + x) * 4;
            img[o..o + 4].copy_from_slice(&[((x * 35) as u8), ((y * 40) as u8), 180, 255]);
        }
    }
    let png = encode_rgba8_png(8, 8, &img).unwrap();
    let (pw, ph, prgba) = decode_png_to_rgba8(&png).unwrap();
    assert_eq!((pw, ph), (8, 8));
    assert_eq!(prgba, img);

    let wp = encode_rgba8_webp_lossless(8, 8, &img).unwrap();
    assert_eq!(&wp[0..4], b"RIFF");
    assert_eq!(&wp[8..16], b"WEBPVP8L");
    if let Some(ffmpeg) = cuts::fmod_unpack::find_ffmpeg_exe() {
        let wp_dir = temp_dir("w14_vp8l");
        let wp_path = wp_dir.join("test.webp");
        fs::write(&wp_path, &wp).unwrap();
        let out = std::process::Command::new(ffmpeg)
            .args(["-v", "error", "-i"])
            .arg(&wp_path)
            .args(["-f", "null", "-"])
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&wp_dir);
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "VP8L ffmpeg check failed: rc={:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Trim + repack to 0.88 fill ratio.
    let (tw, th, _) = trim_and_repack_rgba8(8, 8, &img, 0.88);
    assert_eq!(tw, th);
    assert!(tw >= 4 && tw <= 6);

    // 3. Half-ribbon mirror detection & stitching.
    let mut rib = vec![0u8; 10 * 6 * 4];
    for y in 0..6usize {
        // Right edge solid (seam), left edge tapered (only center 1 pixel opaque).
        for x in 1..10usize {
            let o = (y * 10 + x) * 4;
            rib[o..o + 4].copy_from_slice(&[255, 80, 120, 255]);
        }
    }
    rib[(2 * 10) * 4 + 3] = 255;
    let (mw, mh, _) = maybe_mirror_half_ribbon("header_revamp_ribbon", false, 10, 6, &rib).unwrap();
    assert_eq!((mw, mh), (20, 6));

    // 4. One-shot mobile-game-kit layout on empty synthetic directory.
    let dir = temp_dir("w14_kit");
    let in_dir = dir.join("in");
    let out_dir = dir.join("kit");
    fs::create_dir_all(&in_dir).unwrap();
    let rep = build_mobile_game_kit(
        &in_dir,
        &out_dir,
        &MobileGameKitOptions {
            limit: 10,
            image_flags: ImageExportFlags::default(),
            audio_format: cuts::fmod_unpack::AudioOutputFormat::Native,
        },
    )
    .unwrap();
    assert_eq!(rep.status, "complete");
    for sub in ["ui", "gameplay", "fx", "audio", "models", "levels"] {
        assert!(out_dir.join(sub).is_dir(), "missing kit dir {sub}");
    }
    assert!(out_dir.join("kit-manifest.json").is_file());
    let _ = fs::remove_dir_all(&dir);
}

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

#[test]
fn test_blk_v3_all_extensions_and_plxe_inventory() {
    fn wrap_blk_v3(payload: &[u8]) -> Vec<u8> {
        let frame = zstd_raw_frame(payload);
        let hlen = 40u32;
        let eo0 = hlen + frame.len() as u32;
        let mut blk = Vec::new();
        blk.extend_from_slice(b"BLK\x1a");
        blk.extend_from_slice(&3u32.to_le_bytes());
        blk.extend_from_slice(&0u32.to_le_bytes());
        blk.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        blk.extend_from_slice(&[0u8; 16]);
        blk.extend_from_slice(&hlen.to_le_bytes());
        blk.extend_from_slice(&eo0.to_le_bytes());
        blk.extend_from_slice(&frame);
        blk
    }

    let dir = temp_dir("blk_all_ext");
    let in_dir = dir.join("in");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_dir).unwrap();

    let mut wav = b"RIFF".to_vec();
    wav.extend_from_slice(&36u32.to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&[0u8; 28]);

    let assets: &[(&str, &[u8])] = &[
        ("shader.fsh", b"void main() { gl_FragColor = vec4(1.0); }"),
        ("shader.vsh", b"void main() { gl_Position = vec4(0.0); }"),
        ("lib.glsl", b"float fn(float x) { return x; }"),
        ("scene.vso", b"{\"vso\":true}"),
        ("rig.skel", b"SKELDATA"),
        ("font.ttf", b"\x00\x01\x00\x00FONT"),
        ("meta.json", b"{\"ok\":1}"),
        ("click.au", &wav),
    ];
    for (name, body) in assets {
        fs::write(in_dir.join(name), wrap_blk_v3(body)).unwrap();
    }
    fs::write(in_dir.join("enc.xml"), b"PLXE\x01\x00\x00\x00a").unwrap();
    fs::write(in_dir.join("enc.lua"), b"PLXE\x01\x00\x00\x00b").unwrap();
    fs::write(in_dir.join("enc.json"), b"PLXE\x01\x00\x00\x00c").unwrap();
    // Unrelated plain file must not be counted.
    fs::write(in_dir.join("plain.txt"), b"hello").unwrap();

    let rep = unpack_blk_path(&in_dir, Some(&out_dir), 50).unwrap();
    assert_eq!(rep.status, "complete");
    assert_eq!(rep.blk_total, 8);
    assert_eq!(rep.blk_decoded, 8);
    assert_eq!(rep.blk_other_total, 8);
    assert_eq!(rep.blk_other_decoded, 8);
    assert_eq!(rep.blk_other_exported, 8);
    assert_eq!(rep.plxe_encrypted_total, 3);
    assert_eq!(rep.plxe_encrypted_xml, 1);
    assert_eq!(rep.plxe_by_ext.get("lua"), Some(&1));
    assert_eq!(rep.plxe_by_ext.get("json"), Some(&1));
    for ext in ["fsh", "vsh", "glsl", "vso", "skel", "ttf", "json", "au"] {
        assert_eq!(
            rep.blk_decoded_by_ext.get(ext),
            Some(&1),
            "missing decoded ext {ext}"
        );
    }
    assert!(out_dir.join("blk_files").join("shader.fsh").is_file());
    assert!(out_dir.join("blk_files").join("click.wav").is_file());
    assert_eq!(
        fs::read(out_dir.join("blk_files").join("meta.json")).unwrap(),
        b"{\"ok\":1}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_arm32_thumb2_pic_quick_refs_and_sweep_strings_xrefs() {
    use cuts::discovery::DiscoveryLimits;
    use cuts::function_index;
    use cuts::image::Image;
    use cuts::quick_refs::{self, BuildOutcome, ReferenceSource};
    use cuts::references;
    use cuts::store::{open_snapshot, snapshot_input};
    use cuts::strings::{self, ReferenceIndexState, StringBuild, StringQuery};
    use cuts::sweep;

    // Minimal ELF32 EM_ARM (40), ET_DYN (3), single RWX PT_LOAD mapped at VA 0x0.
    // Code at 0x1000 (Thumb, e_entry = 0x1001):
    //   0x1000: LDR r1, [pc, #0x08]   (0x4902 -> lit_va = ((0x1004)&!3)+8 = 0x100c)
    //   0x1002: NOP                   (0xbf00)
    //   0x1004: ADD r1, pc            (0x4479 -> pc+4 = 0x1008; target = 0x1008 + off = 0x2001)
    //   0x1006: BX lr                 (0x4770)
    //   0x100c: off = 0x2001 - 0x1008 = 0x00000ff9
    // String at 0x2001 (odd VA to also guard unaligned Thumb ADD PC bias!):
    //   "config_manifest.xml\0"
    let str_va = 0x2001u32;
    let code_va = 0x1000u32;
    let add_pc_va = 0x1004u32;
    let lit_off = str_va.wrapping_sub(add_pc_va.wrapping_add(4));
    let mut elf = vec![0u8; 0x2100];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 1; // ELFCLASS32
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    elf[24..28].copy_from_slice(&(code_va | 1).to_le_bytes()); // e_entry (Thumb bit)
    elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
    elf[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    elf[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD: offset 0, vaddr 0, paddr 0, filesz 0x2100, memsz 0x2100, flags PF_R|PF_W|PF_X=7
    let ph = 52usize;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[ph + 4..ph + 8].copy_from_slice(&0u32.to_le_bytes());
    elf[ph + 8..ph + 12].copy_from_slice(&0u32.to_le_bytes());
    elf[ph + 12..ph + 16].copy_from_slice(&0u32.to_le_bytes());
    let elf_len = elf.len() as u32;
    elf[ph + 16..ph + 20].copy_from_slice(&elf_len.to_le_bytes());
    elf[ph + 20..ph + 24].copy_from_slice(&elf_len.to_le_bytes());
    elf[ph + 24..ph + 28].copy_from_slice(&7u32.to_le_bytes());
    elf[ph + 28..ph + 32].copy_from_slice(&0x1000u32.to_le_bytes());

    let c = code_va as usize;
    elf[c..c + 2].copy_from_slice(&0x4902u16.to_le_bytes()); // LDR r1, [pc, #8]
    elf[c + 2..c + 4].copy_from_slice(&0xbf00u16.to_le_bytes()); // NOP
    elf[c + 4..c + 6].copy_from_slice(&0x4479u16.to_le_bytes()); // ADD r1, pc
    elf[c + 6..c + 8].copy_from_slice(&0x4770u16.to_le_bytes()); // BX lr
    elf[c + 12..c + 16].copy_from_slice(&lit_off.to_le_bytes());
    let s = str_va as usize;
    elf[s..s + 20].copy_from_slice(b"config_manifest.xml\0");

    let dir = temp_dir("arm32_pic_xrefs");
    let src = dir.join("pic_thumb.so");
    let store = dir.join("store");
    fs::create_dir_all(&store).unwrap();
    fs::write(&src, &elf).unwrap();

    let binary_id = snapshot_input(&src, &store, 1024 * 1024).unwrap().binary_id;
    let snapshot = open_snapshot(&store, &binary_id).unwrap();
    let image = Image::open(&snapshot).unwrap();

    // 1. Quick-ref one-call index.
    let fidx = function_index::build(&store, &binary_id, &snapshot, &image).unwrap();
    let BuildOutcome::Ready(qrefs) =
        quick_refs::build(&store, &binary_id, &snapshot, &image, &fidx, None, &|_| {}).unwrap()
    else {
        panic!("expected Ready quick_refs");
    };
    let qhits = qrefs.references_to(u64::from(str_va), u64::from(str_va) + 1, 0, 16);
    assert!(
        qhits
            .1
            .iter()
            .any(|r| r.source == u64::from(add_pc_va) && r.target == u64::from(str_va)),
        "expected quick_refs hit from 0x{add_pc_va:x} -> 0x{str_va:x}, got {:?}",
        qhits.1
    );

    // 2. Sweep-based references + strings-xrefs + page_from.
    let StringBuild::Built(str_idx) = strings::build(&store, &binary_id).unwrap() else {
        panic!("expected Built string index");
    };
    let prepared = sweep::prepare_sweep(&store, &binary_id, DiscoveryLimits::default()).unwrap();
    while sweep::run_sweep_slice(&store, &binary_id, &prepared.sweep_id, 8)
        .unwrap()
        .pending
        > 0
    {}
    let ref_idx =
        references::build_with_options(&store, &binary_id, &prepared.sweep_id, true).unwrap();
    assert!(
        ref_idx.metadata.coverage.data_references > 0,
        "expected ARM32 data_references > 0"
    );
    let rpage = references::page(
        &store,
        &binary_id,
        &ref_idx.index_id,
        u64::from(str_va),
        0,
        8,
    )
    .unwrap();
    assert!(
        rpage
            .references
            .iter()
            .any(|r| r.source == u64::from(add_pc_va)),
        "expected sweep reference from 0x{add_pc_va:x} -> 0x{str_va:x}, got {:?}",
        serde_json::to_string(&rpage).unwrap()
    );
    let srefs = strings::references_to_strings(
        &store,
        &binary_id,
        &str_idx.index_id,
        Some(&ref_idx.index_id),
        &StringQuery {
            contains: Some("config_manifest.xml".to_owned()),
            ..StringQuery::default()
        },
        0,
        4,
        8,
    )
    .unwrap();
    assert_eq!(srefs.reference_index.state, ReferenceIndexState::Ready);
    assert!(
        !srefs.strings[0].references.is_empty(),
        "expected strings-xrefs hit for config_manifest.xml"
    );
    let g_id = &rpage.references[0].graph_artifact_id;
    let faddr = rpage.references[0].function_address;
    let dpage = references::page_from(&store, &binary_id, g_id, faddr, 0, 8).unwrap();
    assert!(
        dpage
            .blocks
            .iter()
            .flat_map(|b| &b.references)
            .any(|r| r.target == u64::from(str_va)),
        "expected references::page_from hit to 0x{str_va:x}"
    );

    // Clear read-only snapshot bits on Windows before cleanup.
    fn writable(p: &std::path::Path) {
        if let Ok(rd) = fs::read_dir(p) {
            for ent in rd.flatten() {
                let path = ent.path();
                if path.is_dir() {
                    writable(&path);
                } else if let Ok(md) = path.metadata() {
                    let mut perm = md.permissions();
                    #[allow(clippy::permissions_set_readonly_false)]
                    perm.set_readonly(false);
                    let _ = fs::set_permissions(&path, perm);
                }
            }
        }
    }
    writable(&dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_arm32_reg_tracker_modes_and_got_deref() {
    use cuts::arm32_data_references::{ArmDataKind, ArmImageView, ArmRegTracker};
    use std::collections::HashMap;
    let thumb = serde_json::from_str("\"thumb\"").unwrap();
    let arm = serde_json::from_str("\"arm\"").unwrap();

    // 1. Thumb-16 PIC LDR + ADD PC at aligned (0 mod 4) and unaligned (2 mod 4) callsites.
    let pic_view = ArmImageView::from_ranges(vec![(0x0, 0x0200_0000)], vec![]);
    let mut mem = HashMap::new();
    mem.insert(0x192eaa4u32, 0xff5a_631du32);
    let mut t = ArmRegTracker::new();
    let mut hits = Vec::new();
    for (pc, bytes) in [
        (0x192e716u64, 0x49e3u16.to_le_bytes().to_vec()),
        (0x192e718u64, [0x0du8, 0xf1, 0x68, 0x08].to_vec()),
        (0x192e71cu64, 0x4479u16.to_le_bytes().to_vec()),
    ] {
        for h in t
            .step(thumb, pc, &bytes, &pic_view, &mut |va| {
                mem.get(&(va as u32)).copied()
            })
            .iter()
        {
            hits.push((pc, h.kind, h.target));
        }
    }
    assert!(hits.contains(&(0x192e716, ArmDataKind::Read, 0x192eaa4)));
    assert!(hits.contains(&(0x192e71c, ArmDataKind::Address, 0x00ed_4a3d)));
    assert!(!hits.iter().any(|h| h.2 == 0xff5a_631d));

    // Unaligned 2 mod 4 ADD r0, pc -> must use pc+4 (0x192913e), not aligned 0x192913c.
    let odd_target = 0x00ed_4a2eu32;
    mem.insert(0x192_940c, odd_target.wrapping_sub(0x192_913e));
    let mut t2 = ArmRegTracker::new();
    let mut hits2 = Vec::new();
    for (pc, bytes) in [
        (0x192_9138u64, 0x48b4u16.to_le_bytes().to_vec()),
        (0x192_913au64, 0x4478u16.to_le_bytes().to_vec()),
    ] {
        for h in t2
            .step(thumb, pc, &bytes, &pic_view, &mut |va| {
                mem.get(&(va as u32)).copied()
            })
            .iter()
        {
            hits2.push((pc, h.kind, h.target));
        }
    }
    assert!(hits2.contains(&(0x192_913a, ArmDataKind::Address, u64::from(odd_target))));

    // 2. Thumb-2 LDR.W + ADD PC (GOT) + MOVW/MOVT + LDR.W [got, reg] + ADR.W.
    let got_view =
        ArmImageView::from_ranges(vec![(0x0, 0x0020_0000)], vec![(0x0010_0000, 0x0010_1000)]);
    let mut gmem = HashMap::new();
    gmem.insert(0x2000u32, 0x0010_0000u32.wrapping_sub(0x1008));
    gmem.insert(0x0010_0010u32, 0x0002_1234u32);
    let mut t3 = ArmRegTracker::new();
    let mut hits3 = Vec::new();
    for (pc, bytes) in [
        (0x1000u64, [0xdfu8, 0xf8, 0xfc, 0x4f].to_vec()),
        (0x1004u64, 0x447cu16.to_le_bytes().to_vec()),
        (0x1006u64, [0x40u8, 0xf2, 0x10, 0x02].to_vec()),
        (0x100au64, [0xc0u8, 0xf2, 0x00, 0x02].to_vec()),
        (0x100eu64, [0x54u8, 0xf8, 0x02, 0x00].to_vec()),
        (0x1014u64, [0x0fu8, 0xf2, 0x00, 0x11].to_vec()),
    ] {
        for h in t3
            .step(thumb, pc, &bytes, &got_view, &mut |va| {
                gmem.get(&(va as u32)).copied()
            })
            .iter()
        {
            hits3.push((pc, h.kind, h.target));
        }
    }
    assert!(hits3.contains(&(0x100e, ArmDataKind::Address, 0x0002_1234)));
    assert!(hits3.contains(&(0x1014, ArmDataKind::Address, 0x1118)));

    // 3. A32 fixed-base literal pointer + ADR + MOVW/MOVT + PIC ADD PC.
    let fixed_view = ArmImageView::from_ranges(vec![(0x1_0000, 0x2_0000)], vec![]);
    let mut fmem = HashMap::new();
    fmem.insert(0x1_0108u32, 0x1_8040u32);
    let mut t4 = ArmRegTracker::new();
    let mut hits4 = Vec::new();
    for (pc, w) in [
        (0x1_0000u64, 0xe59f_0100u32),
        (0x1_0004u64, 0xe28f_1040u32),
        (0x1_0008u64, 0xe308_2100u32),
        (0x1_000cu64, 0xe340_2001u32),
    ] {
        for h in t4
            .step(arm, pc, &w.to_le_bytes(), &fixed_view, &mut |va| {
                fmem.get(&(va as u32)).copied()
            })
            .iter()
        {
            hits4.push((pc, h.kind, h.target));
        }
    }
    assert!(hits4.contains(&(0x1_0000, ArmDataKind::Address, 0x1_8040)));
    assert!(hits4.contains(&(0x1_0004, ArmDataKind::Address, 0x1_004c)));
    assert!(hits4.contains(&(0x1_000c, ArmDataKind::Address, 0x1_8100)));
}

#[test]
fn test_gdx_atlas_rotate_split_and_mobile_game_kit_standalone() {
    use cuts::mobile_game_assets::{ImageExportFlags, decode_png_to_rgba8};
    use cuts::mobile_game_kit::{MobileGameKitOptions, build_mobile_game_kit};
    use cuts::unity_media::encode_rgba8_png;

    let dir = temp_dir("gdx_kit");
    let in_dir = dir.join("in");
    let out_dir = dir.join("kit");
    fs::create_dir_all(&in_dir).unwrap();

    // 8x8 atlas sheet:
    // - "btn_ok" at (0,0) size 4x2 (rotate: false), red pixels, split 1,1,0,0
    // - "rot_icon" at (0,4) size 4x2 (rotate: true -> packed 2x4 on sheet!)
    //   Packed CCW: original top row (y=0, green at x=0..4) sits at sheet column x=0 (y=4..8).
    let mut sheet = vec![0u8; 8 * 8 * 4];
    for y in 0..2usize {
        for x in 0..4usize {
            let o = (y * 8 + x) * 4;
            sheet[o..o + 4].copy_from_slice(&[255, 0, 0, 255]);
        }
    }
    for py in 0..4usize {
        // sheet x=0 is green (rotated top row), sheet x=1 is blue (rotated bottom row)
        let o0 = ((4 + py) * 8) * 4;
        sheet[o0..o0 + 4].copy_from_slice(&[0, 255, 0, 255]);
        let o1 = ((4 + py) * 8 + 1) * 4;
        sheet[o1..o1 + 4].copy_from_slice(&[0, 0, 255, 255]);
    }
    fs::write(
        in_dir.join("ui.png"),
        encode_rgba8_png(8, 8, &sheet).unwrap(),
    )
    .unwrap();
    fs::write(
        in_dir.join("ui.atlas"),
        "\nui.png\nsize: 8,8\nformat: RGBA8888\nfilter: Linear,Linear\nrepeat: none\nbtn_ok\n  rotate: false\n  xy: 0, 0\n  size: 4, 2\n  split: 1, 1, 0, 0\n  orig: 4, 2\n  offset: 0, 0\n  index: -1\nrot_icon\n  rotate: true\n  xy: 0, 4\n  size: 4, 2\n  orig: 4, 2\n  offset: 0, 0\n  index: -1\n",
    )
    .unwrap();
    fs::write(
        in_dir.join("fx_click.mp3"),
        b"ID3\x03\x00\x00\x00\x00\x00\x00",
    )
    .unwrap();
    fs::write(
        in_dir.join("cardall.png"),
        encode_rgba8_png(4, 4, &vec![200u8; 4 * 4 * 4]).unwrap(),
    )
    .unwrap();

    let rep = build_mobile_game_kit(
        &in_dir,
        &out_dir,
        &MobileGameKitOptions {
            limit: 100,
            image_flags: ImageExportFlags::default(),
            audio_format: cuts::fmod_unpack::AudioOutputFormat::Native,
        },
    )
    .unwrap();
    assert_eq!(rep.gdx_sprites_sliced, 2);
    assert_eq!(rep.standalone_audio_copied, 1);
    assert_eq!(rep.nine_slice_hints, 1);
    assert!(out_dir.join("ui").join("btn_ok.png").is_file());
    assert!(out_dir.join("audio").join("fx_click.mp3").is_file());
    assert!(out_dir.join("gameplay").join("cardall.png").is_file());
    assert!(out_dir.join("ui").join("css_hints.json").is_file());
    // Verify rot_icon was unrotated back to 4x2 with green on top row and blue on bottom row.
    let rot_bytes = fs::read(out_dir.join("ui").join("rot_icon.png")).unwrap();
    let (rw, rh, rrgba) = decode_png_to_rgba8(&rot_bytes).unwrap();
    assert_eq!((rw, rh), (4, 2));
    assert_eq!(&rrgba[0..4], &[0, 255, 0, 255]);
    assert_eq!(&rrgba[4 * 4..4 * 4 + 4], &[0, 0, 255, 255]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wave15_cocos_uuid_pkm_pvr_ccz_and_bundle_slicing() {
    use cuts::mobile_game_assets::{
        ImageExportFlags, decode_cocos_uuid, decode_pkm_to_rgba8, decode_pvr_or_ccz_to_rgba8,
        unpack_cocos_path_with_flags,
    };
    use cuts::unity_media::encode_rgba8_png;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    // 1. Cocos Creator 22-char and 23-char UUID decompression.
    let u22 = decode_cocos_uuid("f0BIwQ8D5Ml7nTNQbh1YlS").unwrap();
    assert_eq!(u22, "f0048c10-f03e-4c97-b9d3-3506e1d58952");
    let u23 = decode_cocos_uuid("a1b2c3d4e5f6g7h8i9j0k1l").unwrap();
    assert_eq!(u23.len(), 36);
    assert_eq!(
        decode_cocos_uuid("f0BIwQ8D5Ml7nTNQbh1YlS@f9941").unwrap(),
        "f0048c10-f03e-4c97-b9d3-3506e1d58952@f9941"
    );

    // 2. PKM 10 (ETC1 4x4 block -> 4x4 RGBA8).
    let mut pkm = Vec::new();
    pkm.extend_from_slice(b"PKM 10");
    pkm.extend_from_slice(&0u16.to_be_bytes());
    pkm.extend_from_slice(&4u16.to_be_bytes());
    pkm.extend_from_slice(&4u16.to_be_bytes());
    pkm.extend_from_slice(&4u16.to_be_bytes());
    pkm.extend_from_slice(&4u16.to_be_bytes());
    pkm.extend_from_slice(&[0u8; 8]);
    let (kw, kh, krgba) = decode_pkm_to_rgba8(&pkm).unwrap();
    assert_eq!((kw, kh), (4, 4));
    assert_eq!(krgba.len(), 4 * 4 * 4);

    // 3. PVRv3 RGBA8888 wrapped in CCZ! zlib (compression type 0).
    let mut pvr = vec![0u8; 52 + 2 * 2 * 4];
    pvr[0..4].copy_from_slice(b"PVR\x03");
    let rgba_fmt = u64::from_le_bytes([b'r', b'g', b'b', b'a', 8, 8, 8, 8]);
    pvr[8..16].copy_from_slice(&rgba_fmt.to_le_bytes());
    pvr[24..28].copy_from_slice(&2u32.to_le_bytes());
    pvr[28..32].copy_from_slice(&2u32.to_le_bytes());
    pvr[52..].copy_from_slice(&[
        255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
    ]);
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&pvr).unwrap();
    let zbody = zenc.finish().unwrap();
    let mut ccz = Vec::new();
    ccz.extend_from_slice(b"CCZ!");
    ccz.extend_from_slice(&0u16.to_be_bytes());
    ccz.extend_from_slice(&2u16.to_be_bytes());
    ccz.extend_from_slice(&0u32.to_be_bytes());
    ccz.extend_from_slice(&(pvr.len() as u32).to_be_bytes());
    ccz.extend_from_slice(&zbody);
    let (pw, ph, prgba) = decode_pvr_or_ccz_to_rgba8(&ccz).unwrap();
    assert_eq!((pw, ph), (2, 2));
    assert_eq!(&prgba[0..4], &[255, 0, 0, 255]);
    // Encrypted CCZp must fail cleanly.
    assert!(
        decode_pvr_or_ccz_to_rgba8(b"CCZp\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
            .is_err()
    );

    // 4. Synthetic Cocos bundle (`config.json` + `import/` SpriteFrame + `.png` atlas + `.pkm`).
    let dir = temp_dir("w15_cocos");
    let in_dir = dir.join("bundle");
    let out_dir = dir.join("out");
    fs::create_dir_all(in_dir.join("import")).unwrap();
    fs::create_dir_all(in_dir.join("native")).unwrap();
    fs::write(
        in_dir.join("config.json"),
        serde_json::json!({
            "uuids": ["f0BIwQ8D5Ml7nTNQbh1YlS"],
            "paths": { "0": ["ui/btn_play", 1] }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        in_dir
            .join("native")
            .join("f0048c10-f03e-4c97-b9d3-3506e1d58952.png"),
        encode_rgba8_png(8, 8, &vec![200u8, 80, 40, 255].repeat(64)).unwrap(),
    )
    .unwrap();
    fs::write(in_dir.join("native").join("icon.pkm"), &pkm).unwrap();
    fs::write(in_dir.join("native").join("card.pvr.ccz"), &ccz).unwrap();
    fs::write(
        in_dir.join("import").join("frame.json"),
        serde_json::json!({
            "name": "btn_play",
            "texture": "f0BIwQ8D5Ml7nTNQbh1YlS",
            "rect": { "x": 1, "y": 1, "width": 4, "height": 4 },
            "rotated": false,
            "capInsets": [1, 1, 1, 1]
        })
        .to_string(),
    )
    .unwrap();
    let rep =
        unpack_cocos_path_with_flags(&in_dir, Some(&out_dir), 50, &ImageExportFlags::default())
            .unwrap();
    assert_eq!(rep.configs_parsed, 1);
    assert_eq!(rep.uuids_mapped, 1);
    assert_eq!(rep.pkm_decoded, 1);
    assert_eq!(rep.pvr_ccz_decoded, 1);
    assert_eq!(rep.sprites_sliced, 1);
    assert_eq!(rep.nine_slice_hints, 1);
    assert!(out_dir.join("cocos_sprites").join("btn_play.png").is_file());
    assert!(out_dir.join("uuid-map.json").is_file());
    assert!(out_dir.join("css_hints.json").is_file());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wave15_spine38_skel_to_json_roundtrip() {
    use cuts::spine_skel::decode_spine_skel_to_json;

    fn push_varint(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_varint(out, s.len() as u32 + 1);
        out.extend_from_slice(s.as_bytes());
    }
    fn push_f32(out: &mut Vec<u8>, f: f32) {
        out.extend_from_slice(&f.to_be_bytes());
    }

    let mut b = Vec::new();
    // Header: hash, version "3.8.99", x, y, w, h, nonessential=false
    push_str(&mut b, "abc123hash");
    push_str(&mut b, "3.8.99");
    for v in [0.0f32, 0.0, 128.0, 256.0] {
        push_f32(&mut b, v);
    }
    b.push(0); // nonessential = false
    // String table: 1 string ("hero_body")
    push_varint(&mut b, 1);
    push_str(&mut b, "hero_body");
    // Bones: 1 root bone
    push_varint(&mut b, 1);
    push_str(&mut b, "root");
    for v in [0.0f32, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 10.0] {
        push_f32(&mut b, v);
    }
    push_varint(&mut b, 0); // transform mode normal
    b.push(0); // skinRequired false
    // Slots: 1 slot
    push_varint(&mut b, 1);
    push_str(&mut b, "body_slot");
    push_varint(&mut b, 0); // bone 0
    b.extend_from_slice(&0xffff_ffffu32.to_be_bytes()); // color
    b.extend_from_slice(&0xffff_ffffu32.to_be_bytes()); // dark = unset
    push_varint(&mut b, 1); // string ref #1 ("hero_body")
    push_varint(&mut b, 0); // blend normal
    // IK, Transform, Path = 0 each
    push_varint(&mut b, 0);
    push_varint(&mut b, 0);
    push_varint(&mut b, 0);
    // Default skin: 1 slot -> 1 region attachment
    push_varint(&mut b, 1);
    push_varint(&mut b, 0); // slot 0
    push_varint(&mut b, 1); // 1 attachment
    push_varint(&mut b, 1); // key "hero_body"
    push_varint(&mut b, 1); // inner name "hero_body"
    b.push(0); // region type
    push_varint(&mut b, 0); // path null
    for v in [0.0f32, 0.0, 0.0, 1.0, 1.0, 64.0, 96.0] {
        push_f32(&mut b, v);
    }
    b.extend_from_slice(&0xffff_ffffu32.to_be_bytes());
    // Extra skins = 0, Events = 0
    push_varint(&mut b, 0);
    push_varint(&mut b, 0);
    // Animations: 1 ("idle"), 0 slots, 1 bone (rotate 2 frames)
    push_varint(&mut b, 1);
    push_str(&mut b, "idle");
    push_varint(&mut b, 0); // slots
    push_varint(&mut b, 1); // bones
    push_varint(&mut b, 0); // bone 0
    push_varint(&mut b, 1); // 1 timeline
    b.push(0); // rotate
    push_varint(&mut b, 2); // 2 frames
    push_f32(&mut b, 0.0);
    push_f32(&mut b, 0.0);
    b.push(0); // linear curve
    push_f32(&mut b, 0.5);
    push_f32(&mut b, 15.0);
    // IK, transform, path, deform, drawOrder, events = 0
    for _ in 0..6 {
        push_varint(&mut b, 0);
    }

    let j = decode_spine_skel_to_json(&b).unwrap();
    assert_eq!(j["skeleton"]["spine"], "3.8.99");
    assert_eq!(j["bones"][0]["name"], "root");
    assert_eq!(j["slots"][0]["name"], "body_slot");
    assert_eq!(
        j["skins"][0]["attachments"]["body_slot"]["hero_body"]["type"],
        "region"
    );
    assert_eq!(
        j["animations"]["idle"]["bones"]["root"]["rotate"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Non-Spine proprietary blob must be rejected cleanly.
    assert!(decode_spine_skel_to_json(b"H\x9b2B\xc8\x00\x00\x00\x28\x05body\x00").is_err());
}

#[test]
fn test_wave15_kit_collision_disambiguation_and_card_grid_splitter() {
    use cuts::mobile_game_assets::ImageExportFlags;
    use cuts::mobile_game_kit::{MobileGameKitOptions, build_mobile_game_kit};
    use cuts::unity_media::encode_rgba8_png;

    let dir = temp_dir("w15_kit");
    let in_dir = dir.join("in");
    let out_dir = dir.join("kit");
    fs::create_dir_all(in_dir.join("sound/a")).unwrap();
    fs::create_dir_all(in_dir.join("sound/b")).unwrap();
    fs::write(
        in_dir.join("sound/a/endgame1.mp3"),
        b"ID3\x03\x00\x00\x00\x00\x00\x01",
    )
    .unwrap();
    fs::write(
        in_dir.join("sound/b/endgame1.mp3"),
        b"ID3\x03\x00\x00\x00\x00\x00\x02",
    )
    .unwrap();

    // 13x5 card grid sheet (260x100 => 20x20 per cell), fill 54 cells opaque and leave 11 transparent.
    let (w, h) = (260usize, 100usize);
    let mut sheet = vec![0u8; w * h * 4];
    for idx in 0..54usize {
        let r = idx / 13;
        let c = idx % 13;
        for py in 0..20usize {
            for px in 0..20usize {
                let o = ((r * 20 + py) * w + c * 20 + px) * 4;
                sheet[o..o + 4].copy_from_slice(&[220, 40, 40, 255]);
            }
        }
    }
    fs::write(
        in_dir.join("cardall.png"),
        encode_rgba8_png(w as u32, h as u32, &sheet).unwrap(),
    )
    .unwrap();

    let rep = build_mobile_game_kit(
        &in_dir,
        &out_dir,
        &MobileGameKitOptions {
            limit: 100,
            image_flags: ImageExportFlags::default(),
            audio_format: cuts::fmod_unpack::AudioOutputFormat::Native,
        },
    )
    .unwrap();
    assert_eq!(
        rep.standalone_audio_copied, 2,
        "colliding basenames must both be exported"
    );
    assert_eq!(
        rep.card_grid_sprites_sliced, 54,
        "54 non-empty card cells must be sliced"
    );
    assert!(out_dir.join("audio").join("endgame1.mp3").is_file());
    assert!(
        out_dir.join("audio").join("a_endgame1.mp3").is_file()
            || out_dir.join("audio").join("b_endgame1.mp3").is_file(),
        "expected disambiguated sibling audio file"
    );
    assert!(
        out_dir
            .join("gameplay")
            .join("cardall_card_00.png")
            .is_file()
    );
    assert!(
        out_dir
            .join("gameplay")
            .join("cardall_card_53.png")
            .is_file()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wave15_inno_zlb_solid_lzma_strip_check() {
    let mut raw = b"zlb\x1a".to_vec();
    let payload = b"hello world inno chunk test";
    let crc = {
        let mut h = 0xffff_ffffu32;
        for &b in payload {
            h ^= u32::from(b);
            for _ in 0..8 {
                h = if (h & 1) != 0 {
                    (h >> 1) ^ 0xedb8_8320
                } else {
                    h >> 1
                };
            }
        }
        !h
    };
    raw.extend_from_slice(&crc.to_le_bytes());
    raw.extend_from_slice(payload);
    assert_eq!(
        cuts::desktop_installer::strip_inno_crc_chunks(&raw).as_deref(),
        Some(payload.as_slice())
    );
}

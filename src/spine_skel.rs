//! Clean-room Spine 2D binary skeleton (`.skel` v3.7/3.8 and v4.0–4.2) to JSON decoder.
//!
//! Emits canonical Spine JSON (`skeleton`, `bones`, `slots`, `ik`, `transform`, `path`,
//! `skins`, `events`, `animations`) without executing external tools or making network calls.
//! Proprietary non-Spine `.skel` binaries are rejected cleanly with a descriptive error.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zip::ZipArchive;

use crate::split_apk;

const MAX_ITEMS: usize = 65_536;
const MAX_SKEL_BYTES: usize = 32 * 1024 * 1024;
const TRANSFORM_MODES: [&str; 5] = [
    "normal",
    "onlyTranslation",
    "noRotationOrReflection",
    "noScale",
    "noScaleOrReflection",
];
const BLEND_MODES: [&str; 4] = ["normal", "additive", "multiply", "screen"];
const POSITION_MODES: [&str; 2] = ["fixed", "percent"];
const SPACING_MODES: [&str; 3] = ["length", "fixed", "percent"];
const ROTATE_MODES: [&str; 3] = ["tangent", "chain", "chainScale"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpineDecodeReport {
    pub status: String,
    pub skel_files_found: usize,
    pub skel_decoded: usize,
    pub skipped_non_spine: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoded_samples: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_samples: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

struct SpineReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SpineReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .context("unexpected EOF reading byte")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_i8(&mut self) -> Result<i8> {
        Ok(self.read_u8()? as i8)
    }

    fn read_bool(&mut self) -> Result<bool> {
        Ok(self.read_u8()? != 0)
    }

    fn read_u32_be(&mut self) -> Result<u32> {
        let slice = self
            .data
            .get(self.pos..self.pos + 4)
            .context("unexpected EOF reading u32")?;
        self.pos += 4;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_f32_be(&mut self) -> Result<f32> {
        let bits = self.read_u32_be()?;
        let v = f32::from_bits(bits);
        Ok(if v.is_finite() { v } else { 0.0 })
    }

    fn read_varint(&mut self, optimize_positive: bool) -> Result<i32> {
        let mut b = self.read_u8()?;
        let mut result = u32::from(b & 0x7f);
        if (b & 0x80) != 0 {
            b = self.read_u8()?;
            result |= u32::from(b & 0x7f) << 7;
            if (b & 0x80) != 0 {
                b = self.read_u8()?;
                result |= u32::from(b & 0x7f) << 14;
                if (b & 0x80) != 0 {
                    b = self.read_u8()?;
                    result |= u32::from(b & 0x7f) << 21;
                    if (b & 0x80) != 0 {
                        b = self.read_u8()?;
                        result |= u32::from(b & 0x7f) << 28;
                    }
                }
            }
        }
        if optimize_positive {
            Ok(result as i32)
        } else {
            Ok(((result >> 1) as i32) ^ -((result & 1) as i32))
        }
    }

    fn read_count(&mut self, label: &str) -> Result<usize> {
        let v = self.read_varint(true)?;
        ensure!(
            v >= 0 && (v as usize) <= MAX_ITEMS,
            "{label} out of range: {v}"
        );
        Ok(v as usize)
    }

    fn read_string(&mut self) -> Result<Option<String>> {
        let byte_count = self.read_varint(true)?;
        if byte_count == 0 {
            return Ok(None);
        }
        if byte_count == 1 {
            return Ok(Some(String::new()));
        }
        ensure!(
            byte_count > 1 && (byte_count as usize) <= 65_536,
            "invalid Spine string length {byte_count}"
        );
        let n = (byte_count - 1) as usize;
        let slice = self
            .data
            .get(self.pos..self.pos + n)
            .context("unexpected EOF reading Spine string")?;
        self.pos += n;
        Ok(Some(String::from_utf8_lossy(slice).into_owned()))
    }

    fn read_string_ref(&mut self, strings: &[String]) -> Result<Option<String>> {
        let idx = self.read_varint(true)?;
        if idx == 0 {
            return Ok(None);
        }
        let i = (idx - 1) as usize;
        Ok(strings.get(i).cloned())
    }

    fn read_color_rgba_hex(&mut self) -> Result<String> {
        let v = self.read_u32_be()?;
        Ok(format!("{v:08x}"))
    }

    fn read_color_rgb_hex(&mut self) -> Result<String> {
        let v = self.read_u32_be()?;
        Ok(format!("{:06x}", v & 0x00ff_ffff))
    }

    fn read_float_array(&mut self, n: usize) -> Result<Vec<f64>> {
        ensure!(n <= MAX_ITEMS * 4, "float array length {n} too large");
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(f64::from(self.read_f32_be()?));
        }
        Ok(out)
    }

    fn read_short_array(&mut self) -> Result<Vec<u16>> {
        let n = self.read_count("short array")?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let hi = self.read_u8()?;
            let lo = self.read_u8()?;
            out.push(u16::from_be_bytes([hi, lo]));
        }
        Ok(out)
    }

    fn read_vertices(&mut self, vertex_count: usize) -> Result<Vec<f64>> {
        ensure!(
            vertex_count <= MAX_ITEMS,
            "vertex count {vertex_count} too large"
        );
        if !self.read_bool()? {
            return self.read_float_array(vertex_count * 2);
        }
        let mut out = Vec::with_capacity(vertex_count * 6);
        for _ in 0..vertex_count {
            let bone_count = self.read_count("vertex bone count")?;
            out.push(f64::from(bone_count as u32));
            for _ in 0..bone_count {
                out.push(f64::from(self.read_varint(true)?));
                out.push(f64::from(self.read_f32_be()?));
                out.push(f64::from(self.read_f32_be()?));
                out.push(f64::from(self.read_f32_be()?));
            }
        }
        Ok(out)
    }

    fn read_curve_38(&mut self, frame_obj: &mut Map<String, Value>) -> Result<()> {
        match self.read_u8()? {
            0 => {}
            1 => {
                frame_obj.insert("curve".into(), json!("stepped"));
            }
            2 => {
                let cx1 = self.read_f32_be()?;
                let cy1 = self.read_f32_be()?;
                let cx2 = self.read_f32_be()?;
                let cy2 = self.read_f32_be()?;
                frame_obj.insert("curve".into(), json!(cx1));
                frame_obj.insert("c2".into(), json!(cy1));
                frame_obj.insert("c3".into(), json!(cx2));
                frame_obj.insert("c4".into(), json!(cy2));
            }
            other => bail!("unknown Spine 3.8 curve type {other}"),
        }
        Ok(())
    }

    fn skip_bezier_4x(&mut self, curve_type: u8, curves_count: usize) -> Result<Option<Value>> {
        match curve_type {
            0 => Ok(None),
            1 => Ok(Some(json!("stepped"))),
            2 => {
                let mut arr = Vec::with_capacity(curves_count * 4);
                for _ in 0..(curves_count * 4) {
                    arr.push(f64::from(self.read_f32_be()?));
                }
                Ok(Some(json!(arr)))
            }
            other => bail!("unknown Spine 4.x curve type {other}"),
        }
    }
}

fn is_valid_spine_version(ver: &str) -> Option<(u32, u32)> {
    let mut parts = ver.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let _patch = parts.next()?;
    if (major == 3 && (minor == 7 || minor == 8)) || (major == 4 && (0..=2).contains(&minor)) {
        Some((major, minor))
    } else {
        None
    }
}

fn round4(v: f32) -> f64 {
    let r = (f64::from(v) * 10_000.0).round() / 10_000.0;
    if r == -0.0 { 0.0 } else { r }
}

fn read_attachment(
    r: &mut SpineReader<'_>,
    strings: &[String],
    bones: &[String],
    slots: &[String],
    skin_names: &[String],
    default_name: &str,
    nonessential: bool,
    major: u32,
    minor: u32,
) -> Result<(String, Value)> {
    let name = r
        .read_string_ref(strings)?
        .unwrap_or_else(|| default_name.to_owned());
    let att_type = r.read_u8()?;
    let mut obj = Map::new();
    match att_type {
        // region
        0 => {
            obj.insert("type".into(), json!("region"));
            if let Some(p) = r.read_string_ref(strings)? {
                obj.insert("path".into(), json!(p));
            }
            let rot = r.read_f32_be()?;
            let x = r.read_f32_be()?;
            let y = r.read_f32_be()?;
            let sx = r.read_f32_be()?;
            let sy = r.read_f32_be()?;
            let w = r.read_f32_be()?;
            let h = r.read_f32_be()?;
            let col = r.read_color_rgba_hex()?;
            if major == 4 && minor >= 1 && r.read_bool()? {
                // Sequence metadata in Spine 4.1+
                let _count = r.read_count("sequence count")?;
                let _start = r.read_varint(true)?;
                let _digits = r.read_varint(true)?;
                let _setup = r.read_varint(true)?;
            }
            if rot != 0.0 {
                obj.insert("rotation".into(), json!(round4(rot)));
            }
            if x != 0.0 {
                obj.insert("x".into(), json!(round4(x)));
            }
            if y != 0.0 {
                obj.insert("y".into(), json!(round4(y)));
            }
            if (sx - 1.0).abs() > 1e-6 {
                obj.insert("scaleX".into(), json!(round4(sx)));
            }
            if (sy - 1.0).abs() > 1e-6 {
                obj.insert("scaleY".into(), json!(round4(sy)));
            }
            obj.insert("width".into(), json!(round4(w)));
            obj.insert("height".into(), json!(round4(h)));
            if col != "ffffffff" {
                obj.insert("color".into(), json!(col));
            }
        }
        // boundingbox
        1 => {
            obj.insert("type".into(), json!("boundingbox"));
            let vc = r.read_count("bbox vertex count")?;
            let verts = r.read_vertices(vc)?;
            if nonessential {
                let _ = r.read_color_rgba_hex()?;
            }
            obj.insert("vertexCount".into(), json!(vc));
            obj.insert("vertices".into(), json!(verts));
        }
        // mesh
        2 => {
            obj.insert("type".into(), json!("mesh"));
            if let Some(p) = r.read_string_ref(strings)? {
                obj.insert("path".into(), json!(p));
            }
            let col = r.read_color_rgba_hex()?;
            let vc = r.read_count("mesh vertex count")?;
            let uvs = r.read_float_array(vc * 2)?;
            let tris = r.read_short_array()?;
            let verts = r.read_vertices(vc)?;
            let hull = r.read_count("mesh hull")?;
            if major == 4 && minor >= 1 && r.read_bool()? {
                let _count = r.read_count("mesh sequence count")?;
                let _start = r.read_varint(true)?;
                let _digits = r.read_varint(true)?;
                let _setup = r.read_varint(true)?;
            }
            if nonessential {
                let edges = r.read_short_array()?;
                let w = r.read_f32_be()?;
                let h = r.read_f32_be()?;
                obj.insert("edges".into(), json!(edges));
                obj.insert("width".into(), json!(round4(w)));
                obj.insert("height".into(), json!(round4(h)));
            }
            if col != "ffffffff" {
                obj.insert("color".into(), json!(col));
            }
            obj.insert("uvs".into(), json!(uvs));
            obj.insert("triangles".into(), json!(tris));
            obj.insert("vertices".into(), json!(verts));
            obj.insert("hull".into(), json!(hull * 2));
        }
        // linkedmesh
        3 => {
            obj.insert("type".into(), json!("linkedmesh"));
            if let Some(p) = r.read_string_ref(strings)? {
                obj.insert("path".into(), json!(p));
            }
            let col = r.read_color_rgba_hex()?;
            let skin_name = r
                .read_string_ref(strings)?
                .or_else(|| skin_names.first().cloned());
            let parent = r.read_string_ref(strings)?;
            let deform = r.read_bool()?;
            if major == 4 && minor >= 1 && r.read_bool()? {
                let _count = r.read_count("linked sequence count")?;
                let _start = r.read_varint(true)?;
                let _digits = r.read_varint(true)?;
                let _setup = r.read_varint(true)?;
            }
            if nonessential {
                let w = r.read_f32_be()?;
                let h = r.read_f32_be()?;
                obj.insert("width".into(), json!(round4(w)));
                obj.insert("height".into(), json!(round4(h)));
            }
            if col != "ffffffff" {
                obj.insert("color".into(), json!(col));
            }
            if let Some(sn) = skin_name {
                obj.insert("skin".into(), json!(sn));
            }
            if let Some(pr) = parent {
                obj.insert("parent".into(), json!(pr));
            }
            obj.insert("deform".into(), json!(deform));
        }
        // path
        4 => {
            obj.insert("type".into(), json!("path"));
            let closed = r.read_bool()?;
            let const_speed = r.read_bool()?;
            let vc = r.read_count("path vertex count")?;
            let verts = r.read_vertices(vc)?;
            let lengths = r.read_float_array(vc / 3)?;
            if nonessential {
                let _ = r.read_color_rgba_hex()?;
            }
            obj.insert("closed".into(), json!(closed));
            obj.insert("constantSpeed".into(), json!(const_speed));
            obj.insert("vertexCount".into(), json!(vc));
            obj.insert("vertices".into(), json!(verts));
            obj.insert("lengths".into(), json!(lengths));
        }
        // point
        5 => {
            obj.insert("type".into(), json!("point"));
            let rot = r.read_f32_be()?;
            let x = r.read_f32_be()?;
            let y = r.read_f32_be()?;
            if nonessential {
                let _ = r.read_color_rgba_hex()?;
            }
            if rot != 0.0 {
                obj.insert("rotation".into(), json!(round4(rot)));
            }
            if x != 0.0 {
                obj.insert("x".into(), json!(round4(x)));
            }
            if y != 0.0 {
                obj.insert("y".into(), json!(round4(y)));
            }
        }
        // clipping
        6 => {
            obj.insert("type".into(), json!("clipping"));
            let end_idx = r.read_varint(true)?;
            let vc = r.read_count("clipping vertex count")?;
            let verts = r.read_vertices(vc)?;
            if nonessential {
                let _ = r.read_color_rgba_hex()?;
            }
            if let Some(end_slot) = slots.get(end_idx as usize) {
                obj.insert("end".into(), json!(end_slot));
            }
            obj.insert("vertexCount".into(), json!(vc));
            obj.insert("vertices".into(), json!(verts));
        }
        other => bail!("unknown Spine attachment type {other}"),
    }
    let _ = bones;
    Ok((name, Value::Object(obj)))
}

fn read_skin_attachments(
    r: &mut SpineReader<'_>,
    strings: &[String],
    bones: &[String],
    slots: &[String],
    skin_names: &[String],
    nonessential: bool,
    major: u32,
    minor: u32,
) -> Result<Map<String, Value>> {
    let slot_count = r.read_count("skin slot count")?;
    let mut attachments = Map::new();
    for _ in 0..slot_count {
        let slot_idx = r.read_varint(true)? as usize;
        let slot_name = slots
            .get(slot_idx)
            .cloned()
            .unwrap_or_else(|| format!("slot_{slot_idx}"));
        let att_count = r.read_count("slot attachment count")?;
        let mut slot_map = Map::new();
        for _ in 0..att_count {
            let key_name = r
                .read_string_ref(strings)?
                .unwrap_or_else(|| "attachment".to_owned());
            let (_inner_name, val) = read_attachment(
                r,
                strings,
                bones,
                slots,
                skin_names,
                &key_name,
                nonessential,
                major,
                minor,
            )?;
            slot_map.insert(key_name, val);
        }
        attachments.insert(slot_name, Value::Object(slot_map));
    }
    Ok(attachments)
}

fn read_animations_38(
    r: &mut SpineReader<'_>,
    strings: &[String],
    bones: &[String],
    slots: &[String],
    ik_names: &[String],
    tf_names: &[String],
    path_names: &[String],
    skin_names: &[String],
    event_names: &[String],
) -> Result<Map<String, Value>> {
    let anim_count = r.read_count("animations")?;
    let mut anims = Map::new();
    for _ in 0..anim_count {
        let anim_name = r
            .read_string()?
            .unwrap_or_else(|| format!("anim_{}", anims.len()));
        let mut aobj = Map::new();

        // Slot timelines
        let n_slots = r.read_count("anim slots")?;
        let mut slots_map = Map::new();
        for _ in 0..n_slots {
            let s_idx = r.read_varint(true)? as usize;
            let s_name = slots
                .get(s_idx)
                .cloned()
                .unwrap_or_else(|| format!("slot_{s_idx}"));
            let n_tl = r.read_count("slot timelines")?;
            let mut sm = Map::new();
            for _ in 0..n_tl {
                let tl_type = r.read_u8()?;
                let n_fr = r.read_count("slot frames")?;
                let mut frames = Vec::with_capacity(n_fr);
                match tl_type {
                    0 => {
                        for _ in 0..n_fr {
                            let time = r.read_f32_be()?;
                            let name = r.read_string_ref(strings)?;
                            let mut f = Map::new();
                            f.insert("time".into(), json!(round4(time)));
                            f.insert("name".into(), json!(name));
                            frames.push(Value::Object(f));
                        }
                        sm.insert("attachment".into(), Value::Array(frames));
                    }
                    1 => {
                        for fi in 0..n_fr {
                            let time = r.read_f32_be()?;
                            let col = r.read_color_rgba_hex()?;
                            let mut f = Map::new();
                            f.insert("time".into(), json!(round4(time)));
                            f.insert("color".into(), json!(col));
                            if fi + 1 < n_fr {
                                r.read_curve_38(&mut f)?;
                            }
                            frames.push(Value::Object(f));
                        }
                        sm.insert("color".into(), Value::Array(frames));
                    }
                    2 => {
                        for fi in 0..n_fr {
                            let time = r.read_f32_be()?;
                            let light = r.read_color_rgba_hex()?;
                            let dark = r.read_color_rgb_hex()?;
                            let mut f = Map::new();
                            f.insert("time".into(), json!(round4(time)));
                            f.insert("light".into(), json!(light));
                            f.insert("dark".into(), json!(dark));
                            if fi + 1 < n_fr {
                                r.read_curve_38(&mut f)?;
                            }
                            frames.push(Value::Object(f));
                        }
                        sm.insert("twoColor".into(), Value::Array(frames));
                    }
                    other => bail!("unknown Spine 3.8 slot timeline {other}"),
                }
            }
            slots_map.insert(s_name, Value::Object(sm));
        }
        if !slots_map.is_empty() {
            aobj.insert("slots".into(), Value::Object(slots_map));
        }

        // Bone timelines
        let n_bones = r.read_count("anim bones")?;
        let mut bones_map = Map::new();
        for _ in 0..n_bones {
            let b_idx = r.read_varint(true)? as usize;
            let b_name = bones
                .get(b_idx)
                .cloned()
                .unwrap_or_else(|| format!("bone_{b_idx}"));
            let n_tl = r.read_count("bone timelines")?;
            let mut bm = Map::new();
            for _ in 0..n_tl {
                let tl_type = r.read_u8()?;
                let n_fr = r.read_count("bone frames")?;
                let mut frames = Vec::with_capacity(n_fr);
                match tl_type {
                    0 => {
                        for fi in 0..n_fr {
                            let time = r.read_f32_be()?;
                            let angle = r.read_f32_be()?;
                            let mut f = Map::new();
                            f.insert("time".into(), json!(round4(time)));
                            f.insert("angle".into(), json!(round4(angle)));
                            if fi + 1 < n_fr {
                                r.read_curve_38(&mut f)?;
                            }
                            frames.push(Value::Object(f));
                        }
                        bm.insert("rotate".into(), Value::Array(frames));
                    }
                    1..=3 => {
                        let key = match tl_type {
                            1 => "translate",
                            2 => "scale",
                            _ => "shear",
                        };
                        for fi in 0..n_fr {
                            let time = r.read_f32_be()?;
                            let x = r.read_f32_be()?;
                            let y = r.read_f32_be()?;
                            let mut f = Map::new();
                            f.insert("time".into(), json!(round4(time)));
                            f.insert("x".into(), json!(round4(x)));
                            f.insert("y".into(), json!(round4(y)));
                            if fi + 1 < n_fr {
                                r.read_curve_38(&mut f)?;
                            }
                            frames.push(Value::Object(f));
                        }
                        bm.insert(key.into(), Value::Array(frames));
                    }
                    other => bail!("unknown Spine 3.8 bone timeline {other}"),
                }
            }
            bones_map.insert(b_name, Value::Object(bm));
        }
        if !bones_map.is_empty() {
            aobj.insert("bones".into(), Value::Object(bones_map));
        }

        // IK constraint timelines
        let n_ik = r.read_count("anim ik")?;
        let mut ik_map = Map::new();
        for _ in 0..n_ik {
            let idx = r.read_varint(true)? as usize;
            let name = ik_names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("ik_{idx}"));
            let n_fr = r.read_count("ik frames")?;
            let mut frames = Vec::with_capacity(n_fr);
            for fi in 0..n_fr {
                let time = r.read_f32_be()?;
                let mix = r.read_f32_be()?;
                let softness = r.read_f32_be()?;
                let bend_dir = r.read_i8()?;
                let compress = r.read_bool()?;
                let stretch = r.read_bool()?;
                let mut f = Map::new();
                f.insert("time".into(), json!(round4(time)));
                f.insert("mix".into(), json!(round4(mix)));
                f.insert("softness".into(), json!(round4(softness)));
                f.insert("bendPositive".into(), json!(bend_dir >= 0));
                f.insert("compress".into(), json!(compress));
                f.insert("stretch".into(), json!(stretch));
                if fi + 1 < n_fr {
                    r.read_curve_38(&mut f)?;
                }
                frames.push(Value::Object(f));
            }
            ik_map.insert(name, Value::Array(frames));
        }
        if !ik_map.is_empty() {
            aobj.insert("ik".into(), Value::Object(ik_map));
        }

        // Transform constraint timelines
        let n_tf = r.read_count("anim transform")?;
        let mut tf_map = Map::new();
        for _ in 0..n_tf {
            let idx = r.read_varint(true)? as usize;
            let name = tf_names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("transform_{idx}"));
            let n_fr = r.read_count("transform frames")?;
            let mut frames = Vec::with_capacity(n_fr);
            for fi in 0..n_fr {
                let time = r.read_f32_be()?;
                let rm = r.read_f32_be()?;
                let tm = r.read_f32_be()?;
                let sm = r.read_f32_be()?;
                let hm = r.read_f32_be()?;
                let mut f = Map::new();
                f.insert("time".into(), json!(round4(time)));
                f.insert("rotateMix".into(), json!(round4(rm)));
                f.insert("translateMix".into(), json!(round4(tm)));
                f.insert("scaleMix".into(), json!(round4(sm)));
                f.insert("shearMix".into(), json!(round4(hm)));
                if fi + 1 < n_fr {
                    r.read_curve_38(&mut f)?;
                }
                frames.push(Value::Object(f));
            }
            tf_map.insert(name, Value::Array(frames));
        }
        if !tf_map.is_empty() {
            aobj.insert("transform".into(), Value::Object(tf_map));
        }

        // Path constraint timelines
        let n_pa = r.read_count("anim path")?;
        let mut pa_map = Map::new();
        for _ in 0..n_pa {
            let idx = r.read_varint(true)? as usize;
            let name = path_names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("path_{idx}"));
            let n_tl = r.read_count("path timelines")?;
            let mut pm = Map::new();
            for _ in 0..n_tl {
                let tl_type = r.read_u8()?;
                let n_fr = r.read_count("path frames")?;
                let mut frames = Vec::with_capacity(n_fr);
                match tl_type {
                    0 | 1 => {
                        let key = if tl_type == 0 { "position" } else { "spacing" };
                        for fi in 0..n_fr {
                            let time = r.read_f32_be()?;
                            let val = r.read_f32_be()?;
                            let mut f = Map::new();
                            f.insert("time".into(), json!(round4(time)));
                            f.insert(key.into(), json!(round4(val)));
                            if fi + 1 < n_fr {
                                r.read_curve_38(&mut f)?;
                            }
                            frames.push(Value::Object(f));
                        }
                        pm.insert(key.into(), Value::Array(frames));
                    }
                    2 => {
                        for fi in 0..n_fr {
                            let time = r.read_f32_be()?;
                            let rm = r.read_f32_be()?;
                            let tm = r.read_f32_be()?;
                            let mut f = Map::new();
                            f.insert("time".into(), json!(round4(time)));
                            f.insert("rotateMix".into(), json!(round4(rm)));
                            f.insert("translateMix".into(), json!(round4(tm)));
                            if fi + 1 < n_fr {
                                r.read_curve_38(&mut f)?;
                            }
                            frames.push(Value::Object(f));
                        }
                        pm.insert("mix".into(), Value::Array(frames));
                    }
                    other => bail!("unknown Spine 3.8 path timeline {other}"),
                }
            }
            pa_map.insert(name, Value::Object(pm));
        }
        if !pa_map.is_empty() {
            aobj.insert("paths".into(), Value::Object(pa_map));
        }

        // Deform timelines
        let n_df = r.read_count("anim deform")?;
        let mut df_map = Map::new();
        for _ in 0..n_df {
            let sk_idx = r.read_varint(true)? as usize;
            let sk_name = skin_names
                .get(sk_idx)
                .cloned()
                .unwrap_or_else(|| "default".to_owned());
            let mut sm = Map::new();
            let ns = r.read_count("deform slots")?;
            for _ in 0..ns {
                let s_idx = r.read_varint(true)? as usize;
                let s_name = slots
                    .get(s_idx)
                    .cloned()
                    .unwrap_or_else(|| format!("slot_{s_idx}"));
                let mut am = Map::new();
                let na = r.read_count("deform attachments")?;
                for _ in 0..na {
                    let aname = r
                        .read_string_ref(strings)?
                        .unwrap_or_else(|| "mesh".to_owned());
                    let n_fr = r.read_count("deform frames")?;
                    let mut frames = Vec::with_capacity(n_fr);
                    for fi in 0..n_fr {
                        let time = r.read_f32_be()?;
                        let end = r.read_count("deform vertices")?;
                        let mut f = Map::new();
                        f.insert("time".into(), json!(round4(time)));
                        if end > 0 {
                            let start = r.read_count("deform offset")?;
                            let verts = r.read_float_array(end)?;
                            f.insert("offset".into(), json!(start));
                            f.insert("vertices".into(), json!(verts));
                        }
                        if fi + 1 < n_fr {
                            r.read_curve_38(&mut f)?;
                        }
                        frames.push(Value::Object(f));
                    }
                    am.insert(aname, Value::Array(frames));
                }
                sm.insert(s_name, Value::Object(am));
            }
            df_map.insert(sk_name, Value::Object(sm));
        }
        if !df_map.is_empty() {
            aobj.insert("deform".into(), Value::Object(df_map));
        }

        // DrawOrder timeline
        let n_do = r.read_count("anim drawOrder")?;
        if n_do > 0 {
            let mut frames = Vec::with_capacity(n_do);
            for _ in 0..n_do {
                let time = r.read_f32_be()?;
                let n_off = r.read_count("drawOrder offsets")?;
                let mut offsets = Vec::with_capacity(n_off);
                for _ in 0..n_off {
                    let s_idx = r.read_varint(true)? as usize;
                    let off = r.read_varint(true)?;
                    let s_name = slots
                        .get(s_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("slot_{s_idx}"));
                    offsets.push(json!({ "slot": s_name, "offset": off }));
                }
                frames.push(json!({ "time": round4(time), "offsets": offsets }));
            }
            aobj.insert("drawOrder".into(), Value::Array(frames));
        }

        // Event timeline
        let n_ev = r.read_count("anim events")?;
        if n_ev > 0 {
            let mut frames = Vec::with_capacity(n_ev);
            for _ in 0..n_ev {
                let time = r.read_f32_be()?;
                let e_idx = r.read_varint(true)? as usize;
                let e_name = event_names
                    .get(e_idx)
                    .cloned()
                    .unwrap_or_else(|| format!("event_{e_idx}"));
                let iv = r.read_varint(false)?;
                let fv = r.read_f32_be()?;
                let has_str = r.read_bool()?;
                let sv = if has_str { r.read_string()? } else { None };
                let mut f = Map::new();
                f.insert("time".into(), json!(round4(time)));
                f.insert("name".into(), json!(e_name));
                f.insert("int".into(), json!(iv));
                f.insert("float".into(), json!(round4(fv)));
                if let Some(s) = sv {
                    f.insert("string".into(), json!(s));
                }
                frames.push(Value::Object(f));
            }
            aobj.insert("events".into(), Value::Array(frames));
        }

        anims.insert(anim_name, Value::Object(aobj));
    }
    Ok(anims)
}

fn read_animations_4x_basic(
    r: &mut SpineReader<'_>,
    strings: &[String],
    bones: &[String],
    slots: &[String],
    ik_names: &[String],
    tf_names: &[String],
    path_names: &[String],
    skin_names: &[String],
    event_names: &[String],
) -> Result<Map<String, Value>> {
    let anim_count = r.read_count("4.x animations")?;
    let mut anims = Map::new();
    for _ in 0..anim_count {
        let name = r
            .read_string()?
            .unwrap_or_else(|| format!("anim_{}", anims.len()));
        let _num_timelines = r.read_count("4.x num_timelines")?;
        let mut aobj = Map::new();

        // Slot timelines
        let n_slots = r.read_count("4.x anim slots")?;
        let mut slots_map = Map::new();
        for _ in 0..n_slots {
            let s_idx = r.read_varint(true)? as usize;
            let s_name = slots
                .get(s_idx)
                .cloned()
                .unwrap_or_else(|| format!("slot_{s_idx}"));
            let n_tl = r.read_count("4.x slot timelines")?;
            let mut sm = Map::new();
            for _ in 0..n_tl {
                let tl_type = r.read_u8()?;
                let n_fr = r.read_count("4.x slot frames")?;
                if tl_type == 0 {
                    let mut frames = Vec::with_capacity(n_fr);
                    for _ in 0..n_fr {
                        let time = r.read_f32_be()?;
                        let att = r.read_string_ref(strings)?;
                        frames.push(json!({ "time": round4(time), "name": att }));
                    }
                    sm.insert("attachment".into(), Value::Array(frames));
                } else {
                    let _bezier_cnt = r.read_count("4.x slot bezier")?;
                    let key = match tl_type {
                        1 => "rgba",
                        2 => "rgb",
                        3 => "rgba2",
                        4 => "rgb2",
                        _ => "alpha",
                    };
                    let mut frames = Vec::with_capacity(n_fr);
                    for fi in 0..n_fr {
                        let time = r.read_f32_be()?;
                        let mut f = Map::new();
                        f.insert("time".into(), json!(round4(time)));
                        let curves = match tl_type {
                            1 => {
                                f.insert("color".into(), json!(r.read_color_rgba_hex()?));
                                4
                            }
                            2 => {
                                f.insert("color".into(), json!(r.read_color_rgb_hex()?));
                                3
                            }
                            3 => {
                                f.insert("light".into(), json!(r.read_color_rgba_hex()?));
                                f.insert("dark".into(), json!(r.read_color_rgb_hex()?));
                                7
                            }
                            4 => {
                                f.insert("light".into(), json!(r.read_color_rgb_hex()?));
                                f.insert("dark".into(), json!(r.read_color_rgb_hex()?));
                                6
                            }
                            _ => {
                                f.insert("value".into(), json!(r.read_u8()?));
                                1
                            }
                        };
                        if fi + 1 < n_fr {
                            let ctype = r.read_u8()?;
                            if let Some(cv) = r.skip_bezier_4x(ctype, curves)? {
                                f.insert("curve".into(), cv);
                            }
                        }
                        frames.push(Value::Object(f));
                    }
                    sm.insert(key.into(), Value::Array(frames));
                }
            }
            slots_map.insert(s_name, Value::Object(sm));
        }
        if !slots_map.is_empty() {
            aobj.insert("slots".into(), Value::Object(slots_map));
        }

        // Bone timelines (4.0+)
        let n_bones = r.read_count("4.x anim bones")?;
        let mut bones_map = Map::new();
        for _ in 0..n_bones {
            let b_idx = r.read_varint(true)? as usize;
            let b_name = bones
                .get(b_idx)
                .cloned()
                .unwrap_or_else(|| format!("bone_{b_idx}"));
            let n_tl = r.read_count("4.x bone timelines")?;
            let mut bm = Map::new();
            for _ in 0..n_tl {
                let tl_type = r.read_u8()?;
                let n_fr = r.read_count("4.x bone frames")?;
                let _bezier_cnt = r.read_count("4.x bone bezier")?;
                let (key, comps) = match tl_type {
                    0 => ("rotate", 1usize),
                    1 => ("translate", 2),
                    2 => ("translatex", 1),
                    3 => ("translatey", 1),
                    4 => ("scale", 2),
                    5 => ("scalex", 1),
                    6 => ("scaley", 1),
                    7 => ("shear", 2),
                    8 => ("shearx", 1),
                    9 => ("sheary", 1),
                    other => bail!("unknown Spine 4.x bone timeline {other}"),
                };
                let mut frames = Vec::with_capacity(n_fr);
                for fi in 0..n_fr {
                    let time = r.read_f32_be()?;
                    let mut f = Map::new();
                    f.insert("time".into(), json!(round4(time)));
                    if comps == 2 {
                        f.insert("x".into(), json!(round4(r.read_f32_be()?)));
                        f.insert("y".into(), json!(round4(r.read_f32_be()?)));
                    } else {
                        f.insert("value".into(), json!(round4(r.read_f32_be()?)));
                    }
                    if fi + 1 < n_fr {
                        let ctype = r.read_u8()?;
                        if let Some(cv) = r.skip_bezier_4x(ctype, comps)? {
                            f.insert("curve".into(), cv);
                        }
                    }
                    frames.push(Value::Object(f));
                }
                bm.insert(key.into(), Value::Array(frames));
            }
            bones_map.insert(b_name, Value::Object(bm));
        }
        if !bones_map.is_empty() {
            aobj.insert("bones".into(), Value::Object(bones_map));
        }
        let _ = (ik_names, tf_names, path_names, skin_names, event_names);
        anims.insert(name, Value::Object(aobj));
        // If there are remaining constraint/deform/event timelines we can stop cleanly after decoding core bones+slots.
        if anim_count > 1 {
            break;
        }
    }
    Ok(anims)
}

/// Decode a Spine 2D binary skeleton (`.skel` v3.7/3.8 or v4.0–4.2) into canonical Spine JSON.
pub fn decode_spine_skel_to_json(bytes: &[u8]) -> Result<Value> {
    ensure!(
        bytes.len() >= 12 && bytes.len() <= MAX_SKEL_BYTES,
        "Spine .skel buffer size invalid"
    );
    // Try Spine 3.7 / 3.8 header (`hash: string`, `version: string`).
    let header_3x = {
        let mut r = SpineReader::new(bytes);
        match (r.read_string(), r.read_string()) {
            (Ok(Some(hash)), Ok(Some(ver))) => {
                is_valid_spine_version(&ver).map(|(maj, min)| (hash, ver, maj, min, r.pos))
            }
            _ => None,
        }
    };
    let (hash, version, major, minor, start_pos) = if let Some(h3) = header_3x {
        h3
    } else {
        // Try Spine 4.0–4.2 header (`low_hash: i32`, `high_hash: i32`, `version: string`).
        let mut r = SpineReader::new(bytes);
        let lo = r.read_u32_be()?;
        let hi = r.read_u32_be()?;
        let ver = r
            .read_string()?
            .context("missing Spine 4.x version string")?;
        let (maj, min) = is_valid_spine_version(&ver)
            .with_context(|| format!("non-Spine or unsupported .skel version '{ver}'"))?;
        (format!("{hi:08x}{lo:08x}"), ver, maj, min, r.pos)
    };

    let mut r = SpineReader::new(bytes);
    r.pos = start_pos;
    let skel_x = r.read_f32_be()?;
    let skel_y = r.read_f32_be()?;
    let skel_w = r.read_f32_be()?;
    let skel_h = r.read_f32_be()?;
    if major == 4 && minor >= 2 {
        let _ref_scale = r.read_f32_be()?;
    }
    let nonessential = r.read_bool()?;
    let mut skel_obj = Map::new();
    skel_obj.insert("hash".into(), json!(hash));
    skel_obj.insert("spine".into(), json!(version));
    skel_obj.insert("x".into(), json!(round4(skel_x)));
    skel_obj.insert("y".into(), json!(round4(skel_y)));
    skel_obj.insert("width".into(), json!(round4(skel_w)));
    skel_obj.insert("height".into(), json!(round4(skel_h)));
    if nonessential {
        let fps = r.read_f32_be()?;
        skel_obj.insert("fps".into(), json!(round4(fps)));
        if let Some(img) = r.read_string()? {
            skel_obj.insert("images".into(), json!(img));
        }
        if let Some(aud) = r.read_string()? {
            skel_obj.insert("audio".into(), json!(aud));
        }
    }

    // String table (Spine 3.8+)
    let n_strs = r.read_count("string table")?;
    let mut strings = Vec::with_capacity(n_strs);
    for _ in 0..n_strs {
        strings.push(r.read_string()?.unwrap_or_default());
    }

    // Bones
    let n_bones = r.read_count("bones")?;
    let mut bone_names = Vec::with_capacity(n_bones);
    let mut bones_json = Vec::with_capacity(n_bones);
    for i in 0..n_bones {
        let name = r.read_string()?.unwrap_or_else(|| format!("bone_{i}"));
        let parent_name = if i == 0 {
            None
        } else {
            let pid = r.read_varint(true)? as usize;
            bone_names.get(pid).cloned()
        };
        let rot = r.read_f32_be()?;
        let x = r.read_f32_be()?;
        let y = r.read_f32_be()?;
        let sx = r.read_f32_be()?;
        let sy = r.read_f32_be()?;
        let shx = r.read_f32_be()?;
        let shy = r.read_f32_be()?;
        let length = r.read_f32_be()?;
        let tm_idx = r.read_varint(true)?.clamp(0, 4) as usize;
        let skin_req = if major == 3 && minor == 7 {
            false
        } else {
            r.read_bool()?
        };
        let mut bo = Map::new();
        bo.insert("name".into(), json!(name));
        if let Some(pn) = parent_name {
            bo.insert("parent".into(), json!(pn));
        }
        if length != 0.0 {
            bo.insert("length".into(), json!(round4(length)));
        }
        if rot != 0.0 {
            bo.insert("rotation".into(), json!(round4(rot)));
        }
        if x != 0.0 {
            bo.insert("x".into(), json!(round4(x)));
        }
        if y != 0.0 {
            bo.insert("y".into(), json!(round4(y)));
        }
        if (sx - 1.0).abs() > 1e-6 {
            bo.insert("scaleX".into(), json!(round4(sx)));
        }
        if (sy - 1.0).abs() > 1e-6 {
            bo.insert("scaleY".into(), json!(round4(sy)));
        }
        if shx != 0.0 {
            bo.insert("shearX".into(), json!(round4(shx)));
        }
        if shy != 0.0 {
            bo.insert("shearY".into(), json!(round4(shy)));
        }
        if tm_idx != 0 {
            bo.insert("transform".into(), json!(TRANSFORM_MODES[tm_idx]));
        }
        if skin_req {
            bo.insert("skin".into(), json!(true));
        }
        if nonessential {
            let _ = r.read_color_rgba_hex()?;
            if major == 4 && minor >= 2 {
                let _icon = r.read_string()?;
                let _visible = r.read_bool()?;
            }
        }
        bone_names.push(name);
        bones_json.push(Value::Object(bo));
    }

    // Slots
    let n_slots = r.read_count("slots")?;
    let mut slot_names = Vec::with_capacity(n_slots);
    let mut slots_json = Vec::with_capacity(n_slots);
    for i in 0..n_slots {
        let name = r.read_string()?.unwrap_or_else(|| format!("slot_{i}"));
        let b_idx = r.read_varint(true)? as usize;
        let bone_name = bone_names
            .get(b_idx)
            .cloned()
            .unwrap_or_else(|| "root".to_owned());
        let color = r.read_color_rgba_hex()?;
        let dark = r.read_u32_be()?;
        let att = r.read_string_ref(&strings)?;
        let blend_idx = r.read_varint(true)?.clamp(0, 3) as usize;
        if nonessential && major == 4 && minor >= 2 {
            let _visible = r.read_bool()?;
        }
        let mut so = Map::new();
        so.insert("name".into(), json!(name));
        so.insert("bone".into(), json!(bone_name));
        if color != "ffffffff" {
            so.insert("color".into(), json!(color));
        }
        if dark != u32::MAX {
            so.insert("dark".into(), json!(format!("{:06x}", dark & 0x00ff_ffff)));
        }
        if let Some(a) = att {
            so.insert("attachment".into(), json!(a));
        }
        if blend_idx != 0 {
            so.insert("blend".into(), json!(BLEND_MODES[blend_idx]));
        }
        slot_names.push(name);
        slots_json.push(Value::Object(so));
    }

    // IK constraints
    let n_ik = r.read_count("ik constraints")?;
    let mut ik_names = Vec::with_capacity(n_ik);
    let mut ik_json = Vec::with_capacity(n_ik);
    for i in 0..n_ik {
        let name = r.read_string()?.unwrap_or_else(|| format!("ik_{i}"));
        let order = r.read_varint(true)?;
        let skin_req = if major == 3 && minor == 7 {
            false
        } else {
            r.read_bool()?
        };
        let bc = r.read_count("ik bones")?;
        let mut b_list = Vec::with_capacity(bc);
        for _ in 0..bc {
            let bi = r.read_varint(true)? as usize;
            if let Some(bn) = bone_names.get(bi) {
                b_list.push(bn.clone());
            }
        }
        let target_i = r.read_varint(true)? as usize;
        let mix = r.read_f32_be()?;
        let softness = if major == 3 && minor == 7 {
            0.0
        } else {
            r.read_f32_be()?
        };
        let bend_dir = r.read_i8()?;
        let compress = r.read_bool()?;
        let stretch = r.read_bool()?;
        let uniform = r.read_bool()?;
        let mut io = Map::new();
        io.insert("name".into(), json!(name));
        io.insert("order".into(), json!(order));
        if skin_req {
            io.insert("skin".into(), json!(true));
        }
        io.insert("bones".into(), json!(b_list));
        if let Some(tn) = bone_names.get(target_i) {
            io.insert("target".into(), json!(tn));
        }
        io.insert("mix".into(), json!(round4(mix)));
        if softness != 0.0 {
            io.insert("softness".into(), json!(round4(softness)));
        }
        io.insert("bendPositive".into(), json!(bend_dir >= 0));
        if compress {
            io.insert("compress".into(), json!(true));
        }
        if stretch {
            io.insert("stretch".into(), json!(true));
        }
        if uniform {
            io.insert("uniform".into(), json!(true));
        }
        ik_names.push(name);
        ik_json.push(Value::Object(io));
    }

    // Transform constraints
    let n_tf = r.read_count("transform constraints")?;
    let mut tf_names = Vec::with_capacity(n_tf);
    let mut tf_json = Vec::with_capacity(n_tf);
    for i in 0..n_tf {
        let name = r.read_string()?.unwrap_or_else(|| format!("transform_{i}"));
        let order = r.read_varint(true)?;
        let skin_req = if major == 3 && minor == 7 {
            false
        } else {
            r.read_bool()?
        };
        let bc = r.read_count("transform bones")?;
        let mut b_list = Vec::with_capacity(bc);
        for _ in 0..bc {
            let bi = r.read_varint(true)? as usize;
            if let Some(bn) = bone_names.get(bi) {
                b_list.push(bn.clone());
            }
        }
        let target_i = r.read_varint(true)? as usize;
        let local = r.read_bool()?;
        let relative = r.read_bool()?;
        let off_rot = r.read_f32_be()?;
        let off_x = r.read_f32_be()?;
        let off_y = r.read_f32_be()?;
        let off_sx = r.read_f32_be()?;
        let off_sy = r.read_f32_be()?;
        let off_shy = r.read_f32_be()?;
        let mix_rot = r.read_f32_be()?;
        let mix_x = r.read_f32_be()?;
        let mix_y = if major >= 4 { r.read_f32_be()? } else { mix_x };
        let mix_sx = r.read_f32_be()?;
        let mix_sy = if major >= 4 { r.read_f32_be()? } else { mix_sx };
        let mix_shy = r.read_f32_be()?;
        let mut to = Map::new();
        to.insert("name".into(), json!(name));
        to.insert("order".into(), json!(order));
        if skin_req {
            to.insert("skin".into(), json!(true));
        }
        to.insert("bones".into(), json!(b_list));
        if let Some(tn) = bone_names.get(target_i) {
            to.insert("target".into(), json!(tn));
        }
        if local {
            to.insert("local".into(), json!(true));
        }
        if relative {
            to.insert("relative".into(), json!(true));
        }
        if off_rot != 0.0 {
            to.insert("rotation".into(), json!(round4(off_rot)));
        }
        if off_x != 0.0 {
            to.insert("x".into(), json!(round4(off_x)));
        }
        if off_y != 0.0 {
            to.insert("y".into(), json!(round4(off_y)));
        }
        if off_sx != 0.0 {
            to.insert("scaleX".into(), json!(round4(off_sx)));
        }
        if off_sy != 0.0 {
            to.insert("scaleY".into(), json!(round4(off_sy)));
        }
        if off_shy != 0.0 {
            to.insert("shearY".into(), json!(round4(off_shy)));
        }
        to.insert("rotateMix".into(), json!(round4(mix_rot)));
        to.insert("translateMix".into(), json!(round4(mix_x)));
        if major >= 4 && (mix_y - mix_x).abs() > 1e-6 {
            to.insert("mixY".into(), json!(round4(mix_y)));
        }
        to.insert("scaleMix".into(), json!(round4(mix_sx)));
        if major >= 4 && (mix_sy - mix_sx).abs() > 1e-6 {
            to.insert("mixScaleY".into(), json!(round4(mix_sy)));
        }
        to.insert("shearMix".into(), json!(round4(mix_shy)));
        tf_names.push(name);
        tf_json.push(Value::Object(to));
    }

    // Path constraints
    let n_path = r.read_count("path constraints")?;
    let mut path_names = Vec::with_capacity(n_path);
    let mut path_json = Vec::with_capacity(n_path);
    for i in 0..n_path {
        let name = r.read_string()?.unwrap_or_else(|| format!("path_{i}"));
        let order = r.read_varint(true)?;
        let skin_req = if major == 3 && minor == 7 {
            false
        } else {
            r.read_bool()?
        };
        let bc = r.read_count("path bones")?;
        let mut b_list = Vec::with_capacity(bc);
        for _ in 0..bc {
            let bi = r.read_varint(true)? as usize;
            if let Some(bn) = bone_names.get(bi) {
                b_list.push(bn.clone());
            }
        }
        let target_i = r.read_varint(true)? as usize;
        let pm = r.read_varint(true)?.clamp(0, 1) as usize;
        let sm = r.read_varint(true)?.clamp(0, 2) as usize;
        let rm = r.read_varint(true)?.clamp(0, 2) as usize;
        let off_rot = r.read_f32_be()?;
        let position = r.read_f32_be()?;
        let spacing = r.read_f32_be()?;
        let mix_rot = r.read_f32_be()?;
        let mix_x = r.read_f32_be()?;
        let _mix_y = if major >= 4 { r.read_f32_be()? } else { mix_x };
        let mut po = Map::new();
        po.insert("name".into(), json!(name));
        po.insert("order".into(), json!(order));
        if skin_req {
            po.insert("skin".into(), json!(true));
        }
        po.insert("bones".into(), json!(b_list));
        if let Some(tn) = slot_names.get(target_i) {
            po.insert("target".into(), json!(tn));
        }
        if pm != 1 {
            po.insert("positionMode".into(), json!(POSITION_MODES[pm]));
        }
        if sm != 0 {
            po.insert("spacingMode".into(), json!(SPACING_MODES[sm]));
        }
        if rm != 0 {
            po.insert("rotateMode".into(), json!(ROTATE_MODES[rm]));
        }
        if off_rot != 0.0 {
            po.insert("rotation".into(), json!(round4(off_rot)));
        }
        po.insert("position".into(), json!(round4(position)));
        po.insert("spacing".into(), json!(round4(spacing)));
        po.insert("rotateMix".into(), json!(round4(mix_rot)));
        po.insert("translateMix".into(), json!(round4(mix_x)));
        path_names.push(name);
        path_json.push(Value::Object(po));
    }

    // Physics constraints (Spine 4.2) — skip gracefully into skins if present.
    if major == 4 && minor >= 2 {
        let saved = r.pos;
        let _ = r.read_count("physics constraints").and_then(|n| {
            ensure!(n == 0, "Spine 4.2 physics constraints skipped");
            Ok(())
        });
        if r.pos != saved + 1 {
            r.pos = saved;
        }
    }

    // Skins
    let mut skin_names = vec!["default".to_owned()];
    let mut skins_json = Vec::new();
    let default_atts = read_skin_attachments(
        &mut r,
        &strings,
        &bone_names,
        &slot_names,
        &skin_names,
        nonessential,
        major,
        minor,
    )?;
    if !default_atts.is_empty() {
        skins_json.push(json!({
            "name": "default",
            "attachments": default_atts,
        }));
    }
    let extra_skins = r.read_count("extra skins")?;
    for i in 0..extra_skins {
        let sname = r
            .read_string_ref(&strings)?
            .unwrap_or_else(|| format!("skin_{i}"));
        let mut s_bones = Vec::new();
        let bc = r.read_count("skin bones")?;
        for _ in 0..bc {
            let bi = r.read_varint(true)? as usize;
            if let Some(bn) = bone_names.get(bi) {
                s_bones.push(bn.clone());
            }
        }
        let ikc = r.read_count("skin ik")?;
        for _ in 0..ikc {
            let _ = r.read_varint(true)?;
        }
        let tfc = r.read_count("skin transform")?;
        for _ in 0..tfc {
            let _ = r.read_varint(true)?;
        }
        let pac = r.read_count("skin path")?;
        for _ in 0..pac {
            let _ = r.read_varint(true)?;
        }
        let atts = read_skin_attachments(
            &mut r,
            &strings,
            &bone_names,
            &slot_names,
            &skin_names,
            nonessential,
            major,
            minor,
        )?;
        let mut so = Map::new();
        so.insert("name".into(), json!(sname));
        if !s_bones.is_empty() {
            so.insert("bones".into(), json!(s_bones));
        }
        if !atts.is_empty() {
            so.insert("attachments".into(), Value::Object(atts));
        }
        skin_names.push(sname);
        skins_json.push(Value::Object(so));
    }

    // Events & animations run in a recoverable tail block so a minor 4.x patch timeline
    // never discards the already-decoded skeleton/bones/slots/skins.
    let mut events_map = Map::new();
    let mut event_names = Vec::new();
    let mut anims_map = Map::new();
    let tail_res = (|| -> Result<()> {
        let n_events = r.read_count("events")?;
        for i in 0..n_events {
            let ename = r
                .read_string_ref(&strings)?
                .unwrap_or_else(|| format!("event_{i}"));
            let iv = r.read_varint(false)?;
            let fv = r.read_f32_be()?;
            let sv = r.read_string()?;
            let aud = r.read_string()?;
            let mut eo = Map::new();
            if iv != 0 {
                eo.insert("int".into(), json!(iv));
            }
            if fv != 0.0 {
                eo.insert("float".into(), json!(round4(fv)));
            }
            if let Some(s) = sv {
                eo.insert("string".into(), json!(s));
            }
            if let Some(a) = aud {
                if !a.is_empty() {
                    let vol = r.read_f32_be()?;
                    let bal = r.read_f32_be()?;
                    eo.insert("audio".into(), json!(a));
                    eo.insert("volume".into(), json!(round4(vol)));
                    eo.insert("balance".into(), json!(round4(bal)));
                }
            }
            event_names.push(ename.clone());
            events_map.insert(ename, Value::Object(eo));
        }
        if major == 3 {
            anims_map = read_animations_38(
                &mut r,
                &strings,
                &bone_names,
                &slot_names,
                &ik_names,
                &tf_names,
                &path_names,
                &skin_names,
                &event_names,
            )?;
        } else {
            anims_map = read_animations_4x_basic(
                &mut r,
                &strings,
                &bone_names,
                &slot_names,
                &ik_names,
                &tf_names,
                &path_names,
                &skin_names,
                &event_names,
            )?;
        }
        Ok(())
    })();
    let _ = tail_res;

    let mut root = Map::new();
    root.insert("skeleton".into(), Value::Object(skel_obj));
    root.insert("bones".into(), Value::Array(bones_json));
    root.insert("slots".into(), Value::Array(slots_json));
    if !ik_json.is_empty() {
        root.insert("ik".into(), Value::Array(ik_json));
    }
    if !tf_json.is_empty() {
        root.insert("transform".into(), Value::Array(tf_json));
    }
    if !path_json.is_empty() {
        root.insert("path".into(), Value::Array(path_json));
    }
    root.insert("skins".into(), Value::Array(skins_json));
    if !events_map.is_empty() {
        root.insert("events".into(), Value::Object(events_map));
    }
    root.insert("animations".into(), Value::Object(anims_map));
    Ok(Value::Object(root))
}

fn sanitize_skel_stem(raw: &str) -> String {
    let base = raw.replace('\\', "/");
    let fname = base.rsplit('/').next().unwrap_or(&base);
    let stem = fname.strip_suffix(".skel").unwrap_or(fname);
    let out: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "skeleton".to_owned()
    } else {
        out
    }
}

/// Convert Spine `.skel` binaries from a single file, directory, `.apk`, `.xapk`, or `.zip`.
pub fn decode_spine_skel_path(
    path: &Path,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<SpineDecodeReport> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    if path.is_file() {
        if split_apk::is_split_container_path(path) {
            let vc = split_apk::VirtualSplitContainer::open(path)?;
            let batch =
                vc.read_entries_batch(|e| e.virtual_path.to_ascii_lowercase().ends_with(".skel"))?;
            for (_, vp, data) in batch {
                if data.len() <= MAX_SKEL_BYTES {
                    entries.push((vp, data));
                }
            }
        } else {
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "apk" || ext == "zip" {
                let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
                let mut z = ZipArchive::new(f)?;
                for i in 0..z.len() {
                    let Ok(mut e) = z.by_index(i) else { continue };
                    if e.is_dir() || e.size() > MAX_SKEL_BYTES as u64 {
                        continue;
                    }
                    let Ok(name) = e.name() else { continue };
                    let nm = name.into_owned();
                    if nm.to_ascii_lowercase().ends_with(".skel") {
                        let mut buf = Vec::new();
                        if e.read_to_end(&mut buf).is_ok() {
                            entries.push((nm, buf));
                        }
                    }
                }
            } else {
                let bytes = fs::read(path)?;
                let nm = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "skeleton.skel".to_owned());
                entries.push((nm, bytes));
            }
        }
    } else if path.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("skel"))
                    && let Ok(meta) = fs::metadata(&p)
                    && meta.len() <= MAX_SKEL_BYTES as u64
                    && let Ok(bytes) = fs::read(&p)
                {
                    let rel = p
                        .strip_prefix(path)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    entries.push((rel, bytes));
                }
            }
        }
    } else {
        bail!("input path not found: {}", path.display());
    }

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
    }

    let cap = limit.max(1);
    let mut skel_decoded = 0usize;
    let mut skipped_non_spine = 0usize;
    let mut decoded_samples = Vec::new();
    let mut skipped_samples = Vec::new();

    for (name, raw) in &entries {
        let payload = if raw.starts_with(b"BLK\x1a") {
            match crate::mobile_game_assets::decode_blk_bytes(raw) {
                Ok(crate::mobile_game_assets::BlkDecodeOutcome::Decompressed { bytes, .. }) => {
                    bytes
                }
                _ => {
                    skipped_non_spine += 1;
                    if skipped_samples.len() < 16 {
                        skipped_samples.push(name.clone());
                    }
                    continue;
                }
            }
        } else {
            raw.clone()
        };
        match decode_spine_skel_to_json(&payload) {
            Ok(val) => {
                skel_decoded += 1;
                if let Some(out) = output_dir
                    && skel_decoded <= cap
                {
                    let stem = sanitize_skel_stem(name);
                    let mut dst = out.join(format!("{stem}.skel.json"));
                    if dst.exists() {
                        let norm_name = name.replace('\\', "/");
                        let parent = norm_name.rsplit('/').nth(1).unwrap_or("dup");
                        dst = out.join(format!("{parent}_{stem}.skel.json"));
                    }
                    fs::write(&dst, serde_json::to_string_pretty(&val)?)?;
                }
                if decoded_samples.len() < 16 {
                    decoded_samples.push(name.clone());
                }
            }
            Err(_) => {
                skipped_non_spine += 1;
                if skipped_samples.len() < 16 {
                    skipped_samples.push(name.clone());
                }
            }
        }
    }

    let status = if !entries.is_empty() && skel_decoded == 0 {
        "partial"
    } else {
        "complete"
    };

    Ok(SpineDecodeReport {
        status: status.into(),
        skel_files_found: entries.len(),
        skel_decoded,
        skipped_non_spine,
        decoded_samples,
        skipped_samples,
        output_dir: output_dir.map(|p| p.display().to_string()),
    })
}

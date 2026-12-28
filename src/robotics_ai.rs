//! Edge-AI Neural Network / RL Policy Weight Extractor & Humanoid Robotics Firmware Profiler
//! (`cuts mcu-nn-extract`, `cuts robotics-inspect`, MCP `extract_embedded_nn_weights`,
//! `inspect_robotics_firmware`).
//!
//! Distilled from `dejanb/hrobot-firmware` (Hrobot20dof230mm — Dual-Core ESP32-S3 humanoid
//! robot running 1 kHz IMU + 50 Hz compiled ONNX->C PPO RL policies over Dynamixel Protocol 2.0)
//! plus TFLite Micro (`TFL3`), ESP-DL, CMSIS-NN, Otto/Monter/drone robotics architectures.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero new external crates.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::esp_idf;
use crate::mcu_formats;

const MAX_ROBOTICS_INPUT_BYTES: usize = 32 * 1024 * 1024;

// ============================================================================
// 1. Embedded Neural Network / RL Policy Weight Extractor (`cuts mcu-nn-extract`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TfliteMicroModelInfo {
    pub file_offset: usize,
    pub file_offset_hex: String,
    pub flatbuffers_root_offset: u32,
    pub schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub estimated_bytes: usize,
    pub detected_operators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedWeightBlock {
    pub index: usize,
    pub file_offset: usize,
    pub file_offset_hex: String,
    pub dtype: String,
    pub element_count: usize,
    pub bytes_len: usize,
    pub min_val: f32,
    pub max_val: f32,
    pub mean: f32,
    pub std_dev: f32,
    pub inferred_role: String,
    pub candidate_shapes: Vec<String>,
    pub sample_first_8: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedNnReport {
    pub status: String,
    pub input_path: String,
    pub file_bytes: usize,
    pub detected_chip: String,
    pub ai_runtimes_detected: Vec<String>,
    pub policy_metadata_hints: Vec<String>,
    pub tflite_models: Vec<TfliteMicroModelInfo>,
    pub weight_blocks: Vec<EmbeddedWeightBlock>,
    pub total_parameters_recovered: usize,
    pub written_files: Vec<String>,
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(b: &[u8], off: usize) -> Option<i32> {
    let s = b.get(off..off + 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_f32_le(b: &[u8], off: usize) -> Option<f32> {
    let s = b.get(off..off + 4)?;
    Some(f32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Scan a FlatBuffers TFLite Micro (`TFL3`) model header at `base`.
fn parse_tflite_at(bytes: &[u8], base: usize) -> Option<TfliteMicroModelInfo> {
    if bytes.get(base + 4..base + 8) != Some(b"TFL3") {
        return None;
    }
    let root_off = read_u32_le(bytes, base)?;
    if !(8..=256 * 1024).contains(&root_off) {
        return None;
    }
    let table_pos = base.checked_add(root_off as usize)?;
    let vtable_rel = read_i32_le(bytes, table_pos)?;
    if vtable_rel <= 0 || vtable_rel > 4096 {
        return None;
    }
    let vtable_pos = table_pos.checked_sub(vtable_rel as usize)?;
    let vtable_len = usize::from(read_u16_le(bytes, vtable_pos)?);
    if vtable_len < 6 || vtable_len > 256 || vtable_pos + vtable_len > bytes.len() {
        return None;
    }

    // Field 0 (vtable offset 4): version (u32)
    let schema_version = if vtable_len >= 6 {
        let f_off = usize::from(read_u16_le(bytes, vtable_pos + 4).unwrap_or(0));
        if f_off > 0 {
            read_u32_le(bytes, table_pos + f_off).unwrap_or(3)
        } else {
            3
        }
    } else {
        3
    };

    // Field 3 (vtable offset 10): description (string)
    let mut description = None;
    if vtable_len >= 12 {
        let f_off = usize::from(read_u16_le(bytes, vtable_pos + 10).unwrap_or(0));
        if f_off > 0
            && let Some(str_rel) = read_u32_le(bytes, table_pos + f_off)
            && let Some(str_pos) = (table_pos + f_off).checked_add(str_rel as usize)
            && let Some(slen) = read_u32_le(bytes, str_pos)
            && (1..=256).contains(&slen)
            && let Some(sbytes) = bytes.get(str_pos + 4..str_pos + 4 + slen as usize)
            && let Ok(s) = std::str::from_utf8(sbytes)
        {
            description = Some(s.trim().to_owned());
        }
    }

    // Scan local window (up to 256 KiB) for operator names / tensor labels inside the TFLite flatbuffer
    let win_end = (base + 256 * 1024).min(bytes.len());
    let win = &bytes[base..win_end];
    let win_lossy = String::from_utf8_lossy(win);
    const KNOWN_TFLITE_OPS: &[&str] = &[
        "FULLY_CONNECTED",
        "CONV_2D",
        "DEPTHWISE_CONV_2D",
        "SOFTMAX",
        "RESHAPE",
        "QUANTIZE",
        "DEQUANTIZE",
        "RELU",
        "TANH",
        "ELU",
        "LOGISTIC",
        "ADD",
        "MUL",
        "LSTM",
    ];
    let mut ops = Vec::new();
    for &op in KNOWN_TFLITE_OPS {
        if win_lossy.contains(op) {
            ops.push(op.to_owned());
        }
    }

    // Estimate contiguous size (up to next large 0xFF/0x00 padding gap or 256 KiB)
    let est_size = (win_end - base).min(65536);

    Some(TfliteMicroModelInfo {
        file_offset: base,
        file_offset_hex: format!("0x{base:x}"),
        flatbuffers_root_offset: root_off,
        schema_version,
        description,
        estimated_bytes: est_size,
        detected_operators: ops,
    })
}

fn is_plausible_nn_f32(bits: u32) -> bool {
    let f = f32::from_bits(bits);
    if !f.is_finite() {
        return false;
    }
    if f == 0.0 {
        return true;
    }
    let abs = f.abs();
    // Neural network weights / biases / normalizers lie cleanly in [1e-6, 16.0]
    // and avoid subnormals, pointer patterns (`0x3c..`/`0x42..` -> ~0.008 or ~40.0), and ASCII text!
    if !(1e-6..=16.0).contains(&abs) {
        return false;
    }
    // Reject 4-byte printable ASCII runs (e.g. "abcd" = 0x64636261 -> huge float already rejected,
    // and "    " = 0x20202020 -> ~1.35e-19 already rejected; also reject common ESP32 RAM/ROM pointers).
    let top_byte = bits >> 24;
    if matches!(top_byte, 0x3F | 0x3C | 0x40 | 0x42) && (bits & 0x00FF_FFFF) < 0x0001_0000 {
        // Guard against flat address tables like 0x3fc90000 or 0x3c00xxxx
        if bits == 0x3F80_0000 || bits == 0x3F00_0000 || bits == 0x4000_0000 {
            return true; // exact 1.0f, 0.5f, 2.0f are valid!
        }
        if top_byte == 0x3C || top_byte == 0x42 {
            return false;
        }
    }
    true
}

fn infer_candidate_mlp_shapes(n: usize) -> Vec<String> {
    let mut shapes = Vec::new();
    const COMMON_DIMS: &[usize] = &[
        16, 20, 24, 32, 48, 60, 64, 66, 69, 72, 96, 128, 192, 256, 384, 512,
    ];
    for &d in COMMON_DIMS {
        if n >= d && n.is_multiple_of(d) {
            let other = n / d;
            if (4..=1024).contains(&other) && other >= d {
                shapes.push(format!("{d}x{other}"));
                if shapes.len() >= 4 {
                    break;
                }
            }
        }
    }
    shapes
}

/// Scan a byte range (preferring DROM/`.rodata` segments when ESP-IDF, else full file)
/// for dense normalized `float32` RL/MLP weight arrays (like `dejanb/hrobot-firmware`'s
/// `policy_walk.h` / `policy_getup.h` / `policy_rough.h`).
fn scan_f32_weight_blocks(
    bytes: &[u8],
    ranges: &[(usize, usize)],
) -> Vec<EmbeddedWeightBlock> {
    let mut blocks = Vec::new();
    const MIN_FLOATS: usize = 256; // 1 KiB minimum dense weight layer (e.g. 16x16 or 20x16)

    for &(r_start, r_end) in ranges {
        let mut pos = (r_start + 3) & !3;
        let end = r_end.min(bytes.len());
        while pos + MIN_FLOATS * 4 <= end && blocks.len() < 64 {
            // Quick probe: check 16 evenly spaced floats before committing to full run scan
            let mut probe_ok = true;
            for k in 0..16 {
                let off = pos + k * 64;
                if let Some(bits) = read_u32_le(bytes, off) {
                    if !is_plausible_nn_f32(bits) {
                        probe_ok = false;
                        break;
                    }
                } else {
                    probe_ok = false;
                    break;
                }
            }
            if !probe_ok {
                pos += 64;
                continue;
            }

            // Walk backwards up to 60 bytes to find the exact 4-byte aligned start of the float array!
            let mut run_start = pos;
            let min_back = r_start.max(pos.saturating_sub(60));
            while run_start >= min_back + 4 {
                if let Some(prev_bits) = read_u32_le(bytes, run_start - 4)
                    && is_plausible_nn_f32(prev_bits)
                {
                    run_start -= 4;
                } else {
                    break;
                }
            }
            let mut run_end = run_start;
            let mut non_zero = 0usize;
            let mut neg_count = 0usize;
            let mut pos_count = 0usize;
            let mut sum = 0.0f64;
            let mut sum_sq = 0.0f64;
            let mut min_v = f32::INFINITY;
            let mut max_v = f32::NEG_INFINITY;
            let mut distinct_bits: BTreeSet<u32> = BTreeSet::new();
            let mut sample_first_8 = Vec::with_capacity(8);

            while run_end + 4 <= end && (run_end - run_start) < 2 * 1024 * 1024 {
                let bits = read_u32_le(bytes, run_end).unwrap_or(0x7FC0_0000);
                if !is_plausible_nn_f32(bits) {
                    break;
                }
                let f = f32::from_bits(bits);
                if f != 0.0 {
                    non_zero += 1;
                    if f < 0.0 {
                        neg_count += 1;
                    } else {
                        pos_count += 1;
                    }
                }
                if distinct_bits.len() < 128 {
                    distinct_bits.insert(bits);
                }
                if sample_first_8.len() < 8 {
                    sample_first_8.push((f * 10000.0).round() / 10000.0);
                }
                sum += f64::from(f);
                sum_sq += f64::from(f) * f64::from(f);
                min_v = min_v.min(f);
                max_v = max_v.max(f);
                run_end += 4;
            }

            let count = (run_end - run_start) / 4;
            if count >= MIN_FLOATS && distinct_bits.len() >= 48 {
                let nz_ratio = non_zero as f64 / count as f64;
                let mean = sum / count as f64;
                let var = (sum_sq / count as f64 - mean * mean).max(0.0);
                let std_dev = var.sqrt();
                let has_both_signs = neg_count >= count / 10 && pos_count >= count / 10;
                // Real neural weights / normalizers have high non-zero density, moderate std_dev,
                // and (for weights) both positive and negative values centered near zero.
                if nz_ratio >= 0.70
                    && std_dev >= 0.005
                    && std_dev <= 5.0
                    && mean.abs() <= 2.5
                    && (has_both_signs || count >= 512)
                {
                    let inferred_role = if has_both_signs && mean.abs() <= 0.35 && std_dev <= 1.2 {
                        "mlp_or_rl_policy_weights_f32"
                    } else if !has_both_signs && std_dev <= 2.0 {
                        "obs_std_or_scale_vector_f32"
                    } else {
                        "dense_float32_tensor"
                    };
                    blocks.push(EmbeddedWeightBlock {
                        index: blocks.len(),
                        file_offset: run_start,
                        file_offset_hex: format!("0x{run_start:x}"),
                        dtype: "float32".to_owned(),
                        element_count: count,
                        bytes_len: count * 4,
                        min_val: (min_v * 10000.0).round() / 10000.0,
                        max_val: (max_v * 10000.0).round() / 10000.0,
                        mean: (mean as f32 * 10000.0).round() / 10000.0,
                        std_dev: (std_dev as f32 * 10000.0).round() / 10000.0,
                        inferred_role: inferred_role.to_owned(),
                        candidate_shapes: infer_candidate_mlp_shapes(count),
                        sample_first_8,
                    });
                }
            }
            pos = run_end.max(pos + 64);
        }
    }
    blocks
}

fn extract_ascii_joined_lower(bytes: &[u8]) -> (String, Vec<String>) {
    let cap = bytes.len().min(16 * 1024 * 1024);
    let data = &bytes[..cap];
    let mut strings = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if data[i].is_ascii_graphic() || data[i] == b' ' {
            let s = i;
            while i < data.len() && i - s < 256 && (data[i].is_ascii_graphic() || data[i] == b' ') {
                i += 1;
            }
            if i - s >= 4
                && let Ok(t) = std::str::from_utf8(&data[s..i])
            {
                strings.push(t.trim().to_owned());
            }
        } else {
            i += 1;
        }
    }
    let joined = strings.join("\n").to_ascii_lowercase();
    (joined, strings)
}

/// Extract embedded TFLite Micro (`TFL3`) models and static C-array RL / MLP neural network
/// weight tensors (`float32` / `int8`) from any MCU firmware image.
pub fn extract_embedded_nn_weights_bytes(
    input_label: &str,
    raw: &[u8],
    out_dir: Option<&Path>,
) -> Result<EmbeddedNnReport> {
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_ROBOTICS_INPUT_BYTES,
        "firmware input size {} out of range",
        raw.len()
    );

    let (work_bytes, detected_chip, ro_ranges) = if esp_idf::has_esp_idf_image_header(raw) {
        if let Ok(rep) = esp_idf::parse_esp_image_bytes(raw) {
            let mut ranges = Vec::new();
            for s in &rep.segments {
                if !s.executable && s.data_len >= 1024 {
                    let st = s.file_offset;
                    let en = st.saturating_add(s.data_len as usize).min(raw.len());
                    if en > st {
                        ranges.push((st, en));
                    }
                }
            }
            if ranges.is_empty() {
                ranges.push((0, raw.len()));
            }
            (raw.to_vec(), rep.chip.chip_name, ranges)
        } else {
            (raw.to_vec(), "ESP32".to_owned(), vec![(0, raw.len())])
        }
    } else if mcu_formats::has_uf2_magic(raw)
        || mcu_formats::has_intel_hex_header(raw)
        || mcu_formats::has_srec_header(raw)
    {
        let (flat, mrep) = mcu_formats::convert_mcu_image_bytes(raw)?;
        let len = flat.len();
        (
            flat,
            mrep.family.unwrap_or_else(|| "MCU".to_owned()),
            vec![(0, len)],
        )
    } else {
        (raw.to_vec(), "MCU / Raw Firmware".to_owned(), vec![(0, raw.len())])
    };

    // 1. Scan for TFLite Micro (`TFL3`) FlatBuffers models
    let mut tflite_models = Vec::new();
    let mut pos = 0usize;
    while pos + 16 < work_bytes.len() && tflite_models.len() < 16 {
        if let Some(rel) = work_bytes[pos..].windows(4).position(|w| w == b"TFL3") {
            let magic_at = pos + rel;
            if magic_at >= 4
                && let Some(info) = parse_tflite_at(&work_bytes, magic_at - 4)
            {
                let adv = info.estimated_bytes.max(16);
                tflite_models.push(info);
                pos = (magic_at - 4).saturating_add(adv);
                continue;
            }
            pos = magic_at + 4;
        } else {
            break;
        }
    }

    // 2. Scan DROM/`.rodata` for static C-array float32 AND quantized int8 RL/MLP weight layers
    let mut weight_blocks = scan_f32_weight_blocks(&work_bytes, &ro_ranges);
    let i8_blocks = scan_i8_weight_blocks(&work_bytes, &ro_ranges, &weight_blocks);
    for mut b in i8_blocks {
        b.index = weight_blocks.len();
        weight_blocks.push(b);
    }

    // 3. Detect AI runtimes & RL policy metadata hints (`hrobot`, `mjlab`, `TFLite`, `ESP-DL`, `ESP-NN`)
    let (joined_lower, all_strings) = extract_ascii_joined_lower(&work_bytes);
    let mut ai_runtimes = BTreeSet::new();
    let runtime_rules: &[(&str, &[&str])] = &[
        ("TFLite Micro (FlatBuffers TFL3)", &["tflite", "tflm", "micro_interpreter", "tfl3"]),
        ("Embedded C RL Policy (hrobot / ONNX->C)", &["hrobot_policy", "policy_walk", "policy_getup", "policy_rough", "action_scale", "default_joint_pos", "obs_mean", "mjlab"]),
        ("Espressif ESP-DL / ESP-NN", &["esp_dl", "esp-dl", "esp_nn", "esp-nn"]),
        ("Espressif ESP-SR (WakeNet / MultiNet)", &["wakenet", "multinet", "esp_afe_sr", "srmodels"]),
        ("ARM CMSIS-NN", &["arm_fully_connected", "arm_convolve", "cmsis_nn"]),
        ("Edge Impulse SDK", &["edge_impulse", "ei_classifier", "run_classifier"]),
    ];
    for &(label, markers) in runtime_rules {
        if markers.iter().any(|m| joined_lower.contains(m)) {
            ai_runtimes.insert(label.to_owned());
        }
    }
    if !tflite_models.is_empty() {
        ai_runtimes.insert("TFLite Micro (FlatBuffers TFL3)".to_owned());
    }
    if !weight_blocks.is_empty() && ai_runtimes.is_empty() {
        ai_runtimes.insert("Static C Float32 Neural Weights".to_owned());
    }

    let mut policy_hints = BTreeSet::new();
    for s in &all_strings {
        let sl = s.to_ascii_lowercase();
        if (sl.contains("policy")
            || sl.contains("onnx")
            || sl.contains("joint_pos")
            || sl.contains("action_scale")
            || sl.contains("obs_mean")
            || sl.contains("obs_std")
            || sl.contains("wakenet")
            || sl.contains("tflite")
            || sl.contains("hrobot"))
            && s.len() <= 100
            && policy_hints.len() < 48
        {
            policy_hints.insert(s.clone());
        }
    }

    let total_params: usize = weight_blocks.iter().map(|b| b.element_count).sum();
    let mut written_files = Vec::new();

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        // Export C header with recovered float32 weight arrays
        if !weight_blocks.is_empty() {
            let mut hdr = String::new();
            let _ = writeln!(hdr, "// Auto-extracted Embedded Neural Network / RL Policy Weights by Cuts Anything");
            let _ = writeln!(hdr, "// Source: {input_label} | Chip: {detected_chip} | Total float32 params: {total_params}\n");
            let _ = writeln!(hdr, "#pragma once\n#include <stdint.h>\n");
            for blk in &weight_blocks {
                let _ = writeln!(
                    hdr,
                    "// Block {} @ {} | role={} | count={} | min={} max={} mean={} std={} | shapes={:?}",
                    blk.index,
                    blk.file_offset_hex,
                    blk.inferred_role,
                    blk.element_count,
                    blk.min_val,
                    blk.max_val,
                    blk.mean,
                    blk.std_dev,
                    blk.candidate_shapes
                );
                let _ = writeln!(
                    hdr,
                    "static const float recovered_weights_{}[{}] = {{",
                    blk.index, blk.element_count
                );
                let mut col = 0usize;
                for k in 0..blk.element_count {
                    let v = read_f32_le(&work_bytes, blk.file_offset + k * 4).unwrap_or(0.0);
                    if col == 0 {
                        hdr.push_str("    ");
                    }
                    let _ = write!(hdr, "{v:.6}f");
                    if k + 1 < blk.element_count {
                        hdr.push_str(", ");
                    }
                    col += 1;
                    if col >= 8 {
                        hdr.push('\n');
                        col = 0;
                    }
                }
                if col != 0 {
                    hdr.push('\n');
                }
                hdr.push_str("};\n\n");
            }
            let hp = dir.join("recovered_policy_weights.h");
            fs::write(&hp, hdr)?;
            written_files.push(hp.display().to_string());

            // Also emit ready-to-run Python / NumPy / PyTorch / ONNX loader script
            let mut py = String::new();
            let _ = writeln!(py, "# Auto-generated by Cuts Anything (`cuts mcu-nn-extract`)");
            let _ = writeln!(py, "# Source: {input_label} | Chip: {detected_chip}");
            let _ = writeln!(py, "import json, numpy as np\n");
            let _ = writeln!(py, "def load_recovered_tensors(firmware_path, report_json='extracted_nn_report.json'):");
            let _ = writeln!(py, "    data = open(firmware_path, 'rb').read()");
            let _ = writeln!(py, "    rep = json.load(open(report_json))");
            let _ = writeln!(py, "    tensors = {{}}");
            let _ = writeln!(py, "    for blk in rep['weight_blocks']:");
            let _ = writeln!(py, "        off, sz = blk['file_offset'], blk['bytes_len']");
            let _ = writeln!(py, "        dt = np.float32 if blk['dtype'] == 'float32' else np.int8");
            let _ = writeln!(py, "        arr = np.frombuffer(data[off:off+sz], dtype=dt)");
            let _ = writeln!(py, "        tensors[f\"layer_{{blk['index']}}_{{blk['dtype']}}\"] = arr");
            let _ = writeln!(py, "    return tensors\n");
            let _ = writeln!(py, "if __name__ == '__main__':");
            let _ = writeln!(py, "    print('Recovered', len({:?}), 'tensor blocks')", weight_blocks.len());
            let pyp = dir.join("recovered_policy_loader.py");
            fs::write(&pyp, py)?;
            written_files.push(pyp.display().to_string());
        }
        // Export carved TFLite blobs
        for (ti, tm) in tflite_models.iter().enumerate() {
            let end = tm
                .file_offset
                .saturating_add(tm.estimated_bytes)
                .min(work_bytes.len());
            if end > tm.file_offset {
                let tp = dir.join(format!("model_{ti:02}.tflite"));
                fs::write(&tp, &work_bytes[tm.file_offset..end])?;
                written_files.push(tp.display().to_string());
            }
        }
    }

    let rep = EmbeddedNnReport {
        status: "ok".to_owned(),
        input_path: input_label.to_owned(),
        file_bytes: raw.len(),
        detected_chip,
        ai_runtimes_detected: ai_runtimes.into_iter().collect(),
        policy_metadata_hints: policy_hints.into_iter().collect(),
        tflite_models,
        weight_blocks,
        total_parameters_recovered: total_params,
        written_files: written_files.clone(),
    };

    if let Some(dir) = out_dir {
        let jp = dir.join("extracted_nn_report.json");
        fs::write(&jp, serde_json::to_string_pretty(&rep)?)?;
        let mut out = rep;
        out.written_files.push(jp.display().to_string());
        return Ok(out);
    }

    Ok(rep)
}

pub fn extract_embedded_nn_weights_path(
    path: &Path,
    out_dir: Option<&Path>,
) -> Result<EmbeddedNnReport> {
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    extract_embedded_nn_weights_bytes(&path.display().to_string(), &raw, out_dir)
}

// ============================================================================
// 2. Robotics Bus, Sensor Fusion & Dual-Core Control Profiler (`cuts robotics-inspect`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedRoboticsComponent {
    pub category: String,
    pub name: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamixelProtocol2Evidence {
    pub detected: bool,
    pub header_packet_hits: usize,
    pub sync_read_or_write_detected: bool,
    pub servo_models: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualCoreControlProfile {
    pub freertos_pinned_cores_detected: bool,
    pub control_rate_hints: Vec<String>,
    pub baudrate_hints: Vec<String>,
    pub task_and_subsystem_hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoboticsInspectReport {
    pub status: String,
    pub input_path: String,
    pub file_bytes: usize,
    pub detected_chip: String,
    pub robot_archetype: String,
    pub dynamixel_protocol_2: DynamixelProtocol2Evidence,
    pub actuator_buses: Vec<DetectedRoboticsComponent>,
    pub sensors_and_imus: Vec<DetectedRoboticsComponent>,
    pub rc_and_telemetry_protocols: Vec<DetectedRoboticsComponent>,
    pub dual_core_control: DualCoreControlProfile,
    pub embedded_nn_summary: EmbeddedNnReport,
}

/// Inspect a robotics / humanoid / drone / smart-car MCU firmware and produce a complete
/// architecture map: Cores/Tasks -> Sensors (IMU/ToF/Encoders) -> RL/Gait Policy -> Actuator Buses.
pub fn inspect_robotics_firmware_bytes(
    input_label: &str,
    raw: &[u8],
) -> Result<RoboticsInspectReport> {
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_ROBOTICS_INPUT_BYTES,
        "robotics firmware size {} out of range",
        raw.len()
    );
    let nn = extract_embedded_nn_weights_bytes(input_label, raw, None)?;
    let (joined_lower, all_strings) = extract_ascii_joined_lower(raw);

    // 1. Binary-level Dynamixel Protocol 2.0 packet frame scan (`FF FF FD 00 ID LEN_L LEN_H INST`)
    // Require a valid Protocol 2.0 packet structure (`len in 3..=64` and valid instruction opcode)
    // to prevent accidental 4-byte matches inside random flash/audio data.
    let dxl_header_hits = raw
        .windows(8)
        .filter(|w| {
            if w[0..4] != [0xFF, 0xFF, 0xFD, 0x00] {
                return false;
            }
            let pkt_len = u16::from_le_bytes([w[5], w[6]]);
            let inst = w[7];
            (3..=64).contains(&pkt_len)
                && matches!(inst, 0x01..=0x08 | 0x55 | 0x82 | 0x83 | 0x92 | 0x93)
        })
        .count();
    let dxl_sync = joined_lower.contains("sync_read")
        || joined_lower.contains("sync_write")
        || joined_lower.contains("dynamixel_bus")
        || raw.windows(8).any(|w| {
            w[0..4] == [0xFF, 0xFF, 0xFD, 0x00]
                && (3..=64).contains(&u16::from_le_bytes([w[5], w[6]]))
                && matches!(w[7], 0x82 | 0x83)
        });
    let mut dxl_models = Vec::new();
    for m in ["xl330", "xl430", "xm430", "xm540", "xh430", "ax-12", "mx-28", "dynamixel"] {
        if joined_lower.contains(m) {
            dxl_models.push(m.to_ascii_uppercase());
        }
    }
    let dxl_detected = !dxl_models.is_empty()
        || (dxl_header_hits > 0 && (dxl_sync || joined_lower.contains("servo") && dxl_header_hits >= 2));
    let dynamixel_protocol_2 = DynamixelProtocol2Evidence {
        detected: dxl_detected,
        header_packet_hits: dxl_header_hits,
        sync_read_or_write_detected: dxl_sync,
        servo_models: dxl_models,
    };

    // 2. Actuator buses
    let actuator_rules: &[(&str, &str, &[&str])] = &[
        ("smart_serial_servo", "Dynamixel Protocol 2.0 (XL330/XM430)", &["dynamixel", "xl330", "xl430", "xm430", "sync_write", "torque_enable", "goal_position"]),
        ("smart_serial_servo", "Feetech / STS / SCS Serial Servo", &["sts3215", "feetech", "sms_sts", "scservo"]),
        ("smart_serial_servo", "Hiwonder / LewanSoul Bus Servo", &["hiwonder", "lewansoul", "lx-16a", "lobot"]),
        ("can_foc_actuator", "CAN / TWAI Brushless FOC (ODrive / CyberGear / Unitree / VESC)", &["twai_", "odrive", "cybergear", "unitree", "vesc", "gm6020", "m3508", "mit_cheetah"]),
        ("pwm_servo", "PWM / LEDC Servo & Bipedal Oscillator (Otto / SG90 / PCA9685)", &["ledc_", "oscillator", "otto_controller", "ottoninja", "pca9685", "mcpwm", "servo"]),
        ("dc_motor_hbridge", "DC Motor H-Bridge / Robot Car Chassis", &["chassis", "l298n", "drv8833", "tb6612", "motor_speed", "monter"]),
    ];
    let mut actuator_buses = Vec::new();
    for &(cat, name, markers) in actuator_rules {
        let mut ev: Vec<String> = markers
            .iter()
            .filter(|m| joined_lower.contains(**m))
            .map(|m| (*m).to_owned())
            .collect();
        if name.starts_with("Dynamixel") && dxl_header_hits > 0 {
            ev.push(format!("packet_hdr_FFFFFD00(x{dxl_header_hits})"));
        }
        if !ev.is_empty() {
            actuator_buses.push(DetectedRoboticsComponent {
                category: cat.to_owned(),
                name: name.to_owned(),
                evidence: ev,
            });
        }
    }

    // 3. Sensors & IMUs
    let sensor_rules: &[(&str, &str, &[&str])] = &[
        ("imu", "InvenSense MPU6050 / MPU6500 / MPU9250", &["mpu6050", "mpu6500", "mpu9250"]),
        ("imu", "TDK ICM42688 / ICM20948 / ICM42670", &["icm42688", "icm20948", "icm42670"]),
        ("imu", "Bosch BMI088 / BMI270 / BNO055 / BNO085", &["bmi088", "bmi270", "bmi160", "bno055", "bno085"]),
        ("imu", "QST QMI8658 / ST LSM6DSO IMU", &["qmi8658", "lsm6dso", "lsm6ds3", "gyro_rate", "gravity_vec"]),
        ("range_tof", "Time-of-Flight Laser (VL53L0X / VL53L1X) & Ultrasonic", &["vl53l0x", "vl53l1x", "hc-sr04", "tof_sensor", "ultrasonic"]),
        ("encoder", "Magnetic Joint Encoder (AS5600 / MT6701)", &["as5600", "mt6701", "present_velocity", "joint_pos"]),
        ("power", "Current / Battery Monitor (INA219 / INA226 / ADC)", &["ina219", "ina226", "battery_get_level", "adc_oneshot"]),
    ];
    let mut sensors_and_imus = Vec::new();
    for &(cat, name, markers) in sensor_rules {
        let ev: Vec<String> = markers
            .iter()
            .filter(|m| joined_lower.contains(**m))
            .map(|m| (*m).to_owned())
            .collect();
        if !ev.is_empty() {
            sensors_and_imus.push(DetectedRoboticsComponent {
                category: cat.to_owned(),
                name: name.to_owned(),
                evidence: ev,
            });
        }
    }

    // 4. RC & Telemetry protocols
    let proto_rules: &[(&str, &str, &[&str])] = &[
        ("rc_link", "ExpressLRS / CRSF / SBUS / iBUS RC", &["crsf", "sbus", "ibus", "elrs"]),
        ("telemetry", "MAVLink / Drone Telemetry", &["mavlink", "heartbeat", "attitude_quaternion"]),
        ("wireless", "ESP-NOW Low-Latency Robot Control", &["esp_now", "espnow"]),
        ("robotics_mw", "ROS 2 / micro-ROS", &["microros", "rcl_init", "rclc_"]),
        ("ai_agent_mcp", "Xiaozhi AI Voice / MCP Robot Control", &["self.otto.", "self.chassis.", "self.camera.", "\"type\":\"mcp\""]),
    ];
    let mut rc_and_telemetry = Vec::new();
    for &(cat, name, markers) in proto_rules {
        let ev: Vec<String> = markers
            .iter()
            .filter(|m| joined_lower.contains(**m))
            .map(|m| (*m).to_owned())
            .collect();
        if !ev.is_empty() {
            rc_and_telemetry.push(DetectedRoboticsComponent {
                category: cat.to_owned(),
                name: name.to_owned(),
                evidence: ev,
            });
        }
    }

    // 5. Dual-Core Real-Time Control Profile
    let pinned_cores = joined_lower.contains("xtaskcreatepinnedtocore")
        || (joined_lower.contains("core 0") && joined_lower.contains("core 1"))
        || joined_lower.contains("imu.cpp");
    let mut rate_hints = Vec::new();
    for (pat, label) in [
        ("1000hz", "1 kHz (1 ms IMU loop)"),
        ("1khz", "1 kHz (1 ms IMU loop)"),
        ("500hz", "500 Hz (2 ms loop)"),
        ("200hz", "200 Hz (5 ms loop)"),
        ("100hz", "100 Hz (10 ms loop)"),
        ("50hz", "50 Hz (20 ms RL policy / servo tick)"),
        ("20ms", "50 Hz (20 ms RL policy / servo tick)"),
    ] {
        if joined_lower.contains(pat) && !rate_hints.contains(&label.to_owned()) {
            rate_hints.push(label.to_owned());
        }
    }
    let mut baud_hints = Vec::new();
    for b in ["4000000", "2000000", "1000000", "921600", "460800", "115200"] {
        if joined_lower.contains(b) {
            baud_hints.push(format!("{b} bps"));
        }
    }
    let mut task_hints = BTreeSet::new();
    for s in &all_strings {
        let sl = s.to_ascii_lowercase();
        if (sl.contains("_task")
            || sl.contains("imu_task")
            || sl.contains("policy_task")
            || sl.contains("servo_task")
            || sl.contains("control_loop")
            || sl.contains("action_task")
            || sl.contains("walk_policy")
            || sl.contains("getup_policy"))
            && s.len() <= 64
            && task_hints.len() < 24
        {
            task_hints.insert(s.clone());
        }
    }

    let robot_archetype = if dxl_detected && !nn.weight_blocks.is_empty() {
        "RL-Controlled Humanoid / Quadruped Robot (Dynamixel 2.0 + Embedded Policy)".to_owned()
    } else if dxl_detected {
        "Multi-DOF Smart-Servo Robot (Dynamixel Protocol 2.0)".to_owned()
    } else if actuator_buses.iter().any(|a| a.name.contains("CAN / TWAI")) {
        "High-Torque FOC / CAN Actuator Robot".to_owned()
    } else if actuator_buses.iter().any(|a| a.name.contains("Otto")) {
        "Bipedal AI Voice / PWM Servo Robot (Otto / OttoNinja)".to_owned()
    } else if actuator_buses.iter().any(|a| a.name.contains("H-Bridge")) {
        "Wheeled Mobile Robot Car / Chassis".to_owned()
    } else if !nn.tflite_models.is_empty() || !nn.weight_blocks.is_empty() {
        "Edge-AI Embedded Neural Device".to_owned()
    } else {
        "General Embedded IoT / MCU Device".to_owned()
    };

    Ok(RoboticsInspectReport {
        status: "ok".to_owned(),
        input_path: input_label.to_owned(),
        file_bytes: raw.len(),
        detected_chip: nn.detected_chip.clone(),
        robot_archetype,
        dynamixel_protocol_2,
        actuator_buses,
        sensors_and_imus,
        rc_and_telemetry_protocols: rc_and_telemetry,
        dual_core_control: DualCoreControlProfile {
            freertos_pinned_cores_detected: pinned_cores,
            control_rate_hints: rate_hints,
            baudrate_hints: baud_hints,
            task_and_subsystem_hints: task_hints.into_iter().collect(),
        },
        embedded_nn_summary: nn,
    })
}

pub fn inspect_robotics_firmware_path(
    path: &Path,
    out_path: Option<&Path>,
) -> Result<RoboticsInspectReport> {
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let rep = inspect_robotics_firmware_bytes(&path.display().to_string(), &raw)?;
    if let Some(dest) = out_path {
        if let Some(p) = dest.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        fs::write(dest, serde_json::to_string_pretty(&rep)?)?;
    }
    Ok(rep)
}

/// Scan quantized `int8` RL/TinyML weight tensors (`>= 512` bytes, zero-centered Gaussian-like
/// signed int8 distribution, std in 15..=85, non-ASCII, non-overlapping with float32 blocks).
fn scan_i8_weight_blocks(
    bytes: &[u8],
    ranges: &[(usize, usize)],
    f32_blocks: &[EmbeddedWeightBlock],
) -> Vec<EmbeddedWeightBlock> {
    let mut out = Vec::new();
    const WIN: usize = 512;
    let overlaps_f32 = |s: usize, e: usize| -> bool {
        f32_blocks
            .iter()
            .any(|b| s < b.file_offset + b.bytes_len && e > b.file_offset)
    };
    for &(r_start, r_end) in ranges {
        let end = r_end.min(bytes.len());
        let mut pos = (r_start + 3) & !3;
        while pos + WIN <= end && out.len() < 16 {
            if overlaps_f32(pos, pos + WIN) {
                pos += 256;
                continue;
            }
            let slice = &bytes[pos..pos + WIN];
            let mut sum = 0.0f64;
            let mut sum_sq = 0.0f64;
            let mut ascii_cnt = 0usize;
            let mut neg_cnt = 0usize;
            let mut pos_cnt = 0usize;
            let mut extreme_cnt = 0usize;
            let mut min_v = 127i8;
            let mut max_v = -128i8;
            for &b in slice {
                let v = b as i8;
                if (0x20..=0x7E).contains(&b) {
                    ascii_cnt += 1;
                }
                if v < 0 {
                    neg_cnt += 1;
                } else if v > 0 {
                    pos_cnt += 1;
                }
                if v.unsigned_abs() >= 120 {
                    extreme_cnt += 1;
                }
                min_v = min_v.min(v);
                max_v = max_v.max(v);
                sum += f64::from(v);
                sum_sq += f64::from(v) * f64::from(v);
            }
            let mean = sum / WIN as f64;
            let std_dev = (sum_sq / WIN as f64 - mean * mean).max(0.0).sqrt();
            // Quantized Gaussian int8 weights: centered near 0, balanced +/- signs,
            // moderate std (15..=65, avoiding uniform random compressed data ~74 & ASCII text),
            // and low extreme saturation (<12%).
            if ascii_cnt < WIN / 2
                && neg_cnt >= WIN / 4
                && pos_cnt >= WIN / 4
                && mean.abs() <= 8.0
                && (15.0..=62.0).contains(&std_dev)
                && extreme_cnt < WIN / 8
            {
                let sample_first_8: Vec<f32> = slice[..8].iter().map(|&b| f32::from(b as i8)).collect();
                out.push(EmbeddedWeightBlock {
                    index: out.len(),
                    file_offset: pos,
                    file_offset_hex: format!("0x{pos:x}"),
                    dtype: "int8".to_owned(),
                    element_count: WIN,
                    bytes_len: WIN,
                    min_val: f32::from(min_v),
                    max_val: f32::from(max_v),
                    mean: (mean as f32 * 100.0).round() / 100.0,
                    std_dev: (std_dev as f32 * 100.0).round() / 100.0,
                    inferred_role: "quantized_rl_or_tinyml_weights_i8".to_owned(),
                    candidate_shapes: infer_candidate_mlp_shapes(WIN),
                    sample_first_8,
                });
                pos += WIN;
                continue;
            }
            pos += 256;
        }
    }
    out
}

// ============================================================================
// 3. Real Robotics Binary Protocol Packet Dissector (`cuts robotics-packet`)
//    Dynamixel Protocol 2.0 (CRC-16-IBM), MAVLink v1/v2 (CRC-16/MCRF4XX), CRSF (CRC-8 DVB-S2)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedRoboticsPacket {
    pub protocol: String,
    pub offset: usize,
    pub length: usize,
    pub crc_valid: bool,
    pub summary: String,
    pub fields: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoboticsPacketReport {
    pub status: String,
    pub input_bytes: usize,
    pub packets_decoded: usize,
    pub valid_crc_count: usize,
    pub packets: Vec<DecodedRoboticsPacket>,
}

/// Official Robotis Dynamixel Protocol 2.0 CRC-16-IBM (poly 0x8005, init 0x0000).
pub fn dynamixel_crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x8005;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// MAVLink X.25 / MCRF4XX CRC-16 (poly 0x1021 reflected = 0x8408, init 0xFFFF).
pub fn mavlink_crc16(data: &[u8], crc_extra: Option<u8>) -> u16 {
    let mut crc = 0xFFFFu16;
    let feed = |crc: &mut u16, byte: u8| {
        let mut tmp = byte ^ (*crc as u8);
        tmp ^= tmp << 4;
        *crc = (*crc >> 8)
            ^ (u16::from(tmp) << 8)
            ^ (u16::from(tmp) << 3)
            ^ (u16::from(tmp) >> 4);
    };
    for &b in data {
        feed(&mut crc, b);
    }
    if let Some(ex) = crc_extra {
        feed(&mut crc, ex);
    }
    crc
}

/// CRSF (ExpressLRS / TBS Crossfire) CRC-8 DVB-S2 (poly 0xD5, init 0x00).
pub fn crsf_crc8(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0xD5;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn dxl_instruction_name(inst: u8) -> &'static str {
    match inst {
        0x01 => "PING",
        0x02 => "READ",
        0x03 => "WRITE",
        0x04 => "REG_WRITE",
        0x05 => "ACTION",
        0x06 => "FACTORY_RESET",
        0x08 => "REBOOT",
        0x55 => "STATUS_RETURN",
        0x82 => "SYNC_READ",
        0x83 => "SYNC_WRITE",
        0x92 => "BULK_READ",
        0x93 => "BULK_WRITE",
        _ => "UNKNOWN",
    }
}

fn dxl_xl330_reg_name(addr: u16) -> &'static str {
    match addr {
        0 => "Model_Number",
        7 => "ID",
        8 => "Baud_Rate",
        11 => "Operating_Mode",
        64 => "Torque_Enable",
        65 => "LED",
        100 => "Goal_PWM",
        102 => "Goal_Current",
        104 => "Goal_Velocity",
        116 => "Goal_Position",
        124 => "Present_PWM",
        126 => "Present_Current",
        128 => "Present_Velocity",
        132 => "Present_Position",
        144 => "Present_Input_Voltage",
        146 => "Present_Temperature",
        _ => "Custom_Register",
    }
}

fn mavlink_msg_info(msgid: u32) -> (&'static str, Option<u8>) {
    match msgid {
        0 => ("HEARTBEAT", Some(50)),
        1 => ("SYS_STATUS", Some(124)),
        11 => ("SET_MODE", Some(89)),
        30 => ("ATTITUDE", Some(39)),
        33 => ("GLOBAL_POSITION_INT", Some(104)),
        76 => ("COMMAND_LONG", Some(152)),
        77 => ("COMMAND_ACK", Some(143)),
        _ => ("MAVLINK_MSG", None),
    }
}

/// Decode Dynamixel Protocol 2.0, MAVLink v1/v2, and CRSF (ExpressLRS) binary frames from a byte stream.
pub fn decode_robotics_packets_bytes(
    bytes: &[u8],
    protocol_filter: &str,
) -> RoboticsPacketReport {
    let filt = protocol_filter.to_ascii_lowercase();
    let allow_dxl = filt == "auto" || filt == "dynamixel";
    let allow_mav = filt == "auto" || filt == "mavlink";
    let allow_crsf = filt == "auto" || filt == "crsf";

    let mut packets = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() && packets.len() < 128 {
        // 1. Dynamixel Protocol 2.0: `FF FF FD 00 ID LEN_L LEN_H INST [PARAMS...] CRC_L CRC_H`
        if allow_dxl
            && pos + 10 <= bytes.len()
            && bytes[pos..pos + 4] == [0xFF, 0xFF, 0xFD, 0x00]
        {
            let id = bytes[pos + 4];
            let pkt_len = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;
            let total = 7usize.saturating_add(pkt_len);
            if pkt_len >= 3 && pos + total <= bytes.len() {
                let inst = bytes[pos + 7];
                let crc_stored = u16::from_le_bytes([bytes[pos + total - 2], bytes[pos + total - 1]]);
                let crc_calc = dynamixel_crc16(&bytes[pos..pos + total - 2]);
                let crc_ok = crc_stored == crc_calc;
                let params = &bytes[pos + 8..pos + total - 2];
                let (reg_addr, reg_name) = if params.len() >= 2
                    && matches!(inst, 0x02 | 0x03 | 0x04 | 0x82 | 0x83)
                {
                    let a = u16::from_le_bytes([params[0], params[1]]);
                    (Some(a), Some(dxl_xl330_reg_name(a)))
                } else {
                    (None, None)
                };
                let inst_name = dxl_instruction_name(inst);
                let summary = match (reg_addr, reg_name) {
                    (Some(a), Some(rn)) => format!(
                        "DXL2 id={id} {inst_name} reg={a}({rn}) crc={}",
                        if crc_ok { "OK" } else { "BAD" }
                    ),
                    _ => format!(
                        "DXL2 id={id} {inst_name} params={}B crc={}",
                        params.len(),
                        if crc_ok { "OK" } else { "BAD" }
                    ),
                };
                packets.push(DecodedRoboticsPacket {
                    protocol: "dynamixel_v2".to_owned(),
                    offset: pos,
                    length: total,
                    crc_valid: crc_ok,
                    summary,
                    fields: serde_json::json!({
                        "servo_id": id,
                        "instruction": inst_name,
                        "instruction_hex": format!("0x{inst:02x}"),
                        "register_addr": reg_addr,
                        "register_name": reg_name,
                        "param_len": params.len(),
                        "crc_stored": format!("0x{crc_stored:04x}"),
                        "crc_computed": format!("0x{crc_calc:04x}"),
                    }),
                });
                pos += total;
                continue;
            }
        }

        // 2. MAVLink v1 (`0xFE`) & v2 (`0xFD`)
        if allow_mav && (bytes[pos] == 0xFE || bytes[pos] == 0xFD) {
            let is_v2 = bytes[pos] == 0xFD;
            let hdr_len = if is_v2 { 10usize } else { 6usize };
            if pos + hdr_len + 2 <= bytes.len() {
                let pay_len = usize::from(bytes[pos + 1]);
                let total = hdr_len + pay_len + 2;
                if pos + total <= bytes.len() {
                    let (seq, sysid, compid, msgid) = if is_v2 {
                        (
                            bytes[pos + 4],
                            bytes[pos + 5],
                            bytes[pos + 6],
                            u32::from(bytes[pos + 7])
                                | (u32::from(bytes[pos + 8]) << 8)
                                | (u32::from(bytes[pos + 9]) << 16),
                        )
                    } else {
                        (
                            bytes[pos + 2],
                            bytes[pos + 3],
                            bytes[pos + 4],
                            u32::from(bytes[pos + 5]),
                        )
                    };
                    let (mname, extra) = mavlink_msg_info(msgid);
                    let crc_stored =
                        u16::from_le_bytes([bytes[pos + total - 2], bytes[pos + total - 1]]);
                    let crc_calc = mavlink_crc16(&bytes[pos + 1..pos + total - 2], extra);
                    let crc_ok = crc_stored == crc_calc;
                    if crc_ok || filt == "mavlink" {
                        packets.push(DecodedRoboticsPacket {
                            protocol: if is_v2 { "mavlink_v2" } else { "mavlink_v1" }.to_owned(),
                            offset: pos,
                            length: total,
                            crc_valid: crc_ok,
                            summary: format!(
                                "MAVLink{} sys={sysid} comp={compid} msg={msgid}({mname}) crc={}",
                                if is_v2 { "v2" } else { "v1" },
                                if crc_ok { "OK" } else { "BAD" }
                            ),
                            fields: serde_json::json!({
                                "seq": seq,
                                "sysid": sysid,
                                "compid": compid,
                                "msgid": msgid,
                                "msg_name": mname,
                                "payload_len": pay_len,
                                "crc_stored": format!("0x{crc_stored:04x}"),
                                "crc_computed": format!("0x{crc_calc:04x}"),
                            }),
                        });
                        pos += total;
                        continue;
                    }
                }
            }
        }

        // 3. CRSF (ExpressLRS / Crossfire): `[0xC8|0xEE] [LEN] [TYPE] [PAYLOAD...] [CRC8]`
        if allow_crsf && matches!(bytes[pos], 0xC8 | 0xEE) && pos + 4 <= bytes.len() {
            let flen = usize::from(bytes[pos + 1]);
            let total = 2 + flen;
            if (2..=62).contains(&flen) && pos + total <= bytes.len() {
                let ftype = bytes[pos + 2];
                let crc_stored = bytes[pos + total - 1];
                let crc_calc = crsf_crc8(&bytes[pos + 2..pos + total - 1]);
                let crc_ok = crc_stored == crc_calc;
                if crc_ok || filt == "crsf" {
                    let mut channels_16 = Vec::new();
                    if ftype == 0x16 && flen == 24 {
                        // Unpack 16 x 11-bit RC channels from 22 payload bytes
                        let pay = &bytes[pos + 3..pos + 25];
                        let mut bit_off = 0usize;
                        for _ in 0..16 {
                            let b_idx = bit_off / 8;
                            let shift = bit_off % 8;
                            let v = (u32::from(pay[b_idx])
                                | (u32::from(*pay.get(b_idx + 1).unwrap_or(&0)) << 8)
                                | (u32::from(*pay.get(b_idx + 2).unwrap_or(&0)) << 16))
                                >> shift;
                            channels_16.push((v & 0x7FF) as u16);
                            bit_off += 11;
                        }
                    }
                    let tname = match ftype {
                        0x16 => "RC_CHANNELS_PACKED",
                        0x14 => "LINK_STATISTICS",
                        0x08 => "BATTERY_SENSOR",
                        0x02 => "GPS",
                        0x1E => "ATTITUDE",
                        _ => "CRSF_FRAME",
                    };
                    packets.push(DecodedRoboticsPacket {
                        protocol: "crsf".to_owned(),
                        offset: pos,
                        length: total,
                        crc_valid: crc_ok,
                        summary: format!(
                            "CRSF {tname} (0x{ftype:02x}) len={flen} crc={}",
                            if crc_ok { "OK" } else { "BAD" }
                        ),
                        fields: serde_json::json!({
                            "addr_hex": format!("0x{:02x}", bytes[pos]),
                            "frame_type": tname,
                            "frame_type_hex": format!("0x{ftype:02x}"),
                            "channels_16": if channels_16.is_empty() { serde_json::Value::Null } else { serde_json::json!(channels_16) },
                            "crc_stored": format!("0x{crc_stored:02x}"),
                            "crc_computed": format!("0x{crc_calc:02x}"),
                        }),
                    });
                    pos += total;
                    continue;
                }
            }
        }
        pos += 1;
    }

    let valid_crc_count = packets.iter().filter(|p| p.crc_valid).count();
    RoboticsPacketReport {
        status: "ok".to_owned(),
        input_bytes: bytes.len(),
        packets_decoded: packets.len(),
        valid_crc_count,
        packets,
    }
}

/// Decode robotics packets from either a raw binary capture file path OR a hex string (`"fffffd00..."`).
pub fn decode_robotics_packets_input(
    input: &str,
    protocol: &str,
) -> Result<RoboticsPacketReport> {
    let p = Path::new(input);
    let bytes = if p.is_file() {
        fs::read(p).with_context(|| format!("reading {}", p.display()))?
    } else {
        let cleaned: String = input.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        ensure!(
            cleaned.len() >= 8 && cleaned.len().is_multiple_of(2),
            "input is neither an existing file nor a valid even-length hex packet string"
        );
        let mut out = Vec::with_capacity(cleaned.len() / 2);
        for chunk in cleaned.as_bytes().chunks_exact(2) {
            let s = std::str::from_utf8(chunk)?;
            out.push(u8::from_str_radix(s, 16)?);
        }
        out
    };
    Ok(decode_robotics_packets_bytes(&bytes, protocol))
}

//! Safe Developer Hardware Bridge (`cuts hw-probe`, `cuts hw-dump`, `cuts hw-flash`, MCP `probe_hardware_bridge`).
//!
//! Orchestrates standard open-source flashing & debugging tools (`esptool`, `probe-rs`,
//! `openocd`, `stm32flash`, `avrdude`, `pio`, `ffmpeg`) for **unlocked developer and
//! user-owned boards** over USB-UART / SWD / JTAG.
//!
//! Security & safety invariants:
//! - Direct `std::process::Command` execution with strict argument validation (NEVER invokes a shell).
//! - Never emits readout-protection bypasses, voltage glitching, or lock-defeat flags.
//! - `hw-flash` defaults to `--dry-run` unless explicit `--confirm` is passed.
//! - 100% safe Rust (`unsafe_code = "deny"`). Zero new external crates.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostToolStatus {
    pub name: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_line: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProbeReport {
    pub status: String,
    pub os: String,
    pub tools: Vec<HostToolStatus>,
    pub serial_ports: Vec<String>,
    pub recommended_workflows: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareCommandPlan {
    pub status: String,
    pub operation: String,
    pub tool: String,
    pub dry_run: bool,
    pub program: String,
    pub args: Vec<String>,
    pub command_preview: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_tail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_tail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconstruct_summary: Option<serde_json::Value>,
}

fn check_tool_version(program: &str, args: &[&str]) -> (bool, Option<String>) {
    match Command::new(program).args(args).output() {
        Ok(out) => {
            let combined = if !out.stdout.is_empty() {
                String::from_utf8_lossy(&out.stdout).into_owned()
            } else {
                String::from_utf8_lossy(&out.stderr).into_owned()
            };
            let first = combined
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(|l| l.chars().take(120).collect());
            (out.status.success() || first.is_some(), first)
        }
        Err(_) => (false, None),
    }
}

fn detect_serial_ports() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "[System.IO.Ports.SerialPort]::GetPortNames()",
            ])
            .output()
            && out.status.success()
        {
            return String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect();
        }
        Vec::new()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut ports = Vec::new();
        if let Ok(rd) = fs::read_dir("/dev") {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with("ttyUSB")
                    || name.starts_with("ttyACM")
                    || name.starts_with("cu.usb")
                    || name.starts_with("cu.SLAB")
                {
                    ports.push(format!("/dev/{name}"));
                }
            }
        }
        ports.sort();
        ports
    }
}

/// Read-only probe of installed MCU/IoT host tools and visible serial/USB ports.
pub fn probe_hardware_bridge() -> HardwareProbeReport {
    let probes: &[(&str, &str, &[&str])] = &[
        ("esptool", "esptool", &["version"]),
        ("esptool.py", "esptool.py", &["version"]),
        ("probe-rs", "probe-rs", &["--version"]),
        ("openocd", "openocd", &["--version"]),
        ("stm32flash", "stm32flash", &["-h"]),
        ("avrdude", "avrdude", &["-?"]),
        ("pio", "pio", &["--version"]),
        ("ffmpeg", "ffmpeg", &["-version"]),
    ];
    let tools: Vec<HostToolStatus> = probes
        .iter()
        .map(|&(name, prog, args)| {
            let (available, version_line) = check_tool_version(prog, args);
            HostToolStatus {
                name: name.to_owned(),
                available,
                version_line,
            }
        })
        .collect();
    let serial_ports = detect_serial_ports();
    HardwareProbeReport {
        status: "ok".to_owned(),
        os: std::env::consts::OS.to_owned(),
        tools,
        serial_ports,
        recommended_workflows: vec![
            "ESP32/S3/C3 dump + auto-reconstruct: cuts hw-dump --tool esptool --port COM3 --chip esp32s3 --offset 0x0 --size 0x400000 --out flash.bin --auto-reconstruct ./rebuilt --confirm".to_owned(),
            "ESP32/S3 asset flash (dry-run default): cuts hw-flash --tool esptool --port COM3 --chip esp32s3 --offset 0x800000 --input configured_assets.bin".to_owned(),
            "STM32/nRF52 SWD flash dump: cuts hw-dump --tool probe-rs --chip STM32F401CCUx --offset 0x08000000 --size 0x40000 --out stm32.bin --confirm".to_owned(),
        ],
    }
}

pub fn validate_hw_token(label: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= 64,
        "invalid {label} length: '{value}'"
    );
    ensure!(
        value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':')),
        "unsafe characters in {label}: '{value}'"
    );
    Ok(())
}

pub fn parse_hex_or_dec_u64(s: &str) -> Result<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).with_context(|| format!("invalid hex number: {s}"))
    } else {
        t.parse::<u64>()
            .with_context(|| format!("invalid integer: {s}"))
    }
}

fn tail_lines(bytes: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = s.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(24);
    Some(lines[start..].join("\n"))
}

pub struct HwDumpParams {
    pub tool: String,
    pub port: Option<String>,
    pub chip: String,
    pub baud: u32,
    pub offset: u64,
    pub size: u64,
    pub out_path: PathBuf,
    pub auto_reconstruct: Option<PathBuf>,
    pub confirm: bool,
}

/// Build and optionally execute a validated flash read command for an unlocked developer board.
pub fn run_hw_dump(params: &HwDumpParams) -> Result<HardwareCommandPlan> {
    validate_hw_token("tool", &params.tool)?;
    validate_hw_token("chip", &params.chip)?;
    if let Some(ref p) = params.port {
        validate_hw_token("port", p)?;
    }
    ensure!(
        (9600..=2_000_000).contains(&params.baud),
        "baud rate {} out of supported range (9600..=2000000)",
        params.baud
    );
    ensure!(
        params.size > 0 && params.size <= 64 * 1024 * 1024,
        "dump size {} out of range (1..=64 MiB)",
        params.size
    );

    let tool_lc = params.tool.to_ascii_lowercase();
    let out_str = params.out_path.display().to_string();
    let off_hex = format!("0x{:x}", params.offset);
    let sz_hex = format!("0x{:x}", params.size);

    let (program, args): (String, Vec<String>) = match tool_lc.as_str() {
        "esptool" | "esptool.py" => {
            let port = params
                .port
                .as_deref()
                .context("--port (e.g. COM3 or /dev/ttyUSB0) is required for esptool")?;
            (
                tool_lc.clone(),
                vec![
                    "--chip".into(),
                    params.chip.clone(),
                    "--port".into(),
                    port.to_owned(),
                    "--baud".into(),
                    params.baud.to_string(),
                    "read_flash".into(),
                    off_hex,
                    sz_hex,
                    out_str.clone(),
                ],
            )
        }
        "probe-rs" => (
            "probe-rs".into(),
            vec![
                "read".into(),
                "--chip".into(),
                params.chip.clone(),
                "b8".into(),
                off_hex,
                params.size.to_string(),
            ],
        ),
        "stm32flash" => {
            let port = params
                .port
                .as_deref()
                .context("--port is required for stm32flash")?;
            (
                "stm32flash".into(),
                vec![
                    "-b".into(),
                    params.baud.to_string(),
                    "-r".into(),
                    out_str.clone(),
                    port.to_owned(),
                ],
            )
        }
        "avrdude" => {
            let port = params
                .port
                .as_deref()
                .context("--port is required for avrdude")?;
            (
                "avrdude".into(),
                vec![
                    "-p".into(),
                    params.chip.clone(),
                    "-c".into(),
                    "arduino".into(),
                    "-P".into(),
                    port.to_owned(),
                    "-b".into(),
                    params.baud.to_string(),
                    "-U".into(),
                    format!("flash:r:{out_str}:r"),
                ],
            )
        }
        other => bail!(
            "unsupported hardware tool '{other}' (supported: esptool, esptool.py, probe-rs, stm32flash, avrdude)"
        ),
    };

    let preview = format!("{program} {}", args.join(" "));
    if !params.confirm {
        return Ok(HardwareCommandPlan {
            status: "dry_run".to_owned(),
            operation: "hw_dump".to_owned(),
            tool: tool_lc,
            dry_run: true,
            program,
            args,
            command_preview: preview,
            exit_code: None,
            stdout_tail: None,
            stderr_tail: None,
            output_path: Some(out_str),
            reconstruct_summary: None,
        });
    }

    if let Some(p) = params.out_path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    let output = Command::new(&program)
        .args(&args)
        .output()
        .with_context(|| format!("failed to execute '{program}' (is it installed on PATH?)"))?;
    let code = output.status.code().unwrap_or(-1);

    let mut rec_summary = None;
    if output.status.success()
        && let Some(ref rec_dir) = params.auto_reconstruct
        && params.out_path.is_file()
        && let Ok(rep) = crate::mcu_reconstruct::reconstruct_mcu_firmware(
            &params.out_path,
            Some("auto"),
            Some(rec_dir),
            32,
        )
    {
        rec_summary = Some(serde_json::json!({
            "chip": rep.detected_chip,
            "arch": rep.detected_arch,
            "discovered": rep.total_discovered_functions,
            "decompiled": rep.decompiled_functions_count,
            "complete": rep.complete_functions_count,
            "svd_hits": rep.total_svd_annotations,
        }));
    }

    Ok(HardwareCommandPlan {
        status: if output.status.success() {
            "ok".to_owned()
        } else {
            "failed".to_owned()
        },
        operation: "hw_dump".to_owned(),
        tool: tool_lc,
        dry_run: false,
        program,
        args,
        command_preview: preview,
        exit_code: Some(code),
        stdout_tail: tail_lines(&output.stdout),
        stderr_tail: tail_lines(&output.stderr),
        output_path: Some(out_str),
        reconstruct_summary: rec_summary,
    })
}

pub struct HwFlashParams {
    pub tool: String,
    pub port: Option<String>,
    pub chip: String,
    pub baud: u32,
    pub offset: u64,
    pub input_path: PathBuf,
    pub confirm: bool,
}

/// Build and optionally execute a validated flash write command for an unlocked developer board.
/// Defaults to `dry_run` unless `confirm == true`.
pub fn run_hw_flash(params: &HwFlashParams) -> Result<HardwareCommandPlan> {
    validate_hw_token("tool", &params.tool)?;
    validate_hw_token("chip", &params.chip)?;
    if let Some(ref p) = params.port {
        validate_hw_token("port", p)?;
    }
    ensure!(
        params.input_path.is_file(),
        "input firmware/asset file does not exist: {}",
        params.input_path.display()
    );
    ensure!(
        (9600..=2_000_000).contains(&params.baud),
        "baud rate {} out of supported range",
        params.baud
    );

    let tool_lc = params.tool.to_ascii_lowercase();
    let in_str = params.input_path.display().to_string();
    let off_hex = format!("0x{:x}", params.offset);

    let (program, args): (String, Vec<String>) = match tool_lc.as_str() {
        "esptool" | "esptool.py" => {
            let port = params
                .port
                .as_deref()
                .context("--port (e.g. COM3 or /dev/ttyUSB0) is required for esptool")?;
            (
                tool_lc.clone(),
                vec![
                    "--chip".into(),
                    params.chip.clone(),
                    "--port".into(),
                    port.to_owned(),
                    "--baud".into(),
                    params.baud.to_string(),
                    "write_flash".into(),
                    off_hex,
                    in_str.clone(),
                ],
            )
        }
        "probe-rs" => (
            "probe-rs".into(),
            vec![
                "download".into(),
                "--chip".into(),
                params.chip.clone(),
                "--binary-format".into(),
                "bin".into(),
                "--base-address".into(),
                off_hex,
                in_str.clone(),
            ],
        ),
        "stm32flash" => {
            let port = params
                .port
                .as_deref()
                .context("--port is required for stm32flash")?;
            (
                "stm32flash".into(),
                vec![
                    "-b".into(),
                    params.baud.to_string(),
                    "-w".into(),
                    in_str.clone(),
                    "-v".into(),
                    port.to_owned(),
                ],
            )
        }
        other => bail!(
            "unsupported hardware tool '{other}' (supported: esptool, esptool.py, probe-rs, stm32flash)"
        ),
    };

    let preview = format!("{program} {}", args.join(" "));
    if !params.confirm {
        return Ok(HardwareCommandPlan {
            status: "dry_run".to_owned(),
            operation: "hw_flash".to_owned(),
            tool: tool_lc,
            dry_run: true,
            program,
            args,
            command_preview: preview,
            exit_code: None,
            stdout_tail: None,
            stderr_tail: None,
            output_path: Some(in_str),
            reconstruct_summary: None,
        });
    }

    let output = Command::new(&program)
        .args(&args)
        .output()
        .with_context(|| format!("failed to execute '{program}' (is it installed on PATH?)"))?;
    let code = output.status.code().unwrap_or(-1);

    Ok(HardwareCommandPlan {
        status: if output.status.success() {
            "ok".to_owned()
        } else {
            "failed".to_owned()
        },
        operation: "hw_flash".to_owned(),
        tool: tool_lc,
        dry_run: false,
        program,
        args,
        command_preview: preview,
        exit_code: Some(code),
        stdout_tail: tail_lines(&output.stdout),
        stderr_tail: tail_lines(&output.stderr),
        output_path: Some(in_str),
        reconstruct_summary: None,
    })
}

/// Helper to inspect if an input path looks like an existing binary file.
pub fn verify_existing_file(path: &Path) -> Result<u64> {
    let md = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(md.is_file() && md.len() > 0, "file is empty or not a regular file");
    Ok(md.len())
}

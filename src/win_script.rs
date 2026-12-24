//! Windows Automation Script Decompiler:
//! - AutoIt v3 compiled scripts (`.a3x` & PE overlay/resource `AU3!EA05` / `AU3!EA06`) -> `.au3`
//! - Packaged PowerShell (`.ps1`) & Batch (`.bat`) static wrapper/resource extractor
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Static analysis only; never executes scripts.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

pub const AU3_MAGIC: [u8; 16] = [
    0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48, 0x7D,
];
pub const MAX_WINSCRIPT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinScriptReport {
    pub status: &'static str,
    pub kind: &'static str,
    pub subtype: String,
    pub embedded_files: Vec<String>,
    pub script_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn has_au3_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 24 && bytes[..16] == AU3_MAGIC
}

pub fn find_au3_offset(bytes: &[u8]) -> Option<usize> {
    if has_au3_magic(bytes) {
        return Some(0);
    }
    bytes.windows(16).position(|w| w == AU3_MAGIC)
}

const AU3_KEYWORDS: &[&str] = &[
    "",
    "And",
    "Or",
    "Not",
    "If",
    "Then",
    "Else",
    "ElseIf",
    "EndIf",
    "While",
    "WEnd",
    "Do",
    "Until",
    "For",
    "Next",
    "To",
    "Step",
    "In",
    "ExitLoop",
    "ContinueLoop",
    "Select",
    "Case",
    "EndSelect",
    "With",
    "EndWith",
    "True",
    "False",
    "Const",
    "Local",
    "Global",
    "Dim",
    "Redim",
    "Func",
    "EndFunc",
    "Return",
    "Exit",
    "ByRef",
    "Switch",
    "EndSwitch",
    "ContinueCase",
    "Default",
    "Null",
    "Volatile",
    "Enum",
    "Static",
];

const AU3_BUILTINS: &[&str] = &[
    "Abs",
    "Asc",
    "Chr",
    "ConsoleWrite",
    "DllCall",
    "DllOpen",
    "DllStructCreate",
    "EnvGet",
    "Eval",
    "Execute",
    "FileClose",
    "FileDelete",
    "FileExists",
    "FileInstall",
    "FileOpen",
    "FileRead",
    "FileWrite",
    "GUICreate",
    "GUICtrlCreateButton",
    "GUICtrlCreateLabel",
    "GUIGetMsg",
    "GUISetState",
    "HttpSetUserAgent",
    "InetGet",
    "InetRead",
    "InputBox",
    "Int",
    "IsArray",
    "MsgBox",
    "ProcessExists",
    "RegRead",
    "RegWrite",
    "Run",
    "RunWait",
    "Send",
    "ShellExecute",
    "Sleep",
    "StringFormat",
    "StringInStr",
    "StringLeft",
    "StringLen",
    "StringMid",
    "StringReplace",
    "StringSplit",
    "StringTrimLeft",
    "UBound",
    "WinActivate",
    "WinWaitActive",
];

fn read_u32_le(b: &[u8], pos: &mut usize) -> Option<u32> {
    let s = b.get(*pos..pos.checked_add(4)?)?;
    *pos += 4;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], pos: &mut usize) -> Option<u64> {
    let s = b.get(*pos..pos.checked_add(8)?)?;
    *pos += 8;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_xor_u16_str(b: &[u8], pos: &mut usize, xor_key: u16) -> Option<String> {
    let char_count = read_u32_le(b, pos)? as usize;
    if char_count > 1_048_576 {
        return None;
    }
    let byte_len = char_count.checked_mul(2)?;
    let raw = b.get(*pos..pos.checked_add(byte_len)?)?;
    *pos += byte_len;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]) ^ xor_key)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Detokenize an AutoIt v3 binary token stream (`EA05` / `EA06`) into formatted `.au3`.
pub fn detokenize_autoit_stream(data: &[u8]) -> Result<String> {
    ensure!(data.len() >= 4, "empty AutoIt token stream");
    let mut pos = 0usize;
    let line_count = read_u32_le(data, &mut pos).unwrap_or(0) as usize;
    let mut out = String::new();
    let _ = writeln!(out, "; Decompiled AutoIt v3 Script ({line_count} lines)");

    let mut cur_line = Vec::<String>::new();
    let mut indent = 0usize;

    let flush_line = |line: &mut Vec<String>, out: &mut String, indent: &mut usize| {
        if line.is_empty() {
            return;
        }
        let text = line
            .join(" ")
            .replace(" ( ", "(")
            .replace("( ", "(")
            .replace(" )", ")")
            .replace(" , ", ", ")
            .replace(" . ", ".");
        let lower = text.to_ascii_lowercase();
        if lower.starts_with("endif")
            || lower.starts_with("wend")
            || lower.starts_with("next")
            || lower.starts_with("until")
            || lower.starts_with("endfunc")
            || lower.starts_with("endselect")
            || lower.starts_with("endswitch")
            || lower.starts_with("endwith")
            || lower.starts_with("else")
            || lower.starts_with("elseif")
            || lower.starts_with("case")
        {
            *indent = indent.saturating_sub(1);
        }
        let _ = writeln!(out, "{}{text}", "    ".repeat(*indent));
        if lower.starts_with("func ")
            || (lower.starts_with("if ") && lower.ends_with("then"))
            || lower.starts_with("else")
            || lower.starts_with("elseif")
            || lower.starts_with("while ")
            || lower.starts_with("for ")
            || lower == "do"
            || lower.starts_with("select")
            || lower.starts_with("switch ")
            || lower.starts_with("case ")
            || lower.starts_with("with ")
        {
            *indent = (*indent + 1).min(16);
        }
        line.clear();
    };

    let mut tokens_seen = 0usize;
    while pos < data.len() && tokens_seen < 500_000 {
        tokens_seen += 1;
        let op = data[pos];
        pos += 1;
        match op {
            0x00 => {
                // Keyword index (u32)
                if let Some(id) = read_u32_le(data, &mut pos) {
                    let kw = AU3_KEYWORDS.get(id as usize).copied().unwrap_or("Keyword");
                    if !kw.is_empty() {
                        cur_line.push(kw.to_owned());
                    }
                }
            }
            0x01 => {
                // Builtin function index (u32)
                if let Some(id) = read_u32_le(data, &mut pos) {
                    let name = AU3_BUILTINS
                        .get(id as usize)
                        .copied()
                        .unwrap_or("BuiltinFn");
                    cur_line.push(name.to_owned());
                }
            }
            0x05 => {
                if let Some(v) = read_u32_le(data, &mut pos) {
                    cur_line.push((v as i32).to_string());
                }
            }
            0x10 => {
                if let Some(v) = read_u64_le(data, &mut pos) {
                    cur_line.push((v as i64).to_string());
                }
            }
            0x20 => {
                if let Some(v) = read_u64_le(data, &mut pos) {
                    cur_line.push(format!("{}", f64::from_bits(v)));
                }
            }
            0x30 | 0x31 | 0x32 | 0x33 | 0x34 | 0x35 | 0x36 => {
                // AutoIt strings: u32 char_count, UTF-16LE chars XORed with (char_count as u16) in EA06
                let Some(cnt) = read_u32_le(data, &mut pos) else {
                    break;
                };
                let byte_len = match (cnt as usize).checked_mul(2) {
                    Some(v) if pos.checked_add(v).is_some_and(|e| e <= data.len()) => v,
                    _ => break,
                };
                let raw = &data[pos..pos + byte_len];
                pos += byte_len;
                let key = cnt as u16;
                let s: String = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]) ^ key)
                    .map(|u| char::from_u32(u32::from(u)).unwrap_or('?'))
                    .collect();
                match op {
                    0x30 => cur_line.push(s),
                    0x31 => cur_line.push(s),
                    0x32 => cur_line.push(format!("@{s}")),
                    0x33 => cur_line.push(format!("${s}")),
                    0x34 => cur_line.push(format!(".{s}")),
                    0x35 => cur_line.push(format!("#{s}")),
                    _ => cur_line.push(format!("\"{}\"", s.replace('"', "\"\""))),
                }
            }
            0x40 => cur_line.push(",".to_owned()),
            0x41 => cur_line.push("=".to_owned()),
            0x42 => cur_line.push(">".to_owned()),
            0x43 => cur_line.push("<".to_owned()),
            0x44 => cur_line.push("<>".to_owned()),
            0x45 => cur_line.push(">=".to_owned()),
            0x46 => cur_line.push("<=".to_owned()),
            0x47 => cur_line.push("(".to_owned()),
            0x48 => cur_line.push(")".to_owned()),
            0x49 => cur_line.push("+".to_owned()),
            0x4A => cur_line.push("-".to_owned()),
            0x4B => cur_line.push("/".to_owned()),
            0x4C => cur_line.push("*".to_owned()),
            0x4D => cur_line.push("&".to_owned()),
            0x4E => cur_line.push("[".to_owned()),
            0x4F => cur_line.push("]".to_owned()),
            0x50 => cur_line.push("==".to_owned()),
            0x51 => cur_line.push("^".to_owned()),
            0x52 => cur_line.push("+=".to_owned()),
            0x53 => cur_line.push("-=".to_owned()),
            0x54 => cur_line.push("/=".to_owned()),
            0x55 => cur_line.push("*=".to_owned()),
            0x56 => cur_line.push("&=".to_owned()),
            0x57 => cur_line.push("?".to_owned()),
            0x58 => cur_line.push(":".to_owned()),
            0x7F => flush_line(&mut cur_line, &mut out, &mut indent),
            _ => {}
        }
    }
    flush_line(&mut cur_line, &mut out, &mut indent);
    Ok(out)
}

fn parse_autoit_archive(bytes: &[u8], start: usize) -> Result<WinScriptReport> {
    let slice = &bytes[start..];
    ensure!(
        slice.len() >= 24 && slice[..16] == AU3_MAGIC,
        "invalid AU3 magic"
    );
    let subtype = String::from_utf8_lossy(&slice[16..24]).into_owned();
    let mut pos = 24usize;
    let mut embedded_files = Vec::new();
    let mut script_source = String::new();

    // Parse AU3 `FILE` records: tag(4B) + type_str + dest_path + flags + compressed_sz + uncompressed_sz + crc + timestamps + payload
    let is_ea06 = subtype.contains("EA06");
    if slice.len() >= pos + 4 && &slice[pos..pos + 4] == b"FILE" {
        while pos + 4 <= slice.len() && &slice[pos..pos + 4] == b"FILE" {
            pos += 4;
            let key = if is_ea06 { 0xF1B2u16 } else { 0x29BCu16 };
            let tag = read_xor_u16_str(slice, &mut pos, key).unwrap_or_else(|| "script".to_owned());
            let dest =
                read_xor_u16_str(slice, &mut pos, key).unwrap_or_else(|| "main.au3".to_owned());
            let _compressed = slice.get(pos).copied().unwrap_or(0);
            pos += 1;
            let payload_len = read_u32_le(slice, &mut pos).unwrap_or(0) as usize;
            let _uncomp_len = read_u32_le(slice, &mut pos).unwrap_or(0) as usize;
            embedded_files.push(format!("{tag} -> {dest} ({payload_len}B)"));
            if pos
                .checked_add(payload_len)
                .is_some_and(|e| e <= slice.len())
            {
                let payload = &slice[pos..pos + payload_len];
                pos += payload_len;
                if tag.contains("SCRIPT") || dest.to_ascii_lowercase().ends_with(".au3") {
                    if let Ok(detok) = detokenize_autoit_stream(payload) {
                        script_source = detok;
                    } else {
                        script_source = String::from_utf8_lossy(payload).into_owned();
                    }
                }
            } else {
                break;
            }
        }
    } else if pos < slice.len() {
        // Fallback: raw AutoIt token stream after magic header.
        script_source = detokenize_autoit_stream(&slice[pos..])?;
    }

    Ok(WinScriptReport {
        status: if script_source.is_empty() {
            "partial"
        } else {
            "complete"
        },
        kind: "autoit_v3",
        subtype,
        embedded_files,
        script_source,
        message: None,
    })
}

fn extract_ps_or_batch_from_bytes(bytes: &[u8]) -> Option<WinScriptReport> {
    // 1. Check ASCII/UTF-8 PowerShell or Batch markers (direct or PE overlay).
    let text = String::from_utf8_lossy(bytes);
    if let Some(pos) = text.find("-EncodedCommand ").or_else(|| text.find("-enc ")) {
        let rest = &text[pos..];
        let token = rest
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .trim_matches(|c| c == '"' || c == '\'');
        if token.len() >= 12
            && let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(token)
        {
            let decoded =
                if raw.len() % 2 == 0 && raw.iter().skip(1).step_by(2).take(8).all(|&b| b == 0) {
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::from_utf8_lossy(&raw).into_owned()
                };
            return Some(WinScriptReport {
                status: "complete",
                kind: "powershell_encoded",
                subtype: "Base64 UTF-16LE -EncodedCommand".to_owned(),
                embedded_files: Vec::new(),
                script_source: decoded,
                message: None,
            });
        }
    }

    // 2. Scan UTF-16LE PowerShell script payloads inside PS2EXE/.NET wrappers.
    let needle = [b'p', 0, b'a', 0, b'r', 0, b'a', 0, b'm', 0, b'(', 0];
    let alt = [
        b'W', 0, b'r', 0, b'i', 0, b't', 0, b'e', 0, b'-', 0, b'H', 0, b'o', 0, b's', 0, b't', 0,
    ];
    if let Some(off) = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .or_else(|| bytes.windows(alt.len()).position(|w| w == alt))
    {
        let mut units = Vec::new();
        let mut p = off;
        while p + 1 < bytes.len() && units.len() < 32_768 {
            let u = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
            if u == 0 || (u < 0x20 && !matches!(u, 0x09 | 0x0A | 0x0D)) {
                break;
            }
            units.push(u);
            p += 2;
        }
        let s = String::from_utf16_lossy(&units);
        if s.len() >= 10 {
            return Some(WinScriptReport {
                status: "complete",
                kind: "powershell_ps2exe",
                subtype: "UTF-16LE embedded script".to_owned(),
                embedded_files: Vec::new(),
                script_source: s,
                message: None,
            });
        }
    }

    // 3. Batch script header (`@echo off`) in overlay or standalone `.bat`.
    if let Some(off) = bytes
        .windows(9)
        .position(|w| w.eq_ignore_ascii_case(b"@echo off"))
    {
        let end = bytes[off..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| off + rel)
            .unwrap_or(bytes.len())
            .min(off + 131_072);
        let bat = String::from_utf8_lossy(&bytes[off..end]).into_owned();
        return Some(WinScriptReport {
            status: "complete",
            kind: "windows_batch",
            subtype: "CMD @echo off".to_owned(),
            embedded_files: Vec::new(),
            script_source: bat,
            message: None,
        });
    }

    None
}

pub fn decompile_winscript_bytes(bytes: &[u8]) -> Result<WinScriptReport> {
    ensure!(
        bytes.len() <= MAX_WINSCRIPT_BYTES,
        "Windows script input exceeds size limit"
    );
    if let Some(off) = find_au3_offset(bytes) {
        return parse_autoit_archive(bytes, off);
    }
    if let Some(rep) = extract_ps_or_batch_from_bytes(bytes) {
        return Ok(rep);
    }
    bail!("no AutoIt v3 (.a3x / AU3!EA05/EA06), PowerShell wrapper, or Batch script found")
}

pub fn decompile_winscript_path(path: &Path) -> Result<WinScriptReport> {
    let meta = fs::metadata(path)?;
    ensure!(
        meta.len() <= MAX_WINSCRIPT_BYTES as u64,
        "Windows script exceeds size limit"
    );
    let bytes = fs::read(path)?;
    decompile_winscript_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_au3_str(out: &mut Vec<u8>, op: u8, text: &str) {
        out.push(op);
        let cnt = text.encode_utf16().count() as u32;
        out.extend_from_slice(&cnt.to_le_bytes());
        let key = cnt as u16;
        for u in text.encode_utf16() {
            out.extend_from_slice(&(u ^ key).to_le_bytes());
        }
    }

    #[test]
    fn autoit_ea06_detokenizer_and_ps_encoded_work() {
        let mut tokens = Vec::new();
        tokens.extend_from_slice(&2u32.to_le_bytes()); // 2 lines
        // Local $msg = "Hello AutoIt!"
        tokens.push(0x00);
        tokens.extend_from_slice(&28u32.to_le_bytes()); // Local
        push_au3_str(&mut tokens, 0x33, "msg");
        tokens.push(0x41); // =
        push_au3_str(&mut tokens, 0x36, "Hello AutoIt!");
        tokens.push(0x7F);
        // MsgBox ( 0 , "Info" , $msg )
        tokens.push(0x01);
        tokens.extend_from_slice(&28u32.to_le_bytes()); // MsgBox
        tokens.push(0x47);
        tokens.push(0x05);
        tokens.extend_from_slice(&0i32.to_le_bytes());
        tokens.push(0x40);
        push_au3_str(&mut tokens, 0x36, "Info");
        tokens.push(0x40);
        push_au3_str(&mut tokens, 0x33, "msg");
        tokens.push(0x48);
        tokens.push(0x7F);

        let mut a3x = AU3_MAGIC.to_vec();
        a3x.extend_from_slice(b"AU3!EA06");
        a3x.extend_from_slice(&tokens);
        let rep = decompile_winscript_bytes(&a3x).unwrap();
        assert_eq!(rep.kind, "autoit_v3");
        assert!(
            rep.script_source.contains("Local $msg = \"Hello AutoIt!\""),
            "{}",
            rep.script_source
        );
        assert!(
            rep.script_source.contains("MsgBox(0, \"Info\", $msg)"),
            "{}",
            rep.script_source
        );

        let ps = "Write-Output 'ok-ps1'";
        let utf16: Vec<u8> = ps.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(utf16);
        let cmd = format!("powershell.exe -EncodedCommand {b64}");
        let ps_rep = decompile_winscript_bytes(cmd.as_bytes()).unwrap();
        assert_eq!(ps_rep.kind, "powershell_encoded");
        assert_eq!(ps_rep.script_source, ps);
    }
}

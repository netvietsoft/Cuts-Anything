//! Clean-room BinSync-compatible Git/TOML collaborative artifact exporter & importer
//! distilled from the open interchange layout of `binsync/binsync` (BSD-2-Clause).
//!
//! Reads and writes `users/<user>/functions/<addr>.toml`, `users/<user>/structs/<name>.toml`,
//! and `users/<user>/comments.toml` using zero extra crates.
//!
//! 100% safe Rust (`unsafe_code = "deny"`). Zero network calls.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};

const MAX_ITEMS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinSyncFunction {
    pub addr: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ret_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_change: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinSyncComment {
    pub addr: u64,
    pub comment: String,
    #[serde(default)]
    pub decompiled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinSyncStructField {
    pub offset: u64,
    pub name: String,
    pub ty: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinSyncStruct {
    pub name: String,
    pub size: u64,
    pub fields: Vec<BinSyncStructField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinSyncState {
    pub user: String,
    #[serde(default)]
    pub functions: Vec<BinSyncFunction>,
    #[serde(default)]
    pub comments: Vec<BinSyncComment>,
    #[serde(default)]
    pub structs: Vec<BinSyncStruct>,
}

fn sanitize_path_token(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = s.trim_matches('.');
    if trimmed.is_empty() {
        "default".to_owned()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unescape_toml_str(raw: &str) -> String {
    let s = raw.trim();
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_u64_flexible(raw: &str) -> Option<u64> {
    let s = raw.trim().trim_matches('"');
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

pub fn export_binsync_dir(state: &BinSyncState, out_dir: &Path) -> Result<Vec<String>> {
    ensure!(
        state.functions.len() <= MAX_ITEMS
            && state.comments.len() <= MAX_ITEMS
            && state.structs.len() <= MAX_ITEMS,
        "BinSync state exceeds {MAX_ITEMS} items limit"
    );
    let user_slug = sanitize_path_token(&state.user);
    let user_dir = out_dir.join("users").join(&user_slug);
    let funcs_dir = user_dir.join("functions");
    let structs_dir = user_dir.join("structs");
    fs::create_dir_all(&funcs_dir)?;
    fs::create_dir_all(&structs_dir)?;
    let mut written = Vec::new();

    for f in &state.functions {
        let mut toml = String::new();
        let _ = writeln!(toml, "addr = {}", f.addr);
        let _ = writeln!(toml, "name = {}", escape_toml_str(&f.name));
        if let Some(ref rt) = f.ret_type {
            let _ = writeln!(toml, "ret_type = {}", escape_toml_str(rt));
        }
        if let Some(ref hdr) = f.header {
            let _ = writeln!(toml, "header = {}", escape_toml_str(hdr));
        }
        if let Some(ref lc) = f.last_change {
            let _ = writeln!(toml, "last_change = {}", escape_toml_str(lc));
        }
        let p = funcs_dir.join(format!("{:08x}.toml", f.addr));
        fs::write(&p, toml).with_context(|| format!("write {}", p.display()))?;
        written.push(p.display().to_string());
    }

    for st in &state.structs {
        let mut toml = String::new();
        let _ = writeln!(toml, "name = {}", escape_toml_str(&st.name));
        let _ = writeln!(toml, "size = {}", st.size);
        for fld in &st.fields {
            toml.push_str("\n[[members]]\n");
            let _ = writeln!(toml, "offset = {}", fld.offset);
            let _ = writeln!(toml, "name = {}", escape_toml_str(&fld.name));
            let _ = writeln!(toml, "type = {}", escape_toml_str(&fld.ty));
            let _ = writeln!(toml, "size = {}", fld.size);
        }
        let p = structs_dir.join(format!("{}.toml", sanitize_path_token(&st.name)));
        fs::write(&p, toml).with_context(|| format!("write {}", p.display()))?;
        written.push(p.display().to_string());
    }

    if !state.comments.is_empty() {
        let mut toml = String::new();
        for c in &state.comments {
            let _ = writeln!(toml, "[comments.\"{:x}\"]", c.addr);
            let _ = writeln!(toml, "addr = {}", c.addr);
            let _ = writeln!(toml, "comment = {}", escape_toml_str(&c.comment));
            let _ = writeln!(toml, "decompiled = {}", c.decompiled);
            toml.push('\n');
        }
        let p = user_dir.join("comments.toml");
        fs::write(&p, toml).with_context(|| format!("write {}", p.display()))?;
        written.push(p.display().to_string());
    }

    Ok(written)
}

pub fn import_binsync_dir(dir: &Path, user: Option<&str>) -> Result<BinSyncState> {
    let users_root = if dir.join("users").is_dir() {
        dir.join("users")
    } else {
        dir.to_path_buf()
    };
    let (chosen_user, user_dir) = if let Some(u) = user {
        let slug = sanitize_path_token(u);
        (slug.clone(), users_root.join(slug))
    } else if users_root.join("functions").is_dir() || users_root.join("comments.toml").is_file() {
        let uname = users_root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("imported")
            .to_owned();
        (uname, users_root.clone())
    } else {
        let mut first = None;
        for entry in fs::read_dir(&users_root)?.flatten() {
            if entry.path().is_dir() {
                first = Some((
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.path(),
                ));
                break;
            }
        }
        first.context("no BinSync user directory found")?
    };

    let mut state = BinSyncState {
        user: chosen_user,
        functions: Vec::new(),
        comments: Vec::new(),
        structs: Vec::new(),
    };

    let funcs_dir = user_dir.join("functions");
    if funcs_dir.is_dir() {
        for entry in fs::read_dir(&funcs_dir)?.flatten() {
            if state.functions.len() >= MAX_ITEMS {
                break;
            }
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let text = fs::read_to_string(&p)?;
            let mut addr = 0u64;
            let mut name = String::new();
            let mut ret_type = None;
            let mut header = None;
            let mut last_change = None;
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "addr" => addr = parse_u64_flexible(v).unwrap_or(addr),
                        "name" => name = unescape_toml_str(v),
                        "ret_type" => ret_type = Some(unescape_toml_str(v)),
                        "header" => header = Some(unescape_toml_str(v)),
                        "last_change" => last_change = Some(unescape_toml_str(v)),
                        _ => {}
                    }
                }
            }
            if !name.is_empty() {
                state.functions.push(BinSyncFunction {
                    addr,
                    name,
                    ret_type,
                    header,
                    last_change,
                });
            }
        }
        state.functions.sort_by_key(|f| f.addr);
    }

    let structs_dir = user_dir.join("structs");
    if structs_dir.is_dir() {
        for entry in fs::read_dir(&structs_dir)?.flatten() {
            if state.structs.len() >= MAX_ITEMS {
                break;
            }
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let text = fs::read_to_string(&p)?;
            let mut st_name = String::new();
            let mut st_size = 0u64;
            let mut fields = Vec::new();
            let mut cur_field: Option<BinSyncStructField> = None;
            for line in text.lines() {
                let t = line.trim();
                if t == "[[members]]" {
                    if let Some(f) = cur_field.take() {
                        fields.push(f);
                    }
                    cur_field = Some(BinSyncStructField {
                        offset: 0,
                        name: String::new(),
                        ty: String::new(),
                        size: 0,
                    });
                    continue;
                }
                if let Some((k, v)) = t.split_once('=') {
                    let k = k.trim();
                    if let Some(ref mut f) = cur_field {
                        match k {
                            "offset" => f.offset = parse_u64_flexible(v).unwrap_or(0),
                            "name" => f.name = unescape_toml_str(v),
                            "type" | "ty" => f.ty = unescape_toml_str(v),
                            "size" => f.size = parse_u64_flexible(v).unwrap_or(0),
                            _ => {}
                        }
                    } else {
                        match k {
                            "name" => st_name = unescape_toml_str(v),
                            "size" => st_size = parse_u64_flexible(v).unwrap_or(0),
                            _ => {}
                        }
                    }
                }
            }
            if let Some(f) = cur_field.take() {
                fields.push(f);
            }
            if !st_name.is_empty() {
                state.structs.push(BinSyncStruct {
                    name: st_name,
                    size: st_size,
                    fields,
                });
            }
        }
    }

    let comments_path = user_dir.join("comments.toml");
    if comments_path.is_file() {
        let text = fs::read_to_string(&comments_path)?;
        let mut cur: Option<BinSyncComment> = None;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') && t.ends_with(']') {
                if let Some(c) = cur.take()
                    && !c.comment.is_empty()
                {
                    state.comments.push(c);
                }
                cur = Some(BinSyncComment {
                    addr: 0,
                    comment: String::new(),
                    decompiled: false,
                });
                continue;
            }
            if let Some((k, v)) = t.split_once('=')
                && let Some(ref mut c) = cur
            {
                match k.trim() {
                    "addr" => c.addr = parse_u64_flexible(v).unwrap_or(0),
                    "comment" => c.comment = unescape_toml_str(v),
                    "decompiled" => c.decompiled = v.trim() == "true",
                    _ => {}
                }
            }
        }
        if let Some(c) = cur.take()
            && !c.comment.is_empty()
        {
            state.comments.push(c);
        }
        state.comments.sort_by_key(|c| c.addr);
    }

    Ok(state)
}

pub fn state_from_json_or_binary(path: &Path, user: &str) -> Result<BinSyncState> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        let mut state: BinSyncState = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse BinSync JSON {}", path.display()))?;
        if state.user.is_empty() {
            state.user = sanitize_path_token(user);
        }
        return Ok(state);
    }
    let obj = object::File::parse(bytes.as_slice())
        .with_context(|| format!("parse binary {}", path.display()))?;
    let mut functions = Vec::new();
    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        if functions.len() >= 1024 {
            break;
        }
        if sym.kind() == object::SymbolKind::Text
            && sym.address() != 0
            && let Ok(nm) = sym.name()
            && !nm.is_empty()
        {
            functions.push(BinSyncFunction {
                addr: sym.address(),
                name: nm.to_owned(),
                ret_type: None,
                header: None,
                last_change: None,
            });
        }
    }
    if functions.is_empty() {
        bail!("no text symbols found in {}", path.display());
    }
    Ok(BinSyncState {
        user: sanitize_path_token(user),
        functions,
        comments: Vec::new(),
        structs: Vec::new(),
    })
}

//! Cocos Creator `.jsc` (raw/signed XXTEA -> gzip/zlib -> JS/V8/Lua) unwrapper
//! and strictly static ELF XXTEA key discovery.
//!
//! Zero brute-force / zero key cracking. Reuses `crate::lua_bc::decrypt_xxtea`
//! and `crate::js_vm::has_v8_jsc_magic`. 100% safe Rust (`unsafe_code = "deny"`).

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::{GzDecoder, ZlibDecoder};
use object::{Object, ObjectSection, ObjectSymbol};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const MAX_COCOS_JS_BYTES: usize = 64 * 1024 * 1024;
const MAX_JSC_FILES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CocosKeyDiscovery {
    pub key: String,
    pub source_lib: String,
    pub source_va: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CocosJscEntry {
    pub virtual_path: String,
    pub raw_size: usize,
    pub status: String,
    pub payload_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub entropy: f64,
    pub header_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CocosJscReport {
    pub status: String,
    pub jsc_files_found: usize,
    pub decrypted_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovered_key: Option<CocosKeyDiscovery>,
    pub split_so_missing: bool,
    pub entries: Vec<CocosJscEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn inflate_if_compressed(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() >= 10 && bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 0x08 {
        let mut dec = GzDecoder::new(bytes);
        let mut out = Vec::new();
        (&mut dec)
            .take((MAX_COCOS_JS_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .context("decompressing Cocos gzip .jsc payload")?;
        ensure!(
            out.len() <= MAX_COCOS_JS_BYTES,
            "decompressed .jsc exceeds limit"
        );
        return Ok(out);
    }
    if bytes.len() >= 6 && bytes[0] == 0x78 && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda) {
        let mut dec = ZlibDecoder::new(bytes);
        let mut out = Vec::new();
        (&mut dec)
            .take((MAX_COCOS_JS_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .context("decompressing Cocos zlib .jsc payload")?;
        ensure!(
            out.len() <= MAX_COCOS_JS_BYTES,
            "decompressed .jsc exceeds limit"
        );
        return Ok(out);
    }
    Ok(bytes.to_vec())
}

fn classify_payload(bytes: &[u8]) -> &'static str {
    if bytes.is_empty() {
        return "empty";
    }
    if crate::js_vm::has_v8_jsc_magic(bytes) {
        return "v8_bytecode";
    }
    if bytes.starts_with(b"\x1bLua") || bytes.starts_with(b"\x1bLJ") {
        return "lua_bytecode";
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        let printable = s
            .bytes()
            .filter(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
            .count();
        if printable * 10 >= s.len() * 9 {
            return "plain_js";
        }
    }
    "key_mismatch_or_encrypted"
}

/// Unwrap Cocos Creator `.jsc` bytes supporting explicit `--xxtea-sign`,
/// default `"XXTEA"` prefix, and prefix-less raw XXTEA -> gzip/zlib -> JS/V8/Lua.
pub fn unwrap_cocos_jsc_bytes(
    raw: &[u8],
    xxtea_key: Option<&[u8]>,
    xxtea_sign: Option<&[u8]>,
) -> Result<(String, Vec<u8>)> {
    ensure!(
        raw.len() <= MAX_COCOS_JS_BYTES,
        "Cocos .jsc exceeds 64 MiB limit"
    );
    // 1. Try plain or compressed directly
    if let Ok(inf) = inflate_if_compressed(raw) {
        let kind = classify_payload(&inf);
        if kind != "key_mismatch_or_encrypted" {
            return Ok((kind.to_owned(), inf));
        }
    }
    let Some(key) = xxtea_key else {
        return Ok(("key_mismatch_or_encrypted".to_owned(), Vec::new()));
    };

    // 2. Build candidate ciphertext slices (explicit sign -> "XXTEA" -> prefix-less raw XXTEA)
    let mut candidates: Vec<&[u8]> = Vec::new();
    if let Some(sign) = xxtea_sign
        && !sign.is_empty()
        && let Some(stripped) = raw.strip_prefix(sign)
    {
        candidates.push(stripped);
    }
    if let Some(stripped) = raw.strip_prefix(b"XXTEA") {
        candidates.push(stripped);
    }
    candidates.push(raw);

    for ct in candidates {
        if ct.is_empty() || !ct.len().is_multiple_of(4) {
            continue;
        }
        let Ok(dec) = crate::lua_bc::decrypt_xxtea(ct, key) else {
            continue;
        };
        let inf = inflate_if_compressed(&dec).unwrap_or(dec);
        let kind = classify_payload(&inf);
        if kind != "key_mismatch_or_encrypted" {
            return Ok((kind.to_owned(), inf));
        }
    }
    Ok(("key_mismatch_or_encrypted".to_owned(), Vec::new()))
}

fn read_cstr_at_va(obj: &object::File<'_>, va: u64) -> Option<String> {
    for sec in obj.sections() {
        let addr = sec.address();
        let sz = sec.size();
        if va >= addr && va < addr.saturating_add(sz) {
            let off = (va - addr) as usize;
            let data = sec.data().ok()?;
            let slice = data.get(off..data.len().min(off.saturating_add(64)))?;
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            let s = std::str::from_utf8(&slice[..end]).ok()?;
            if (8..=32).contains(&s.len()) && s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                return Some(s.to_owned());
            }
        }
    }
    None
}

/// Strictly static read-only inspection of `libcocos2djs.so` / `libcocos.so` for
/// cleartext XXTEA keys passed to `jsb_set_xxtea_key` or set inside `AppDelegate`.
pub fn discover_cocos_xxtea_key_from_elf(
    lib_name: &str,
    elf_bytes: &[u8],
) -> Option<CocosKeyDiscovery> {
    let obj = object::File::parse(elf_bytes).ok()?;
    let mut target_fn_addrs: Vec<(String, u64, u64)> = Vec::new();
    let mut jsb_set_va: Option<u64> = None;

    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        let Ok(name) = sym.name() else { continue };
        let addr = sym.address();
        if addr == 0 {
            continue;
        }
        if name.contains("jsb_set_xxtea_key") {
            jsb_set_va = Some(addr);
        }
        if name.contains("applicationDidFinishLaunching")
            || name.contains("ScriptingCore") && name.contains("initRegister")
        {
            target_fn_addrs.push((name.to_owned(), addr, sym.size().max(64).min(4096)));
        }
    }
    let Some(setter_va) = jsb_set_va else {
        return None;
    };

    // Search ARM64 ADRP+ADD pattern feeding X0 immediately before BL jsb_set_xxtea_key
    for (fname, fva, fsz) in target_fn_addrs {
        for sec in obj.sections() {
            let saddr = sec.address();
            if fva < saddr || fva >= saddr.saturating_add(sec.size()) {
                continue;
            }
            let Ok(data) = sec.data() else { continue };
            let start = (fva - saddr) as usize;
            let end = start.saturating_add(fsz as usize).min(data.len());
            let body = &data[start..end];
            if obj.architecture() == object::Architecture::Aarch64 {
                let mut page_x0: Option<u64> = None;
                let mut candidate_va: Option<u64> = None;
                for i in (0..body.len().saturating_sub(3)).step_by(4) {
                    let insn = u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
                    let pc = fva + i as u64;
                    // ADRP xN, page
                    if (insn & 0x9f00_0000) == 0x9000_0000 && (insn & 0x1f) == 0 {
                        let immlo = u64::from((insn >> 29) & 3);
                        let immhi = u64::from((insn >> 5) & 0x7ffff);
                        let mut imm = (immhi << 2) | immlo;
                        if (imm & (1 << 20)) != 0 {
                            imm |= !0u64 << 21;
                        }
                        page_x0 = Some((pc & !0xfff).wrapping_add(imm << 12));
                    } else if (insn & 0xffc0_03ff) == 0x9100_0000 {
                        // ADD x0, x0, #imm12
                        let imm12 = u64::from((insn >> 10) & 0xfff);
                        if let Some(pg) = page_x0 {
                            candidate_va = Some(pg.wrapping_add(imm12));
                        }
                    } else if (insn & 0xfc00_0000) == 0x9400_0000 {
                        // BL rel26
                        let mut imm26 = u64::from(insn & 0x03ff_ffff);
                        if (imm26 & (1 << 25)) != 0 {
                            imm26 |= !0u64 << 26;
                        }
                        let target = pc.wrapping_add(imm26 << 2);
                        if target == setter_va
                            && let Some(str_va) = candidate_va
                            && let Some(key) = read_cstr_at_va(&obj, str_va)
                        {
                            return Some(CocosKeyDiscovery {
                                key,
                                source_lib: lib_name.to_owned(),
                                source_va: format!("{pc:#x}"),
                                evidence: format!("{fname} -> BL jsb_set_xxtea_key({str_va:#x})"),
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

fn save_entry(
    vpath: &str,
    raw: &[u8],
    key: Option<&[u8]>,
    sign: Option<&[u8]>,
    out_dir: Option<&Path>,
    report: &mut CocosJscReport,
) -> Result<()> {
    let (kind, decoded) = unwrap_cocos_jsc_bytes(raw, key, sign)?;
    let decrypted = kind != "key_mismatch_or_encrypted";
    let mut output_path = None;
    let output_size = decrypted.then_some(decoded.len());
    if decrypted {
        report.decrypted_count += 1;
        if let Some(dir) = out_dir {
            let ext = match kind.as_str() {
                "plain_js" => "js",
                "lua_bytecode" => "luac",
                _ => "bin",
            };
            let rel = vpath
                .trim_start_matches('/')
                .trim_start_matches('\\')
                .replace("..", "_");
            let mut dest = dir.join("cocos_js").join(rel);
            dest.set_extension(ext);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, &decoded)?;
            output_path = Some(dest.display().to_string());
        }
    }
    report.entries.push(CocosJscEntry {
        virtual_path: vpath.to_owned(),
        raw_size: raw.len(),
        status: if decrypted {
            "decrypted".to_owned()
        } else {
            "encrypted".to_owned()
        },
        payload_kind: kind,
        output_size,
        output_path,
        entropy: shannon_entropy(&raw[..raw.len().min(4096)]),
        header_hex: to_hex(raw),
    });
    Ok(())
}

pub fn unpack_cocos_jsc_path(
    path: &Path,
    xxtea_key: Option<&[u8]>,
    xxtea_sign: Option<&[u8]>,
    output_dir: Option<&Path>,
    limit: usize,
) -> Result<CocosJscReport> {
    let cap = limit.max(1).min(MAX_JSC_FILES);
    let mut report = CocosJscReport {
        status: "ok".to_owned(),
        jsc_files_found: 0,
        decrypted_count: 0,
        key_source: xxtea_key.map(|_| "caller_supplied".to_owned()),
        discovered_key: None,
        split_so_missing: false,
        entries: Vec::new(),
        manifest_path: None,
    };
    let mut owned_key: Option<Vec<u8>> = xxtea_key.map(|k| k.to_vec());
    let mut jsc_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut so_count = 0usize;

    if path.is_file() {
        let low = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if crate::split_apk::is_split_container_path(path) {
            let vc = crate::split_apk::VirtualSplitContainer::open(path)?;
            for e in &vc.entries {
                let ep = e.virtual_path.to_ascii_lowercase();
                if ep.ends_with(".so") {
                    so_count += 1;
                    if owned_key.is_none()
                        && (ep.contains("libcocos2djs")
                            || ep.contains("libcocos.so")
                            || ep.contains("libcocos2dlua"))
                        && e.size <= 128 * 1024 * 1024
                        && let Ok(so) = vc.read_specific(&e.inner_apk, &e.virtual_path)
                        && let Some(found) = discover_cocos_xxtea_key_from_elf(&e.virtual_path, &so)
                    {
                        owned_key = Some(found.key.as_bytes().to_vec());
                        report.key_source = Some("static_elf_discovery".to_owned());
                        report.discovered_key = Some(found);
                    }
                } else if ep.ends_with(".jsc")
                    && jsc_blobs.len() < cap
                    && e.size <= MAX_COCOS_JS_BYTES as u64
                    && let Ok(buf) = vc.read_specific(&e.inner_apk, &e.virtual_path)
                {
                    jsc_blobs.push((e.virtual_path.clone(), buf));
                }
            }
        } else if matches!(low.as_str(), "apk" | "zip") {
            let file = File::open(path)?;
            let mut zip = ZipArchive::new(file)?;
            for i in 0..zip.len() {
                let Ok(e) = zip.by_index(i) else { continue };
                if e.is_dir() {
                    continue;
                }
                let Ok(nm) = e.name().map(|s| s.into_owned()) else {
                    continue;
                };
                let ep = nm.to_ascii_lowercase();
                if ep.ends_with(".so") {
                    so_count += 1;
                    if owned_key.is_none()
                        && (ep.contains("libcocos2djs")
                            || ep.contains("libcocos.so")
                            || ep.contains("libcocos2dlua"))
                        && e.size() <= 128 * 1024 * 1024
                    {
                        let mut so = Vec::new();
                        if e.take(128 * 1024 * 1024).read_to_end(&mut so).is_ok()
                            && let Some(found) = discover_cocos_xxtea_key_from_elf(&nm, &so)
                        {
                            owned_key = Some(found.key.as_bytes().to_vec());
                            report.key_source = Some("static_elf_discovery".to_owned());
                            report.discovered_key = Some(found);
                        }
                    }
                } else if ep.ends_with(".jsc")
                    && jsc_blobs.len() < cap
                    && e.size() <= MAX_COCOS_JS_BYTES as u64
                {
                    let mut buf = Vec::new();
                    if e.take((MAX_COCOS_JS_BYTES as u64) + 1)
                        .read_to_end(&mut buf)
                        .is_ok()
                        && buf.len() <= MAX_COCOS_JS_BYTES
                    {
                        jsc_blobs.push((nm, buf));
                    }
                }
            }
        } else {
            let len = fs::metadata(path)?.len();
            ensure!(len <= MAX_COCOS_JS_BYTES as u64, "Cocos .jsc exceeds limit");
            let buf = fs::read(path)?;
            let nm = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("script.jsc");
            jsc_blobs.push((nm.to_owned(), buf));
        }
    } else if path.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                    if ext.eq_ignore_ascii_case("so") {
                        so_count += 1;
                    } else if ext.eq_ignore_ascii_case("jsc")
                        && jsc_blobs.len() < cap
                        && fs::metadata(&p).is_ok_and(|m| m.len() <= MAX_COCOS_JS_BYTES as u64)
                        && let Ok(buf) = fs::read(&p)
                    {
                        let rel = p
                            .strip_prefix(path)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .into_owned();
                        jsc_blobs.push((rel, buf));
                    }
                }
            }
        }
    } else {
        bail!("Cocos .jsc path not found: {}", path.display());
    }

    report.jsc_files_found = jsc_blobs.len();
    for (vpath, buf) in &jsc_blobs {
        save_entry(
            vpath,
            buf,
            owned_key.as_deref(),
            xxtea_sign,
            output_dir,
            &mut report,
        )?;
    }

    if report.jsc_files_found > 0 && report.decrypted_count == 0 {
        if so_count == 0 && owned_key.is_none() {
            report.split_so_missing = true;
            report.status = "key_required_split_so_missing".to_owned();
        } else {
            report.status = "encrypted_key_required".to_owned();
        }
    }

    if let Some(out) = output_dir {
        fs::create_dir_all(out)?;
        let mp = out.join("cocos-jsc-manifest.json");
        report.manifest_path = Some(mp.display().to_string());
        fs::write(&mp, serde_json::to_string_pretty(&report)?)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    fn encrypt_xxtea(data: &[u8], key: &[u8]) -> Vec<u8> {
        let mut v: Vec<u32> = data
            .chunks(4)
            .map(|c| {
                let mut b = [0u8; 4];
                b[..c.len()].copy_from_slice(c);
                u32::from_le_bytes(b)
            })
            .collect();
        v.push(data.len() as u32);
        let n = v.len();
        let mut k = [0u32; 4];
        let mut kp = [0u8; 16];
        kp[..key.len().min(16)].copy_from_slice(&key[..key.len().min(16)]);
        for i in 0..4 {
            k[i] = u32::from_le_bytes(kp[i * 4..i * 4 + 4].try_into().unwrap());
        }
        const DELTA: u32 = 0x9E37_79B9;
        let rounds = 6u32 + (52u32 / n as u32);
        let mut sum = 0u32;
        let mut z = v[n - 1];
        for _ in 0..rounds {
            sum = sum.wrapping_add(DELTA);
            let e = ((sum >> 2) & 3) as usize;
            for p in 0..n - 1 {
                let y = v[p + 1];
                let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                    ^ ((sum ^ y).wrapping_add(k[(p & 3) ^ e] ^ z));
                v[p] = v[p].wrapping_add(mx);
                z = v[p];
            }
            let y = v[0];
            let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ ((sum ^ y).wrapping_add(k[((n - 1) & 3) ^ e] ^ z));
            v[n - 1] = v[n - 1].wrapping_add(mx);
            z = v[n - 1];
        }
        v.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn decrypts_prefixless_raw_xxtea_gzip_js_and_flags_missing_split_so() {
        let js = b"cc.game.run(function(){ console.log('cocos-ok'); });";
        let key = b"TestCocosKey1234";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(js).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let ct = encrypt_xxtea(&gz_bytes, key);

        let (kind, out) = unwrap_cocos_jsc_bytes(&ct, Some(key), None).unwrap();
        assert_eq!(kind, "plain_js");
        assert_eq!(out, js);

        let (bad_kind, bad_out) =
            unwrap_cocos_jsc_bytes(&ct, Some(b"WrongKey00000000"), None).unwrap();
        assert_eq!(bad_kind, "key_mismatch_or_encrypted");
        assert!(bad_out.is_empty());

        // APK with encrypted .jsc and zero .so files reports split_so_missing
        let dir = crate::oss_resolver::create_scoped_temp_dir("cocos_apk").unwrap();
        let apk = dir.path().join("split.apk");
        {
            let f = File::create(&apk).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file(
                "assets/src/config.jsc",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zw.write_all(&ct).unwrap();
            zw.finish().unwrap();
        }
        let rep = unpack_cocos_jsc_path(&apk, None, None, Some(dir.path()), 16).unwrap();
        assert_eq!(rep.jsc_files_found, 1);
        assert_eq!(rep.decrypted_count, 0);
        assert!(rep.split_so_missing);
        assert_eq!(rep.status, "key_required_split_so_missing");
    }
}

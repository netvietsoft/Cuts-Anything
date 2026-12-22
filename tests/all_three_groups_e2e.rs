use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use flate2::{Compression, write::ZlibEncoder};

fn cuts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cuts"))
}

fn run_cuts(dir: &Path, args: &[&str]) -> Output {
    let out = Command::new(cuts_bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawning cuts.exe");
    out
}

fn run_cuts_ok(dir: &Path, args: &[&str]) -> String {
    let out = run_cuts(dir, args);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "cuts {:?} failed ({:?}):\nSTDOUT:\n{}\nSTDERR:\n{}",
        args,
        out.status,
        stdout,
        stderr
    );
    stdout
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("cuts_e2e_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create e2e temp dir");
    p
}

// ---------------------------------------------------------------------------
// Minimal valid ELF64 builder (loads segments, sections, symbols, .init_array)
// ---------------------------------------------------------------------------

struct ElfSectionSpec<'a> {
    name: &'a str,
    sh_type: u32,
    sh_flags: u64,
    vaddr: u64,
    p_flags: Option<u32>,
    data: &'a [u8],
}

struct ElfSymSpec<'a> {
    name: &'a str,
    value: u64,
    size: u64,
    info: u8,
    shndx: u16,
}

fn build_elf64(
    machine: u16,
    e_type: u16,
    entry: u64,
    secs: &[ElfSectionSpec<'_>],
    syms: &[ElfSymSpec<'_>],
) -> Vec<u8> {
    let ehdr_sz = 64usize;
    let phdr_sz = 56usize;
    let shdr_sz = 64usize;

    let load_count = secs.iter().filter(|s| s.p_flags.is_some()).count();
    let mut cursor = ehdr_sz + load_count * phdr_sz;

    let mut sec_offsets = Vec::with_capacity(secs.len());
    for s in secs {
        cursor = (cursor + 15) & !15;
        sec_offsets.push(cursor);
        cursor += s.data.len();
    }

    let mut shstrtab = vec![0u8];
    let mut push_shstr = |s: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        off
    };
    let mut sh_names = Vec::new();
    for s in secs {
        sh_names.push(push_shstr(s.name));
    }
    let shstr_name = push_shstr(".shstrtab");
    let symtab_name = push_shstr(".symtab");
    let strtab_name = push_shstr(".strtab");

    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24]; // null sym
    for sym in syms {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(sym.name.as_bytes());
        strtab.push(0);
        let mut rec = [0u8; 24];
        rec[0..4].copy_from_slice(&off.to_le_bytes());
        rec[4] = sym.info;
        rec[6..8].copy_from_slice(&sym.shndx.to_le_bytes());
        rec[8..16].copy_from_slice(&sym.value.to_le_bytes());
        rec[16..24].copy_from_slice(&sym.size.to_le_bytes());
        symtab.extend_from_slice(&rec);
    }

    let shstr_off = cursor;
    cursor += shstrtab.len();
    cursor = (cursor + 7) & !7;
    let sym_off = cursor;
    cursor += symtab.len();
    let str_off = cursor;
    cursor += strtab.len();
    cursor = (cursor + 7) & !7;
    let shoff = cursor;
    let shnum = 1 + secs.len() + 3; // NULL + secs + .shstrtab + .symtab + .strtab
    let total = shoff + shnum * shdr_sz;

    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&e_type.to_le_bytes());
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    let phoff = if load_count > 0 { ehdr_sz as u64 } else { 0 };
    out[32..40].copy_from_slice(&phoff.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
    out[54..56].copy_from_slice(&(phdr_sz as u16).to_le_bytes());
    out[56..58].copy_from_slice(&(load_count as u16).to_le_bytes());
    out[58..60].copy_from_slice(&(shdr_sz as u16).to_le_bytes());
    out[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    let shstr_idx = (1 + secs.len()) as u16;
    out[62..64].copy_from_slice(&shstr_idx.to_le_bytes());

    let mut ph_i = 0usize;
    for (idx, s) in secs.iter().enumerate() {
        let foff = sec_offsets[idx];
        out[foff..foff + s.data.len()].copy_from_slice(s.data);
        if let Some(p_flags) = s.p_flags {
            let p = ehdr_sz + ph_i * phdr_sz;
            ph_i += 1;
            out[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            out[p + 4..p + 8].copy_from_slice(&p_flags.to_le_bytes());
            out[p + 8..p + 16].copy_from_slice(&(foff as u64).to_le_bytes());
            out[p + 16..p + 24].copy_from_slice(&s.vaddr.to_le_bytes());
            out[p + 24..p + 32].copy_from_slice(&s.vaddr.to_le_bytes());
            out[p + 32..p + 40].copy_from_slice(&(s.data.len() as u64).to_le_bytes());
            out[p + 40..p + 48].copy_from_slice(&(s.data.len() as u64).to_le_bytes());
            out[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        }
    }

    out[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(&shstrtab);
    out[sym_off..sym_off + symtab.len()].copy_from_slice(&symtab);
    out[str_off..str_off + strtab.len()].copy_from_slice(&strtab);

    let write_shdr = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      stype: u32,
                      flags: u64,
                      addr: u64,
                      off: usize,
                      sz: usize,
                      link: u32,
                      info: u32,
                      entsz: u64| {
        let b = shoff + idx * shdr_sz;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&stype.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&(off as u64).to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
        buf[b + 44..b + 48].copy_from_slice(&info.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&8u64.to_le_bytes());
        buf[b + 56..b + 64].copy_from_slice(&entsz.to_le_bytes());
    };

    for (idx, s) in secs.iter().enumerate() {
        write_shdr(
            &mut out,
            1 + idx,
            sh_names[idx],
            s.sh_type,
            s.sh_flags,
            s.vaddr,
            sec_offsets[idx],
            s.data.len(),
            0,
            0,
            0,
        );
    }
    let shstr_sec_idx = 1 + secs.len();
    let sym_sec_idx = shstr_sec_idx + 1;
    let str_sec_idx = sym_sec_idx + 1;
    write_shdr(
        &mut out,
        shstr_sec_idx,
        shstr_name,
        3,
        0,
        0,
        shstr_off,
        shstrtab.len(),
        0,
        0,
        0,
    );
    write_shdr(
        &mut out,
        sym_sec_idx,
        symtab_name,
        2,
        0,
        0,
        sym_off,
        symtab.len(),
        str_sec_idx as u32,
        1,
        24,
    );
    write_shdr(
        &mut out,
        str_sec_idx,
        strtab_name,
        3,
        0,
        0,
        str_off,
        strtab.len(),
        0,
        0,
        0,
    );
    out
}

// ---------------------------------------------------------------------------
// Group 1 tests (Lua/Cocos/LuaJIT, ASAR, Hermes, Unity IL2CPP, Flutter Dart, Unreal)
// ---------------------------------------------------------------------------

fn varint54(mut n: usize, out: &mut Vec<u8>) {
    let mut buf = [0u8; 10];
    let mut i = 10;
    loop {
        i -= 1;
        buf[i] = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            break;
        }
    }
    buf[9] |= 0x80;
    out.extend_from_slice(&buf[i..]);
}

fn str54(s: &str, out: &mut Vec<u8>) {
    varint54(s.len() + 1, out);
    out.extend_from_slice(s.as_bytes());
}

fn abc54(op: u32, a: u32, b: u32, c: u32, k: bool) -> u32 {
    (op & 0x7f) | ((a & 0xff) << 7) | (u32::from(k) << 15) | ((b & 0xff) << 16) | ((c & 0xff) << 24)
}

fn abx54(op: u32, a: u32, bx: u32) -> u32 {
    (op & 0x7f) | ((a & 0xff) << 7) | ((bx & 0x1ffff) << 15)
}

fn sj54(op: u32, target_rel: i32) -> u32 {
    let sj = (target_rel + 16_777_215) as u32;
    (op & 0x7f) | (sj << 7)
}

fn encrypt_xxtea(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut n_words = (data.len() + 3) / 4;
    if n_words < 2 {
        n_words = 2;
    }
    let mut v = vec![0u32; n_words];
    for (i, &b) in data.iter().enumerate() {
        v[i / 4] |= u32::from(b) << ((i % 4) * 8);
    }
    v.push(data.len() as u32);
    let n = v.len();
    let k: [u32; 4] = [
        u32::from_le_bytes(key[0..4].try_into().unwrap()),
        u32::from_le_bytes(key[4..8].try_into().unwrap()),
        u32::from_le_bytes(key[8..12].try_into().unwrap()),
        u32::from_le_bytes(key[12..16].try_into().unwrap()),
    ];
    let rounds = 6u32 + (52u32 / n as u32);
    let mut sum = 0u32;
    let mut z = v[n - 1];
    for _ in 0..rounds {
        sum = sum.wrapping_add(0x9E37_79B9);
        let e = ((sum >> 2) & 3) as usize;
        for p in 0..(n - 1) {
            let y = v[p + 1];
            let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ ((sum ^ y).wrapping_add(k[(p & 3) ^ e] ^ z));
            v[p] = v[p].wrapping_add(mx);
            z = v[p];
        }
        let y = v[0];
        let p = n - 1;
        let mx = (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
            ^ ((sum ^ y).wrapping_add(k[(p & 3) ^ e] ^ z));
        v[p] = v[p].wrapping_add(mx);
        z = v[p];
    }
    v.into_iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn build_lua54_xor_sum() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n");
    out.extend_from_slice(&[4, 8, 8]);
    out.extend_from_slice(&0x5678_i64.to_le_bytes());
    out.extend_from_slice(&370.5_f64.to_le_bytes());
    out.push(1);
    str54("@game_logic.lua", &mut out);
    varint54(0, &mut out);
    varint54(0, &mut out);
    out.extend_from_slice(&[0, 1, 4]);
    let root_code = [
        abx54(79, 0, 0),
        abc54(15, 0, 0, 0, false),
        abc54(72, 0, 0, 0, false),
    ];
    varint54(root_code.len(), &mut out);
    for w in root_code {
        out.extend_from_slice(&w.to_le_bytes());
    }
    varint54(1, &mut out);
    out.push(4);
    str54("xor_sum", &mut out);
    varint54(1, &mut out);
    out.extend_from_slice(&[1, 0, 0]);
    varint54(1, &mut out);

    // Child xor_sum(n, key)
    varint54(0, &mut out);
    varint54(1, &mut out);
    varint54(10, &mut out);
    out.extend_from_slice(&[2, 0, 12]);
    let child = [
        abx54(1, 2, 65535),
        abx54(1, 3, 65536),
        abc54(0, 4, 0, 0, false),
        abx54(1, 5, 65536),
        abx54(74, 3, 5),
        abc54(25, 7, 6, 0, false),
        abc54(61, 7, 128, 0, true),
        sj54(56, 2),
        abc54(43, 8, 6, 1, false),
        abc54(34, 2, 2, 8, false),
        abc54(34, 2, 2, 6, false),
        abx54(73, 3, 6),
        abc54(72, 2, 0, 0, false),
    ];
    varint54(child.len(), &mut out);
    for w in child {
        out.extend_from_slice(&w.to_le_bytes());
    }
    varint54(1, &mut out);
    out.push(3);
    out.extend_from_slice(&2_i64.to_le_bytes());
    varint54(0, &mut out);
    varint54(0, &mut out);
    varint54(0, &mut out);
    varint54(0, &mut out);
    varint54(7, &mut out);
    for (nm, sp, ep) in [
        ("n", 0usize, 13usize),
        ("key", 0, 13),
        ("acc", 1, 13),
        ("(for state)", 4, 12),
        ("(for state)", 4, 12),
        ("(for state)", 4, 12),
        ("i", 5, 11),
    ] {
        str54(nm, &mut out);
        varint54(sp, &mut out);
        varint54(ep, &mut out);
    }
    varint54(0, &mut out);
    varint54(0, &mut out);
    varint54(0, &mut out);
    varint54(0, &mut out);
    varint54(1, &mut out);
    str54("_ENV", &mut out);
    out
}

#[test]
fn e2e_group1_mobile_and_game_engines() {
    let dir = fresh_temp_dir("group1");

    // 1. Lua 5.4 + Cocos2d-x .jsc (XXTEA + zlib)
    let lua_bytes = build_lua54_xor_sum();
    let luac_path = dir.join("xor_sum.luac");
    std::fs::write(&luac_path, &lua_bytes).unwrap();
    let lua_src = run_cuts_ok(&dir, &["lua-dump", luac_path.to_str().unwrap()]);
    println!("=== [1a] Lua 5.4 ===\n{lua_src}");
    assert!(lua_src.contains("xor_sum = function(n, key)"));
    assert!(lua_src.contains("for i = 1, n do"));
    assert!(lua_src.contains("if ((i % 2) == 0) then"));

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&lua_bytes).unwrap();
    let zipped = enc.finish().unwrap();
    let key = b"CutsAnythingKey!";
    let mut jsc = b"COCOS2DX".to_vec();
    jsc.extend_from_slice(&encrypt_xxtea(&zipped, key));
    let jsc_path = dir.join("script.jsc");
    std::fs::write(&jsc_path, &jsc).unwrap();
    let jsc_src = run_cuts_ok(
        &dir,
        &[
            "lua-dump",
            jsc_path.to_str().unwrap(),
            "--xxtea-key",
            "CutsAnythingKey!",
            "--xxtea-sign",
            "COCOS2DX",
        ],
    );
    assert!(jsc_src.contains("for i = 1, n do"));

    // 2. Electron app.asar inspect + materialize
    let payload = b"function signRequest(body) { return body + ':ok'; }\n";
    let json = format!(
        "{{\"files\":{{\"app.js\":{{\"offset\":\"0\",\"size\":{}}}}}}}",
        payload.len()
    );
    let pad = (4 - (json.len() % 4)) % 4;
    let inner_payload = 4 + json.len() + pad;
    let header_size = 4 + inner_payload;
    let mut asar = Vec::new();
    asar.extend_from_slice(&4u32.to_le_bytes());
    asar.extend_from_slice(&(header_size as u32).to_le_bytes());
    asar.extend_from_slice(&(inner_payload as u32).to_le_bytes());
    asar.extend_from_slice(&(json.len() as u32).to_le_bytes());
    asar.extend_from_slice(json.as_bytes());
    asar.resize(asar.len() + pad, 0);
    asar.extend_from_slice(payload);
    let asar_path = dir.join("app.asar");
    std::fs::write(&asar_path, &asar).unwrap();
    let inspect_asar = run_cuts_ok(&dir, &["inspect", asar_path.to_str().unwrap()]);
    println!("=== [2] Electron ASAR inspect ===\n{inspect_asar}");
    assert!(inspect_asar.contains("\"kind\":\"asar\""));
    assert!(inspect_asar.contains("app.js"));
    let obj_dir = dir.join("objects");
    let mat_asar = run_cuts_ok(
        &dir,
        &[
            "materialize",
            asar_path.to_str().unwrap(),
            "0",
            "--output-dir",
            obj_dir.to_str().unwrap(),
        ],
    );
    let mat_json: serde_json::Value = serde_json::from_str(&mat_asar).unwrap();
    let extracted_js = std::fs::read(mat_json["path"].as_str().unwrap()).unwrap();
    assert_eq!(extracted_js, payload);

    // 3. React Native Hermes .hbc v96
    let hbc_code = [
        104u8, 0, 1, // LoadParam r0, 1
        104, 1, 2, // LoadParam r1, 2
        137, 10, 0, 1, // JLess +10 -> 16
        29, 2, 0, 1, // Sub r2, r0, r1
        92, 2, // Ret r2
        106, 3, 10, // LoadConstUInt8 r3, 10
        22, 2, 1, 3, // Add r2, r1, r3
        92, 2, // Ret r2
    ];
    let hbc_strings = b"globaldiffOrBoostlogs";
    let fh_base = 128usize;
    let ss_base = fh_base + 16;
    let storage_base = ss_base + 12;
    let bc_base = (storage_base + hbc_strings.len() + 3) & !3;
    let total_hbc = bc_base + hbc_code.len();
    let mut hbc = vec![0u8; total_hbc];
    hbc[0..8].copy_from_slice(&0x1F19_03C1_03BC_1FC6u64.to_le_bytes());
    hbc[8..12].copy_from_slice(&96u32.to_le_bytes());
    hbc[32..36].copy_from_slice(&(total_hbc as u32).to_le_bytes());
    hbc[40..44].copy_from_slice(&1u32.to_le_bytes());
    hbc[52..56].copy_from_slice(&3u32.to_le_bytes());
    hbc[60..64].copy_from_slice(&(hbc_strings.len() as u32).to_le_bytes());
    hbc[fh_base..fh_base + 4]
        .copy_from_slice(&((bc_base as u32 & 0x01ff_ffff) | (3u32 << 25)).to_le_bytes());
    hbc[fh_base + 4..fh_base + 8]
        .copy_from_slice(&((hbc_code.len() as u32 & 0x7fff) | (1u32 << 15)).to_le_bytes());
    hbc[fh_base + 8..fh_base + 12].copy_from_slice(&(4u32 << 25).to_le_bytes());
    hbc[fh_base + 12..fh_base + 16].copy_from_slice(&(0x04u32 << 24).to_le_bytes());
    hbc[ss_base..ss_base + 4].copy_from_slice(&(0u32 | (6u32 << 24)).to_le_bytes());
    hbc[ss_base + 4..ss_base + 8].copy_from_slice(&((6u32 << 1) | (11u32 << 24)).to_le_bytes());
    hbc[ss_base + 8..ss_base + 12].copy_from_slice(&((17u32 << 1) | (4u32 << 24)).to_le_bytes());
    hbc[storage_base..storage_base + hbc_strings.len()].copy_from_slice(hbc_strings);
    hbc[bc_base..bc_base + hbc_code.len()].copy_from_slice(&hbc_code);
    let hbc_path = dir.join("index.android.bundle");
    std::fs::write(&hbc_path, &hbc).unwrap();
    let hbc_js = run_cuts_ok(
        &dir,
        &["hermes-dump", hbc_path.to_str().unwrap(), "--function", "0"],
    );
    println!("=== [3] Hermes .hbc v96 ===\n{hbc_js}");
    assert!(hbc_js.contains("function diffOrBoost(arg0, arg1)"));
    assert!(hbc_js.contains("if ((arg0 >= arg1)) {"));
    assert!(hbc_js.contains("return (arg0 - arg1);"));

    // 4. Unity IL2CPP global-metadata.dat + ARM64 libil2cpp.so decompile + annotation apply
    let mut strs = Vec::new();
    let mut add_s = |s: &str| -> u32 {
        let o = strs.len() as u32;
        strs.extend_from_slice(s.as_bytes());
        strs.push(0);
        o
    };
    let img_o = add_s("Assembly-CSharp.dll");
    let ns_o = add_s("Game");
    let ty_o = add_s("Logic");
    let fn_o = add_s("SquareSum");
    let p0_o = add_s("a");
    let p1_o = add_s("b");
    let lit = b"UnitySecret\0";
    let mut params = Vec::new();
    for (pi, po) in [p0_o, p1_o].into_iter().enumerate() {
        params.extend_from_slice(&po.to_le_bytes());
        params.extend_from_slice(&(0x0800_0001u32 + pi as u32).to_le_bytes());
        params.extend_from_slice(&0i32.to_le_bytes());
    }
    let mut tr = [0u8; 32];
    tr[0..4].copy_from_slice(&ty_o.to_le_bytes());
    tr[4..8].copy_from_slice(&ns_o.to_le_bytes());
    tr[12..14].copy_from_slice(&1u16.to_le_bytes());
    let mut mr = [0u8; 32];
    mr[0..4].copy_from_slice(&fn_o.to_le_bytes());
    mr[16..20].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    mr[26..28].copy_from_slice(&2u16.to_le_bytes());
    let mut ir = [0u8; 40];
    ir[0..4].copy_from_slice(&img_o.to_le_bytes());
    ir[12..16].copy_from_slice(&1u32.to_le_bytes());
    let sl_off = 256usize;
    let sld_off = sl_off + 8;
    let str_off = sld_off + lit.len();
    let m_off = str_off + strs.len();
    let p_off = m_off + mr.len();
    let t_off = p_off + params.len();
    let i_off = t_off + tr.len();
    let mut meta = vec![0u8; i_off + ir.len()];
    meta[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
    meta[4..8].copy_from_slice(&29u32.to_le_bytes());
    meta[0x08..0x0c].copy_from_slice(&(sl_off as u32).to_le_bytes());
    meta[0x0c..0x10].copy_from_slice(&8u32.to_le_bytes());
    meta[0x10..0x14].copy_from_slice(&(sld_off as u32).to_le_bytes());
    meta[0x14..0x18].copy_from_slice(&(lit.len() as u32).to_le_bytes());
    meta[0x18..0x1c].copy_from_slice(&(str_off as u32).to_le_bytes());
    meta[0x1c..0x20].copy_from_slice(&(strs.len() as u32).to_le_bytes());
    meta[0x30..0x34].copy_from_slice(&(m_off as u32).to_le_bytes());
    meta[0x34..0x38].copy_from_slice(&(mr.len() as u32).to_le_bytes());
    meta[0x58..0x5c].copy_from_slice(&(p_off as u32).to_le_bytes());
    meta[0x5c..0x60].copy_from_slice(&(params.len() as u32).to_le_bytes());
    meta[0xa0..0xa4].copy_from_slice(&(t_off as u32).to_le_bytes());
    meta[0xa4..0xa8].copy_from_slice(&(tr.len() as u32).to_le_bytes());
    meta[0xa8..0xac].copy_from_slice(&(i_off as u32).to_le_bytes());
    meta[0xac..0xb0].copy_from_slice(&(ir.len() as u32).to_le_bytes());
    meta[sl_off..sl_off + 4].copy_from_slice(&(lit.len() as u32 - 1).to_le_bytes());
    meta[sld_off..sld_off + lit.len()].copy_from_slice(lit);
    meta[str_off..str_off + strs.len()].copy_from_slice(&strs);
    meta[m_off..m_off + mr.len()].copy_from_slice(&mr);
    meta[p_off..p_off + params.len()].copy_from_slice(&params);
    meta[t_off..t_off + tr.len()].copy_from_slice(&tr);
    meta[i_off..i_off + ir.len()].copy_from_slice(&ir);

    // ARM64: add x0, x0, x1; mul x0, x0, x0; ret
    let arm64_sq = [
        0x00u8, 0x00, 0x01, 0x8b, // add x0, x0, x1
        0x00, 0x7c, 0x00, 0x9b, // mul x0, x0, x0
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let mut il2cpp_data = vec![0u8; 0x60];
    let mod_name = b"Assembly-CSharp.dll\0";
    il2cpp_data[0..mod_name.len()].copy_from_slice(mod_name);
    il2cpp_data[0x20..0x28].copy_from_slice(&0x401000u64.to_le_bytes()); // methodPointers[0]
    il2cpp_data[0x30..0x38].copy_from_slice(&0x402000u64.to_le_bytes()); // moduleName
    il2cpp_data[0x38..0x40].copy_from_slice(&1u64.to_le_bytes()); // methodPointerCount
    il2cpp_data[0x40..0x48].copy_from_slice(&0x402020u64.to_le_bytes()); // methodPointers
    let libil2cpp = build_elf64(
        183,
        3,
        0x401000,
        &[
            ElfSectionSpec {
                name: ".text",
                sh_type: 1,
                sh_flags: 6,
                vaddr: 0x401000,
                p_flags: Some(5),
                data: &arm64_sq,
            },
            ElfSectionSpec {
                name: ".data",
                sh_type: 1,
                sh_flags: 3,
                vaddr: 0x402000,
                p_flags: Some(6),
                data: &il2cpp_data,
            },
        ],
        &[],
    );
    let meta_path = dir.join("global-metadata.dat");
    let il2cpp_path = dir.join("libil2cpp.so");
    std::fs::write(&meta_path, &meta).unwrap();
    std::fs::write(&il2cpp_path, &libil2cpp).unwrap();
    let store_dir = dir.join("store");
    let il2cpp_dec = run_cuts_ok(
        &dir,
        &[
            "il2cpp-decompile",
            il2cpp_path.to_str().unwrap(),
            "--metadata",
            meta_path.to_str().unwrap(),
            "--method",
            "SquareSum",
            "--apply-annotations",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    );
    println!("=== [4] Unity IL2CPP ARM64 Decompile ===\n{il2cpp_dec}");
    assert!(il2cpp_dec.contains("Game.Logic.SquareSum"));
    assert!(il2cpp_dec.contains("return"));

    // 5. Flutter/Dart AOT libapp.so
    let dart_code = [
        0xfdu8, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
        0xfd, 0x03, 0x00, 0x91, // mov x29, sp
        0x60, 0x27, 0x40, 0xf9, // ldr x0, [x27, #0x48]
        0x00, 0x00, 0x01, 0x8b, // add x0, x0, x1
        0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let mut dart_snap = vec![0u8; 256];
    for base in [0usize, 128usize] {
        dart_snap[base..base + 4].copy_from_slice(&[0xf5, 0xf5, 0xdc, 0xdc]);
        dart_snap[base + 8..base + 16].copy_from_slice(&96u64.to_le_bytes());
        dart_snap[base + 24..base + 24 + 32].copy_from_slice(&[b'a'; 32]);
        dart_snap[base + 56..base + 75].copy_from_slice(b"product arm64-linux");
    }
    let libapp = build_elf64(
        183,
        3,
        0x401000,
        &[
            ElfSectionSpec {
                name: ".text",
                sh_type: 1,
                sh_flags: 6,
                vaddr: 0x401000,
                p_flags: Some(5),
                data: &dart_code,
            },
            ElfSectionSpec {
                name: ".data",
                sh_type: 1,
                sh_flags: 3,
                vaddr: 0x402000,
                p_flags: Some(4),
                data: &dart_snap,
            },
        ],
        &[
            ElfSymSpec {
                name: "_kDartIsolateSnapshotInstructions",
                value: 0x401000,
                size: dart_code.len() as u64,
                info: (1 << 4) | 2,
                shndx: 1,
            },
            ElfSymSpec {
                name: "_kDartVmSnapshotData",
                value: 0x402000,
                size: 128,
                info: (1 << 4) | 1,
                shndx: 2,
            },
            ElfSymSpec {
                name: "_kDartIsolateSnapshotData",
                value: 0x402080,
                size: 128,
                info: (1 << 4) | 1,
                shndx: 2,
            },
        ],
    );
    let libapp_path = dir.join("libapp.so");
    std::fs::write(&libapp_path, &libapp).unwrap();
    let dart_dec = run_cuts_ok(
        &dir,
        &[
            "dart-inspect",
            libapp_path.to_str().unwrap(),
            "--decompile",
            "dart_fn_0",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    );
    println!("=== [5] Flutter Dart AOT Decompile ===\n{dart_dec}");
    assert!(dart_dec.contains("dart_fn_0"));
    assert!(dart_dec.contains("return"));

    // 6. Unreal .uasset Kismet Blueprint VM via parse/CLI
    let u_names = [
        "CalculateDamage",
        "BaseDamage",
        "Armor",
        "Greater_IntInt",
        "Subtract_IntInt",
        "FinalDamage",
    ];
    let mut then_bc = vec![0x0f];
    then_bc.extend_from_slice(&5u64.to_le_bytes());
    then_bc.push(0x00);
    then_bc.extend_from_slice(&5u64.to_le_bytes());
    then_bc.push(0x68);
    then_bc.extend_from_slice(&4u64.to_le_bytes());
    then_bc.push(0x00);
    then_bc.extend_from_slice(&1u64.to_le_bytes());
    then_bc.push(0x00);
    then_bc.extend_from_slice(&2u64.to_le_bytes());
    then_bc.push(0x16);
    let mut else_bc = vec![0x0f];
    else_bc.extend_from_slice(&5u64.to_le_bytes());
    else_bc.push(0x00);
    else_bc.extend_from_slice(&5u64.to_le_bytes());
    else_bc.push(0x26);
    let cond_len = 1 + 8 + (1 + 8) * 2 + 1;
    let else_off = (1 + 4 + cond_len) + then_bc.len() + (1 + 4);
    let end_off = else_off + else_bc.len();
    let mut bc = vec![0x07];
    bc.extend_from_slice(&(else_off as u32).to_le_bytes());
    bc.push(0x68);
    bc.extend_from_slice(&3u64.to_le_bytes());
    bc.push(0x00);
    bc.extend_from_slice(&1u64.to_le_bytes());
    bc.push(0x00);
    bc.extend_from_slice(&2u64.to_le_bytes());
    bc.push(0x16);
    bc.extend_from_slice(&then_bc);
    bc.push(0x06);
    bc.extend_from_slice(&(end_off as u32).to_le_bytes());
    bc.extend_from_slice(&else_bc);
    bc.push(0x04);
    bc.push(0x00);
    bc.extend_from_slice(&5u64.to_le_bytes());
    bc.push(0x53);

    let mut nmap = Vec::new();
    for s in u_names {
        nmap.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
        nmap.extend_from_slice(s.as_bytes());
        nmap.push(0);
        nmap.extend_from_slice(&0u32.to_le_bytes());
    }
    let name_off = 128usize;
    let exp_off = name_off + nmap.len();
    let bc_off = exp_off + 40;
    let mut uasset = vec![0u8; bc_off + bc.len()];
    uasset[0..4].copy_from_slice(&0x9E2A_83C1u32.to_le_bytes());
    uasset[4..8].copy_from_slice(&(-7i32).to_le_bytes());
    uasset[8..12].copy_from_slice(&864i32.to_le_bytes());
    uasset[12..16].copy_from_slice(&526i32.to_le_bytes());
    uasset[24..28].copy_from_slice(&(bc_off as i32).to_le_bytes());
    uasset[28..32].copy_from_slice(&5i32.to_le_bytes());
    uasset[32..37].copy_from_slice(b"None\0");
    uasset[41..45].copy_from_slice(&(u_names.len() as i32).to_le_bytes());
    uasset[45..49].copy_from_slice(&(name_off as i32).to_le_bytes());
    uasset[57..61].copy_from_slice(&1i32.to_le_bytes());
    uasset[61..65].copy_from_slice(&(exp_off as i32).to_le_bytes());
    uasset[name_off..name_off + nmap.len()].copy_from_slice(&nmap);
    uasset[exp_off + 16..exp_off + 24].copy_from_slice(&(bc.len() as i64).to_le_bytes());
    uasset[exp_off + 24..exp_off + 32].copy_from_slice(&(bc_off as i64).to_le_bytes());
    uasset[exp_off + 36..exp_off + 40].copy_from_slice(&(bc.len() as u32).to_le_bytes());
    uasset[bc_off..].copy_from_slice(&bc);

    let uasset_path = dir.join("Damage.uasset");
    std::fs::write(&uasset_path, &uasset).unwrap();
    let unreal_src = run_cuts_ok(&dir, &["unreal-dump", uasset_path.to_str().unwrap()]);
    println!("=== [6] Unreal .uasset Kismet Blueprint VM ===\n{unreal_src}");
    assert!(unreal_src.contains("void CalculateDamage()"));
    assert!(unreal_src.contains("FinalDamage = (BaseDamage - Armor);"));

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Group 2 & Group 3 tests (UPX -> Decompile, Deobfuscate + .init_array,
//                        SPIR-V + DXBC SM4, EVM ERC-20, eBPF XDP, Legacy NE)
// ---------------------------------------------------------------------------

fn nrv2b_literal_block(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut word_offset = 0usize;
    let mut word = 0u32;
    let mut bit = 31i32;
    out.extend_from_slice(&[0u8; 4]);
    let mut push_bit = |b: u32, out_vec: &mut Vec<u8>| {
        if bit < 0 {
            out_vec[word_offset..word_offset + 4].copy_from_slice(&word.to_le_bytes());
            word_offset = out_vec.len();
            out_vec.extend_from_slice(&[0u8; 4]);
            word = 0;
            bit = 31;
        }
        if b != 0 {
            word |= 1u32 << (bit as u32);
        }
        bit -= 1;
    };
    for &b in data {
        push_bit(1, &mut out);
        out.push(b);
    }
    push_bit(0, &mut out);
    for idx in (0..24).rev() {
        push_bit((0x0100_0002u32 >> idx) & 1, &mut out);
        push_bit(u32::from(idx == 0), &mut out);
    }
    out.push(0xff);
    out[word_offset..word_offset + 4].copy_from_slice(&word.to_le_bytes());
    out
}

#[test]
fn e2e_group2_and_group3_all_domains() {
    let dir = fresh_temp_dir("group23");
    let store_dir = dir.join("store");

    // 7. UPX-packed x86_64 ELF -> upx-unpack -> cuts decompile!
    // x86_64 function @ 0x401000: mov eax, edi; imul eax, esi; add eax, 42; call helper(+2); ret; helper: xor eax, 15; ret
    let x64_code = [
        0x89u8, 0xf8, // mov eax, edi
        0x0f, 0xaf, 0xc6, // imul eax, esi
        0x83, 0xc0, 0x2a, // add eax, 42
        0xe8, 0x01, 0x00, 0x00, 0x00, // call +1 -> xor_helper (exercises CT26 filter!)
        0xc3, // ret
        0x83, 0xf0, 0x0f, // xor eax, 15
        0xc3, // ret
    ];
    let orig_elf = build_elf64(
        62,
        2,
        0x401000,
        &[ElfSectionSpec {
            name: ".text",
            sh_type: 1,
            sh_flags: 6,
            vaddr: 0x401000,
            p_flags: Some(5),
            data: &x64_code,
        }],
        &[ElfSymSpec {
            name: "calc_token",
            value: 0x401000,
            size: x64_code.len() as u64,
            info: (1 << 4) | 2,
            shndx: 1,
        }],
    );
    let mut filtered = orig_elf.clone();
    let mut i = 0usize;
    while i + 5 <= filtered.len() {
        if filtered[i] == 0xe8 || filtered[i] == 0xe9 {
            let rel = i32::from_le_bytes(filtered[i + 1..i + 5].try_into().unwrap());
            let abs = (i as u32).wrapping_add(rel as u32);
            let be = abs.to_be_bytes();
            filtered[i + 1] = 0;
            filtered[i + 2] = be[1];
            filtered[i + 3] = be[2];
            filtered[i + 4] = be[3];
            i += 5;
        } else {
            i += 1;
        }
    }
    let cpr = nrv2b_literal_block(&filtered);
    let mut upx_elf = orig_elf[..0x40].to_vec();
    upx_elf.extend_from_slice(&0u32.to_le_bytes());
    upx_elf.extend_from_slice(b"UPX!");
    upx_elf.extend_from_slice(&[0, 13, 24, 0]);
    upx_elf.extend_from_slice(&0u32.to_le_bytes());
    upx_elf.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes());
    upx_elf.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes());
    upx_elf.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes());
    upx_elf.extend_from_slice(&(cpr.len() as u32).to_le_bytes());
    upx_elf.extend_from_slice(&[2, 0x26, 0, 0]);
    upx_elf.extend_from_slice(&cpr);
    upx_elf.extend_from_slice(b"UPX!");
    upx_elf.extend_from_slice(&[13, 24, 2, 8]);
    upx_elf.extend_from_slice(&cuts::upx::adler32(&orig_elf).to_le_bytes());
    upx_elf.extend_from_slice(&cuts::upx::adler32(&cpr).to_le_bytes());
    upx_elf.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes());
    upx_elf.extend_from_slice(&(cpr.len() as u32).to_le_bytes());
    upx_elf.extend_from_slice(&(orig_elf.len() as u32).to_le_bytes());
    upx_elf.extend_from_slice(&[0x26, 0, 0, 0]);

    let upx_path = dir.join("packed.elf");
    let unpacked_path = dir.join("unpacked.elf");
    std::fs::write(&upx_path, &upx_elf).unwrap();
    let upx_out = run_cuts_ok(
        &dir,
        &[
            "upx-unpack",
            upx_path.to_str().unwrap(),
            "--output",
            unpacked_path.to_str().unwrap(),
            "--json",
        ],
    );
    println!("=== [7a] UPX Unpack ===\n{upx_out}");
    assert!(upx_out.contains("\"adler_verified\": true"));
    let decomp_unpacked = run_cuts_ok(
        &dir,
        &[
            "decompile",
            unpacked_path.to_str().unwrap(),
            "0x401000",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    );
    println!("=== [7b] Decompiled Unpacked ELF ===\n{decomp_unpacked}");
    assert!(decomp_unpacked.contains("calc_token") || decomp_unpacked.contains("return"));

    // 8. Deobfuscate ELF: `.init_array` constructor decrypts XOR secret into .data + MBA function!
    // Wait: constructor @ 0x401000 decrypts 16 bytes at 0x402000 with key 0x5a via clean x86_64 loop:
    //   mov rdi, 0x402000 (48 bf 00 20 40 00 00 00 00 00)
    //   xor ecx, ecx      (31 c9)
    //   loop:
    //   xor byte ptr [rdi + rcx], 0x5a (80 34 0f 5a)
    //   inc rcx           (48 ff c1)
    //   cmp rcx, 16       (48 83 f9 10)
    //   jb loop           (72 f3)
    //   xor eax, eax      (31 c0)
    //   ret               (c3)
    // Target fn `check_secret` @ 0x401040: loads `0x402000` (`mov rax, 0x402000; ret` = `48 b8 00 20 40 00 00 00 00 00 c3`)
    let mut text_deobf = vec![0x90u8; 0x60];
    let init_ctor = [
        0x48u8, 0xbf, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdi, 0x402000
        0x31, 0xc9, // xor ecx, ecx
        0x80, 0x34, 0x0f, 0x5a, // xor byte ptr [rdi + rcx], 0x5a
        0x48, 0xff, 0xc1, // inc rcx
        0x48, 0x83, 0xf9, 0x10, // cmp rcx, 16
        0x72, 0xf3, // jb -13
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    text_deobf[0..init_ctor.len()].copy_from_slice(&init_ctor);
    // @ 0x401040: mov rax, 0x402000; ret
    let get_secret = [
        0x48u8, 0xb8, 0x00, 0x20, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc3,
    ];
    text_deobf[0x40..0x40 + get_secret.len()].copy_from_slice(&get_secret);

    let secret_plain = b"API_SECRET_KEY!\0";
    let mut secret_enc = [0u8; 16];
    for k in 0..16 {
        secret_enc[k] = secret_plain[k] ^ 0x5a;
    }
    let init_array_bytes = 0x401000u64.to_le_bytes();
    let obf_elf = build_elf64(
        62,
        2,
        0x401040,
        &[
            ElfSectionSpec {
                name: ".text",
                sh_type: 1,
                sh_flags: 6,
                vaddr: 0x401000,
                p_flags: Some(5),
                data: &text_deobf,
            },
            ElfSectionSpec {
                name: ".data",
                sh_type: 1,
                sh_flags: 3,
                vaddr: 0x402000,
                p_flags: Some(6),
                data: &secret_enc,
            },
            ElfSectionSpec {
                name: ".init_array",
                sh_type: 14, // SHT_INIT_ARRAY
                sh_flags: 3,
                vaddr: 0x403000,
                p_flags: Some(4),
                data: &init_array_bytes,
            },
        ],
        &[ElfSymSpec {
            name: "get_secret",
            value: 0x401040,
            size: get_secret.len() as u64,
            info: (1 << 4) | 2,
            shndx: 1,
        }],
    );
    let obf_path = dir.join("obf.elf");
    std::fs::write(&obf_path, &obf_elf).unwrap();
    let deobf_out = run_cuts_ok(
        &dir,
        &[
            "deobfuscate",
            obf_path.to_str().unwrap(),
            "--function",
            "get_secret",
            "--emulate-init",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    );
    println!("=== [8] Deobfuscate + .init_array Emulation ===\n{deobf_out}");
    assert!(deobf_out.contains("API_SECRET_KEY!"));
    assert!(deobf_out.contains("Deobfuscated get_secret"));

    // Also test OLLVM CFF + MBA algorithmic core directly so zero stubs exist anywhere
    let mba_src = "int64_t f(int64_t a, int64_t b) {\n  uint32_t state = 0x10;\n  while (1) {\n    switch (state) {\n      case 0x10:\n        acc = (a ^ b) + 2 * (a & b);\n        state = (acc > 10) ? 0x20 : 0x30;\n        break;\n      case 0x20:\n        return acc;\n      case 0x30:\n        return 0;\n    }\n  }\n}\n";
    let (unflat, did, states) = cuts::deobfuscate::unflatten_cff_source(mba_src);
    let (clean_mba, mba_cnt) = cuts::deobfuscate::simplify_c_source(&unflat);
    assert!(did && states == 3 && mba_cnt == 1 && clean_mba.contains("acc = a + b;"));

    // 9a. Direct3D DXBC SM4.0 SHDR (no stub!)
    let mut shdr_words: Vec<u32> = vec![
        0x0000_0040, // SM4.0 Pixel shader (program=0, major=4, minor=0)
        0,           // length placeholder
        // dcl_input v0.xyzw (op=98, len=3, op_type=1)
        (3 << 24) | 98,
        (1 << 12) | (1 << 20) | (0xf << 4) | 2,
        0,
        // dcl_input v1.xyzw (op=98, len=3, op_type=1)
        (3 << 24) | 98,
        (1 << 12) | (1 << 20) | (0xf << 4) | 2,
        1,
        // dcl_output o0.xyzw (op=101, len=3, op_type=2)
        (3 << 24) | 101,
        (2 << 12) | (1 << 20) | (0xf << 4) | 2,
        0,
        // dcl_temps 1 (op=103, len=2)
        (2 << 24) | 103,
        1,
        // dp3 r0.x, v0.xyzw, v1.xyzw (op=20, len=7)
        (7 << 24) | 20,
        (0 << 12) | (1 << 20) | (1 << 4) | 2,
        0,
        (1 << 12) | (1 << 20) | (0xe4 << 4) | (1 << 2) | 2,
        0,
        (1 << 12) | (1 << 20) | (0xe4 << 4) | (1 << 2) | 2,
        1,
        // mov o0.xyzw, r0.xxxx (op=60, len=5)
        (5 << 24) | 60,
        (2 << 12) | (1 << 20) | (0xf << 4) | 2,
        0,
        (0 << 12) | (1 << 20) | (0 << 4) | (1 << 2) | 2,
        0,
        // ret (op=68, len=1)
        (1 << 24) | 68,
    ];
    shdr_words[1] = shdr_words.len() as u32;
    let shdr_bytes: Vec<u8> = shdr_words
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let chunk_off = 36u32;
    let total_dxbc = chunk_off as usize + 8 + shdr_bytes.len();
    let mut dxbc = vec![0u8; total_dxbc];
    dxbc[0..4].copy_from_slice(b"DXBC");
    dxbc[20..24].copy_from_slice(&1u32.to_le_bytes());
    dxbc[24..28].copy_from_slice(&(total_dxbc as u32).to_le_bytes());
    dxbc[28..32].copy_from_slice(&1u32.to_le_bytes());
    dxbc[32..36].copy_from_slice(&chunk_off.to_le_bytes());
    let co = chunk_off as usize;
    dxbc[co..co + 4].copy_from_slice(b"SHDR");
    dxbc[co + 4..co + 8].copy_from_slice(&(shdr_bytes.len() as u32).to_le_bytes());
    dxbc[co + 8..].copy_from_slice(&shdr_bytes);
    let dxbc_path = dir.join("lighting.dxbc");
    std::fs::write(&dxbc_path, &dxbc).unwrap();
    let dxbc_glsl = run_cuts_ok(&dir, &["spirv-dump", dxbc_path.to_str().unwrap()]);
    println!("=== [9a] Direct3D DXBC SM4 Shader ===\n{dxbc_glsl}");
    assert!(dxbc_glsl.contains("#version 450"));
    assert!(dxbc_glsl.contains("in vec4 in_v0;"));
    assert!(dxbc_glsl.contains("in vec4 in_v1;"));
    assert!(dxbc_glsl.contains("vec4 r0;"));
    assert!(dxbc_glsl.contains("dot(in_v0, in_v1)"));
    assert!(dxbc_glsl.contains("out_o0 = r0.x;"));
    assert!(!dxbc_glsl.contains("inspected"));

    // 9b. SPIR-V binary shader -> GLSL 450
    let mut spv_words = vec![0x0723_0203u32, 0x0001_0000, 0, 12, 0];
    let mut push_spv = |op: u16, ops: &[u32]| {
        spv_words.push((((1 + ops.len()) as u32) << 16) | u32::from(op));
        spv_words.extend_from_slice(ops);
    };
    push_spv(15, &[4, 4, u32::from_le_bytes(*b"main"), 0, 8, 9]);
    push_spv(5, &[8, u32::from_le_bytes(*b"vPos"), 0]);
    push_spv(5, &[9, u32::from_le_bytes(*b"oCol"), 0]);
    push_spv(71, &[8, 30, 0]);
    push_spv(71, &[9, 30, 0]);
    push_spv(19, &[2]);
    push_spv(33, &[3, 2]);
    push_spv(22, &[5, 32]);
    push_spv(23, &[6, 5, 4]);
    push_spv(32, &[7, 1, 6]);
    push_spv(32, &[10, 3, 6]);
    push_spv(59, &[7, 8, 1]);
    push_spv(59, &[10, 9, 3]);
    push_spv(54, &[2, 4, 0, 3]);
    push_spv(248, &[11]);
    push_spv(61, &[6, 11, 8]);
    push_spv(62, &[9, 11]);
    push_spv(253, &[]);
    push_spv(56, &[]);
    let spv_bytes: Vec<u8> = spv_words
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let spv_path = dir.join("frag.spv");
    std::fs::write(&spv_path, &spv_bytes).unwrap();
    let spv_glsl = run_cuts_ok(&dir, &["spirv-dump", spv_path.to_str().unwrap()]);
    println!("=== [9b] SPIR-V Fragment Shader ===\n{spv_glsl}");
    assert!(spv_glsl.contains("#version 450"));
    assert!(spv_glsl.contains("oCol = vPos;"));

    // 10. Ethereum EVM Contract (ERC-20 transfer)
    let mut evm = Vec::new();
    let p1 = |v: u8, b: &mut Vec<u8>| b.extend_from_slice(&[0x60, v]);
    p1(0, &mut evm);
    evm.push(0x35);
    p1(0xe0, &mut evm);
    evm.extend_from_slice(&[0x90, 0x1c, 0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14]);
    let patch_entry = evm.len() + 1;
    p1(0, &mut evm);
    evm.extend_from_slice(&[0x57, 0x5f, 0x5f, 0xfd]);
    evm[patch_entry] = evm.len() as u8;
    evm.extend_from_slice(&[0x5b, 0x33, 0x5f, 0x52, 0x5f]);
    p1(32, &mut evm);
    evm.push(0x52);
    p1(64, &mut evm);
    evm.extend_from_slice(&[0x5f, 0x20, 0x54]);
    p1(36, &mut evm);
    evm.extend_from_slice(&[0x35, 0x90, 0x10, 0x15]);
    let patch_ok = evm.len() + 1;
    p1(0, &mut evm);
    evm.extend_from_slice(&[0x57, 0x5f, 0x5f, 0xfd]);
    evm[patch_ok] = evm.len() as u8;
    evm.push(0x5b);
    p1(4, &mut evm);
    evm.extend_from_slice(&[0x35, 0x5f, 0x52, 0x5f]);
    p1(32, &mut evm);
    evm.push(0x52);
    p1(36, &mut evm);
    evm.push(0x35);
    p1(64, &mut evm);
    evm.extend_from_slice(&[0x5f, 0x20, 0x55]);
    p1(1, &mut evm);
    evm.extend_from_slice(&[0x5f, 0x52]);
    p1(32, &mut evm);
    evm.extend_from_slice(&[0x5f, 0xf3]);
    let evm_path = dir.join("erc20.hex");
    let mut hex_str = "0x".to_owned();
    for b in &evm {
        hex_str.push_str(&format!("{b:02x}"));
    }
    std::fs::write(&evm_path, &hex_str).unwrap();
    let sol = run_cuts_ok(&dir, &["evm-dump", evm_path.to_str().unwrap()]);
    println!("=== [10] Ethereum EVM Contract ===\n{sol}");
    assert!(sol.contains("function transfer(address to, uint256 amount)"));
    assert!(sol.contains("require("));
    assert!(sol.contains("storage[map_0[arg0]] = arg1;"));

    // 11. Linux eBPF ELF XDP filter
    let bpf_ins = |op: u8, dst: u8, src: u8, off: i16, imm: i32| -> Vec<u8> {
        let mut b = vec![op, (dst & 0xf) | ((src & 0xf) << 4), 0, 0, 0, 0, 0, 0];
        b[2..4].copy_from_slice(&off.to_le_bytes());
        b[4..8].copy_from_slice(&imm.to_le_bytes());
        b
    };
    let mut bpf_code = Vec::new();
    bpf_code.extend(bpf_ins(0x61, 2, 1, 0, 0));
    bpf_code.extend(bpf_ins(0x61, 3, 1, 4, 0));
    bpf_code.extend(bpf_ins(0x07, 2, 0, 0, 14));
    bpf_code.extend(bpf_ins(0x2d, 2, 3, 3, 0)); // if (r2 > r3) goto +3 -> pc 7 (XDP_DROP=1)
    bpf_code.extend(bpf_ins(0x85, 0, 0, 0, 1));
    bpf_code.extend(bpf_ins(0xb7, 0, 0, 0, 2));
    bpf_code.extend(bpf_ins(0x95, 0, 0, 0, 0));
    bpf_code.extend(bpf_ins(0xb7, 0, 0, 0, 1));
    bpf_code.extend(bpf_ins(0x95, 0, 0, 0, 0));
    let bpf_elf = build_elf64(
        247,
        1,
        0,
        &[ElfSectionSpec {
            name: "xdp",
            sh_type: 1,
            sh_flags: 6,
            vaddr: 0,
            p_flags: None,
            data: &bpf_code,
        }],
        &[ElfSymSpec {
            name: "xdp_drop_filter",
            value: 0,
            size: bpf_code.len() as u64,
            info: (1 << 4) | 2,
            shndx: 1,
        }],
    );
    let bpf_path = dir.join("xdp.o");
    std::fs::write(&bpf_path, &bpf_elf).unwrap();
    let bpf_c = run_cuts_ok(&dir, &["ebpf-dump", bpf_path.to_str().unwrap()]);
    println!("=== [11] Linux eBPF XDP C ===\n{bpf_c}");
    assert!(bpf_c.contains("int64_t xdp_drop_filter(void *ctx)"));
    assert!(bpf_c.contains("bpf_map_lookup_elem("));

    // 12. Win16 16-bit NE DLL
    let ne_code = [
        0x55u8, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x03, 0x46, 0x08, 0x3d, 0x64, 0x00, 0x7e, 0x08, 0x6a,
        0x01, 0x9a, 0, 0, 0, 0, 0x5d, 0xca, 0x04, 0x00,
    ];
    let lfanew = 0x80usize;
    let seg_off = 512usize;
    let rel_off = seg_off + ne_code.len();
    let mut ne = vec![0u8; rel_off + 10];
    ne[0..2].copy_from_slice(b"MZ");
    ne[0x3c..0x40].copy_from_slice(&(lfanew as u32).to_le_bytes());
    ne[lfanew..lfanew + 2].copy_from_slice(b"NE");
    ne[lfanew + 0x04..lfanew + 0x06].copy_from_slice(&0x64u16.to_le_bytes());
    ne[lfanew + 0x06..lfanew + 0x08].copy_from_slice(&6u16.to_le_bytes());
    ne[lfanew + 0x0c..lfanew + 0x0e].copy_from_slice(&0x8302u16.to_le_bytes());
    ne[lfanew + 0x1c..lfanew + 0x1e].copy_from_slice(&1u16.to_le_bytes());
    ne[lfanew + 0x1e..lfanew + 0x20].copy_from_slice(&1u16.to_le_bytes());
    ne[lfanew + 0x22..lfanew + 0x24].copy_from_slice(&0x40u16.to_le_bytes());
    ne[lfanew + 0x26..lfanew + 0x28].copy_from_slice(&0x48u16.to_le_bytes());
    ne[lfanew + 0x28..lfanew + 0x2a].copy_from_slice(&0x5cu16.to_le_bytes());
    ne[lfanew + 0x2a..lfanew + 0x2c].copy_from_slice(&0x5eu16.to_le_bytes());
    ne[lfanew + 0x32..lfanew + 0x34].copy_from_slice(&9u16.to_le_bytes());
    ne[lfanew + 0x36] = 2;
    ne[lfanew + 0x40..lfanew + 0x42].copy_from_slice(&1u16.to_le_bytes());
    ne[lfanew + 0x42..lfanew + 0x44].copy_from_slice(&(ne_code.len() as u16).to_le_bytes());
    ne[lfanew + 0x44..lfanew + 0x46].copy_from_slice(&0x0100u16.to_le_bytes());
    let res = b"\x07CALCDLL\x00\x00\x07COMPUTE\x01\x00\x00";
    ne[lfanew + 0x48..lfanew + 0x48 + res.len()].copy_from_slice(res);
    ne[lfanew + 0x5e..lfanew + 0x5e + 5].copy_from_slice(b"\x04USER");
    ne[lfanew + 0x64..lfanew + 0x6a].copy_from_slice(&[1, 1, 1, 0, 0, 0]);
    ne[seg_off..seg_off + ne_code.len()].copy_from_slice(&ne_code);
    ne[rel_off..rel_off + 10].copy_from_slice(&[1, 0, 3, 1, 17, 0, 1, 0, 1, 0]);
    let ne_path = dir.join("calc.dll");
    std::fs::write(&ne_path, &ne).unwrap();
    let ne_c = run_cuts_ok(&dir, &["legacy-dump", ne_path.to_str().unwrap()]);
    println!("=== [12] Win16 16-bit NE DLL ===\n{ne_c}");
    assert!(ne_c.contains("uint16_t COMPUTE(void)"));
    assert!(ne_c.contains("USER_MessageBox(1)"));
    assert!(ne_c.contains("return (arg_0 + arg_1);"));

    let _ = std::fs::remove_dir_all(&dir);
}

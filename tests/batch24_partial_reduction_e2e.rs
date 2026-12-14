//! End-to-end verification of Batch 24 AArch64 partial-reduction rules via
//! `cuts sweep-export` on a synthetic EM_AARCH64 ET_DYN shared library.

use std::collections::BTreeMap;
use std::process::Command;

use base64::{Engine, engine::general_purpose::STANDARD};

#[path = "common/native_fixtures.rs"]
mod fixtures;

const TEXT_OFFSET: usize = 0x1000;
const TEXT_VADDR: u64 = 0x1000;
const NOP: u32 = 0xd503_201f;

fn put(bytes: &mut Vec<u8>, at: usize, value: &[u8]) {
    if bytes.len() < at + value.len() {
        bytes.resize(at + value.len(), 0);
    }
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn push_u16(out: &mut Vec<u8>, val: u16) {
    out.extend_from_slice(&val.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, val: u64) {
    out.extend_from_slice(&val.to_le_bytes());
}

struct ShdrSpec {
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
}

fn push_shdr(out: &mut Vec<u8>, s: ShdrSpec) {
    push_u32(out, s.name);
    push_u32(out, s.sh_type);
    push_u64(out, s.flags);
    push_u64(out, s.addr);
    push_u64(out, s.offset);
    push_u64(out, s.size);
    push_u32(out, s.link);
    push_u32(out, s.info);
    push_u64(out, s.align);
    push_u64(out, s.entsize);
}

fn push_sym(out: &mut Vec<u8>, name: u32, info: u8, shndx: u16, value: u64, size: u64) {
    push_u32(out, name);
    out.push(info);
    out.push(0);
    push_u16(out, shndx);
    push_u64(out, value);
    push_u64(out, size);
}

fn add_cstr(table: &mut Vec<u8>, s: &str) -> u32 {
    let off = table.len() as u32;
    table.extend_from_slice(s.as_bytes());
    table.push(0);
    off
}

fn aarch64_batch24_elf() -> Vec<u8> {
    let funcs: &[(&str, u64, &[u32])] = &[
        (
            "_ZN7MMCodec11AudioStream8setSpeedEf",
            0x1000,
            &[0xbd00_0800, 0x5280_0000, 0xd65f_03c0],
        ),
        (
            "_ZN7MMCodec11AudioStreamC2EPFvvE",
            0x1010,
            &[0x6f00_e400, 0x3d80_0000, 0xd65f_03c0],
        ),
        ("emptyStub", 0x1020, &[0xd65f_03c0]),
        (
            "varFn",
            0x1030,
            &[
                0xd104_03ff,
                0xa908_13e3,
                0xa909_1be5,
                0xf900_53e7,
                0xad00_07e0,
                0xad01_0fe2,
                0xad02_17e4,
                0xad03_1fe6,
                0x9280_04e8,
                0xf2df_f008,
                0xf900_5be8,
                0x5280_0000,
                0x9104_03ff,
                0xd65f_03c0,
            ],
        ),
    ];

    let mut text = Vec::new();
    let mut strtab = vec![0u8];
    let mut symtab = Vec::new();
    push_sym(&mut symtab, 0, 0, 0, 0, 0);

    for &(name, vaddr, insns) in funcs {
        let rel = usize::try_from(vaddr - TEXT_VADDR).unwrap();
        while text.len() < rel {
            text.extend_from_slice(&NOP.to_le_bytes());
        }
        let start = text.len();
        for &word in insns {
            text.extend_from_slice(&word.to_le_bytes());
        }
        let size = (text.len() - start) as u64;
        let st_name = add_cstr(&mut strtab, name);
        push_sym(&mut symtab, st_name, 0x12, 1, vaddr, size);
    }

    let mut shstrtab = vec![0u8];
    let sh_text_name = add_cstr(&mut shstrtab, ".text");
    let sh_symtab_name = add_cstr(&mut shstrtab, ".symtab");
    let sh_strtab_name = add_cstr(&mut shstrtab, ".strtab");
    let sh_shstrtab_name = add_cstr(&mut shstrtab, ".shstrtab");

    let mut out = vec![0u8; TEXT_OFFSET];
    put(&mut out, TEXT_OFFSET, &text);

    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let symtab_off = out.len() as u64;
    let symtab_size = symtab.len() as u64;
    out.extend_from_slice(&symtab);

    let strtab_off = out.len() as u64;
    let strtab_size = strtab.len() as u64;
    out.extend_from_slice(&strtab);

    let shstrtab_off = out.len() as u64;
    let shstrtab_size = shstrtab.len() as u64;
    out.extend_from_slice(&shstrtab);

    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;

    // 5 section headers: NULL, .text, .symtab, .strtab, .shstrtab
    push_shdr(
        &mut out,
        ShdrSpec {
            name: 0,
            sh_type: 0,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            align: 0,
            entsize: 0,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: sh_text_name,
            sh_type: 1,
            flags: 6,
            addr: TEXT_VADDR,
            offset: TEXT_OFFSET as u64,
            size: text.len() as u64,
            link: 0,
            info: 0,
            align: 16,
            entsize: 0,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: sh_symtab_name,
            sh_type: 2,
            flags: 0,
            addr: 0,
            offset: symtab_off,
            size: symtab_size,
            link: 3,
            info: 1,
            align: 8,
            entsize: 24,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: sh_strtab_name,
            sh_type: 3,
            flags: 0,
            addr: 0,
            offset: strtab_off,
            size: strtab_size,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: sh_shstrtab_name,
            sh_type: 3,
            flags: 0,
            addr: 0,
            offset: shstrtab_off,
            size: shstrtab_size,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
    );

    // ELF64 header
    put(&mut out, 0, b"\x7fELF\x02\x01\x01");
    out[16..18].copy_from_slice(&3_u16.to_le_bytes()); // ET_DYN
    out[18..20].copy_from_slice(&183_u16.to_le_bytes()); // EM_AARCH64
    out[20..24].copy_from_slice(&1_u32.to_le_bytes());
    out[24..32].copy_from_slice(&0_u64.to_le_bytes()); // e_entry
    out[32..40].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff
    out[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
    out[52..54].copy_from_slice(&64_u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56_u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&1_u16.to_le_bytes()); // e_phnum
    out[58..60].copy_from_slice(&64_u16.to_le_bytes()); // e_shentsize
    out[60..62].copy_from_slice(&5_u16.to_le_bytes()); // e_shnum
    out[62..64].copy_from_slice(&4_u16.to_le_bytes()); // e_shstrndx

    // 1 PT_LOAD program header at offset 64
    out[64..68].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
    out[68..72].copy_from_slice(&5_u32.to_le_bytes()); // PF_R | PF_X
    out[72..80].copy_from_slice(&(TEXT_OFFSET as u64).to_le_bytes());
    out[80..88].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    out[88..96].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    out[96..104].copy_from_slice(&(text.len() as u64).to_le_bytes());
    out[104..112].copy_from_slice(&(text.len() as u64).to_le_bytes());
    out[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());

    out
}

#[test]
fn aarch64_batch24_cases_sweep_complete_without_unknowns() {
    let scratch = fixtures::Scratch::new("batch24-aarch64-sweep");
    let so_path = scratch.0.join("libbatch24.so");
    std::fs::write(&so_path, aarch64_batch24_elf()).unwrap();

    let tsv_path = scratch.0.join("sweep.tsv");
    let output = Command::new(env!("CARGO_BIN_EXE_cuts"))
        .args(["sweep-export"])
        .arg(&so_path)
        .arg("--output")
        .arg(&tsv_path)
        .arg("--workers")
        .arg("2")
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running cuts sweep-export");
    assert!(
        output.status.success(),
        "sweep-export failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let tsv = std::fs::read_to_string(&tsv_path).unwrap();
    let mut rows: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in tsv.lines() {
        let mut cols = line.split('\t');
        let Some(addr) = cols.next() else { continue };
        let Some(status) = cols.next() else { continue };
        let Some(encoded) = cols.next() else { continue };
        let code = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
        rows.insert(addr.to_owned(), (status.to_owned(), code));
    }

    for addr in ["0x1000", "0x1010", "0x1020", "0x1030"] {
        let (status, code) = rows
            .get(addr)
            .unwrap_or_else(|| panic!("missing row for {addr} in TSV:\n{tsv}"));
        assert_eq!(status, "complete", "{addr} was {status}:\n{code}");
        assert!(
            !code.contains("unknown_") && !code.contains("undefined_"),
            "{addr} contains unknown/undefined placeholder:\n{code}"
        );
    }

    let (_, var_code) = &rows["0x1030"];
    let header = var_code
        .lines()
        .find(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("//")
        })
        .unwrap_or("");
    assert!(
        !header.contains("float") && !header.contains("double"),
        "varFn header unexpectedly contains float/double save-area parameters: {header}\n{var_code}"
    );
}

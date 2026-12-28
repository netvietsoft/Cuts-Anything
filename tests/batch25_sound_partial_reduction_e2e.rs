//! End-to-end verification of Batch 25 sound AArch64 partial-reduction rules
//! via `cuts sweep-export` on a synthetic EM_AARCH64 ET_DYN shared library.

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

fn aarch64_batch25_elf() -> Vec<u8> {
    let funcs: &[(&str, u64, &[u32])] = &[
        // 0x1000: void/int leaf helper (`mov w0, #0; ret`)
        ("voidHelper", 0x1000, &[0x5280_0000, 0xd65f_03c0]),
        // 0x1010: stores integer w0 to [x1], returns 0
        ("sinkInt", 0x1010, &[0xb900_0020, 0x5280_0000, 0xd65f_03c0]),
        // 0x1020: diamond `if (x0 != 0) voidHelper(); sinkInt(1, x1);` (`Phi(LiveIn(v0), CallResult)`)
        (
            "diamondCaller",
            0x1020,
            &[
                0xa9be_7bfd,
                0xf900_0bf3,
                0xaa01_03f3,
                0xb400_0040,
                0x97ff_fff4,
                0x5280_0020,
                0xaa13_03e1,
                0x97ff_fff5,
                0x5280_0000,
                0xf940_0bf3,
                0xa8c2_7bfd,
                0xd65f_03c0,
            ],
        ),
        // 0x1060: early check (`cbnz w0, ret`) + large-frame `va_start` via alias `x9 = sp + #1024`
        // + Clang `movn x8, #0x27; movk x8, #0xff80, lsl #32`
        (
            "earlyCheckLargeVaFn",
            0x1060,
            &[
                0x3500_0060,
                0x5280_0000,
                0xd65f_03c0,
                0xd114_03ff,
                0x9110_03e9,
                0xa908_1123,
                0xa909_1925,
                0xf900_5127,
                0xad00_0520,
                0xad01_0d22,
                0xad02_1524,
                0xad03_1d26,
                0x9280_04e8,
                0xf2df_f008,
                0xf900_5528,
                0x5280_0000,
                0x9114_03ff,
                0xd65f_03c0,
            ],
        ),
        // 0x10c0: early-exit `cbz x0, ret` + 128-bit memory copy (`ldr q0, [x1]; str q0, [x0]`)
        (
            "copyChunk128",
            0x10c0,
            &[0xb400_0060, 0x3dc0_0020, 0x3d80_0000, 0xd65f_03c0],
        ),
        // 0x10e0: un-overloaded SWIG JNI setter (`Java_com_example_ModJNI_Float2_1x_1set`)
        (
            "Java_com_example_ModJNI_Float2_1x_1set",
            0x10e0,
            &[
                0xb400_0080,
                0xb400_0061,
                0xb400_0042,
                0xbd00_0040,
                0xd65f_03c0,
            ],
        ),
        // 0x1100: floatSink2(w0, x1, s0, s1) -> float (`str w0, [x1]; fadd s0, s0, s1; ret`)
        (
            "floatSink2",
            0x1100,
            &[0xb900_0020, 0x1e21_2800, 0xd65f_03c0],
        ),
        // 0x1120: fcselFloatReturn(w0, s0, s1) -> float (`cmp w0, #0; fcsel s0, s0, s1, gt; ret`)
        (
            "fcselFloatReturn",
            0x1120,
            &[0x7100_001f, 0x1e21_cc00, 0xd65f_03c0],
        ),
        // 0x1140: spareFloatArgCaller (`fadd s1, s0, s2; bl floatSink2`) where `s0` is read by `s1`
        (
            "spareFloatArgCaller",
            0x1140,
            &[
                0xa9bf_7bfd,
                0x1e22_2801,
                0x97ff_ffee,
                0xa8c1_7bfd,
                0xd65f_03c0,
            ],
        ),
        // 0x1160: partialFprVaFn (`v2..v7` suffix FPR save + Clang 64-bit `movn x8, #0x5f, lsl #32; movk x8, #0xffc8`)
        (
            "partialFprVaFn",
            0x1160,
            &[
                0xd103_83ff,
                0xad00_0fe2,
                0xad01_17e4,
                0xad02_1fe6,
                0xa906_8be1,
                0xa907_93e3,
                0xa908_9be5,
                0xf900_4fe7,
                0x92c0_0be8,
                0xf29f_f908,
                0xf900_5fe8,
                0x1e21_2800,
                0xbd00_0000,
                0x5280_0000,
                0x9103_83ff,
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

    put(&mut out, 0, b"\x7fELF\x02\x01\x01");
    out[16..18].copy_from_slice(&3_u16.to_le_bytes());
    out[18..20].copy_from_slice(&183_u16.to_le_bytes());
    out[20..24].copy_from_slice(&1_u32.to_le_bytes());
    out[24..32].copy_from_slice(&0_u64.to_le_bytes());
    out[32..40].copy_from_slice(&64_u64.to_le_bytes());
    out[40..48].copy_from_slice(&shoff.to_le_bytes());
    out[52..54].copy_from_slice(&64_u16.to_le_bytes());
    out[54..56].copy_from_slice(&56_u16.to_le_bytes());
    out[56..58].copy_from_slice(&1_u16.to_le_bytes());
    out[58..60].copy_from_slice(&64_u16.to_le_bytes());
    out[60..62].copy_from_slice(&5_u16.to_le_bytes());
    out[62..64].copy_from_slice(&4_u16.to_le_bytes());

    out[64..68].copy_from_slice(&1_u32.to_le_bytes());
    out[68..72].copy_from_slice(&5_u32.to_le_bytes());
    out[72..80].copy_from_slice(&(TEXT_OFFSET as u64).to_le_bytes());
    out[80..88].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    out[88..96].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    out[96..104].copy_from_slice(&(text.len() as u64).to_le_bytes());
    out[104..112].copy_from_slice(&(text.len() as u64).to_le_bytes());
    out[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());

    out
}

#[test]
fn aarch64_batch25_sound_cases_sweep_complete() {
    let scratch = fixtures::Scratch::new("batch25-aarch64-sweep");
    let so_path = scratch.0.join("libbatch25.so");
    std::fs::write(&so_path, aarch64_batch25_elf()).unwrap();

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

    for addr in [
        "0x1000", "0x1010", "0x1020", "0x1060", "0x10c0", "0x10e0", "0x1100", "0x1120", "0x1140",
        "0x1160",
    ] {
        let (status, code) = rows
            .get(addr)
            .unwrap_or_else(|| panic!("missing row for {addr} in TSV:\n{tsv}"));
        assert_eq!(status, "complete", "{addr} was {status}:\n{code}");
        assert!(
            !code.contains("unknown_")
                && !code.contains("undefined_")
                && !code.contains("__result_v"),
            "{addr} contains unknown/undefined/__result_v placeholder:\n{code}"
        );
    }

    let (_, va_code) = &rows["0x1060"];
    let header = va_code
        .lines()
        .find(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("//")
        })
        .unwrap_or("");
    assert!(
        !header.contains("float") && !header.contains("double") && !header.contains("uint128_t"),
        "earlyCheckLargeVaFn header unexpectedly contains float/double/uint128_t: {header}\n{va_code}"
    );

    let (_, partial_va_code) = &rows["0x1160"];
    let partial_va_header = partial_va_code
        .lines()
        .find(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("//")
        })
        .unwrap_or("");
    assert!(
        partial_va_header.contains("v0")
            && partial_va_header.contains("v1")
            && !["v2", "v3", "v4", "v5", "v6", "v7", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
                .iter()
                .any(|reg| partial_va_header.contains(reg)),
        "partialFprVaFn header should declare v0/v1 without spilling v2..v7 or x1..x7: {partial_va_header}\n{partial_va_code}"
    );
}

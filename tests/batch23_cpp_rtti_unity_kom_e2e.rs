//! Batch 23 End-to-End Verification Suite:
//! - C++ AST deterministic filename truncation (`<= 96` chars) preventing NTFS `os error 123` + helper-struct brace preservation
//! - Komprese (`\x7fKOM`) healthy/corrupt diagnostics in `sar_diagnostics`
//! - Itanium C++ RTTI recovery via `DT_ANDROID_RELA` (`APS2`) & static `libc++` fallback (`ELF64`)
//! - Generic Java SDK stub synthesis (`Pair<T0, T1>`, `Function1<T0, T1>`, nested inner classes) passing `verify_workspace_build`

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use cuts::classes::{self, Abi, Source};
use cuts::cpp_ast::{self, CppDecompileOptions};
use cuts::dev_polish::{ClassNode, LineageGraph};
use cuts::function_index;
use cuts::image::Image;
use cuts::komprese;
use cuts::oss_resolver::{OssPolicy, create_scoped_temp_dir};
use cuts::sar_diagnostics::{self, FileIssueKind, SarDiagnosticsInput};
use cuts::store;
use cuts::verify_build;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn push_elf64_phdr(
    buf: &mut [u8],
    at: usize,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
) {
    buf[at..at + 4].copy_from_slice(&p_type.to_le_bytes());
    buf[at + 4..at + 8].copy_from_slice(&p_flags.to_le_bytes());
    buf[at + 8..at + 16].copy_from_slice(&p_offset.to_le_bytes());
    buf[at + 16..at + 24].copy_from_slice(&p_vaddr.to_le_bytes());
    buf[at + 24..at + 32].copy_from_slice(&p_vaddr.to_le_bytes());
    buf[at + 32..at + 40].copy_from_slice(&p_filesz.to_le_bytes());
    buf[at + 40..at + 48].copy_from_slice(&p_memsz.to_le_bytes());
    buf[at + 48..at + 56].copy_from_slice(&0x1000u64.to_le_bytes());
}

fn push_elf64_sym(
    symtab: &mut Vec<u8>,
    strtab: &mut Vec<u8>,
    name: &str,
    value: u64,
    size: u64,
    shndx: u16,
    info: u8,
) -> u32 {
    let idx = (symtab.len() / 24) as u32;
    let name_off = if name.is_empty() {
        0u32
    } else {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        off
    };
    symtab.extend_from_slice(&name_off.to_le_bytes());
    symtab.push(info);
    symtab.push(0);
    symtab.extend_from_slice(&shndx.to_le_bytes());
    symtab.extend_from_slice(&value.to_le_bytes());
    symtab.extend_from_slice(&size.to_le_bytes());
    idx
}

#[allow(clippy::too_many_arguments)]
fn push_elf64_shdr(
    buf: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    buf.extend_from_slice(&sh_name.to_le_bytes());
    buf.extend_from_slice(&sh_type.to_le_bytes());
    buf.extend_from_slice(&sh_flags.to_le_bytes());
    buf.extend_from_slice(&sh_addr.to_le_bytes());
    buf.extend_from_slice(&sh_offset.to_le_bytes());
    buf.extend_from_slice(&sh_size.to_le_bytes());
    buf.extend_from_slice(&sh_link.to_le_bytes());
    buf.extend_from_slice(&sh_info.to_le_bytes());
    buf.extend_from_slice(&sh_addralign.to_le_bytes());
    buf.extend_from_slice(&sh_entsize.to_le_bytes());
}

fn push_sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v as u8) & 0x7f;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_uleb(out: &mut Vec<u8>, mut v: u64) {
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

fn build_synthetic_komprese(uncompressed: &[u8]) -> Vec<u8> {
    assert!(uncompressed.len() <= 64);
    let mut meta = Vec::new();
    push_uleb(&mut meta, uncompressed.len() as u64);
    push_uleb(&mut meta, 0);
    push_uleb(&mut meta, 0);
    while meta.len() % 4 != 0 {
        meta.push(0);
    }
    let meta_crc = komprese::crc32_ieee(&meta);
    let hdr_tail = [komprese::FORMAT_VERSION, 0, 0, 0];
    let hdr_crc = komprese::crc32_ieee(&hdr_tail);

    let mut out = Vec::new();
    out.extend_from_slice(komprese::MAGIC);
    out.extend_from_slice(&hdr_tail);
    out.extend_from_slice(&hdr_crc.to_le_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(&meta_crc.to_le_bytes());
    out.extend_from_slice(uncompressed);
    out
}

fn make_long_itanium_method_symbol() -> String {
    let mut s = String::from("_ZN");
    for idx in 0..14 {
        let seg = format!("LongTemplateNamespacePart_{idx:02}");
        s.push_str(&format!("{}{seg}", seg.len()));
    }
    s.push_str("4workEv");
    assert!(s.len() > 300);
    s
}

#[test]
fn cpp_ast_truncates_long_template_stems_and_balances_struct_preamble_braces() {
    let dir = create_scoped_temp_dir("b23_cpp_ast_e2e").unwrap();
    let so_path = dir.path().join("liblongcpp.so");
    let store_dir = dir.path().join("store");
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let mut elf = vec![0u8; 8192];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    push_elf64_phdr(&mut elf, 64, 1, 5, 0, 0, 8192, 8192);

    // 0x1000: ret
    elf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let long_sym = make_long_itanium_method_symbol();
    let mut strtab = vec![0u8];
    let mut symtab = Vec::new();
    push_elf64_sym(&mut symtab, &mut strtab, "", 0, 0, 0, 0);
    push_elf64_sym(&mut symtab, &mut strtab, &long_sym, 0x1000, 4, 1, 0x12);

    let sym_off = 0x1200usize;
    let str_off = 0x1400usize;
    let shstr_off = 0x1800usize;
    let shdr_off = 0x1900usize;

    elf[sym_off..sym_off + symtab.len()].copy_from_slice(&symtab);
    elf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);

    let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    elf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

    let mut shdrs = Vec::new();
    push_elf64_shdr(&mut shdrs, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_elf64_shdr(&mut shdrs, 1, 1, 6, 0x1000, 0x1000, 16, 0, 0, 4, 0);
    push_elf64_shdr(
        &mut shdrs,
        7,
        2,
        0,
        0,
        sym_off as u64,
        symtab.len() as u64,
        3,
        1,
        8,
        24,
    );
    push_elf64_shdr(
        &mut shdrs,
        15,
        3,
        0,
        0,
        str_off as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    push_elf64_shdr(
        &mut shdrs,
        23,
        3,
        0,
        0,
        shstr_off as u64,
        shstr.len() as u64,
        0,
        0,
        1,
        0,
    );
    elf[shdr_off..shdr_off + shdrs.len()].copy_from_slice(&shdrs);
    elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&5u16.to_le_bytes());
    elf[62..64].copy_from_slice(&4u16.to_le_bytes());
    fs::write(&so_path, &elf).unwrap();

    let rep = cpp_ast::decompile_cpp_path(
        &so_path,
        Some(&store_dir),
        &CppDecompileOptions {
            max_functions: 16,
            class_filter: None,
            oss_policy: OssPolicy::Decompile,
            oss_cache: None,
            normalize_stl: true,
        },
    )
    .expect("cpp_ast must succeed on >300-char template symbol");
    // `ns_00::...::ns_13::work()` names a scope, but nothing says it is a
    // class (no RTTI, constructor, `const` member or template arguments).
    assert!(rep.scopes_recovered >= 1);
    assert_eq!(rep.functions_total, 1);
    for f in rep.headers.iter().chain(rep.sources.iter()) {
        let fname = Path::new(&f.relative_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        assert!(
            fname.len() <= 96,
            "stem too long ({}): {}",
            fname.len(),
            f.relative_path
        );
        let dest = ws.join(&f.relative_path);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(dest, &f.source).unwrap();
    }

    let vb = verify_build::verify_workspace_build(&ws).unwrap();
    assert_eq!(vb.status, "ok", "unexpected C++ verify diagnostics: {vb:?}");
}

#[test]
fn sar_diagnostics_recognizes_valid_and_corrupt_komprese_containers() {
    let dir = create_scoped_temp_dir("b23_komprese_diag_e2e").unwrap();
    let zip_path = dir.path().join("native_kom.zip");
    let out_dir = dir.path().join("diag_out");

    let good_kom = build_synthetic_komprese(b"synthetic valid native payload");
    let mut bad_kom = good_kom.clone();
    let last = bad_kom.len() - 1;
    bad_kom[last] ^= 0xff;
    // Flip metadata CRC byte (bytes 12..20 contain meta uleb + meta_crc before payload)
    let crc_idx = 12 + 4;
    bad_kom[crc_idx] ^= 0x55;

    {
        let mut zw = ZipWriter::new(File::create(&zip_path).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("lib/arm64-v8a/libgood_kom.so", opts).unwrap();
        zw.write_all(&good_kom).unwrap();
        zw.start_file("lib/arm64-v8a/libbad_kom.so", opts).unwrap();
        zw.write_all(&bad_kom).unwrap();
        zw.finish().unwrap();
    }

    let mut lg = LineageGraph::new();
    lg.register_class(ClassNode {
        fqn: "NativeHost".into(),
        simple_name: "NativeHost".into(),
        language: "cpp".into(),
        super_fqn: None,
        interfaces: Vec::new(),
        direct_subclasses: Vec::new(),
        vtable_va: None,
        estimated_size: None,
        methods: Vec::new(),
        oss_deps: Vec::new(),
    });
    lg.finalize();

    let rep = sar_diagnostics::run_sar_diagnostics_and_diagrams(&SarDiagnosticsInput {
        app_name: "KomDiagDemo",
        input_path: &zip_path,
        peeled: &[],
        binaries: &[],
        workspace_links: &[],
        jni_bridges: &[],
        collected_sources: &[],
        lineage: Some(&lg),
        unity: None,
        android: None,
        web: None,
        dart: None,
        state_flow: None,
        protocol: None,
        system_arch: None,
        behavioral_twin: None,
        max_functions: 8,
        output_dir: Some(&out_dir),
    })
    .unwrap();

    let good_rec = rep
        .files
        .iter()
        .find(|f| f.path.contains("libgood_kom.so"))
        .expect("good komprese record");
    assert_eq!(good_rec.detected_format, "Komprese(ELF)");
    assert_eq!(good_rec.category, FileIssueKind::Healthy);

    let bad_rec = rep
        .files
        .iter()
        .find(|f| f.path.contains("libbad_kom.so"))
        .expect("corrupt komprese record");
    assert_eq!(bad_rec.detected_format, "Komprese(ELF)");
    assert_eq!(bad_rec.category, FileIssueKind::Undecodable);
}

fn build_static_libcxx_aarch64_elf() -> Vec<u8> {
    // Layout:
    //   0x0000..0x1000: headers + RX .text (0x0400 ret)
    //   0x1000..0x2000: RO .rodata ("N10__cxxabiv117__class_type_infoE\0" @ 0x1000, "9StaticBox\0" @ 0x1040)
    //   0x2000..0x3000: RW .data.rel.ro
    //     - 0x2000: typeinfo for __class_type_info (vptr=0, name=0x1000)
    //     - 0x2020: vtable for __class_type_info (ott=0, ti=0x2000, slot0=0x0400) -> addr_pt=0x2030
    //     - 0x2040: typeinfo for StaticBox (vptr=0x2030, name=0x1040)
    //     - 0x2060: vtable for StaticBox (ott=0, ti=0x2040, slot0=0x0410) -> addr_pt=0x2070
    let mut elf = vec![0u8; 0x3800];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x0400u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&3u16.to_le_bytes());

    push_elf64_phdr(&mut elf, 64, 1, 5, 0, 0, 0x1000, 0x1000);
    push_elf64_phdr(&mut elf, 64 + 56, 1, 4, 0x1000, 0x1000, 0x1000, 0x1000);
    push_elf64_phdr(&mut elf, 64 + 112, 1, 6, 0x2000, 0x2000, 0x1000, 0x1000);

    // Code at 0x400 & 0x410: ret
    elf[0x0400..0x0404].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    elf[0x0410..0x0414].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let cti_name = b"N10__cxxabiv117__class_type_infoE\0";
    let demo_name = b"9StaticBox\0";
    elf[0x1000..0x1000 + cti_name.len()].copy_from_slice(cti_name);
    elf[0x1040..0x1040 + demo_name.len()].copy_from_slice(demo_name);

    elf[0x2008..0x2010].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[0x2028..0x2030].copy_from_slice(&0x2000u64.to_le_bytes());
    elf[0x2030..0x2038].copy_from_slice(&0x0400u64.to_le_bytes());

    elf[0x2040..0x2048].copy_from_slice(&0x2030u64.to_le_bytes());
    elf[0x2048..0x2050].copy_from_slice(&0x1040u64.to_le_bytes());
    elf[0x2068..0x2070].copy_from_slice(&0x2040u64.to_le_bytes());
    elf[0x2070..0x2078].copy_from_slice(&0x0410u64.to_le_bytes());

    let shstr = b"\0.text\0.rodata\0.data.rel.ro\0.shstrtab\0";
    let shstr_off = 0x3000usize;
    let shdr_off = 0x3100usize;
    elf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

    let mut shdrs = Vec::new();
    push_elf64_shdr(&mut shdrs, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_elf64_shdr(&mut shdrs, 1, 1, 6, 0x0400, 0x0400, 0x200, 0, 0, 4, 0);
    push_elf64_shdr(&mut shdrs, 7, 1, 2, 0x1000, 0x1000, 0x100, 0, 0, 8, 0);
    push_elf64_shdr(&mut shdrs, 15, 1, 3, 0x2000, 0x2000, 0x100, 0, 0, 8, 0);
    push_elf64_shdr(
        &mut shdrs,
        28,
        3,
        0,
        0,
        shstr_off as u64,
        shstr.len() as u64,
        0,
        0,
        1,
        0,
    );
    elf[shdr_off..shdr_off + shdrs.len()].copy_from_slice(&shdrs);
    elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&5u16.to_le_bytes());
    elf[62..64].copy_from_slice(&4u16.to_le_bytes());
    elf
}

fn build_aps2_dynamic_libcxx_aarch64_elf() -> Vec<u8> {
    // Layout:
    //   0x0000..0x1000: headers + .text (0x0400 ret)
    //   0x1000..0x2000: .rodata ("6ApsDyn\0" @ 0x1000), .dynstr @ 0x1100, .dynsym @ 0x1200, .rela.dyn APS2 @ 0x1300
    //   0x2000..0x3000: .data.rel.ro + .dynamic @ 0x2200
    //     - 0x2000: typeinfo for ApsDyn (vptr=APS2-bound sym #1, name=0x1000)
    //     - 0x2020: vtable for ApsDyn (ott=0, ti=0x2000, slot0=0x0400) -> addr_pt=0x2030
    let mut elf = vec![0u8; 0x3800];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x0400u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&4u16.to_le_bytes());

    elf[0x0400..0x0404].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    let aps_name = b"6ApsDyn\0";
    elf[0x1000..0x1000 + aps_name.len()].copy_from_slice(aps_name);

    let mut dynstr = vec![0u8];
    let mut dynsym = Vec::new();
    push_elf64_sym(&mut dynsym, &mut dynstr, "", 0, 0, 0, 0);
    // UND import symbol #1 (R_AARCH64_ABS64=257)
    let cti_sym_idx = push_elf64_sym(
        &mut dynsym,
        &mut dynstr,
        "_ZTVN10__cxxabiv117__class_type_infoE",
        0,
        0,
        0,
        0x11,
    );
    let dynstr_off = 0x1100usize;
    let dynsym_off = 0x1200usize;
    elf[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);
    elf[dynsym_off..dynsym_off + dynsym.len()].copy_from_slice(&dynsym);

    // APS2 stream: count=1, initial_offset=0x2000, group(size=1, flags=8|2|1=11), delta=0, info=(sym<<32)|257, addend=16
    let mut aps2 = b"APS2".to_vec();
    push_sleb(&mut aps2, 1);
    push_sleb(&mut aps2, 0x2000);
    push_sleb(&mut aps2, 1);
    push_sleb(&mut aps2, 11);
    push_sleb(&mut aps2, 0);
    let r_info = ((u64::from(cti_sym_idx) << 32) | 257u64) as i64;
    push_sleb(&mut aps2, r_info);
    push_sleb(&mut aps2, 16);
    let aps2_off = 0x1300usize;
    elf[aps2_off..aps2_off + aps2.len()].copy_from_slice(&aps2);

    // .data.rel.ro
    elf[0x2008..0x2010].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[0x2028..0x2030].copy_from_slice(&0x2000u64.to_le_bytes());
    elf[0x2030..0x2038].copy_from_slice(&0x0400u64.to_le_bytes());

    // .dynamic at 0x2200
    let dyn_off = 0x2200usize;
    let mut dyn_bytes = Vec::new();
    for (tag, val) in [
        (5u64, dynstr_off as u64),           // DT_STRTAB
        (10u64, dynstr.len() as u64),        // DT_STRSZ
        (6u64, dynsym_off as u64),           // DT_SYMTAB
        (11u64, 24u64),                      // DT_SYMENT
        (0x6000_0011u64, aps2_off as u64),   // DT_ANDROID_RELA
        (0x6000_0012u64, aps2.len() as u64), // DT_ANDROID_RELASZ
        (0u64, 0u64),                        // DT_NULL
    ] {
        dyn_bytes.extend_from_slice(&tag.to_le_bytes());
        dyn_bytes.extend_from_slice(&val.to_le_bytes());
    }
    elf[dyn_off..dyn_off + dyn_bytes.len()].copy_from_slice(&dyn_bytes);

    push_elf64_phdr(&mut elf, 64, 1, 5, 0, 0, 0x1000, 0x1000);
    push_elf64_phdr(&mut elf, 64 + 56, 1, 4, 0x1000, 0x1000, 0x1000, 0x1000);
    push_elf64_phdr(&mut elf, 64 + 112, 1, 6, 0x2000, 0x2000, 0x1000, 0x1000);
    push_elf64_phdr(
        &mut elf,
        64 + 168,
        2, // PT_DYNAMIC
        6,
        dyn_off as u64,
        dyn_off as u64,
        dyn_bytes.len() as u64,
        dyn_bytes.len() as u64,
    );

    let shstr =
        b"\0.text\0.rodata\0.dynstr\0.dynsym\0.rela.dyn\0.data.rel.ro\0.dynamic\0.shstrtab\0";
    let shstr_off = 0x3000usize;
    let shdr_off = 0x3100usize;
    elf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

    let mut shdrs = Vec::new();
    push_elf64_shdr(&mut shdrs, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_elf64_shdr(&mut shdrs, 1, 1, 6, 0x0400, 0x0400, 0x100, 0, 0, 4, 0);
    push_elf64_shdr(&mut shdrs, 7, 1, 2, 0x1000, 0x1000, 0x100, 0, 0, 8, 0);
    push_elf64_shdr(
        &mut shdrs,
        15,
        3,
        2,
        dynstr_off as u64,
        dynstr_off as u64,
        dynstr.len() as u64,
        0,
        0,
        1,
        0,
    );
    push_elf64_shdr(
        &mut shdrs,
        23,
        11,
        2,
        dynsym_off as u64,
        dynsym_off as u64,
        dynsym.len() as u64,
        3,
        1,
        8,
        24,
    );
    push_elf64_shdr(
        &mut shdrs,
        31,
        4,
        2,
        aps2_off as u64,
        aps2_off as u64,
        aps2.len() as u64,
        4,
        0,
        8,
        1,
    );
    push_elf64_shdr(&mut shdrs, 41, 1, 3, 0x2000, 0x2000, 0x100, 0, 0, 8, 0);
    push_elf64_shdr(
        &mut shdrs,
        54,
        6,
        3,
        dyn_off as u64,
        dyn_off as u64,
        dyn_bytes.len() as u64,
        3,
        0,
        8,
        16,
    );
    push_elf64_shdr(
        &mut shdrs,
        63,
        3,
        0,
        0,
        shstr_off as u64,
        shstr.len() as u64,
        0,
        0,
        1,
        0,
    );
    elf[shdr_off..shdr_off + shdrs.len()].copy_from_slice(&shdrs);
    elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&9u16.to_le_bytes());
    elf[62..64].copy_from_slice(&8u16.to_le_bytes());
    elf
}

#[test]
fn elf64_aps2_and_static_libcxx_recover_itanium_rtti_and_generic_java_stubs_compile() {
    let dir = create_scoped_temp_dir("b23_rtti_and_stubs_e2e").unwrap();
    let store_dir = dir.path().join("store");

    // 1A: Static libc++ fallback RTTI
    let static_so = dir.path().join("libstatic_rtti.so");
    fs::write(&static_so, build_static_libcxx_aarch64_elf()).unwrap();
    let snap1 =
        store::snapshot_input(&static_so, &store_dir, store::default_max_input_bytes()).unwrap();
    let img1 = Image::open(&static_so).unwrap();
    let idx1 = function_index::build(&store_dir, &snap1.binary_id, &snap1.path, &img1).unwrap();
    let model1 = classes::model_for(&snap1.binary_id, &img1, &idx1, None);
    assert_eq!(model1.abi, Abi::Itanium);
    assert!(
        model1
            .classes
            .iter()
            .any(|c| c.name == "StaticBox" && c.source == Source::ItaniumRtti),
        "expected StaticBox ItaniumRtti class, got: {:?}",
        model1
            .classes
            .iter()
            .map(|c| (&c.name, c.source))
            .collect::<Vec<_>>()
    );

    // 1B: Android DT_ANDROID_RELA ("APS2") dynamic symbol relocation RTTI
    let aps2_so = dir.path().join("libaps2_rtti.so");
    fs::write(&aps2_so, build_aps2_dynamic_libcxx_aarch64_elf()).unwrap();
    let snap2 =
        store::snapshot_input(&aps2_so, &store_dir, store::default_max_input_bytes()).unwrap();
    let img2 = Image::open(&aps2_so).unwrap();
    let idx2 = function_index::build(&store_dir, &snap2.binary_id, &snap2.path, &img2).unwrap();
    let model2 = classes::model_for(&snap2.binary_id, &img2, &idx2, None);
    assert_eq!(model2.abi, Abi::Itanium);
    assert!(
        model2
            .classes
            .iter()
            .any(|c| c.name == "ApsDyn" && c.source == Source::ItaniumRtti),
        "expected ApsDyn ItaniumRtti class from APS2, got: {:?}",
        model2
            .classes
            .iter()
            .map(|c| (&c.name, c.source))
            .collect::<Vec<_>>()
    );

    // 2: Generic Java stub synthesis + nested inline class conflict resolution
    let ws = dir.path().join("java_ws");
    fs::create_dir_all(ws.join("java/com/demo")).unwrap();
    fs::write(
        ws.join("java/com/demo/GenericHost.java"),
        "package com.demo;\n\
         import android.util.Pair;\n\
         import android.util.SparseArray;\n\
         import kotlin.jvm.functions.Function1;\n\
         import java.util.List;\n\
         public class GenericHost implements com.vendor.sdk.c.a {\n\
             private static final String META_KEY = \"android.app.lib_name\";\n\
             private final com.vendor.sdk.c helper = new com.vendor.sdk.c();\n\
             private final SparseArray<String> items = new SparseArray<>();\n\
             public GenericHost(List<androidx.sample.common.a> entries) {\n\
                 androidx.sample.common.a.b inner = new androidx.sample.common.a.b();\n\
                 androidx.media.common.a.b bld = new androidx.media.common.a.b();\n\
                 org.audio.a rec = new org.audio.a(this, 1, 2);\n\
                 Pair<String, Object> pair = new Pair<>();\n\
             }\n\
             public Function1<Object, Boolean> callback() { return null; }\n\
         }\n",
    )
    .unwrap();

    let rep = verify_build::verify_workspace_build(&ws).unwrap();
    assert_eq!(
        rep.status, "ok",
        "generic stub javac verification failed: {rep:?}"
    );
    let pair_stub =
        fs::read_to_string(ws.join("third_party/sdk_stubs/java/android/util/Pair.java")).unwrap();
    assert!(
        pair_stub.contains("public class Pair<T0, T1>"),
        "stub was: {pair_stub}"
    );
    let nested_stub =
        fs::read_to_string(ws.join("third_party/sdk_stubs/java/androidx/sample/common/a.java"))
            .unwrap();
    assert!(
        nested_stub.contains("public static class b"),
        "nested stub was: {nested_stub}"
    );
    let nested_iface_stub =
        fs::read_to_string(ws.join("third_party/sdk_stubs/java/com/vendor/sdk/c.java")).unwrap();
    assert!(
        nested_iface_stub.contains("public static interface a"),
        "nested interface stub was: {nested_iface_stub}"
    );
    let audio_stub =
        fs::read_to_string(ws.join("third_party/sdk_stubs/java/org/audio/a.java")).unwrap();
    assert!(
        audio_stub.contains("public class a") && audio_stub.contains("Object... args"),
        "audio stub was: {audio_stub}"
    );
    assert!(
        !ws.join("third_party/sdk_stubs/java/android/app/lib_name.java")
            .exists(),
        "string literal must not produce SDK stub"
    );
}

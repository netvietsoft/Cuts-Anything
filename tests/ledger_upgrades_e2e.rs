use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn cuts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cuts"))
}

fn run_cuts(dir: &Path, args: &[&str]) -> Output {
    Command::new(cuts_bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawning cuts executable")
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

struct ScratchDir(PathBuf);

#[cfg(windows)]
fn windows_user_sid() -> &'static str {
    static SID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SID.get_or_init(|| {
        let output = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .expect("reading test user SID");
        assert!(output.status.success(), "whoami /user failed");
        let text = String::from_utf8(output.stdout).expect("whoami SID is UTF-8");
        let sid = text
            .split('"')
            .nth(3)
            .expect("whoami CSV contains a SID")
            .to_owned();
        assert!(sid.starts_with("S-1-"), "whoami returned no SID");
        sid
    })
}

#[cfg(windows)]
fn windows_icacls(path: &Path, arguments: &[&str]) {
    let output = Command::new("icacls")
        .arg(path)
        .args(arguments)
        .output()
        .expect("setting private test directory ACL");
    assert!(
        output.status.success(),
        "icacls failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::var_os("CUTS_TEST_SCRATCH_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                #[cfg(windows)]
                {
                    std::env::var_os("LOCALAPPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(std::env::temp_dir)
                }
                #[cfg(not(windows))]
                {
                    std::env::temp_dir()
                }
            });
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = base.join(format!("e2e_{tag}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut builder = std::fs::DirBuilder::new();
            builder
                .recursive(true)
                .mode(0o700)
                .create(&path)
                .expect("create e2e scratch dir");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("chmod e2e scratch dir");
        }
        #[cfg(windows)]
        {
            std::fs::create_dir_all(&path).expect("create e2e scratch dir");
            let sid = windows_user_sid();
            windows_icacls(&path, &["/grant:r", &format!("*{sid}:(OI)(CI)(F)")]);
            windows_icacls(&path, &["/inheritance:r"]);
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            std::fs::create_dir_all(&path).expect("create e2e scratch dir");
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn encode_uleb(mut v: u64, out: &mut Vec<u8>) {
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
    let mut payload = Vec::new();
    if uncompressed.len() <= 64 {
        payload.extend_from_slice(uncompressed);
    } else {
        payload.push(uncompressed[0]);
        let body_end = uncompressed.len() - 63;
        let mut pos = 1usize;
        while pos < body_end {
            let chunk = (body_end - pos).min(0x1_0000);
            let hdr = (chunk - 1) as u16;
            payload.extend_from_slice(&hdr.to_le_bytes());
            payload.push(0);
            payload.extend_from_slice(&uncompressed[pos..pos + chunk]);
            pos += chunk;
        }
        payload.extend_from_slice(&uncompressed[pos..]);
    }

    let mut meta = Vec::new();
    encode_uleb(uncompressed.len() as u64, &mut meta);
    encode_uleb(0, &mut meta);
    encode_uleb(0, &mut meta);
    while meta.len() % 4 != 0 {
        meta.push(0);
    }
    let meta_crc = cuts::komprese::crc32_ieee(&meta);
    let hdr_tail = [cuts::komprese::FORMAT_VERSION, 0, 0, 0];
    let hdr_crc = cuts::komprese::crc32_ieee(&hdr_tail);

    let mut out = Vec::new();
    out.extend_from_slice(cuts::komprese::MAGIC);
    out.extend_from_slice(&hdr_tail);
    out.extend_from_slice(&hdr_crc.to_le_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(&meta_crc.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

fn build_minimal_aarch64_elf(code: &[u8], sym_name: &str, vaddr: u64) -> Vec<u8> {
    let text_off = 0x1000usize;
    let mut shstrtab = vec![0u8];
    let text_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let symtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let strtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let mut strtab = vec![0u8];
    let fn_name_off = strtab.len() as u32;
    strtab.extend_from_slice(sym_name.as_bytes());
    strtab.push(0);

    let mut symtab = vec![0u8; 48]; // null sym + 1 func sym (24 bytes each)
    symtab[24..28].copy_from_slice(&fn_name_off.to_le_bytes());
    symtab[28] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    symtab[30..32].copy_from_slice(&1u16.to_le_bytes()); // shndx = 1 (.text)
    symtab[32..40].copy_from_slice(&vaddr.to_le_bytes());
    symtab[40..48].copy_from_slice(&(code.len() as u64).to_le_bytes());

    let symtab_off = (text_off + code.len() + 15) & !15;
    let strtab_off = (symtab_off + symtab.len() + 15) & !15;
    let shstrtab_off = (strtab_off + strtab.len() + 15) & !15;
    let shdr_off = (shstrtab_off + shstrtab.len() + 15) & !15;
    let total = shdr_off + 5 * 64;

    let mut elf = vec![0u8; total];
    elf[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&vaddr.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // 1 PT_LOAD
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&5u16.to_le_bytes());
    elf[62..64].copy_from_slice(&4u16.to_le_bytes());

    // PT_LOAD covering [0..text_off + code.len()]
    let p = 64;
    let seg_end = (text_off + code.len()) as u64;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
    elf[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
    elf[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
    elf[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&seg_end.to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&seg_end.to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    elf[text_off..text_off + code.len()].copy_from_slice(code);
    elf[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
    elf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
    elf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

    let write_shdr = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      kind: u32,
                      flags: u64,
                      addr: u64,
                      off: usize,
                      sz: usize,
                      link: u32,
                      entsz: u64| {
        let base = shdr_off + idx * 64;
        buf[base..base + 4].copy_from_slice(&name.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&kind.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&addr.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&(off as u64).to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        buf[base + 40..base + 44].copy_from_slice(&link.to_le_bytes());
        buf[base + 56..base + 64].copy_from_slice(&entsz.to_le_bytes());
    };

    write_shdr(
        &mut elf,
        1,
        text_name_off,
        1,
        6,
        vaddr,
        text_off,
        code.len(),
        0,
        0,
    );
    write_shdr(
        &mut elf,
        2,
        symtab_name_off,
        2,
        0,
        0,
        symtab_off,
        symtab.len(),
        3,
        24,
    );
    write_shdr(
        &mut elf,
        3,
        strtab_name_off,
        3,
        0,
        0,
        strtab_off,
        strtab.len(),
        0,
        0,
    );
    write_shdr(
        &mut elf,
        4,
        shstrtab_name_off,
        3,
        0,
        0,
        shstrtab_off,
        shstrtab.len(),
        0,
        0,
    );
    elf
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn build_utf8_string_pool(strings: &[&str]) -> Vec<u8> {
    let mut pool_data = Vec::new();
    let mut offsets = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(pool_data.len() as u32);
        let b = s.as_bytes();
        pool_data.push(b.len() as u8);
        pool_data.push(b.len() as u8);
        pool_data.extend_from_slice(b);
        pool_data.push(0);
    }
    while pool_data.len() % 4 != 0 {
        pool_data.push(0);
    }
    let header_size = 28u32;
    let strings_start = header_size + (strings.len() as u32) * 4;
    let chunk_size = strings_start + pool_data.len() as u32;
    let mut out = Vec::with_capacity(chunk_size as usize);
    push_u16(&mut out, 0x0001);
    push_u16(&mut out, header_size as u16);
    push_u32(&mut out, chunk_size);
    push_u32(&mut out, strings.len() as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0x0100);
    push_u32(&mut out, strings_start);
    push_u32(&mut out, 0);
    for off in offsets {
        push_u32(&mut out, off);
    }
    out.extend_from_slice(&pool_data);
    out
}

fn build_synthetic_axml(pkg: &str) -> Vec<u8> {
    let strings = [
        "android",
        "http://schemas.android.com/apk/res/android",
        "manifest",
        "package",
        pkg,
        "versionCode",
        "uses-permission",
        "name",
        "android.permission.INTERNET",
    ];
    let mut body = build_utf8_string_pool(&strings);

    push_u16(&mut body, 0x0100);
    push_u16(&mut body, 16);
    push_u32(&mut body, 24);
    push_u32(&mut body, 1);
    push_u32(&mut body, u32::MAX);
    push_u32(&mut body, 0);
    push_u32(&mut body, 1);

    let push_start = |buf: &mut Vec<u8>, tag_idx: u32, attrs: &[(u32, u32, u32, u8, u32)]| {
        let chunk_sz = 36 + attrs.len() * 20;
        push_u16(buf, 0x0102);
        push_u16(buf, 16);
        push_u32(buf, chunk_sz as u32);
        push_u32(buf, 1);
        push_u32(buf, u32::MAX);
        push_u32(buf, u32::MAX);
        push_u32(buf, tag_idx);
        push_u16(buf, 20);
        push_u16(buf, 20);
        push_u16(buf, attrs.len() as u16);
        push_u16(buf, 0);
        push_u16(buf, 0);
        push_u16(buf, 0);
        for &(ns, name, raw, dt, data) in attrs {
            push_u32(buf, ns);
            push_u32(buf, name);
            push_u32(buf, raw);
            push_u16(buf, 8);
            buf.push(0);
            buf.push(dt);
            push_u32(buf, data);
        }
    };
    let push_end = |buf: &mut Vec<u8>, tag_idx: u32| {
        push_u16(buf, 0x0103);
        push_u16(buf, 16);
        push_u32(buf, 24);
        push_u32(buf, 1);
        push_u32(buf, u32::MAX);
        push_u32(buf, u32::MAX);
        push_u32(buf, tag_idx);
    };

    push_start(
        &mut body,
        2,
        &[(u32::MAX, 3, 4, 0x03, 4), (1, 5, u32::MAX, 0x10, 77)],
    );
    push_start(&mut body, 6, &[(1, 7, 8, 0x03, 8)]);
    push_end(&mut body, 6);
    push_end(&mut body, 2);

    let mut tree = Vec::new();
    push_u16(&mut tree, 0x0003);
    push_u16(&mut tree, 8);
    push_u32(&mut tree, (8 + body.len()) as u32);
    tree.extend_from_slice(&body);
    tree
}

fn lz4_store_uncompressed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let n = data.len();
    if n < 15 {
        out.push((n as u8) << 4);
    } else {
        out.push(0xf0);
        let mut rem = n - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(data);
    out
}

fn build_synthetic_unityfs(nodes: &[(&str, &[u8])]) -> Vec<u8> {
    let mut raw_data = Vec::new();
    let mut offsets = Vec::with_capacity(nodes.len());
    for (_, data) in nodes {
        offsets.push((raw_data.len() as u64, data.len() as u64));
        raw_data.extend_from_slice(data);
    }
    let comp_block = lz4_store_uncompressed(&raw_data);

    let mut blocks_info = Vec::new();
    blocks_info.extend_from_slice(&[0u8; 16]);
    blocks_info.extend_from_slice(&1i32.to_be_bytes());
    blocks_info.extend_from_slice(&(raw_data.len() as u32).to_be_bytes());
    blocks_info.extend_from_slice(&(comp_block.len() as u32).to_be_bytes());
    blocks_info.extend_from_slice(&2u16.to_be_bytes());
    blocks_info.extend_from_slice(&(nodes.len() as i32).to_be_bytes());
    for (i, (name, _)) in nodes.iter().enumerate() {
        let (off, sz) = offsets[i];
        blocks_info.extend_from_slice(&off.to_be_bytes());
        blocks_info.extend_from_slice(&sz.to_be_bytes());
        blocks_info.extend_from_slice(&4u32.to_be_bytes());
        blocks_info.extend_from_slice(name.as_bytes());
        blocks_info.push(0);
    }
    let comp_info = lz4_store_uncompressed(&blocks_info);

    let mut hdr = Vec::new();
    hdr.extend_from_slice(cuts::unity_fs::MAGIC);
    hdr.extend_from_slice(&8u32.to_be_bytes());
    hdr.extend_from_slice(b"5.x.x\0");
    hdr.extend_from_slice(b"2021.3.45f2\0");
    let size_pos = hdr.len();
    hdr.extend_from_slice(&0u64.to_be_bytes());
    hdr.extend_from_slice(&(comp_info.len() as u32).to_be_bytes());
    hdr.extend_from_slice(&(blocks_info.len() as u32).to_be_bytes());
    hdr.extend_from_slice(&0x0000_0242u32.to_be_bytes());
    while hdr.len() % 16 != 0 {
        hdr.push(0);
    }
    hdr.extend_from_slice(&comp_info);
    while hdr.len() % 16 != 0 {
        hdr.push(0);
    }
    hdr.extend_from_slice(&comp_block);
    let total = hdr.len() as u64;
    hdr[size_pos..size_pos + 8].copy_from_slice(&total.to_be_bytes());
    hdr
}

#[test]
fn help_lists_axml_dump_and_unityfs_inspect() {
    let dir = ScratchDir::new("help");
    let stdout = run_cuts_ok(dir.path(), &["--help"]);
    assert!(stdout.contains("axml-dump"));
    assert!(stdout.contains("unityfs-inspect"));
}

#[test]
fn komprese_deobfuscate_and_types_apply_work_end_to_end() {
    let dir = ScratchDir::new("komprese_types");
    // mov w0, #42 (0x52800540); ret (0xd65f03c0)
    let code = [0x40u8, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
    let elf_bytes = build_minimal_aarch64_elf(&code, "compute_answer", 0x1000);
    let kom_bytes = build_synthetic_komprese(&elf_bytes);
    let packed_path = dir.path().join("libpacked.so");
    std::fs::write(&packed_path, &kom_bytes).expect("write packed komprese");

    let insp_json = run_cuts_ok(dir.path(), &["inspect", packed_path.to_str().unwrap()]);
    let insp: serde_json::Value = serde_json::from_str(&insp_json).expect("parse inspect json");
    assert_eq!(insp["kind"], "komprese");
    assert_eq!(insp["komprese"]["status"], "complete");
    assert_eq!(insp["archive"]["total_entries"], 1);

    let out_dir = dir.path().join("mat_out");
    std::fs::create_dir_all(&out_dir).expect("create mat_out");
    let mat_json = run_cuts_ok(
        dir.path(),
        &[
            "materialize",
            packed_path.to_str().unwrap(),
            "0",
            "--output-dir",
            out_dir.to_str().unwrap(),
        ],
    );
    let mat: serde_json::Value = serde_json::from_str(&mat_json).expect("parse materialize json");
    assert_eq!(mat["kind"], "elf");
    let unpacked_path = PathBuf::from(mat["path"].as_str().expect("unpacked path"));
    assert_eq!(std::fs::read(&unpacked_path).unwrap(), elf_bytes);

    let store = dir.path().join("store");
    let deobf_json = run_cuts_ok(
        dir.path(),
        &[
            "deobfuscate",
            "--function",
            "0x1000",
            unpacked_path.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
            "--json",
        ],
    );
    let deobf: serde_json::Value = serde_json::from_str(&deobf_json).expect("parse deobf");
    assert!(matches!(
        deobf["status"].as_str(),
        Some("complete" | "partial")
    ));
    assert!(deobf["clean_c"].as_str().is_some_and(|c| !c.is_empty()));

    let apply_json = run_cuts_ok(
        dir.path(),
        &[
            "types-apply",
            unpacked_path.to_str().unwrap(),
            "--address",
            "0x1000",
            "--signature",
            "int compute_answer(int a)",
            "--store",
            store.to_str().unwrap(),
        ],
    );
    let applied: serde_json::Value = serde_json::from_str(&apply_json).expect("parse types-apply");
    assert!(matches!(
        applied["status"].as_str(),
        Some("applied" | "partial" | "unchanged")
    ));
    assert_eq!(applied["abi"], "aapcs64");
}

#[test]
fn android_axml_arsc_unityfs_and_pe_sfx_overlay_work_end_to_end() {
    let dir = ScratchDir::new("formats_e2e");

    // 1. Standalone Android AXML & APK archive
    let axml = build_synthetic_axml("com.cuts.e2etest");
    let axml_path = dir.path().join("AndroidManifest.xml");
    std::fs::write(&axml_path, &axml).expect("write axml");

    let insp_axml: serde_json::Value = serde_json::from_str(&run_cuts_ok(
        dir.path(),
        &["inspect", axml_path.to_str().unwrap()],
    ))
    .expect("inspect axml");
    assert_eq!(insp_axml["kind"], "android_axml");
    assert_eq!(insp_axml["android_axml"]["status"], "complete");
    assert_eq!(
        insp_axml["android_axml"]["manifest"]["package"],
        "com.cuts.e2etest"
    );
    assert_eq!(insp_axml["android_axml"]["manifest"]["version_code"], "77");

    let dump_xml = run_cuts_ok(dir.path(), &["axml-dump", axml_path.to_str().unwrap()]);
    assert!(dump_xml.contains("<manifest"));
    assert!(dump_xml.contains("package=\"com.cuts.e2etest\""));
    assert!(dump_xml.contains("android.permission.INTERNET"));

    let apk_path = dir.path().join("app.apk");
    {
        let f = std::fs::File::create(&apk_path).expect("create apk");
        let mut zip = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file("AndroidManifest.xml", opts).unwrap();
        zip.write_all(&axml).unwrap();
        zip.finish().unwrap();
    }
    let apk_axml: serde_json::Value = serde_json::from_str(&run_cuts_ok(
        dir.path(),
        &["axml-dump", apk_path.to_str().unwrap(), "--json"],
    ))
    .expect("axml-dump apk json");
    assert_eq!(apk_axml["manifest"]["package"], "com.cuts.e2etest");

    // 2. Android resources.arsc
    let pool = build_utf8_string_pool(&["app_name", "HelloCuts"]);
    let mut arsc = Vec::with_capacity(12 + pool.len());
    push_u16(&mut arsc, 0x0002);
    push_u16(&mut arsc, 12);
    push_u32(&mut arsc, (12 + pool.len()) as u32);
    push_u32(&mut arsc, 0); // declared_package_count = 0
    arsc.extend_from_slice(&pool);
    let arsc_path = dir.path().join("resources.arsc");
    std::fs::write(&arsc_path, &arsc).expect("write arsc");
    let insp_arsc: serde_json::Value = serde_json::from_str(&run_cuts_ok(
        dir.path(),
        &["inspect", arsc_path.to_str().unwrap()],
    ))
    .expect("inspect arsc");
    assert_eq!(insp_arsc["kind"], "android_arsc");
    assert_eq!(insp_arsc["android_arsc"]["status"], "complete");
    assert_eq!(insp_arsc["android_arsc"]["summary"]["string_count"], 2);

    // 3. UnityFS inspect, materialize & unityfs-inspect --extract
    let node0_bytes = b"unityfs level0 data bytes";
    let node1_bytes = b"unityfs meta asset bytes";
    let bundle = build_synthetic_unityfs(&[
        ("CAB-e2e/level0", node0_bytes),
        ("CAB-e2e/meta.bin", node1_bytes),
    ]);
    let bundle_path = dir.path().join("data.unity3d");
    std::fs::write(&bundle_path, &bundle).expect("write unityfs");

    let insp_ufs: serde_json::Value = serde_json::from_str(&run_cuts_ok(
        dir.path(),
        &["inspect", bundle_path.to_str().unwrap()],
    ))
    .expect("inspect unityfs");
    assert_eq!(insp_ufs["kind"], "unity_fs");
    assert_eq!(insp_ufs["unity_fs"]["status"], "complete");
    assert_eq!(insp_ufs["archive"]["total_entries"], 2);

    let out_dir = dir.path().join("mat_out");
    std::fs::create_dir_all(&out_dir).expect("create mat_out");
    let mat0: serde_json::Value = serde_json::from_str(&run_cuts_ok(
        dir.path(),
        &[
            "materialize",
            bundle_path.to_str().unwrap(),
            "0",
            "--output-dir",
            out_dir.to_str().unwrap(),
        ],
    ))
    .expect("materialize unityfs node 0");
    assert_eq!(
        std::fs::read(mat0["path"].as_str().unwrap()).unwrap(),
        node0_bytes
    );

    let ext1_path = dir.path().join("meta_extracted.bin");
    let _ext1_out = run_cuts_ok(
        dir.path(),
        &[
            "unityfs-inspect",
            bundle_path.to_str().unwrap(),
            "--extract",
            "1",
            "--output",
            ext1_path.to_str().unwrap(),
        ],
    );
    assert_eq!(std::fs::read(&ext1_path).unwrap(), node1_bytes);

    // 4. PE ZIP SFX Overlay inspect + materialize preserving Pe kind
    let mut pe_zip = vec![0u8; 0x200];
    pe_zip[0..2].copy_from_slice(b"MZ");
    pe_zip[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe_zip[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe_zip[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe_zip[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    pe_zip[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
    {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("installer/config.txt", opts).unwrap();
            z.write_all(b"sfx-overlay-ok").unwrap();
            z.finish().unwrap();
        }
        pe_zip.extend_from_slice(&cursor.into_inner());
    }
    let sfx_path = dir.path().join("setup.exe");
    std::fs::write(&sfx_path, &pe_zip).expect("write setup.exe");
    let insp_sfx: serde_json::Value = serde_json::from_str(&run_cuts_ok(
        dir.path(),
        &["inspect", sfx_path.to_str().unwrap()],
    ))
    .expect("inspect setup.exe");
    assert_eq!(insp_sfx["kind"], "pe");
    assert_eq!(insp_sfx["archive"]["total_entries"], 1);
    let mat_sfx: serde_json::Value = serde_json::from_str(&run_cuts_ok(
        dir.path(),
        &[
            "materialize",
            sfx_path.to_str().unwrap(),
            "0",
            "--output-dir",
            out_dir.to_str().unwrap(),
        ],
    ))
    .expect("materialize overlay member");
    assert_eq!(
        std::fs::read(mat_sfx["path"].as_str().unwrap()).unwrap(),
        b"sfx-overlay-ok"
    );
}

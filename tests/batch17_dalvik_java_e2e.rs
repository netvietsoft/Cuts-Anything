use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn cuts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cuts"))
}

fn run_cuts_ok(dir: &Path, args: &[&str]) -> String {
    let out: Output = Command::new(cuts_bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawning cuts executable");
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

fn push_uleb(buf: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if val == 0 {
            break;
        }
    }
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
    while !pool_data.len().is_multiple_of(4) {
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
    ];
    let mut body = build_utf8_string_pool(&strings);

    push_u16(&mut body, 0x0100);
    push_u16(&mut body, 16);
    push_u32(&mut body, 24);
    push_u32(&mut body, 1);
    push_u32(&mut body, u32::MAX);
    push_u32(&mut body, 0);
    push_u32(&mut body, 1);

    let attrs = [
        (u32::MAX, 3u32, 4u32, 0x03u8, 4u32),
        (1, 5, u32::MAX, 0x10, 1),
    ];
    let chunk_sz = 36 + attrs.len() * 20;
    push_u16(&mut body, 0x0102);
    push_u16(&mut body, 16);
    push_u32(&mut body, chunk_sz as u32);
    push_u32(&mut body, 1);
    push_u32(&mut body, u32::MAX);
    push_u32(&mut body, u32::MAX);
    push_u32(&mut body, 2);
    push_u16(&mut body, 20);
    push_u16(&mut body, 20);
    push_u16(&mut body, attrs.len() as u16);
    push_u16(&mut body, 0);
    push_u16(&mut body, 0);
    push_u16(&mut body, 0);
    for &(ns, name, raw, dt, data) in &attrs {
        push_u32(&mut body, ns);
        push_u32(&mut body, name);
        push_u32(&mut body, raw);
        push_u16(&mut body, 8);
        body.push(0);
        body.push(dt);
        push_u32(&mut body, data);
    }

    push_u16(&mut body, 0x0103);
    push_u16(&mut body, 16);
    push_u32(&mut body, 24);
    push_u32(&mut body, 1);
    push_u32(&mut body, u32::MAX);
    push_u32(&mut body, u32::MAX);
    push_u32(&mut body, 2);

    let mut tree = Vec::new();
    push_u16(&mut tree, 0x0003);
    push_u16(&mut tree, 8);
    push_u32(&mut tree, (8 + body.len()) as u32);
    tree.extend_from_slice(&body);
    tree
}

fn build_aarch64_jni_elf_with_sha256(sym_name: &str, vaddr: u64) -> Vec<u8> {
    // mov x0, #42; ret + SHA-256 K256 constants so crypto scanner tags `sha256`
    let mut code = vec![0x40u8, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
    for w in [0x428a_2f98u32, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5] {
        code.extend_from_slice(&w.to_le_bytes());
    }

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

    let mut symtab = vec![0u8; 48];
    symtab[24..28].copy_from_slice(&fn_name_off.to_le_bytes());
    symtab[28] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    symtab[30..32].copy_from_slice(&1u16.to_le_bytes());
    symtab[32..40].copy_from_slice(&vaddr.to_le_bytes());
    symtab[40..48].copy_from_slice(&8u64.to_le_bytes());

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
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&5u16.to_le_bytes());
    elf[62..64].copy_from_slice(&4u16.to_le_bytes());

    let p = 64;
    let seg_end = (text_off + code.len()) as u64;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&seg_end.to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&seg_end.to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    elf[text_off..text_off + code.len()].copy_from_slice(&code);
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

fn build_e2e_dex() -> Vec<u8> {
    let str_vals = [
        "<init>",                    // 0
        "I",                         // 1
        "II",                        // 2
        "L",                         // 3
        "LI",                        // 4
        "LL",                        // 5
        "Ljava/lang/Object;",        // 6
        "Ljava/lang/String;",        // 7
        "Ljava/lang/StringBuilder;", // 8
        "Ldemo/Calc;",               // 9
        "Ldemo/JniBridge;",          // 10
        "V",                         // 11
        "[I",                        // 12
        "append",                    // 13
        "arrSum",                    // 14
        "checkBranch",               // 15
        "greet",                     // 16
        "hashMix",                   // 17
        "sumLoop",                   // 18
        "tag=",                      // 19
        "toString",                  // 20
    ];
    let mut dex = vec![0u8; 8192];
    dex[..8].copy_from_slice(b"dex\n039\0");
    dex[36..40].copy_from_slice(&0x70u32.to_le_bytes());
    dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

    let str_off = 0x70usize;
    let type_off = str_off + str_vals.len() * 4;
    let proto_off = type_off + 8 * 4;
    let meth_off = proto_off + 7 * 12;
    let cls_off = meth_off + 11 * 8;
    let mut data_at = (cls_off + 64 + 15) & !3;
    let data_start = data_at;

    for (i, s) in str_vals.iter().enumerate() {
        let at = str_off + i * 4;
        dex[at..at + 4].copy_from_slice(&(data_at as u32).to_le_bytes());
        let mut uleb = Vec::new();
        push_uleb(&mut uleb, s.encode_utf16().count() as u32);
        dex[data_at..data_at + uleb.len()].copy_from_slice(&uleb);
        data_at += uleb.len();
        dex[data_at..data_at + s.len()].copy_from_slice(s.as_bytes());
        data_at += s.len();
        dex[data_at] = 0;
        data_at += 1;
    }
    while !data_at.is_multiple_of(4) {
        data_at += 1;
    }

    // Type IDs 0..=7: I, Object, String, StringBuilder, Calc, JniBridge, V, [I
    let tmap = [1u32, 6, 7, 8, 9, 10, 11, 12];
    for (i, &si) in tmap.iter().enumerate() {
        let at = type_off + i * 4;
        dex[at..at + 4].copy_from_slice(&si.to_le_bytes());
    }

    let tl_int = data_at;
    dex[data_at..data_at + 4].copy_from_slice(&1u32.to_le_bytes());
    dex[data_at + 4..data_at + 6].copy_from_slice(&0u16.to_le_bytes());
    data_at += 8;

    let tl_str = data_at;
    dex[data_at..data_at + 4].copy_from_slice(&1u32.to_le_bytes());
    dex[data_at + 4..data_at + 6].copy_from_slice(&2u16.to_le_bytes());
    data_at += 8;

    // Proto IDs 0..=6
    let protos = [
        (11u32, 6u32, 0usize), // 0: ()V
        (1, 0, 0),             // 1: ()I
        (2, 0, tl_int),        // 2: (I)I
        (4, 2, tl_int),        // 3: (I)String
        (5, 3, tl_str),        // 4: (String)StringBuilder
        (4, 3, tl_int),        // 5: (I)StringBuilder
        (3, 2, 0),             // 6: ()String
    ];
    for (i, &(sh, rt, po)) in protos.iter().enumerate() {
        let at = proto_off + i * 12;
        dex[at..at + 4].copy_from_slice(&sh.to_le_bytes());
        dex[at + 4..at + 8].copy_from_slice(&rt.to_le_bytes());
        dex[at + 8..at + 12].copy_from_slice(&(po as u32).to_le_bytes());
    }

    // Method IDs 0..=10
    let methods = [
        (4u16, 0u16, 0u32), // 0: Calc.<init>()V
        (4, 1, 14),         // 1: Calc.arrSum()I
        (4, 2, 15),         // 2: Calc.checkBranch(I)I
        (4, 3, 16),         // 3: Calc.greet(I)String
        (4, 2, 18),         // 4: Calc.sumLoop(I)I
        (5, 2, 17),         // 5: JniBridge.hashMix(I)I
        (1, 0, 0),          // 6: Object.<init>()V
        (3, 0, 0),          // 7: StringBuilder.<init>()V
        (3, 4, 13),         // 8: StringBuilder.append(String)StringBuilder
        (3, 5, 13),         // 9: StringBuilder.append(I)StringBuilder
        (3, 6, 20),         // 10: StringBuilder.toString()String
    ];
    for (i, &(c, p, n)) in methods.iter().enumerate() {
        let at = meth_off + i * 8;
        dex[at..at + 2].copy_from_slice(&c.to_le_bytes());
        dex[at + 2..at + 4].copy_from_slice(&p.to_le_bytes());
        dex[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
    }

    let write_code = |buf: &mut Vec<u8>,
                      at: &mut usize,
                      regs: u16,
                      ins: u16,
                      outs: u16,
                      units: &[u16]|
     -> usize {
        while !(*at).is_multiple_of(4) {
            *at += 1;
        }
        let off = *at;
        buf[*at..*at + 2].copy_from_slice(&regs.to_le_bytes());
        buf[*at + 2..*at + 4].copy_from_slice(&ins.to_le_bytes());
        buf[*at + 4..*at + 6].copy_from_slice(&outs.to_le_bytes());
        buf[*at + 6..*at + 8].copy_from_slice(&0u16.to_le_bytes());
        buf[*at + 8..*at + 12].copy_from_slice(&0u32.to_le_bytes());
        buf[*at + 12..*at + 16].copy_from_slice(&(units.len() as u32).to_le_bytes());
        *at += 16;
        for &u in units {
            buf[*at..*at + 2].copy_from_slice(&u.to_le_bytes());
            *at += 2;
        }
        off
    };

    let init_off = write_code(&mut dex, &mut data_at, 1, 1, 1, &[0x1070, 6, 0, 0x000e]);
    let arr_off = write_code(
        &mut dex,
        &mut data_at,
        4,
        0,
        0,
        &[
            0x3012, 0x0023, 7, 0x0112, 0x4212, 0x024b, 0x0100, 0x1112, 0x7212, 0x024b, 0x0100,
            0x2112, 0x0213, 9, 0x024b, 0x0100, 0x0112, 0x0244, 0x0100, 0x1112, 0x0344, 0x0100,
            0x32b0, 0x2112, 0x0344, 0x0100, 0x32b0, 0x020f,
        ],
    );
    let branch_off = write_code(
        &mut dex,
        &mut data_at,
        2,
        1,
        0,
        &[
            0x0013, 10, 0x0137, 5, 0x00da, 0x0201, 0x000f, 0x00d8, 0x0301, 0x000f,
        ],
    );
    let greet_off = write_code(
        &mut dex,
        &mut data_at,
        4,
        1,
        2,
        &[
            0x0022, 3, 0x1070, 7, 0, 0x011a, 19, 0x206e, 8, 0x0010, 0x206e, 9, 0x0030, 0x106e, 10,
            0, 0x000c, 0x0011,
        ],
    );
    let loop_off = write_code(
        &mut dex,
        &mut data_at,
        3,
        1,
        0,
        &[
            0x0012, 0x0112, 0x2135, 6, 0x10b0, 0x01d8, 0x0101, 0xfb28, 0x000f,
        ],
    );

    // Class 0 data (Calc: 5 direct methods 0, 1, 2, 3, 4; 0 virtual)
    let c0_data = data_at;
    let mut cd0 = Vec::new();
    push_uleb(&mut cd0, 0);
    push_uleb(&mut cd0, 0);
    push_uleb(&mut cd0, 5);
    push_uleb(&mut cd0, 0);
    push_uleb(&mut cd0, 0);
    push_uleb(&mut cd0, 0x0001);
    push_uleb(&mut cd0, init_off as u32);
    for (m_delta, flags, coff) in [
        (1, 0x0009, arr_off),
        (1, 0x0009, branch_off),
        (1, 0x0009, greet_off),
        (1, 0x0009, loop_off),
    ] {
        push_uleb(&mut cd0, m_delta);
        push_uleb(&mut cd0, flags);
        push_uleb(&mut cd0, coff as u32);
    }
    dex[data_at..data_at + cd0.len()].copy_from_slice(&cd0);
    data_at += cd0.len();

    // Class 1 data (JniBridge: 1 direct method #5 ACC_PUBLIC | ACC_STATIC | ACC_NATIVE)
    let c1_data = data_at;
    let mut cd1 = Vec::new();
    push_uleb(&mut cd1, 0);
    push_uleb(&mut cd1, 0);
    push_uleb(&mut cd1, 1);
    push_uleb(&mut cd1, 0);
    push_uleb(&mut cd1, 5);
    push_uleb(&mut cd1, 0x0109);
    push_uleb(&mut cd1, 0);
    dex[data_at..data_at + cd1.len()].copy_from_slice(&cd1);
    data_at += cd1.len();

    while !data_at.is_multiple_of(4) {
        data_at += 1;
    }
    let map_off = data_at;
    dex[map_off..map_off + 4].copy_from_slice(&1u32.to_le_bytes());
    data_at += 16;

    // ClassDefs 0 & 1
    dex[cls_off..cls_off + 4].copy_from_slice(&4u32.to_le_bytes());
    dex[cls_off + 4..cls_off + 8].copy_from_slice(&1u32.to_le_bytes());
    dex[cls_off + 8..cls_off + 12].copy_from_slice(&1u32.to_le_bytes());
    dex[cls_off + 16..cls_off + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    dex[cls_off + 24..cls_off + 28].copy_from_slice(&(c0_data as u32).to_le_bytes());

    let c1 = cls_off + 32;
    dex[c1..c1 + 4].copy_from_slice(&5u32.to_le_bytes());
    dex[c1 + 4..c1 + 8].copy_from_slice(&1u32.to_le_bytes());
    dex[c1 + 8..c1 + 12].copy_from_slice(&1u32.to_le_bytes());
    dex[c1 + 16..c1 + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    dex[c1 + 24..c1 + 28].copy_from_slice(&(c1_data as u32).to_le_bytes());

    let file_size = (data_at + 15) & !3;
    dex.truncate(file_size);
    dex[32..36].copy_from_slice(&(file_size as u32).to_le_bytes());
    dex[52..56].copy_from_slice(&(map_off as u32).to_le_bytes());
    dex[56..60].copy_from_slice(&(str_vals.len() as u32).to_le_bytes());
    dex[60..64].copy_from_slice(&(str_off as u32).to_le_bytes());
    dex[64..68].copy_from_slice(&8u32.to_le_bytes());
    dex[68..72].copy_from_slice(&(type_off as u32).to_le_bytes());
    dex[72..76].copy_from_slice(&7u32.to_le_bytes());
    dex[76..80].copy_from_slice(&(proto_off as u32).to_le_bytes());
    dex[80..84].copy_from_slice(&0u32.to_le_bytes());
    dex[84..88].copy_from_slice(&0u32.to_le_bytes());
    dex[88..92].copy_from_slice(&11u32.to_le_bytes());
    dex[92..96].copy_from_slice(&(meth_off as u32).to_le_bytes());
    dex[96..100].copy_from_slice(&2u32.to_le_bytes());
    dex[100..104].copy_from_slice(&(cls_off as u32).to_le_bytes());
    let data_size = file_size - data_start;
    dex[104..108].copy_from_slice(&(data_size as u32).to_le_bytes());
    dex[108..112].copy_from_slice(&(data_start as u32).to_le_bytes());
    dex
}

#[test]
fn dex_java_cli_pipeline_jni_crypto_and_javac_roundtrip_work() {
    let scratch = ScratchDir::new("batch17_java");
    let d = scratch.path();

    let apk_path = d.join("sample_app.apk");
    let axml = build_synthetic_axml("demo");
    let dex = build_e2e_dex();
    let so = build_aarch64_jni_elf_with_sha256("Java_demo_JniBridge_hashMix", 0x4000);

    {
        let f = std::fs::File::create(&apk_path).unwrap();
        let mut z = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        z.start_file("AndroidManifest.xml", opts).unwrap();
        z.write_all(&axml).unwrap();
        z.start_file("classes.dex", opts).unwrap();
        z.write_all(&dex).unwrap();
        z.start_file("lib/arm64-v8a/libcrypto_bridge.so", opts)
            .unwrap();
        z.write_all(&so).unwrap();
        z.finish().unwrap();
    }

    // 1. Direct `cuts dex-java` CLI on APK
    let java_out = d.join("decompiled_java");
    let cli_rep: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "dex-java",
            apk_path.to_str().unwrap(),
            "--output-dir",
            java_out.to_str().unwrap(),
        ],
    ))
    .unwrap();
    assert_eq!(cli_rep["status"], "complete");
    assert_eq!(cli_rep["app_package"], "demo");
    assert_eq!(cli_rep["classes_emitted"], 2);
    assert_eq!(cli_rep["jni_links_annotated"], 1);
    assert!(cli_rep["crypto_annotations"].as_u64().unwrap() >= 1);
    assert_eq!(cli_rep["fallback_dispatch_methods"], 0);

    let calc_src = std::fs::read_to_string(java_out.join("demo/Calc.java")).unwrap();
    assert!(calc_src.contains("package demo;"), "{calc_src}");
    assert!(calc_src.contains("new int[]{4, 7, 9}"), "{calc_src}");
    assert!(calc_src.contains("\"tag=\" +"), "{calc_src}");
    assert!(
        calc_src.contains("for (") || calc_src.contains("while ("),
        "{calc_src}"
    );
    assert!(!calc_src.contains("sget_object"), "{calc_src}");
    assert!(!calc_src.contains("invoke-static"), "{calc_src}");
    assert!(!calc_src.contains("goto L"), "{calc_src}");

    let bridge_src = std::fs::read_to_string(java_out.join("demo/JniBridge.java")).unwrap();
    assert!(
        bridge_src
            .contains("@cuts_jni_bridge library=\"lib/arm64-v8a/libcrypto_bridge.so\" va=0x4000"),
        "{bridge_src}"
    );
    assert!(
        bridge_src.contains("@cuts_native_crypto [sha256]"),
        "{bridge_src}"
    );
    assert!(
        bridge_src.contains("public static native int hashMix("),
        "{bridge_src}"
    );

    // 2. Real `javac` compilation + `java` execution verification on decompiled `demo/Calc.java`
    if let Ok(jc) = Command::new("javac").arg("-version").output()
        && jc.status.success()
    {
        let driver = d.join("decompiled_java/Driver.java");
        std::fs::write(
            &driver,
            "public class Driver {\n  public static void main(String[] a) {\n    System.out.println(demo.Calc.sumLoop(5) + \"|\" + demo.Calc.checkBranch(12) + \"|\" + demo.Calc.checkBranch(4) + \"|\" + demo.Calc.arrSum() + \"|\" + demo.Calc.greet(5));\n  }\n}\n",
        )
        .unwrap();
        let comp = Command::new("javac")
            .current_dir(&java_out)
            .args(["demo/Calc.java", "Driver.java"])
            .output()
            .expect("run javac on decompiled Java");
        assert!(
            comp.status.success(),
            "javac failed on decompiled Calc.java:\n{}\n---\n{}",
            String::from_utf8_lossy(&comp.stderr),
            calc_src
        );
        let run = Command::new("java")
            .current_dir(&java_out)
            .arg("Driver")
            .output()
            .expect("run compiled decompiled Java");
        assert!(run.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run.stdout).trim(),
            "10|24|7|20|tag=5"
        );
    }

    // 3. Full 6-stage `cuts pipeline` on the APK
    let pipe_out = d.join("pipe_out");
    let store_dir = d.join(".cuts");
    let pipe_rep: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "pipeline",
            apk_path.to_str().unwrap(),
            "--output",
            pipe_out.to_str().unwrap(),
            "--mode",
            "delta",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    ))
    .unwrap();
    assert_eq!(pipe_rep["status"], "complete");
    assert_eq!(pipe_rep["stage6_verification"]["verified"], true);
    let pipe_bridge = std::fs::read_to_string(pipe_out.join("java/demo/JniBridge.java")).unwrap();
    assert!(
        pipe_bridge.contains("c_file=\"native/src/libcrypto_bridge.c\""),
        "{pipe_bridge}"
    );
}

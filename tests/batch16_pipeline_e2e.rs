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

fn pe_checksum_local(bytes: &[u8], checksum_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut at = 0usize;
    while at < bytes.len() {
        let low = bytes[at];
        let high = bytes.get(at + 1).copied().unwrap_or(0);
        let word = if at == checksum_offset || at == checksum_offset + 2 {
            0
        } else {
            u64::from(u16::from_le_bytes([low, high]))
        };
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
        at += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32 & 0xffff).wrapping_add(bytes.len() as u32)
}

/// Build a PE32+ x86-64 executable with `.text` (`entry` -> `helper`) and `.rdata` (SHA-256 K256 + AES S-box).
fn build_two_fn_pe64_with_crypto() -> Vec<u8> {
    let mut pe = vec![0u8; 0x600];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // .text + .rdata
    pe[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
    pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20; // 0x98
    pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA 0x1000
    pe[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
    pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders (2 sections = 0x188..0x1d8, 40B slack at 0x1d8..0x200!)
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    // .text at 0x188
    let sec0 = opt + 0xf0;
    pe[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
    pe[sec0 + 8..sec0 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    pe[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 20..sec0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    // .rdata at 0x1b0
    let sec1 = sec0 + 40;
    pe[sec1..sec1 + 8].copy_from_slice(b".rdata\0\0");
    pe[sec1 + 8..sec1 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    pe[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[sec1 + 16..sec1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec1 + 20..sec1 + 24].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec1 + 36..sec1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    // .text @ 0x200 (VA 0x140001000): sub rsp, 0x28; call 0x140001040; add rsp, 0x28; ret
    let entry_code = [
        0x48u8, 0x83, 0xec, 0x28, 0xe8, 0x37, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    pe[0x200..0x200 + entry_code.len()].copy_from_slice(&entry_code);

    // helper @ 0x240 (VA 0x140001040): (rcx * 3) + rdx + 7; ret
    let helper_code = [
        0x48u8, 0x6b, 0xc1, 0x03, 0x48, 0x01, 0xd0, 0x48, 0x83, 0xc0, 0x07, 0xc3,
    ];
    pe[0x240..0x240 + helper_code.len()].copy_from_slice(&helper_code);

    // .rdata @ 0x400: AES S-box first 16 bytes + SHA-256 K256 first 4 words
    let aes_sbox16 = [
        0x63u8, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ];
    pe[0x400..0x410].copy_from_slice(&aes_sbox16);
    for (idx, w) in [0x428a_2f98u32, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5]
        .iter()
        .enumerate()
    {
        let off = 0x420 + idx * 4;
        pe[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }

    let csum = pe_checksum_local(&pe, opt + 64);
    pe[opt + 64..opt + 68].copy_from_slice(&csum.to_le_bytes());
    pe
}

fn compile_and_run_c_slice(slice_dir: &Path) -> Option<String> {
    let exe_path = slice_dir.join(if cfg!(windows) { "slice.exe" } else { "slice" });

    // Try clang / gcc directly on PATH first
    for compiler in ["clang", "gcc"] {
        if let Ok(out) = Command::new(compiler)
            .current_dir(slice_dir)
            .args(["-std=c99", "-O2", "-o"])
            .arg(&exe_path)
            .args(["slice_main.c", "slice.c"])
            .output()
            && out.status.success()
        {
            let run = Command::new(&exe_path)
                .args(["5", "11"])
                .output()
                .expect("execute compiled slice binary");
            assert!(run.status.success(), "compiled slice exited non-zero");
            return Some(String::from_utf8_lossy(&run.stdout).into_owned());
        }
    }

    // On Windows, locate Visual Studio Build Tools via vswhere & activate vcvars64.bat
    #[cfg(windows)]
    {
        let pf86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
        if let Some(root) = pf86 {
            let vswhere = root
                .join("Microsoft Visual Studio")
                .join("Installer")
                .join("vswhere.exe");
            if vswhere.is_file()
                && let Ok(vs_out) = Command::new(&vswhere)
                    .args([
                        "-latest",
                        "-products",
                        "*",
                        "-requires",
                        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                        "-property",
                        "installationPath",
                    ])
                    .output()
                && vs_out.status.success()
            {
                let inst = String::from_utf8_lossy(&vs_out.stdout).trim().to_owned();
                let vcvars = Path::new(&inst)
                    .join("VC")
                    .join("Auxiliary")
                    .join("Build")
                    .join("vcvars64.bat");
                if vcvars.is_file() {
                    let bat_path = slice_dir.join("compile_msvc.bat");
                    let bat_src = format!(
                        "@echo off\r\ncall \"{}\" >nul\r\nif errorlevel 1 exit /b 1\r\ncl.exe /nologo /O2 /Fe:\"{}\" slice_main.c slice.c\r\n",
                        vcvars.display(),
                        exe_path.display()
                    );
                    std::fs::write(&bat_path, bat_src).expect("write compile_msvc.bat");
                    let comp = Command::new("cmd")
                        .current_dir(slice_dir)
                        .args(["/D", "/C", ".\\compile_msvc.bat"])
                        .output()
                        .expect("invoke vcvars64 + cl.exe");
                    let _ = std::fs::remove_file(&bat_path);
                    assert!(
                        comp.status.success(),
                        "MSVC cl.exe failed:\n{}\n{}",
                        String::from_utf8_lossy(&comp.stdout),
                        String::from_utf8_lossy(&comp.stderr)
                    );
                    let run = Command::new(&exe_path)
                        .args(["5", "11"])
                        .output()
                        .expect("execute MSVC-compiled slice binary");
                    assert!(run.status.success(), "compiled slice exited non-zero");
                    return Some(String::from_utf8_lossy(&run.stdout).into_owned());
                }
            }
        }
    }

    None
}

#[test]
fn cli_crypto_hashes_secp256k1_and_128bit_shor_algebra_e2e() {
    let scratch = ScratchDir::new("batch16_alg");
    let d = scratch.path();

    // 1. Multi-length hashes including exact 1028-bit XOF
    let h_all: Value =
        serde_json::from_str(&run_cuts_ok(d, &["hash", "--text", "abc", "--algo", "all"])).unwrap();
    let digests = h_all["digests"].as_array().unwrap();
    assert!(digests.iter().any(|x| {
        x["algorithm"] == "sha256"
            && x["hex"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }));
    assert!(
        digests
            .iter()
            .any(|x| { x["algorithm"] == "md5" && x["hex"] == "900150983cd24fb0d6963f7d28e17f72" })
    );

    let h_1028: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "hash", "--text", "abc", "--algo", "shake256", "--bits", "1028",
        ],
    ))
    .unwrap();
    let d1028 = &h_1028["digests"][0];
    assert_eq!(d1028["bits"], 1028);
    let hex1028 = d1028["hex"].as_str().unwrap();
    assert_eq!(hex1028.len(), 258); // 129 bytes
    assert!(
        hex1028.ends_with(|c: char| matches!(c, '0'..='f'))
            && u8::from_str_radix(&hex1028[256..258], 16).unwrap() <= 0x0f
    );

    // 2. secp256k1 ecrecover & reused-nonce private key recovery
    let h1 = "397b80e83fc96350164261fecaa1aac31b8e5a7a8472aee98a64e9295b4e1cf3";
    let sig1 = "4737845139c0585ab53a8ce4815b1cb9abdaa847139740f1819d5fd62df8a0f17c63ac07f43c72b9d4faaed675c01492efe3fa9a0061ec1cdc829af2d6989ff51c";
    let h2 = "e2d278d650d5fd96e9bd6fd77748f4eb7cdc7e70d1ba87a139fa61404584fc5e";
    let sig2 = "4737845139c0585ab53a8ce4815b1cb9abdaa847139740f1819d5fd62df8a0f12369ce1505a04919a9cca266e1843ff5f94e2713ecfeb52737be8a6fdb667e8d1c";
    let secp: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "secp256k1-check",
            "--msg-hash",
            h1,
            "--sig",
            sig1,
            "--msg-hash2",
            h2,
            "--sig2",
            sig2,
        ],
    ))
    .unwrap();
    assert_eq!(secp["signature_valid"], true);
    assert_eq!(
        secp["recovered_pubkey_compressed"],
        "029edc3b2ab8295605b625cce3250b03f227b3e0ce7e8c7ad1537415b03953a88c"
    );
    let rec_priv = secp["nonce_reuse_recovery"]["private_key"]
        .as_str()
        .unwrap();
    assert!(rec_priv.ends_with("42deadbeef"), "got {rec_priv}");

    // 3. 40-bit prime ECC Kangaroo
    let k40: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "algebra-solve",
            "ecdlp",
            "--p",
            "549755814043",
            "--a",
            "1",
            "--b",
            "0",
            "--gx",
            "2",
            "--gy",
            "473636665729",
            "--qx",
            "140479909385",
            "--qy",
            "230156402467",
            "--low",
            "34359738368",
            "--high",
            "34367738368",
            "--threads",
            "4",
        ],
    ))
    .unwrap();
    assert_eq!(k40["solution"]["k"], "34360972935");

    // 4. 103-bit smooth supersingular ECC Pohlig-Hellman + CRT
    let s103: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "algebra-solve",
            "ecdlp",
            "--p",
            "6435289534681345815798169108259",
            "--a",
            "1",
            "--b",
            "0",
            "--order",
            "6435289534681345815798169108260",
            "--gx",
            "4",
            "--gy",
            "4527907218798226396093512733420",
            "--qx",
            "390244773957693196009768904957",
            "--qy",
            "6318456162198767675982981060580",
            "--threads",
            "4",
        ],
    ))
    .unwrap();
    assert_eq!(s103["method"], "pohlig_hellman_crt");
    assert_eq!(s103["solution"]["k"], "5123456789012345678901234567");

    // 5. Shor Quantum IQFT Simulator + Resource Estimate
    let q15: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &["algebra-solve", "shor-sim", "--n", "15", "--a", "7"],
    ))
    .unwrap();
    assert_eq!(q15["solution"]["discovered_period"], 4);
    assert_eq!(q15["solution"]["factors"], serde_json::json!([3, 5]));

    let est: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "algebra-solve",
            "shor-estimate",
            "--n",
            "ecc",
            "--bits",
            "256",
        ],
    ))
    .unwrap();
    assert!(est["solution"]["logical_qubits"].as_u64().unwrap() > 1000);
}

#[test]
fn six_stage_pipeline_all_three_modes_and_native_c_compile_e2e() {
    let scratch = ScratchDir::new("batch16_pipe");
    let d = scratch.path();
    let pe_path = d.join("target.exe");
    let store_dir = d.join(".cuts");
    std::fs::write(&pe_path, build_two_fn_pe64_with_crypto()).unwrap();

    // Stage 1..6 Pipeline in Delta mode
    let delta_dir = d.join("out_delta");
    let pipe: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "pipeline",
            pe_path.to_str().unwrap(),
            "--output",
            delta_dir.to_str().unwrap(),
            "--mode",
            "delta",
            "--entry",
            "0x140001000",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    ))
    .unwrap();
    assert_eq!(pipe["status"], "complete");
    assert_eq!(pipe["stage6_verification"]["stub_functions"], 0);
    assert_eq!(pipe["stage6_verification"]["return_value"], "0x21"); // 5*3 + 11 + 7 = 33

    let crypto_json: Value = serde_json::from_str(
        &std::fs::read_to_string(delta_dir.join("crypto-audit.json")).unwrap(),
    )
    .unwrap();
    let algos = crypto_json[0]["report"]["summary_algorithms"]
        .as_array()
        .unwrap();
    assert!(algos.iter().any(|v| v == "aes"));
    assert!(algos.iter().any(|v| v == "sha256"));

    // Delta Rebuild with oversized `@cuts_override expr:` -> `.cuts_tx` trampoline cave
    let c_path = delta_dir.join("native/src/target.c");
    let c_src = std::fs::read_to_string(&c_path).unwrap();
    assert!(c_src.contains("va=0x140001000"));
    assert!(c_src.contains("va=0x140001040"));
    let patched_c = c_src.replacen(
        "// @cuts_template return: 0",
        "// @cuts_override expr: arg0 * 10 + arg1 + 99",
        1,
    );
    std::fs::write(&c_path, patched_c).unwrap();
    let rebuilt_exe = d.join("target_rebuilt.exe");
    let reb: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "rebuild",
            delta_dir.to_str().unwrap(),
            "--output",
            rebuilt_exe.to_str().unwrap(),
        ],
    ))
    .unwrap();
    assert_eq!(
        reb["patches_applied"][0]["strategy"],
        "cuts_tx_cave_trampoline"
    );
    assert_eq!(reb["patches_applied"][0]["emulated_after_rax"], "0x7a");

    // Mode 2: Slice + Real Native C99 Compilation & Execution
    let slice_out = d.join("out_slice");
    let sl_rep: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "reconstruct",
            pe_path.to_str().unwrap(),
            "--output",
            slice_out.to_str().unwrap(),
            "--mode",
            "slice",
            "--entry",
            "0x140001000",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    ))
    .unwrap();
    assert_eq!(sl_rep["stub_functions"], 0);
    let slice_dir = slice_out.join("slice_c");
    let sl_c = std::fs::read_to_string(slice_dir.join("slice.c")).unwrap();
    assert!(sl_c.contains("cuts_fn_0x140001000"));
    assert!(sl_c.contains("cuts_fn_0x140001040"));

    if let Some(stdout) = compile_and_run_c_slice(&slice_dir) {
        assert!(
            stdout.contains("result_u64=0x21 (33)"),
            "unexpected native C slice output: {stdout}"
        );
    }

    // Mode 3: StaticC full Pinned-Arena project
    let static_out = d.join("out_static");
    let st_rep: Value = serde_json::from_str(&run_cuts_ok(
        d,
        &[
            "reconstruct",
            pe_path.to_str().unwrap(),
            "--output",
            static_out.to_str().unwrap(),
            "--mode",
            "static-c",
            "--entry",
            "0x140001000",
            "--store",
            store_dir.to_str().unwrap(),
        ],
    ))
    .unwrap();
    assert_eq!(st_rep["stub_functions"], 0);
    assert!(static_out.join("static_c/src/functions_000.c").is_file());
    assert!(static_out.join("static_c/CMakeLists.txt").is_file());
}

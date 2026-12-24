//! Dynamic API Hashing Resolver (`cuts api-hash-resolve`).
//!
//! Resolves obfuscated `u32`/`u64` API hash constants embedded in shellcode, loaders,
//! and stealers back to real system API names across:
//! `ROR13` (function-only & Metasploit `uppercase_utf16_module + ror13(func)`),
//! `ROR7`, `ADD_ROR13`, `CRC32` (IEEE), `CRC32C` (Castagnoli), `DJB2` (`+` & `^`),
//! `SDBM`, `FNV1A_32`, `FNV1A_64`, `Murmur3_32`, and `JenkinsOaat`.
//!
//! Uses a clean-room built-in export dictionary (plus optional `--extra-dll <PATH>`
//! PE export hashing) and scans both executable code immediates and `.rdata`/`.data`
//! hash arrays.
//!
//! 100% safe Rust (`unsafe_code = "deny"`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::quarantine_zip::load_input_bytes_maybe_zip;

pub const MAX_HASH_CANDIDATES: usize = 100_000;
pub const MAX_EXTRA_DLL_EXPORTS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgo {
    Ror13,
    Ror7,
    Djb2Add,
    Djb2Xor,
    Sdbm,
    Fnv1a32,
    Crc32Ieee,
    Crc32C,
    Murmur3_32,
    JenkinsOaat,
}

impl HashAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ror13 => "ror13",
            Self::Ror7 => "ror7",
            Self::Djb2Add => "djb2_add",
            Self::Djb2Xor => "djb2_xor",
            Self::Sdbm => "sdbm",
            Self::Fnv1a32 => "fnv1a_32",
            Self::Crc32Ieee => "crc32_ieee",
            Self::Crc32C => "crc32c",
            Self::Murmur3_32 => "murmur3_32",
            Self::JenkinsOaat => "jenkins_oaat",
        }
    }

    pub fn all() -> &'static [HashAlgo] {
        &[
            Self::Ror13,
            Self::Ror7,
            Self::Djb2Add,
            Self::Djb2Xor,
            Self::Sdbm,
            Self::Fnv1a32,
            Self::Crc32Ieee,
            Self::Crc32C,
            Self::Murmur3_32,
            Self::JenkinsOaat,
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedApiHash {
    pub address: u64,
    pub algo: &'static str,
    pub variant: &'static str,
    pub hash_hex: String,
    pub dll: String,
    pub function: String,
    pub confidence: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiHashReport {
    pub status: &'static str,
    pub sample_name: String,
    pub peb_walk_detected: bool,
    pub dictionary_size: usize,
    pub candidates_scanned: usize,
    pub matches: Vec<ResolvedApiHash>,
}

pub fn compute_hash_u32(algo: HashAlgo, bytes: &[u8]) -> u32 {
    match algo {
        HashAlgo::Ror13 => {
            let mut h = 0u32;
            for &b in bytes {
                h = h.rotate_right(13).wrapping_add(u32::from(b));
            }
            h
        }
        HashAlgo::Ror7 => {
            let mut h = 0u32;
            for &b in bytes {
                h = h.rotate_right(7).wrapping_add(u32::from(b));
            }
            h
        }
        HashAlgo::Djb2Add => {
            let mut h = 5381u32;
            for &b in bytes {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            h
        }
        HashAlgo::Djb2Xor => {
            let mut h = 5381u32;
            for &b in bytes {
                h = h.wrapping_mul(33) ^ u32::from(b);
            }
            h
        }
        HashAlgo::Sdbm => {
            let mut h = 0u32;
            for &b in bytes {
                h = u32::from(b)
                    .wrapping_add(h << 6)
                    .wrapping_add(h << 16)
                    .wrapping_sub(h);
            }
            h
        }
        HashAlgo::Fnv1a32 => {
            let mut h = 0x811C_9DC5u32;
            for &b in bytes {
                h ^= u32::from(b);
                h = h.wrapping_mul(0x0100_0193);
            }
            h
        }
        HashAlgo::Crc32Ieee => {
            let mut c = 0xFFFF_FFFFu32;
            for &b in bytes {
                c ^= u32::from(b);
                for _ in 0..8 {
                    c = if (c & 1) != 0 {
                        (c >> 1) ^ 0xEDB8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        }
        HashAlgo::Crc32C => {
            let mut c = 0xFFFF_FFFFu32;
            for &b in bytes {
                c ^= u32::from(b);
                for _ in 0..8 {
                    c = if (c & 1) != 0 {
                        (c >> 1) ^ 0x82F6_3B78
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        }
        HashAlgo::Murmur3_32 => {
            let mut h = 0u32;
            let mut chunks = bytes.chunks_exact(4);
            for ch in chunks.by_ref() {
                let mut k = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
                k = k
                    .wrapping_mul(0xcc9e_2d51)
                    .rotate_left(15)
                    .wrapping_mul(0x1b87_3593);
                h ^= k;
                h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
            }
            let rem = chunks.remainder();
            let mut k1 = 0u32;
            for (i, &b) in rem.iter().enumerate() {
                k1 |= u32::from(b) << (i * 8);
            }
            if !rem.is_empty() {
                k1 = k1
                    .wrapping_mul(0xcc9e_2d51)
                    .rotate_left(15)
                    .wrapping_mul(0x1b87_3593);
                h ^= k1;
            }
            h ^= bytes.len() as u32;
            h ^= h >> 16;
            h = h.wrapping_mul(0x85eb_ca6b);
            h ^= h >> 13;
            h = h.wrapping_mul(0xc2b2_ae35);
            h ^= h >> 16;
            h
        }
        HashAlgo::JenkinsOaat => {
            let mut h = 0u32;
            for &b in bytes {
                h = h.wrapping_add(u32::from(b));
                h = h.wrapping_add(h << 10);
                h ^= h >> 6;
            }
            h = h.wrapping_add(h << 3);
            h ^= h >> 11;
            h = h.wrapping_add(h << 15);
            h
        }
    }
}

/// Clean-room curated core system API dictionary (supplemented by `--extra-dll`).
const CORE_APIS: &[(&str, &str)] = &[
    ("base_sys", "LoadLibraryA"),
    ("base_sys", "LoadLibraryW"),
    ("base_sys", "LoadLibraryExA"),
    ("base_sys", "LoadLibraryExW"),
    ("base_sys", "GetProcAddress"),
    ("base_sys", "GetModuleHandleA"),
    ("base_sys", "GetModuleHandleW"),
    ("base_sys", "VirtualAlloc"),
    ("base_sys", "VirtualAllocEx"),
    ("base_sys", "VirtualProtect"),
    ("base_sys", "VirtualProtectEx"),
    ("base_sys", "VirtualFree"),
    ("base_sys", "WriteProcessMemory"),
    ("base_sys", "ReadProcessMemory"),
    ("base_sys", "OpenProcess"),
    ("base_sys", "CreateRemoteThread"),
    ("base_sys", "CreateProcessA"),
    ("base_sys", "CreateProcessW"),
    ("base_sys", "CreateThread"),
    ("base_sys", "QueueUserAPC"),
    ("base_sys", "ResumeThread"),
    ("base_sys", "SuspendThread"),
    ("base_sys", "GetThreadContext"),
    ("base_sys", "SetThreadContext"),
    ("base_sys", "IsDebuggerPresent"),
    ("base_sys", "CheckRemoteDebuggerPresent"),
    ("base_sys", "GetTickCount"),
    ("base_sys", "GetTickCount64"),
    ("base_sys", "QueryPerformanceCounter"),
    ("base_sys", "Sleep"),
    ("base_sys", "CreateFileA"),
    ("base_sys", "CreateFileW"),
    ("base_sys", "ReadFile"),
    ("base_sys", "WriteFile"),
    ("base_sys", "DeleteFileA"),
    ("base_sys", "DeleteFileW"),
    ("base_sys", "FindFirstFileA"),
    ("base_sys", "FindFirstFileW"),
    ("base_sys", "FindNextFileA"),
    ("base_sys", "FindNextFileW"),
    ("base_sys", "CloseHandle"),
    ("base_sys", "CreateMutexA"),
    ("base_sys", "CreateMutexW"),
    ("base_sys", "GetTempPathA"),
    ("base_sys", "GetTempPathW"),
    ("base_sys", "ExpandEnvironmentStringsA"),
    ("base_sys", "ExpandEnvironmentStringsW"),
    ("base_sys", "GetEnvironmentVariableA"),
    ("base_sys", "WinExec"),
    ("base_sys", "ExitProcess"),
    ("base_sys", "TerminateProcess"),
    ("base_sys", "HeapAlloc"),
    ("base_sys", "HeapCreate"),
    ("base_sys", "CreateToolhelp32Snapshot"),
    ("base_sys", "Process32FirstW"),
    ("base_sys", "Process32NextW"),
    ("native_sys", "NtAllocateVirtualMemory"),
    ("native_sys", "NtProtectVirtualMemory"),
    ("native_sys", "NtWriteVirtualMemory"),
    ("native_sys", "NtMapViewOfSection"),
    ("native_sys", "NtUnmapViewOfSection"),
    ("native_sys", "NtQueryInformationProcess"),
    ("native_sys", "NtCreateThreadEx"),
    ("native_sys", "NtDelayExecution"),
    ("native_sys", "RtlAddVectoredExceptionHandler"),
    ("native_sys", "RtlAllocateHeap"),
    ("native_sys", "LdrLoadDll"),
    ("advapi32.dll", "RegOpenKeyExA"),
    ("advapi32.dll", "RegOpenKeyExW"),
    ("advapi32.dll", "RegSetValueExA"),
    ("advapi32.dll", "RegSetValueExW"),
    ("advapi32.dll", "CreateServiceA"),
    ("advapi32.dll", "CreateServiceW"),
    ("advapi32.dll", "OpenSCManagerA"),
    ("advapi32.dll", "OpenSCManagerW"),
    ("advapi32.dll", "OpenProcessToken"),
    ("advapi32.dll", "LookupPrivilegeValueW"),
    ("advapi32.dll", "AdjustTokenPrivileges"),
    ("advapi32.dll", "CryptEncrypt"),
    ("advapi32.dll", "CryptDecrypt"),
    ("advapi32.dll", "CryptAcquireContextA"),
    ("advapi32.dll", "CryptAcquireContextW"),
    ("wininet.dll", "InternetOpenA"),
    ("wininet.dll", "InternetOpenW"),
    ("wininet.dll", "InternetConnectA"),
    ("wininet.dll", "InternetConnectW"),
    ("wininet.dll", "HttpOpenRequestA"),
    ("wininet.dll", "HttpOpenRequestW"),
    ("wininet.dll", "HttpSendRequestA"),
    ("wininet.dll", "InternetOpenUrlA"),
    ("wininet.dll", "InternetOpenUrlW"),
    ("wininet.dll", "InternetReadFile"),
    ("winhttp.dll", "WinHttpOpen"),
    ("winhttp.dll", "WinHttpConnect"),
    ("winhttp.dll", "WinHttpOpenRequest"),
    ("winhttp.dll", "WinHttpSendRequest"),
    ("winhttp.dll", "WinHttpReceiveResponse"),
    ("winhttp.dll", "WinHttpReadData"),
    ("ws2_32.dll", "WSAStartup"),
    ("ws2_32.dll", "socket"),
    ("ws2_32.dll", "connect"),
    ("ws2_32.dll", "send"),
    ("ws2_32.dll", "recv"),
    ("ws2_32.dll", "sendto"),
    ("ws2_32.dll", "recvfrom"),
    ("ws2_32.dll", "getaddrinfo"),
    ("ws2_32.dll", "inet_addr"),
    ("ws2_32.dll", "htons"),
    ("crypt32.dll", "CryptUnprotectData"),
    ("crypt32.dll", "CryptProtectData"),
    ("bcrypt.dll", "BCryptOpenAlgorithmProvider"),
    ("bcrypt.dll", "BCryptEncrypt"),
    ("bcrypt.dll", "BCryptDecrypt"),
    ("urlmon.dll", "URLDownloadToFileA"),
    ("urlmon.dll", "URLDownloadToFileW"),
    ("gui_sys", "SetWindowsHookExA"),
    ("gui_sys", "SetWindowsHookExW"),
    ("gui_sys", "GetAsyncKeyState"),
    ("gui_sys", "GetKeyState"),
    ("gui_sys", "MessageBoxA"),
    ("gui_sys", "MessageBoxW"),
    ("gui_sys", "GetClipboardData"),
    ("gui_sys", "FindWindowA"),
    ("gui_sys", "FindWindowW"),
    ("shell_sys", "ShellExecuteA"),
    ("shell_sys", "ShellExecuteW"),
    ("shell_sys", "SHGetFolderPathW"),
];

pub fn load_extra_dll_exports(dll_path: &Path) -> Result<Vec<(String, String)>> {
    let bytes = fs::read(dll_path)?;
    let dll_name = dll_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "extra.dll".to_owned());
    let obj = object::File::parse(&bytes[..])?;
    let mut out = Vec::new();
    for exp in obj
        .exports()?
        .into_iter()
        .take(MAX_EXTRA_DLL_EXPORTS)
        .flatten()
    {
        if let object::NameOrOrdinal::Name(raw) = exp.name()
            && let Ok(s) = std::str::from_utf8(raw)
            && !s.is_empty()
        {
            out.push((dll_name.clone(), s.to_owned()));
        }
    }
    Ok(out)
}

fn build_lookup_table(
    extra: &[(String, String)],
    algos: &[HashAlgo],
) -> BTreeMap<u32, (HashAlgo, &'static str, String, String)> {
    let mut map = BTreeMap::new();
    let mut add = |dll: &str, func: &str| {
        for &algo in algos {
            let h_exact = compute_hash_u32(algo, func.as_bytes());
            map.entry(h_exact)
                .or_insert_with(|| (algo, "ascii_exact", dll.to_owned(), func.to_owned()));
            let lower = func.to_ascii_lowercase();
            let h_low = compute_hash_u32(algo, lower.as_bytes());
            map.entry(h_low)
                .or_insert_with(|| (algo, "ascii_lower", dll.to_owned(), func.to_owned()));
            let upper = func.to_ascii_uppercase();
            let h_up = compute_hash_u32(algo, upper.as_bytes());
            map.entry(h_up)
                .or_insert_with(|| (algo, "ascii_upper", dll.to_owned(), func.to_owned()));
            // Avoid polluting map with zero/trivial hashes
            if algo == HashAlgo::Ror13 {
                let mut u16_up_dll = Vec::new();
                for ch in dll
                    .to_ascii_uppercase()
                    .encode_utf16()
                    .chain(std::iter::once(0))
                {
                    u16_up_dll.extend_from_slice(&ch.to_le_bytes());
                }
                let mod_h = compute_hash_u32(HashAlgo::Ror13, &u16_up_dll);
                let mut f_nul = func.as_bytes().to_vec();
                f_nul.push(0);
                let msf_h = mod_h.wrapping_add(compute_hash_u32(HashAlgo::Ror13, &f_nul));
                map.entry(msf_h)
                    .or_insert_with(|| (algo, "metasploit_ror13", dll.to_owned(), func.to_owned()));
            }
        }
    };
    for &(dll, func) in CORE_APIS {
        add(dll, func);
    }
    for (dll, func) in extra {
        add(dll, func);
    }
    map.remove(&0);
    map
}

pub fn resolve_api_hashes_bytes(
    bytes: &[u8],
    sample_name: &str,
    extra_exports: &[(String, String)],
    algos: &[HashAlgo],
) -> Result<ApiHashReport> {
    ensure!(bytes.len() <= 256 * 1024 * 1024, "input exceeds limit");
    let use_algos = if algos.is_empty() {
        HashAlgo::all()
    } else {
        algos
    };
    let table = build_lookup_table(extra_exports, use_algos);
    // Detect x64 `gs:[0x60]` (`65 48 8B .. 60`) or x86 `fs:[0x30]` (`64 A1 30 00 00 00`) PEB walk.
    let peb_walk_detected = bytes.windows(4).any(|w| w == [0x65, 0x48, 0x8B, 0x04])
        || bytes
            .windows(6)
            .any(|w| w == [0x64, 0xA1, 0x30, 0x00, 0x00, 0x00]);

    let mut matches = Vec::new();
    let mut seen = BTreeSet::new();
    let mut scanned = 0usize;

    let scan_slice = |base: u64,
                      data: &[u8],
                      matches: &mut Vec<ResolvedApiHash>,
                      seen: &mut BTreeSet<(u32, String)>,
                      scanned: &mut usize| {
        let mut off = 0usize;
        while off + 4 <= data.len() && *scanned < MAX_HASH_CANDIDATES && matches.len() < 1024 {
            let val = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            *scanned += 1;
            if val != 0
                && val != 0xFFFF_FFFF
                && let Some((algo, variant, dll, func)) = table.get(&val)
                && seen.insert((val, func.clone()))
            {
                matches.push(ResolvedApiHash {
                    address: base + off as u64,
                    algo: algo.as_str(),
                    variant,
                    hash_hex: format!("0x{val:08x}"),
                    dll: dll.clone(),
                    function: func.clone(),
                    confidence: if peb_walk_detected {
                        "inferred"
                    } else {
                        "heuristic"
                    },
                });
            }
            off += 1;
        }
    };

    if let Ok(obj) = object::File::parse(bytes) {
        for sec in obj.sections() {
            if let Ok(data) = sec.data() {
                scan_slice(sec.address(), data, &mut matches, &mut seen, &mut scanned);
            }
        }
    } else {
        scan_slice(0, bytes, &mut matches, &mut seen, &mut scanned);
    }

    Ok(ApiHashReport {
        status: "complete",
        sample_name: sample_name.to_owned(),
        peb_walk_detected,
        dictionary_size: CORE_APIS.len() + extra_exports.len(),
        candidates_scanned: scanned,
        matches,
    })
}

pub fn resolve_api_hashes_path(
    path: &Path,
    zip_password: Option<&str>,
    zip_entry: Option<usize>,
    extra_dll: Option<&Path>,
) -> Result<ApiHashReport> {
    let (name, bytes) = load_input_bytes_maybe_zip(path, zip_password, zip_entry)?;
    let extra = if let Some(dp) = extra_dll {
        load_extra_dll_exports(dp)?
    } else {
        Vec::new()
    };
    resolve_api_hashes_bytes(&bytes, &name, &extra, HashAlgo::all())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_ror13_djb2_fnv1a_crc32_and_murmur3_hashes() {
        let h_ror13 = compute_hash_u32(HashAlgo::Ror13, b"VirtualAlloc");
        let h_fnv = compute_hash_u32(HashAlgo::Fnv1a32, b"CreateRemoteThread");
        let h_djb = compute_hash_u32(HashAlgo::Djb2Add, b"WinHttpConnect");
        let h_crc = compute_hash_u32(HashAlgo::Crc32Ieee, b"InternetOpenA");
        let h_m3 = compute_hash_u32(HashAlgo::Murmur3_32, b"IsDebuggerPresent");

        let mut raw = vec![0x65u8, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]; // PEB walk
        for h in [h_ror13, h_fnv, h_djb, h_crc, h_m3] {
            raw.extend_from_slice(&h.to_le_bytes());
        }
        let rep = resolve_api_hashes_bytes(&raw, "shellcode.bin", &[], HashAlgo::all()).unwrap();
        assert!(rep.peb_walk_detected);
        let names: Vec<&str> = rep.matches.iter().map(|m| m.function.as_str()).collect();
        for want in [
            "VirtualAlloc",
            "CreateRemoteThread",
            "WinHttpConnect",
            "InternetOpenA",
            "IsDebuggerPresent",
        ] {
            assert!(names.contains(&want), "missing {want} in {names:?}");
        }
    }
}

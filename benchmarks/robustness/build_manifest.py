"""Build the robustness corpus manifest on WSL.

    python3 -I build_manifest.py OUT_DIR [--workspace BENCHMARK_DIR] [--wasm-root DIR ...]

Enumerates real files on this machine (Windows through /mnt/c, the WSL Ubuntu
root, and Apple files that extract_apple.sh materialized beforehand with cuts),
classifies each by its header bytes (classify.py, independent of cuts), and
picks a stratified sample: per stratum the files are sorted by size and taken at
evenly spaced ranks, so small, median and large files are all present.
Duplicates (same SHA-256) are skipped. Selected files are copied (read-only
sources are never modified) to OUT_DIR/files/NNNN-name and recorded in
OUT_DIR/manifest.json with source path, size, SHA-256, classification, stratum
and the reason it was chosen. Synthetic hostile inputs come from make_hostile.py.
The output contains original binaries and their source paths. Nothing is downloaded."""
import argparse
import glob
import hashlib
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from classify import HEAD, classify  # noqa: E402

WIN = "/mnt/c/Windows"
PF = "/mnt/c/Program Files"
PF86 = "/mnt/c/Program Files (x86)"


def head(path):
    try:
        with open(path, "rb") as f:
            return f.read(HEAD)
    except OSError:
        return None


def files(patterns, recursive=False, limit=200000):
    out = []
    for pattern in patterns:
        for p in glob.iglob(pattern, recursive=recursive):
            try:
                if os.path.isfile(p) and not os.path.islink(p):
                    out.append(p)
            except OSError:
                pass
            if len(out) >= limit:
                return out
    return out


def tree_files(roots, suffix="", limit=200000):
    paths = []
    for root in roots:
        for directory, dirs, names in os.walk(root):
            dirs[:] = sorted(name for name in dirs if not name.startswith("."))
            for name in sorted(names):
                if name.startswith(".") or not name.endswith(suffix):
                    continue
                path = os.path.join(directory, name)
                if not os.path.islink(path) and os.path.isfile(path):
                    paths.append(path)
                    if len(paths) == limit:
                        return paths
    return paths


def size_class(n):
    if n == 0:
        return "empty"
    if n < 64 << 10:
        return "tiny(<64K)"
    if n < 1 << 20:
        return "small(<1M)"
    if n < 16 << 20:
        return "medium(<16M)"
    if n < 128 << 20:
        return "large(<128M)"
    return "huge(>=128M)"


def spread(rows, k):
    """k rows at evenly spaced size ranks (rows sorted by size)."""
    rows = sorted(rows, key=lambda r: (r["size"], r["path"]))
    if len(rows) <= k:
        return rows
    step = (len(rows) - 1) / (k - 1) if k > 1 else 0
    idx = sorted({round(i * step) for i in range(k)})
    return [rows[i] for i in idx]


def scan(paths, want=None):
    """Classify every path; keep those for which want(info, path) is true."""
    rows = []
    for p in paths:
        b = head(p)
        if b is None:
            continue
        try:
            info = classify(b, p)
        except Exception as error:  # a header the classifier cannot read is itself interesting
            info = {"format": "unclassified", "arch": None, "features": [], "error": str(error)}
        try:
            size = os.path.getsize(p)
        except OSError:
            continue
        if want and not want(info, p):
            continue
        rows.append({"path": p, "size": size, "info": info})
    return rows


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_native(info, _p):
    return info["format"] in ("pe", "elf", "macho", "macho-fat")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", help="Local output directory for selected binaries and the manifest")
    parser.add_argument("--workspace", default="~/cuts-bench",
                        help="Benchmark workspace containing the peers and tools directories")
    parser.add_argument("--wasm-root", action="append", default=[],
                        help="Additional directory containing WebAssembly inputs")
    args = parser.parse_args()
    out = args.out
    workspace = os.path.abspath(os.path.expanduser(args.workspace))
    home_dir = os.path.expanduser("~")
    os.makedirs(os.path.join(out, "files"), exist_ok=True)
    strata = []  # (name, producer, reason, rows, k)

    def add(name, producer, reason, rows, k):
        strata.append((name, producer, reason, rows, k))
        print(f"stratum {name}: {len(rows)} candidates, taking {min(k, len(rows))}", flush=True)

    # ---------------------------------------------------------------- Windows
    s32 = WIN + "/System32"
    exe64 = scan(files([s32 + "/*.exe"]), lambda i, p: i.get("arch") == "x86_64" and "clr" not in i["features"])
    dll64 = scan(files([s32 + "/*.dll"]), lambda i, p: i.get("arch") == "x86_64" and "clr" not in i["features"])
    sys64 = scan(files([s32 + "/drivers/*.sys"]), lambda i, p: i["format"] == "pe")
    add("win-system32-exe", "Microsoft MSVC", "System32 x64 executable, size-stratified", exe64, 40)
    add("win-system32-dll", "Microsoft MSVC", "System32 x64 DLL, size-stratified", dll64, 60)
    add("win-system32-largest-dll", "Microsoft MSVC", "one of the largest System32 DLLs",
        sorted(dll64, key=lambda r: -r["size"])[:12], 12)
    add("win-drivers-sys", "Microsoft MSVC", "kernel driver (.sys, native subsystem)", sys64, 30)
    wow = scan(files([WIN + "/SysWOW64/*.exe", WIN + "/SysWOW64/*.dll"]),
               lambda i, p: i.get("arch") == "x86" and "clr" not in i["features"])
    add("win-syswow64-x86", "Microsoft MSVC", "32-bit x86 PE from SysWOW64", wow, 45)
    net = scan(files([WIN + "/Microsoft.NET/Framework64/v4.0.30319/*.dll",
                      WIN + "/Microsoft.NET/Framework/v4.0.30319/*.dll",
                      WIN + "/Microsoft.NET/assembly/GAC_MSIL/*/*/*.dll",
                      WIN + "/Microsoft.NET/assembly/GAC_64/*/*/*.dll"], recursive=False),
               lambda i, p: "clr" in i.get("features", []))
    add("win-dotnet", "Microsoft .NET (C#/mixed)", "managed .NET assembly (CLR header)", net, 25)
    s32clr = scan(files([s32 + "/*.dll", s32 + "/*.exe"]), lambda i, p: "clr" in i.get("features", []))
    add("win-system32-clr", "Microsoft .NET", "managed or mixed-mode PE in System32", s32clr, 5)

    # Program Files: Go, Firefox (Clang/Rust), Git (MinGW), Tailscale/Mullvad (Go/Rust), others.
    for sub, producer, k in (("Go", "Go toolchain", 12), ("Mozilla Firefox", "Clang+Rust (Firefox)", 10),
                             ("Git", "MinGW-w64 GCC", 12), ("Tailscale", "Go", 4),
                             ("Mullvad VPN", "Rust/Electron", 8), ("7-Zip", "MSVC", 3),
                             ("WinRAR", "MSVC/Delphi", 3), ("Wireshark", "MSVC (Qt)", 6),
                             ("Google", "Clang (Chromium)", 6), ("NVIDIA Corporation", "MSVC", 4)):
        rows = scan(files([f"{PF}/{sub}/**/*.exe", f"{PF}/{sub}/**/*.dll", f"{PF}/{sub}/**/*.node"],
                          recursive=True, limit=4000), is_native)
        add("win-pf-" + sub.lower().replace(" ", "-"), producer, f"installed application ({sub})", rows, k)
    # ARM64 / ARM64EC / ARM32 PE anywhere we can reach cheaply.
    arm = scan(files([s32 + "/**/*.dll", s32 + "/**/*.sys", s32 + "/**/*.exe",
                      WIN + "/SysArm32/*.dll", PF + "/**/*.dll", PF86 + "/**/*.dll",
                      PF + "/**/*.exe"], recursive=True, limit=60000),
               lambda i, p: i["format"] == "pe" and i.get("arch") in ("aarch64", "arm64ec", "arm64x", "arm32"))
    add("win-arm-pe", "MSVC (ARM)", "ARM64/ARM64EC/ARM32 PE found on this x64 host", arm, 12)
    feat = scan(files([s32 + "/*.dll"]), lambda i, p: i["format"] == "pe")
    add("win-pe-tls", "Microsoft MSVC", "PE with a TLS directory (TLS callbacks)",
        [r for r in feat if "tls" in r["info"]["features"]], 6)
    add("win-pe-delayload", "Microsoft MSVC", "PE with delay-load imports",
        [r for r in feat if "delay_load" in r["info"]["features"]], 6)
    add("win-pe-no-pdata", "Microsoft MSVC", "x64 PE without an exception directory (.pdata)",
        [r for r in feat if "no_pdata" in r["info"]["features"] and r["info"].get("code_bytes")], 6)
    add("win-pe-resource-only", "Microsoft MSVC", "PE with no executable section (resource-only)",
        [r for r in feat if not r["info"].get("code_bytes")], 6)

    # ---------------------------------------------------------------- WSL Ubuntu
    ubin = scan(files(["/usr/bin/*"]), lambda i, p: i["format"] == "elf")
    add("linux-usr-bin", "GCC (Ubuntu)", "/usr/bin ELF executable, size-stratified", ubin, 45)
    usbin = scan(files(["/usr/sbin/*"]), lambda i, p: i["format"] == "elf")
    add("linux-usr-sbin", "GCC (Ubuntu)", "/usr/sbin ELF executable", usbin, 12)
    so = scan(files(["/usr/lib/x86_64-linux-gnu/*.so*", "/usr/lib/x86_64-linux-gnu/*/*.so*"]),
              lambda i, p: i["format"] == "elf")
    add("linux-shared-object", "GCC (Ubuntu)", "x86-64 shared library", so, 45)
    stat = [r for r in scan(files(["/usr/bin/*", "/usr/sbin/*", "/usr/lib/**/*", "/usr/local/bin/*",
                                   "/usr/local/go/bin/*", "/usr/local/go/pkg/tool/*/*"],
                                  recursive=True, limit=40000), lambda i, p: i["format"] == "elf")
            if "static" in r["info"]["features"]]
    add("linux-static", "various", "statically linked ELF (no PT_INTERP/PT_DYNAMIC)", stat, 12)
    nonpie = [r for r in ubin + usbin if "non_pie" in r["info"]["features"]]
    add("linux-non-pie", "various", "non-PIE ET_EXEC", nonpie, 6)
    kmod = scan(files(["/lib/modules/*/kernel/**/*.ko"], recursive=True), lambda i, p: i["format"] == "elf")
    add("linux-kernel-module", "GCC (Linux kernel)", "relocatable ELF kernel module (ET_REL)", kmod, 30)
    gobin = scan(files(["/usr/local/go/bin/*", "/usr/local/go/pkg/tool/*/*", home_dir + "/go/bin/*"]), is_native)
    add("linux-go", "Go toolchain", "Go-built ELF", gobin, 10)
    rust = scan(files([home_dir + "/.cargo/bin/*", home_dir + "/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/*",
                       home_dir + "/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/*.so",
                       home_dir + "/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/*"]),
                is_native)
    add("linux-rust", "rustc", "Rust-built ELF (cargo/rustup tools, rustc driver)", rust, 10)
    peers = scan(files([workspace + "/peers/*/bin/*", workspace + "/peers/*/target/release/*"]),
                 is_native)
    add("linux-peer-tools", "rustc (peer RE tools)", "peer reverse-engineering tool binary (input data only)",
        peers, 15)
    a64 = scan(tree_files([workspace], limit=150000),
               lambda i, p: i["format"] in ("elf", "macho") and i.get("arch") in ("aarch64", "arm32", "aarch64e")
               and "/corpus/" not in p and "/results/" not in p)
    add("aarch64-elf-bench", "various", "AArch64/ARM ELF found in the benchmark workspace", a64, 12)
    qemu = scan([workspace + "/tools/qemu-aarch64"], is_native)
    add("linux-qemu", "GCC", "qemu-aarch64 user emulator (large static ELF)", qemu, 1)
    jvm = scan(files(["/usr/share/java/*.jar", "/usr/lib/jvm/**/*.jar", "/usr/lib/jvm/**/lib/modules",
                      "/usr/share/**/*.jar"], recursive=True, limit=4000),
               lambda i, p: i["format"] in ("jar", "zip", "jvm-class", "other"))
    add("jvm", "javac", "Java archive / class / modules image", jvm, 10)
    wasm_roots = ["/usr", workspace, *(os.path.expanduser(path) for path in args.wasm_root)]
    wasm = scan(tree_files(wasm_roots, suffix=".wasm", limit=4000),
                lambda i, p: i["format"] == "wasm")
    add("wasm", "various", "WebAssembly module", wasm, 6)
    jdk = scan(files(["/usr/lib/jvm/**/bin/*", "/usr/lib/jvm/**/lib/*.so"], recursive=True, limit=4000), is_native)
    add("linux-jdk-native", "GCC (OpenJDK)", "OpenJDK native launcher/library", jdk, 6)

    # ---------------------------------------------------------------- Apple
    apple_dir = os.path.join(out, "apple-extracted")
    apple = scan(files([apple_dir + "/*"]), lambda i, p: True)
    add("apple-ios-macho", "Apple clang (iOS 27.2.1)", "Mach-O materialized from the iOS IPSW with cuts",
        [r for r in apple if r["info"]["format"] in ("macho", "macho-fat")], 60)
    add("apple-ios-other", "Apple", "non-Mach-O IPSW payload (IM4P, firmware, dyld cache) materialized with cuts",
        [r for r in apple if r["info"]["format"] not in ("macho", "macho-fat")], 20)

    # ---------------------------------------------------------------- select, hash, copy
    seen, entries = set(), []
    for name, producer, reason, rows, k in strata:
        taken = 0
        # spread() then fall back to neighbours when a pick is a duplicate.
        picks = spread(rows, k)
        picked = {r["path"] for r in picks}
        order = picks + [r for r in sorted(rows, key=lambda r: r["size"]) if r["path"] not in picked]
        for r in order:
            if taken >= k:
                break
            try:
                digest = sha256(r["path"])
            except OSError:
                continue
            if digest in seen:
                continue
            seen.add(digest)
            n = len(entries)
            local = os.path.join(out, "files", "%04d-%s" % (n, os.path.basename(r["path"])[:80]))
            if r["path"] != local:
                shutil.copyfile(r["path"], local)
            info = r["info"]
            entries.append({
                "id": n, "stratum": name, "producer": producer, "reason": reason,
                "source_path": r["path"].replace("/mnt/c/", "C:/") if r["path"].startswith("/mnt/c/") else r["path"],
                "local_path": local, "size": r["size"], "size_class": size_class(r["size"]),
                "sha256": digest, "format": info.get("format"), "arch": info.get("arch"),
                "features": info.get("features", []), "header": {k2: v for k2, v in info.items()
                                                                  if k2 in ("elf_type", "macho_type", "dll",
                                                                            "subsystem", "code_bytes", "bits")},
            })
            taken += 1
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump({"files": entries}, f, indent=1)
    print("selected", len(entries))


if __name__ == "__main__":
    main()

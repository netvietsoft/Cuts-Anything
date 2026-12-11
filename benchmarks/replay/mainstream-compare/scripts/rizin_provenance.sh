#!/bin/bash
# Record what was installed for the rizin row (sources, digests, build config, binaries).
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
REPO=$(cd -- "$SCRIPT_DIR/../../../.." && pwd -P) || exit 1
M=${MAINSTREAM_ROOT:-"$HOME/cuts-bench/mainstream"}/rizin
OUT=$REPO/benchmarks/results/mainstream-compare-1/rizin/install.json
mkdir -p -- "$(dirname -- "$OUT")" || exit 1
python3 -I - "$M" "$OUT" <<'PY'
import hashlib, json, subprocess, sys
from pathlib import Path
M, OUT = Path(sys.argv[1]), Path(sys.argv[2])
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
doc = {
  "tool": "rizin + rz-ghidra + rizin-mcp",
  "install_root": str(M),
  "sources": [
    {"name": "rizin", "version": "v0.9.1", "url": "https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-src-v0.9.1.tar.xz",
     "published_sha256": "7ac1cd7daca7afdda742e15478b1f747fc1f813e496fee71839d1e109e543dca",
     "verified_sha256": sha(M / "dl/rizin-src-v0.9.1.tar.xz"),
     "note": "latest release (2026-06-29); digest from the GitHub release asset; no signature published"},
    {"name": "rz-ghidra", "version": "v0.9.0", "url": "https://github.com/rizinorg/rz-ghidra/releases/download/v0.9.0/rz-ghidra-src-v0.9.0.tar.gz",
     "published_sha256": "6e1027bb4901d866280881592b03f070f61aead77e9fd9a9661be3082fdf80f3",
     "verified_sha256": sha(M / "dl/rz-ghidra-src-v0.9.0.tar.gz"),
     "note": "latest release (2026-06-21); digest from the GitHub release asset; no signature published"},
    {"name": "meson (build tool only)", "version": "1.12.1", "url": "https://files.pythonhosted.org/packages/57/99/36cd25f9598eef70db97577440a70a360af505f6f01c2338a18d1556079c/meson-1.12.1-py3-none-any.whl",
     "published_sha256": "930bc7542cbd9f57009e182fd014eba48cf1a0180a7b9006d2d32d8f168d8b02",
     "verified_sha256": sha(M / "dl/meson-1.12.1-py3-none-any.whl"),
     "note": "PyPI; unpacked (no venv: python3-venv/ensurepip is not installed on the host) and run as PYTHONPATH=/meson python3 -m mesonbuild.mesonmain"},
    {"name": "rizin-mcp", "version": "commit 4ee627c4dc1692071a20a4d508806e7187c78fdf (2026-10-30)",
     "url": "https://github.com/rizinorg/rizin-mcp",
     "git_head": subprocess.run(["git", "-C", str(M / "src/rizin-mcp"), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
     "cargo_lock_sha256": sha(M / "src/rizin-mcp/Cargo.lock"),
     "note": "official rizinorg repository, but it has no tags or releases: pinned to the commit; Cargo.lock is not committed upstream and was generated at fetch time (crate checksums verified by cargo against crates.io)"},
    {"name": "rizin static release (inspected only, not used)", "url": "https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz",
     "published_sha256": "9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf",
     "note": "statically linked; cannot load the rz-ghidra plugin, so the source build is used"},
  ],
  "build": {
    "sandbox": "bwrap --unshare-all (no network), /usr read-only, sources bound writable (rizin generates cmd_descs.c in-tree), prefix bound at /tool, taskset -c 31, -j1",
    "rizin": "meson setup --prefix=/tool --libdir=lib --buildtype=release -Dlocal=enabled -Denable_tests=false -Denable_rz_test=false -Dinstall_sigdb=false --wrap-mode=nodownload (vendored subprojects: capstone-next, zydis, tree-sitter, ...); gcc 13.3.0",
    "rz-ghidra": "cmake -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/tool (defaults: sleigh specs compiled, sleigh asm/analysis plugin, system zlib, bundled pugixml)",
    "rizin-mcp": "cargo build --release --offline --locked -j1, Rust 1.100.0, default features (api backend linked to /tool/lib/librz_core.so; RUNPATH /tool/lib)",
    "scripts": ["benchmarks/replay/mainstream-compare/scripts/rizin_fetch.sh", "rizin_mcp_fetch.sh", "rizin_build.sh", "rizin_mcp_build.sh"],
  },
  "installed": {p: sha(M / "prefix" / p) for p in ["bin/rizin", "bin/rizin-mcp", "lib/librz_core.so.0.9.1", "lib/rizin/plugins/core_ghidra.so"] if (M / "prefix" / p).exists()},
  "prefix_bytes": sum(f.stat().st_size for f in (M / "prefix").rglob("*") if f.is_file()),
}
OUT.write_text(json.dumps(doc, indent=1))
print(json.dumps(doc["installed"], indent=1))
PY

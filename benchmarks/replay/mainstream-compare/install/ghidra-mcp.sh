#!/bin/bash
# Installs LaurieWired GhidraMCP 2.0 (headless PyGhidra mode) on the official Ghidra 12.1.4
# release, the Ghidra version GhidraMCP 2.0 is built and documented for, into
# /root/cuts-bench/mainstream/ghidra-mcp. Nothing is installed system-wide.
#
#   dl/      fetched files (Ghidra zip, GhidraMCP release zip, tagged source checkout, PyPI wheels)
#   bin/     ghidra_12.1.4_PUBLIC/, GhidraMCP extension (lib/GhidraMCP.jar), venv/
#   meta/    versions, SHA-256 records, pip freeze, PyPI manifest
#   out/     the only writable dir of every measured run
#
# Phase 1 (network, bwrap --share-net, writable dl/ and meta/ only):
#   - Ghidra 12.1.4 zip and GhidraMCP 2.0 release zip from GitHub releases; SHA-256 compared
#     with the digest GitHub publishes for each release asset (exit on mismatch).
#   - git checkout of tag 2.0 (for the record; the release wheel and extension zip are used).
#   - pip wheel from PyPI (digest checked), then `pip download` of the ghidra-mcp[headless]
#     closure (pip checks the index sha256 fragments).
# Phase 2 (offline bwrap): extract Ghidra and the extension, create the venv, install.
# Phase 3 (network): re-check every PyPI file's SHA-256 against PyPI's JSON API.
set -euo pipefail
ROOT=/root/cuts-bench/mainstream/ghidra-mcp
HERE="$(cd "$(dirname "$0")" && pwd)"
GVER=12.1.4
GZIP=ghidra_12.1.4_PUBLIC_20260921.zip
MCPTAG=2.0
MCPZIP=GhidraMCP-release-2-0.zip
# pyghidra 3.1.0 (with JPype1 1.5.2, which pip then resolves) is what the project's own uv.lock
# at tag 2.0 pins, and the version Ghidra 12.1.4 itself ships (Ghidra/Features/PyGhidra/pypkg/dist).
# An unpinned pip install would take PyPI's latest (3.2.0).
PYGHIDRA=3.1.0
mkdir -p "$ROOT"/dl "$ROOT"/bin "$ROOT"/out "$ROOT"/meta

NET=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
     --ro-bind /etc/resolv.conf /etc/resolv.conf --ro-bind /etc/ssl /etc/ssl
     --ro-bind /etc/ca-certificates /etc/ca-certificates --ro-bind-try /etc/hosts /etc/hosts
     --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf --ro-bind /etc/alternatives /etc/alternatives
     --proc /proc --dev /dev --tmpfs /tmp
     --ro-bind "$HERE" /inst --bind "$ROOT/dl" /dl --bind "$ROOT/meta" /meta --bind "$ROOT/bin" /tool
     --unshare-all --share-net --die-with-parent --new-session --clearenv
     --setenv PATH /usr/bin --setenv HOME /tmp --setenv USER bench --setenv LC_ALL C.UTF-8 --chdir /tmp)
OFF=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
     --ro-bind /etc/alternatives /etc/alternatives
     --proc /proc --dev /dev --tmpfs /tmp
     --ro-bind "$HERE" /inst --ro-bind "$ROOT/dl" /dl --bind "$ROOT/bin" /tool
     --unshare-all --die-with-parent --new-session --clearenv
     --setenv PATH /usr/bin --setenv HOME /tmp --setenv USER bench --setenv LC_ALL C.UTF-8 --chdir /tmp)

# ---- Phase 1: GitHub release assets, digest-checked --------------------------------------
gh_fetch() {  # repo tag asset
  "${NET[@]}" python3 -I -c '
import hashlib, json, sys, urllib.request
repo, tag, asset = sys.argv[1:4]
ua = {"User-Agent": "bench-installer/1.0", "Accept": "application/vnd.github+json"}
rel = json.load(urllib.request.urlopen(urllib.request.Request(
    f"https://api.github.com/repos/{repo}/releases/tags/{tag}", headers=ua), timeout=120))
a = next(x for x in rel["assets"] if x["name"] == asset)
want = (a.get("digest") or "").removeprefix("sha256:")
path = "/dl/" + asset
try:
    have = hashlib.sha256(open(path, "rb").read()).hexdigest()
except FileNotFoundError:
    have = None
if have != want:
    with urllib.request.urlopen(urllib.request.Request(a["browser_download_url"], headers=ua), timeout=1800) as r, open(path, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    have = hashlib.sha256(open(path, "rb").read()).hexdigest()
ok = bool(want) and have == want
url = a["browser_download_url"]
verdict = "ok" if ok else "MISMATCH"
print(f"{asset}\t{have}\tgithub-digest={want or None}\t{url}\t{verdict}")
sys.exit(0 if ok else 1)
' "$@"
}
{
  gh_fetch NationalSecurityAgency/ghidra "Ghidra_${GVER}_build" "$GZIP"
  gh_fetch LaurieWired/GhidraMCP "$MCPTAG" "$MCPZIP"
} | tee "$ROOT/meta/github_assets.tsv"

if [ ! -d "$ROOT/dl/src-$MCPTAG/.git" ]; then
  rm -rf "$ROOT/dl/src-$MCPTAG"
  "${NET[@]}" git -c advice.detachedHead=false clone -q --depth 1 --branch "$MCPTAG" \
      https://github.com/LaurieWired/GhidraMCP.git "/dl/src-$MCPTAG"
fi
echo "GhidraMCP tag $MCPTAG commit $(git -C "$ROOT/dl/src-$MCPTAG" rev-parse HEAD)" | tee "$ROOT/meta/ghidramcp_commit"

# ---- Phase 2a: extract Ghidra and the GhidraMCP release (offline) ------------------------
if [ ! -x "$ROOT/bin/ghidra_${GVER}_PUBLIC/support/analyzeHeadless" ]; then
  rm -rf "$ROOT/bin/ghidra_${GVER}_PUBLIC"
  "${OFF[@]}" python3 -I /inst/unzip_perms.py "/dl/$GZIP" /tool
fi
rm -rf "$ROOT/bin/release" "$ROOT/bin/extension"
mkdir -p "$ROOT/bin/release" "$ROOT/bin/extension"
"${OFF[@]}" python3 -I /inst/unzip_perms.py "/dl/$MCPZIP" /tool/release
EXTZIP=$(ls "$ROOT"/bin/release/GhidraMCP-release-2-0/ghidra_${GVER}_PUBLIC_*_GhidraMCP.zip)
"${OFF[@]}" python3 -I /inst/unzip_perms.py "/tool/release/GhidraMCP-release-2-0/$(basename "$EXTZIP")" /tool/extension
find "$ROOT/bin/extension" -name '*.jar' | tee "$ROOT/meta/extension_jar"
sha256sum "$ROOT"/bin/release/GhidraMCP-release-2-0/* "$(cat "$ROOT/meta/extension_jar")" > "$ROOT/meta/release_contents.sha256"

# ---- Phase 1b/2b: venv with ghidra-mcp[headless] ------------------------------------------
PIPVER="$("${NET[@]}" python3 -I /inst/pypi_verify.py latest pip)"
mkdir -p "$ROOT/dl/wheels"
PIPWHL="$("${NET[@]}" python3 -I /inst/pypi_verify.py fetch pip "$PIPVER" /dl/wheels)"
rm -rf "$ROOT/bin/venv"; mkdir -p "$ROOT/bin/venv"
"${OFF[@]}" python3 -I -m venv --without-pip /tool/venv
"${OFF[@]}" /tool/venv/bin/python -I "$PIPWHL/pip" install --no-index --no-cache-dir "$PIPWHL" | tail -1
WHL=/tool/release/GhidraMCP-release-2-0/ghidra_mcp-2.0.0-py3-none-any.whl
# The release wheel itself is not on PyPI (its digest is covered by the release zip above).
"${NET[@]}" /tool/venv/bin/python -I -m pip download --no-cache-dir --only-binary=:all: \
    --dest /dl/wheels "ghidra-mcp[headless] @ file://$WHL" "pyghidra==$PYGHIDRA" 2>&1 | tail -3
rm -f "$ROOT/dl/wheels/ghidra_mcp-2.0.0-py3-none-any.whl" "$ROOT"/dl/wheels/pyghidra-3.2.0-*.whl
"${OFF[@]}" /tool/venv/bin/python -I -m pip install --no-index --no-cache-dir --find-links /dl/wheels \
    "ghidra-mcp[headless] @ file://$WHL" "pyghidra==$PYGHIDRA" 2>&1 | tail -2
"${OFF[@]}" /tool/venv/bin/python -I -m pip freeze > "$ROOT/meta/freeze.txt"
cat "$ROOT/meta/freeze.txt"

# ---- Phase 3: PyPI digests --------------------------------------------------------------
"${NET[@]}" python3 -I /inst/pypi_verify.py verify /dl/wheels /meta/pypi_manifest.tsv
echo "$GVER" > "$ROOT/meta/ghidra_version"
echo done

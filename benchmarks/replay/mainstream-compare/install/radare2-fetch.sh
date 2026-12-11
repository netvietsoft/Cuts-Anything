#!/bin/bash
# Fetch the pinned radare2 toolchain sources (the only step with network).
# Runs inside bubblewrap with --share-net; writes only $M/dl.
# Sources: official GitHub release assets / tag archives (radareorg, wargio) and
# the PyPI wheel of meson (r2pm's r2dec recipe builds with meson + ninja; the
# host has ninja but no meson and no python3-venv, so the wheel is unpacked and
# run from PYTHONPATH during the offline build).
# radare2's tarball is checked against the release's checksums.txt; the meson
# wheel against the sha256 PyPI publishes; everything is recorded in dl/SHA256SUMS.
set -euo pipefail
M=/root/cuts-bench/mainstream/radare2
mkdir -p "$M/dl"
R2V=6.2.6        # radare2 latest release (checked 2026-11-20)
R2GV=6.2.6       # r2ghidra release matching r2 6.2.6 (ghidra-native 0.7.2 vendored)
R2DV=6.2.0       # r2dec latest release (src-with-deps: QuickJS vendored)
MCPV=1.9.0       # radare2-mcp latest release (tag archive; no checksum published)
MESONV=1.9.1

cat > "$M/dl/urls.txt" <<URLS
radare2-$R2V.tar.xz https://github.com/radareorg/radare2/releases/download/$R2V/radare2-$R2V.tar.xz
radare2-$R2V-checksums.txt https://github.com/radareorg/radare2/releases/download/$R2V/checksums.txt
r2ghidra-$R2GV.tar.xz https://github.com/radareorg/r2ghidra/releases/download/$R2GV/r2ghidra-$R2GV.tar.xz
r2ghidra_sleigh-$R2GV.zip https://github.com/radareorg/r2ghidra/releases/download/$R2GV/r2ghidra_sleigh-$R2GV.zip
r2dec-$R2DV-src-with-deps.zip https://github.com/wargio/r2dec-js/releases/download/$R2DV/r2dec-$R2DV-src-with-deps.zip
radare2-mcp-$MCPV.tar.gz https://github.com/radareorg/radare2-mcp/archive/refs/tags/$MCPV.tar.gz
URLS

cat > "$M/dl/fetch-inner.sh" <<'INNER'
set -e
while read -r name url; do
  [ -s "$name" ] || curl -fsSL --retry 3 -o "$name" "$url"
done < urls.txt
grep " radare2-$R2V.tar.xz\$" radare2-$R2V-checksums.txt | sha256sum -c -
curl -fsSL "https://pypi.org/pypi/meson/$MESONV/json" > meson-pypi.json
python3 -I -c '
import json, hashlib, urllib.request, os
d = json.load(open("meson-pypi.json"))
w = [u for u in d["urls"] if u["packagetype"] == "bdist_wheel"][0]
fn = w["filename"]
if not os.path.exists(fn):
    urllib.request.urlretrieve(w["url"], fn)
h = hashlib.sha256(open(fn, "rb").read()).hexdigest()
assert h == w["digests"]["sha256"], (h, w["digests"])
print("meson wheel ok", fn, w["url"], h)
'
sha256sum $(ls | grep -v -e SHA256SUMS -e fetch-inner.sh) > SHA256SUMS
cat SHA256SUMS
INNER

exec bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --ro-bind /etc/resolv.conf /etc/resolv.conf --ro-bind /etc/ssl /etc/ssl --ro-bind /etc/ca-certificates /etc/ca-certificates \
  --proc /proc --dev /dev --tmpfs /tmp --bind "$M/dl" /dl \
  --unshare-all --share-net --die-with-parent --clearenv \
  --setenv PATH /usr/bin --setenv HOME /tmp --setenv R2V "$R2V" --setenv MESONV "$MESONV" --chdir /dl \
  /bin/bash /dl/fetch-inner.sh

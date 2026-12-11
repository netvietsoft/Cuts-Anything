#!/bin/bash
# Install RetDec v5.0 (official Linux release asset) into /root/cuts-bench/mainstream/retdec.
# Fetch: bubblewrap with network, read-only /usr, only dl/ writable. Unpack: offline bubblewrap.
# Nothing system-wide; no sudo/apt. Run inside WSL as root: bash install/retdec.sh
set -euo pipefail
M=/root/cuts-bench/mainstream/retdec
URL=https://github.com/avast/retdec/releases/download/v5.0/RetDec-v5.0-Linux-Release.tar.xz
SIZE=189259788
# Recorded at install time (2026-11-20). RetDec publishes no checksums or signatures.
SHA256=e5a7dd82987ff52b8c714892277d0b1d0190ab778c03036d01eb69c7658ab1a5
mkdir -p "$M/dl" "$M/out" "$M/bin"
RO="--ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin --proc /proc --dev /dev --tmpfs /tmp"
if [ ! -f "$M/dl/RetDec-v5.0-Linux-Release.tar.xz" ]; then
  bwrap $RO --ro-bind /etc/ssl /etc/ssl --ro-bind /etc/ca-certificates /etc/ca-certificates \
    --ro-bind /etc/resolv.conf /etc/resolv.conf --bind "$M/dl" /dl \
    --unshare-all --share-net --die-with-parent --chdir /dl \
    sh -c "curl -fsSL -o latest.json https://api.github.com/repos/avast/retdec/releases/latest && curl -fsSL -o RetDec-v5.0-Linux-Release.tar.xz $URL"
fi
test "$(stat -c %s "$M/dl/RetDec-v5.0-Linux-Release.tar.xz")" = "$SIZE"
echo "$SHA256  $M/dl/RetDec-v5.0-Linux-Release.tar.xz" | sha256sum -c -
rm -rf "$M/bin"; mkdir -p "$M/bin"
bwrap $RO --ro-bind "$M/dl" /dl --bind "$M/bin" /prefix --unshare-all --die-with-parent --chdir /prefix \
  tar --no-same-owner -xJf /dl/RetDec-v5.0-Linux-Release.tar.xz
ldd "$M/bin/bin/retdec-decompiler" | grep -q "not found" && { echo "missing shared libraries"; exit 1; } || true
bwrap $RO --ro-bind "$M/bin" /tool --unshare-all /tool/bin/retdec-decompiler --version || true

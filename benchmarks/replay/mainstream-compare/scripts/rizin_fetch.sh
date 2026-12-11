#!/bin/bash
# Fetch the pinned rizin + rz-ghidra source tarballs and the meson wheel (build tool),
# inside bubblewrap with network, and verify SHA-256 against the published digests.
set -euo pipefail
M=/root/cuts-bench/mainstream/rizin
mkdir -p $M/dl $M/src $M/prefix $M/out $M/build
RZ_URL=https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-src-v0.9.1.tar.xz
RZ_SHA=7ac1cd7daca7afdda742e15478b1f747fc1f813e496fee71839d1e109e543dca
GH_URL=https://github.com/rizinorg/rz-ghidra/releases/download/v0.9.0/rz-ghidra-src-v0.9.0.tar.gz
GH_SHA=6e1027bb4901d866280881592b03f070f61aead77e9fd9a9661be3082fdf80f3
MS_URL=https://files.pythonhosted.org/packages/57/99/36cd25f9598eef70db97577440a70a360af505f6f01c2338a18d1556079c/meson-1.12.1-py3-none-any.whl
MS_SHA=930bc7542cbd9f57009e182fd014eba48cf1a0180a7b9006d2d32d8f168d8b02
NET=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
     --ro-bind /etc /etc --ro-bind-try /run/resolvconf /run/resolvconf --ro-bind-try /mnt/wsl /mnt/wsl
     --proc /proc --dev /dev --tmpfs /tmp --bind $M/dl /dl
     --unshare-all --share-net --die-with-parent --new-session --chdir /dl)
fetch() { # url sha name
  if [ ! -f "$M/dl/$3" ] || ! echo "$2  $M/dl/$3" | sha256sum -c --quiet; then
    "${NET[@]}" curl -fsSL --retry 3 -o "/dl/$3" "$1"
  fi
  echo "$2  $M/dl/$3" | sha256sum -c
}
fetch $RZ_URL $RZ_SHA rizin-src-v0.9.1.tar.xz
fetch $GH_URL $GH_SHA rz-ghidra-src-v0.9.0.tar.gz
fetch $MS_URL $MS_SHA meson-1.12.1-py3-none-any.whl
ls -l $M/dl

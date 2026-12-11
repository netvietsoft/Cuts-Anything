#!/bin/bash
# Fetch rizinorg/rizin-mcp (official repo, no tags or releases exist: pinned to a commit)
# and its crates (cargo fetch, checksums verified by cargo against the crates.io index), with network.
set -euo pipefail
M=/root/cuts-bench/mainstream/rizin
COMMIT=4ee627c4dc1692071a20a4d508806e7187c78fdf
mkdir -p $M/src $M/cargo-home
NET=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
     --ro-bind /etc /etc --ro-bind-try /mnt/wsl /mnt/wsl
     --proc /proc --dev /dev --tmpfs /tmp --bind $M/src /src --bind $M/cargo-home /cargo-home
     --ro-bind /root/.rustup /rustup --ro-bind /root/.cargo/bin /cargobin
     --unshare-all --share-net --die-with-parent --new-session --clearenv
     --setenv PATH /cargobin:/usr/bin --setenv HOME /tmp --setenv RUSTUP_HOME /rustup
     --setenv CARGO_HOME /cargo-home --setenv RUSTUP_TOOLCHAIN 1.100.0 --chdir /src)
if [ ! -d $M/src/rizin-mcp ]; then
  "${NET[@]}" git clone -q https://github.com/rizinorg/rizin-mcp /src/rizin-mcp
fi
"${NET[@]}" git -C /src/rizin-mcp -c advice.detachedHead=false checkout -q $COMMIT
"${NET[@]}" git -C /src/rizin-mcp rev-parse HEAD
"${NET[@]}" sh -c 'cd /src/rizin-mcp && { [ -f Cargo.lock ] || cargo generate-lockfile; } && cargo fetch --locked'
sha256sum $M/src/rizin-mcp/Cargo.lock
grep -A1 -E '^name = "(rmcp|tokio)"' $M/src/rizin-mcp/Cargo.lock

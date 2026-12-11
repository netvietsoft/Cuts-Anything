#!/bin/bash
# Offline build of rizin-mcp (api backend, links the rizin installed in prefix/) inside bwrap.
set -euo pipefail
M=/root/cuts-bench/mainstream/rizin
CPU=${BUILD_CPU:-31}
mkdir -p $M/build/mcp
taskset -c $CPU bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
    --ro-bind /etc/alternatives /etc/alternatives --proc /proc --dev /dev --tmpfs /tmp \
    --ro-bind $M/src /src --bind $M/build/mcp /target --bind $M/prefix /tool \
    --ro-bind $M/cargo-home /cargo-home --ro-bind /root/.rustup /rustup --ro-bind /root/.cargo/bin /cargobin \
    --unshare-all --die-with-parent --new-session --clearenv \
    --setenv PATH /cargobin:/usr/bin --setenv HOME /tmp --setenv RUSTUP_HOME /rustup \
    --setenv CARGO_HOME /cargo-home --setenv RUSTUP_TOOLCHAIN 1.100.0 --setenv CARGO_TARGET_DIR /target \
    --setenv PKG_CONFIG_PATH /tool/lib/pkgconfig --setenv CARGO_NET_OFFLINE true \
    --chdir /src/rizin-mcp \
    sh -c 'cargo build --release --offline --locked -j1 && install -m755 /target/release/rizin-mcp /tool/bin/rizin-mcp'
ls -la $M/prefix/bin/rizin-mcp
readelf -d $M/prefix/bin/rizin-mcp | grep -iE 'runpath|rpath|librz_core'

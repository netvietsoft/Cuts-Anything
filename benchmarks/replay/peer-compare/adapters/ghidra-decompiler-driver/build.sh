#!/bin/bash
# Builds koute/ghidra-decompiler (its examples) and the cuts-written gd-driver fully offline in
# bubblewrap. Run inside WSL as root after the network-enabled `cargo fetch` (see README.md).
set -euo pipefail
P=/root/cuts-bench/peers/ghidra-decompiler
HERE="$(cd "$(dirname "$0")" && pwd)"
TC=1.98.1   # the peer's rust-toolchain.toml pin

mkdir -p "$P/out/driver/src" "$P/bin"
cp "$HERE/main.rs" "$P/out/driver/src/main.rs"
cp "$P/src/Cargo.lock" "$P/out/driver/Cargo.lock"
cat > "$P/out/driver/Cargo.toml" <<'TOML'
[package]
name = "gd-driver"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
ghidra-decompiler = { path = "/src" }

[workspace]
TOML

SB=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
    --ro-bind /etc/alternatives /etc/alternatives --proc /proc --dev /dev --tmpfs /tmp
    --ro-bind /root/.rustup /root/.rustup --ro-bind /root/.cargo/bin /root/.cargo/bin
    --bind "$P/cargo-home" /cargo-home --bind "$P/src" /src --bind "$P/out" /out
    --setenv CARGO_HOME /cargo-home --setenv RUSTUP_HOME /root/.rustup --setenv RUSTUP_TOOLCHAIN "$TC"
    --setenv PATH /root/.cargo/bin:/usr/bin --setenv HOME /tmp
    --unshare-all --die-with-parent)

"${SB[@]}" --chdir /src cargo build --release --offline --locked --examples
"${SB[@]}" --chdir /out/driver cargo build --release --offline

for ex in inspect raw_decompile decomp; do
    cp "$P/src/target/release/examples/$ex" "$P/bin/$ex"
done
cp "$P/out/driver/target/release/gd-driver" "$P/bin/gd-driver"
ls -l "$P/bin"

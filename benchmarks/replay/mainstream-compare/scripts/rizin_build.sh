#!/bin/bash
# Offline build of rizin v0.9.1 + rz-ghidra v0.9.0 inside bubblewrap (no network).
# The extracted source copy is writable (rizin generates cmd_descs.c in-tree), build dir writable, install prefix bound at /tool (runs mount it read-only there).
set -euo pipefail
M=/root/cuts-bench/mainstream/rizin
CPU=${BUILD_CPU:-31}
mkdir -p $M/build $M/prefix
SB=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
    --ro-bind /etc/alternatives /etc/alternatives
    --proc /proc --dev /dev --tmpfs /tmp
    --bind $M/src /src --ro-bind $M/meson /meson --bind $M/build /build --bind $M/prefix /tool
    --unshare-all --die-with-parent --new-session --clearenv
    --setenv PATH /usr/bin --setenv HOME /tmp --setenv LC_ALL C --setenv PYTHONPATH /meson
    --setenv PKG_CONFIG_PATH /tool/lib/pkgconfig)
run() { taskset -c $CPU "${SB[@]}" "$@"; }
if [ ! -x $M/prefix/bin/rizin ]; then
  [ -f $M/build/rizin/build.ninja ] || run python3 -m mesonbuild.mesonmain setup /build/rizin /src/rizin-v0.9.1 \
      --prefix=/tool --libdir=lib --buildtype=release -Dlocal=enabled \
      -Denable_tests=false -Denable_rz_test=false -Dinstall_sigdb=false --wrap-mode=nodownload
  run ninja -C /build/rizin -j1
  run python3 -m mesonbuild.mesonmain install -C /build/rizin
fi
/usr/bin/env -i PATH=/usr/bin true
run /tool/bin/rizin -v
if [ -z "$(ls $M/prefix/lib/rizin/plugins/*ghidra* 2>/dev/null)" ]; then
  rm -rf $M/build/rzg
  run cmake -S /src/rzg/rz-ghidra -B /build/rzg -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/tool -DCMAKE_PREFIX_PATH=/tool
  run ninja -C /build/rzg -j1
  run ninja -C /build/rzg install
fi
ls -la $M/prefix/lib/rizin/plugins
du -sh $M/prefix

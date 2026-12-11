#!/bin/bash
# Offline build of radare2 6.2.6 + r2ghidra 6.2.6 + r2dec 6.2.0 + radare2-mcp 1.9.0
# into /root/cuts-bench/mainstream/radare2/prefix (mounted at /tool, which is
# also the configured prefix, so the same paths work in every measured run).
# Steps follow the r2pm database recipes (radare2-pm db/r2ghidra, db/r2dec,
# db/r2mcp) with the user-install targets replaced by system installs into the
# prefix (HOME is a tmpfs in the measurement sandbox). Build runs on CPU 30, no network.
set -euo pipefail
M=/root/cuts-bench/mainstream/radare2
CPU=${BUILD_CPU:-30}
mkdir -p "$M/prefix" "$M/build-logs" "$M/tools"
# meson (pure-Python wheel) unpacked with the stdlib; run from PYTHONPATH.
[ -d "$M/tools/meson" ] || python3 -I -c "import zipfile;zipfile.ZipFile('$M/dl/meson-1.9.1-py3-none-any.whl').extractall('$M/tools/meson')"

STEP=${1:-all}
# Fresh, root-owned source trees from the verified downloads (tar keeps the
# archive's uids, which root inside the user namespace cannot write).
mkdir -p "$M/src"; cd "$M/src"
fresh() { rm -rf "$1"; mkdir -p "$1.tmp"; "${@:2}"; mv "$1.tmp/$1" "$1" 2>/dev/null || mv "$1.tmp" "$1"; rm -rf "$1.tmp"; chown -R root:root "$1"; }
case $STEP in
  r2|all) fresh radare2-6.2.6 tar xJf ../dl/radare2-6.2.6.tar.xz -C radare2-6.2.6.tmp ;;
esac
case $STEP in
  r2ghidra|all) fresh r2ghidra-6.2.6 tar xJf ../dl/r2ghidra-6.2.6.tar.xz -C r2ghidra-6.2.6.tmp
    rm -rf r2ghidra_sleigh-6.2.6; python3 -I -c "import zipfile;zipfile.ZipFile('../dl/r2ghidra_sleigh-6.2.6.zip').extractall('.')" ;;
esac
case $STEP in
  r2dec|all) rm -rf r2dec-6.2.0; python3 -I -c "import zipfile;zipfile.ZipFile('../dl/r2dec-6.2.0-src-with-deps.zip').extractall('r2dec-6.2.0')"; chown -R root:root r2dec-6.2.0 ;;
esac
case $STEP in
  r2mcp|all) fresh radare2-mcp-1.9.0 tar xzf ../dl/radare2-mcp-1.9.0.tar.gz -C radare2-mcp-1.9.0.tmp ;;
esac
chown -R root:root "$M/src"
cat > "$M/build-logs/build-inner.sh" <<'INNER'
set -euo pipefail
export PATH=/tool/bin:/usr/bin PKG_CONFIG_PATH=/tool/lib/pkgconfig LD_LIBRARY_PATH=/tool/lib
step=$1
if [ "$step" = r2 ] || [ "$step" = all ]; then
  cd /src/radare2-6.2.6
  # Plain ./configure compiles with -g and no -O. The official Debian packages
  # (sys/debian.sh) build with CFLAGS="... -O2"; use that release setting.
  export CFLAGS="-Wno-cpp -Wno-unused-result -O2"
  ./configure --prefix=/tool --with-rpath
  make -j1
  make install
  /tool/bin/r2 -v
fi
if [ "$step" = r2ghidra ] || [ "$step" = all ]; then
  cd /src/r2ghidra-6.2.6
  export CFLAGS=-O2   # as r2ghidra's dist/debian/build.sh
  ./configure --prefix=/tool
  make -C src -j1
  make -C src install PLUGDIR=$(r2 -H R2_LIBR_PLUGINS) BINDIR=/tool/bin
  P=$(r2 -H R2_LIBR_PLUGINS)
  rm -rf "$P/r2ghidra_sleigh"; mkdir -p "$P/r2ghidra_sleigh"
  cp -f /src/r2ghidra_sleigh-6.2.6/* "$P/r2ghidra_sleigh/"
fi
if [ "$step" = r2dec ] || [ "$step" = all ]; then
  cd /src/r2dec-6.2.0
  rm -rf b
  mkdir -p /tmp/bin
  printf '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "/meson")\nfrom mesonbuild.mesonmain import main\nsys.exit(main())\n' > /tmp/bin/meson
  chmod +x /tmp/bin/meson
  export PATH=/tmp/bin:$PATH
  meson setup -Dr2_plugdir=$(r2 -H R2_LIBR_PLUGINS) b --backend=ninja --buildtype=release
  ninja -C b -j1
  ninja -C b install
fi
if [ "$step" = r2mcp ] || [ "$step" = all ]; then
  cd /src/radare2-mcp-1.9.0
  export CFLAGS=-O2
  ./configure --prefix=/tool
  make -j1
  make install PREFIX=/tool BINDIR=/tool/bin || make install
fi
ls -la /tool/bin | head -50
ls -la "$(r2 -H R2_LIBR_PLUGINS)"
INNER

exec taskset -c "$CPU" bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --ro-bind /etc/alternatives /etc/alternatives \
  --proc /proc --dev /dev --tmpfs /tmp \
  --bind "$M/src" /src --bind "$M/prefix" /tool --ro-bind "$M/tools/meson" /meson \
  --ro-bind "$M/build-logs/build-inner.sh" /build-inner.sh \
  --unshare-all --die-with-parent --new-session --clearenv \
  --setenv PATH /usr/bin --setenv HOME /tmp --setenv LC_ALL C --chdir /src \
  /bin/bash /build-inner.sh "$STEP"

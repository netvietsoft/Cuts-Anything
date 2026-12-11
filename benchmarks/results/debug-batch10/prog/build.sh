#!/bin/bash
# Build the debugger test program for AArch64 and x86-64, static and PIE,
# into the directory given (default: this script's directory).
# Needs clang and lld; no libc.
set -e
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here}"
mkdir -p "$out"
F="-O1 -g0 -nostdlib -ffreestanding -fno-stack-protector -fuse-ld=lld -Wl,--build-id=none"
clang --target=aarch64-linux-gnu $F -static -o "$out/a64-static" "$here/target.c"
clang --target=aarch64-linux-gnu $F -fPIE -static-pie -o "$out/a64-pie" "$here/target.c"
clang --target=x86_64-linux-gnu $F -static -o "$out/x64-static" "$here/target.c"
clang --target=x86_64-linux-gnu $F -fPIE -static-pie -o "$out/x64-pie" "$here/target.c"
# The dynamic x86-64 program and its shared library (glibc, found beside the
# program through its run path).
clang -O1 -g0 -fPIC -shared -fuse-ld=lld -Wl,--build-id=none -o "$out/libzd.so" "$here/zdlib.c"
clang -O1 -g0 -fuse-ld=lld -Wl,--build-id=none -o "$out/x64-dyn" "$here/dynmain.c" \
  -L"$out" -lzd -Wl,-rpath,"$out"
# Round 3: threads (pthread, a watched global, a global the debugger
# writes), dlopen of libzd.so after the entry, and a Go program with
# goroutines when Go is installed.
clang -O1 -g0 -fuse-ld=lld -Wl,--build-id=none -pthread -o "$out/x64-threads" "$here/threads.c"
clang -O1 -g0 -fuse-ld=lld -Wl,--build-id=none -o "$out/x64-dlopen" "$here/dlmain.c" \
  -DZD_PATH="\"$out/libzd.so\"" -ldl
# Static addresses of the globals the tests watch and write.
nm "$out/x64-threads" | awk '$3 == "watched" || $3 == "bias" { print $3, "0x" $1 }' \
  > "$out/x64-threads.syms"
if command -v go > /dev/null; then
  (cd "$here/gothreads" && GO111MODULE=off CGO_ENABLED=0 GOFLAGS= go build -o "$out/go-threads" main.go)
fi
for f in a64-static a64-pie x64-static x64-pie libzd.so x64-dyn x64-threads x64-dlopen go-threads; do
  [ -e "$out/$f" ] && file "$out/$f"
done
cat "$out/x64-threads.syms"

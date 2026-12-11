#!/bin/bash
# Copy the test-program sources out of the worktree (LF) and build them in
# WSL scratch; run each once to check its exit code.
here=${ZWORD_ROOT:-$PWD}/benchmarks/results/debug-batch10/prog
src=~/zword-bench/b10-debug-src
prog=~/zword-bench/b10-debug-prog
rm -rf "$src" "$prog"; mkdir -p "$src/gothreads"
for f in build.sh target.c zdlib.c dynmain.c threads.c dlmain.c bridge.py listen_bridge.py; do
  tr -d '\r' < "$here/$f" > "$src/$f"
done
tr -d '\r' < "$here/gothreads/main.go" > "$src/gothreads/main.go"
bash "$src/build.sh" "$prog" 2>&1 | tail -12
for p in x64-threads x64-dlopen go-threads x64-dyn; do
  "$prog/$p"; echo "$p exit $?"
done

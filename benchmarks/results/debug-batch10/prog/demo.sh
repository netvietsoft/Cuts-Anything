#!/bin/bash
# CLI demonstrations against qemu-aarch64's gdbstub: the test program (PIE)
# and the corpus binary elf-a64-gofmt (static Go). Time and peak RSS by
# /usr/bin/time. CPU 31.
dir="$HOME/zword-bench/b10-debug-$1"
prog="$HOME/zword-bench/b10-debug-prog"
qemu=/root/zword-bench/tools/qemu-aarch64
cd "$dir"
source ~/.cargo/env
export ZWORD_BUILD_COMMIT="$1"
taskset -c 30,31 cargo build --release --locked --offline -j 2 --bin zword 2>&1 | tail -1
z="$dir/target/release/zword"
store="$HOME/zword-bench/b10-debug-store"
rm -rf "$store"
run() { # name program args...
  local name="$1" p="$2"; shift 2
  local sock="/tmp/zb10-debug-$name.sock"; rm -f "$sock"
  $qemu -g "$sock" "$p" > /dev/null 2>&1 &
  local q=$!
  for i in $(seq 100); do [ -S "$sock" ] && break; sleep 0.05; done
  /usr/bin/time -f "TIME $name %e s, peak RSS %M KiB" taskset -c 31 "$z" debug "$p" --store "$store" --budget-ms 60000 --socket "$sock" "$@" > "/tmp/zb10-debug-$name.json"
  kill $q 2>/dev/null; wait $q 2>/dev/null
  wc -c "/tmp/zb10-debug-$name.json"
}
run prog "$prog/a64-pie" --do break:add3 --do continue --do break:checksum --do continue --do regs:x0,x1 --do mem:0x0:1 --do step --do clear:add3 --do clear:checksum --do continue
gofmt=/root/zword-bench/corpus/elf-a64-gofmt
# Cold store: the function index is built in this call.
run gofmt-cold "$gofmt" --do break:main.main --do continue --do clear:main.main --do break:os.Exit --do continue --do regs:x0 --do kill
run gofmt-warm "$gofmt" --do break:main.main --do continue --do step --do step --do kill
run gofmt-full "$gofmt" --detail full --do break:runtime.mallocgc --do continue --do state --do kill

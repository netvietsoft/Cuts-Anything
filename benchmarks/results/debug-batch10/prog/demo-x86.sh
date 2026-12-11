#!/bin/bash
# CLI demonstrations on x86-64 against gdbserver (pipe form, run by zword)
# and lldb-server (Unix socket), CPUs 30-31 for the build, 31 for runs.
c="$1"
d="$HOME/zword-bench/b10-debug-$c"
prog="$HOME/zword-bench/b10-debug-prog"
cd "$d"
source ~/.cargo/env
export ZWORD_BUILD_COMMIT="$c"
taskset -c 30,31 cargo build --release --locked --offline -j 2 --bin zword 2>&1 | tail -1
z="$d/target/release/zword"
store="$HOME/zword-bench/b10-debug-store-x86"
rm -rf "$store"
summary() {
  python3 - "$1" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
print("  overall", d["status"])
for a in d["actions"]:
    o = a.get("observed", {}); m = a.get("mapping", {}); s = o.get("stop", {})
    regs = o.get("registers", {})
    show = {k: regs[k] for k in ("rdi", "rsi", "rdx") if k in regs}
    mem = o.get("memory", {}).get("text")
    print("  %-16s %-8s %-11s %-16s %-10s %-9s %s %s %s" % (
        a.get("action"), a["status"], s.get("reason", ""), o.get("pc", ""),
        (m.get("function") or {}).get("name", ""), (m.get("line") or {}).get("status", ""),
        repr((m.get("line") or {}).get("text", ""))[:60], show or "", mem or ""),
        ("exit=%s" % s["exit_code"]) if "exit_code" in s else "",
        a.get("message", "")[:100] if a["status"] not in ("complete",) else "")
EOF
}
acts="--do break:add3 --do continue --do regs:rdi,rsi,rdx --do break:checksum --do continue --do step --do clear:add3 --do clear:checksum --do continue"
echo "== gdbserver pipe, x64-pie"
/usr/bin/time -f "TIME %e s, peak RSS %M KiB" taskset -c 31 "$z" debug "$prog/x64-pie" --store "$store" $acts -- gdbserver - "$prog/x64-pie" > /tmp/zb10-x86-1.json 2>/tmp/zb10-x86-1.err
tail -1 /tmp/zb10-x86-1.err; wc -c < /tmp/zb10-x86-1.json; summary /tmp/zb10-x86-1.json
echo "== lldb-server socket, x64-static"
sock=/tmp/zb10-x86.sock; rm -f $sock
lldb-server gdbserver unix-accept://$sock -- "$prog/x64-static" > /dev/null 2>&1 &
for i in $(seq 100); do [ -S $sock ] && break; sleep 0.05; done
/usr/bin/time -f "TIME %e s, peak RSS %M KiB" taskset -c 31 "$z" debug "$prog/x64-static" --store "$store" --socket $sock $acts > /tmp/zb10-x86-2.json 2>/tmp/zb10-x86-2.err
wait
tail -1 /tmp/zb10-x86-2.err; wc -c < /tmp/zb10-x86-2.json; summary /tmp/zb10-x86-2.json
echo "== gdbserver pipe, libzd.so in x64-dyn (--module)"
/usr/bin/time -f "TIME %e s, peak RSS %M KiB" taskset -c 31 "$z" debug "$prog/libzd.so" --store "$store" --module libzd.so --detail full $acts -- gdbserver - "$prog/x64-dyn" > /tmp/zb10-x86-3.json 2>/tmp/zb10-x86-3.err
tail -1 /tmp/zb10-x86-3.err; wc -c < /tmp/zb10-x86-3.json; summary /tmp/zb10-x86-3.json
python3 -c "
import json; d=json.load(open('/tmp/zb10-x86-3.json')); a=d['actions'][0]
print('  advanced:', json.dumps(a.get('advanced_to_program_entry')))
print('  load:', json.dumps({k: a['mapping'].get(k) for k in ('slide','slide_source')}), json.dumps(a['mapping'].get('observed',{}).get('libraries'))[:400])"

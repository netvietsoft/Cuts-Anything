#!/bin/bash
# Round 3 CLI demonstrations: threads, a watchpoint, the caller's writes,
# a breakpoint pending on a dlopen'd library, a Go program. gdbserver pipe
# form and lldb-server socket form. CPU 31 for the runs.
d="$HOME/zword-bench/b10-debug-r3"
prog="$HOME/zword-bench/b10-debug-prog"
cd "$d"
source ~/.cargo/env
export ZWORD_BUILD_COMMIT=r3
taskset -c 30,31 cargo build --release --locked --offline -j 2 --bin zword 2>&1 | tail -1
z="$d/target/release/zword"
store="$HOME/zword-bench/b10-debug-store-r3"
rm -rf "$store"
bias=$(awk '$1=="bias"{print $2}' "$prog/x64-threads.syms")
watched=$(awk '$1=="watched"{print $2}' "$prog/x64-threads.syms")
show() {
  python3 - "$1" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
print("  overall", d["status"])
for a in d["actions"]:
    o = a.get("observed", {}); m = a.get("mapping", {}); s = o.get("stop", {})
    regs = o.get("registers", {})
    keep = {k: regs[k] for k in ("rdi", "rsi", "rdx", "rax") if k in regs}
    extra = []
    for key in ("threads", "library_events", "passed_signals"):
        if key in o:
            value = o[key]
            extra.append(f"{key}={len(value) if isinstance(value, list) else (value.get('count') if isinstance(value, dict) else value)}")
    if "watch" in s: extra.append(f"watch={s['watch']}")
    if "caller_change" in a: extra.append(f"caller_change={a['caller_change']} observed={a.get('observed')}")
    if "caller_changes" in a: extra.append(f"caller_changes={a['caller_changes']}")
    if "breakpoint" in a: extra.append(f"breakpoint={a['breakpoint']}")
    if "exit_code" in s: extra.append(f"exit={s['exit_code']}")
    if isinstance(o.get("threads"), list): extra.append(f"total={o.get('total')}")
    print("  %-16s %-8s %-11s %-6s %-14s %-12s %s %s" % (
        a.get("action"), a["status"], s.get("reason", ""), str(s.get("thread", ""))[-6:],
        o.get("pc", ""), (m.get("function") or {}).get("name", ""), keep or "", " ".join(extra))[:400])
    if a["status"] not in ("complete",) and a.get("message"):
        print("     message:", a["message"][:200])
EOF
}
for server in gdbserver lldb-server; do
  for case in threads dlopen go; do
    case $case in
      threads) p=x64-threads; bin=$p; extra=""
        acts="--do break:worker_step --do continue --do threads --do step --do clear:worker_step --do wmem:s$bias:0500000000000000 --do watch:s$watched:8 --do continue --do unwatch:s$watched --do continue";;
      dlopen) p=x64-dlopen; bin=libzd.so; extra="--module libzd.so"
        acts="--do break:add3 --do continue --do regs:rdi,rsi,rdx --do wreg:rdi=10 --do clear:add3 --do continue";;
      go) p=go-threads; bin=$p; extra=""
        acts="--do break:main.work --do continue --do threads --do clear:main.work --do continue";;
    esac
    out=/tmp/zb10-r3-$server-$case.json
    echo "== $server $case"
    if [ $server = gdbserver ]; then
      /usr/bin/time -f "TIME %e s, peak RSS %M KiB" taskset -c 31 "$z" debug "$prog/$bin" --store "$store" --budget-ms 60000 $extra $acts -- gdbserver - "$prog/$p" > $out 2>/tmp/zb10-r3.err
    else
      sock=/tmp/zb10-r3.sock; rm -f $sock
      lldb-server gdbserver unix-accept://$sock -- "$prog/$p" > /dev/null 2>&1 &
      for i in $(seq 100); do [ -S $sock ] && break; sleep 0.05; done
      /usr/bin/time -f "TIME %e s, peak RSS %M KiB" taskset -c 31 "$z" debug "$prog/$bin" --store "$store" --budget-ms 60000 --socket $sock $extra $acts > $out 2>/tmp/zb10-r3.err
      wait
    fi
    tail -1 /tmp/zb10-r3.err; echo "  $(wc -c < $out) bytes"; show $out
  done
done

"""Re-times the live repeat-read rows of every tool that has a live client, back to back in
one driver run, on one CPU, per binary (batch 7 fairness fix).

peer-compare-1 and mainstream-compare-1 timed cuts's and Borer's live reads through
sandbox.StdioMcp, which started a threading.Timer inside every request's timed window
(0.08-0.11 ms per call, more under load), while angr's client had none. The clients now
time only the round trip (request written -> matching reply read) and start no thread
inside it (test_live_timing.py). This script measures every live client again so the rows
compare like with like: each tool in its own child process (a hung client is killed at
LIVE_TIMEOUT_S), one after another, all pinned to PEER_CPU, on the state the run persisted.

  python3 retime_live.py run --harness peer|mainstream --binaries a,b --out OUT
      [--state TOOL=ENV=VALUE ...]

Writes OUT/raw/<binary>/live-retime.json: {tool: {"live": <figure>, "entry": ..., "cpu",
"started", "seconds"}}. The summaries use it for the live rows when present.
Tools whose `live` is not a client round trip (hexray, r2sleigh, radare2, rizin: the
difference of a 1-command and a 1+N-command process) are measured the same way they always
were and say so (`method`)."""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parent
# The entry each tool's adapter exposes for its live figure, tried in order; tools without
# one are measured through warm_read, whose `live` field is the figure.
ENTRIES = ("_live", "mcp_live_read", "_live_read", "live_read", "live")
NOT_ROUND_TRIP = {"hexray", "r2sleigh", "radare2", "rizin"}
# The row's figure is warm_read's `live` although the adapter also has a separate MCP entry
# (rizin's `mcp_live_read` is its `mcp_live` field, not the published live row).
LIVE_IN_WARM_READ = {("mainstream", "rizin")}
TIMEOUT = float(os.environ.get("LIVE_TIMEOUT_S", "900"))


def adapter_path(harness, tool):
    if harness == "mainstream" and tool not in ("cuts", "borer"):
        return REPLAY / "mainstream-compare" / "adapters" / f"{tool}.py"
    return HERE / "adapters" / f"{tool}.py"


def load(path):
    spec = importlib.util.spec_from_file_location(re.sub(r"\W", "_", path.stem), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def child(harness, tool, binary, addr):
    mod = load(adapter_path(harness, tool))
    started = time.time()
    for name in ENTRIES:
        fn = getattr(mod, name, None)
        if (harness, tool) in LIVE_IN_WARM_READ:
            fn = None
        if callable(fn):
            try:
                live = fn(binary, addr)
            except TypeError:
                live = fn(binary, addr, 3)  # rea-rust's _live(binary, addr, repeats)
            entry = name
            break
    else:
        res = mod.warm_read(binary, addr)
        live, entry = (res or {}).get("live"), "warm_read"
    method = ("difference of whole-process runs (not a client round trip)" if tool in NOT_ROUND_TRIP
              else "client round trip: request written -> matching reply read")
    print("@@LIVE@@ " + json.dumps({"live": live, "entry": entry, "method": method, "cpu": os.environ.get("PEER_CPU"),
                                   "started": started, "seconds": round(time.time() - started, 2)}, default=str))


def has_live(harness, tool):
    path = adapter_path(harness, tool)
    if not path.is_file():
        return False
    text = path.read_text(errors="replace")
    # A `live` figure the adapter sets anywhere (`live=...`, `"live": ...`, `out["live"] = ...`).
    return any(re.search(rf"^def {e}\(", text, re.M) for e in ENTRIES) or \
        bool(re.search(r"""\blive["']?\]?\s*[=:](?!=)(?!\s*None)""", text))


def run(args):
    out = Path(args.out)
    targets = json.loads((out / "targets.json").read_text())
    tools = args.tools.split(",")
    for binary in args.binaries.split(","):
        addr = targets[binary]["target"]["address"]
        rows = {}
        for tool in tools:
            if not has_live(args.harness, tool):
                continue
            env = dict(os.environ)
            for s in args.state or []:
                t, kv = s.split("=", 1)
                if t == tool or t == "*":
                    k, v = kv.split("=", 1)
                    env[k] = v.replace("{binary}", binary)
            t0 = time.time()
            try:
                r = subprocess.run([sys.executable, str(Path(__file__).resolve()), "child", args.harness, tool, binary, addr],
                                   capture_output=True, text=True, timeout=TIMEOUT, env=env, start_new_session=True)
                line = next((l for l in r.stdout.splitlines() if l.startswith("@@LIVE@@ ")), None)
                rows[tool] = json.loads(line[9:]) if line else {"error": (r.stderr or r.stdout)[-300:]}
            except subprocess.TimeoutExpired:
                rows[tool] = {"error": f"killed at {TIMEOUT:.0f} s"}
            rows[tool]["driver_seconds"] = round(time.time() - t0, 1)
            live = rows[tool].get("live")
            print(f"{binary:28} {tool:18} {json.dumps(live, default=str)[:160]}", flush=True)
        path = out / "raw" / binary / "live-retime.json"
        if args.merge and path.is_file():  # a supplementary pass for tools an earlier pass left out
            for r in rows.values():
                r["pass"] = args.merge
            rows = {**json.loads(path.read_text())["tools"], **rows}
        path.write_text(json.dumps({"binary": binary, "address": addr, "cpu": os.environ.get("PEER_CPU"),
                                    "load_average_1m": os.getloadavg()[0], "tools": rows,
                                    "why": __doc__.split("\n\n")[1]}, indent=1, default=str) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command")
    ap.add_argument("rest", nargs="*")
    ap.add_argument("--harness", default="peer")
    ap.add_argument("--merge", help="add these tools to an existing live-retime.json; the value labels the pass")
    ap.add_argument("--binaries")
    ap.add_argument("--tools")
    ap.add_argument("--out")
    ap.add_argument("--state", action="append", help="TOOL=ENV=VALUE ({binary} is replaced)")
    a = ap.parse_args()
    if a.command == "child":
        child(*a.rest)
    else:
        run(a)


if __name__ == "__main__":
    main()

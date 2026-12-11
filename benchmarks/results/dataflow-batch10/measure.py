#!/usr/bin/env python3
"""Time, peak RSS and reply size of the data-flow commands, cold and warm.

Usage: measure.py <zword> <out dir>. Each command is one process pinned to
CPU 7 under /usr/bin/time. "cold" is a fresh store (import, function index
and reference index are built inside the call); "warm" repeats the command
in a new process on the same store.
"""
import json
import os
import shutil
import subprocess
import sys

Z, OUT = sys.argv[1], sys.argv[2]
CORPUS = "/root/zword-bench/corpus/"
shutil.rmtree(OUT, ignore_errors=True)
os.makedirs(OUT)
rows = []


def run(label, store, args):
    timing = os.path.join(OUT, "time.txt")
    command = ["/usr/bin/time", "-f", "%e %M", "-o", timing, "taskset", "-c", "7", Z] + args[:1] + [
        "--store", store, "--budget-ms", "600000"] + args[1:]
    done = subprocess.run(command, capture_output=True, text=True)
    seconds, kib = open(timing).read().split()[-2:]
    try:
        answer = json.loads(done.stdout)
    except ValueError:
        answer = {"status": "error", "stderr": done.stderr[-300:]}
    row = {
        "label": label,
        "command": " ".join(["zword"] + args),
        "seconds": float(seconds),
        "peak_rss_mib": round(int(kib) / 1024, 1),
        "reply_bytes": len(done.stdout),
        "status": answer.get("status"),
    }
    rows.append(row)
    print(json.dumps(row), flush=True)
    return answer


CASES = [
    ("elf-x64-python3.12", "PyErr_SetString", 2),
    ("pe-x64-shell32.dll", "CoCreateInstance", 1),
    ("pe-x64-ntdll.dll", "RtlAllocateHeap", 3),
]

for binary, function, arg in CASES:
    path = CORPUS + binary
    reference = os.path.join(OUT, f"ref-{binary}")
    store = os.path.join(OUT, f"store-{binary}")
    # Reference: the existing callers tool, cold, on its own fresh store.
    run(f"{binary} callers cold (reference)", reference, ["callers", path, function])
    first = run(f"{binary} caller-args cold", store, ["caller-args", path, function, "--arg", str(arg)])
    binary_id = first.get("binary_id") or (first.get("input") or {}).get("binary_id")
    run(f"{binary} caller-args warm", store, ["caller-args", binary_id, function, "--arg", str(arg)])
    run(f"{binary} caller-args warm limit 32", store,
        ["caller-args", binary_id, function, "--arg", str(arg), "--limit", "32", "--offset", "8"])
    sites = first.get("call_sites") or []
    if not sites:
        continue
    site = sites[-1]["call_site"]
    caller = sites[-1]["caller"]["address"]
    fresh = os.path.join(OUT, f"fresh-{binary}")
    run(f"{binary} value-origin cold", fresh, ["value-origin", path, site, "--what", f"arg:{arg}"])
    run(f"{binary} value-origin warm", fresh, ["value-origin", binary_id, site, "--what", f"arg:{arg}"])
    run(f"{binary} value-origin full warm", fresh,
        ["value-origin", binary_id, site, "--what", f"arg:{arg}", "--detail", "full"])
    run(f"{binary} value-uses param:1 warm", fresh, ["value-uses", binary_id, caller, "--what", "param:1"])
    run(f"{binary} value-origin return warm", fresh, ["value-origin", binary_id, caller, "--what", "return"])

with open(os.path.join(OUT, "measure.json"), "w") as handle:
    json.dump(rows, handle, indent=1)

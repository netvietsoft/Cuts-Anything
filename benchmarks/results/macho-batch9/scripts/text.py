#!/usr/bin/env python3
"""Print the stored sweep pseudocode of a function. usage: text.py <label> <zword-bin> <binary-name> <addr> [grep-pattern]"""
import json, os, subprocess, sys, re
label, zword, name, addr = sys.argv[1:5]
pat = sys.argv[5] if len(sys.argv) > 5 else None
R = os.path.expanduser(f"~/zword-bench/b9-macho/runs/{label}/{name}")
s = json.load(open(R + "/summary.json")); rows = json.load(open(R + "/rows.json"))
row = rows[addr]
lines, offset = [], 0
while offset is not None:
    out = subprocess.run([zword, "read-decompilation", s["binary_id"], addr, row["dec"], "--store", s["store"], "--offset", str(offset), "--limit", "128"], capture_output=True, text=True)
    if out.returncode != 0:
        print("ERR", out.stderr[:500]); break
    page = json.loads(out.stdout)
    lines += [l["text"] for l in page["lines"]]; offset = page.get("next_offset")
print(f"==== {label} {addr} status={row['status']} lines={len(lines)}")
for l in lines:
    if pat is None or re.search(pat, l):
        print(l[:int(os.environ.get("W", "220"))])

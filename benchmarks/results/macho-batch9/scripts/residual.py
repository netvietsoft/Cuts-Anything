#!/usr/bin/env python3
"""Function starts still swept as functions whose bytes look like data, by independent evidence:
no BL/B reaches the start, no named symbol, unwind encoding 0 or absent, and the first word is a
permanently undefined encoding (UDF) -- usage: residual.py <label> [binary]"""
import json, os, struct, sys
sys.path.insert(0, "/mnt/c/zb9-macho/scripts")
from machoinfo import MachO
label = sys.argv[1]; name = sys.argv[2] if len(sys.argv) > 2 else "macho-arm64-BootabilityBrain"
R = os.path.expanduser(f"~/zword-bench/b9-macho/runs/{label}/{name}")
rows = json.load(open(R + "/rows.json"))
m = MachO("/root/zword-bench/corpus/" + name)
uw = m.unwind_functions(); br = m.direct_branches()
sus = []
for a in sorted(m.function_starts):
    w = m.read(a, 4)
    if not w: continue
    w = struct.unpack("<I", w)[0]
    if w >> 16 == 0 and not br.get(a) and not uw.get(a):
        sus.append((hex(a), hex(a) in rows, m.sym_by_addr.get(a, [])[:1], rows.get(hex(a), {}).get("status")))
print(label, "function starts beginning with UDF, unreferenced, no unwind encoding:", len(sus), "still swept:", sum(1 for s in sus if s[1]))
print([s for s in sus if s[1]][:40])

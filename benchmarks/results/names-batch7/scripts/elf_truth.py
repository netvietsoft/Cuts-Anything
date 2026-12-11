"""ELF precision check: libid names in each stripped copy against the
unstripped original's symbol table. usage: elf_truth.py <listing> <ids.txt> <dir>"""
import collections
import re
import subprocess
import sys

listing, ids_file, base = sys.argv[1:4]
ids = {}
for line in open(ids_file):
    path, _, field = line.strip().partition(" ")
    m = re.search(r"[0-9a-f]{64}", field)
    if m:
        ids[path.split("/")[-1]] = m.group(0)
found = collections.defaultdict(list)
for line in open(listing):
    parts = line.split()
    if line.startswith("libid ") and parts[2] != "total":
        found[parts[1]].append((int(parts[2], 16), parts[3], parts[4]))
total = agree = wrong = 0
for name, bid in sorted(ids.items()):
    if not name.endswith(".stripped"):
        continue
    original = f"{base}/{name[:-len('.stripped')]}"
    syms = collections.defaultdict(set)
    for l in subprocess.run(["nm", original], capture_output=True, text=True).stdout.splitlines():
        p = l.split()
        if len(p) == 3:
            syms[int(p[0], 16)].add(p[2])
    rows = found.get(bid, [])
    expected = {"deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux", "frame_dummy"}
    present = {s for names in syms.values() for s in names if s in expected}
    got = set()
    for address, zname, rule in rows:
        total += 1
        ok = zname in syms.get(address, set())
        agree += ok
        wrong += not ok
        got.add(zname) if ok else None
        print(f"{name:28} 0x{address:x} {zname:24} {rule:16} {'agrees' if ok else 'WRONG ' + str(sorted(syms.get(address, set())))}")
    print(f"{name:28} named {len(rows)}; crtstuff routines in the symbol table {len(present)}, recovered {len(got & present)}")
print(f"summary: {agree} agree, {wrong} wrong of {total}")

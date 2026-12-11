"""libid names against Ghidra's names at the same addresses (Function ID
and thunk names in a Ghidra comparison's inventories).

usage: python3 ghidra_truth.py <listing> <ghidra-compare dir> <binary>=<id> ..."""
import gzip
import json
import sys

listing, gdir = sys.argv[1:3]
found = {}
for line in open(listing):
    parts = line.split()
    if line.startswith("libid ") and parts[2] != "total":
        found.setdefault(parts[1], []).append((int(parts[2], 16), parts[3], parts[4]))
for pair in sys.argv[3:]:
    binary, bid = pair.split("=")
    inv = json.load(gzip.open(f"{gdir}/raw/ghidra-texts/{binary}.inventory.json.gz"))
    names = {int(f["address"], 16): (f["qualified"], f["source"]) for f in inv["functions"]}
    for address, zname, rule in found.get(bid, []):
        g, source = names.get(address, ("(no function)", ""))
        base = g.split("::")[-1].replace("FID_conflict:", "")
        same = base == zname or (zname == "operator_delete" and "delete" in g) or base.lstrip("_") == zname.lstrip("_")
        verdict = "same" if same else ("ghidra has no name" if g.startswith(("FUN_", "thunk_FUN_")) else "DIFFERENT")
        print(f"{binary:22} 0x{address:x} {zname:38} {rule:28} ghidra {g} ({source}): {verdict}")

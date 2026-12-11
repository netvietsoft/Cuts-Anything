#!/usr/bin/env python3
"""Independent check of every function start zword e2ba425 withholds as inline data.
For each entry: independent Mach-O evidence (machoinfo.py) and an independent decode of the
witness instructions (own ADR/ADRP/ADD/LDR-literal decoder; llvm-objdump text for the record).
usage: inline52.py <zword-bin> <label> [binary-name]"""
import json, os, struct, subprocess, sys, collections
sys.path.insert(0, "/mnt/c/zb9-macho/scripts")
from machoinfo import MachO
zword, label = sys.argv[1:3]
name = sys.argv[3] if len(sys.argv) > 3 else "macho-arm64-BootabilityBrain"
R = os.path.expanduser(f"~/zword-bench/b9-macho/runs/{label}/{name}")
s = json.load(open(R + "/summary.json"))
B = "/root/zword-bench/corpus/" + name
m = MachO(B)
entries, offset = [], 0
while offset is not None:
    out = subprocess.run([zword, "sweep-inline-data", s["binary_id"], s["sweep_id"], "--store", s["store"], "--offset", str(offset), "--limit", "64"], capture_output=True, text=True)
    page = json.loads(out.stdout)
    entries += page["entries"]; offset = page.get("next_offset")
def num(x): return int(x, 16) if isinstance(x, str) else x
def sx(v, bits): return v - (1 << bits) if v & (1 << (bits - 1)) else v
def data_refs(pc, words):
    """Addresses that the instruction sequence starting at pc materialises or loads PC-relative."""
    refs = []; adrp = {}
    for i, w in enumerate(words):
        a = pc + 4 * i
        if w & 0x9f000000 == 0x10000000:      # ADR
            imm = sx(((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3), 21); refs.append(("adr", a + imm))
        elif w & 0x9f000000 == 0x90000000:    # ADRP
            imm = sx(((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3), 21); adrp[w & 31] = (a & ~0xfff) + (imm << 12)
        elif w & 0xff800000 == 0x91000000 and ((w >> 5) & 31) in adrp:   # ADD imm (64-bit, no shift)
            refs.append(("adrp+add", adrp[(w >> 5) & 31] + ((w >> 10) & 0xfff)))
        elif w & 0x3b000000 == 0x18000000:    # LDR literal (GPR or SIMD)
            refs.append(("ldr-literal", a + sx((w >> 5) & 0x7ffff, 19) * 4))
        elif w & 0x3b400000 == 0x39400000 and ((w >> 5) & 31) in adrp:   # LDR [xn, #imm] unsigned offset
            size = w >> 30
            if w & 0x04000000:  # SIMD&FP: size from bits 31:30 and opc bit 23
                size = 4 if (w >> 23) & 1 else size
            refs.append(("adrp+ldr", adrp[(w >> 5) & 31] + (((w >> 10) & 0xfff) << size)))
    return refs
ok = 0; rows = []; kinds = collections.Counter()
for e in entries:
    a = num(e["address"]); wa = num(e["witness_address"]); da = num(e["data_address"]); db = e["data_bytes"]
    ev = m.evidence(a)
    wbytes = m.read(wa, 40)
    words = [struct.unpack_from("<I", wbytes, i)[0] for i in range(0, len(wbytes), 4)]
    refs = data_refs(wa, words)
    hit = [k for k, t in refs if da <= t < da + db or t == da]
    covered = da <= a < da + db
    first = struct.unpack_from("<I", m.read(a, 4))[0]
    independent = bool(hit) and covered and ev["bl_count"] == 0 and ev["b_count"] == 0 and not [x for x in ev["symbols"] if False]
    ok += independent
    kinds[e["kind"]] += 1
    rows.append({"address": hex(a), "kind": e["kind"], "data": [hex(da), db], "witness": hex(wa), "witness_decodes_to": hit[:1], "entry_inside_read_range": covered,
                 "symbols": ev["symbols"], "bl": ev["bl_count"], "b": ev["b_count"], "unwind_encoding": ev["unwind_entry"], "first_words": ev["first_words"], "independent_ok": independent})
print("entries", len(entries), "kinds", dict(kinds), "independently confirmed", ok)
for r in rows:
    if not r["independent_ok"]:
        print("NOT CONFIRMED", json.dumps(r))
json.dump(rows, open(f"/mnt/c/zb9-macho/inline-data-{label}-{name}.json", "w"), indent=1)
# record one llvm-objdump excerpt per kind
seen = set()
for e, r in zip(entries, rows):
    if r["kind"] in seen: continue
    seen.add(r["kind"])
    wa = num(e["witness_address"]); a = num(e["address"])
    for start, stop in ((wa, wa + 36), (a, a + 16)):
        out = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", f"--start-address={start}", f"--stop-address={stop}", B], capture_output=True, text=True).stdout
        print("\n".join(l for l in out.splitlines() if l.strip().startswith(hex(start)[2:4]) or ":" in l and l.strip()[:1].isdigit() or "\t" in l)[:1500])
    print("--", json.dumps(r))

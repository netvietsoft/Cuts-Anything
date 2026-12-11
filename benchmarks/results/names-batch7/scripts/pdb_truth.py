"""Ground truth for libid names from a PE's PDB.

usage: pdb_truth.py <pe> <pdb> <libid listing file> <binary id>
Prints, for every routine zword's libid named in that binary, the PDB's
names at the same address (demangled) and whether zword's name agrees."""
import re
import struct
import subprocess
import sys

pe_path, pdb_path, listing, binary_id = sys.argv[1:5]

data = open(pe_path, "rb").read()
pe = struct.unpack_from("<I", data, 0x3c)[0]
nsec = struct.unpack_from("<H", data, pe + 6)[0]
opt = pe + 24
optsize = struct.unpack_from("<H", data, pe + 20)[0]
base = struct.unpack_from("<Q", data, opt + 24)[0]
sections = []
for i in range(nsec):
    s = opt + optsize + 40 * i
    va = struct.unpack_from("<I", data, s + 12)[0]
    sections.append(va)

names = {}


def add(addr, name):
    names.setdefault(addr, set()).add(name)


out = subprocess.run(["llvm-pdbutil", "dump", "--publics", "--symbols", pdb_path],
                     capture_output=True, text=True).stdout
pending = None
for line in out.splitlines():
    m = re.search(r"S_(?:PUB32|GPROC32|LPROC32|GPROC32_ID|LPROC32_ID|THUNK32)\b.*`(.*)`", line)
    if m:
        pending = m.group(1)
        continue
    if pending is not None:
        m = re.search(r"addr = (\d{4}):(\d+)", line)
        if m:
            sec, off = int(m.group(1)), int(m.group(2))
            if 1 <= sec <= len(sections):
                add(base + sections[sec - 1] + off, pending)
            pending = None


def demangle(name):
    if not name.startswith("?"):
        return name
    r = [l.strip() for l in subprocess.run(["llvm-undname", name], capture_output=True,
                                            text=True).stdout.splitlines() if l.strip()]
    return r[-1] if r else name


def agrees(zname, truth):
    for t in truth:
        d = demangle(t)
        if zname == "operator_delete" and (
                d == "operator delete"
                or re.match(r"void __cdecl operator delete\(void \*(, unsigned __int64)?\)", d)):
            return True
        if d.lstrip("_") == zname.lstrip("_") or t == zname:
            return True
    return False


rows = [l.split() for l in open(listing) if l.startswith("libid " + binary_id)]
ok = bad = unknown = 0
for row in rows:
    if row[2] == "total":
        continue
    addr, zname, rule = int(row[2], 16), row[3], row[4]
    truth = names.get(addr, set())
    if not truth:
        unknown += 1
        verdict = "NO PDB NAME"
    elif agrees(zname, truth):
        ok += 1
        verdict = "agrees"
    else:
        bad += 1
        verdict = "WRONG"
    shown = sorted(truth)[:4] + sorted(demangle(t) for t in truth)[:3]
    print(f"0x{addr:x} {zname:32} {rule:22} {verdict:12} {shown}")
print(f"summary: {ok} agree, {bad} wrong, {unknown} without a PDB name")

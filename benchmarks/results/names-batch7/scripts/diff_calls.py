"""Per binary: the sampled functions in which the other tool names a call
target and zword names none, with both tools' call sites.

usage: python3 diff_calls.py <gate results dir> [binary substring]
       python3 diff_calls.py <gate results dir> <binary substring or ""> <ghidra-compare dir>

The first form compares with Borer's texts in the gate run, the second with
Ghidra's texts of a Ghidra comparison. Ghidra's p-code helpers count as
operations; its user operations (LOCK, UNLOCK, swi) are listed but are
operations for the scorer too (the sidecar lists them)."""
import collections
import gzip
import json
import sys

from diff_calls_lib import callees, m

R = sys.argv[1]
only = sys.argv[2] if len(sys.argv) > 2 else None
NAMES = ["pe-x64-notepad.exe", "pe-x64-ntdll.dll", "pe-x64-shell32.dll", "elf-x64-tar", "elf-x64-python3.12",
         "elf-a64-gofmt", "macho-arm64-BootabilityBrain", "macho-arm64-gofmt"]


def known_of(name):
    try:
        return frozenset(json.load(gzip.open(f"{R}/raw/m4-quality/{name}.symbols.json.gz"))["names"])
    except FileNotFoundError:
        return frozenset()


def ghidra_calls(c, known):
    body = m.ghidra_statements(c.splitlines() if isinstance(c, str) else c)
    out = []
    for line in body:
        for callee, how, _, inner in m._calls(m.ghidra_uncast(line), set(), known):
            if callee is not None and how is None and m.GHIDRA_HELPER.fullmatch(callee):
                continue
            if callee is not None and how is None and m.GHIDRA_PLACEHOLDER.fullmatch(callee):
                kind = "unnamed"
            else:
                kind = "unnamed" if callee is None else how or m.classify_callee(callee, known)
            if kind != "operation":
                out.append((kind, callee, line.strip()[:160]))
    return out[1:]  # the first is the definition


for name in NAMES:
    if only and only not in name:
        continue
    texts = json.load(gzip.open(f"{R}/raw/m4-quality/{name}.texts.json.gz"))
    known = known_of(name)
    other = None
    if len(sys.argv) > 3:
        other = json.load(gzip.open(f"{sys.argv[3]}/raw/ghidra-texts/{name}.json.gz"))
    lost, pat = [], collections.Counter()
    for addr, t in texts.items():
        z = callees(t.get("zword") or [], known, True)
        if other is None:
            o = callees(t.get("borer") or [], known, False)
        else:
            g = other.get(addr)
            if not g or not g.get("c"):
                continue
            o = ghidra_calls(g["c"], known)
        if z and any(k == "named" for k, _, _ in o) and not any(k == "named" for k, _, _ in z):
            lost.append((addr, z, o))
            pat.update(c for k, c, _ in o if k == "named")
    print(f"== {name}: the other tool names a call and zword none in {len(lost)} functions")
    for p, n in pat.most_common(20):
        print(f"   {n:3} {p}")
    for addr, z, o in lost:
        print(f" -- {addr}")
        for k, c, l in z:
            print(f"    zword {k:7} {l}")
        for k, c, l in o:
            if k == "named":
                print(f"    other {k:7} {l}")

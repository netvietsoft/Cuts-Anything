"""usage: relocs.py <unstripped ELF> [top N]
Load-time relocations (.rela.dyn R_X86_64_RELATIVE and others) grouped by the data object they patch
(nm -S -C) and by crate (first path segment of the demangled name), so a table that is all pointers shows up."""
import bisect, collections, re, subprocess, sys
exe = sys.argv[1]; top = int(sys.argv[2]) if len(sys.argv) > 2 else 30
syms = []
for l in subprocess.check_output(["nm", "-S", "-C", "--defined-only", exe], text=True, errors="replace").splitlines():
    p = l.split(None, 3)
    if len(p) == 4 and p[2] in "dDrRbB":
        syms.append((int(p[0], 16), int(p[1], 16), p[3]))
syms.sort()
starts = [s[0] for s in syms]
sec = {}
for l in subprocess.check_output(["readelf", "-S", "-W", exe], text=True).splitlines():
    m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", l)
    if m:
        sec[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16))
def section(a):
    for n, (s, z) in sec.items():
        if s <= a < s + z: return n
    return "?"
by_sym, by_crate, by_sec = collections.Counter(), collections.Counter(), collections.Counter()
n = 0
for l in subprocess.check_output(["readelf", "-r", "-W", exe], text=True).splitlines():
    m = re.match(r"^([0-9a-f]{8,})\s+[0-9a-f]+\s+(R_\S+)", l)
    if not m: continue
    a = int(m.group(1), 16); n += 1
    by_sec[section(a)] += 1
    i = bisect.bisect_right(starts, a) - 1
    name = "(no symbol)"
    if i >= 0 and syms[i][0] <= a < syms[i][0] + max(syms[i][1], 1):
        name = syms[i][2]
    by_sym[name] += 1
    c = re.sub(r"^(<|_<)?", "", name)
    c = re.split(r"::|<| ", c)[0] if name != "(no symbol)" else name
    by_crate[c] += 1
print(f"{n} relocations ({n*24} bytes of .rela.dyn); by patched section: {dict(by_sec)}")
print("by crate:"); [print(f"  {v:7} {k}") for k, v in by_crate.most_common(top)]
print("by object:"); [print(f"  {v:7} {k[:160]}") for k, v in by_sym.most_common(top)]

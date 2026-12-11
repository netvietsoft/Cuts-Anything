#!/usr/bin/env python3
"""Independent evidence for the functions that turned partial between two labels.
Mach-O C++/ObjC: LSDA call-site rows with landing pads (lsda.py). Go: pclntab _func.deferreturn.
usage: partial_evidence.py <labelA> <labelB> <binary-name>"""
import json, os, struct, subprocess, sys, collections
sys.path.insert(0, "/mnt/c/zb9-macho/scripts")
A, B, name = sys.argv[1:4]
R = os.path.expanduser("~/zword-bench/b9-macho/runs")
cmp_ = json.load(open(f"{R}/cmp-{A}-{B}-{name}.json"))
turned = list(cmp_["turned_partial"])
path = "/root/zword-bench/corpus/" + name
rows_b = json.load(open(f"{R}/{B}/{name}/rows.json"))
all_partial_b = [a for a, v in rows_b.items() if v["status"] == "partial"]
if "gofmt" not in name:
    from machoinfo import MachO
    from lsda import Lsda
    m = MachO(path); L = Lsda(m); br = m.direct_branches()
    def classify(addrs):
        c = collections.Counter(); ex = collections.defaultdict(list)
        for a in addrs:
            fn = int(a, 16)
            if fn not in L.lsda:
                k = "no LSDA"
            else:
                rows = L.rows(fn)
                cl = {r[2] for r in rows if r[2] and r[3] == 0}; ac = {r[2] for r in rows if r[2] and r[3] != 0}
                k = ("cleanup pads" if cl else "") + ("+" if cl and ac else "") + ("pads with catch/filter actions" if ac else "") or "LSDA without landing pads"
            c[k] += 1
            if len(ex[k]) < 4: ex[k].append(a)
        return dict(c), dict(ex)
    print(name, "turned partial:", len(turned), classify(turned))
    # every function with LSDA landing pads in the binary, and its status at both labels
    rows_a = json.load(open(f"{R}/{A}/{name}/rows.json"))
    with_pads = [hex(fn) for fn in L.starts if any(r[2] for r in L.rows(fn))]
    sa = collections.Counter(rows_a.get(a, {}).get("status", "absent") for a in with_pads)
    sb = collections.Counter(rows_b.get(a, {}).get("status", "absent") for a in with_pads)
    print("   functions with LSDA landing pads in the binary:", len(with_pads), f"status at {A}:", dict(sa), f"at {B}:", dict(sb))
    # landing-pad instructions: how many pads, and how many are not a target of any direct branch (reached only by the unwinder)
    pads = sorted({r[2] for fn in L.starts for r in L.rows(fn) if r[2]})
    print("   distinct landing pads:", len(pads), "never targeted by a direct B/BL:", sum(1 for p in pads if not br.get(p)))
else:
    # Go: read .gopclntab / __gopclntab (go 1.18+ layout, magic 0xfffffff0/1)
    data = open(path, "rb").read()
    if data[:4] == b"\x7fELF":
        shoff = struct.unpack_from("<Q", data, 0x28)[0]; shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3a)
        secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        stro = secs[shstrndx][4]
        def sname(s): e = data.index(b"\0", stro + s[0]); return data[stro + s[0]:e].decode()
        sec = {sname(s): s for s in secs}
        pcl_off, pcl_size = sec[".gopclntab"][4], sec[".gopclntab"][5]
        text_start = None
    else:
        from machoinfo import MachO
        m = MachO(path)
        s = next(x for x in m.sections if x[1] == "__gopclntab"); pcl_off, pcl_size = s[4], s[3]
    p = data[pcl_off:pcl_off + pcl_size]
    magic, pad, minlc, ptrsize = struct.unpack_from("<IHBB", p, 0)
    nfunc, nfiles, textstart, funcnameoff, cuoff, filetaboff, pctaboff, pclnoff = struct.unpack_from("<8Q", p, 8)
    ft = p[pclnoff:]
    defer = {}
    header_textstart = textstart
    if hex(textstart) not in rows_b:
        # the header's textStart is filled in by the linker only in some build modes; the
        # first pclntab function has entry offset 0, and is the lowest function of the image
        textstart = m.section("__TEXT", "__text")[2]
    print("   pclntab header textStart", hex(header_textstart), "used", hex(textstart))
    for i in range(nfunc):
        entryoff, funcoff = struct.unpack_from("<II", ft, i * 8)
        eo, nameoff, args, deferreturn = struct.unpack_from("<IiiI", ft, funcoff)
        defer[textstart + entryoff] = deferreturn
    c = collections.Counter("deferreturn != 0" if defer.get(int(a, 16)) else ("deferreturn == 0" if int(a, 16) in defer else "not in pclntab") for a in turned)
    print(name, hex(magic), "nfunc", nfunc, "turned partial:", len(turned), dict(c))
    rows_a = json.load(open(f"{R}/{A}/{name}/rows.json"))
    with_defer = [hex(a) for a, d in defer.items() if d]
    sa = collections.Counter(rows_a.get(a, {}).get("status", "absent") for a in with_defer)
    sb = collections.Counter(rows_b.get(a, {}).get("status", "absent") for a in with_defer)
    print("   functions with a deferreturn entry in pclntab:", len(with_defer), f"status at {A}:", dict(sa), f"at {B}:", dict(sb))

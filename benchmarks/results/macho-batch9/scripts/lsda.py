#!/usr/bin/env python3
"""Independent reader of Mach-O compact-unwind LSDA records and Itanium call-site tables
(standard library only). usage:
  lsda.py <macho> function <addr>...        call-site rows of the function containing addr
  lsda.py <macho> classify <addresses.json> for each function entry: has LSDA? cleanup pads (action 0)? pads with actions?
"""
import json, struct, sys, bisect
sys.path.insert(0, "/mnt/c/zb9-macho/scripts")
from machoinfo import MachO, uleb

def sleb(buf, off):
    val = shift = 0
    while True:
        b = buf[off]; off += 1
        val |= (b & 0x7f) << shift; shift += 7
        if not b & 0x80:
            if b & 0x40: val -= 1 << shift
            return val, off

class Lsda:
    def __init__(self, m):
        self.m = m
        s = m.section("__TEXT", "__unwind_info")
        _, _, addr, size, off, _ = s
        d = m.data; b = m.base + off
        ver, ceo, cec, po, pc, io, ic = struct.unpack_from("<IIIIIII", d, b)
        self.lsda = {}  # function start -> lsda address
        first = [struct.unpack_from("<III", d, b + io + 12 * i) for i in range(ic)]
        for i in range(ic - 1):
            lo, hi = first[i][2], first[i + 1][2]
            for p in range(lo, hi, 8):
                fo, lo_ = struct.unpack_from("<II", d, b + p)
                self.lsda[m.text_vmaddr + fo] = m.text_vmaddr + lo_
        self.personalities = [struct.unpack_from("<I", d, b + po + 4 * i)[0] for i in range(pc)]
        self.starts = sorted(self.lsda)

    def rows(self, fn):
        """(protected_start, protected_end, landing_pad or None, action) rows of fn's LSDA."""
        m = self.m; la = self.lsda[fn]
        sec = m.section("__TEXT", "__gcc_except_tab")
        base = m.base + sec[4] + (la - sec[2]); d = m.data; p = base
        lpstart_enc = d[p]; p += 1
        assert lpstart_enc == 0xff, hex(lpstart_enc)
        ttype_enc = d[p]; p += 1
        if ttype_enc != 0xff:
            _, p = uleb(d, p)
        cs_enc = d[p]; p += 1
        assert cs_enc == 0x01, hex(cs_enc)  # uleb128
        cs_len, p = uleb(d, p)
        end = p + cs_len; rows = []
        action_base = end
        while p < end:
            start, p = uleb(d, p); length, p = uleb(d, p); lpad, p = uleb(d, p); action, p = uleb(d, p)
            kinds = []
            if action:
                q = action_base + action - 1
                for _ in range(16):
                    filt, q2 = sleb(d, q); nxt, _ = sleb(d, q2)
                    kinds.append("cleanup" if filt == 0 else ("catch" if filt > 0 else "filter"))
                    if nxt == 0: break
                    q = q2 + nxt
            rows.append((fn + start, fn + start + length, fn + lpad if lpad else None, action, kinds))
        return rows

if __name__ == "__main__":
    m = MachO(sys.argv[1]); L = Lsda(m)
    if sys.argv[2] == "function":
        for a in sys.argv[3:]:
            a = int(a, 16)
            fn = m.prev_fs(a)
            print(hex(a), "in function", hex(fn), m.sym_by_addr.get(fn, [])[:1], "lsda", hex(L.lsda.get(fn, 0)))
            if fn in L.lsda:
                rows = L.rows(fn)
                pads = sorted({r[2] for r in rows if r[2]})
                for r in rows:
                    print("   protected %#x..%#x pad %s action %d %s" % (r[0], r[1], hex(r[2]) if r[2] else None, r[3], r[4]))
                i = bisect.bisect_right(pads, a) - 1
                if i >= 0:
                    pad = pads[i]
                    acts = sorted({(r[3], tuple(r[4])) for r in rows if r[2] == pad})
                    print("   nearest landing pad at or before the address:", hex(pad), "actions", acts)
    elif sys.argv[2] == "classify":
        addrs = json.load(open(sys.argv[3]))
        out = {}
        for a in addrs:
            fn = int(a, 16)
            if fn not in L.lsda:
                out[a] = {"lsda": False}; continue
            try:
                rows = L.rows(fn)
            except AssertionError as e:
                out[a] = {"lsda": True, "error": str(e)}; continue
            br = m.direct_branches()
            pads = sorted({r[2] for r in rows if r[2]})
            out[a] = {"lsda": True, "rows": len(rows), "cleanup_pads": sorted({hex(r[2]) for r in rows if r[2] and r[3] == 0}),
                      "action_pads": sorted({hex(r[2]) for r in rows if r[2] and r[3] != 0}),
                      "action_kinds": sorted({k for r in rows for k in r[4]}),
                      "pads_targeted_by_direct_branch": [hex(p) for p in pads if br.get(p)]}
        json.dump(out, open(sys.argv[4], "w"), indent=1)
        n = len(out)
        print("functions", n, "with LSDA", sum(1 for v in out.values() if v["lsda"]),
              "with cleanup pads", sum(1 for v in out.values() if v.get("cleanup_pads")),
              "with action pads", sum(1 for v in out.values() if v.get("action_pads")),
              "with a pad that some direct branch also targets", sum(1 for v in out.values() if v.get("pads_targeted_by_direct_branch")),
              "errors", sum(1 for v in out.values() if v.get("error")))

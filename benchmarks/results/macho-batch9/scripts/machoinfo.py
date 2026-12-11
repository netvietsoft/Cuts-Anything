#!/usr/bin/env python3
"""Independent Mach-O evidence reader (standard library only, not zword).

Reads: segments/sections, LC_FUNCTION_STARTS, the symbol table, __unwind_info function
entries, LC_DATA_IN_CODE, and every direct BL/B target in __TEXT,__text.
usage: machoinfo.py <macho> evidence <addr>...      per-address evidence
       machoinfo.py <macho> summary
"""
import struct, sys, bisect, collections, json

def uleb(buf, off):
    val = shift = 0
    while True:
        b = buf[off]; off += 1
        val |= (b & 0x7f) << shift; shift += 7
        if not b & 0x80:
            return val, off

class MachO:
    def __init__(self, path, slice_offset=0):
        self.data = open(path, "rb").read()
        d = self.data
        base = slice_offset
        magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IiiIIIII", d, base)
        assert magic == 0xfeedfacf, hex(magic)
        self.base = base
        self.segments = []; self.sections = []
        self.function_starts = []; self.symbols = []; self.data_in_code = []
        off = base + 32
        self.text_vmaddr = None
        cmds = []
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", d, off)
            cmds.append((cmd, off, size)); off += size
        for cmd, off, size in cmds:
            if cmd == 0x19:
                segname = d[off+8:off+24].rstrip(b"\0").decode()
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from("<QQQQiiII", d, off+24)
                self.segments.append((segname, vmaddr, vmsize, fileoff, filesize))
                if segname == "__TEXT":
                    self.text_vmaddr = vmaddr
                so = off + 72
                for i in range(nsects):
                    sectname = d[so:so+16].rstrip(b"\0").decode(); seg = d[so+16:so+32].rstrip(b"\0").decode()
                    addr, ssize, soff, align, reloff, nreloc, sflg, r1, r2, r3 = struct.unpack_from("<QQIIIIIIII", d, so+32)
                    self.sections.append((seg, sectname, addr, ssize, soff, sflg))
                    so += 80
        for cmd, off, size in cmds:
            if cmd == 0x26:  # LC_FUNCTION_STARTS
                dataoff, datasize = struct.unpack_from("<II", d, off+8)
                p = base + dataoff; end = p + datasize; addr = self.text_vmaddr
                while p < end:
                    delta, p = uleb(d, p)
                    if delta == 0:
                        break
                    addr += delta
                    self.function_starts.append(addr)
            elif cmd == 0x29:  # LC_DATA_IN_CODE
                dataoff, datasize = struct.unpack_from("<II", d, off+8)
                for i in range(datasize // 8):
                    o, length, kind = struct.unpack_from("<IHH", d, base + dataoff + i*8)
                    self.data_in_code.append((o, length, kind))
            elif cmd == 0x2:  # LC_SYMTAB
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", d, off+8)
                for i in range(nsyms):
                    strx, ntype, nsect, ndesc, value = struct.unpack_from("<IBBHQ", d, base + symoff + i*16)
                    if ntype & 0xe0:  # stab
                        continue
                    if (ntype & 0x0e) != 0x0e:  # N_SECT
                        continue
                    e = d.index(b"\0", base + stroff + strx)
                    name = d[base + stroff + strx:e].decode("utf-8", "replace")
                    self.symbols.append((value, name, ntype, nsect))
        self.fs_set = set(self.function_starts)
        self.sym_by_addr = collections.defaultdict(list)
        for v, n, t, s in self.symbols:
            self.sym_by_addr[v].append(n)
        self.sym_addrs = sorted(self.sym_by_addr)
        self._unwind = None; self._calls = None

    def section(self, seg, name):
        for s in self.sections:
            if s[0] == seg and s[1] == name:
                return s
        return None

    def read(self, addr, size):
        for seg, sect, a, sz, off, flg in self.sections:
            if a <= addr < a + sz:
                o = self.base + off + (addr - a)
                return self.data[o:o+size]
        return None

    def section_of(self, addr):
        for seg, sect, a, sz, off, flg in self.sections:
            if a <= addr < a + sz:
                return f"{seg},{sect}"
        return None

    def unwind_functions(self):
        """Function start addresses listed by __unwind_info second-level pages -> encoding."""
        if self._unwind is not None:
            return self._unwind
        res = {}
        s = self.section("__TEXT", "__unwind_info")
        if not s:
            self._unwind = res; return res
        _, _, addr, size, off, _ = s
        d = self.data; b = self.base + off
        ver, ceo, cec, po, pc, io, ic = struct.unpack_from("<IIIIIII", d, b)
        common = [struct.unpack_from("<I", d, b + ceo + 4*i)[0] for i in range(cec)]
        for i in range(ic):
            foff, slpo, lsdao = struct.unpack_from("<III", d, b + io + 12*i)
            if slpo == 0:
                continue
            p = b + slpo
            kind = struct.unpack_from("<I", d, p)[0]
            if kind == 2:  # regular
                _, eo, ecnt = struct.unpack_from("<IHH", d, p)
                for j in range(ecnt):
                    fo, enc = struct.unpack_from("<II", d, p + eo + 8*j)
                    res[self.text_vmaddr + fo] = enc
            elif kind == 3:  # compressed
                _, eo, ecnt, enco, encc = struct.unpack_from("<IHHHH", d, p)
                for j in range(ecnt):
                    e = struct.unpack_from("<I", d, p + eo + 4*j)[0]
                    fo = e & 0xffffff; ei = e >> 24
                    if ei < cec:
                        enc = common[ei]
                    else:
                        enc = struct.unpack_from("<I", d, p + enco + 4*(ei - cec))[0]
                    res[self.text_vmaddr + foff + fo] = enc
        self._unwind = res
        return res

    def direct_branches(self):
        """All BL / B immediates in __TEXT,__text: target -> list of (source, 'bl'|'b')."""
        if self._calls is not None:
            return self._calls
        res = collections.defaultdict(list)
        s = self.section("__TEXT", "__text")
        _, _, addr, size, off, _ = s
        d = self.data; b = self.base + off
        for i in range(0, size - 3, 4):
            w = struct.unpack_from("<I", d, b + i)[0]
            op = w >> 26
            if op in (0x25, 0x05):  # BL, B
                imm = w & 0x3ffffff
                if imm & 0x2000000:
                    imm -= 0x4000000
                res[addr + i + imm*4].append((addr + i, "bl" if op == 0x25 else "b"))
        self._calls = res
        return res

    def prev_symbol(self, addr):
        i = bisect.bisect_right(self.sym_addrs, addr) - 1
        if i < 0:
            return None
        a = self.sym_addrs[i]
        return a, self.sym_by_addr[a]

    def prev_fs(self, addr):
        i = bisect.bisect_right(self.function_starts, addr) - 1
        return self.function_starts[i] if i >= 0 else None

    def next_fs(self, addr):
        i = bisect.bisect_right(self.function_starts, addr)
        return self.function_starts[i] if i < len(self.function_starts) else None

    def evidence(self, addr):
        uw = self.unwind_functions(); br = self.direct_branches()
        refs = br.get(addr, [])
        words = self.read(addr, 16) or b""
        return {
            "address": hex(addr),
            "section": self.section_of(addr),
            "in_function_starts": addr in self.fs_set,
            "prev_function_start": hex(self.prev_fs(addr - 1) or 0),
            "next_function_start": hex(self.next_fs(addr) or 0),
            "symbols": self.sym_by_addr.get(addr, []),
            "containing_symbol": (lambda p: [hex(p[0]), p[1][:2]] if p else None)(self.prev_symbol(addr)),
            "unwind_entry": (hex(uw[addr]) if addr in uw else None),
            "bl_sources": [hex(s) for s, k in refs if k == "bl"][:6],
            "bl_count": sum(1 for s, k in refs if k == "bl"),
            "b_sources": [hex(s) for s, k in refs if k == "b"][:6],
            "b_count": sum(1 for s, k in refs if k == "b"),
            "first_words": [f"{struct.unpack_from('<I', words, i)[0]:08x}" for i in range(0, len(words) - 3, 4)],
        }

if __name__ == "__main__":
    m = MachO(sys.argv[1])
    if sys.argv[2] == "summary":
        print(json.dumps({"function_starts": len(m.function_starts), "symbols": len(m.symbols),
                          "unwind_functions": len(m.unwind_functions()), "data_in_code": len(m.data_in_code),
                          "bl_targets": sum(1 for t, v in m.direct_branches().items() if any(k == 'bl' for _, k in v))}))
    else:
        for a in sys.argv[3:]:
            print(json.dumps(m.evidence(int(a, 16))))

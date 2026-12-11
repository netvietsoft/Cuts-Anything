#!/usr/bin/env python3
"""Independent RTTI checker: counts C++ classes and vtables from RTTI.

Standard library only. Written from the MSVC RTTI layout, the Itanium C++
ABI (section 2.9.5 RTTI layout, 2.5 vtable layout), ELF64, PE32+ and
Mach-O 64-bit file formats. It does not share code with zword.

Supported:
  * PE32+ x86-64 with MSVC RTTI (Complete Object Locators, signature 1).
  * PE32+ x86-64 built by MinGW (Itanium RTTI; typeinfo vptrs fixed up by
    version-2 runtime pseudo-relocations against imported vtables, or by
    plain absolute values when the cxxabiv1 vtables are defined locally and
    named in the COFF symbol table).
  * ELF64 little endian x86-64 / AArch64 (RELA, RELR dynamic relocations,
    .symtab / .dynsym).
  * Mach-O 64-bit thin (arm64, x86-64): LC_DYLD_CHAINED_FIXUPS (pointer
    formats 1, 2, 6, 9, 12; imports formats 1, 2, 3) and LC_DYLD_INFO(_ONLY)
    rebase / bind / weak-bind / lazy-bind opcodes; LC_SYMTAB.

Every read is bounds checked; malformed structures are reported in the
"warnings" list and skipped.
"""

import argparse
import bisect
import json
import struct
import sys
import zlib

U64 = struct.Struct("<Q")
I64 = struct.Struct("<q")
U32 = struct.Struct("<I")

TI_VT = {
    "_ZTVN10__cxxabiv117__class_type_infoE": "class",
    "_ZTVN10__cxxabiv120__si_class_type_infoE": "si",
    "_ZTVN10__cxxabiv121__vmi_class_type_infoE": "vmi",
}
CXXABI_VT_PREFIX = "_ZTVN10__cxxabiv1"
PURE_NAMES = ("__cxa_pure_virtual", "__cxa_deleted_virtual")
CLASS_KINDS = ("class", "si", "vmi")


def other_kind(name):
    """Kind label for a cxxabiv1 vtable symbol name (without Mach-O '_')."""
    if name in TI_VT:
        return TI_VT[name]
    if name.startswith(CXXABI_VT_PREFIX) and name.endswith("E"):
        # _ZTVN10__cxxabiv1<len><ident>E
        rest = name[len(CXXABI_VT_PREFIX):-1]
        i = 0
        while i < len(rest) and rest[i].isdigit():
            i += 1
        return "other:" + rest[i:]
    return None


def s64(v):
    return v - (1 << 64) if v & (1 << 63) else v


def s8(v):
    return v - 256 if v & 0x80 else v


def s16(v):
    return v - 65536 if v & 0x8000 else v


def s32(v):
    return v - (1 << 32) if v & (1 << 31) else v


class Region:
    __slots__ = ("name", "va", "vsize", "foff", "fsize", "exec", "scan")

    def __init__(self, name, va, vsize, foff, fsize, exec_, scan):
        self.name, self.va, self.vsize = name, va, vsize
        self.foff, self.fsize, self.exec, self.scan = foff, fsize, exec_, scan


class Image:
    """Address space of a loaded image plus pointer fixup knowledge."""

    def __init__(self, data):
        self.data = data
        self.regions = []
        self.rebase = {}  # location VA -> target VA (relocated value)
        self.binds = {}  # location VA -> (name, addend, is_func or None)
        self.bind_ord = {}  # Mach-O: location VA -> library ordinal
        self.marked = set()  # locations known to hold fixed-up pointers
        self.pointers_marked = False  # image carries rebase info for pointers
        self.warnings = []
        self._starts = []
        self._exec = []

    def finish(self):
        self.regions = [r for r in self.regions if r.vsize > 0]
        self.regions.sort(key=lambda r: r.va)
        self._starts = [r.va for r in self.regions]
        ex = sorted((r.va, r.va + r.vsize) for r in self.regions if r.exec)
        self._exec = ex
        self._exec_starts = [a for a, _ in ex]

    def warn(self, msg):
        if len(self.warnings) < 200:
            self.warnings.append(msg)

    def region_of(self, va):
        i = bisect.bisect_right(self._starts, va) - 1
        # regions can overlap in odd files; check a few back
        for j in range(i, max(i - 4, -1), -1):
            r = self.regions[j]
            if r.va <= va < r.va + r.vsize:
                return r
        return None

    def read(self, va, n):
        r = self.region_of(va)
        if r is None or va + n > r.va + r.vsize:
            return None
        d = va - r.va
        if d + n <= r.fsize:
            o = r.foff + d
            if o + n > len(self.data):
                return None
            return self.data[o:o + n]
        out = bytearray(n)
        if d < r.fsize:
            o = r.foff + d
            k = r.fsize - d
            chunk = self.data[o:o + k]
            out[:len(chunk)] = chunk
        return bytes(out)

    def u64(self, va):
        b = self.read(va, 8)
        return None if b is None else U64.unpack(b)[0]

    def u32(self, va):
        b = self.read(va, 4)
        return None if b is None else U32.unpack(b)[0]

    def ptr(self, va):
        """Relocated pointer value at va, None if bound to an import."""
        if va in self.rebase:
            return self.rebase[va]
        if va in self.binds:
            return None
        return self.u64(va)

    def cstr(self, va, limit=4096):
        r = self.region_of(va)
        if r is None:
            return None
        d = va - r.va
        if d >= r.fsize:
            return None
        o = r.foff + d
        end = min(r.foff + r.fsize, o + limit, len(self.data))
        k = self.data.find(b"\0", o, end)
        if k < 0:
            return None
        return self.data[o:k].decode("latin-1")

    def is_exec(self, va):
        if va is None:
            return False
        i = bisect.bisect_right(self._exec_starts, va) - 1
        return i >= 0 and self._exec[i][0] <= va < self._exec[i][1]

    def scan_words(self):
        """Yield (va, raw u64) for every 8-aligned word of scannable regions."""
        for r in self.regions:
            if not r.scan or r.fsize == 0:
                continue
            start = (r.va + 7) & ~7
            d = start - r.va
            n = (min(r.fsize, r.vsize) - d) // 8
            if n <= 0:
                continue
            o = r.foff + d
            if o + n * 8 > len(self.data):
                n = max(0, (len(self.data) - o) // 8)
            buf = self.data[o:o + n * 8]
            va = start
            for (v,) in U64.iter_unpack(buf):
                yield va, v
                va += 8


def uleb(buf, p, end):
    res = shift = 0
    while p < end:
        b = buf[p]
        p += 1
        res |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return res, p
        if shift > 70:
            break
    raise ValueError("bad uleb")


def sleb(buf, p, end):
    res = shift = 0
    while p < end:
        b = buf[p]
        p += 1
        res |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            if b & 0x40:
                res -= 1 << shift
            return res, p
        if shift > 70:
            break
    raise ValueError("bad sleb")


def unpack_at(fmt, data, off):
    s = struct.calcsize(fmt)
    if off < 0 or off + s > len(data):
        raise ValueError("read past end at 0x%x" % off)
    return struct.unpack_from(fmt, data, off)


# --------------------------------------------------------------------------
# ELF
# --------------------------------------------------------------------------

def load_elf(data):
    info = {"format": "ELF64"}
    if data[4] != 2 or data[5] != 1:
        raise NotImplementedError("only ELF64 little endian is supported")
    (e_type, e_machine) = unpack_at("<HH", data, 16)
    (e_shoff,) = unpack_at("<Q", data, 40)
    (e_shentsize, e_shnum, e_shstrndx) = unpack_at("<HHH", data, 58)
    mach = {62: "x86-64", 183: "aarch64"}.get(e_machine)
    if mach is None:
        raise NotImplementedError("ELF machine %d unsupported" % e_machine)
    info["arch"] = mach
    info["elf_type"] = {2: "EXEC", 3: "DYN"}.get(e_type, str(e_type))
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        raise NotImplementedError("ELF without section headers unsupported")
    img = Image(data)
    secs = []
    for i in range(e_shnum):
        try:
            secs.append(unpack_at("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize))
        except ValueError:
            img.warn("section header %d out of file" % i)
            break

    def sname(s):
        if e_shstrndx >= len(secs):
            return ""
        st = secs[e_shstrndx]
        o = st[4] + s[0]
        if o >= len(data):
            return ""
        k = data.find(b"\0", o, min(len(data), o + 256))
        return data[o:k].decode("latin-1") if k >= 0 else ""

    names = [sname(s) for s in secs]
    for s, nm in zip(secs, names):
        _n, typ, flags, addr, off, size = s[:6]
        if not flags & 2:  # SHF_ALLOC
            continue
        nobits = typ == 8
        exec_ = bool(flags & 4)
        scan = (typ == 1 and not exec_ and not nm.startswith(".eh_frame")
                and not nm.startswith(".gcc_except_table")
                and not nm.startswith(".got") and nm not in (".interp",))
        fsize = 0 if nobits else size
        if not nobits and off + size > len(data):
            img.warn("section %s extends past file end" % nm)
            fsize = max(0, len(data) - off)
        img.regions.append(Region(nm, addr, size, off, fsize, exec_, scan))
    img.finish()

    # symbol tables
    symtabs = {}

    def read_syms(idx):
        if idx in symtabs:
            return symtabs[idx]
        res = []
        if idx >= len(secs):
            symtabs[idx] = res
            return res
        s = secs[idx]
        link = s[6]
        stroff = secs[link][4] if link < len(secs) else 0
        strsz = secs[link][5] if link < len(secs) else 0
        n = s[5] // 24
        for i in range(n):
            try:
                (st_name, st_info, _o, st_shndx, st_value, st_size) = unpack_at(
                    "<IBBHQQ", data, s[4] + i * 24)
            except ValueError:
                img.warn("symbol table %s truncated" % names[idx])
                break
            nm = ""
            if st_name < strsz:
                o = stroff + st_name
                k = data.find(b"\0", o, min(len(data), stroff + strsz))
                if k >= 0:
                    nm = data[o:k].decode("latin-1")
            res.append((nm, st_info & 0xF, st_shndx, st_value, st_size))
        symtabs[idx] = res
        return res

    have_symtab = False
    defined = {}  # name -> value (from any symtab)
    ti_syms = {}  # addr -> name
    for idx, s in enumerate(secs):
        if s[1] not in (2, 11):
            continue
        syms = read_syms(idx)
        if s[1] == 2:
            have_symtab = True
        for nm, typ, shndx, val, _sz in syms:
            if shndx != 0 and nm:
                defined.setdefault(nm, val)
    sym_source = ".symtab" if have_symtab else ".dynsym"
    for idx, s in enumerate(secs):
        if s[1] == (2 if have_symtab else 11):
            for nm, typ, shndx, val, _sz in read_syms(idx):
                if nm.startswith("_ZTI") and typ == 1 and shndx != 0:
                    ti_syms[val] = nm

    # relocations
    if mach == "x86-64":
        ABS64, RELATIVE, IGNORE = 1, 8, (6, 7)
    else:
        ABS64, RELATIVE, IGNORE = 257, 1027, (1025, 1026)
    nrel = 0
    for idx, s in enumerate(secs):
        typ, flags = s[1], s[2]
        if not flags & 2:
            continue
        if typ == 4:  # SHT_RELA
            syms = read_syms(s[6]) if s[6] else []
            n = s[5] // 24
            for i in range(n):
                try:
                    r_off, r_info, r_add = unpack_at("<QQq", data, s[4] + i * 24)
                except ValueError:
                    img.warn("relocation section %s truncated" % names[idx])
                    break
                rt, si = r_info & 0xFFFFFFFF, r_info >> 32
                if rt == RELATIVE:
                    img.rebase[r_off] = r_add & 0xFFFFFFFFFFFFFFFF
                    img.marked.add(r_off)
                    nrel += 1
                elif rt == ABS64:
                    if si >= len(syms):
                        img.warn("relocation symbol %d out of range" % si)
                        continue
                    nm, styp, shndx, val, _ = syms[si]
                    img.binds[r_off] = (nm, r_add, styp == 2)
                    img.marked.add(r_off)
                    if shndx != 0:
                        img.rebase[r_off] = (val + r_add) & 0xFFFFFFFFFFFFFFFF
                    nrel += 1
        elif typ == 19:  # SHT_RELR
            where = 0
            n = s[5] // 8
            for i in range(n):
                try:
                    (e,) = unpack_at("<Q", data, s[4] + i * 8)
                except ValueError:
                    break
                if e & 1 == 0:
                    where = e
                    locs = [where]
                    where += 8
                else:
                    locs = [where + (b - 1) * 8 for b in range(1, 64) if (e >> b) & 1]
                    where += 63 * 8
                for loc in locs:
                    v = img.u64(loc)
                    if v is not None:
                        img.rebase[loc] = v
                        img.marked.add(loc)
                        nrel += 1
        elif typ == 9:
            img.warn("SHT_REL section %s ignored" % names[idx])
    img.pointers_marked = nrel > 0 or e_type == 3
    info["symbols"] = sym_source
    seeds = {}
    for loc, (nm, add, _f) in img.binds.items():
        if nm in TI_VT and add == 16:
            seeds[loc] = TI_VT[nm]
    value_vt = {}
    for nm, val in defined.items():
        k = other_kind(nm)
        if k and val:
            value_vt[(val + 16) & 0xFFFFFFFFFFFFFFFF] = k
    return img, info, seeds, value_vt, ti_syms, "dynamic relocations"


# --------------------------------------------------------------------------
# Mach-O
# --------------------------------------------------------------------------

def load_macho(data):
    (magic, cputype, _sub, ftype, ncmds, sizeofcmds, _fl, _r) = unpack_at(
        "<IiiIIIII", data, 0)
    arch = {0x0100000C: "arm64", 0x01000007: "x86-64"}.get(cputype)
    if arch is None:
        raise NotImplementedError("Mach-O cputype 0x%x unsupported" % cputype)
    info = {"format": "Mach-O 64", "arch": arch, "filetype": ftype}
    img = Image(data)
    segs = []
    p = 32
    chained = None
    dyld_info = None
    symtab = None
    for _ in range(ncmds):
        try:
            cmd, cmdsize = unpack_at("<II", data, p)
        except ValueError:
            img.warn("load commands truncated")
            break
        if cmdsize < 8:
            img.warn("bad load command size")
            break
        try:
            if cmd == 0x19:
                segname = data[p + 8:p + 24].split(b"\0")[0].decode("latin-1")
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _f = \
                    unpack_at("<QQQQiiII", data, p + 24)
                segs.append((segname, vmaddr, vmsize, fileoff, filesize, initprot))
                for k in range(nsects):
                    q = p + 72 + k * 80
                    sect = data[q:q + 16].split(b"\0")[0].decode("latin-1")
                    addr, size, offset, _al, _ro, _nr, flags = unpack_at(
                        "<QQIIIII", data, q + 32)
                    stype = flags & 0xFF
                    zf = stype in (1, 0xC, 0x10, 0x12)
                    exec_ = bool(flags & 0x80000400)
                    scan = (not exec_ and not zf and stype not in (2, 3, 4, 0x13)
                            and sect not in ("__eh_frame", "__unwind_info",
                                             "__gcc_except_tab", "__cstring"))
                    fsize = 0 if zf else size
                    if fsize and offset + size > len(data):
                        img.warn("section %s,%s past file end" % (segname, sect))
                        fsize = max(0, len(data) - offset)
                    img.regions.append(Region(segname + "," + sect, addr, size,
                                              offset, fsize, exec_, scan))
                if nsects == 0 and initprot & 4 and filesize:
                    img.regions.append(Region(segname, vmaddr, vmsize, fileoff,
                                              filesize, True, False))
            elif cmd == 0x80000034:
                chained = unpack_at("<II", data, p + 8)
            elif cmd in (0x22, 0x80000022):
                dyld_info = unpack_at("<10I", data, p + 8)
            elif cmd == 0x2:
                symtab = unpack_at("<IIII", data, p + 8)
        except ValueError as e:
            img.warn("load command 0x%x: %s" % (cmd, e))
        p += cmdsize
    img.finish()
    base = 0
    for s in segs:
        if s[3] == 0 and s[4] > 0:
            base = s[1]
            break
    info["fixups"] = []
    if chained:
        info["fixups"].append("chained")
        try:
            macho_chained(img, data, chained[0], chained[1], segs, base)
        except (ValueError, IndexError, zlib.error) as e:
            img.warn("chained fixups: %s" % e)
    if dyld_info:
        info["fixups"].append("dyld_info opcodes")
        ro, rs, bo, bs, wo, ws, lo, ls = dyld_info[:8]
        try:
            macho_rebase_ops(img, data, ro, rs, segs)
        except (ValueError, IndexError) as e:
            img.warn("rebase opcodes: %s" % e)
        for off, size, kind in ((bo, bs, "bind"), (wo, ws, "weak"), (lo, ls, "lazy")):
            try:
                macho_bind_ops(img, data, off, size, segs, kind)
            except (ValueError, IndexError) as e:
                img.warn("%s bind opcodes: %s" % (kind, e))
    img.pointers_marked = bool(img.marked)

    # symbols
    ti_syms = {}
    defined = {}
    ext_defined = {}
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        for i in range(nsyms):
            try:
                strx, ntype, _sect, _desc, value = unpack_at(
                    "<IBBHQ", data, symoff + i * 16)
            except ValueError:
                img.warn("symbol table truncated")
                break
            if ntype & 0xE0:  # stab
                continue
            if ntype & 0x0E != 0x0E:  # N_SECT only
                continue
            if strx >= strsize:
                continue
            o = stroff + strx
            k = data.find(b"\0", o, min(len(data), stroff + strsize))
            if k < 0:
                continue
            nm = data[o:k].decode("latin-1")
            if nm.startswith("_"):
                nm = nm[1:]
            defined.setdefault(nm, value)
            if ntype & 1:
                ext_defined.setdefault(nm, value)
            if nm.startswith("_ZTI"):
                ti_syms[value] = nm
    # A bind to a symbol this image exports itself, through the self ordinal,
    # flat namespace or weak lookup (coalesced weak definitions such as
    # vtables and typeinfo of inline classes), resolves to the local
    # definition when nothing else defines it.
    resolved = 0
    for loc, (nm, add, _f) in img.binds.items():
        if loc in img.rebase or nm not in ext_defined:
            continue
        if img.bind_ord.get(loc) in (0, -2, -3, "weak"):
            img.rebase[loc] = (ext_defined[nm] + add) & 0xFFFFFFFFFFFFFFFF
            resolved += 1
    info["binds_resolved_locally"] = resolved
    seeds = {}
    for loc, (nm, add, _f) in img.binds.items():
        if nm in TI_VT and add == 16:
            seeds[loc] = TI_VT[nm]
    value_vt = {}
    for nm, val in defined.items():
        k = other_kind(nm)
        if k and val:
            value_vt[val + 16] = k
    info["symbols"] = "LC_SYMTAB" if symtab else "none"
    return img, info, seeds, value_vt, ti_syms, "binds"


def strip_us(nm):
    return nm[1:] if nm.startswith("_") else nm


def macho_chained(img, data, off, size, segs, base):
    end = off + size
    if end > len(data):
        raise ValueError("chained fixups blob past end")
    (ver, starts_off, imports_off, symbols_off, imports_count, imports_fmt,
     symbols_fmt) = unpack_at("<7I", data, off)
    symblob = data[off + symbols_off:end]
    if symbols_fmt == 1:
        symblob = zlib.decompress(symblob)

    def symname(o):
        if o >= len(symblob):
            return ""
        k = symblob.find(b"\0", o)
        return symblob[o:k if k >= 0 else len(symblob)].decode("latin-1")

    imports = []
    q = off + imports_off
    for i in range(imports_count):
        if imports_fmt == 1:
            (v,) = unpack_at("<I", data, q + 4 * i)
            imports.append((strip_us(symname(v >> 9)), 0, s8(v & 0xFF)))
        elif imports_fmt == 2:
            v, add = unpack_at("<Ii", data, q + 8 * i)
            imports.append((strip_us(symname(v >> 9)), add, s8(v & 0xFF)))
        elif imports_fmt == 3:
            v, add = unpack_at("<Qq", data, q + 16 * i)
            imports.append((strip_us(symname(v >> 32)), add, s16(v & 0xFFFF)))
        else:
            img.warn("chained imports format %d unsupported" % imports_fmt)
            break
    sb = off + starts_off
    (seg_count,) = unpack_at("<I", data, sb)
    for si in range(seg_count):
        (so,) = unpack_at("<I", data, sb + 4 + 4 * si)
        if so == 0:
            continue
        s = sb + so
        (_sz, page_size, fmt, seg_off, _maxv, page_count) = unpack_at(
            "<IHHQIH", data, s)
        if fmt not in (1, 2, 6, 9, 12):
            img.warn("chained pointer format %d unsupported (segment %d)" % (fmt, si))
            continue
        stride = 4 if fmt in (2, 6) else 8
        starts = unpack_at("<%dH" % page_count, data, s + 22)
        for pi, st in enumerate(starts):
            if st == 0xFFFF:
                continue
            plist = [st]
            if st & 0x8000:  # DYLD_CHAINED_PTR_START_MULTI
                plist = []
                j = st & 0x7FFF
                while True:
                    (v,) = unpack_at("<H", data, s + 22 + 2 * j)
                    plist.append(v & 0x7FFF)
                    if v & 0x8000:
                        break
                    j += 1
            for st0 in plist:
                loc = base + seg_off + pi * page_size + st0
                guard = 0
                while guard < 100000:
                    guard += 1
                    raw = img.u64(loc)
                    if raw is None:
                        img.warn("chain leaves image at 0x%x" % loc)
                        break
                    img.marked.add(loc)
                    if fmt in (2, 6):
                        nxt = (raw >> 51) & 0xFFF
                        if raw >> 63:
                            ordv, add = raw & 0xFFFFFF, (raw >> 24) & 0xFF
                            if ordv < len(imports):
                                nm, iadd, lib = imports[ordv]
                                img.binds[loc] = (nm, add + iadd, None)
                                img.bind_ord[loc] = lib
                            else:
                                img.warn("bind ordinal %d out of range" % ordv)
                        else:
                            tgt = raw & 0xFFFFFFFFF
                            hi = (raw >> 36) & 0xFF
                            if fmt == 6:
                                tgt += base
                            img.rebase[loc] = (hi << 56) | tgt
                    else:
                        nxt = (raw >> 51) & 0x7FF
                        bind, auth = (raw >> 62) & 1, raw >> 63
                        if bind:
                            ordv = raw & (0xFFFFFF if fmt == 12 else 0xFFFF)
                            add = 0
                            if not auth:
                                add = (raw >> 32) & 0x7FFFF
                                if add & 0x40000:
                                    add -= 0x80000
                            if ordv < len(imports):
                                nm, iadd, lib = imports[ordv]
                                img.binds[loc] = (nm, add + iadd, None)
                                img.bind_ord[loc] = lib
                            else:
                                img.warn("bind ordinal %d out of range" % ordv)
                        elif auth:
                            img.rebase[loc] = base + (raw & 0xFFFFFFFF)
                        else:
                            tgt = raw & ((1 << 43) - 1)
                            hi = (raw >> 43) & 0xFF
                            if fmt != 1:
                                tgt += base
                            img.rebase[loc] = (hi << 56) | tgt
                    if nxt == 0:
                        break
                    loc += nxt * stride


def macho_rebase_ops(img, data, off, size, segs):
    p, end = off, off + size
    if end > len(data):
        raise ValueError("rebase info past end")
    seg = 0
    o = 0

    def do(n=1, skip=0):
        nonlocal o
        if seg >= len(segs):
            raise ValueError("segment index %d" % seg)
        for _ in range(n):
            loc = segs[seg][1] + o
            v = img.u64(loc)
            if v is not None:
                img.rebase[loc] = v
                img.marked.add(loc)
            o += 8 + skip

    while p < end:
        b = data[p]
        p += 1
        op, imm = b & 0xF0, b & 0x0F
        if op == 0x00:
            break
        elif op == 0x10:
            pass
        elif op == 0x20:
            seg = imm
            o, p = uleb(data, p, end)
        elif op == 0x30:
            v, p = uleb(data, p, end)
            o = (o + v) & 0xFFFFFFFFFFFFFFFF
        elif op == 0x40:
            o += imm * 8
        elif op == 0x50:
            do(imm)
        elif op == 0x60:
            n, p = uleb(data, p, end)
            do(n)
        elif op == 0x70:
            v, p = uleb(data, p, end)
            do(1, v)
        elif op == 0x80:
            n, p = uleb(data, p, end)
            sk, p = uleb(data, p, end)
            do(n, sk)
        else:
            raise ValueError("unknown rebase opcode 0x%x" % b)


def macho_bind_ops(img, data, off, size, segs, kind):
    if size == 0:
        return
    p, end = off, off + size
    if end > len(data):
        raise ValueError("bind info past end")
    seg = 0
    o = 0
    name = ""
    addend = 0
    lib = 0

    def do():
        if seg >= len(segs):
            raise ValueError("segment index %d" % seg)
        loc = segs[seg][1] + o
        if kind == "weak" and (loc in img.rebase or loc in img.binds):
            return
        img.binds[loc] = (strip_us(name), addend, None)
        img.bind_ord[loc] = "weak" if kind == "weak" else lib
        img.marked.add(loc)

    while p < end:
        b = data[p]
        p += 1
        op, imm = b & 0xF0, b & 0x0F
        if op == 0x00:
            if kind == "lazy":
                continue
            break
        elif op == 0x10:
            lib = imm
        elif op == 0x30:
            lib = imm - 16 if imm else 0
        elif op == 0x50:
            pass
        elif op == 0x20:
            lib, p = uleb(data, p, end)
        elif op == 0x40:
            k = data.find(b"\0", p, end)
            if k < 0:
                raise ValueError("unterminated symbol name")
            name = data[p:k].decode("latin-1")
            p = k + 1
        elif op == 0x60:
            addend, p = sleb(data, p, end)
        elif op == 0x70:
            seg = imm
            o, p = uleb(data, p, end)
        elif op == 0x80:
            v, p = uleb(data, p, end)
            o = (o + v) & 0xFFFFFFFFFFFFFFFF
        elif op == 0x90:
            do()
            o += 8
        elif op == 0xA0:
            v, p = uleb(data, p, end)
            do()
            o = (o + 8 + v) & 0xFFFFFFFFFFFFFFFF
        elif op == 0xB0:
            do()
            o += 8 + imm * 8
        elif op == 0xC0:
            n, p = uleb(data, p, end)
            sk, p = uleb(data, p, end)
            for _ in range(n):
                do()
                o += 8 + sk
        elif op == 0xD0:
            raise ValueError("threaded bind opcodes unsupported")
        else:
            raise ValueError("unknown bind opcode 0x%x" % b)


# --------------------------------------------------------------------------
# PE
# --------------------------------------------------------------------------

def load_pe(data):
    (e_lfanew,) = unpack_at("<I", data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    (machine, nsec, _ts, symptr, nsyms, optsize, _ch) = unpack_at(
        "<HHIIIHH", data, e_lfanew + 4)
    opt = e_lfanew + 24
    (magic,) = unpack_at("<H", data, opt)
    if magic != 0x20B or machine != 0x8664:
        raise NotImplementedError("only PE32+ x86-64 is supported")
    (image_base,) = unpack_at("<Q", data, opt + 24)
    (size_of_image,) = unpack_at("<I", data, opt + 56)
    (ndirs,) = unpack_at("<I", data, opt + 108)
    dirs = []
    for i in range(min(ndirs, 16)):
        dirs.append(unpack_at("<II", data, opt + 112 + 8 * i))
    img = Image(data)
    img.image_base = image_base
    img.size_of_image = size_of_image
    sh = opt + optsize
    sections = []
    for i in range(nsec):
        nm = data[sh + 40 * i:sh + 40 * i + 8].split(b"\0")[0].decode("latin-1")
        vsize, va, rsize, rptr = unpack_at("<IIII", data, sh + 40 * i + 8)
        (ch,) = unpack_at("<I", data, sh + 40 * i + 36)
        vs = max(vsize, rsize) if vsize == 0 else vsize
        exec_ = bool(ch & 0x20000000 or ch & 0x20)
        scan = (not exec_ and bool(ch & 0x40)
                and nm not in (".rsrc", ".reloc", ".pdata")
                and not nm.startswith(".debug"))
        fsize = min(rsize, vs)
        if rptr + fsize > len(data):
            img.warn("section %s past file end" % nm)
            fsize = max(0, len(data) - rptr)
        sections.append((nm, va, vs, ch))
        img.regions.append(Region(nm, image_base + va, vs, rptr, fsize, exec_, scan))
    img.finish()
    info = {"format": "PE32+", "arch": "x86-64", "image_base": hex(image_base)}

    # base relocations
    if len(dirs) > 5 and dirs[5][0] and dirs[5][1]:
        rva, size = dirs[5]
        p = 0
        while p + 8 <= size:
            blk = img.read(image_base + rva + p, 8)
            if blk is None:
                img.warn("base relocation directory unreadable")
                break
            page, bsz = struct.unpack("<II", blk)
            if bsz < 8 or p + bsz > size:
                break
            ent = img.read(image_base + rva + p + 8, bsz - 8) or b""
            for (e,) in struct.iter_unpack("<H", ent[:len(ent) & ~1]):
                if e >> 12 == 10:
                    img.marked.add(image_base + page + (e & 0xFFF))
            p += bsz
    img.pointers_marked = bool(img.marked)

    # imports: IAT slot RVA -> name
    iat = {}
    if len(dirs) > 1 and dirs[1][0]:
        rva = dirs[1][0]
        for i in range(4096):
            d = img.read(image_base + rva + 20 * i, 20)
            if d is None:
                img.warn("import directory unreadable")
                break
            oft, _t, _f, name_rva, ft = struct.unpack("<IIIII", d)
            if oft == 0 and ft == 0 and name_rva == 0:
                break
            src = oft or ft
            for j in range(1 << 16):
                t = img.u64(image_base + src + 8 * j)
                if t is None:
                    img.warn("import thunk unreadable")
                    break
                if t == 0:
                    break
                if not t >> 63:
                    nm = img.cstr(image_base + (t & 0x7FFFFFFF) + 2)
                    if nm is not None:
                        iat[ft + 8 * j] = nm
    # COFF symbol table (MinGW keeps one unless stripped)
    coff_syms = {}
    if symptr and nsyms and symptr + nsyms * 18 <= len(data):
        stro = symptr + nsyms * 18
        i = 0
        while i < nsyms:
            e = data[symptr + 18 * i:symptr + 18 * i + 18]
            if len(e) < 18:
                break
            if e[:4] == b"\0\0\0\0":
                (so,) = struct.unpack_from("<I", e, 4)
                k = data.find(b"\0", stro + so, min(len(data), stro + so + 4096))
                nm = data[stro + so:k].decode("latin-1") if k >= 0 else ""
            else:
                nm = e[:8].split(b"\0")[0].decode("latin-1")
            value, secn, _typ, scl, naux = struct.unpack_from("<IhHBB", e, 8)
            if 1 <= secn <= len(sections) and scl in (2, 3) and nm.startswith("_ZT"):
                coff_syms.setdefault(nm, image_base + sections[secn - 1][1] + value)
            i += 1 + naux
    return img, info, iat, coff_syms


def pe_pseudo_relocs(img, iat):
    """Find MinGW v2 runtime pseudo-relocation entries; return list."""
    base = img.image_base
    out = []
    seen = set()
    for r in img.regions:
        if not r.scan or r.fsize < 12:
            continue
        o = r.foff
        end = r.foff + r.fsize
        buf = img.data
        start = 0
        hdr = b"\0\0\0\0\0\0\0\0\x01\0\0\0"
        while True:
            k = buf.find(hdr, o + start, end)
            if k < 0:
                break
            start = k - o + 4
            if (k - o) % 4:
                continue
            p = k + 12
            ents = []
            while p + 12 <= end:
                sym, tgt, flags = struct.unpack_from("<III", buf, p)
                if (sym not in iat or tgt >= img.size_of_image or tgt == 0
                        or (flags & 0xFF) not in (8, 16, 32, 64)):
                    break
                ents.append((sym, tgt, flags))
                p += 12
            if ents and (k not in seen):
                seen.add(k)
                out.extend(ents)
    return out


# --------------------------------------------------------------------------
# Itanium analysis
# --------------------------------------------------------------------------

def itanium(img, seeds, value_vt, ti_syms, seed_label, arch):
    name_mask = 0x7FFFFFFFFFFFFFFF if arch == "arm64" else 0xFFFFFFFFFFFFFFFF
    found = {}  # addr -> kind
    src = {}
    for loc, k in seeds.items():
        found[loc] = k
        src.setdefault(loc, set()).add("reloc")
    value_hits = 0
    if value_vt:
        cand = {}
        for loc, v in img.rebase.items():
            if v in value_vt:
                cand[loc] = value_vt[v]
        for loc, v in img.scan_words():
            if loc not in img.rebase and loc not in img.binds and v in value_vt:
                cand[loc] = value_vt[v]
        for loc, k in cand.items():
            if k in CLASS_KINDS:
                value_hits += 1
            found.setdefault(loc, k)
            src.setdefault(loc, set()).add("value")
    sym_class = 0
    for addr, nm in ti_syms.items():
        src.setdefault(addr, set()).add("symbol")
        if addr not in found:
            b = img.binds.get(addr)
            k = None
            if b:
                k = other_kind(b[0]) if b[1] == 16 else None
            else:
                k = value_vt.get(img.ptr(addr))
            found[addr] = k or "unknown"
        if found[addr] in CLASS_KINDS:
            sym_class += 1
    classes = {}
    extents = []
    for addr, kind in found.items():
        if kind not in CLASS_KINDS:
            continue
        c = {"address": addr, "kind": kind, "name": None, "bases": [],
             "vtables": [], "sources": sorted(src.get(addr, ())),
             "symbol": ti_syms.get(addr)}
        np = img.ptr(addr + 8)
        if np is not None:
            c["name"] = img.cstr(np & name_mask)
        else:
            b = img.binds.get(addr + 8)
            c["name"] = "<import %s>" % (b[0] if b else "?")
        size = 16

        def base_ref(loc):
            v = img.ptr(loc)
            if v is not None:
                return v
            b = img.binds.get(loc)
            return "import:%s%+d" % (b[0], b[1]) if b else None

        if kind == "si":
            c["bases"].append({"base": base_ref(addr + 16), "offset": 0,
                               "virtual": False, "public": True})
            size = 24
        elif kind == "vmi":
            fl, cnt = img.u32(addr + 16), img.u32(addr + 20)
            if fl is None or cnt is None or cnt > 4096:
                img.warn("vmi typeinfo 0x%x: bad base count" % addr)
                cnt = 0
            c["vmi_flags"] = fl
            for i in range(cnt):
                e = addr + 24 + 16 * i
                of = img.u64(e + 8)
                if of is None:
                    img.warn("vmi typeinfo 0x%x: base %d unreadable" % (addr, i))
                    break
                of = s64(of)
                c["bases"].append({"base": base_ref(e), "offset": of >> 8,
                                   "virtual": bool(of & 1), "public": bool(of & 2)})
            size = 24 + 16 * cnt
        extents.append((addr, addr + size))
        classes[addr] = c
    extents.sort()
    ext_starts = [a for a, _ in extents]

    def in_typeinfo(va):
        i = bisect.bisect_right(ext_starts, va) - 1
        return i >= 0 and extents[i][0] <= va < extents[i][1]

    # vtables
    cand = set()
    for loc, v in img.rebase.items():
        if v in classes:
            cand.add(loc)
    if not img.pointers_marked:
        for loc, v in img.scan_words():
            if v in classes and loc not in img.binds:
                cand.add(loc)
    else:
        # values that are typeinfo addresses but carry no fixup (non-PIE data)
        for loc, v in img.scan_words():
            if v in classes and loc not in img.rebase and loc not in img.binds \
                    and loc in img.marked:
                cand.add(loc)
    vtables = []
    for loc in sorted(cand):
        if in_typeinfo(loc):
            continue
        r = img.region_of(loc)
        if r is None or not r.scan:
            continue
        ot_loc = loc - 8
        if ot_loc in img.marked or ot_loc in img.rebase or ot_loc in img.binds:
            continue
        ot = img.u64(ot_loc)
        if ot is None:
            continue
        ot = s64(ot)
        if ot > 0 or ot % 8 or ot <= -(1 << 20):
            continue
        ap = loc + 8
        # strict: code addresses / pure-virtual binds only, stop at the first
        # other word (the specified rule).  extended: also imported-function
        # binds and interior null words (GCC writes 0 for the destructor
        # slots of abstract classes); trailing nulls are not counted.
        strict = ext = run = 0
        q = ap
        stop_strict = False
        while q + 8 <= r.va + r.vsize and ext + run < (1 << 16):
            b = img.binds.get(q)
            ok_strict = ok_ext = null = False
            if b is not None and (q not in img.rebase):
                nm = b[0]
                if nm in PURE_NAMES:
                    ok_strict = ok_ext = True
                elif b[2] is True or (b[2] is None and not nm.startswith("_ZT")):
                    ok_ext = True
            else:
                v = img.ptr(q)
                if img.pointers_marked and q not in img.marked:
                    null = v == 0
                    v = None
                elif v == 0:
                    null = True
                if v is not None and img.is_exec(v & 0x00FFFFFFFFFFFFFF):
                    ok_strict = ok_ext = True
            if null:
                stop_strict = True
                run += 1
                q += 8
                continue
            if not ok_ext:
                break
            if ok_strict and not stop_strict:
                strict += 1
            else:
                stop_strict = True
            ext += 1 + run
            run = 0
            q += 8
        tv = img.ptr(loc)
        vt = {"address_point": ap, "typeinfo": tv, "offset_to_top": ot,
              "slots": strict, "slots_extended": ext}
        vtables.append(vt)
        classes[tv]["vtables"].append(vt)
    counts = {
        "typeinfo_from_" + seed_label.replace(" ", "_"):
            sum(1 for k in seeds.values() if k in CLASS_KINDS),
        "typeinfo_from_value_match": value_hits,
        "typeinfo_class_symbols": sym_class,
        "typeinfo_symbols_all": len(ti_syms),
        "typeinfo_union": len(classes),
    }
    return classes, vtables, counts


# --------------------------------------------------------------------------
# MSVC analysis
# --------------------------------------------------------------------------

def msvc(img):
    base = img.image_base
    soi = img.size_of_image
    cols = {}
    for r in img.regions:
        if not r.scan or r.fsize < 24:
            continue
        rva0 = r.va - base
        buf = img.data[r.foff:r.foff + r.fsize]
        k = 0
        sig = b"\x01\0\0\0"
        while True:
            k = buf.find(sig, k)
            if k < 0:
                break
            if k % 4 or k + 24 > len(buf):
                k += 1
                continue
            _s, off, cdoff, td, chd, pself = struct.unpack_from("<IIIIII", buf, k)
            rva = rva0 + k
            if pself == rva and 0 < td < soi and 0 < chd < soi:
                cols[rva] = (off, cdoff, td, chd)
            k += 4
    classes = {}
    col_td = {}
    for rva, (off, cdoff, td, chd) in cols.items():
        nm = img.cstr(base + td + 16)
        if nm is None or not nm.startswith(".?A"):
            img.warn("COL 0x%x: type descriptor without .?A name" % rva)
            continue
        h = img.read(base + chd, 16)
        if h is None:
            img.warn("COL 0x%x: CHD unreadable" % rva)
            continue
        hsig, attr, nb, bca = struct.unpack("<IIII", h)
        if hsig != 0 or nb == 0 or nb > 4096:
            img.warn("COL 0x%x: bad CHD" % rva)
            continue
        col_td[rva] = td
        if td in classes:
            continue
        bases = []
        for i in range(nb):
            bp = img.u32(base + bca + 4 * i)
            bd = img.read(base + bp, 24) if bp is not None else None
            if bd is None:
                img.warn("CHD 0x%x: base %d unreadable" % (chd, i))
                break
            btd, ncont, md, pd, vd, battr = struct.unpack("<IIiiiI", bd)
            bases.append({"name": img.cstr(base + btd + 16), "td": base + btd,
                          "contained": ncont, "mdisp": md, "pdisp": pd,
                          "vdisp": vd, "attributes": battr})
        direct = []
        i = 1
        while i < len(bases):
            direct.append(bases[i])
            i += 1 + bases[i]["contained"]
        kind = "virtual" if attr & 2 else ("multiple" if attr & 1 else "single")
        classes[td] = {"address": base + td, "name": nm, "kind": kind,
                       "attributes": attr, "num_bases": nb - 1,
                       "bases": bases[1:], "direct_bases": direct,
                       "vtables": []}
    colva = {base + rva: rva for rva in col_td}
    vtables = []
    for loc, v in img.scan_words():
        if v not in colva:
            continue
        rva = colva[v]
        r = img.region_of(loc)
        q = loc + 8
        n = 0
        while q + 8 <= r.va + r.vsize:
            w = img.u64(q)
            if w is None or w in colva or not img.is_exec(w):
                break
            n += 1
            q += 8
        vt = {"address_point": loc + 8, "col": v, "offset": cols[rva][0],
              "slots": n}
        vtables.append(vt)
        classes[col_td[rva]]["vtables"].append(vt)
    all_td = {c["address"] for c in classes.values()}
    for c in classes.values():
        all_td.update(b["td"] for b in c["bases"])
    return classes, vtables, len(cols), len(all_td)


# --------------------------------------------------------------------------
# driver
# --------------------------------------------------------------------------

def hexa(v):
    return hex(v) if isinstance(v, int) else v


def analyze(path):
    with open(path, "rb") as f:
        data = f.read()
    res = {"file": path, "status": "ok"}
    if len(data) < 64:
        raise ValueError("file too small")
    if data[:4] == b"\x7fELF":
        img, info, seeds, value_vt, ti_syms, label = load_elf(data)
        res.update(info)
        res["abi"] = "itanium"
        classes, vtables, counts = itanium(img, seeds, value_vt, ti_syms, label,
                                           info["arch"])
    elif data[:4] in (b"\xcf\xfa\xed\xfe",):
        img, info, seeds, value_vt, ti_syms, label = load_macho(data)
        res.update(info)
        res["abi"] = "itanium"
        classes, vtables, counts = itanium(img, seeds, value_vt, ti_syms, label,
                                           info["arch"])
    elif data[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                      b"\xca\xfe\xba\xbf"):
        raise NotImplementedError("fat Mach-O files unsupported (thin only)")
    elif data[:4] in (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        raise NotImplementedError("32-bit or big-endian Mach-O unsupported")
    elif data[:2] == b"MZ":
        img, info, iat, coff = load_pe(data)
        res.update(info)
        mclasses, mvt, ncols, ntd = msvc(img)
        prs = pe_pseudo_relocs(img, iat)
        seeds = {}
        for sym, tgt, flags in prs:
            nm = iat.get(sym)
            if nm in TI_VT and (flags & 0xFF) == 64:
                seeds[img.image_base + tgt] = TI_VT[nm]
        value_vt = {}
        for nm, va in coff.items():
            k = other_kind(nm)
            if k:
                value_vt[va + 16] = k
        ti_syms = {va: nm for nm, va in coff.items() if nm.startswith("_ZTI")}
        res["pseudo_relocs"] = len(prs)
        res["cols"] = ncols
        if mclasses or not (seeds or value_vt):
            res["abi"] = "msvc"
            classes, vtables = mclasses, mvt
            counts = {"complete_object_locators": ncols,
                      "type_descriptors_from_cols": len(mclasses),
                      "type_descriptors_incl_base_arrays": ntd}
            if seeds or value_vt:
                res["abi"] = "msvc+itanium?"
                img.warn("both MSVC COLs and Itanium pseudo-relocs present; "
                         "reporting MSVC")
        else:
            res["abi"] = "itanium (mingw)"
            classes, vtables, counts = itanium(img, seeds, value_vt, ti_syms,
                                               "pseudo relocs", "x86-64")
    else:
        raise NotImplementedError("unknown file format")
    res["counts"] = counts
    res["classes_total"] = len(classes)
    res["vtables_total"] = len(vtables)
    res["slots_total"] = sum(v["slots"] for v in vtables)
    if res["abi"].startswith("itanium"):
        res["slots_extended_total"] = sum(v["slots_extended"] for v in vtables)
        kinds = {k: 0 for k in CLASS_KINDS}
        links = sum(len(c["bases"]) for c in classes.values())
        res["base_links"] = links
    else:
        kinds = {k: 0 for k in ("single", "multiple", "virtual")}
        res["base_links_direct"] = sum(len(c["direct_bases"]) for c in classes.values())
        res["base_links_all"] = sum(c["num_bases"] for c in classes.values())
    for c in classes.values():
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
    res["kinds"] = kinds
    res["classes"] = sorted(classes.values(), key=lambda c: c["address"])
    res["warnings"] = img.warnings
    if img.warnings:
        res["status"] = "partial"
    return res


def print_summary(res, listing):
    print("file:      %s" % res["file"])
    print("status:    %s" % res["status"])
    if res["status"] in ("failed", "unsupported"):
        print("reason:    %s" % res.get("reason"))
        return
    print("format:    %s %s" % (res.get("format"), res.get("arch")))
    print("abi:       %s" % res["abi"])
    print("classes:   %d" % res["classes_total"])
    print("vtables:   %d" % res["vtables_total"])
    print("slots:     %d" % res["slots_total"])
    if "slots_extended_total" in res:
        print("slots extended (imported binds, interior nulls): %d"
              % res["slots_extended_total"])
    print("kinds:     %s" % ", ".join("%s=%d" % kv for kv in res["kinds"].items()))
    if "base_links" in res:
        print("base links (direct): %d" % res["base_links"])
    else:
        print("base links: direct=%d all(CHD)=%d"
              % (res["base_links_direct"], res["base_links_all"]))
    print("counts:    %s" % ", ".join("%s=%s" % kv for kv in res["counts"].items()))
    for w in res["warnings"][:20]:
        print("warning:   %s" % w)
    if not listing:
        return
    names = {c["address"]: c["name"] for c in res["classes"]}
    for c in res["classes"]:
        if res["abi"].startswith("itanium"):
            bs = []
            for b in c["bases"]:
                bn = names.get(b["base"], hexa(b["base"]))
                fl = ("v" if b["virtual"] else "") + ("p" if b["public"] else "")
                bs.append("%s@%d%s" % (bn, b["offset"], ("/" + fl) if fl else ""))
        else:
            bs = ["%s(m=%d,p=%d,v=%d,a=0x%x)" % (b["name"], b["mdisp"], b["pdisp"],
                                                 b["vdisp"], b["attributes"])
                  for b in c["bases"]]
        vts = []
        for v in c["vtables"]:
            o = v.get("offset_to_top", v.get("offset"))
            vts.append("%s[%d]@%d" % (hex(v["address_point"]), v["slots"], o))
        print("%s %-6s %-24s bases=[%s] vtables=[%s]" % (
            hex(c["address"]), c["kind"], c["name"], ", ".join(bs), ", ".join(vts)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("file")
    ap.add_argument("--json", metavar="OUT")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    try:
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass
    try:
        res = analyze(a.file)
    except NotImplementedError as e:
        res = {"file": a.file, "status": "unsupported", "reason": str(e)}
    except (ValueError, struct.error, IndexError, OSError, KeyError) as e:
        res = {"file": a.file, "status": "failed",
               "reason": "%s: %s" % (type(e).__name__, e)}
    print_summary(res, a.list)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f, indent=1, default=hexa)
    return 0 if res["status"] in ("ok", "partial") else 1


if __name__ == "__main__":
    sys.exit(main())

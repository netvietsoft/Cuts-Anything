"""Address knowledge of an input file for the raw-address metric (standard library only).

Mapped ranges come from the file's own tables (ELF PT_LOAD, PE sections, Mach-O segments);
symbol and function-start addresses from ELF .symtab/.dynsym, PE exports and .pdata, and Mach-O
LC_SYMTAB and LC_FUNCTION_STARTS. A literal is "named"
when a symbol starts there or a NUL-terminated printable string of 4 or more bytes is there: a
reader would rather see that name or string than the number.
"""
import struct

from metrics import Image


def _elf(raw):
    phoff, shoff = struct.unpack_from("<QQ", raw, 32)
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", raw, 54)
    loads = []
    for i in range(phnum):
        kind, flags, off, va, _, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ", raw, phoff + i * phentsize)
        if kind == 1:
            loads.append((va, va + memsz, off, filesz))
    secs = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * shentsize) for i in range(shnum)] if shoff else []
    symbols = set()
    for name, kind, flags, addr, off, size, link, info, align, entsize in secs:
        if kind in (2, 11) and entsize == 24 and link < len(secs):
            for at in range(off, off + size, 24):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, at)
                if st_value and st_shndx and (st_info & 0xF) in (0, 1, 2):
                    symbols.add(st_value)

    def read(va, n):
        for lo, hi, off, filesz in loads:
            if lo <= va < lo + filesz:
                k = va - lo
                return raw[off + k:off + min(filesz, k + n)]
        return b""
    return [(lo, hi) for lo, hi, _, _ in loads], symbols, read


def _pe(raw):
    pe, = struct.unpack_from("<I", raw, 0x3C)
    count, = struct.unpack_from("<H", raw, pe + 6)
    opt_size, = struct.unpack_from("<H", raw, pe + 20)
    base, = struct.unpack_from("<Q", raw, pe + 24 + 24)
    exp_rva, exp_size = struct.unpack_from("<II", raw, pe + 24 + 112)
    pdata_rva, pdata_size = struct.unpack_from("<II", raw, pe + 24 + 112 + 8 * 3)
    table = pe + 24 + opt_size
    secs = []
    for i in range(count):
        vsize, rva, rsize, fstart = struct.unpack_from("<IIII", raw, table + 40 * i + 8)
        secs.append((rva, max(vsize, rsize), fstart, min(vsize or rsize, rsize)))

    def off(rva):
        for s_rva, span, fstart, backed in secs:
            if s_rva <= rva < s_rva + backed:
                return fstart + rva - s_rva
        return None

    symbols = set()
    if exp_rva and off(exp_rva) is not None:
        e = off(exp_rva)
        nfuncs, = struct.unpack_from("<I", raw, e + 20)
        funcs_rva, = struct.unpack_from("<I", raw, e + 28)
        fo = off(funcs_rva)
        for i in range(nfuncs if fo is not None else 0):
            rva, = struct.unpack_from("<I", raw, fo + 4 * i)
            if rva and not exp_rva <= rva < exp_rva + exp_size:
                symbols.add(base + rva)

    po = off(pdata_rva) if pdata_rva else None
    for at in range(po, po + pdata_size - 11, 12) if po is not None else ():
        begin, = struct.unpack_from("<I", raw, at)
        if begin:
            symbols.add(base + begin)

    def read(va, n):
        o = off(va - base)
        return raw[o:o + n] if o is not None else b""
    return [(base + r, base + r + span) for r, span, _, _ in secs], symbols, read


def _macho(raw):
    ncmds, = struct.unpack_from("<I", raw, 16)
    at, segs, symbols, starts = 32, [], set(), []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", raw, at)
        if cmd == 0x19:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", raw, at + 24)
            name = raw[at + 8:at + 24].rstrip(b"\0")
            if name != b"__PAGEZERO" and vmsize:
                segs.append((vmaddr, vmaddr + vmsize, fileoff, filesize))
        elif cmd == 0x26:
            dataoff, datasize = struct.unpack_from("<II", raw, at + 8)
            starts.append((dataoff, datasize))
        elif cmd == 0x2:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", raw, at + 8)
            for i in range(nsyms):
                n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", raw, symoff + 16 * i)
                if n_value and not n_type & 0xE0 and n_sect:
                    symbols.add(n_value)
        at += size

    text = next((lo for lo, hi, off, filesz in segs if off == 0 and filesz), None)
    for dataoff, datasize in starts if text is not None else ():
        value, shift, addr = 0, 0, text
        for b in raw[dataoff:dataoff + datasize]:
            value |= (b & 0x7F) << shift
            shift += 7
            if b & 0x80:
                continue
            if value == 0:
                break
            addr += value
            symbols.add(addr)
            value, shift = 0, 0

    def read(va, n):
        for lo, hi, off, filesz in segs:
            if lo <= va < lo + filesz:
                k = va - lo
                return raw[off + k:off + min(filesz, k + n)]
        return b""
    return [(lo, hi) for lo, hi, _, _ in segs], symbols, read


def load(path):
    raw = open(path, "rb").read()
    if raw[:4] == b"\x7fELF":
        parts = _elf(raw)
    elif raw[:2] == b"MZ":
        parts = _pe(raw)
    elif raw[:4] == b"\xcf\xfa\xed\xfe":
        parts = _macho(raw)
    else:
        raise ValueError(f"unknown format: {path}")
    return Image(*parts)

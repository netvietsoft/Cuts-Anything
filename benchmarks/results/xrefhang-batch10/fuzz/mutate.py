#!/usr/bin/env python3
"""Write mutated copies of one executable: truncations, corrupted counts,
sizes and offsets in ELF/PE/Mach-O headers, section, symbol and load-command
tables, and flipped bytes. Deterministic for a seed.

usage: mutate.py <source> <out_dir> <count> <seed>
"""
import os
import random
import struct
import sys

FIELD_COUNTS = [int(x) for x in os.environ.get("FIELD_COUNTS", "1,1,2,3").split(",")]
WILD = [0, 1, 0x7F, 0xFF, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
        0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]


def wild(rng, width, original):
    mask = (1 << (8 * width)) - 1
    choice = rng.randrange(7)
    if choice == 0:
        return rng.choice(WILD) & mask
    if choice == 1:
        return rng.getrandbits(8 * width)
    if choice == 2:
        return (original * rng.choice([2, 16, 256, 65536])) & mask
    if choice == 3:
        return (original + rng.choice([-1, 1, -8, 8, 4096])) & mask
    if choice == 4:
        return original ^ (1 << rng.randrange(8 * width))
    if choice == 5:
        return (original | (rng.getrandbits(8 * width) << (8 * width // 2))) & mask
    return 0


def put(b, off, width, value, end="<"):
    fmt = {2: "H", 4: "I", 8: "Q"}[width]
    if 0 <= off and off + width <= len(b):
        struct.pack_into(end + fmt, b, off, value)


def get(b, off, width, end="<"):
    fmt = {2: "H", 4: "I", 8: "Q"}[width]
    if 0 <= off and off + width <= len(b):
        return struct.unpack_from(end + fmt, b, off)[0]
    return 0


def elf_fields(b):
    """(offset, width, label) of interesting ELF fields."""
    out = []
    is64 = b[4] == 2
    end = "<" if b[5] == 1 else ">"
    w = 8 if is64 else 4
    if is64:
        phoff, shoff = get(b, 32, 8, end), get(b, 40, 8, end)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(end + "HHHHH", b, 54)
    else:
        phoff, shoff = get(b, 28, 4, end), get(b, 32, 4, end)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(end + "HHHHH", b, 42)
    hdr = [(32, w, "e_phoff"), (40, w, "e_shoff")] if is64 else [(28, 4, "e_phoff"), (32, 4, "e_shoff")]
    base = 54 if is64 else 42
    hdr += [(base + 2, 2, "e_phnum"), (base + 6, 2, "e_shnum"), (base + 8, 2, "e_shstrndx"),
            (24, w, "e_entry")]
    out += hdr
    names = ["p_offset", "p_vaddr", "p_filesz", "p_memsz"]
    for i in range(min(phnum, 64)):
        p = phoff + i * phentsize
        if is64:
            fields = [(p + 8, 8), (p + 16, 8), (p + 32, 8), (p + 40, 8)]
        else:
            fields = [(p + 4, 4), (p + 8, 4), (p + 16, 4), (p + 20, 4)]
        out += [(o, ww, f"ph{i}.{n}") for (o, ww), n in zip(fields, names)]
    sections = []
    for i in range(min(shnum, 256)):
        s = shoff + i * shentsize
        if s + shentsize > len(b):
            break
        if is64:
            kind = get(b, s + 4, 4, end)
            addr, off, size = get(b, s + 16, 8, end), get(b, s + 24, 8, end), get(b, s + 32, 8, end)
            entsize = get(b, s + 56, 8, end)
            fields = [(s + 4, 4, "sh_type"), (s + 8, 8, "sh_flags"), (s + 16, 8, "sh_addr"),
                      (s + 24, 8, "sh_offset"), (s + 32, 8, "sh_size"), (s + 40, 4, "sh_link"),
                      (s + 44, 4, "sh_info"), (s + 56, 8, "sh_entsize")]
        else:
            kind = get(b, s + 4, 4, end)
            addr, off, size = get(b, s + 12, 4, end), get(b, s + 16, 4, end), get(b, s + 20, 4, end)
            entsize = get(b, s + 36, 4, end)
            fields = [(s + 4, 4, "sh_type"), (s + 8, 4, "sh_flags"), (s + 12, 4, "sh_addr"),
                      (s + 16, 4, "sh_offset"), (s + 20, 4, "sh_size"), (s + 24, 4, "sh_link"),
                      (s + 28, 4, "sh_info"), (s + 36, 4, "sh_entsize")]
        out += [(o, ww, f"sh{i}.{n}") for o, ww, n in fields]
        sections.append((kind, off, size, entsize))
    # Symbol table rows (SHT_SYMTAB=2, SHT_DYNSYM=11): value and size.
    for kind, off, size, entsize in sections:
        if kind in (2, 11) and entsize and off < len(b):
            rows = min(size // entsize, (len(b) - off) // entsize)
            for _ in range(min(rows, 32)):
                r = off + random.randrange(max(rows, 1)) * entsize
                if is64:
                    out += [(r + 8, 8, "st_value"), (r + 16, 8, "st_size"), (r + 6, 2, "st_shndx"),
                            (r + 0, 4, "st_name")]
                else:
                    out += [(r + 4, 4, "st_value"), (r + 8, 4, "st_size"), (r + 14, 2, "st_shndx"),
                            (r + 0, 4, "st_name")]
        if kind == 6 and off < len(b):  # SHT_DYNAMIC: d_val of rows
            for r in range(off, min(off + size, len(b)), 2 * w):
                out.append((r + w, w, "d_val"))
    return out, end


def pe_fields(b):
    out = []
    lfanew = get(b, 0x3C, 4)
    if lfanew + 24 > len(b):
        return out
    nsect = get(b, lfanew + 6, 2)
    optsize = get(b, lfanew + 20, 2)
    opt = lfanew + 24
    pe32p = get(b, opt, 2) == 0x20B
    out += [(lfanew + 6, 2, "NumberOfSections"), (lfanew + 12, 4, "PointerToSymbolTable"),
            (lfanew + 16, 4, "NumberOfSymbols"), (opt + 16, 4, "AddressOfEntryPoint"),
            (opt + 56, 4, "SizeOfImage"), (opt + 60, 4, "SizeOfHeaders")]
    dd = opt + (112 if pe32p else 96)
    ndd = get(b, dd - 4, 4)
    out.append((dd - 4, 4, "NumberOfRvaAndSizes"))
    for i in range(min(ndd, 16)):
        out += [(dd + 8 * i, 4, f"dd{i}.rva"), (dd + 8 * i + 4, 4, f"dd{i}.size")]
    sect = opt + optsize
    for i in range(min(nsect, 96)):
        s = sect + 40 * i
        out += [(s + 8, 4, f"s{i}.VirtualSize"), (s + 12, 4, f"s{i}.VirtualAddress"),
                (s + 16, 4, f"s{i}.SizeOfRawData"), (s + 20, 4, f"s{i}.PointerToRawData"),
                (s + 36, 4, f"s{i}.Characteristics")]
    # Export directory counts, through the section table.
    def rva_to_off(rva):
        for i in range(min(nsect, 96)):
            s = sect + 40 * i
            va, raw_size, raw = get(b, s + 12, 4), get(b, s + 16, 4), get(b, s + 20, 4)
            vs = get(b, s + 8, 4)
            if va <= rva < va + max(vs, raw_size):
                return raw + rva - va
        return None
    exp = rva_to_off(get(b, dd, 4)) if ndd > 0 else None
    if exp is not None:
        out += [(exp + 20, 4, "exp.NumberOfFunctions"), (exp + 24, 4, "exp.NumberOfNames"),
                (exp + 28, 4, "exp.AddressOfFunctions"), (exp + 32, 4, "exp.AddressOfNames"),
                (exp + 36, 4, "exp.AddressOfNameOrdinals")]
    imp = rva_to_off(get(b, dd + 8, 4)) if ndd > 1 else None
    if imp is not None:
        for i in range(8):
            d = imp + 20 * i
            out += [(d, 4, f"imp{i}.OriginalFirstThunk"), (d + 12, 4, f"imp{i}.Name"),
                    (d + 16, 4, f"imp{i}.FirstThunk")]
    exc = rva_to_off(get(b, dd + 24, 4)) if ndd > 3 else None
    if exc is not None:
        for _ in range(16):
            r = exc + 12 * random.randrange(max(get(b, dd + 28, 4) // 12, 1))
            out += [(r, 4, "pdata.begin"), (r + 4, 4, "pdata.end"), (r + 8, 4, "pdata.unwind")]
    return out


def macho_fields(b):
    out = []
    magic = get(b, 0, 4)
    if magic == 0xCAFEBABE or magic == 0xBEBAFECA:
        return [(8 + 20 * i + o, 4, f"fat{i}.{n}") for i in range(2)
                for o, n in ((8, "offset"), (12, "size"))] + [(4, 4, "nfat_arch")]
    is64 = magic == 0xFEEDFACF
    hdr = 32 if is64 else 28
    ncmds = get(b, 16, 4)
    out += [(16, 4, "ncmds"), (20, 4, "sizeofcmds")]
    p = hdr
    for i in range(min(ncmds, 512)):
        if p + 8 > len(b):
            break
        cmd, size = get(b, p, 4), get(b, p + 4, 4)
        out.append((p + 4, 4, f"lc{i}.cmdsize"))
        if cmd == 0x19:  # LC_SEGMENT_64
            out += [(p + 24, 8, f"lc{i}.vmaddr"), (p + 32, 8, f"lc{i}.vmsize"),
                    (p + 40, 8, f"lc{i}.fileoff"), (p + 48, 8, f"lc{i}.filesize"),
                    (p + 64, 4, f"lc{i}.nsects")]
            nsects = get(b, p + 64, 4)
            for j in range(min(nsects, 32)):
                s = p + 72 + 80 * j
                out += [(s + 32, 8, f"lc{i}.s{j}.addr"), (s + 40, 8, f"lc{i}.s{j}.size"),
                        (s + 48, 4, f"lc{i}.s{j}.offset"), (s + 56, 4, f"lc{i}.s{j}.reloff"),
                        (s + 60, 4, f"lc{i}.s{j}.nreloc")]
        elif cmd == 0x2:  # LC_SYMTAB
            out += [(p + 8, 4, "symoff"), (p + 12, 4, "nsyms"), (p + 16, 4, "stroff"),
                    (p + 20, 4, "strsize")]
        elif cmd == 0xB:  # LC_DYSYMTAB
            out += [(p + 8 + 4 * k, 4, f"dysymtab.{k}") for k in range(18)]
        elif cmd in (0x26, 0x29, 0x80000033, 0x80000034, 0x1D, 0x1E):  # linkedit data
            out += [(p + 8, 4, f"lc{i}.dataoff"), (p + 12, 4, f"lc{i}.datasize")]
        elif cmd in (0x22, 0x80000022):  # dyld info
            out += [(p + 8 + 4 * k, 4, f"dyldinfo.{k}") for k in range(10)]
        if size < 8:
            break
        p += size
    return out


def main():
    source, out_dir, count, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    data = open(source, "rb").read()
    rng = random.Random(seed)
    random.seed(seed)
    os.makedirs(out_dir, exist_ok=True)
    stem = os.path.basename(source)
    if data[:4] == b"\x7fELF":
        fields, endian = elf_fields(data)
    elif data[:2] == b"MZ":
        fields, endian = pe_fields(data), "<"
    else:
        fields, endian = macho_fields(data), "<"
        if data[:4] in (b"\xca\xfe\xba\xbe",):
            endian = ">"
    log = open(os.path.join(out_dir, "mutations.tsv"), "a")
    for n in range(count):
        b = bytearray(data)
        kind = rng.random()
        labels = []
        if kind < 0.12:
            cut = rng.choice([64, 512, 4096, int(len(b) * rng.random())])
            b = b[:max(cut, 16)]
            labels.append(f"truncate:{len(b)}")
        elif kind < 0.22:
            for _ in range(rng.choice([1, 4, 32])):
                region = rng.choice([(0, min(4096, len(b))), (max(0, len(b) - 8192), len(b)),
                                     (0, len(b))])
                at = rng.randrange(*region) if region[1] > region[0] else 0
                b[at] ^= 1 << rng.randrange(8)
                labels.append(f"flip@{at}")
        else:
            for _ in range(rng.choice(FIELD_COUNTS)):
                if not fields:
                    break
                off, width, label = rng.choice(fields)
                old = get(b, off, width, endian)
                new = wild(rng, width, old)
                put(b, off, width, new, endian)
                labels.append(f"{label}@{off}:{old:#x}->{new:#x}")
        name = f"{stem}.m{seed}-{n:03d}"
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(b)
        log.write(f"{name}\t{' '.join(labels)}\n")


if __name__ == "__main__":
    main()

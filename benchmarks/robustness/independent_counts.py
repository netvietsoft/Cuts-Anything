"""Independent function-count floors for the robustness sweep (stdlib only).

    python3 -I independent_counts.py MANIFEST.json RESULTS.jsonl > counts.json

For each swept file, count functions from metadata the format specification
defines, without cuts: x86-64 PE .pdata RUNTIME_FUNCTION entries with
distinct BeginAddress (Microsoft PE/COFF spec, exception directory, 12 bytes
each), and ELF STT_FUNC symbols with a nonzero value and size in .symtab and
.dynsym (distinct addresses; in a relocatable object, distinct section and
offset pairs, any value). cuts's candidate count far below such a floor
is a silent under-discovery; the comparison is printed per file."""
import json
import struct
import sys


def pe_pdata_starts(b):
    lfanew = struct.unpack_from("<I", b, 0x3C)[0]
    if b[lfanew:lfanew + 4] != b"PE\0\0":
        return None
    machine = struct.unpack_from("<H", b, lfanew + 4)[0]
    if machine != 0x8664:
        return None
    nsect = struct.unpack_from("<H", b, lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", b, lfanew + 20)[0]
    opt = lfanew + 24
    if struct.unpack_from("<H", b, opt)[0] != 0x20B:
        return None
    ndd = struct.unpack_from("<I", b, opt + 108)[0]
    if ndd <= 3:
        return None
    rva, size = struct.unpack_from("<II", b, opt + 112 + 8 * 3)
    if not size:
        return None
    sect = opt + opt_size
    sections = [struct.unpack_from("<IIII", b, sect + 40 * i + 8) for i in range(nsect)]

    def file_offset(r):
        for vsize, va, rawsize, rawptr in sections:
            if va <= r < va + max(vsize, rawsize):
                return rawptr + (r - va)
        return None

    off = file_offset(rva)
    if off is None:
        return None
    starts = set()
    for k in range(size // 12):
        begin, end, unwind = struct.unpack_from("<III", b, off + 12 * k)
        if not begin or end <= begin:
            continue
        # UNWIND_INFO byte 0: version (3 bits) and flags (5 bits). A chained
        # entry (UNW_FLAG_CHAININFO, 4) describes a chunk of another function,
        # not a function start.
        u = file_offset(unwind & ~1)
        if u is not None and u < len(b) and (b[u] >> 3) & 0x4:
            continue
        starts.add(begin)
    return starts


def elf_func_starts(b):
    if b[4] != 2 or b[5] != 1:
        return None
    shoff = struct.unpack_from("<Q", b, 40)[0]
    shentsize, shnum = struct.unpack_from("<HH", b, 58)
    if not shoff or shentsize != 64 or shoff + shnum * 64 > len(b):
        return None
    # ET_REL (objects, kernel modules): a symbol value is an offset in its
    # section, so a function is (section, offset) and offset 0 is valid.
    relocatable = struct.unpack_from("<H", b, 16)[0] == 1
    starts = set()
    for i in range(shnum):
        sh = shoff + 64 * i
        stype = struct.unpack_from("<I", b, sh + 4)[0]
        if stype not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        off, size, _, _, _, entsize = struct.unpack_from("<QQIIQQ", b, sh + 24)
        if entsize != 24:
            continue
        for k in range(size // 24):
            name, info, other, shndx, value, sz = struct.unpack_from("<IBBHQQ", b, off + 24 * k)
            if relocatable:
                if info & 0xF == 2 and 0 < shndx < 0xFF00 and sz:
                    starts.add((shndx, value))
            elif info & 0xF == 2 and shndx != 0 and value and sz:
                starts.add(value)
    return starts


def main():
    man = {e["id"]: e for e in json.load(open(sys.argv[1]))["files"]}
    out = []
    for line in open(sys.argv[2]):
        r = json.loads(line)
        e = man.get(r["id"])
        sweep = r.get("sweep") or {}
        if not e or "select" in e or not sweep.get("candidate_count") and r["outcome"] not in ("partial", "complete"):
            continue
        try:
            b = open(e["local_path"], "rb").read()
        except OSError:
            continue
        floor, source = None, None
        try:
            if e["format"] == "pe":
                s = pe_pdata_starts(b)
                if s is not None:
                    floor, source = len(s), "pdata"
            elif e["format"] == "elf" and e.get("arch") in ("x86_64", "aarch64"):
                s = elf_func_starts(b)
                if s:
                    floor, source = len(s), "symtab"
        except struct.error:
            floor, source = None, "unreadable"
        if floor:
            cand = sweep.get("candidate_count") or 0
            out.append({"id": r["id"], "stratum": r["stratum"], "source": source, "floor": floor,
                        "cuts_candidates": cand, "ratio": round(cand / floor, 3)})
    out.sort(key=lambda x: x["ratio"])
    json.dump(out, sys.stdout, indent=1)


if __name__ == "__main__":
    main()

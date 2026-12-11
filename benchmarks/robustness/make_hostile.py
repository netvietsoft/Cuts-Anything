"""Synthetic hostile and odd inputs for the robustness sweep (run inside WSL).

    python3 -I make_hostile.py OUT_DIR

Derives malformed files from real binaries already copied into
OUT_DIR/files (truncations, corrupted header fields, overlapping sections) and
adds degenerate files (empty, one byte, random bytes, a huge sparse file).
Appends every file to OUT_DIR/manifest.json under stratum hostile-synthetic
with the reason it exists. The originals are never modified."""
import hashlib
import json
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from classify import HEAD, classify  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    out = sys.argv[1]
    man_path = os.path.join(out, "manifest.json")
    manifest = json.load(open(man_path))
    entries = [e for e in manifest["files"] if e["stratum"] != "hostile-synthetic"]
    hdir = os.path.join(out, "files")
    rng = random.Random(20261120)

    def pick(fmt, arch=None, minsize=200_000, maxsize=8 << 20):
        for e in entries:
            if e["format"] == fmt and (arch is None or e["arch"] == arch) and minsize <= e["size"] <= maxsize:
                return e
        raise SystemExit(f"no {fmt}/{arch} source for hostile inputs")

    made = []

    def emit(name, data, reason, source=None, sparse_size=None):
        path = os.path.join(hdir, "%04d-hostile-%s" % (len(entries) + len(made), name))
        with open(path, "wb") as f:
            if sparse_size is not None:
                f.truncate(sparse_size)
                if data:
                    f.write(data)
            else:
                f.write(data)
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            info = classify(f.read(HEAD), path)
        made.append({
            "id": len(entries) + len(made), "stratum": "hostile-synthetic", "producer": "make_hostile.py",
            "reason": reason, "source_path": source["source_path"] if source else None,
            "local_path": path, "size": size, "size_class": "hostile", "sha256": sha256(path) if size < (4 << 30) else None,
            "format": info.get("format"), "arch": info.get("arch"), "features": info.get("features", []),
            "header": {}, "hostile": True,
        })

    pe = pick("pe", "x86_64")
    elf = pick("elf", "x86_64")
    macho = None
    for e in entries:
        if e["format"] == "macho" and e["size"] < (64 << 20):
            macho = e
            break
    pe_b = open(pe["local_path"], "rb").read()
    elf_b = open(elf["local_path"], "rb").read()

    emit("empty", b"", "zero-length file")
    emit("one-byte", b"M", "one byte")
    emit("mz-only", b"MZ", "two-byte MZ signature, nothing else")
    emit("elf-magic-only", b"\x7fELF", "four-byte ELF magic, nothing else")
    emit("random-1m", bytes(rng.getrandbits(8) for _ in range(1 << 20)), "1 MiB of random bytes")
    emit("zeros-4m", bytes(4 << 20), "4 MiB of zero bytes")
    emit("sparse-2g", b"", "2 GiB sparse file of zeros (no format, large)", sparse_size=2 << 30)
    emit("sparse-elf-3g", elf_b[:64], "ELF header followed by a 3 GiB sparse hole", source=elf,
         sparse_size=3 << 30)

    for frac, label in ((0.0005, "64b"), (0.01, "1pct"), (0.5, "half"), (0.999, "99pct")):
        n = max(64, int(len(pe_b) * frac)) if label != "64b" else 64
        emit(f"pe-trunc-{label}", pe_b[:n], f"real x64 PE truncated to {n} bytes", source=pe)
        n = max(64, int(len(elf_b) * frac)) if label != "64b" else 64
        emit(f"elf-trunc-{label}", elf_b[:n], f"real x86-64 ELF truncated to {n} bytes", source=elf)
    if macho:
        mb = open(macho["local_path"], "rb").read()
        for frac, label in ((0.01, "1pct"), (0.5, "half")):
            n = max(64, int(len(mb) * frac))
            emit(f"macho-trunc-{label}", mb[:n], f"real Mach-O truncated to {n} bytes", source=macho)
        # ncmds and sizeofcmds set to huge values.
        bad = bytearray(mb[:1 << 20])
        struct.pack_into("<II", bad, 16, 0xFFFFFFF0, 0xFFFFFFF0)
        emit("macho-huge-ncmds", bytes(bad), "Mach-O with ncmds/sizeofcmds = 0xfffffff0", source=macho)

    # PE: corrupt e_lfanew, NumberOfSections, SizeOfImage, section overlap, entry outside image.
    lfanew = struct.unpack_from("<I", pe_b, 0x3C)[0]
    b = bytearray(pe_b)
    struct.pack_into("<I", b, 0x3C, 0x7FFFFFF0)
    emit("pe-lfanew-oob", bytes(b), "PE with e_lfanew far past the end of file", source=pe)
    b = bytearray(pe_b)
    struct.pack_into("<H", b, lfanew + 6, 0xFFFF)
    emit("pe-65535-sections", bytes(b), "PE with NumberOfSections = 65535", source=pe)
    b = bytearray(pe_b)
    opt = lfanew + 24
    struct.pack_into("<I", b, opt + 56, 0xFFFFF000)  # SizeOfImage
    emit("pe-sizeofimage-4g", bytes(b), "PE with SizeOfImage = 0xfffff000", source=pe)
    b = bytearray(pe_b)
    struct.pack_into("<I", b, opt + 16, 0x7FFFFFF0)  # AddressOfEntryPoint
    emit("pe-entry-oob", bytes(b), "PE with AddressOfEntryPoint outside the image", source=pe)
    b = bytearray(pe_b)
    opt_size = struct.unpack_from("<H", pe_b, lfanew + 20)[0]
    sect = opt + opt_size
    nsect = struct.unpack_from("<H", pe_b, lfanew + 6)[0]
    if nsect >= 2:
        # Second section starts at the first one's RVA and raw pointer: full overlap.
        va0, size0, raw0 = struct.unpack_from("<III", b, sect + 12)
        struct.pack_into("<I", b, sect + 40 + 12, va0)
        struct.pack_into("<I", b, sect + 40 + 20, raw0)
        emit("pe-overlap-sections", bytes(b), "PE whose second section overlaps the first (RVA and raw data)",
             source=pe)
        b = bytearray(pe_b)
        struct.pack_into("<II", b, sect + 16, 0xFFFFFF00, 0x7FFFFF00)  # SizeOfRawData, PointerToRawData
        emit("pe-section-raw-oob", bytes(b), "PE whose first section's raw data lies past the end of file",
             source=pe)
        b = bytearray(pe_b)
        struct.pack_into("<I", b, sect + 8, 0xFFFFFFF0)  # VirtualSize
        emit("pe-section-vsize-4g", bytes(b), "PE whose first section has VirtualSize = 0xfffffff0", source=pe)
    b = bytearray(pe_b)
    pe32p = struct.unpack_from("<H", b, opt)[0] == 0x20B
    dd = opt + (112 if pe32p else 96)
    for i in range(16):  # every data directory points past the end
        struct.pack_into("<II", b, dd + 8 * i, 0x7FFFFF00, 0x7FFFFFFF)
    emit("pe-datadirs-oob", bytes(b), "PE with all 16 data directories pointing out of the image", source=pe)
    b = bytearray(pe_b)
    struct.pack_into("<II", b, dd + 8 * 1, struct.unpack_from("<I", b, dd + 8 * 1)[0], 0x7FFFFFFF)
    emit("pe-import-dir-huge", bytes(b), "PE whose import directory size is 2 GiB", source=pe)

    # ELF: absurd program/section header counts and offsets, overlapping segments.
    b = bytearray(elf_b)
    struct.pack_into("<Q", b, 32, 0x7FFFFFFFFFFFFFF0)  # e_phoff
    emit("elf-phoff-oob", bytes(b), "ELF with e_phoff far past the end", source=elf)
    b = bytearray(elf_b)
    struct.pack_into("<H", b, 56, 0xFFFF)  # e_phnum
    emit("elf-phnum-65535", bytes(b), "ELF with e_phnum = 65535", source=elf)
    b = bytearray(elf_b)
    struct.pack_into("<H", b, 60, 0xFFFF)  # e_shnum
    struct.pack_into("<H", b, 62, 0xFFFE)  # e_shstrndx
    emit("elf-shnum-65535", bytes(b), "ELF with e_shnum = 65535 and a bad e_shstrndx", source=elf)
    b = bytearray(elf_b)
    struct.pack_into("<Q", b, 24, 0xFFFFFFFFFFFFFFF0)  # e_entry
    emit("elf-entry-oob", bytes(b), "ELF with e_entry outside every segment", source=elf)
    b = bytearray(elf_b)
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    loads = [i for i in range(phnum) if struct.unpack_from("<I", b, phoff + i * phent)[0] == 1]
    if len(loads) >= 2:
        a, c = loads[0], loads[1]
        # Copy the first LOAD's vaddr/offset into the second: overlapping segments.
        off_a = phoff + a * phent
        off_c = phoff + c * phent
        b[off_c + 8:off_c + 24] = b[off_a + 8:off_a + 24]
        emit("elf-overlap-loads", bytes(b), "ELF whose second PT_LOAD overlaps the first", source=elf)
        b = bytearray(elf_b)
        struct.pack_into("<QQ", b, off_c + 32, 0x7FFFFFFFFFFF, 0x7FFFFFFFFFFF)  # p_filesz, p_memsz
        emit("elf-load-huge", bytes(b), "ELF whose PT_LOAD claims 128 TiB of file and memory", source=elf)
        b = bytearray(elf_b)
        struct.pack_into("<QQ", b, off_c + 32, 0, 0x7FFFFFFFFFFF)  # memsz only
        emit("elf-bss-huge", bytes(b), "ELF whose PT_LOAD has a 128 TiB zero-fill (memsz)", source=elf)
    # Fat Mach-O with overlapping and out-of-range slices around a real ELF payload.
    fat = struct.pack(">II", 0xCAFEBABE, 3)
    fat += struct.pack(">IIIII", 0x0100000C, 0, 4096, 1 << 20, 12)
    fat += struct.pack(">IIIII", 0x01000007, 3, 4096, 1 << 20, 12)  # same range: overlap
    fat += struct.pack(">IIIII", 0x0100000C, 2, 0x7FFFFFF0, 0x7FFFFFF0, 12)  # out of range
    data = fat + bytes(4096 - len(fat)) + (open(macho["local_path"], "rb").read()[: 1 << 20] if macho else bytes(1 << 20))
    emit("fat-overlap", data, "fat Mach-O with two overlapping slices and one out of range")
    # Wasm and class files with absurd counts.
    emit("wasm-huge-section", b"\0asm\x01\0\0\0" + b"\x01\xff\xff\xff\xff\x0f" + bytes(64),
         "wasm whose first section claims 4 GiB")
    emit("class-huge-pool", b"\xca\xfe\xba\xbe\0\0\0\x34\xff\xff" + bytes(64),
         "JVM class with constant_pool_count 65535 and no entries")
    emit("dex-header-only", b"dex\n035\0" + bytes(104), "DEX header with zeroed tables")
    emit("zip-bomb-header", b"PK\x03\x04" + bytes(22) + b"\x05\0\0\0" + b"a.bin" + bytes(64),
         "zip local header with no central directory")

    manifest["files"] = entries + made
    json.dump(manifest, open(man_path, "w"), indent=1)
    print("hostile files", len(made), "total", len(manifest["files"]))


if __name__ == "__main__":
    main()

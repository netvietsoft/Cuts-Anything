"""Inputs for what batch 10 added, as a separate robustness manifest (run inside WSL).

    python3 -I add_batch10_inputs.py OUT MUTATE_PY TAG=DIR [TAG=DIR ...]

Copies every ELF, PE and Mach-O file found under each DIR (recursively, no
symlinks, distinct SHA-256) into OUT/files and writes OUT/manifest.json with
ids from 2000, so they never collide with the robustness-4 ids. The stratum
comes from the header, not from the directory: the processors batch 10 added
(RISC-V, PowerPC 32/64, MIPS by byte order, SPARC, SPARC V9, AVR, Xtensa) get
`b10-<arch>`; otherwise a file from a directory tagged `cpp` is `b10-cpp`,
and any other file with a `.debug_info` section is `b10-dwarf`. Files that
fit none of these are skipped.

Then hostile mutants of each new stratum (stratum `b10-hostile`): for up to
two sources per stratum (the median and the largest file up to 8 MiB), fixed
ELF header corruptions as make_hostile.py does for x86-64 (truncations,
e_phnum and e_shnum 65535, e_phoff past the end, a PT_LOAD of 128 TiB), in
the source's own byte order and class, and six mutants from the batch 10
fuzz mutator (MUTATE_PY: benchmarks/results/xrefhang-batch10/fuzz/mutate.py)
with a fixed seed. The source files are only read."""
import hashlib
import json
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from classify import HEAD, classify  # noqa: E402

NEW_ARCH = {"riscv": "riscv", "ppc": "ppc32", "ppc64": "ppc64", "sparc": "sparc", "sparcv9": "sparcv9",
            "sparc32plus": "sparc", "avr": "avr", "xtensa": "xtensa", "mips": "mips"}
NATIVE = ("elf", "pe", "macho", "macho-fat")
FIRST_ID = 2000


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def size_class(n):
    if n < 64 << 10:
        return "tiny"
    if n < 1 << 20:
        return "small"
    if n < 16 << 20:
        return "medium"
    return "large"


def stratum_of(info, data, tag):
    arch = info.get("arch")
    if info.get("format") == "elf" and arch in NEW_ARCH:
        name = NEW_ARCH[arch]
        if name == "mips":
            name = "mips-be" if data[5] == 2 else "mips-le"
        return "b10-" + name
    if tag == "cpp":
        return "b10-cpp"
    if b".debug_info" in data or b"__debug_info" in data:
        return "b10-dwarf"
    return None


def elf_mutants(b):
    """(name, bytes, reason) of fixed header corruptions, in the file's own class and byte order."""
    out = []
    if b[:4] != b"\x7fELF" or len(b) < 64:
        return out
    is64 = b[4] == 2
    e = "<" if b[5] == 1 else ">"
    for frac, label in ((0.0, "64b"), (0.01, "1pct"), (0.5, "half")):
        n = 64 if label == "64b" else max(64, int(len(b) * frac))
        out.append(("trunc-" + label, b[:n], "truncated to %d bytes" % n))
    if is64:
        phoff_at, phent_at, phnum_at, shnum_at, shstr_at, w = 32, 54, 56, 60, 62, "Q"
    else:
        phoff_at, phent_at, phnum_at, shnum_at, shstr_at, w = 28, 42, 44, 48, 50, "I"
    x = bytearray(b)
    struct.pack_into(e + "H", x, phnum_at, 0xFFFF)
    out.append(("phnum-65535", bytes(x), "e_phnum = 65535"))
    x = bytearray(b)
    struct.pack_into(e + "HH", x, shnum_at, 0xFFFF, 0xFFFE)
    out.append(("shnum-65535", bytes(x), "e_shnum = 65535 and a bad e_shstrndx"))
    x = bytearray(b)
    struct.pack_into(e + w, x, phoff_at, 0x7FFFFFF0)
    out.append(("phoff-oob", bytes(x), "e_phoff past the end of the file"))
    phoff = struct.unpack_from(e + w, b, phoff_at)[0]
    phent, phnum = struct.unpack_from(e + "HH", b, phent_at)
    for i in range(min(phnum, 64)):
        p = phoff + i * phent
        if p + phent > len(b) or struct.unpack_from(e + "I", b, p)[0] != 1:
            continue
        x = bytearray(b)
        if is64:
            struct.pack_into(e + "QQ", x, p + 32, 0x7FFFFFFFFFFF, 0x7FFFFFFFFFFF)
        else:
            struct.pack_into(e + "II", x, p + 16, 0x7FFFFFFF, 0x7FFFFFFF)
        out.append(("load-huge", bytes(x), "first PT_LOAD claims a huge file and memory size"))
        break
    return out


def main():
    out, mutate = sys.argv[1], sys.argv[2]
    specs = [s.split("=", 1) for s in sys.argv[3:]]
    files = os.path.join(out, "files")
    os.makedirs(files, exist_ok=True)
    entries, seen = [], set()

    def add(path, data, info, stratum, extra):
        digest = sha256(path)
        if digest in seen:
            return None
        seen.add(digest)
        i = FIRST_ID + len(entries)
        local = os.path.join(files, "%04d-%s" % (i, os.path.basename(path)[:80]))
        with open(local, "wb") as f:
            f.write(data)
        e = {"id": i, "stratum": stratum, "producer": "add_batch10_inputs.py", "local_path": local,
             "size": len(data), "size_class": size_class(len(data)), "sha256": digest,
             "format": info.get("format"), "arch": info.get("arch"), "features": info.get("features", []),
             "header": {}}
        e.update(extra)
        entries.append(e)
        return e

    for tag, root in specs:
        for dp, dns, fs in os.walk(root):
            dns.sort()
            for f in sorted(fs):
                p = os.path.join(dp, f)
                if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > (256 << 20):
                    continue
                data = open(p, "rb").read()
                info = classify(data[:HEAD], p)
                if info.get("format") not in NATIVE:
                    continue
                stratum = stratum_of(info, data, tag)
                if stratum:
                    add(p, data, info, stratum, {"source_path": p, "reason": "batch 10 input from %s" % tag})
    real = list(entries)
    by = {}
    for e in real:
        by.setdefault(e["stratum"], []).append(e)
    tmp = os.path.join(out, "mutants")
    os.makedirs(tmp, exist_ok=True)
    for stratum in sorted(by):
        pool = sorted((e for e in by[stratum] if e["size"] <= (8 << 20)), key=lambda e: e["size"])
        if not pool:
            continue
        sources = [pool[len(pool) // 2]] + ([pool[-1]] if len(pool) > 1 else [])
        for n, src in enumerate(sources):
            b = open(src["local_path"], "rb").read()
            made = elf_mutants(b)
            seed = 20261126 + 17 * len(entries)
            d = os.path.join(tmp, "%s-%d" % (stratum, n))
            subprocess.run([sys.executable, "-I", mutate, src["local_path"], d, "6", str(seed)], check=True,
                           stdout=subprocess.DEVNULL)
            for name in sorted(os.listdir(d)):
                if name != "mutations.tsv":
                    made.append(("fuzz-" + name.rsplit(".", 1)[-1], open(os.path.join(d, name), "rb").read(),
                                 "mutate.py seed %d: %s" % (seed, name)))
            for label, data, reason in made:
                p = os.path.join(d, "%s.%s" % (os.path.basename(src["local_path"]), label))
                with open(p, "wb") as f:
                    f.write(data)
                info = classify(data[:HEAD], p)
                add(p, data, info, "b10-hostile",
                    {"source_path": src["local_path"], "source_stratum": stratum, "hostile": True,
                     "reason": "%s of %s (id %d)" % (reason, stratum, src["id"])})
    json.dump({"files": entries}, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    counts = {}
    for e in entries:
        counts[e["stratum"]] = counts.get(e["stratum"], 0) + 1
    print(json.dumps(counts, indent=1), "total", len(entries))


if __name__ == "__main__":
    main()

"""Append relocatable-object, archive and unsupported-object inputs to a robustness manifest
(robustness-3 extras; run inside WSL).

    MINGW_ROOT=/path/to/mingw64 python3 -I add_objects.py CUTS ROBUSTNESS_DIR FIXTURES_DIR OUT_DIR

Real objects and archives are copied from the WSL toolchain, the winlibs MinGW tree and
the Rust toolchains; demo.c is compiled with clang for further targets; archive members are
materialized with `cuts materialize`; hostile variants are written in place.
Set WINDOWS_RUSTUP_HOME to the Windows .rustup directory to include its toolchain
files. When unset, the search uses RUSTUP_HOME or the current user's .rustup."""
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

z, robdir, fixtures, out = sys.argv[1:5]
mingw_root = os.environ.get("MINGW_ROOT")
if not mingw_root:
    raise SystemExit("Set MINGW_ROOT to the WinLibs MinGW-w64 installation directory")
rustup_home = os.environ.get(
    "WINDOWS_RUSTUP_HOME", os.environ.get("RUSTUP_HOME", os.path.expanduser("~/.rustup"))
)
sys.path.insert(0, robdir)
from classify import classify  # noqa: E402

man_path = os.path.join(out, "manifest.json")
manifest = json.load(open(man_path))
files = [e for e in manifest["files"] if not e["stratum"].startswith("extra-")]
xdir = os.path.join(out, "extra")
shutil.rmtree(xdir, ignore_errors=True)
os.makedirs(xdir)
scratch = os.path.join(out, "extra-build")
shutil.rmtree(scratch, ignore_errors=True)
os.makedirs(scratch)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt_of(path):
    with open(path, "rb") as f:
        b = f.read(1 << 16)
    info = classify(b, path)
    if info.get("format") == "other" and len(b) >= 20:
        machine = struct.unpack_from("<H", b, 0)[0]
        coff = {0x8664: "x86_64", 0xaa64: "aarch64", 0x14c: "x86", 0x1c4: "arm32", 0xa641: "arm64ec"}
        if machine in coff:
            info = {"format": "coff", "arch": coff[machine], "features": ["relocatable"]}
        elif b[:4] == b"\0\0\xff\xff":
            info = {"format": "coff-bigobj-or-import", "arch": None, "features": []}
        elif b[:4] == b"BC\xc0\xde":
            info = {"format": "llvm-bitcode", "arch": None, "features": []}
    return info


def add(stratum, producer, reason, src, data=None, name=None, hostile=False):
    name = name or os.path.basename(src)
    local = os.path.join(xdir, "%04d-%s" % (len(files), name[:80]))
    if data is not None:
        open(local, "wb").write(data)
    else:
        shutil.copyfile(src, local)
    info = fmt_of(local)
    size = os.path.getsize(local)
    e = {"id": len(files), "stratum": stratum, "producer": producer, "reason": reason,
         "source_path": src, "local_path": local, "size": size, "size_class": "extra",
         "sha256": sha256(local), "format": info.get("format"),
         # A relocatable object's architecture is checked only for native formats.
         "arch": info.get("arch") if info.get("format") in ("pe", "elf", "macho") else None,
         "features": info.get("features", []), "header": {}}
    if hostile:
        e["hostile"] = True
    files.append(e)
    return local


# 1. The formats track's own fixtures.
for p in sorted(glob.glob(os.path.join(fixtures, "*"))):
    if p.endswith((".o", ".obj", ".a", ".lib")):
        add("extra-fixture", "tests/fixtures/relocatable/build.sh", "formats-track fixture", p)

# 2. Real Linux objects and archives.
gcc = sorted(glob.glob("/usr/lib/gcc/x86_64-linux-gnu/*/"))[-1]
for p in ["/usr/lib/x86_64-linux-gnu/%s.o" % n for n in ("crt1", "Scrt1", "crti", "crtn", "gcrt1", "rcrt1",
                                                          "Mcrt1")] + \
        [gcc + n for n in ("crtbegin.o", "crtbeginS.o", "crtbeginT.o", "crtend.o", "crtendS.o", "crtfastmath.o",
                           "libasan_preinit.o")]:
    if os.path.exists(p):
        add("extra-elf-object", "GCC/glibc (Ubuntu)", "x86-64 ELF relocatable object from the toolchain", p)
for p in ["/usr/lib/x86_64-linux-gnu/%s" % n for n in ("libc_nonshared.a", "libc.a", "libbz2.a", "libc++.a",
                                                       "libanl.a", "libdl.a")] + \
        [gcc + n for n in ("libgcc.a", "libgcov.a", "libasan.a")]:
    if os.path.exists(p):
        add("extra-ar-archive", "GCC/glibc (Ubuntu)", "GNU ar archive of ELF objects", p)

# 3. Windows (MinGW, Rust).
mingw_lib = os.path.join(mingw_root, "x86_64-w64-mingw32", "lib")
for n in ("crt2.o", "dllcrt2.o", "CRT_glob.o", "binmode.o", "default-manifest.o", "crtbegin.o", "gcrt2.o"):
    add("extra-coff-object", "MinGW-w64 (winlibs)", "x86-64 COFF object", os.path.join(mingw_lib, n))
mingw_archives = [
    os.path.join(mingw_lib, n) for n in ("libkernel32.a", "libntdll.a", "libmsvcrt.a", "libmingwex.a",
                                        "libmingw32.a", "libucrt.a")
]
mingw_archives += glob.glob(os.path.join(mingw_root, "lib/gcc/x86_64-w64-mingw32/*/libgcc.a"))[:1]
mingw_archives += glob.glob(os.path.join(mingw_lib, "libstdc++.a"))[:1]
mingw_archives += glob.glob(os.path.join(mingw_root, "lib/libstdc++.a"))[:1]
for p in mingw_archives:
    if os.path.exists(p):
        add("extra-ar-archive", "MinGW-w64 (winlibs)", "COFF ar archive or import library", p)
for pat in ("stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/lib/liballoc-*.rlib",
            "stable-x86_64-pc-windows-msvc/lib/rustlib/x86_64-pc-windows-msvc/lib/libcore-*.rlib",
            "stable-x86_64-pc-windows-msvc/lib/rustlib/x86_64-pc-windows-msvc/lib/std-*.dll.lib",
            "stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/lib/self-contained/crt2.o"):
    for p in glob.glob(os.path.join(rustup_home, "toolchains", pat))[:1]:
        add("extra-ar-archive" if not p.endswith(".o") else "extra-coff-object", "rustc",
            "Rust toolchain library (rlib, import library or CRT object)", p)

# 4. Members materialized with cuts.
mdir = os.path.join(scratch, "members")
os.makedirs(mdir)
for e in list(files):
    if e["stratum"] != "extra-ar-archive":
        continue
    doc = json.loads(subprocess.run([z, "inspect", e["local_path"], "--limit", "1"], capture_output=True,
                                    text=True).stdout or "{}")
    total = ((doc.get("ar_archive") or {}).get("total_members")) or 0
    if total < 2:
        continue
    for idx in sorted({2, total // 2, total - 1}):
        if idx >= total:
            continue
        p = subprocess.run([z, "materialize", e["local_path"], str(idx), "--output-dir", mdir],
                           capture_output=True, text=True)
        try:
            m = json.loads(p.stdout)
        except ValueError:
            continue
        if p.returncode == 0 and m.get("path") and os.path.exists(m["path"]):
            add("extra-ar-member", "cuts materialize", "member %d of %s" % (idx, os.path.basename(e["source_path"])),
                m["path"], name=os.path.basename(e["source_path"]) + "-m%d-" % idx + os.path.basename(m["path"]))

# 5. demo.c compiled for more targets (supported and explicitly unsupported).
demo = os.path.join(fixtures, "demo.c")
targets = [
    ("x86_64-linux-gnu", ["-O2", "-fPIC", "-g", "-ffunction-sections"], "elf x86-64 -g -ffunction-sections"),
    ("x86_64-linux-gnu", ["-O0", "-fno-pic", "-mcmodel=large"], "elf x86-64 large code model"),
    ("aarch64-linux-gnu", ["-O2", "-g"], "elf aarch64 -g"),
    ("aarch64_be-linux-gnu", ["-O2"], "elf aarch64 big-endian"),
    ("i386-linux-gnu", ["-O2"], "elf i386 (unsupported object)"),
    ("armv7-linux-gnueabihf", ["-O2"], "elf arm32 (unsupported object)"),
    ("riscv64-linux-gnu", ["-O2"], "elf riscv64 (unsupported object)"),
    ("powerpc64le-linux-gnu", ["-O2"], "elf ppc64le (unsupported object)"),
    ("x86_64-pc-windows-msvc", ["-O2", "-g", "-gcodeview"], "coff x86-64 with CodeView"),
    ("x86_64-w64-mingw32", ["-O2", "-Wa,-mbig-obj"], "coff x86-64 bigobj"),
    ("aarch64-pc-windows-msvc", ["-O2"], "coff arm64"),
    ("arm64ec-pc-windows-msvc", ["-O2"], "coff arm64ec"),
    ("i686-pc-windows-msvc", ["-O2"], "coff i386 (unsupported object)"),
    ("thumbv7-pc-windows-msvc", ["-O2"], "coff armnt (unsupported object)"),
    ("x86_64-apple-macos11", ["-O2"], "mach-o x86-64 MH_OBJECT"),
    ("arm64-apple-ios15", ["-O2"], "mach-o arm64 MH_OBJECT"),
    ("x86_64-linux-gnu", ["-O2", "-flto"], "LLVM bitcode object (-flto)"),
]
built = []
for i, (t, flags, why) in enumerate(targets):
    o = os.path.join(scratch, "demo-%d-%s.o" % (i, t))
    p = subprocess.run(["clang", "--target=" + t, "-c", demo, "-o", o, *flags], capture_output=True, text=True)
    if p.returncode == 0:
        built.append(add("extra-cross-object", "clang 18 " + " ".join(["--target=" + t] + flags), why, o))
    else:
        print("clang failed", t, p.stderr[-200:])
# An ar of mixed-architecture cross objects and a thin archive.
mixed = os.path.join(scratch, "libmixed.a")
subprocess.run(["llvm-ar", "rcs", mixed, *built[:8]], check=True)
add("extra-ar-archive", "llvm-ar rcs", "archive of mixed-architecture ELF objects", mixed)
thin = os.path.join(scratch, "libthin.a")
subprocess.run(["ar", "rcT", thin, *built[:2]], check=True)
add("extra-ar-archive", "ar rcT", "GNU thin archive", thin)

# 6. Hostile relocatable objects and archives.
H = "extra-hostile"


def hostile(name, data, why, src):
    add(H, "rob3_extras.py", why, src, data=data, name=name, hostile=True)


elf_src = os.path.join(fixtures, "module-x86_64.o")
elf = bytearray(open(elf_src, "rb").read())
shoff = struct.unpack_from("<Q", elf, 40)[0]
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 58)
secs = []
for i in range(shnum):
    o = shoff + i * shentsize
    name, typ, flags, addr, off, size, link, info, align, ent = struct.unpack_from("<IIQQQQIIQQ", elf, o)
    secs.append(dict(i=i, o=o, type=typ, off=off, size=size, link=link, info=info, ent=ent))
rela = [s for s in secs if s["type"] == 4]
symtab = [s for s in secs if s["type"] == 2][0]


def patch(fmt, off, *vals):
    b = bytearray(elf)
    struct.pack_into(fmt, b, off, *vals)
    return bytes(b)


hostile("elf-rel-trunc-half.o", bytes(elf[:len(elf) // 2]), "ET_REL truncated to half (section headers lost)",
        elf_src)
hostile("elf-rel-trunc-before-rela.o", bytes(elf[:rela[0]["off"] + 8]), "ET_REL truncated inside a RELA table",
        elf_src)
hostile("elf-rel-shnum-max.o", patch("<H", 60, 0xffff), "ET_REL e_shnum 0xffff", elf_src)
hostile("elf-rel-rela-size-huge.o", patch("<Q", rela[0]["o"] + 32, 1 << 40),
        "RELA section sh_size 1 TiB", elf_src)
hostile("elf-rel-rela-sym-huge.o", patch("<Q", rela[0]["off"] + 8, (0x7fffffff << 32) | 2),
        "relocation symbol index 0x7fffffff", elf_src)
hostile("elf-rel-rela-offset-huge.o", patch("<Q", rela[0]["off"], 0xfffffffffff0),
        "relocation r_offset far past its section", elf_src)
hostile("elf-rel-rela-info-self.o", patch("<I", rela[0]["o"] + 44, rela[0]["i"]),
        "RELA sh_info points at the RELA section itself", elf_src)
hostile("elf-rel-symtab-link-bad.o", patch("<I", symtab["o"] + 40, 0xfffe),
        "symtab sh_link out of range", elf_src)
hostile("elf-rel-symtab-entsize-zero.o", patch("<Q", symtab["o"] + 56, 0),
        "symtab sh_entsize 0", elf_src)
text = [s for s in secs if s["type"] == 1 and s["size"]][0]
hostile("elf-rel-text-size-huge.o", patch("<Q", text["o"] + 32, 1 << 44), ".text sh_size 16 TiB (layout bomb)",
        elf_src)
nb = bytearray(elf)
struct.pack_into("<I", nb, text["o"] + 4, 8)
struct.pack_into("<Q", nb, text["o"] + 32, 1 << 46)
hostile("elf-rel-nobits-huge.o", bytes(nb), ".text turned into SHT_NOBITS of 64 TiB", elf_src)
hostile("elf-rel-align-huge.o", patch("<Q", text["o"] + 48, 1 << 62), ".text sh_addralign 2^62", elf_src)
many = bytearray(elf)
# A symbol table claiming 10M symbols.
struct.pack_into("<Q", many, symtab["o"] + 32, 24 * 10_000_000)
hostile("elf-rel-symtab-10m.o", bytes(many), "symtab sh_size claims 10M symbols", elf_src)

coff_src = os.path.join(fixtures, "demo-msvc-x86_64.obj")
coff = bytearray(open(coff_src, "rb").read())
nsec = struct.unpack_from("<H", coff, 2)[0]
symptr, nsym = struct.unpack_from("<II", coff, 8)


def cpatch(fmt, off, *vals):
    b = bytearray(coff)
    struct.pack_into(fmt, b, off, *vals)
    return bytes(b)


sec0 = 20
textsec = None
for i in range(nsec):
    o = 20 + i * 40
    if coff[o:o + 5] == b".text":
        textsec = o
        break
hostile("coff-trunc-half.obj", bytes(coff[:len(coff) // 2]), "COFF object truncated to half", coff_src)
hostile("coff-nsections-max.obj", cpatch("<H", 2, 0xffff), "COFF NumberOfSections 0xffff", coff_src)
hostile("coff-symptr-past-end.obj", cpatch("<I", 8, 0x7ffffff0), "COFF PointerToSymbolTable past end", coff_src)
hostile("coff-nsyms-huge.obj", cpatch("<I", 12, 0x0fffffff), "COFF NumberOfSymbols 0x0fffffff", coff_src)
hostile("coff-nrelocs-max.obj", cpatch("<H", textsec + 32, 0xffff), ".text NumberOfRelocations 0xffff", coff_src)
hostile("coff-relocptr-past-end.obj", cpatch("<I", textsec + 24, 0x7ffffff0), ".text PointerToRelocations past end",
        coff_src)
hostile("coff-rawsize-huge.obj", cpatch("<I", textsec + 16, 0xfffffff0), ".text SizeOfRawData 4 GiB", coff_src)
cb = bytearray(coff)
struct.pack_into("<II", cb, textsec + 16, 0xfffffff0, 0)
struct.pack_into("<I", cb, textsec + 36, 0xC0000080)
hostile("coff-bss-huge.obj", bytes(cb), ".text made uninitialized data of 4 GiB", coff_src)

ar_src = os.path.join(fixtures, "libdemo.a")
ar = open(ar_src, "rb").read()


def ar_member(name, data, size_field=None):
    hdr = name.ljust(16)[:16] + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "644".ljust(8)
    hdr = hdr.encode() + (size_field or str(len(data))).ljust(10)[:10].encode() + b"`\n"
    body = data + (b"\n" if len(data) % 2 else b"")
    return hdr + body


obj = open(os.path.join(fixtures, "module-x86_64.o"), "rb").read()
hostile("ar-empty.a", b"!<arch>\n", "ar archive with no members", ar_src)
hostile("ar-trunc-half.a", ar[:len(ar) // 2], "ar archive truncated mid-member", ar_src)
hostile("ar-size-huge.a", b"!<arch>\n" + ar_member("m.o/", obj, "9999999999"), "ar member size 9999999999",
        ar_src)
hostile("ar-size-nonnumeric.a", b"!<arch>\n" + ar_member("m.o/", obj, "12ab"), "ar member size not numeric",
        ar_src)
hostile("ar-longname-past-end.a", b"!<arch>\n" + ar_member("//", b"x.o/\n") + ar_member("/99999999", obj),
        "ar long-name offset past the table", ar_src)
hostile("ar-200k-members.a", b"!<arch>\n" + ar_member("e.o/", b"") * 200_000, "ar archive of 200,000 empty members",
        ar_src)
hostile("ar-symindex-huge.a", b"!<arch>\n" + ar_member("/", struct.pack(">I", 0x7fffffff) + b"\0" * 8) +
        ar_member("m.o/", obj), "GNU symbol index claims 2^31 symbols", ar_src)
hostile("ar-bad-fmag.a", b"!<arch>\n" + ar_member("m.o/", obj)[:58] + b"XX" + ar_member("m.o/", obj)[60:],
        "ar member header terminator corrupted", ar_src)
hostile("ar-nested.a", b"!<arch>\n" + ar_member("inner.a/", ar), "ar archive whose member is an ar archive",
        ar_src)
hostile("ar-thin-abs.a", b"!<thin>\n" + ar_member("/", b"\0\0\0\0") + ar_member("//", b"/etc/passwd/\n") +
        ar_member("/0", b"", str(1024)), "thin archive naming an absolute path", ar_src)

manifest["files"] = files
manifest["count"] = len(files)
json.dump(manifest, open(man_path, "w"), indent=1)
print("extras", sum(1 for e in files if e["stratum"].startswith("extra-")), "total", len(files))

"""Header classification for the robustness corpus.

Reads only the first bytes of a file (bounded) and reports format, architecture
and a few loader features from the on-disk structures as the format
specifications define them (PE/COFF, ELF gABI, Mach-O loader.h, JVM class file,
WebAssembly, DEX). It is independent of cuts: the sweep runner compares
cuts's answers with these values to find silent errors such as a wrong
architecture."""
import struct

HEAD = 1 << 16  # bytes read per file

PE_MACHINES = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "aarch64", 0x1C4: "arm32",
               0xA641: "arm64ec", 0xA64E: "arm64x", 0x200: "ia64", 0x1C0: "arm32"}
ELF_MACHINES = {3: "x86", 62: "x86_64", 183: "aarch64", 40: "arm32", 8: "mips",
                20: "ppc", 21: "ppc64", 243: "riscv", 2: "sparc", 22: "s390", 247: "bpf",
                # Batch 10 processors (robustness-6): EM_MIPS_RS3_LE, EM_SPARC32PLUS,
                # EM_SPARCV9, EM_AVR, EM_XTENSA.
                10: "mips", 18: "sparc32plus", 43: "sparcv9", 83: "avr", 94: "xtensa"}
MACHO_CPUS = {7: "x86", 0x01000007: "x86_64", 12: "arm32", 0x0100000C: "aarch64",
              0x0200000C: "aarch64_32", 18: "ppc", 0x01000012: "ppc64"}


def u16(b, o, e="<"):
    return struct.unpack_from(e + "H", b, o)[0] if o + 2 <= len(b) else None


def u32(b, o, e="<"):
    return struct.unpack_from(e + "I", b, o)[0] if o + 4 <= len(b) else None


def u64(b, o, e="<"):
    return struct.unpack_from(e + "Q", b, o)[0] if o + 8 <= len(b) else None


def classify_pe(b):
    info = {"format": "pe"}
    lfanew = u32(b, 0x3C)
    if lfanew is None or lfanew + 24 > len(b) or b[lfanew:lfanew + 4] != b"PE\0\0":
        info.update(format="mz", arch=None)
        return info
    machine = u16(b, lfanew + 4)
    nsect = u16(b, lfanew + 6)
    opt_size = u16(b, lfanew + 20)
    chars = u16(b, lfanew + 22)
    info["arch"] = PE_MACHINES.get(machine, "pe-machine-0x%x" % machine)
    info["dll"] = bool(chars & 0x2000)
    opt = lfanew + 24
    magic = u16(b, opt)
    features = []
    if magic in (0x10B, 0x20B):
        pe32p = magic == 0x20B
        info["pe32plus"] = pe32p
        sub = u16(b, opt + 68)
        info["subsystem"] = sub
        dllc = u16(b, opt + 70)
        if dllc is not None:
            if dllc & 0x4000:
                features.append("cfg")
            if dllc & 0x0040:
                features.append("dynamic_base")
            if dllc & 0x0100:
                features.append("nx")
        dd = opt + (112 if pe32p else 96)
        ndd = u32(b, dd - 4) or 0

        def ddir(i):
            if i >= ndd:
                return (0, 0)
            return (u32(b, dd + 8 * i) or 0, u32(b, dd + 8 * i + 4) or 0)
        if ddir(14)[1]:
            features.append("clr")
        if ddir(9)[1]:
            features.append("tls")
        if ddir(13)[1]:
            features.append("delay_load")
        if ddir(10)[1]:
            features.append("load_config")
        if ddir(4)[1]:
            features.append("authenticode")
        if ddir(5)[1] == 0:
            features.append("no_relocs")
        if machine in (0x8664, 0xAA64) and ddir(3)[1] == 0:
            features.append("no_pdata")
        if ddir(0)[1]:
            features.append("exports")
        if sub == 1:
            features.append("native_subsystem")
        # Section names: packer hints, and the code section size.
        sect = opt + opt_size
        names, code_bytes = [], 0
        for i in range(min(nsect or 0, 96)):
            o = sect + 40 * i
            if o + 40 > len(b):
                break
            name = b[o:o + 8].rstrip(b"\0").decode("latin-1")
            names.append(name)
            ch = u32(b, o + 36) or 0
            if ch & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                code_bytes += u32(b, o + 16) or 0  # SizeOfRawData
        info["sections"] = names[:32]
        info["code_bytes"] = code_bytes
        if any(n.upper().startswith("UPX") for n in names):
            features.append("upx")
        if any(n in (".go.buildinfo", ".symtab") for n in names) or b.find(b"Go build ID:") >= 0:
            features.append("go")
    info["features"] = features
    return info


def classify_elf(b):
    info = {"format": "elf"}
    cls, data = b[4], b[5]
    e = "<" if data == 1 else ">"
    info["bits"] = 64 if cls == 2 else 32
    etype = u16(b, 16, e)
    machine = u16(b, 18, e)
    info["arch"] = ELF_MACHINES.get(machine, "elf-machine-%s" % machine)
    info["elf_type"] = {1: "rel", 2: "exec", 3: "dyn", 4: "core"}.get(etype, str(etype))
    features = []
    if cls == 2:
        phoff, shoff = u64(b, 32, e), u64(b, 40, e)
        phentsize, phnum = u16(b, 54, e), u16(b, 56, e)
    else:
        phoff, shoff = u32(b, 28, e), u32(b, 32, e)
        phentsize, phnum = u16(b, 42, e), u16(b, 44, e)
    interp = dynamic = False
    if phoff and phentsize and phnum:
        for i in range(min(phnum, 64)):
            o = phoff + i * phentsize
            t = u32(b, o, e)
            if t is None:
                break
            if t == 3:
                interp = True
            if t == 2:
                dynamic = True
    if etype == 2 and not interp and not dynamic:
        features.append("static")
    if etype == 3 and interp:
        features.append("pie")
    if etype == 2:
        features.append("non_pie")
    if etype == 1:
        features.append("relocatable")
    info["shoff"] = shoff
    info["features"] = features
    return info


def classify_macho(b):
    magic = b[:4]
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        e = "<"
    else:
        e = ">"
    cpu = u32(b, 4, e)
    sub = u32(b, 8, e)
    ftype = u32(b, 12, e)
    info = {"format": "macho", "arch": MACHO_CPUS.get(cpu, "macho-cpu-0x%x" % (cpu or 0))}
    if cpu == 0x0100000C and sub is not None and (sub & 0xFF) == 2:
        info["arch"] = "aarch64e"
    info["macho_type"] = {1: "object", 2: "execute", 6: "dylib", 8: "bundle", 11: "kext_bundle",
                          12: "fileset", 7: "dylinker", 10: "dsym"}.get(ftype, str(ftype))
    info["features"] = []
    return info


def classify(b, path=""):
    """Return a dict with at least format and arch for the header bytes `b`."""
    if len(b) == 0:
        return {"format": "empty", "arch": None, "features": []}
    if b[:2] == b"MZ":
        return classify_pe(b)
    if b[:4] == b"\x7fELF" and len(b) >= 52:
        return classify_elf(b)
    if b[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return classify_macho(b)
    if b[:4] == b"\xca\xfe\xba\xbe":
        nfat = u32(b, 4, ">")
        if nfat is not None and 0 < nfat < 32:
            arches = []
            for i in range(nfat):
                cpu = u32(b, 8 + 20 * i, ">")
                arches.append(MACHO_CPUS.get(cpu, "0x%x" % (cpu or 0)))
            return {"format": "macho-fat", "arch": "+".join(arches), "features": ["fat"]}
        return {"format": "jvm-class", "arch": "jvm", "features": []}
    if b[:4] == b"PK\x03\x04":
        kind = "jar" if path.endswith((".jar", ".war")) else ("apk" if path.endswith(".apk") else "zip")
        return {"format": kind, "arch": "jvm" if kind == "jar" else None, "features": []}
    if b[:4] == b"\0asm":
        return {"format": "wasm", "arch": "wasm", "features": []}
    if b[:4] == b"dex\n":
        return {"format": "dex", "arch": "dalvik", "features": []}
    if b[:7] == b"!<arch>":
        return {"format": "ar", "arch": None, "features": []}
    if b[:2] == b"#!":
        return {"format": "script", "arch": None, "features": []}
    return {"format": "other", "arch": None, "features": []}

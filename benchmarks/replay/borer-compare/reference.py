"""Independent reference answers for metric 6 (xrefs_to, callers, find_by_string).

Neither tool under test computes these. The gate derives them itself from the binary:

- instructions: a linear disassembly of every code section by a third tool, GNU objdump
  for x86-64 ELF and llvm-objdump for everything else (llvm-objdump 18 prints nothing
  for some stripped x86-64 ELF files);
- function ownership: the image's own metadata, read here with the Python standard
  library or binutils: PE .pdata rows, with x64 chained unwind records followed to the
  function they continue; ELF .eh_frame FDE ranges (readelf -wf) and FUNC symbols;
  Mach-O LC_FUNCTION_STARTS and symbols (llvm-objdump);
- strings: every occurrence of the query bytes (UTF-8, and UTF-16LE for PE) in
  allocated, non-code sections, the C string around it, and one level of pointers to it
  (a data word equal to the string address: a selector reference, a pointer table entry
  or a Go string header; in a CFString section also the start of the CFString 16 bytes
  before that word).

Rules, applied identically to both tools:

- xrefs_to T: every site where the disassembly has a direct call or jump to T must be
  listed. A listed site where the disassembly decodes a direct branch to another target
  contradicts the reference. A tool that says its list is cut short must list every
  reference site it can (min(reference, listed) matches).
- callers T: every direct call site to T must be covered by a listed caller. A caller
  covers a site when its entry is the metadata function holding the site (or a function
  that function's unwind chain names), or when its entry is at or below the site and no
  metadata function starts between them.
- find_by_string S: every code site that references S (directly, or through one pointer)
  must be covered by a listed function under the same rule; with no such site the
  reference cannot judge and both tools only need a non-empty answer.

Linear disassembly can misread data in code and the metadata can be incomplete, so the
reference is itself inferred. It is recorded beside each verdict."""
import bisect
import re
import struct
import subprocess

HEX = re.compile(r"(?:0x)?([0-9a-f]+)")
LINE = re.compile(r"^\s*([0-9a-f]+):\s+(.*)$")
PREFIXES = {"bnd", "notrack", "lock", "rep", "repz", "repe", "repnz", "repne", "data16", "cs", "ds", "addr32"}
ARM_BRANCH = re.compile(r"^(b|bl|b\.[a-z]+|cbz|cbnz|tbz|tbnz)$")
WINDOW = 1 << 20  # largest distance between an entry and a site it may cover


# ------------------------------------------------------------ file layout

def sections(data):
    """(name, address, size, file offset, code, allocated) per section, the image base,
    the format and the machine."""
    if data[:4] == b"\x7fELF":
        return elf_sections(data)
    if data[:2] == b"MZ":
        return pe_sections(data)
    if data[:4] in (b"\xcf\xfa\xed\xfe",):
        return macho_sections(data)
    raise ValueError("unsupported file format")


def elf_sections(data):
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    machine = struct.unpack_from("<H", data, 0x12)[0]
    size, count, names = struct.unpack_from("<HHH", data, 0x3a)
    rows = []
    for i in range(count):
        o = shoff + i * size
        name, kind, flags, addr, off, length = struct.unpack_from("<IIQQQQ", data, o)
        rows.append([name, addr, length, off, bool(flags & 4), bool(flags & 2) and kind != 8])
    strtab = rows[names][3]
    for row in rows:
        end = data.index(b"\0", strtab + row[0])
        row[0] = data[strtab + row[0]:end].decode("latin-1")
    return [tuple(r) for r in rows], 0, "elf", "aarch64" if machine == 183 else "x86-64"


def pe_sections(data):
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    machine, count = struct.unpack_from("<HH", data, pe + 4)
    optional = struct.unpack_from("<H", data, pe + 20)[0]
    base = struct.unpack_from("<Q", data, pe + 24 + 24)[0]
    rows = []
    for i in range(count):
        o = pe + 24 + optional + 40 * i
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize, rva, rsize, roff = struct.unpack_from("<IIII", data, o + 8)
        flags = struct.unpack_from("<I", data, o + 36)[0]
        rows.append((name, base + rva, min(vsize or rsize, rsize), roff, bool(flags & 0x20000000), True))
    return rows, base, "pe", "aarch64" if machine == 0xaa64 else "x86-64"


def macho_sections(data):
    ncmds = struct.unpack_from("<I", data, 16)[0]
    at, rows, base = 32, [], None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, at)
        if cmd == 0x19:
            segname = data[at + 8:at + 24].rstrip(b"\0").decode("latin-1")
            vmaddr = struct.unpack_from("<Q", data, at + 24)[0]
            nsects = struct.unpack_from("<I", data, at + 64)[0]
            if segname == "__TEXT":
                base = vmaddr
            for i in range(nsects):
                o = at + 72 + 80 * i
                name = data[o:o + 16].rstrip(b"\0").decode("latin-1")
                addr, length, off = struct.unpack_from("<QQI", data, o + 32)
                flags = struct.unpack_from("<I", data, o + 64)[0]
                zerofill = (flags & 0xff) in (1, 0xc, 0x12)
                rows.append((f"{segname},{name}", addr, length, off,
                             bool(flags & 0x80000400), not zerofill and segname != "__PAGEZERO"))
        at += size
    return rows, base or 0, "macho", "aarch64"


# ------------------------------------------------------------ function ownership

def pe_owners(data, base, sections_):
    """Sorted .pdata rows (begin, end, chain) where chain lists the entries the row's
    chained unwind records name, nearest first."""
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    optional = pe + 24
    rva, size = struct.unpack_from("<II", data, optional + 112 + 3 * 8)

    def offset(address):
        for _, start, length, off, _, _ in sections_:
            if start <= address < start + length:
                return off + address - start
        return None

    o = offset(base + rva)
    rows = []
    if o is None:
        return rows
    for i in range(size // 12):
        begin, end, unwind = struct.unpack_from("<III", data, o + 12 * i)
        chain, seen = [], set()
        while not unwind & 1 and unwind not in seen and len(chain) < 32:
            seen.add(unwind)
            u = offset(base + unwind)
            if u is None or not (data[u] >> 3) & 4:
                break
            codes = (data[u + 2] + 1) & ~1
            parent, _, unwind = struct.unpack_from("<III", data, u + 4 + 2 * codes)
            chain.append(base + parent)
        rows.append((base + begin, base + end, chain))
    rows.sort()
    return rows


def elf_owners(path):
    """Sorted (begin, end) ranges from .eh_frame FDEs and sized FUNC symbols."""
    ranges = set()
    frames = subprocess.run(["readelf", "-wf", path], capture_output=True, text=True).stdout
    for begin, end in re.findall(r"FDE cie=\S+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", frames):
        if int(end, 16) > int(begin, 16):
            ranges.add((int(begin, 16), int(end, 16)))
    symbols = subprocess.run(["readelf", "-Ws", path], capture_output=True, text=True).stdout
    for value, size in re.findall(r"^\s*\d+: ([0-9a-f]+)\s+(\d+) FUNC\s", symbols, re.M):
        if int(size) and int(value, 16):
            ranges.add((int(value, 16), int(value, 16) + int(size)))
    return sorted(ranges)


def macho_starts(path):
    starts = set()
    listed = subprocess.run(["llvm-objdump", "--macho", "--function-starts", path],
                            capture_output=True, text=True).stdout
    starts.update(int(x, 16) for x in re.findall(r"^([0-9a-f]{8,16})\b", listed, re.M))
    symbols = subprocess.run(["llvm-objdump", "--syms", path], capture_output=True, text=True).stdout
    for value, section in re.findall(r"^([0-9a-f]{16}) .{7} (__TEXT,__text)\s", symbols, re.M):
        if int(value, 16):
            starts.add(int(value, 16))
    return sorted(starts)


class Ownership:
    """Which function entries may own a code site, from metadata alone."""

    def __init__(self, path, data, fmt, base, sections_):
        self.ranges, self.chains, self.starts = [], {}, []
        if fmt == "pe":
            rows = pe_owners(data, base, sections_)
            self.ranges = [(b, e) for b, e, _ in rows]
            self.chains = {b: chain for b, _, chain in rows}
            self.basis = "PE .pdata rows and their x64 chained unwind records"
        elif fmt == "elf":
            self.ranges = elf_owners(path)
            self.basis = "ELF .eh_frame FDE ranges and sized FUNC symbols"
        else:
            self.starts = macho_starts(path)
            self.basis = "Mach-O LC_FUNCTION_STARTS and __text symbols"
        self.range_starts = [b for b, _ in self.ranges]
        self.meta_starts = sorted(set(self.range_starts) | set(self.starts))
        self.jumps, self.jump_targets, self.called = [], [], set()

    def learn_branches(self, jumps, called):
        """Direct jumps (target, source) and call targets from the disassembly, so a
        split-out block with a metadata range of its own (an ELF `.cold` FDE) is tied to
        the one function that jumps into it."""
        self.jumps = sorted(jumps)
        self.jump_targets = [t for t, _ in self.jumps]
        self.called = called

    def range_of(self, site):
        i = bisect.bisect_right(self.range_starts, site) - 1
        while i >= 0 and site - self.range_starts[i] <= WINDOW:
            begin, end = self.ranges[i]
            if begin <= site < end:
                return begin, end
            i -= 1
        return None

    def fragment_parents(self, begin, end):
        """The functions a range was split from: nothing calls its entry and every
        direct jump into it from outside comes from a metadata function (more than one
        when a linker folded identical blocks). At most eight."""
        if begin in self.called or self.chains.get(begin):
            return []
        lo = bisect.bisect_left(self.jump_targets, begin)
        hi = bisect.bisect_left(self.jump_targets, end)
        parents = set()
        for _, source in self.jumps[lo:hi]:
            if begin <= source < end:
                continue
            owner = self.range_of(source)
            parents.add(owner[0] if owner else None)
        return sorted(parents)[:8] if parents and None not in parents else []

    def owners(self, site):
        """The entries that own `site` by metadata: the innermost declared range and the
        functions its unwind chain names, or the nearest declared start below it."""
        found = []
        holder = self.range_of(site)
        if holder:
            found = [holder[0], *self.chains.get(holder[0], [])]
            if len(found) == 1:
                found += self.fragment_parents(*holder)
        if not found and self.starts:
            j = bisect.bisect_right(self.starts, site) - 1
            if j >= 0:
                found = [self.starts[j]]
        return found

    def covers(self, entry, site):
        """True when a function starting at `entry` may own `site` (see the module rule)."""
        if entry in self.owners(site):
            return True
        if not entry <= site or site - entry > WINDOW:
            return False
        i = bisect.bisect_right(self.meta_starts, entry)
        return i >= len(self.meta_starts) or self.meta_starts[i] > site


# ------------------------------------------------------------ disassembly scan

def disassembler(path, fmt, arch):
    if fmt == "elf" and arch == "x86-64":
        return ["objdump", "-d", "--no-show-raw-insn", "-w", path]
    return ["llvm-objdump", "-d", "--no-show-raw-insn", path]


def scan(path, fmt, arch, target, string_targets, probe_sites):
    """One pass over the disassembly. Returns direct branch sites to `target` (call or
    jump), code sites whose computed address falls in `string_targets` (sorted disjoint
    (start, end) ranges), and the decoded direct branch target at each `probe_sites`."""
    calls, jumps, string_sites, probed = [], [], [], {}
    all_jumps, called = [], set()
    starts = [s for s, _ in string_targets]

    def string_hit(address):
        i = bisect.bisect_right(starts, address) - 1
        return i >= 0 and address < string_targets[i][1]

    pages = {}
    process = subprocess.Popen(disassembler(path, fmt, arch), stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, bufsize=1 << 20)
    for line in process.stdout:
        m = LINE.match(line)
        if not m:
            if line.endswith(">:\n"):
                pages.clear()
            continue
        site = int(m.group(1), 16)
        text = m.group(2)
        parts = text.split(None, 1)
        if not parts:
            continue
        mnemonic = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        while mnemonic in PREFIXES and rest:
            parts = rest.split(None, 1)
            mnemonic, rest = parts[0], (parts[1] if len(parts) > 1 else "")
        operands, _, comment = rest.partition("//" if arch == "aarch64" else "#")
        branch = None
        if arch == "x86-64":
            if (mnemonic.startswith("call") or mnemonic.startswith("j")) and "*" not in operands:
                h = HEX.match(operands.strip())
                if h:
                    branch = int(h.group(1), 16)
                    if mnemonic.startswith("call"):
                        called.add(branch)
                    else:
                        all_jumps.append((branch, site))
                    if branch == target:
                        (calls if mnemonic.startswith("call") else jumps).append(site)
            elif string_targets:
                # A RIP-relative operand's address is the disassembler's comment; the
                # displacement in the operand is not an address. Otherwise absolute
                # operands and immediates are addresses as written.
                if "rip" in operands:
                    values = re.findall(r"^\s*(?:0x)?([0-9a-f]+)", comment)
                else:
                    values = re.findall(r"0x([0-9a-f]+)", operands)
                for value in values:
                    if string_hit(int(value, 16)):
                        string_sites.append((site, int(value, 16)))
                        break
        else:
            fields = [f.strip() for f in operands.split(",")]
            if ARM_BRANCH.match(mnemonic):
                h = re.match(r"0x([0-9a-f]+)", fields[-1]) if fields else None
                if h:
                    branch = int(h.group(1), 16)
                    if mnemonic == "bl":
                        called.add(branch)
                    else:
                        all_jumps.append((branch, site))
                    if branch == target:
                        (calls if mnemonic == "bl" else jumps).append(site)
            elif mnemonic == "adrp" and len(fields) == 2:
                h = re.match(r"0x([0-9a-f]+)", fields[1])
                if h:
                    pages[fields[0]] = int(h.group(1), 16)
                    continue
            elif mnemonic == "adr" and len(fields) == 2:
                h = re.match(r"0x([0-9a-f]+)", fields[1])
                if h and string_targets and string_hit(int(h.group(1), 16)):
                    string_sites.append((site, int(h.group(1), 16)))
            elif mnemonic in ("add", "ldr", "ldrb", "ldrh", "ldrsw") and len(fields) >= 2:
                base_reg = fields[1].lstrip("[") if mnemonic != "add" else fields[1]
                imm = re.search(r"#(0x[0-9a-f]+|\d+)", operands)
                if base_reg in pages and string_targets:
                    address = pages[base_reg] + (int(imm.group(1), 0) if imm else 0)
                    if string_hit(address):
                        string_sites.append((site, address))
            if fields and fields[0] in pages and mnemonic != "adrp" and not mnemonic.startswith("st"):
                pages.pop(fields[0], None)
        if site in probe_sites:
            probed[site] = branch
    process.wait()
    return calls, jumps, string_sites, probed, all_jumps, called


# ------------------------------------------------------------ strings

def string_targets(data, sections_, fmt, text):
    """Address ranges whose reference means the string: the C string holding the query
    (from its start up to the query), and one level of pointers to that start."""
    if not text:
        return [], []
    needles = [text.encode("utf-8")]
    if fmt == "pe":
        needles.append(text.encode("utf-16-le"))
    found = []
    for name, address, size, offset, code, alloc in sections_:
        if code or not alloc or not size:
            continue
        blob = data[offset:offset + size]
        for needle in needles:
            wide = len(needles) > 1 and needle is needles[1]
            at = blob.find(needle)
            while at >= 0 and len(found) < 4096:
                start = at
                step = 2 if wide else 1
                limit = max(0, at - 1024)
                while start - step >= limit and blob[start - step:start] != b"\0" * step:
                    start -= step
                if at - start >= 1024:
                    start = at  # inside a blob of unterminated text: only an exact start
                found.append((address + start, address + at + 1))
                at = blob.find(needle, at + 1)
    found = sorted(set(found))
    strings_ = list(found)
    # One level of pointers: a word equal to a string start.
    wanted = {start for start, _ in found}
    base = min((a for _, a, _, _, _, _ in sections_ if a), default=0)

    def pointees(value):
        # Mach-O chained fixups keep a target offset in the low bits of the word.
        if fmt != "macho":
            return (value,)
        low = value & ((1 << 43) - 1)
        return (value, low, low + base, (value & 0xffffffff) + base)

    for name, address, size, offset, code, alloc in sections_:
        if code or not alloc or size < 8 or len(found) > 8192:
            continue
        blob = data[offset:offset + size]
        for i in range(0, len(blob) - 7, 8):
            value = struct.unpack_from("<Q", blob, i)[0]
            if value and any(v in wanted for v in pointees(value)):
                # The slot itself (a selector reference, a Go string header, a
                # pointer table entry); in a CFString section also the start of
                # the 32-byte CFString whose third word the slot is. Other words
                # near the slot are other strings' slots and do not count.
                found.append((address + i, address + i + 1))
                if "cfstring" in name.lower() and i >= 16:
                    found.append((address + i - 16, address + i - 15))
    merged = []
    for start, end in sorted(found):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged, strings_


# ------------------------------------------------------------ the reference

def reference(path, target, text, probe_sites):
    """The reference answers for one binary, target function and string query."""
    data = open(path, "rb").read()
    sections_, base, fmt, arch = sections(data)
    ownership = Ownership(path, data, fmt, base, sections_)
    targets, strings_ = string_targets(data, sections_, fmt, text)
    calls, jumps, string_sites, probed, all_jumps, called = scan(
        path, fmt, arch, target, targets, set(probe_sites))
    ownership.learn_branches(all_jumps, called)
    tool = subprocess.run(disassembler(path, fmt, arch)[:1] + ["--version"], capture_output=True,
                          text=True).stdout.splitlines()
    return {
        "target": target, "format": fmt, "architecture": arch,
        "disassembler": " ".join(disassembler(path, fmt, arch)[:-1]),
        "disassembler_version": next((l.strip() for l in tool if l.strip()), None),
        "ownership_basis": ownership.basis,
        "metadata_functions": len(ownership.meta_starts),
        "call_sites": sorted(calls), "jump_sites": sorted(jumps),
        "string_occurrences": [hex(s) for s, _ in strings_][:64],
        "string_target_ranges": len(targets),
        "string_sites": sorted(string_sites),
        "probed": probed,
        "ownership": ownership,
    }


def judge_sites(ref, listed, truncated):
    """xrefs_to: `listed` holds a tool's reference sites (ints)."""
    wanted = set(ref["call_sites"]) | set(ref["jump_sites"])
    missing = sorted(wanted - listed)
    contradicted = sorted(s for s in listed - wanted
                          if ref["probed"].get(s) is not None and ref["probed"][s] != ref["target"])
    matched = len(wanted & listed)
    complete = not missing or (truncated and matched >= min(len(wanted), len(listed)))
    return {"pass": bool(listed) and complete and not contradicted,
            "reference_sites": len(wanted), "matched": matched,
            "missing": [hex(s) for s in missing[:32]],
            "contradicted": [hex(s) for s in contradicted[:32]], "truncated": truncated}


def judge_cover(ref, sites, entries, truncated):
    """callers and find_by_string: every site must be covered by a listed entry."""
    own = ref["ownership"]
    uncovered = [s for s in sites if not any(own.covers(e, s) for e in entries)]
    covered = len(sites) - len(uncovered)
    unsupported = sorted(e for e in entries if not any(own.covers(e, s) for s in sites))
    complete = not uncovered or (truncated and covered >= min(len(sites), 32))
    return {"pass": bool(entries) and complete, "reference_sites": len(sites), "covered": covered,
            "uncovered": [hex(s) for s in uncovered[:32]],
            "uncovered_owners": {hex(s): [hex(o) for o in own.owners(s)] for s in uncovered[:16]},
            "listed_without_reference_site": [hex(e) for e in unsupported[:32]],
            "truncated": truncated}

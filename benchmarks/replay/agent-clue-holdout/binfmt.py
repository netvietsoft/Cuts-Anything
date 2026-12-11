"""Minimal original-file readers for the holdout oracles. Standard library only.

Each reader maps between file offsets and the addresses the file itself
declares (ELF program headers, PE section table plus image base, Mach-O
section commands). Nothing here consults Cuts Anything, Borer, or a disassembler.
"""

import struct


def find_all(raw, needle, start, end):
    """Every offset of needle in raw[start:end], overlapping matches included."""
    found, at = [], raw.find(needle, start, end)
    while at != -1:
        found.append(at)
        at = raw.find(needle, at + 1, end)
    return found


def one(rows, what):
    if len(rows) != 1:
        raise ValueError(f"expected exactly one {what}, found {len(rows)}")
    return rows[0]


def cstring(raw, at):
    return raw[at:raw.index(b"\0", at)]


class Elf64:
    """Little-endian x86-64 ELF addressed by its own program headers (no load bias)."""

    def __init__(self, raw):
        if raw[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", raw, 18)[0] != 62:
            raise ValueError("expected a little-endian x86-64 ELF")
        self.raw = raw
        phoff, = struct.unpack_from("<Q", raw, 32)
        phentsize, phnum = struct.unpack_from("<HH", raw, 54)
        self.segments = [struct.unpack_from("<IIQQQQQQ", raw, phoff + index * phentsize)
                         for index in range(phnum)]

    def loads(self, executable=None):
        for kind, flags, offset, va, _, filesz, _, _ in self.segments:
            if kind == 1 and (executable is None or bool(flags & 1) == executable):
                yield offset, va, filesz

    def offset(self, va, size=1):
        return one([offset + va - start for offset, start, filesz in self.loads()
                    if start <= va and va + size <= start + filesz], "file mapping")

    def address(self, at):
        """Declared address of a file offset that exactly one PT_LOAD maps."""
        return one([va + at - offset for offset, va, filesz in self.loads()
                    if offset <= at < offset + filesz], "loaded address")

    def segment(self, kind):
        return one([row for row in self.segments if row[0] == kind], f"segment type {kind:#x}")

    def jump_slots(self):
        """Imported name -> address of its R_X86_64_JUMP_SLOT word, from PT_DYNAMIC."""
        _, _, offset, _, _, filesz, _, _ = self.segment(2)
        dynamic = {}
        for at in range(offset, offset + filesz, 16):
            tag, value = struct.unpack_from("<QQ", self.raw, at)
            if tag == 0:
                break
            dynamic.setdefault(tag, value)
        relocations = self.offset(dynamic[23], dynamic[2])  # DT_JMPREL, DT_PLTRELSZ
        symbols, strings = self.offset(dynamic[6]), self.offset(dynamic[5])
        slots = {}
        for at in range(relocations, relocations + dynamic[2], 24):
            slot, info, _ = struct.unpack_from("<QQq", self.raw, at)
            if info & 0xFFFFFFFF != 7:
                continue
            name_at, = struct.unpack_from("<I", self.raw, symbols + 24 * (info >> 32))
            slots.setdefault(cstring(self.raw, strings + name_at).decode("ascii"), []).append(slot)
        return slots

    def import_stub(self, slot):
        """Address of the one `jmp [rip+disp]` stub that reads the given slot."""
        stubs = []
        for offset, va, filesz in self.loads(executable=True):
            for at in find_all(self.raw, b"\xff\x25", offset, offset + filesz - 4):
                disp, = struct.unpack_from("<i", self.raw, at + 2)
                if va + at - offset + 6 + disp != slot:
                    continue
                head = at
                if self.raw[head - 1] == 0xF2:  # bnd prefix
                    head -= 1
                if self.raw[head - 4:head] == b"\xf3\x0f\x1e\xfa":  # endbr64
                    head -= 4
                stubs.append(va + head - offset)
        return one(stubs, "import stub")

    def direct_calls(self, target):
        """Addresses of every `e8 rel32` byte pattern in executable bytes reaching target."""
        calls = []
        for offset, va, filesz in self.loads(executable=True):
            for at in find_all(self.raw, b"\xe8", offset, offset + filesz - 4):
                rel, = struct.unpack_from("<i", self.raw, at + 1)
                if va + at - offset + 5 + rel == target:
                    calls.append(va + at - offset)
        return calls

    def unwind_function(self, address):
        """(start, end) of the .eh_frame FDE covering address, via PT_GNU_EH_FRAME."""
        _, _, offset, header_va, _, _, _, _ = self.segment(0x6474E550)
        if self.raw[offset:offset + 4] != b"\x01\x1b\x03\x3b":
            raise ValueError("unsupported .eh_frame_hdr encodings")
        count, = struct.unpack_from("<I", self.raw, offset + 8)
        best = None
        for index in range(count):
            start, fde = struct.unpack_from("<ii", self.raw, offset + 12 + 8 * index)
            if header_va + start <= address and (best is None or start > best[0]):
                best = start, fde
        if best is None:
            raise ValueError("no unwind entry at or below the address")
        fde_va = header_va + best[1]
        fde = self.offset(fde_va, 16)
        begin, size = struct.unpack_from("<iI", self.raw, fde + 8)
        begin += fde_va + 8  # pcrel sdata4, the encoding GCC emits with this header
        if begin != header_va + best[0] or not begin <= address < begin + size:
            raise ValueError("unwind entry does not cover the address")
        return begin, begin + size


class Pe64:
    """PE32+ addressed by preferred virtual address (image base plus RVA)."""

    def __init__(self, raw):
        pe, = struct.unpack_from("<I", raw, 0x3C)
        if raw[:2] != b"MZ" or raw[pe:pe + 4] != b"PE\0\0":
            raise ValueError("expected a PE file")
        machine, count = struct.unpack_from("<HH", raw, pe + 4)
        optional_size, = struct.unpack_from("<H", raw, pe + 20)
        if machine != 0x8664 or struct.unpack_from("<H", raw, pe + 24)[0] != 0x20B:
            raise ValueError("expected an x86-64 PE32+ image")
        self.raw = raw
        self.base, = struct.unpack_from("<Q", raw, pe + 24 + 24)
        self.directories = [struct.unpack_from("<II", raw, pe + 24 + 112 + 8 * index)
                            for index in range(16)]
        table = pe + 24 + optional_size
        self.sections = []
        for index in range(count):
            row = table + 40 * index
            virtual_size, rva, raw_size, file_start = struct.unpack_from("<IIII", raw, row + 8)
            flags, = struct.unpack_from("<I", raw, row + 36)
            self.sections.append((rva, min(virtual_size or raw_size, raw_size), file_start,
                                  bool(flags & 0x20000000)))

    def offset(self, rva, size=1):
        return one([start + rva - begin for begin, backed, start, _ in self.sections
                    if begin <= rva and rva + size <= begin + backed], "file mapping")

    def executable(self):
        for rva, backed, start, runs in self.sections:
            if runs:
                yield start, self.base + rva, backed

    def runtime_function(self, address):
        """(start, end) of the unchained RUNTIME_FUNCTION covering a preferred address."""
        rva, size = self.directories[3]
        at, target, found = self.offset(rva, size), address - self.base, []
        for row in range(at, at + size, 12):
            begin, end, unwind = struct.unpack_from("<III", self.raw, row)
            if begin <= target < end:
                if self.raw[self.offset(unwind)] >> 3 & 4:
                    raise ValueError("covering unwind record is chained")
                found.append((self.base + begin, self.base + end))
        return one(found, "runtime function")

    def exports(self):
        """Exported name -> preferred address of its code, from the export directory.

        A forwarder (an entry that points back into the export directory at a
        `DLL.Name` string) maps to None.
        """
        rva, size = self.directories[0]
        at = self.offset(rva, 40)
        count, functions, names, ordinals = struct.unpack_from("<I4xIII", self.raw, at + 20)
        found = {}
        for index in range(struct.unpack_from("<I", self.raw, at + 24)[0]):
            name, = struct.unpack_from("<I", self.raw, self.offset(names + 4 * index, 4))
            slot, = struct.unpack_from("<H", self.raw, self.offset(ordinals + 2 * index, 2))
            if slot >= count:
                raise ValueError("export ordinal is outside the address table")
            target, = struct.unpack_from("<I", self.raw, self.offset(functions + 4 * slot, 4))
            label = cstring(self.raw, self.offset(name)).decode("ascii")
            if label in found:
                raise ValueError(f"export {label} is named twice")
            found[label] = None if rva <= target < rva + size else self.base + target
        return found

    def import_slots(self):
        """Imported name -> preferred addresses of its import-address-table words."""
        rva, _ = self.directories[1]
        at, slots = self.offset(rva), {}
        while True:
            lookup, _, _, name, first = struct.unpack_from("<IIIII", self.raw, at)
            if not (lookup or name or first):
                return slots
            names = self.offset(lookup or first)
            index = 0
            while True:
                entry, = struct.unpack_from("<Q", self.raw, names + 8 * index)
                if entry == 0:
                    break
                if not entry >> 63:
                    label = cstring(self.raw, self.offset(entry & 0x7FFFFFFF) + 2).decode("ascii")
                    slots.setdefault(label, []).append(self.base + first + 8 * index)
                index += 1
            at += 20


class MachO64:
    """Thin little-endian 64-bit Mach-O addressed by its section virtual addresses."""

    def __init__(self, raw, cputype):
        magic, cpu = struct.unpack_from("<II", raw, 0)
        if magic != 0xFEEDFACF or cpu != cputype:
            raise ValueError("expected a thin 64-bit Mach-O for the pinned CPU")
        self.raw = raw
        commands, = struct.unpack_from("<I", raw, 16)
        self.sections, self.segments, self.starts = {}, {}, None
        at = 32
        for _ in range(commands):
            command, size = struct.unpack_from("<II", raw, at)
            if command == 0x19:
                segment = raw[at + 8:at + 24].rstrip(b"\0").decode("ascii")
                self.segments[segment] = struct.unpack_from("<QQQQ", raw, at + 24)
                count, = struct.unpack_from("<I", raw, at + 64)
                for index in range(count):
                    row = at + 72 + 80 * index
                    name = raw[row:row + 16].rstrip(b"\0").decode("ascii")
                    owner = raw[row + 16:row + 32].rstrip(b"\0").decode("ascii")
                    address, length, offset = struct.unpack_from("<QQI", raw, row + 32)
                    self.sections[owner, name] = (address, length, offset)
            elif command == 0x26:
                self.starts = struct.unpack_from("<II", raw, at + 8)
            at += size

    def function_start(self, address):
        """Greatest LC_FUNCTION_STARTS entry at or below address."""
        offset, size = self.starts
        current, value, shift, best = self.segments["__TEXT"][0], 0, 0, None
        for byte in self.raw[offset:offset + size]:
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte & 0x80:
                continue
            if value == 0:
                break
            current += value
            value, shift = 0, 0
            if current > address:
                break
            best = current
        if best is None:
            raise ValueError("no function start at or below the address")
        return best

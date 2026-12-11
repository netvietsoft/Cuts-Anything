"""Extract the handler routines the unit tests of src/image/pe_eh use.

Standard library only. Writes src/image/pe_eh/handler_fixtures.rs: for each
image below, the original bytes of the named routines at their RVAs and file
offsets, the unwind rows that bound them, the import or export records the
routines reach, and the writable section that holds the security cookie.
Every byte in the output is copied from the file; nothing is edited by hand.

usage: extract_fixtures.py <corpus dir> <controls dir> <out.rs>

The corpus files are the benchmark corpus (pe-x64-shell32.dll,
pe-x64-ntdll.dll). The controls are copies of files from
C:\\Windows\\System32 of the measuring host (Windows 11 Pro 10.0.26300); the
SHA-256 of each file is written next to its bytes.
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eh_crosscheck as x  # noqa: E402

# name, directory, file, routines (rva, or (rva, length) for a routine with no
# unwind row or of which only the entry is needed), extra import slots,
# exports. The import slots a listed routine calls or jumps through are found
# in its bytes (`ff 15` and `ff 25` with a RIP-relative operand that names an
# import) and need no listing.
SPEC = [
    ("SHELL32", "corpus", "pe-x64-shell32.dll",
     # __GSHandlerCheck, __GSHandlerCheckCommon, __security_check_cookie,
     # __report_gsfailure with the two routines it calls
     # (__raise_securityfailure at 0x1f2134 and the context capture at
     # 0x1f238c), __GSHandlerCheck_EH4, __GSHandlerCheck_SEH, import thunks
     # of __CxxFrameHandler4, __C_specific_handler, __CxxFrameHandler3 and
     # __std_terminate (an FH4 unwind action)
     [0x1F3230, 0x1F3254, 0x1F2110, 0x1F2170, 0x1F2134, 0x1F238C, 0x5D621C, 0x5D62A4,
      (0x1F32FA, 6), (0x1F32EE, 6), (0x1F34E8, 6), (0x1F3306, 6)], [], []),
    ("NTDLL", "corpus", "pe-x64-ntdll.dll",
     # __GSHandlerCheck, common, cookie check, __report_gsfailure,
     # __GSHandlerCheck_SEH, the exported __C_specific_handler with the four
     # routines it calls besides the unwinder, two continue-search handlers,
     # two handlers that are neither (0x166470 writes the dispatcher context,
     # 0x165bd0 calls an unidentified routine at 0x1657b0), and the entries of
     # the module's own exports the failure report and the dispatcher call:
     # RtlCaptureContext, RtlLookupFunctionEntry, RtlVirtualUnwind,
     # RtlUnhandledExceptionFilter, NtTerminateProcess, RtlUnwindEx
     [0x12B74C, 0x12B770, 0x165A90, 0x123D10, 0x161820, 0x124B00,
      (0x12B818, 96), 0x12B7E0, 0x12B800, 0x12B810,
      0x124950, 0x123FC0, 0x166470, 0x165BD0, 0x1657B0,
      (0x124060, 24), (0x1D6C0, 24), (0x21270, 24), (0x149790, 24), (0x1622C0, 24),
      (0x1DA30, 24)], [],
     [0x124B00, 0x124060, 0x1D6C0, 0x21270, 0x149790, 0x1622C0, 0x1DA30]),
    ("ACPI", "controls", "acpi.sys",
     # the kernel build: the common routine calls the cookie check and returns
     [0x70AC8, 0x70AEC, 0x70B60, 0x56700], [], []),
    ("MSVCP140", "controls", "msvcp140.dll",
     # __GSHandlerCheck with the cookie computation inlined, cookie check,
     # failure entry, __GSHandlerCheck_EH4 that tail-jumps to its delegate,
     # its common routine (a leaf with no unwind row: 111 bytes, then padding
     # and the next routine), the __CxxFrameHandler4 thunk
     [0x5FBE0, 0x5FD40, (0x605D0, 8), 0x5FED0, (0x5FC60, 192), (0x607C0, 6)], [], []),
    ("MSHTML", "controls", "mshtml.dll",
     # __GSHandlerCheck_SEH that calls its delegate through the import slot,
     # its helpers, and the older __report_gsfailure (no fast-fail arm) with
     # __raise_securityfailure at 0x7eee94
     [0x10ECFA4, 0x7F41C0, 0x10ED190, 0x7EEED0, 0x7EEE94], [0x13B93F8], []),
    ("JSCRIPT9", "controls", "jscript9.dll",
     # __GSHandlerCheck_EH, its helpers, the older __report_gsfailure with
     # __raise_securityfailure at 0x1b7314, and the __CxxFrameHandler3 thunk
     [0x1B823C, 0x1B81D8, 0x34AE70, 0x1B7350, 0x1B7314, (0x1B70D7, 6)], [], []),
]


# name, directory, file, handler kind, function begin RVA.
DATA_SPEC = [
    # FuncInfo4 header 0x38: an unwind map with a funclet record (the
    # __std_terminate thunk) and two object-destructor records, and a try
    # block whose catch names one continuation.
    ("SHELL32_FH4", "corpus", "pe-x64-shell32.dll", "fh4", 0x350BE0),
    # FuncInfo with four states, two unwind actions and one try block.
    ("JSCRIPT9_FH3", "controls", "jscript9.dll", "fh3", 0x1564C),
    # An unwind map of 130 rows: its row count takes two bytes, and the rows
    # that lead to state -1 point back to the first of them.
    ("MSVCP140_FH4_LONG", "controls", "msvcp140.dll", "fh4", 0x2CA00),
]


class Tracking(x.Pe):
    """A Pe that records the (rva, length) of every read while `spans` is a list."""
    spans = None

    def read(self, rva, size):
        if self.spans is not None:
            self.spans.append((rva, size))
        return super().read(rva, size)

    def u32(self, rva):
        return struct.unpack("<I", self.read(rva, 4))[0]


def import_strings(pe, slot):
    """(library, library file offset, name, name file offset, slot file offset)."""
    data = pe.data
    rva, _ = pe.directory(1)
    o = pe.off(rva)
    while True:
        int_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, o)
        if not name_rva and not iat_rva:
            raise KeyError(hex(slot))
        o += 20
        table = pe.off(int_rva or iat_rva)
        i = 0
        while True:
            value = struct.unpack_from("<Q", data, table + 8 * i)[0]
            if not value:
                break
            if iat_rva + 8 * i == slot:
                library_offset = pe.off(name_rva)
                name_offset = pe.off(value & 0x7FFFFFFF) + 2
                return (pe.cstr(library_offset), library_offset, pe.cstr(name_offset),
                        name_offset, pe.off(slot), o - 20, table + 8 * i)
            i += 1


def export_row(pe, target):
    rva, size = pe.directory(0)
    o = pe.off(rva)
    name_rva, base, nfunc, nname, funcs, names, ords = struct.unpack_from("<IIIIIII", pe.data, o + 12)
    for i in range(nname):
        name_pointer = pe.off(names + 4 * i)
        name_offset = pe.off(pe.u32(names + 4 * i))
        ordinal_offset = pe.off(ords + 2 * i)
        index = struct.unpack_from("<H", pe.data, ordinal_offset)[0]
        if pe.u32(funcs + 4 * index) == target:
            return {
                "directory": o, "ordinal": base + index, "table": pe.off(funcs + 4 * index),
                "name_pointer": name_pointer, "name_ordinal": ordinal_offset,
                "name": pe.cstr(name_offset), "name_offset": name_offset,
                "target_offset": pe.off(target),
            }
    raise KeyError(hex(target))


def main():
    corpus, controls, out = sys.argv[1:4]
    lines = [
        "//! Real handler routines for the tests of `handler_kind`.",
        "//!",
        "//! Generated by benchmarks/results/handlers-batch9/scripts/extract_fixtures.py",
        "//! from the files named below. Every byte is copied from the file at the",
        "//! stated file offset. Do not edit by hand.",
        "",
        "pub(super) struct Bytes {",
        "    pub rva: u64,",
        "    pub file_offset: u64,",
        "    pub hex: &'static str,",
        "}",
        "",
        "pub(super) struct Import {",
        "    pub slot_rva: u64,",
        "    pub slot_file_offset: u64,",
        "    pub descriptor_file_offset: u64,",
        "    pub lookup_file_offset: u64,",
        "    pub library: &'static str,",
        "    pub library_file_offset: u64,",
        "    pub name: &'static str,",
        "    pub name_file_offset: u64,",
        "}",
        "",
        "pub(super) struct Export {",
        "    pub rva: u64,",
        "    pub ordinal: u32,",
        "    pub directory_file_offset: u64,",
        "    pub address_table_file_offset: u64,",
        "    pub name_pointer_file_offset: u64,",
        "    pub name_ordinal_file_offset: u64,",
        "    pub name: &'static str,",
        "    pub name_file_offset: u64,",
        "    pub target_file_offset: u64,",
        "}",
        "",
        "pub(super) struct Fixture {",
        "    pub file: &'static str,",
        "    pub sha256: &'static str,",
        "    pub image_base: u64,",
        "    /// The module name of the export directory and its file offset.",
        "    pub module: Option<(&'static str, u64)>,",
        "    pub code: &'static [Bytes],",
        "    /// Import slots, eight original bytes each.",
        "    pub data: &'static [Bytes],",
        "    /// `.pdata` rows that start at one of the routines: (begin, end).",
        "    pub unwind_rows: &'static [(u64, u64)],",
        "    /// The writable, non-executable sections: (rva, size).",
        "    pub writable: &'static [(u64, u64)],",
        "    pub imports: &'static [Import],",
        "    pub exports: &'static [Export],",
        "}",
    ]
    for name, where, file, routines, slots, exports in SPEC:
        path = os.path.join(corpus if where == "corpus" else controls, file)
        pe = x.Pe(path)
        digest = hashlib.sha256(pe.data).hexdigest()
        code, rows, writable, imports = [], [], set(), {}
        for routine in routines:
            rva, length = routine if isinstance(routine, tuple) else (routine, None)
            if length is None:
                end = pe.pdata_start[rva]
                rows.append((rva, end))
                length = end - rva
            elif rva in pe.pdata_start:
                rows.append((rva, pe.pdata_start[rva]))
            body = pe.read(rva, length)
            code.append((rva, pe.off(rva), body))
            slot = x.thunk_target(pe, rva)
            if slot is not None and length <= 7:
                imports[slot] = import_strings(pe, slot)
            # Import slots the routine calls or jumps through.
            for at in range(len(body) - 5):
                if body[at] == 0xFF and body[at + 1] in (0x15, 0x25):
                    slot = rva + at + 6 + struct.unpack_from("<i", body, at + 2)[0]
                    try:
                        imports[slot] = import_strings(pe, slot)
                    except (KeyError, struct.error, IndexError):
                        pass
            if body[:3] == b"\x48\x3b\x0d":  # cmp rcx,[rip+cookie]
                cookie = rva + 7 + struct.unpack_from("<i", body, 3)[0]
                for _, va, vsize, _, _, flags in pe.sections:
                    if va <= cookie < va + vsize:
                        assert flags & 0x80000000 and not flags & 0x20000000
                        writable.add((va, vsize))
        # Every writable, non-executable section: a failure report stores the
        # context it captures in the image's data.
        for _, va, vsize, _, _, flags in pe.sections:
            if flags & 0x80000000 and not flags & 0x20000000:
                writable.add((va, vsize))
        for slot in slots:
            imports[slot] = import_strings(pe, slot)
        module = None
        if exports:
            export_directory = pe.off(pe.directory(0)[0])
            module_offset = pe.off(struct.unpack_from("<I", pe.data, export_directory + 12)[0])
            module = (pe.cstr(module_offset), module_offset)
        lines += [
            "",
            "pub(super) const %s: Fixture = Fixture {" % name,
            '    file: "%s",' % file,
            '    sha256: "%s",' % digest,
            "    image_base: 0x%x," % pe.image_base,
            "    module: %s," % ('Some(("%s", 0x%x))' % module if module else "None"),
            "    code: &[",
        ]
        for rva, offset, body in code:
            lines += ["        Bytes {", "            rva: 0x%x," % rva,
                      "            file_offset: 0x%x," % offset,
                      '            hex: "%s",' % body.hex(), "        },"]
        lines += ["    ],", "    data: &["]
        for slot in sorted(imports):
            lines += ["        Bytes {", "            rva: 0x%x," % slot,
                      "            file_offset: 0x%x," % pe.off(slot),
                      '            hex: "%s",' % pe.read(slot, 8).hex(), "        },"]
        lines += ["    ],", "    unwind_rows: &[%s]," % ", ".join("(0x%x, 0x%x)" % row for row in rows),
                  "    writable: &[%s]," % ", ".join("(0x%x, 0x%x)" % row for row in sorted(writable)),
                  "    imports: &["]
        for slot in sorted(imports):
            library, library_offset, symbol, symbol_offset, slot_offset, descriptor, lookup = imports[slot]
            lines += ["        Import {", "            slot_rva: 0x%x," % slot,
                      "            slot_file_offset: 0x%x," % slot_offset,
                      "            descriptor_file_offset: 0x%x," % descriptor,
                      "            lookup_file_offset: 0x%x," % lookup,
                      '            library: "%s",' % library,
                      "            library_file_offset: 0x%x," % library_offset,
                      '            name: "%s",' % symbol,
                      "            name_file_offset: 0x%x," % symbol_offset, "        },"]
        lines += ["    ],", "    exports: &["]
        for target in exports:
            row = export_row(pe, target)
            lines += ["        Export {", "            rva: 0x%x," % target,
                      "            ordinal: %d," % row["ordinal"],
                      "            directory_file_offset: 0x%x," % row["directory"],
                      "            address_table_file_offset: 0x%x," % row["table"],
                      "            name_pointer_file_offset: 0x%x," % row["name_pointer"],
                      "            name_ordinal_file_offset: 0x%x," % row["name_ordinal"],
                      '            name: "%s",' % row["name"],
                      "            name_file_offset: 0x%x," % row["name_offset"],
                      "            target_file_offset: 0x%x," % row["target_offset"], "        },"]
        lines += ["    ],", "};"]

    lines += [
        "",
        "/// The handler data of one real function, as the spans the independent",
        "/// decoder of `eh_crosscheck.py` read, and what that decoder found.",
        "pub(super) struct DataFixture {",
        "    pub file: &'static str,",
        "    pub sha256: &'static str,",
        "    pub image_base: u64,",
        "    pub begin: u64,",
        "    pub end: u64,",
        "    /// RVA of the handler data: the DWORD that holds the FuncInfo RVA.",
        "    pub data_rva: u64,",
        "    pub func_info: u64,",
        "    pub spans: &'static [Bytes],",
        "    /// The first byte of every callback and continuation.",
        "    pub code: &'static [Bytes],",
        "    /// Unwind actions in map order: (RVA, FH4 record type or 0 for FH3).",
        "    pub unwind_actions: &'static [(u64, u8)],",
        "    pub catch_functions: &'static [u64],",
        "    pub continuations: &'static [u64],",
        "}",
    ]
    for name, where, file, kind, begin in DATA_SPEC:
        path = os.path.join(corpus if where == "corpus" else controls, file)
        pe = Tracking(path)
        digest = hashlib.sha256(pe.data).hexdigest()
        end = pe.pdata_start[begin]
        unwind = next(u for b, _, u in pe.pdata if b == begin)
        _, handler_at = pe.primary_unwind(unwind)
        data_rva = handler_at + 4
        pe.spans = []
        if kind == "fh4":
            decoded = x.decode_fh4(pe, data_rva, begin)
            # The record type of each action, read again from the unwind map.
            cursor = x.Cursor(pe, decoded["func_info"])
            header = cursor.byte()
            if header & 4:
                cursor.uint()
            actions = []
            if header & 8:
                rows = x.Cursor(pe, cursor.rva32())
                for _ in range(rows.uint()):
                    record = rows.uint() & 3
                    if record in (1, 2):
                        actions.append((rows.rva32(), record))
                        rows.uint()
                    elif record == 3:
                        actions.append((rows.rva32(), record))
        else:
            decoded = x.decode_fh3(pe, data_rva)
            actions = [(rva, 0) for rva in decoded["unwind_actions"]]
            # The reader also takes the two FuncInfo fields past the try map.
            pe.read(decoded["func_info"], 28)
        spans = []
        for rva, length in sorted(set(pe.spans)):
            if spans and rva <= spans[-1][0] + spans[-1][1]:
                spans[-1] = (spans[-1][0], max(spans[-1][1], rva + length - spans[-1][0]))
            else:
                spans.append((rva, length))
        pe.spans = None
        continuations = decoded.get("continuations", [])
        code = sorted({rva for rva, _ in actions} | set(decoded["catch_funclets"]) | set(continuations))
        lines += [
            "",
            "pub(super) const %s: DataFixture = DataFixture {" % name,
            '    file: "%s",' % file,
            '    sha256: "%s",' % digest,
            "    image_base: 0x%x," % pe.image_base,
            "    begin: 0x%x," % begin,
            "    end: 0x%x," % end,
            "    data_rva: 0x%x," % data_rva,
            "    func_info: 0x%x," % decoded["func_info"],
            "    spans: &[",
        ]
        for rva, length in spans:
            lines += ["        Bytes {", "            rva: 0x%x," % rva,
                      "            file_offset: 0x%x," % pe.off(rva),
                      '            hex: "%s",' % x.Pe.read(pe, rva, length).hex(), "        },"]
        lines += ["    ],", "    code: &["]
        for rva in code:
            lines += ["        Bytes {", "            rva: 0x%x," % rva,
                      "            file_offset: 0x%x," % pe.off(rva),
                      '            hex: "%s",' % x.Pe.read(pe, rva, 1).hex(), "        },"]
        lines += ["    ],",
                  "    unwind_actions: &[%s]," % ", ".join("(0x%x, %d)" % row for row in actions),
                  "    catch_functions: &[%s]," % ", ".join("0x%x" % rva for rva in decoded["catch_funclets"]),
                  "    continuations: &[%s]," % ", ".join("0x%x" % rva for rva in continuations),
                  "};"]
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

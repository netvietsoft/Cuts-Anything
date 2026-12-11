#!/usr/bin/env python3
"""Read original AMD64 PE unwind owners and check them against GNU binutils."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from elf_reference import instructions, output, region


def read_pe(data):
    assert data[:2] == b"MZ"
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    assert region(data, pe, 6) == b"PE\0\0\x64\x86"
    sections_count = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = region(data, pe + 24, opt_size)
    assert struct.unpack_from("<H", opt)[0] == 0x20B
    assert struct.unpack_from("<I", opt, 108)[0] >= 4
    base = struct.unpack_from("<Q", opt, 24)[0]
    entry = struct.unpack_from("<I", opt, 16)[0]
    unwind_rva, unwind_size = struct.unpack_from("<II", opt, 112 + 3 * 8)
    headers = region(data, pe + 24 + opt_size, sections_count * 40)
    sections = []
    for row in struct.iter_unpack("<8sIIIIIIHHI", headers):
        name, virtual_size, rva, raw_size, offset, *_, flags = row
        sections.append({
            "name": name.rstrip(b"\0").decode(),
            "rva": rva,
            "size": min(virtual_size, raw_size),
            "file_offset": offset,
            "executable": bool(flags & 0x20000000),
        })
    return base, entry, unwind_rva, unwind_size, sections


def mapped(sections, rva, size, executable=False):
    matches = [row["file_offset"] + rva - row["rva"] for row in sections
               if row["rva"] <= rva and rva + size <= row["rva"] + row["size"]
               and (not executable or row["executable"])]
    assert len(matches) == 1, (rva, size, matches)
    return matches[0]


def unwind_records(data, base, unwind_rva, unwind_size, sections, source, evidence):
    assert unwind_rva and unwind_size >= 12 and unwind_size % 12 == 0
    directory_offset = mapped(sections, unwind_rva, unwind_size)
    directory = region(data, directory_offset, unwind_size)
    raw = list(struct.iter_unpack("<III", directory))
    triples = {begin: (end, unwind) for begin, end, unwind in raw}
    assert len(raw) == len(triples) and sorted(triples) == list(triples)

    gnu = output("objdump", "-p", source)
    table = gnu.split("The Function Table (interpreted .pdata section contents)", 1)[1]
    gnu_rows = []
    for location, begin, end, unwind in re.findall(
        r"^\s*([0-9a-f]{16}):[ \t]*([0-9a-f]{16}) ([0-9a-f]{16}) ([0-9a-f]{16})$",
        table, re.M
    ):
        rva = int(location, 16) - base
        if unwind_rva <= rva < unwind_rva + unwind_size:
            assert rva == unwind_rva + 12 * len(gnu_rows)
            gnu_rows.append(tuple(int(cell, 16) - base for cell in (begin, end, unwind)))
    assert raw == gnu_rows
    (evidence / "objdump-pdata.txt").write_text(gnu, encoding="utf-8")

    records = {}
    for index, (begin, end, unwind) in enumerate(raw):
        assert begin < end
        code_offset = mapped(sections, begin, end - begin, executable=True)
        info_offset = mapped(sections, unwind, 4)
        header = region(data, info_offset, 4)
        version, flags, slot_count = header[0] & 7, header[0] >> 3, header[2]
        assert version in (1, 2)
        row = {
            "start": base + begin, "end": base + end,
            "record_offset": directory_offset + 12 * index, "info_offset": info_offset,
            "code_offset": code_offset, "unwind_flags": flags, "unwind_version": version,
        }
        if flags & 4:
            assert not flags & 3
            chain = unwind + 4 + ((slot_count + 1) & ~1) * 2
            chain_offset = mapped(sections, chain, 12)
            parent, parent_end, parent_unwind = struct.unpack("<III", region(data, chain_offset, 12))
            assert triples[parent] == (parent_end, parent_unwind)
            row["chain_record_offset"] = chain_offset
            row["chain_parent"] = base + parent
        records[row["start"]] = row
    for row in records.values():
        if "chain_parent" not in row:
            continue
        parents = {row["start"]}
        parent = row["chain_parent"]
        while "chain_parent" in records[parent]:
            assert parent not in parents
            parents.add(parent)
            parent = records[parent]["chain_parent"]
        row["chain_owner"] = parent
    return records


def make_reference(source, evidence):
    data = source.read_bytes()
    base, entry, unwind_rva, unwind_size, sections = read_pe(data)
    evidence.mkdir(parents=True, exist_ok=False)
    records = unwind_records(data, base, unwind_rva, unwind_size, sections, source, evidence)
    owners = {start: row for start, row in records.items() if "chain_owner" not in row}
    fragments = {start: row for start, row in records.items() if "chain_owner" in row}
    gnu = instructions(output("objdump", "-d", "-w", source))
    llvm = instructions(output("llvm-objdump", "-d", source))
    for start, row in records.items():
        gnu_insn, llvm_insn = gnu.get(start), llvm.get(start)
        if gnu_insn is None or gnu_insn != llvm_insn:
            bounds = (f"--start-address={start:#x}", f"--stop-address={row['end']:#x}")
            gnu_insn = instructions(output("objdump", "-d", "-w", *bounds, source)).get(start)
            llvm_insn = instructions(output("llvm-objdump", "-d", *bounds, source)).get(start)
            row["targeted_decode"] = True
        if gnu_insn is not None and gnu_insn == llvm_insn:
            insn = gnu_insn
            assert region(data, row["code_offset"], len(insn)) == insn
            row["first_instruction"] = insn.hex()
        else:
            row["decoder_difference"] = {
                "gnu": None if gnu_insn is None else gnu_insn.hex(),
                "llvm": None if llvm_insn is None else llvm_insn.hex(),
            }
    return {
        "binary": source.name, "input_size": len(data),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "preferred_base": base, "preferred_entry": base + entry if entry else None,
        "sections": sections, "primary_unwind_owners": owners, "chained_unwind_fragments": fragments,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    report = make_reference(args.input, args.evidence)
    (args.evidence / "reference.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(len(report["primary_unwind_owners"]), "primary unwind owners",
          len(report["chained_unwind_fragments"]), "chained fragments")


if __name__ == "__main__":
    main()

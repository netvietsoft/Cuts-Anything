#!/usr/bin/env python3
"""Read original x86-64 ELF anchors and cross-check them with GNU and LLVM."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess


def output(*command):
    return subprocess.check_output(command, text=True, encoding="utf-8")


def region(data, offset, size):
    assert offset >= 0 and size >= 0 and offset + size <= len(data)
    return data[offset:offset + size]


def read_elf(data):
    assert data[:7] == b"\x7fELF\x02\x01\x01"
    (_, machine, version, entry, phoff, shoff, _, ehsize, phentsize,
     phnum, shentsize, shnum, shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    assert machine == 62 and version == 1 and ehsize == 64
    assert phentsize == 56 and shentsize == 64 and 0 < shstrndx < shnum
    phdrs = list(struct.iter_unpack("<IIQQQQQQ", region(data, phoff, phnum * phentsize)))
    shdrs = list(struct.iter_unpack("<IIQQQQIIQQ", region(data, shoff, shnum * shentsize)))
    names = region(data, shdrs[shstrndx][4], shdrs[shstrndx][5])
    sections = {names[row[0]:names.index(b"\0", row[0])].decode(): row for row in shdrs}
    executable = [(va, file_size, file_off) for ty, flags, file_off, va, _, file_size, _, _ in phdrs
                  if ty == 1 and flags & 1]
    return entry, sections, executable


def file_offset(executable, address, size):
    matches = {offset + address - start for start, length, offset in executable
               if start <= address and address + size <= start + length}
    assert len(matches) == 1, (address, size, matches)
    return matches.pop()


def eh_frame_records(data, sections, source, evidence):
    _, _, _, hdr_va, hdr_off, hdr_size, _, _, _, _ = sections[".eh_frame_hdr"]
    frame_va = sections[".eh_frame"][3]
    header = region(data, hdr_off, hdr_size)
    assert header[:4] == bytes([1, 0x1B, 0x03, 0x3B])
    frame_displacement, count = struct.unpack_from("<iI", header, 4)
    assert hdr_va + 4 + frame_displacement == frame_va
    assert hdr_size == 12 + 8 * count
    raw = [(hdr_va + pc, hdr_va + fde)
           for pc, fde in struct.iter_unpack("<ii", header[12:])]
    assert len(raw) == count and len(set(raw)) == count

    llvm = output("llvm-readobj", "--unwind", source)
    (evidence / "llvm-readobj-unwind.txt").write_text(llvm, encoding="utf-8")
    llvm_records = [(int(pc, 16), int(fde, 16)) for pc, fde in
                    re.findall(r"initial_location: (0x[0-9a-f]+)\s+address: (0x[0-9a-f]+)", llvm)]
    assert raw == llvm_records

    gnu = output("readelf", "-W", "--debug-dump=frames", source)
    (evidence / "readelf-frames.txt").write_text(gnu, encoding="utf-8")
    records = [(int(pc, 16), int(end, 16), frame_va + int(offset, 16)) for offset, pc, end in
               re.findall(r"^([0-9a-f]+).*?\bFDE\b.*?pc=([0-9a-f]+)\.\.([0-9a-f]+)", gnu, re.M)]
    assert len(records) == count and {(pc, fde) for pc, _, fde in records} == set(raw)
    return records


def instructions(disassembly):
    return {
        int(address, 16): bytes.fromhex(raw)
        for address, raw in re.findall(
            r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)", disassembly, re.M
        )
    }


def make_reference(source, evidence):
    data = source.read_bytes()
    entry, sections, executable = read_elf(data)
    text = sections[".text"]
    text_start, text_file, text_size = text[3:6]
    text_end = text_start + text_size
    assert text[2] & 4 and file_offset(executable, text_start, text_size) == text_file
    evidence.mkdir(parents=True, exist_ok=False)

    frames = eh_frame_records(data, sections, source, evidence)
    anchors = defaultdict(list)
    excluded = []
    for pc, end, fde in sorted(frames):
        row = {"kind": "eh_frame_fde", "start": pc, "end": end, "fde_address": fde}
        if text_start <= pc < end <= text_end:
            anchors[pc].append(row)
        else:
            excluded.append(row)
    assert text_start <= entry < text_end
    anchors[entry].append({"kind": "image_entry"})

    dynamic = output("readelf", "--wide", "--dyn-syms", source)
    (evidence / "readelf-dynsym.txt").write_text(dynamic, encoding="utf-8")
    defined_dynamic = defaultdict(list)
    for address, size, section, name in re.findall(
        r"^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+FUNC\s+\w+\s+\w+\s+(\d+)\s+(\S+)",
        dynamic, re.M
    ):
        address, size, section = int(address, 16), int(size), int(section)
        if size and text_start <= address < address + size <= text_end:
            defined_dynamic[address].append(
                {"kind": "defined_dynsym_function", "name": name, "size": size, "section": section}
            )
    assert defined_dynamic

    decoders = {
        "objdump": output("objdump", "-d", "-w", "-j", ".text", source),
        "llvm-objdump": output("llvm-objdump", "-d", "-j", ".text", source),
    }
    disassembled = {name: instructions(text) for name, text in decoders.items()}
    first_instruction = {}
    for address in sorted(anchors.keys() | defined_dynamic.keys()):
        gnu = disassembled["objdump"].get(address)
        llvm = disassembled["llvm-objdump"].get(address)
        if gnu is None or gnu != llvm:
            first_instruction[address] = {
                "gnu": None if gnu is None else gnu.hex(),
                "llvm": None if llvm is None else llvm.hex(),
            }
            continue
        offset = file_offset(executable, address, len(gnu))
        assert region(data, offset, len(gnu)) == gnu
        first_instruction[address] = {"file_offset": offset, "bytes": gnu.hex()}

    return {
        "binary": source.name,
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "input_size": len(data),
        "image_entry": entry,
        "ordinary_text": {"start": text_start, "end": text_end, "file_offset": text_file},
        "decoders": {name: output(name, "--version").splitlines()[0]
                     for name in ("readelf", "llvm-readobj", "objdump", "llvm-objdump")},
        "fde_or_image_entry": dict(anchors),
        "defined_dynamic_functions": dict(defined_dynamic),
        "non_text_or_empty_fdes": excluded,
        "first_instruction": first_instruction,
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
    print(len(report["fde_or_image_entry"]), "FDE/header anchors",
          len(report["defined_dynamic_functions"]), "defined dynamic symbols by address")


if __name__ == "__main__":
    main()

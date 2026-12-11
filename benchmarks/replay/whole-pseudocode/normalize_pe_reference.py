#!/usr/bin/env python3
"""Bind independently decoded x64 PE primary unwind entries to original bytes."""

import argparse
import hashlib
import json
from pathlib import Path
import struct


def section_for(sections, offset, size):
    matches = [
        row for row in sections
        if row["file_offset"] <= offset
        and offset + size <= row["file_offset"] + row["size"]
    ]
    if len(matches) != 1:
        raise ValueError(f"{offset:#x}: witness is outside a unique raw PE section")
    return matches[0]


def normalize(data, audit):
    digest = hashlib.sha256(data).hexdigest()
    if digest != audit["input_sha256"] or len(data) != audit["input_size"]:
        raise ValueError("PE input does not match independent audit")
    base = audit["preferred_base"]
    sections = audit["sections"]
    owners = audit["primary_unwind_owners"]
    if not owners:
        raise ValueError("independent PE audit has no primary unwind entries")

    starts = {}
    for row in owners.values():
        start, end = row["start"], row["end"]
        if start in starts or not base <= start < end < base + (1 << 32):
            raise ValueError(f"{start:#x}: invalid or duplicate primary range")
        info = section_for(sections, row["info_offset"], 1)
        info_rva = row["info_offset"] - info["file_offset"] + info["rva"]
        record = struct.pack("<III", start - base, end - base, info_rva)
        metadata_offset = row["record_offset"]
        section_for(sections, metadata_offset, len(record))
        if data[metadata_offset:metadata_offset + len(record)] != record:
            raise ValueError(f"{start:#x}: primary unwind record differs from audit")

        instruction = bytes.fromhex(row["first_instruction"])
        code_offset = row["code_offset"]
        if not instruction or len(instruction) > min(15, end - start):
            raise ValueError(f"{start:#x}: invalid independent instruction width")
        code = section_for(sections, code_offset, len(instruction))
        mapped = base + code["rva"] + code_offset - code["file_offset"]
        if not code["executable"] or mapped != start:
            raise ValueError(f"{start:#x}: first instruction mapping differs from audit")
        if data[code_offset:code_offset + len(instruction)] != instruction:
            raise ValueError(f"{start:#x}: first instruction differs from audit")
        starts[start] = {
            "address": hex(start),
            "kind": "pe_primary_runtime_function",
            "metadata_file_offset": hex(metadata_offset),
            "metadata_bytes": record.hex(),
            "entry_file_offset": hex(code_offset),
            "entry_bytes": instruction.hex(),
        }

    return {
        "sha256": digest,
        "denominator": len(starts),
        "reference_scope": "independently decoded primary x64 PE runtime-function entries",
        "chained_fragments": len(audit["chained_unwind_fragments"]),
        "starts": [starts[start] for start in sorted(starts)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("audit", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = normalize(args.binary.read_bytes(), json.loads(args.audit.read_bytes()))
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()

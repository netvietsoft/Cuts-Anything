#!/usr/bin/env python3
"""Convert the independent sectionless ELF audit to the shared delivery gate."""

import argparse
import json
from pathlib import Path


def normalize(audit):
    starts = {}
    groups = [
        ("unwind_anchors", "fde_raw", "fde_file_offset", "elf_fde"),
        ("loader_entry_anchors", "dynamic_row_raw", "dynamic_row_file_offset", "elf_dynamic_entry"),
    ]
    for key, witness, offset, kind in groups:
        for row in audit[key].values():
            address = int(row["address"], 16)
            if address in starts:
                raise ValueError(f"repeated independent reference entry {address:#x}")
            name = audit["defined_dynamic_functions"].get(row["address"], {}).get("name")
            starts[address] = {
                "address": row["address"],
                "kind": kind,
                "name": name,
                "metadata_file_offset": row[offset],
                "metadata_bytes": row[witness],
                "entry_file_offset": row["executable_file_offset"],
                "entry_bytes": row["first_instruction"]["bytes"],
            }
    declared = {int(address, 16) for address in audit["ordinary_addresses"]}
    if declared != starts.keys():
        raise ValueError("ordinary anchor sets differ")
    count = audit["denominators"]["ordinary_function_anchors_with_loader_entries"]
    if count != len(starts):
        raise ValueError("ordinary anchor count differs")
    return {
        "sha256": audit["input"]["sha256"],
        "denominator": count,
        "reference_scope": "FDE-backed body starts and explicit DT_INIT and DT_FINI entries",
        "starts": [starts[address] for address in sorted(starts)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("audit", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = normalize(json.loads(args.audit.read_bytes()))
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()

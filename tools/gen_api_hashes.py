#!/usr/bin/env python3
"""Generate an offline JSON export-name list from clean local PE DLLs.

Reads PE export directories with Python stdlib only (`struct`, `json`, `pathlib`)
so users can enrich `cuts api-hash-resolve --extra-exports <file.json>` without
committing binary DLLs or proprietary symbol tables to git.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path


def parse_pe_exports(path: Path) -> list[str]:
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return []
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + opt_sz > len(data) or opt_sz < 96:
        return []
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:  # PE32+
        exp_dir_off = opt_off + 112
    elif magic == 0x10B:  # PE32
        exp_dir_off = opt_off + 96
    else:
        return []
    if exp_dir_off + 8 > len(data):
        return []
    exp_rva, exp_sz = struct.unpack_from("<II", data, exp_dir_off)
    if exp_rva == 0 or exp_sz == 0:
        return []

    sec_off = opt_off + opt_sz
    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_sec):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((va, max(vsize, rsize), rptr, rsize))

    def rva_to_off(rva: int) -> int | None:
        for va, span, rptr, rsize in sections:
            if va <= rva < va + span:
                delta = rva - va
                if delta < rsize and rptr + delta < len(data):
                    return rptr + delta
        return None

    exp_file = rva_to_off(exp_rva)
    if exp_file is None or exp_file + 40 > len(data):
        return []
    num_names = struct.unpack_from("<I", data, exp_file + 24)[0]
    names_rva = struct.unpack_from("<I", data, exp_file + 32)[0]
    names_off = rva_to_off(names_rva)
    if names_off is None:
        return []

    out: list[str] = []
    for i in range(min(num_names, 16_384)):
        p = names_off + i * 4
        if p + 4 > len(data):
            break
        nrva = struct.unpack_from("<I", data, p)[0]
        noff = rva_to_off(nrva)
        if noff is None:
            continue
        end = data.find(b"\x00", noff, min(len(data), noff + 256))
        if end == -1:
            continue
        name = data[noff:end].decode("ascii", errors="ignore")
        if name:
            out.append(name)
    return sorted(set(out))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export PE DLL symbol names for api-hash-resolve.")
    parser.add_argument("--dll", action="append", default=[], help="Explicit DLL path(s) to scan.")
    parser.add_argument("--system-dir", help="Optional directory containing DLLs to scan.")
    parser.add_argument("--out", required=True, help="Output JSON path.")
    parser.add_argument("--max-dlls", type=int, default=64)
    args = parser.parse_args(argv)

    paths: list[Path] = [Path(p) for p in args.dll]
    if args.system_dir:
        sys_dir = Path(args.system_dir)
        if sys_dir.is_dir():
            for p in sorted(sys_dir.glob("*.dll"))[: max(1, args.max_dlls)]:
                paths.append(p)

    db: dict[str, list[str]] = {}
    for p in paths:
        if not p.is_file():
            continue
        exports = parse_pe_exports(p)
        if exports:
            db[p.name.lower()] = exports

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(db, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    total = sum(len(v) for v in db.values())
    print(f"Wrote {total} exports from {len(db)} DLL(s) to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

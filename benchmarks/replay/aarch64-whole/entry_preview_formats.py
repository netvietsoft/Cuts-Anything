"""Verify native entry previews over HTTP using bytes and headers from real files."""

from argparse import ArgumentParser
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import shutil
import struct
from tempfile import TemporaryDirectory
from threading import Barrier

from http_mcp import Client, server


def elf_coordinates(data):
    little_endian_elf = data[:4] == b"\x7fELF" and data[5] == 1
    assert little_endian_elf, data[:16]
    machine, = struct.unpack_from("<H", data, 18)
    is_64 = data[4] == 2
    entry, table = struct.unpack_from("<QQ" if is_64 else "<II", data, 24)
    width, count = struct.unpack_from("<HH", data, 54 if is_64 else 42)
    maps = []
    for index in range(count):
        row = table + index * width
        if is_64:
            kind, flags, offset, start, _, filesz, memsz = struct.unpack_from(
                "<IIQQQQQ", data, row)
        else:
            kind, offset, start, _, filesz, memsz, flags = struct.unpack_from(
                "<IIIIIII", data, row)
        if kind == 1 and flags & 1:
            maps.append((start, min(filesz, memsz), offset))
    architecture = {40: "arm", 62: "x86_64", 183: "aarch64"}[machine]
    mode = ("thumb" if entry & 1 else "arm") if machine == 40 else None
    address = entry & ~1 if machine == 40 else entry
    return dict(entry=entry, address=address, maps=maps, architecture=architecture,
                mode=mode, kind="elf")


def pe_coordinates(data):
    pe, = struct.unpack_from("<I", data, 0x3C)
    assert data[:2] == b"MZ" and data[pe:pe + 4] == b"PE\0\0"
    machine, count = struct.unpack_from("<HH", data, pe + 4)
    optional_size, = struct.unpack_from("<H", data, pe + 20)
    optional = pe + 24
    assert machine == 0xAA64 and data[optional:optional + 2] == b"\x0b\x02"
    entry, = struct.unpack_from("<I", data, optional + 16)
    base, = struct.unpack_from("<Q", data, optional + 24)
    maps = []
    for index in range(count):
        row = optional + optional_size + index * 40
        virtual, rva, raw, offset = struct.unpack_from("<IIII", data, row + 8)
        flags, = struct.unpack_from("<I", data, row + 36)
        if flags & 0x20000000:
            maps.append((base + rva, min(virtual or raw, raw), offset))
    return dict(entry=entry, address=base + entry, maps=maps, architecture="aarch64",
                mode=None, kind="pe")


def macho_coordinates(data):
    magic, cpu, _, filetype, count = struct.unpack_from("<IIIII", data)
    assert magic == 0xFEEDFACF and cpu == 0x0100000C
    if filetype == 12:
        return dict(entry=None, address=None, maps=[], architecture=None, mode=None,
                    kind="mach_o_fileset")
    assert filetype == 2
    row, entry, text = 32, None, None
    maps = []
    for _ in range(count):
        command, size = struct.unpack_from("<II", data, row)
        assert size >= 8 and row + size <= len(data)
        if command == 0x80000028:
            entry, = struct.unpack_from("<Q", data, row + 8)
        if command == 0x19:
            name, start, virtual, offset, raw, _, protection = struct.unpack_from(
                "<16sQQQQII", data, row + 8)
            if protection & 4:
                maps.append((start, min(virtual, raw), offset))
            if name.rstrip(b"\0") == b"__TEXT":
                assert text is None and offset == 0
                text = start
        row += size
    assert entry is not None and text is not None
    return dict(entry=entry, address=text + entry, maps=maps, architecture="aarch64",
                mode=None, kind="mach_o")


def file_offset(coordinates, address, size):
    matches = {offset + address - start for start, length, offset in coordinates["maps"]
               if start <= address and address + size <= start + length}
    assert len(matches) == 1, (address, size, matches, coordinates)
    return matches.pop()


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def verify(result, case, budget):
    label, _, coordinates, data, digest, name, supported = case
    assert result["storage"] == "transient"
    assert result["analysis_scope"] == "native_image_entry"
    assert result["artifact_sha256"] == digest and result["size"] == len(data)
    assert result["kind"] == coordinates["kind"], (label, result)
    assert result.get("architecture") == coordinates["architecture"], (label, result)
    assert all(key not in result for key in (
        "artifact_id", "graph_artifact_id", "decompilation_artifact_id", "sweep_id"))
    spans = []
    if supported:
        assert result["status"] in {"complete", "partial"}, (label, result)
        assert result["graph_status"] in {"complete", "partial"}, (label, result)
        candidate = result["candidate"]
        address = number(candidate["address"])
        assert address == coordinates["address"], (label, candidate)
        assert candidate.get("arm_mode") == coordinates["mode"], (label, candidate)
        if name is not None:
            assert candidate["name"] == name, (label, candidate)
        assert candidate["confidence"] == "image_entry"
        assert {"kind": "image_entry"} in candidate["evidence"]
        assert len(result["lines"]) <= 64 and 1 <= len(result["observed"]) <= budget
        for item in result["observed"]:
            observed_address = number(item["address"])
            observed_offset = number(item["file_offset"])
            size = item["size"]
            raw = base64.b64decode(item["data_base64"], validate=True)
            assert size > 0 and len(raw) == size and item["source_index"] == 0
            assert observed_offset == file_offset(coordinates, observed_address, size)
            assert raw == data[observed_offset:observed_offset + size]
            spans.append(dict(address=observed_address, file_offset=observed_offset,
                              source_index=item["source_index"], size=size, bytes=raw.hex()))
        assert any(span["address"] == address for span in spans)
        by_span = {(span["address"], span["size"], span["bytes"]) for span in spans}
        for line in result["lines"]:
            if source := line.get("source"):
                assert (number(source["address"]), source["size"], source["bytes"]) in by_span
    else:
        assert result["status"] == "unsupported" and result["message"], (label, result)
        if label == "ps5":
            assert "file-backed executable header entry" in result["message"], result
        if label == "apple":
            assert "standalone" in result["message"], result
        assert not result["lines"] and not result["observed"]
        assert "candidate" not in result and "graph_status" not in result
    return dict(label=label, max_instructions=budget, input_sha256=digest,
                header_entry=coordinates["entry"], candidate=result.get("candidate"),
                status=result["status"], graph_status=result.get("graph_status"),
                decompilation_status=result.get("decompilation_status"),
                output_truncated=result["output_truncated"], message=result.get("message"),
                observed=spans)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--engine", required=True, type=Path)
    parser.add_argument("--cpus", required=True)
    parser.add_argument("--busybox", type=Path,
                        default=Path("/tmp/cuts-thumb-it-oracle/busybox-unstripped"))
    parser.add_argument("--x86", type=Path, default=Path("/usr/bin/true"))
    parser.add_argument("--pe", type=Path, default=Path("/tmp/cuts-arm-smoke-pe.exe"))
    parser.add_argument("--macho", type=Path, default=Path("/tmp/cuts-arm-smoke-arm64e"))
    parser.add_argument("--ps5", type=Path,
                        default=Path("/tmp/cuts-ghidra.2K8Dip/libSceVshBrotli.sprx.elf"))
    parser.add_argument("--apple", type=Path,
                        default=Path("/tmp/cuts-apple-payp-oracle/apple-decoded.macho"))
    args = parser.parse_args()
    specs = [
        ("busybox", args.busybox, elf_coordinates, "_start", True),
        ("x86", args.x86, elf_coordinates, None, True),
        ("pe", args.pe, pe_coordinates, None, True),
        ("macho", args.macho, macho_coordinates, "__start", True),
        ("ps5", args.ps5, elf_coordinates, None, False),
        ("apple", args.apple, macho_coordinates, None, False),
    ]
    with TemporaryDirectory(prefix="cuts-entry-preview-formats-") as scratch:
        root = Path(scratch)
        inputs = root / "input"
        inputs.mkdir()
        cases = []
        for label, source, coordinate_reader, name, supported in specs:
            image = inputs / label
            shutil.copyfile(source, image)
            data = image.read_bytes()
            coordinates = coordinate_reader(data)
            if label == "ps5":
                assert coordinates["entry"] == 0
            cases.append((label, image, coordinates, data, hashlib.sha256(data).hexdigest(),
                          name, supported))
        store = root / "store"
        with server(args.engine.resolve(), cases[0][1], store, root / "resources", args.cpus,
                    jobs=8, sweep_jobs=None) as (port, _, _):
            paths_before = sorted(str(path.relative_to(store)) for path in store.rglob("*"))
            assert not any(path.is_file() for path in store.rglob("*"))
            with Client(port) as client:
                def preview(case, budget):
                    return client.call("preview_native_entry", path=case[1].name,
                                       max_instructions=budget)

                serial = [verify(preview(case, 256), case, 256) for case in cases]
                work = [(case, budget) for case in cases if case[-1] for budget in (1, 256)]
                expected = [preview(case, budget) for case, budget in work]

            barrier = Barrier(len(work), timeout=30)

            def concurrent(request):
                case, budget = request
                with Client(port) as client:
                    barrier.wait()
                    result = client.call("preview_native_entry", path=case[1].name,
                                         max_instructions=budget)
                    return result, client.connection.sock.getsockname()

            with ThreadPoolExecutor(max_workers=len(work)) as pool:
                replies = list(pool.map(concurrent, work))
            endpoints = {endpoint for _, endpoint in replies}
            assert len(endpoints) == len(work) == 8
            checks = []
            for (result, _), baseline, (case, budget) in zip(replies, expected, work, strict=True):
                assert result == baseline, (case[0], budget)
                checks.append(verify(result, case, budget))
            assert not any(path.is_file() for path in store.rglob("*"))
            paths_after = sorted(str(path.relative_to(store)) for path in store.rglob("*"))
        files = [str(path.relative_to(store)) for path in store.rglob("*") if path.is_file()]
        assert not files, files
        report = dict(serial=serial, concurrent={"clients": len(work), "checks": checks},
                      committed_store_files=files, store_paths_before=paths_before,
                      store_paths_after=paths_after)
    args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()

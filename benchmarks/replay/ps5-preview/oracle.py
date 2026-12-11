"""Independent byte and unwind witness for one local PS5 ELF function."""

import argparse
import hashlib
import json
from pathlib import Path
import struct


FIXTURE_SHA256 = "039e3f62a14deb0f87b710a697215065a4d621d3552f69af7b6207e8d1c02c2c"
ADDRESS = 0x7110
RETURN_VALUE = 0x30000
NEGATIVE_CONTROL_RETURN = 0x30008
ORIGINAL_BYTES = bytes.fromhex("488d05e98e0200c3")

PT_LOAD = 1
PT_GNU_EH_FRAME = 0x6474E550
PF_X = 1
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def program_headers(data):
    require(
        len(data) >= 64
        and data[:7] == b"\x7fELF\x02\x01\x01"
        and struct.unpack_from("<HH", data, 16) == (0xFE18, 62),
        "expected a little-endian x86-64 PS5 ELF",
    )
    require(
        struct.unpack_from("<Q", data, 40)[0] == 0
        and struct.unpack_from("<H", data, 60)[0] == 0,
        "expected a sectionless ELF",
    )
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(
        offset >= 64 and size == PROGRAM_HEADER.size and offset + size * count <= len(data),
        "invalid program header table",
    )
    return [
        PROGRAM_HEADER.unpack_from(data, offset + size * index) for index in range(count)
    ]


def file_offset(data, headers, address, size, flags=0):
    matches = [
        offset + address - start
        for kind, perms, offset, start, _, file_size, _, _ in headers
        if kind == PT_LOAD and perms & flags == flags
        and start <= address and address + size <= start + file_size
        and offset + file_size <= len(data)
    ]
    require(len(matches) == 1, f"no unique file-backed mapping for {address:#x}")
    return matches[0]


def unwind_record(data, headers):
    segments = [header for header in headers if header[0] == PT_GNU_EH_FRAME]
    require(len(segments) == 1, "expected a unique GNU unwind header")
    _, _, offset, start, _, size, _, _ = segments[0]
    require(
        size >= 12 and offset + size <= len(data)
        and data[offset:offset + 4] == b"\x01\x1b\x03\x3b",
        "unexpected GNU unwind table encoding",
    )
    # Version 1 with a PC-relative signed 32-bit EH frame pointer, an unsigned
    # 32-bit table count, and data-relative signed 32-bit table pairs.
    frame_delta, count = struct.unpack_from("<iI", data, offset + 4)
    require(size == 12 + count * 8, "invalid GNU unwind table size")
    entries = struct.iter_unpack("<ii", data[offset + 12:offset + size])
    matches = [start + fde for entry, fde in entries if start + entry == ADDRESS]
    require(len(matches) == 1, "expected a unique unwind entry for the function")
    fde_address = matches[0]
    fde_offset = file_offset(data, headers, fde_address, 16)
    record_size, cie_delta, pc_delta, extent = struct.unpack_from("<IIii", data, fde_offset)
    require(record_size >= 12, "invalid frame description record size")
    file_offset(data, headers, fde_address, record_size + 4)
    cie_address = fde_address + 4 - cie_delta
    cie_offset = file_offset(data, headers, cie_address, 17)
    require(
        start + 4 + frame_delta <= cie_address < fde_address
        and data[cie_offset + 4:cie_offset + 17]
        == b"\0\0\0\0\x01zR\0\x01\x78\x10\x01\x1b",
        "unexpected CIE or FDE address encoding",
    )
    require(
        fde_address + 8 + pc_delta == ADDRESS and extent == len(ORIGINAL_BYTES),
        "unwind range disagrees with the selected function",
    )
    return {"fde_address": fde_address, "start": ADDRESS, "size": extent}


def inspect_leaf(data, expected_return):
    headers = program_headers(data)
    offset = file_offset(data, headers, ADDRESS, len(ORIGINAL_BYTES), PF_X)
    raw = data[offset:offset + len(ORIGINAL_BYTES)]
    require(
        raw[:3] == b"\x48\x8d\x05" and raw[7:] == b"\xc3",
        "expected exactly LEA RAX,[RIP+disp32] and near RET",
    )
    # REX.W + LEA + ModRM 00:000:101 uses RAX and RIP-relative disp32.
    # LEA computes the address without reading from it. RET preserves RAX.
    displacement = struct.unpack_from("<i", raw, 3)[0]
    value = (ADDRESS + 7 + displacement) % (1 << 64)
    require(value == expected_return, f"unexpected return value {value:#x}")
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "address": ADDRESS,
        "file_offset": offset,
        "size": len(raw),
        "bytes": raw.hex(),
        "instructions": [
            {
                "address": ADDRESS,
                "file_offset": offset,
                "size": 7,
                "bytes": raw[:7].hex(),
                "mnemonic": "lea",
            },
            {
                "address": ADDRESS + 7,
                "file_offset": offset + 7,
                "size": 1,
                "bytes": raw[7:].hex(),
                "mnemonic": "ret",
            },
        ],
        "return_value": value,
        "unwind": unwind_record(data, headers),
    }


def verify_fixture_bytes(data):
    digest = hashlib.sha256(data).hexdigest()
    require(digest == FIXTURE_SHA256, f"fixture SHA-256 mismatch: {digest}")
    witness = inspect_leaf(data, RETURN_VALUE)
    require(witness["bytes"] == ORIGINAL_BYTES.hex(), "fixture instructions differ")
    return witness


def verify_fixture(path):
    return verify_fixture_bytes(Path(path).read_bytes())


def create_negative_control(source, destination):
    data = Path(source).read_bytes()
    witness = verify_fixture_bytes(data)
    destination = Path(destination)
    require(
        not destination.resolve().is_relative_to(Path(__file__).resolve().parents[3]),
        "place the local fixture copy outside the repository",
    )
    mutant = bytearray(data)
    struct.pack_into("<i", mutant, witness["file_offset"] + 3, NEGATIVE_CONTROL_RETURN - (ADDRESS + 7))
    control = inspect_leaf(mutant, NEGATIVE_CONTROL_RETURN)
    # Exclusive creation protects the source and any prior benchmark files.
    with destination.open("xb") as output:
        output.write(mutant)
    require(
        hashlib.sha256(destination.read_bytes()).hexdigest() == control["sha256"],
        "negative control did not round-trip",
    )
    return control


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--negative-control", type=Path)
    args = parser.parse_args()
    try:
        report = {"original": verify_fixture(args.fixture)}
        if args.negative_control:
            report["negative_control"] = create_negative_control(
                args.fixture, args.negative_control
            )
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

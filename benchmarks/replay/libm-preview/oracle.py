"""Witness the preferred-VA Libm_start register return in the pinned parent Mach-O."""

from argparse import ArgumentParser
from hashlib import file_digest
import json
from pathlib import Path
import struct

SOURCE_SHA256 = "b9dd1cdf46a499b43fbd2a304ee0da2a2311bfbde5f7bc7bd1cf1e3b9c4b8142"
MEMBER = "com.apple.kec.Libm"
MEMBER_ORDINAL = 1
ADDRESS = 0xFFFFFE0007F98000
SIZE = 12


def read_at(source, offset, size):
    source.seek(offset)
    data = source.read(size)
    if len(data) != size:
        raise ValueError(f"Short Mach-O read at {offset:#x}")
    return data


def load_commands(source, header_offset):
    header = read_at(source, header_offset, 32)
    magic, cpu, subtype, kind, count, size, _, _ = struct.unpack("<8I", header)
    if (magic, cpu, subtype & 0xFF) != (0xFEEDFACF, 0x0100000C, 2):
        raise ValueError("Expected a 64-bit arm64e Mach-O")
    data = read_at(source, header_offset + 32, size)
    offset = 0
    commands = []
    for _ in range(count):
        command, length = struct.unpack_from("<II", data, offset)
        if length < 8 or offset + length > size:
            raise ValueError("Invalid load command size")
        commands.append((command, data[offset:offset + length]))
        offset += length
    if offset != size:
        raise ValueError("Load commands did not consume their declared range")
    return kind, commands


def segment(command):
    name, address, vm_size, offset, size, _, protection = struct.unpack_from(
        "<16s4Q2I", command, 8,
    )
    return {
        "name": name.rstrip(b"\0").decode(),
        "address": address,
        "vm_size": vm_size,
        "file_offset": offset,
        "file_size": size,
        "protection": protection,
    }


def decode_starts(data, base):
    starts = []
    delta, shift = 0, 0
    for index, byte in enumerate(data):
        delta |= (byte & 127) << shift
        if delta > 0xFFFFFFFFFFFFFFFF or shift >= 64:
            raise ValueError("Invalid function-start ULEB128")
        if byte & 128:
            shift += 7
            continue
        if delta == 0:
            if shift or any(data[index + 1:]):
                raise ValueError("Invalid function-start terminator or padding")
            return starts
        base += delta
        starts.append(base)
        delta, shift = 0, 0
    raise ValueError("Missing function-start terminator")


def verify_fixture(image):
    with Path(image).open("rb") as source:
        if file_digest(source, "sha256").hexdigest() != SOURCE_SHA256:
            raise ValueError("Parent Mach-O SHA-256 differs from the pinned input")
        kind, parent = load_commands(source, 0)
        if kind != 12:  # MH_FILESET
            raise ValueError("Expected a Mach-O fileset")
        entries = [data for kind, data in parent if kind == 0x80000035]  # LC_FILESET_ENTRY
        entry = entries[MEMBER_ORDINAL]
        member_address, header_offset, name_offset, _ = struct.unpack_from("<QQII", entry, 8)
        if not 32 <= name_offset < len(entry) or (
            entry[name_offset:].split(b"\0", 1)[0].decode() != MEMBER
        ):
            raise ValueError("Fileset entry at the pinned ordinal is not Libm")

        _, commands = load_commands(source, header_offset)
        segments = [segment(data) for kind, data in commands if kind == 0x19]  # LC_SEGMENT_64
        text, = [item for item in segments if item["name"] == "__TEXT"]
        executable, = [item for item in segments if item["protection"] & 4]
        linkedit, = [item for item in segments if item["name"] == "__LINKEDIT"]
        starts_command, = [data for kind, data in commands if kind == 0x26]  # LC_FUNCTION_STARTS
        starts_offset, starts_size = struct.unpack_from("<II", starts_command, 8)
        if not (
            linkedit["file_offset"] <= starts_offset
            and starts_offset + starts_size <= linkedit["file_offset"] + linkedit["file_size"]
        ):
            raise ValueError("Function starts are outside the file-backed __LINKEDIT range")
        starts_data = read_at(source, starts_offset, starts_size)
        starts = decode_starts(starts_data, text["address"])
        if len(starts) != 55 or starts[:2] != [ADDRESS, ADDRESS + SIZE]:
            raise ValueError("Function starts differ from the selected routine and next entry")
        within_exec = ADDRESS - executable["address"]
        if not (
            executable["name"] == "__TEXT_EXEC"
            and 0 <= within_exec
            and within_exec + SIZE <= min(executable["file_size"], executable["vm_size"])
        ):
            raise ValueError("Selected bytes are not inside the file-backed executable segment")
        file_offset = executable["file_offset"] + within_exec
        data = read_at(source, file_offset, SIZE)

    words = struct.unpack("<3I", data)
    if words != (0xD503245F, 0x52800000, 0xD65F03C0):
        raise ValueError("Selected AArch64 encodings differ from BTI C, MOV W0,#0, RET")
    return {
        "sha256": SOURCE_SHA256,
        "member": MEMBER,
        "fileset_ordinal": MEMBER_ORDINAL,
        "fileset_entry_count": len(entries),
        "member_address": member_address,
        "member_header_file_offset": header_offset,
        "address": ADDRESS,
        "file_offset": file_offset,
        "bytes": data.hex(),
        "size": SIZE,
        "segment": executable,
        "function_starts": {
            "file_offset": starts_offset,
            "size": starts_size,
            "bytes": starts_data.hex(),
            "base_address": text["address"],
            "count": len(starts),
            "first_address": starts[0],
            "next_address": starts[1],
        },
        "instructions": [
            {
                "address": ADDRESS + 4 * index,
                "file_offset": file_offset + 4 * index,
                "bytes": data[4 * index:4 * index + 4].hex(),
                "word": f"{word:#010x}",
                "decode": decode,
            }
            for index, (word, decode) in enumerate(zip(words, ("BTI C", "MOV W0, #0", "RET X30")))
        ],
        "return_value": 0,
        "scope": (
            "On entry and successful register return, MOVZ W0,#0 (MOV alias) writes W0=0 "
            "and clears X0[63:32]. RET X30 returns without changing X0. BTI C is "
            "evidence of a call landing-pad encoding. Branch-target state, exceptions, "
            "and runtime entry or return behavior are outside this witness."
        ),
    }


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    print(json.dumps(verify_fixture(parser.parse_args().image), indent=2))

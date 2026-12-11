#!/usr/bin/env python3
"""Replay rounding and conversion effects captured from Apple Libm and a fixture."""

import argparse
import base64
import hashlib
import itertools
import json
import re
import struct
import subprocess
from collections import Counter
from pathlib import Path

from model import ROUNDING, expected, scenarios


WIDTH = {"h": 16, "s": 32, "d": 64, "w": 32, "x": 64}
FP_PREFIX = {16: "h", 32: "s", 64: "d"}
GP_PREFIX = {32: "w", 64: "x"}
FORMS = {"fcvt", "scvtf", "ucvtf"}
FORMS |= {"frint" + letter for letter in "aimnpxz"}
FORMS |= {"fcvt" + letter + sign for letter in ROUNDING for sign in "su"}
SCALAR = re.compile(
    r"(?P<op>\w+) (?P<dst>(?:[hsd]\d+|[wx](?:\d+|zr))), "
    r"(?P<src>(?:[hsd]\d+|[wx](?:\d+|zr)))(?:, #(?P<scale>0x[\da-f]+|\d+))?"
)
OTHER_CONVERSIONS = {"fcvtl", "fcvtl2", "fcvtn", "fcvtn2", "fcvtxn", "fcvtxn2"}


def assemble(args, source, executable):
    subprocess.run(
        [args.clang, "--target=aarch64-linux-gnu", "-march=armv8.3-a+fp16",
         f"--ld-path={args.lld}", "-nostdlib", "-static", "-o", executable, source],
        check=True,
    )


def fixture_mnemonics():
    for fp in FP_PREFIX.values():
        for suffix in "aimnpxz":
            yield f"frint{suffix} {fp}3, {fp}4"
        for gp in GP_PREFIX.values():
            for op in ("scvtf", "ucvtf"):
                yield f"{op} {fp}3, {gp}4"
                yield f"{op} {fp}3, {gp}4, #1"
                yield f"{op} {fp}3, {gp}4, #{WIDTH[gp]}"
            for suffix, sign in itertools.product(ROUNDING, "su"):
                yield f"fcvt{suffix}{sign} {gp}3, {fp}4"
            for sign in "su":
                yield f"fcvtz{sign} {gp}3, {fp}4, #1"
                yield f"fcvtz{sign} {gp}3, {fp}4, #{WIDTH[gp]}"
            yield f"scvtf {fp}3, {gp}zr"
            yield f"fcvtzs {gp}zr, {fp}4"
    yield "fcvt s3, d4"
    yield "fcvt d3, s4"


def capture_fixture(args):
    source = args.output / "rounding-fixture.s"
    executable = args.output / "rounding-fixture"
    store = args.output / "fixture-store"
    opcodes = ["    " + line for line in fixture_mnemonics()]
    source.write_text("\n".join([
        ".text", ".globl _start", ".type _start, %function", "_start:",
        *opcodes, "    ret", ".size _start, .-_start", "",
    ]))
    assemble(args, source, executable)

    def cuts(*arguments):
        return json.loads(subprocess.check_output([
            args.engine, *map(str, arguments), "--store", str(store),
        ]))

    dump = subprocess.check_output([args.objdump, "-d", executable], text=True)
    match = re.search(r"^([0-9a-f]+) <_start>:$", dump, re.MULTILINE)
    assert match, dump
    address = f"0x{int(match[1], 16):x}"
    graph = cuts("analyze", executable, "--address", address)
    binary_id, graph_id = graph["binary_id"], graph["artifact_id"]
    graph_page = cuts("read", binary_id, address, "--artifact-id", graph_id)
    assert sum(len(block["instructions"]) for block in graph_page["blocks"]) == len(opcodes) + 1
    dec = cuts("decompile-id", binary_id, "--address", address, "--graph-artifact-id", graph_id)
    capture = {"blocks": graph_page["blocks"]}
    for document in ("ir", "ssa"):
        chunks = []
        offset = 0
        while offset is not None:
            page = cuts("read-semantic-document", binary_id, address, dec["artifact_id"], document, "--offset", offset)
            chunks.append(base64.b64decode(page["data_base64"], validate=True))
            offset = page["next_offset"]
        data = b"".join(chunks)
        assert len(data) == page["document_bytes"]
        assert hashlib.sha256(data).hexdigest() == page["document_sha256"]
        capture[document] = {"document": json.loads(data)}
    (args.output / "fixture-artifacts.json").write_text(json.dumps([capture], indent=2) + "\n")
    return capture


def register_name(slice_, kind, width):
    assert slice_["low_bit"] == 0 and slice_["bits"] == width, slice_
    root = slice_["root"]
    assert re.fullmatch(kind + r"\d+", root), slice_
    return root[1:]


def source_name(value, prefixes, family, width):
    prefix = prefixes[width]
    if value["kind"] == "constant":
        assert family == "x" and value["bits"] == width and value["value"] == 0, value
        return prefix + "zr"
    assert value["kind"] == "read" and value["location"]["kind"] == "register", value
    return prefix + register_name(value["location"]["slice"], family, width)


def reconstruct(effect):
    operation = effect["op"]
    destination = effect["destination"]
    if effect["kind"] == "aarch64_float":
        width = effect["bits"]
        source, = effect["operands"]
        if operation == "convert":
            mnemonic, from_width = "fcvt", 96 - width
        else:
            info = operation["round_to_integral"]
            suffix = {mode: suffix for suffix, mode in ROUNDING.items()}.get(info["round"])
            if suffix is None:
                assert info["round"] == "fpcr", info
                suffix = "x" if info["exact"] else "i"
            else:
                assert not info["exact"], info
            mnemonic, from_width = "frint" + suffix, width
        dest_number = register_name(destination, "v", 128)
        assert register_name(effect["merge_from"], "v", 128) == dest_number
        source_register = source_name(source, FP_PREFIX, "v", from_width)
        return f"{mnemonic} {FP_PREFIX[width]}{dest_number}, {source_register}"

    assert effect["kind"] == "aarch64_float_fixed", effect
    floating = effect["floating_bits"]
    integer = effect["integer_bits"]
    fractional = effect["fractional_bits"]
    assert 0 <= fractional <= integer
    if isinstance(operation, str):
        mnemonic = {"from_signed": "scvtf", "from_unsigned": "ucvtf"}[operation]
        dest_number = register_name(destination, "v", 128)
        assert register_name(effect["merge_from"], "v", 128) == dest_number
        destination_name = FP_PREFIX[floating] + dest_number
        source_register = source_name(effect["source"], GP_PREFIX, "x", integer)
    else:
        (direction, info), = operation.items()
        suffix = {mode: suffix for suffix, mode in ROUNDING.items()}[info["round"]]
        sign = {"to_signed": "s", "to_unsigned": "u"}[direction]
        mnemonic = "fcvt" + suffix + sign
        assert not fractional or suffix == "z", effect
        destination_name = GP_PREFIX[integer] + (
            "zr" if destination is None else register_name(destination, "x", integer)
        )
        assert effect["merge_from"] is None, effect
        source_register = source_name(effect["source"], FP_PREFIX, "v", floating)
    scale = f", #{fractional}" if fractional else ""
    return f"{mnemonic} {destination_name}, {source_register}{scale}"


def verify_ssa(effect, binding, definitions):
    assert binding["effect_index"] == 0, binding
    operands = effect.get("operands", [effect.get("source")])
    reads = {"fpcr", "fpsr"}
    reads.update(value["location"]["slice"]["root"] for value in operands if value["kind"] == "read")
    merge_from = effect["merge_from"]
    if merge_from is not None:
        reads.add(merge_from["root"])
    writes = ["fpsr"]
    if effect["destination"] is not None:
        writes.insert(0, effect["destination"]["root"])

    def roots(ids):
        return [definitions[id]["root"] for id in ids]

    assert set(roots(binding["reads"])) == reads and roots(binding["writes"]) == writes, (
        effect, binding, reads, writes, roots(binding["reads"]), roots(binding["writes"])
    )


def source_address(value):
    return int(value, 16) if isinstance(value, str) else value


def replay_words(captures):
    words, addresses = {}, {}
    forms, excluded = Counter(), Counter()
    for entry in captures:
        ir = entry["ir"]["document"]
        ssa = entry["ssa"]["document"]
        assert ir["schema_version"] >= 29, ir["schema_version"]
        sources = {
            source_address(ins["address"]): ins for block in entry["blocks"] for ins in block["instructions"]
        }
        bindings = {ins["address"]: ins for block in ssa["blocks"] for ins in block["instructions"]} if ssa else {}
        definitions = {item["id"]: item["variable"] for item in ssa["definitions"]} if ssa else {}
        instructions = {
            ins["address"]: ins for block in ir["blocks"] for ins in block["instructions"]
        }
        for address, original in sources.items():
            assembly = original["text"]
            mnemonic = assembly.split()[0]
            if mnemonic in OTHER_CONVERSIONS:
                excluded[assembly] += 1
                continue
            if mnemonic not in FORMS:
                continue
            parsed = SCALAR.fullmatch(assembly)
            if not parsed or (mnemonic == "fcvt" and "h" in (parsed["dst"][0], parsed["src"][0])):
                excluded[assembly] += 1
                continue
            instruction = instructions[address]
            assert instruction["status"] == "exact" and instruction["bytes"] == original["bytes"], (original, instruction)
            effect, = instruction["effects"]
            reconstructed = reconstruct(effect)
            expected_syntax = f"{mnemonic} {parsed['dst']}, {parsed['src']}"
            if parsed["scale"]:
                expected_syntax += f", #{int(parsed['scale'], 0)}"
            assert reconstructed == expected_syntax, (original, reconstructed)
            binding, = bindings[address]["effects"]
            verify_ssa(effect, binding, definitions)
            word = int.from_bytes(bytes.fromhex(original["bytes"]), "little")
            assert words.setdefault(word, reconstructed) == reconstructed, (original, instruction)
            assert addresses.setdefault(address, word) == word, (original, instruction)
            forms[mnemonic] += 1
    assert words and forms
    return words, len(addresses), forms, excluded


def emit_case(program, index, word, syntax, case, fpcr, source_word, sticky):
    parsed = SCALAR.fullmatch(syntax)
    source, dest = parsed["src"], parsed["dst"]
    source_width, dest_width = WIDTH[source[0]], WIDTH[dest[0]]
    gp_registers = {reg[1:] for reg in (source, dest) if reg[0] in "wx"}
    tmp = next(
        f"x{reg}" for reg in range(8, 15) if str(reg) not in gp_registers
    )
    vector = dest[0] in "hsd"
    if vector:
        program.append(f"movi v{dest[1:]}.16b, #0xa5")
    elif dest[1:] != "zr":
        program.append(f"mov x{dest[1:]}, #-1")
    if source[1:] != "zr":
        program.append(f"ldr {tmp}, ={source_word:#x}")
        if source[0] in "hsd":
            program.append(
                f"ins v{source[1:]}.{FP_PREFIX[source_width]}[0], "
                + ("w" if source_width < 64 else "x") + tmp[1:]
            )
        else:
            program.append(f"mov x{source[1:]}, {tmp}")
    for reg, value in (("fpcr", fpcr), ("fpsr", sticky), ("nzcv", 0xa0000000)):
        program.extend([f"ldr {tmp}, ={value:#x}", f"msr {reg}, {tmp}"])
    program.extend([f".inst 0x{word:08x}", ".pushsection .rodata", f"word{index}:", syntax, ".popsection"])
    if vector:
        program.append(f"str q{dest[1:]}, [sp]")
    else:
        program.extend([f"str x{dest[1:]}, [sp]", "str xzr, [sp, #8]"])
    for offset, reg in enumerate(("nzcv", "fpsr", "fpcr"), 2):
        program.extend([f"mrs {tmp}, {reg}", f"str {tmp}, [sp, #{offset * 8}]"])
    program.extend([
        f"adrp {tmp}, word{index}", f"add {tmp}, {tmp}, :lo12:word{index}",
        f"ldr w{tmp[1:]}, [{tmp}]", f"str {tmp}, [sp, #40]",
        "mov x0, #1", "mov x1, sp", "mov x2, #48", "mov x8, #64", "svc #0",
    ])
    if index % 16 == 15:
        program.extend([f"b pool{index}", ".ltorg", f"pool{index}:"])
    fractional = int(parsed["scale"], 0) if parsed["scale"] else 0
    result, flags = expected(
        parsed["op"], source_width, dest_width, source_word & ((1 << source_width) - 1), fpcr, fractional
    )
    return (f"{syntax} / {case}", (0 if dest[1:] == "zr" else result, 0, 0xa0000000, flags | sticky, fpcr, word))


def execute(args, words, label):
    program = [".text", ".globl _start", "_start:", "sub sp, sp, #48"]
    checks = []
    for word, syntax in sorted(words.items()):
        parsed = SCALAR.fullmatch(syntax)
        source, dest = parsed["src"], parsed["dst"]
        fractional = int(parsed["scale"], 0) if parsed["scale"] else 0
        vectors = scenarios(parsed["op"], WIDTH[source[0]], WIDTH[dest[0]], fractional)
        if source[1:] == "zr":
            vectors = [("zero_register", 0, 0)]
        for name, source_word, fpcr in vectors:
            if source[0] == "w":
                # Check that a W input ignores the upper 32 bits of the physical X register.
                source_word |= 0x7c628a1000000000
            sticky = {
                "negative_zero": 0x2, "zero": 0x2, "zero_register": 0x2,
                "positive_half": 0x1, "signaling_nan": 0x10,
            }.get(name, 0)
            checks.append(emit_case(program, len(checks), word, syntax, name, fpcr, source_word, sticky))
    program.extend(["mov x0, #0", "mov x8, #93", "svc #0", ".ltorg", ""])
    source_file = args.output / f"{label}-replay.s"
    source_file.write_text("\n".join(program))
    executable = args.output / f"{label}-replay"
    assemble(args, source_file, executable)
    raw = subprocess.check_output([args.qemu, "-cpu", "max", executable])
    outputs = list(struct.iter_unpack("<6Q", raw))
    assert len(outputs) == len(checks), (len(outputs), len(checks))
    names = ("result", "vector upper", "NZCV", "FPSR", "FPCR", "re-encoded word")
    errors = []
    for (label, expected_), output in zip(checks, outputs, strict=True):
        differences = [f"{name} expected {a:#x}, got {b:#x}" for name, a, b in zip(names, expected_, output, strict=True) if a != b]
        if differences:
            errors.append((label, differences))
    for label, differences in errors[:20]:
        print(label, "; ".join(differences))
    assert not errors, f"{len(errors)} mismatches across {len(checks)} checks"
    print(f"QEMU executed {len(checks)} cases for {len(words)} unique original instruction words")
    return len(checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--qemu", default="qemu-aarch64")
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--lld", default="ld.lld-18")
    parser.add_argument("--objdump", default="llvm-objdump-18")
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    versions = {
        name: subprocess.check_output([getattr(args, name), "--version"], text=True).splitlines()[0]
        for name in ("engine", "qemu", "clang", "lld", "objdump")
    }
    for version in versions.values():
        print(version)
    real_capture = args.capture.read_bytes()
    report = {
        "versions": versions,
        "libm_capture_sha256": hashlib.sha256(real_capture).hexdigest(),
        "qemu_cpu": "max",
        "fpcr_merge_mode_executed": False,
    }
    for label, captures in (
        ("Libm", json.loads(real_capture)),
        ("Synthetic", [capture_fixture(args)]),
    ):
        words, addresses, forms, excluded = replay_words(captures)
        if label == "Synthetic":
            fixture_forms = Counter(line.split()[0] for line in fixture_mnemonics())
            assert forms == fixture_forms and addresses == len(words) == sum(fixture_forms.values())
        print(f"{label}: {addresses} source addresses, {len(words)} unique words, {sum(forms.values())} SSA effect binding checks")
        print(f"{label} mnemonics including overlapping captures: {dict(sorted(forms.items()))}")
        if excluded:
            print(f"{label} out-of-scope instruction forms: {dict(sorted(excluded.items()))}")
        report[label.lower()] = {
            "addresses": addresses,
            "instruction_words": len(words),
            "ssa_effect_checks": sum(forms.values()),
            "mnemonics": dict(sorted(forms.items())),
            "excluded": dict(sorted(excluded.items())),
            "qemu_cases": execute(args, words, label.lower()),
        }
    (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()

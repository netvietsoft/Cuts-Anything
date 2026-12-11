#!/usr/bin/env python3
"""Compare saved A64 arithmetic IR and SSA with LLVM and QEMU execution."""

import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess

from model import apply, effect_roots, effective_address, mask, signed


ARITHMETIC = {"adc", "adcs", "sbc", "sbcs", "ngc", "ngcs", "umulh", "smulh", "clz", "cls"}
PACKED = {"dup", "ins", "shl", "movi", "mvni"}
SYNTAX = re.compile(r"^\s*([\da-f]+):\s+([\da-f]{8}|(?:[\da-f]{2} ){3}[\da-f]{2})\s+([^;]+)")
REGISTER = re.compile(r"\b([wxvbdhsq])(\d+|zr)\b")
INDEXED = re.compile(r"ldr ([wx](?:\d+|zr)), \[(x\d+|sp), ([wx](?:\d+|zr))(?:, (\w+)(?: #(\S+))?)?\]$")
WITNESSES = {
    "add192": ["adds x0, x0, x3", "adcs x1, x1, x4", "adc x2, x2, x5"],
    "sub192": ["subs x0, x0, x3", "sbcs x1, x1, x4", "sbc x2, x2, x5"],
    "muladd128": ["umulh x3, x0, x1", "mul x0, x0, x1",
                  "adds x0, x0, x2", "adc x1, x3, xzr"],
}


def fixture_mnemonics():
    for family in ("w", "x"):
        for op in ("adc", "adcs", "sbc", "sbcs"):
            for dst, lhs, rhs in ((3, 4, 5), (4, 4, 5), (5, 4, 5), (3, 4, 4),
                                  ("zr", 4, 5), (3, "zr", 5), (3, 4, "zr"),
                                  (3, "zr", "zr")):
                yield f"{op} {family}{dst}, {family}{lhs}, {family}{rhs}"
        for op in ("clz", "cls"):
            yield f"{op} {family}3, {family}4"
            yield f"{op} {family}4, {family}4"
            yield f"{op} {family}3, {family}zr"
            yield f"{op} {family}zr, {family}4"
    for op in ("umulh", "smulh"):
        yield f"{op} x3, x4, x5"
        yield f"{op} x4, x4, x5"
        yield f"{op} x5, x4, x5"
        yield f"{op} x3, xzr, x5"
        yield f"{op} xzr, x4, x5"
    for op in ("add", "sub"):
        yield f"{op} d3, d4, d5"
        yield f"{op} d4, d4, d5"
        yield f"{op} d5, d4, d5"
    for lane, max_lanes, size in (("b", 16, 8), ("h", 8, 16), ("s", 4, 32), ("d", 2, 64)):
        gpr = "x" if size == 64 else "w"
        for n in (max_lanes // 2, max_lanes):
            if n > 1:
                yield f"dup v3.{n}{lane}, {gpr}4"
                yield f"dup v4.{n}{lane}, {gpr}zr"
                yield f"dup v3.{n}{lane}, v4.{lane}[{max_lanes - 1}]"
                yield f"dup v4.{n}{lane}, v4.{lane}[{max_lanes - 1}]"
                for shift in (0, size // 2, size - 1):
                    yield f"shl v3.{n}{lane}, v4.{n}{lane}, #{shift}"
                if size != 64:
                    yield f"movi v3.{n}{lane}, #0xa5"
                if size in (16, 32):
                    for shift in range(0, size, 8):
                        if shift:
                            yield f"movi v3.{n}{lane}, #0x85, lsl #{shift}"
                        yield f"mvni v3.{n}{lane}, #0x32" + (f", lsl #{shift}" if shift else "")
                if size == 32:
                    for mode in ("movi", "mvni"):
                        for shift in (8, 16):
                            yield f"{mode} v3.{n}{lane}, #0x7f, msl #{shift}"
        yield f"dup {lane}3, v4.{lane}[{max_lanes - 1}]"
        yield f"ins v3.{lane}[{max_lanes - 1}], {gpr}4"
        yield f"ins v3.{lane}[{max_lanes - 1}], v4.{lane}[0]"
        yield f"ins v4.{lane}[{max_lanes - 1}], v4.{lane}[0]"
    yield "shl d3, d4, #63"
    yield "movi d3, #0xff00ffffff0000ff"
    yield "movi v3.2d, #0x0000ff0000ff00ff"
    yield "mov v3.16b, v4.16b"
    yield "mov v3.8b, v4.8b"


def indexed_mnemonics():
    for family, shift in (("w", 2), ("x", 3)):
        for destination in ("3", "4", "5", "zr"):
            for index, mode in (("w5", "uxtw"), ("w5", "sxtw"), ("x5", "sxtx"), ("x5", "lsl")):
                unscaled = f", {mode}" if mode != "lsl" else ""
                yield f"ldr {family}{destination}, [x4, {index}{unscaled}]"
                yield f"ldr {family}{destination}, [x4, {index}, {mode} #{shift}]"
        yield f"ldr {family}3, [x4, xzr, lsl #{shift}]"
        yield f"ldr {family}3, [sp, w5, sxtw #{shift}]"


def assemble(args, name, program):
    source, executable = (args.output / f"{name}{suffix}" for suffix in (".s", ".elf"))
    source.write_text("\n".join(program) + "\n", encoding="utf-8")
    subprocess.run([args.clang, "--target=aarch64-linux-gnu", "-march=armv8-a",
                    f"--ld-path={args.lld}", "-nostdlib", "-static", "-o", executable, source],
                   check=True)
    return executable


def dump(args, path):
    return subprocess.check_output([args.objdump, "-d", path], text=True)


def decoded_words(disassembly):
    for line in disassembly.splitlines():
        if match := SYNTAX.match(line):
            address, encoded, syntax = match.groups()
            value = (int.from_bytes(bytes.fromhex(encoded), "little") if " " in encoded
                     else int(encoded, 16))
            yield int(address, 16), value, " ".join(syntax.split())


def capture_fixture(args):
    def cuts(*arguments):
        return json.loads(subprocess.check_output([
            args.engine, *map(str, arguments), "--store", str(args.output / "fixture-store"),
        ]))

    names = {"_start": list(fixture_mnemonics()), "indexed": list(indexed_mnemonics()), **WITNESSES}
    program = [".text"]
    for name, lines in names.items():
        program.extend([f".globl {name}", f".type {name}, %function", f"{name}:",
                        *lines, "ret", f".size {name}, .-{name}"])
    executable = assemble(args, "fixture", program)
    disassembly = dump(args, executable)
    fixture_words = {address: value for address, value, _ in decoded_words(disassembly)}
    captures = {}
    for name, lines in names.items():
        matched = re.search(rf"^([0-9a-f]+) <{name}>:$", disassembly, re.MULTILINE)
        assert matched, disassembly
        address = f"0x{int(matched[1], 16):x}"
        graph = cuts("analyze", executable, "--address", address)
        binary_id, graph_id = graph["binary_id"], graph["artifact_id"]
        graph_page = cuts("read", binary_id, address, "--artifact-id", graph_id)
        observed = [ins for block in graph_page["blocks"] for ins in block["instructions"]]
        assert len(observed) == len(lines) + 1
        assert all(fixture_words[source_address(ins["address"])] == word(ins) for ins in observed)
        dec = cuts("decompile-id", binary_id, "--address", address, "--graph-artifact-id", graph_id)
        capture = {"blocks": graph_page["blocks"]}
        for document in ("ir", "ssa"):
            chunks = []
            offset = 0
            while offset is not None:
                page = cuts("read-semantic-document", binary_id, address, dec["artifact_id"],
                             document, "--offset", offset)
                chunks.append(base64.b64decode(page["data_base64"], validate=True))
                offset = page["next_offset"]
            data = b"".join(chunks)
            assert len(data) == page["document_bytes"] and hashlib.sha256(data).hexdigest() == page["document_sha256"]
            capture[document] = {"document": json.loads(data)}
        captures[name] = capture
    (args.output / "fixture-artifacts.json").write_text(json.dumps(captures, indent=2) + "\n")
    return captures


def candidate(syntax):
    op, _, operands = syntax.partition(" ")
    if op == "mov":
        return bool(re.match(r"(?:v\d+\.\w+(?:\[\d+\])?|[bdhs]\d+), (?:v\d+\.|[wx](?:\d+|zr)$)", operands))
    if op in ("add", "sub"):
        return bool(re.match(r"d\d+, d\d+, d\d+$", operands))
    return op in ARITHMETIC or op in PACKED


def instruction_form(syntax):
    op, _, operands = syntax.partition(" ")
    destination, _, sources = operands.partition(", ")
    if op in ("mov", "ins", "dup"):
        if "[" in destination:
            return "ins_element" if "[" in sources else "ins_gpr"
        if "[" in sources:
            return "dup_element"
        if op == "dup":
            return "dup_gpr"
        return "mov_vector"
    if op in ("add", "sub"):
        return f"{op}_d"
    return op


def verify_binding(instruction, binding, definitions, live):
    effects = instruction["effects"]
    assert len(effects) == len(binding["effects"]) and not binding["clobbers"], (instruction, binding)
    for index, (effect, item) in enumerate(zip(effects, binding["effects"], strict=True)):
        assert item["effect_index"] == index, (instruction, binding)
        read_roots, write_roots = effect_roots(effect)
        ids = {variable_name(definitions[id_]): id_ for id_ in item["reads"]}
        actual_writes = {variable_name(definitions[id_]) for id_ in item["writes"]}
        assert ids.keys() == read_roots and actual_writes == write_roots, (instruction, binding, read_roots, ids, write_roots, actual_writes)
        for root, id_ in ids.items():
            assert live.setdefault(root, id_) == id_, (instruction, binding, live)
            origin = definitions[id_]["origin"]
            assert origin.get("instruction") != instruction["address"], (instruction, binding, origin)
        for id_ in item["writes"]:
            origin = definitions[id_]["origin"]
            assert (origin["kind"], origin["instruction"], origin["effect_index"]) == (
                "effect", instruction["address"], index), (instruction, binding, origin)


def variable_name(definition):
    variable = definition["variable"]
    return variable.get("root", variable["kind"])


def source_address(value):
    return int(value, 16) if isinstance(value, str) else value


def observe(capture, *, syntax_by_word, select=candidate, verify_return=False):
    ir, ssa = (capture[kind]["document"] for kind in ("ir", "ssa"))
    assert ir["schema_version"] >= 30 and ssa["source_schema_version"] == ir["schema_version"]
    original = {
        source_address(i["address"]): i for b in capture["blocks"] for i in b["instructions"]
    }
    bindings = {b["start"]: b for b in ssa["blocks"]}
    definitions = {item["id"]: item for item in ssa["definitions"]}
    seen = set()
    for block in ir["blocks"]:
        bound = bindings[block["start"]]
        live = {variable_name(definitions[id_]): id_ for id_ in bound["phis"]}
        for ins, binding in zip(block["instructions"], bound["instructions"], strict=True):
            address = ins["address"]
            observed = original[address]
            seen.add(address)
            syntax = syntax_by_word[word(observed)]
            assert address == binding["address"], (ins, binding)
            if syntax != "ret" and select(syntax):
                assert ins["status"] == "exact" and ins["bytes"] == observed["bytes"], (ins, observed)
                verify_binding(ins, binding, definitions, live)
                yield ins, observed
            elif syntax == "ret" and verify_return:
                assert ins["status"] == "exact" and ins["bytes"] == observed["bytes"] == "c0035fd6"
                assert ins["effects"] == [{
                    "kind": "register_return",
                    "target": {"kind": "read", "location": {
                        "kind": "register", "slice": {"root": "x30", "low_bit": 0, "bits": 64}
                    }},
                }], ins
                assert not binding["clobbers"]
                item, = binding["effects"]
                assert item["effect_index"] == 0 and not item["writes"]
                target, = item["reads"]
                assert variable_name(definitions[target]) == "x30"
                if "x0" in live:
                    assert binding["integer_return_register"] == live["x0"], (ins, binding, live)
            for item in binding["effects"]:
                for id_ in item["writes"]:
                    live[variable_name(definitions[id_])] = id_
            for id_ in binding["clobbers"]:
                live[variable_name(definitions[id_])] = id_
    assert seen == original.keys(), (seen, original.keys())


def word(item):
    return int.from_bytes(bytes.fromhex(item["bytes"]), "little")


def llvm_syntax(args, words):
    ordered = sorted(words)
    program = [".text", ".globl _start", "_start:", *(f".inst 0x{w:08x}" for w in ordered)]
    decoded = [(value, syntax) for _, value, syntax in decoded_words(dump(args, assemble(args, "decode", program)))]
    assert [value for value, _ in decoded] == ordered, decoded
    return dict(decoded)


def root_registers(syntax):
    roots = set()
    for family, number in REGISTER.findall(syntax):
        if number != "zr":
            roots.add(("x" if family in "wx" else "v") + number)
    return roots


def register_width(root):
    return 64 if root.startswith("x") else 128


def load(program, register, value):
    # MOVZ/MOVK leave flags unchanged and avoid literal-pool range limits.
    program.append(f"movz {register}, #{value & 0xffff}")
    for shift in (16, 32, 48):
        if chunk := value >> shift & 0xffff:
            program.append(f"movk {register}, #{chunk}, lsl #{shift}")


def emit_case(program, index, instructions, syntaxes, state, model_result, function=None):
    roots = sorted(set().union(*(root_registers(syntax) for syntax in syntaxes)))
    scratch = next(f"x{i}" for i in range(9, 31) if f"x{i}" not in roots)
    w_scratch = "w" + scratch[1:]
    indexed = INDEXED.fullmatch(syntaxes[0])
    base_register = indexed[2] if indexed else None
    if indexed:
        for offset, (pattern,) in enumerate(struct.iter_unpack("<Q", state["memory"])):
            load(program, scratch, pattern)
            program.append(f"str {scratch}, [sp, #{state['memory_base'] + 8 * offset}]")
    for root in roots:
        value = state[root]
        if root == base_register:
            program.append(f"add {root}, sp, #{value}")
        elif root.startswith("v"):
            for lane in range(2):
                load(program, scratch, value >> (64 * lane) & mask(64))
                program.append(f"ins {root}.d[{lane}], {scratch}")
        else:
            load(program, root, value)
    load(program, scratch, state["nzcv"] << 28)
    program.append(f"msr nzcv, {scratch}")
    if function:
        program.append(f"bl {function}")
    else:
        program.extend(f".inst 0x{word(ins):08x}" for ins in instructions)
    offset, expected = 0, []
    for root in roots:
        width = register_width(root)
        register = root if width == 64 else "q" + root[1:]
        # STUR permits 8-byte offsets for Q stores in the output record.
        if width == 128:
            program.append(f"stur {register}, [sp, #{offset}]")
        elif root == base_register and root != "x" + indexed[1][1:]:
            program.extend([f"mov {scratch}, sp", f"sub {scratch}, {register}, {scratch}",
                            f"str {scratch}, [sp, #{offset}]"])
        else:
            program.append(f"str {register}, [sp, #{offset}]")
        expected.append(model_result[root] & mask(64))
        if width == 128:
            expected.append(model_result[root] >> 64)
        offset += width // 8
    program.extend([f"mrs {scratch}, nzcv", f"lsr {scratch}, {scratch}, #28",
                    f"str {scratch}, [sp, #{offset}]"])
    expected.append(model_result["nzcv"])
    offset += 8
    for op_index, syntax in enumerate(syntaxes):
        label = f".Lword_{index}_{op_index}"
        program.extend([".pushsection .rodata", label + ":", syntax, ".popsection",
                        f"adrp {scratch}, {label}", f"add {scratch}, {scratch}, :lo12:{label}",
                        f"ldr {w_scratch}, [{scratch}]", f"str {scratch}, [sp, #{offset}]"])
        expected.append(word(instructions[op_index]))
        offset += 8
    program.extend(["mov x0, #1", "mov x1, sp", f"mov x2, #{offset}",
                    "mov x8, #64", "svc #0"])
    assert offset <= 256
    return tuple(expected)


def samples(roots):
    edge_values = (0, 1, mask(128), 0x7fffffff7fffffff, 0x8000000080000000, 0x7fffffffffffffff,
                   0x8000000000000000, 0x00010001ff017fff, 0xaaaaaaaaaaaaaaaa5555555555555555)
    for carry in (0, 2):
        for index, value in enumerate(edge_values):
            for alternate in (False, True):
                yield {"nzcv": (index * 5 & 13) | carry, **{
                    root: (edge_values[(index + slot) % len(edge_values)] if alternate else value)
                    & mask(register_width(root))
                    for slot, root in enumerate(roots)
                }}
    rng = random.Random(0xA6430)
    for _ in range(16):
        yield {"nzcv": rng.getrandbits(4), **{
            root: rng.getrandbits(register_width(root)) for root in roots
        }}


def indexed_samples(roots, syntax):
    _, base, index, mode, shift = INDEXED.fullmatch(syntax).groups()
    rng = random.Random(0x1D030)
    displacements = (0,) if index.endswith("zr") else (0, 1, 2, 3, 7, 11)
    if (index[0] == "x" and not index.endswith("zr")) or mode == "sxtw":
        displacements += (-1, -3, -13)
    for value in displacements:
        registers = {root: rng.getrandbits(64) for root in roots}
        registers[base] = 0 if base == "sp" else 384
        if base == "sp":
            value += 384 >> (int(shift, 0) if shift else 0)
        if not index.endswith("zr"):
            index_root = "x" + index[1:]
            if index[0] == "w":
                # High X bits must be ignored for both W-index extensions.
                value = (rng.getrandbits(32) << 32) | (value & mask(32))
            registers[index_root] = value & mask(64)
        yield {"nzcv": rng.getrandbits(4), "memory": rng.randbytes(256), "memory_base": 256,
               **registers}


def verify_indexed_address(ins, syntax, state):
    dest, base, index, mode, shift = INDEXED.fullmatch(syntax).groups()
    effect, = ins["effects"]
    if dest.endswith("zr"):
        assert effect["kind"] == "discard_load", effect
        location = effect
    else:
        assert effect["kind"] == "write" and effect["value"]["kind"] == "read", effect
        location = effect["value"]["location"]
    bits = 32 if dest.startswith("w") else 64
    assert location["bits"] == bits, effect
    offset = 0 if index.endswith("zr") else state["x" + index[1:]]
    if mode in ("uxtw", "sxtw"):
        offset &= mask(32)
    if mode == "sxtw":
        offset = signed(offset, 32)
    scaled = offset << (int(shift, 0) if shift else 0)
    assert effective_address(location["address"], state) == (state[base] + scaled) & mask(64), (
        syntax, location, state)


def whole_result(name, state):
    modulus = 1 << 192
    left = sum(state[f"x{i}"] << (64 * i) for i in range(3))
    right = sum(state[f"x{i + 3}"] << (64 * i) for i in range(3)) if name != "muladd128" else 0
    if name == "add192":
        result = (left + right) % modulus
    elif name == "sub192":
        result = (left - right) % modulus
    else:
        result = (state["x0"] * state["x1"] + state["x2"]) % (1 << 128)
    return {f"x{i}": result >> (64 * i) & mask(64) for i in range(2 if name == "muladd128" else 3)}


def execute(args, name, cases, syntax_by_word):
    program = [".text", ".globl _start", "_start:", "sub sp, sp, #512"]
    checks = []
    for label, instructions in cases:
        syntaxes = [syntax_by_word[word(ins)] for ins in instructions]
        roots = sorted(set().union(*(root_registers(syntax) for syntax in syntaxes)))
        indexed = INDEXED.fullmatch(syntaxes[0])
        inputs = indexed_samples(roots, syntaxes[0]) if indexed else samples(roots)
        for state in inputs:
            result = state.copy()
            if indexed:
                verify_indexed_address(instructions[0], syntaxes[0], state)
            for ins in instructions:
                result = apply(ins, result)
            if label in WITNESSES:
                independent = whole_result(label, state)
                assert all(result[root] == value for root, value in independent.items()), (label, state, result, independent)
            index = len(checks)
            function = label if label in WITNESSES else None
            expected = emit_case(program, index, instructions, syntaxes, state, result, function)
            checks.append((label, syntaxes, state, expected))
    program.extend(["mov x0, #0", "mov x8, #93", "svc #0"])
    for label, instructions in cases:
        if label in WITNESSES:
            program.append(f"{label}:")
            program.extend(f".inst 0x{word(ins):08x}" for ins in instructions)
            program.append(".inst 0xd65f03c0")
    binary = assemble(args, name, program)
    raw = subprocess.check_output([args.qemu, "-cpu", "max", binary])
    offset = 0
    for label, syntax, state, expected in checks:
        fmt = f"<{len(expected)}Q"
        actual = struct.unpack_from(fmt, raw, offset)
        assert actual == expected, (label, syntax, state, actual, expected)
        offset += struct.calcsize(fmt)
    assert offset == len(raw), (offset, len(raw))
    return len(checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--coverage-delta", type=Path)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--qemu", default="qemu-aarch64")
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--lld", default="ld.lld-18")
    parser.add_argument("--objdump", default="llvm-objdump-18")
    args = parser.parse_args()
    if args.coverage_delta and not args.capture:
        parser.error("--coverage-delta requires --capture")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    fixtures = capture_fixture(args)
    report = {"versions": {
        name: subprocess.check_output([getattr(args, name), "--version"], text=True).splitlines()[0]
        for name in ("qemu", "clang", "lld", "objdump")
    }, "engine_sha256": hashlib.sha256(Path(shutil.which(args.engine)).read_bytes()).hexdigest(),
        "qemu_cpu": "max"}
    captures = [*fixtures.values()]
    real = None
    if args.capture:
        raw = args.capture.read_bytes()
        report["capture_sha256"] = hashlib.sha256(raw).hexdigest()
        real = json.loads(raw)
        captures.extend(real)
    words = {word(ins) for entry in captures for block in entry["blocks"] for ins in block["instructions"]}
    syntax = llvm_syntax(args, words)
    cases = {
        "fixture": [list(observe(fixtures["_start"], syntax_by_word=syntax, verify_return=True,
                                 select=lambda _: True))],
        "indexed_fixture": [list(observe(fixtures["indexed"], syntax_by_word=syntax, verify_return=True,
                                         select=INDEXED.fullmatch))],
    }
    assert len(cases["fixture"][0]) == len(list(fixture_mnemonics()))
    assert len(cases["indexed_fixture"][0]) == len(list(indexed_mnemonics()))
    if real is not None:
        cases["real"] = [list(observe(entry, syntax_by_word=syntax)) for entry in real]
        indexed_real = [list(observe(entry, syntax_by_word=syntax, select=INDEXED.fullmatch)) for entry in real]
        if any(indexed_real):
            cases["indexed_real"] = indexed_real
        if args.coverage_delta:
            delta = json.loads(args.coverage_delta.read_text(encoding="utf-8"))
            assert delta["current_export_sha256"] == report["capture_sha256"]
            verified = {
                (entry["candidate"]["address"], hex(ins["address"]), ins["bytes"])
                for entry, arithmetic, loads in zip(real, cases["real"], indexed_real, strict=True)
                for ins, _ in (*arithmetic, *loads)
            }
            upgraded = {(row["function"], row["address"], row["bytes"]) for row in delta["changed"]}
            assert len(upgraded) == len(delta["changed"]) and upgraded <= verified, upgraded - verified
            report["upgraded_libm_observations_verified"] = len(upgraded)
    witnesses = {name: [ins for ins, _ in observe(fixtures[name], syntax_by_word=syntax, verify_return=True,
                                                  select=lambda _: True)]
                 for name in WITNESSES}
    for label, entries in cases.items():
        effects, counts, forms, addresses, unique = 0, Counter(), Counter(), set(), {}
        for entry in entries:
            for ins, source in entry:
                opcode = word(ins)
                effects += len(ins["effects"])
                counts[syntax[opcode].split()[0]] += 1
                forms[instruction_form(syntax[opcode])] += 1
                addresses.add(ins["address"])
                previous = unique.setdefault(opcode, ins)
                assert previous["effects"] == ins["effects"], (previous, ins, source)
        assert unique, label
        total = execute(args, label, [(syntax[opcode], [ins]) for opcode, ins in unique.items()], syntax)
        report[label] = {"addresses": len(addresses), "instruction_words": len(unique),
                         "observations": sum(counts.values()), "ssa_effect_checks": effects,
                         "mnemonics": dict(sorted(counts.items())), "forms": dict(sorted(forms.items())),
                         "qemu_cases": total}
    report["whole_function"] = {"instructions": {name: len(ins) for name, ins in witnesses.items()},
                                "qemu_cases": execute(args, "whole", list(witnesses.items()), syntax)}
    output = json.dumps(report, indent=2) + "\n"
    (args.output / "summary.json").write_text(output)
    print(output, end="")


if __name__ == "__main__":
    main()

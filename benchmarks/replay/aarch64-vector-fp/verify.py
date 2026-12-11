#!/usr/bin/env python3
"""Verify saved AArch64 vector FP and scalar extrema against LLVM and QEMU."""

import argparse
import base64
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

from numeric_model import expected_lane, infinity, scenarios

REPLAY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPLAY / "aarch64-fp"))
from ir_replay import read_slice, reg_name, source_address

VECTOR_NAMES = {
    "add": "fadd", "multiply": "fmul", "fused_multiply_add": "fmla",
    "negate": "fneg", "convert_to_signed_nearest_even": "fcvtns",
}
SCALAR_NAMES = {
    "maximum": "fmax", "minimum": "fmin",
    "maximum_number": "fmaxnm", "minimum_number": "fminnm",
}
VECTOR_LAYOUT = {(64, 32): "2s", (128, 32): "4s", (128, 64): "2d"}
SCALAR_LAYOUT = {32: "s", 64: "d"}
VECTOR_SYNTAX = re.compile(
    r"(fadd|fmul|fmla|fneg|fcvtns|fcvtn2?) v\d+\.(?:2s|4s|2d), "
    r"v\d+\.(?:2s|4s|2d)(?:, v\d+\.(?:2s|4s|2d))?"
)
SCALAR_SYNTAX = re.compile(r"(fmax|fmin|fmaxnm|fminnm) [sd]\d+, [sd]\d+, [sd]\d+")
DISASSEMBLY = re.compile(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.+)$", re.MULTILINE)
MASK64 = (1 << 64) - 1
NZCV = 0xA0000000
DESTINATION_SEED = 0xB8A5E0C856378CEFAFB3217354673219
RESULT = struct.Struct("<6Q")


@dataclass(frozen=True)
class Form:
    mnemonic: str
    bits: int
    lane_bits: int
    destination: str
    sources: tuple[str, ...]
    scalar: bool = False

    @property
    def syntax(self):
        if self.scalar:
            prefix = SCALAR_LAYOUT[self.bits]
            registers = [prefix + reg for reg in (self.destination, *self.sources)]
        else:
            layout = VECTOR_LAYOUT[self.bits, self.lane_bits]
            sources = self.sources[1:] if self.mnemonic == "fmla" else self.sources
            source_layout = "2d" if self.mnemonic in {"fcvtn", "fcvtn2"} else layout
            registers = [f"v{self.destination}.{layout}", *(f"v{reg}.{source_layout}" for reg in sources)]
        return self.mnemonic + " " + ", ".join(registers)

    @property
    def source_lane_bits(self):
        return 2 * self.lane_bits if self.mnemonic in {"fcvtn", "fcvtn2"} else self.lane_bits

    @property
    def lanes(self):
        return 2 if self.mnemonic == "fcvtn2" else self.bits // self.lane_bits


def reconstruct(effect):
    operation = effect["op"]
    bits = effect["bits"]
    destination = reg_name(effect["destination"], "v", 128)
    if effect["kind"] == "aarch64_float":
        mnemonic = SCALAR_NAMES[operation]
        sources = tuple(reg_name(read_slice(value), "v", bits) for value in effect["operands"])
        assert len(sources) == 2 and reg_name(effect["merge_from"], "v", 128) == sources[0], effect
        return Form(mnemonic, bits, bits, destination, sources, scalar=True)

    assert effect["kind"] == "aarch64_vector_float", effect
    lane_bits = effect["lane_bits"]
    if isinstance(operation, dict):
        assert set(operation) == {"narrow_convert"}, effect
        upper = operation["narrow_convert"]["upper"]
        assert type(upper) is bool and lane_bits == 32 and bits == (128 if upper else 64), effect
        source, = effect["operands"]
        return Form("fcvtn2" if upper else "fcvtn", bits, lane_bits, destination, (reg_name(source, "v", 128),))

    mnemonic = VECTOR_NAMES[operation]
    sources = tuple(reg_name(source, "v", bits) for source in effect["operands"])
    assert len(sources) == (3 if mnemonic == "fmla" else 1 if mnemonic in {"fneg", "fcvtns"} else 2), effect
    if mnemonic == "fmla":
        assert sources[0] == destination, effect
    return Form(mnemonic, bits, lane_bits, destination, sources)


def verify_ssa(form, address, block, binding, definitions):
    assert binding["effect_index"] == 0, binding

    def roots(ids):
        resolved = [definitions[id]["variable"] for id in ids]
        assert all(variable["kind"] == "register" for variable in resolved), resolved
        return [variable["root"] for variable in resolved]

    dest = "v" + form.destination
    expected_reads = {"v" + reg for reg in form.sources} | {"fpcr"}
    if form.mnemonic == "fcvtn2":
        expected_reads.add(dest)
    expected_writes = [dest]
    if form.mnemonic != "fneg":
        expected_reads.add("fpsr")
        expected_writes.append("fpsr")
    reads, writes = roots(binding["reads"]), roots(binding["writes"])
    assert set(reads) == expected_reads and len(reads) == len(expected_reads), (form, reads, expected_reads)
    assert writes == expected_writes, (form, writes, expected_writes)
    assert not set(binding["reads"]) & set(binding["writes"]), (form, binding)
    for id in binding["writes"]:
        origin = definitions[id]["origin"]
        assert origin == {
            "kind": "effect", "block": block, "instruction": address, "effect_index": 0,
        }, (form, origin)


def selected(syntax):
    return VECTOR_SYNTAX.fullmatch(syntax) or SCALAR_SYNTAX.fullmatch(syntax)


def collect(captures):
    words, addresses = {}, {}
    observations = set()
    forms, excluded = Counter(), Counter()
    target_mnemonics = set(VECTOR_NAMES.values()) | set(SCALAR_NAMES.values()) | {"fcvtn", "fcvtn2"}
    schemas = set()
    for capture in captures:
        ir = capture["ir"]["document"]
        ssa = capture["ssa"]["document"]
        schemas.add(ir["schema_version"])
        instructions = {i["address"]: i for b in ir["blocks"] for i in b["instructions"]}
        bindings, definitions = {}, {}
        if ssa:
            assert ssa["source_schema_version"] == ir["schema_version"]
            bindings = {i["address"]: (b["start"], i) for b in ssa["blocks"] for i in b["instructions"]}
            definitions = {d["id"]: d for d in ssa["definitions"]}
        for source in (i for b in capture["blocks"] for i in b["instructions"]):
            syntax = source["text"]
            picked = selected(syntax)
            if not picked:
                mnemonic, _, operands = syntax.partition(" ")
                if mnemonic in target_mnemonics and (
                    operands.startswith("v") or mnemonic in {*SCALAR_NAMES.values(), "fcvtn", "fcvtn2"}
                ):
                    excluded[syntax] += 1
                continue
            address = source_address(source["address"])
            instruction = instructions[address]
            assert instruction["status"] == "exact" and instruction["bytes"] == source["bytes"], (source, instruction)
            effect, = instruction["effects"]
            form = reconstruct(effect)
            assert form.syntax == syntax, (source, effect, form.syntax)
            block, ssa_instruction = bindings[address]
            assert not ssa_instruction["clobbers"], ssa_instruction
            binding, = ssa_instruction["effects"]
            verify_ssa(form, address, block, binding, definitions)
            data = bytes.fromhex(source["bytes"])
            assert len(data) == 4 == instruction["size"], source
            word = int.from_bytes(data, "little")
            assert words.setdefault(word, form) == form, (source, form)
            assert addresses.setdefault(address, word) == word, (source, form)
            observations.add((hex(ir["entry"]), hex(address), source["bytes"]))
            forms[picked[1]] += 1
    assert addresses and len(schemas) == 1, (addresses, schemas)
    return words, addresses, observations, forms, excluded, schemas.pop()


def fixture_syntax():
    # Use separate registers and all alias patterns for a definition's old value.
    for layout in VECTOR_LAYOUT.values():
        for mnemonic in ("fadd", "fmul", "fmla"):
            for dst, left, right in ((3, 4, 5), (4, 4, 5), (5, 4, 5), (3, 31, 31), (31, 31, 31)):
                yield f"{mnemonic} v{dst}.{layout}, v{left}.{layout}, v{right}.{layout}"
        for mnemonic in ("fneg", "fcvtns"):
            yield f"{mnemonic} v3.{layout}, v4.{layout}"
            yield f"{mnemonic} v31.{layout}, v31.{layout}"
    for mnemonic, layout in (("fcvtn", "2s"), ("fcvtn2", "4s")):
        yield f"{mnemonic} v3.{layout}, v4.2d"
        yield f"{mnemonic} v31.{layout}, v31.2d"
    for prefix in SCALAR_LAYOUT.values():
        for mnemonic in SCALAR_NAMES.values():
            for dst, left, right in ((3, 4, 5), (4, 4, 5), (5, 4, 5), (31, 31, 31)):
                yield f"{mnemonic} {prefix}{dst}, {prefix}{left}, {prefix}{right}"


def assemble(args, stem, program):
    source = args.output / f"{stem}.s"
    executable = args.output / f"{stem}.elf"
    source.write_text("\n".join(program) + "\n", encoding="utf-8")
    subprocess.run(
        [args.clang, "--target=aarch64-linux-gnu", "-march=armv8.3-a", f"--ld-path={args.lld}",
         "-nostdlib", "-static", "-o", executable, source],
        check=True,
    )
    return executable


def capture_fixture(args):
    opcodes = list(fixture_syntax())
    executable = assemble(args, "fixture", [
        ".text", ".globl _start", ".type _start, %function", "_start:",
        *opcodes, "ret", ".size _start, .-_start",
    ])
    disassembly = subprocess.check_output([args.objdump, "-d", executable], text=True)
    decoded = {
        int(address, 16): (int(word, 16), " ".join(syntax.split()))
        for address, word, syntax in DISASSEMBLY.findall(disassembly)
    }
    entry = min(decoded)
    assert [syntax for _, syntax in decoded.values()] == [*opcodes, "ret"], disassembly
    address = f"{entry:#x}"

    def cuts(*arguments):
        return json.loads(subprocess.check_output([
            args.engine, *map(str, arguments), "--store", str(args.output / "fixture-store"),
        ]))

    analyzed = cuts("analyze", executable, "--address", address)
    binary_id, graph_id = analyzed["binary_id"], analyzed["artifact_id"]
    graph = cuts("read", binary_id, address, "--artifact-id", graph_id)
    source = {
        source_address(i["address"]): (int.from_bytes(bytes.fromhex(i["bytes"]), "little"), i["text"])
        for b in graph["blocks"] for i in b["instructions"]
    }
    assert source == decoded, (source, decoded)
    decompiled = cuts("decompile-id", binary_id, "--address", address, "--graph-artifact-id", graph_id)
    assert decompiled["status"] == "complete", decompiled
    capture = {"blocks": graph["blocks"]}
    for document in ("ir", "ssa"):
        chunks, offset = [], 0
        while offset is not None:
            page = cuts("read-semantic-document", binary_id, address, decompiled["artifact_id"],
                         document, "--offset", offset)
            chunks.append(base64.b64decode(page["data_base64"], validate=True))
            offset = page["next_offset"]
        data = b"".join(chunks)
        assert len(data) == page["document_bytes"]
        assert hashlib.sha256(data).hexdigest() == page["document_sha256"]
        capture[document] = {"document": json.loads(data)}
    (args.output / "fixture-artifacts.json").write_text(json.dumps([capture], indent=2) + "\n", encoding="utf-8")
    return capture


def verify_image(image, addresses):
    # Use the existing independent Mach-O geometry witness for this pinned fileset.
    sys.path.insert(0, str(REPLAY / "libm-preview"))
    from oracle import read_at, verify_fixture

    original = verify_fixture(image)
    segment = original["segment"]
    with image.open("rb") as source:
        for address, word in addresses.items():
            offset = address - segment["address"]
            assert 0 <= offset <= min(segment["vm_size"], segment["file_size"]) - 4, hex(address)
            data = read_at(source, segment["file_offset"] + offset, 4)
            assert int.from_bytes(data, "little") == word, (hex(address), data.hex(), hex(word))
    return original["sha256"]


def register_seed(form, lanes, rotation):
    width = form.source_lane_bits
    # A signaling-NaN payload in each inactive lane catches reads above the
    # encoded arrangement. All active fields are assigned below.
    poison = sum((infinity(width) | (0x40 + i)) << (i * width) for i in range(128 // width))
    seed = {form.destination: DESTINATION_SEED}
    operands = list(enumerate(form.sources))
    if rotation % 2:
        operands.reverse()
    assigned = set()
    for operand, reg in operands:
        if reg in assigned:
            continue
        values = [lanes[(lane + rotation) % len(lanes)][operand] for lane in range(form.lanes)]
        active_mask = (1 << (width * form.lanes)) - 1
        active = sum(value << (width * lane) for lane, value in enumerate(values))
        seed[reg] = (poison & ~active_mask) | active
        assigned.add(reg)
    return seed


def expected_result(form, seed, fpcr, sticky):
    bits = form.lane_bits
    width = form.source_lane_bits
    mask = (1 << width) - 1
    result = seed[form.destination] & MASK64 if form.mnemonic == "fcvtn2" else 0
    base = 64 if form.mnemonic == "fcvtn2" else 0
    for lane in range(form.lanes):
        values = [(seed[reg] >> (width * lane)) & mask for reg in form.sources]
        lane_result, flags = expected_lane(form.mnemonic, bits, values, fpcr)
        result |= lane_result << (base + lane * bits)
        sticky |= flags
    return result & MASK64, result >> 64, sticky, fpcr, NZCV


def emit_case(program, index, word_index, word, form, seed, fpcr, sticky):
    program += [f"adrp x9, input{index}", f"add x9, x9, :lo12:input{index}"]
    for offset, reg in enumerate(seed):
        program.append(f"ldr q{reg}, [x9, #{offset * 16}]")
    program += [".pushsection .rodata", ".p2align 4", f"input{index}:"]
    for value in seed.values():
        program.append(f".quad {value & MASK64:#x}, {value >> 64:#x}")
    program.append(".popsection")
    for reg, value in (("fpcr", fpcr), ("fpsr", sticky), ("nzcv", NZCV)):
        program += [f"mov x9, #{value:#x}", f"msr {reg}, x9"]
    program += [f".inst {word:#010x}", f"str q{form.destination}, [sp]"]
    for offset, reg in enumerate(("fpsr", "fpcr", "nzcv"), 2):
        program += [f"mrs x9, {reg}", f"str x9, [sp, #{offset * 8}]"]
    program += [
        f"adrp x9, word{word_index}", f"add x9, x9, :lo12:word{word_index}",
        "ldr w9, [x9]", "str x9, [sp, #40]",
        "mov x0, #1", "mov x1, sp", f"mov x2, #{RESULT.size}", "mov x8, #64", "svc #0",
    ]


def execute(args, words, label):
    program = [".text", ".globl _start", "_start:", f"sub sp, sp, #{RESULT.size}"]
    checks = []
    for word_index, (word, form) in enumerate(sorted(words.items())):
        program += [".pushsection .rodata", ".p2align 2", f"word{word_index}:", form.syntax, ".popsection"]
        for name, fpcr, sticky, values in scenarios(form.mnemonic, form.lane_bits):
            for rotation in range(len(values)):
                seed = register_seed(form, values, rotation)
                emit_case(program, len(checks), word_index, word, form, seed, fpcr, sticky)
                expected = (*expected_result(form, seed, fpcr, sticky), word)
                case = f"{word:#010x} / {form.syntax} / {name} / FPCR {fpcr:#x} / rotation {rotation}"
                checks.append((case, expected))
    program += ["mov x0, #0", "mov x8, #93", "svc #0"]
    executable = assemble(args, f"{label}-replay", program)
    raw = subprocess.check_output([args.qemu, "-cpu", "max", executable])
    assert len(raw) == RESULT.size * len(checks), (len(raw), len(checks))
    names = ("lower result", "upper result", "FPSR", "FPCR", "NZCV", "LLVM word")
    errors = []
    for (case, expected), actual in zip(checks, RESULT.iter_unpack(raw), strict=True):
        differences = [
            f"{name} expected {want:#x}, got {got:#x}"
            for name, want, got in zip(names, expected, actual, strict=True) if want != got
        ]
        if differences:
            errors.append((case, ", ".join(differences)))
    for case, differences in errors[:20]:
        print(case, differences)
    assert not errors, f"{len(errors)} mismatches across {len(checks)} cases"
    print(f"{label}: {len(words)} LLVM-encoded instruction words, {len(checks)} passing QEMU cases")
    return len(checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--image", type=Path, help="Cross-check the selected source addresses against the pinned Mach-O")
    parser.add_argument("--coverage-delta", type=Path)
    parser.add_argument("--qemu", default="qemu-aarch64")
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--lld", default="ld.lld-18")
    parser.add_argument("--objdump", default="llvm-objdump-18")
    args = parser.parse_args()
    engine = shutil.which(args.engine)
    if engine is None:
        parser.error(f"engine executable not found: {args.engine}")
    with Path(engine).open("rb") as binary:
        engine_sha256 = hashlib.file_digest(binary, "sha256").hexdigest()
    args.output.mkdir(parents=True, exist_ok=True)
    capture = args.capture.read_bytes()
    report = {
        "versions": {
            name: subprocess.check_output([getattr(args, name), "--version"], text=True).splitlines()[0]
            for name in ("engine", "qemu", "clang", "lld", "objdump")
        },
        "engine_sha256": engine_sha256,
        "libm_capture_sha256": hashlib.sha256(capture).hexdigest(),
        "qemu_cpu": "max",
        "fpcr_afp_ah_and_merge": "disabled in executed scenarios",
    }
    for label, captures in (("libm", json.loads(capture)), ("synthetic", [capture_fixture(args)])):
        words, addresses, observations, forms, excluded, schema = collect(captures)
        if label == "libm" and args.image:
            report["libm_image_sha256"] = verify_image(args.image, addresses)
        if label == "libm" and args.coverage_delta:
            delta = json.loads(args.coverage_delta.read_text(encoding="utf-8"))
            assert delta["current_export_sha256"] == report["libm_capture_sha256"]
            upgraded = {(row["function"], row["address"], row["bytes"]) for row in delta["changed"]}
            assert len(upgraded) == len(delta["changed"]) and upgraded <= observations, upgraded - observations
            report["upgraded_libm_observations_verified"] = len(upgraded)
        if label == "synthetic":
            assert len(addresses) == len(words) == sum(forms.values()) == len(list(fixture_syntax()))
        report[label] = {
            "ir_schema_version": schema,
            "source_addresses": len(addresses),
            "instruction_words": len(words),
            "ssa_effect_checks": sum(forms.values()),
            "mnemonics": dict(sorted(forms.items())),
            "excluded": dict(sorted(excluded.items())),
            "qemu_cases": execute(args, words, label),
        }
    (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

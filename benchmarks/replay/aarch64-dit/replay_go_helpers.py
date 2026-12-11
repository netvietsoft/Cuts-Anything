#!/usr/bin/env python3
"""Compile the emitted Go DIT leaves and compare their outcomes with the original-byte witness."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess


CASES = {
    "elf-a64-gofmt": (
        "40e4f006b0a87e478583b2248ccfabffa63ad97f0ba1885ea3ccff95059e8900",
        (0x12530, 0x12540, 0x12500),
    ),
    "macho-arm64-gofmt": (
        "c12f60a5053c83f508a0de9380f65fee05b114c6c1e23a7f63a39a14b557b10b",
        (0x1000025f0, 0x100002600, 0x1000025b0),
    ),
}
LEAF_HEADER = re.compile(r"^(uint64_t|void) [a-zA-Z_][a-zA-Z_0-9]*\(\) \{$")


def capture(tool, source, output, digest, entries):
    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"wrong original artifact for {source.name}")
    result = json.loads(subprocess.check_output([
        tool, "preview-native-functions", source, *map(hex, entries),
        "--max-lines", "64", "--store", output / "store",
    ]))
    if [row["requested_address"] for row in result["previews"]] != list(entries):
        raise ValueError("preview addresses differ from the original helpers")
    for row in result["previews"]:
        if row["artifact_sha256"] != digest or row["output_truncated"]:
            raise ValueError("preview input or extent differs")
        for span in row["observed"]:
            offset = span["file_offset"]
            original = raw[offset:offset + span["size"]]
            if base64.b64decode(span["data_base64"]) != original:
                raise ValueError("preview span differs from original executable bytes")
    return result


def leaf(row, name, first_word, return_type):
    if row["decompilation_status"] != "complete":
        raise ValueError(f"{name} should have a complete recovered body")
    if row["observed"][0]["address"] != row["requested_address"]:
        raise ValueError(f"{name} has no original entry-byte witness")
    if base64.b64decode(row["observed"][0]["data_base64"]).hex() != first_word:
        raise ValueError(f"{name} has the wrong first instruction")
    lines = [line["text"] for line in row["lines"] if not line["text"].startswith("//")]
    header = LEAF_HEADER.fullmatch(lines[0]) if lines else None
    if not header or header[1] != return_type:
        raise ValueError(f"{name} has an unexpected emitted signature")
    lines[0] = f"{return_type} {name}(void) {{"
    return "\n".join(lines)


def verify_emitted_leaves(read, clear, enable, output, cc):
    # Bind the rendered register and architectural effect to a controlled
    # state slot. The expected stack and readback come from the independent
    # QEMU execution of the original helper words.
    source = output / "emitted.c"
    source.write_text(
        """#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
static uint64_t dit, sp;
static uint64_t dit_state;
static void __aarch64_write_dit(uint64_t value) {
    dit_state = value & (UINT64_C(1) << 24);
}
"""
        + read + "\n" + clear + "\n" + enable + """
int main(void) {
    for (uint64_t state = 0; state < 2; ++state) {
        uint8_t stack[16];
        memset(stack, 0xa5, sizeof(stack));
        sp = (uint64_t)(uintptr_t)stack;
        dit = dit_state = state << 24;
        if (read_dit() != dit || dit_state != dit) return 1;
        printf("%" PRIu64 " %02x %" PRIu64 " ", state,
               (unsigned)stack[8], dit_state);
        for (int i = 0; i < 16; ++i) {
            if (i != 8 && stack[i] != 0xa5) return 2;
        }
        clear_dit();
        printf("%" PRIu64 "\\n", dit_state);
        if (sp != (uint64_t)(uintptr_t)stack) return 3;
#ifdef HAS_ENABLE_DIT
        dit_state = dit;
        memset(stack, 0xa5, sizeof(stack));
        if (enable_dit() != dit || dit_state != (UINT64_C(1) << 24)) return 4;
        if (stack[8] != state) return 5;
        for (int i = 0; i < 16; ++i) {
            if (i != 8 && stack[i] != 0xa5) return 6;
        }
#endif
    }
    return 0;
}
""",
        encoding="utf-8",
    )
    program = output / "emitted"
    enable_flag = ["-DHAS_ENABLE_DIT"] if enable else []
    subprocess.run([cc, "-std=c11", "-O2", "-Werror", *enable_flag, source, "-o", program],
                   check=True)
    records = subprocess.check_output([program], text=True).splitlines()
    expected = ["0 00 0 0", "1 01 16777216 0"]
    if records != expected:
        raise ValueError(f"emitted behavior differs from original DIT witness: {records!r}")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    report = {}
    for name, (digest, entries) in CASES.items():
        output = args.output / name
        output.mkdir()
        result = capture(args.tool, args.corpus / name, output, digest, entries)
        (output / "preview.json").write_text(json.dumps(result, indent=2) + "\n")
        read, clear, enable = result["previews"]
        expected_write = "__aarch64_write_dit(0x1000000)"
        if not any(expected_write in line["text"] for line in enable["lines"]):
            raise ValueError(f"{name} did not recover the immediate DIT write")
        report[name] = {
            "input_sha256": digest,
            "read_and_clear_rows": verify_emitted_leaves(
                leaf(read, "read_dit", "a0423bd5", "uint64_t"),
                leaf(clear, "clear_dit", "bf421bd5", "void"),
                leaf(enable, "enable_dit", "a0423bd5", "uint64_t")
                if enable["decompilation_status"] == "complete" else "",
                output, args.cc,
            ),
            "enable_status": enable["decompilation_status"],
            "enable_coverage": enable["coverage"],
        }
    report["tool_sha256"] = hashlib.sha256(args.tool.read_bytes()).hexdigest()
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()

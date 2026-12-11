"""Capture machine bytes, IR and SSA for two synthetic signaling compares."""

import base64
import hashlib
import json
import re
import subprocess


SIGNALING_ASSEMBLY = """.text
.globl _start
.globl compare_signal_zero
_start:
    fcmpe d0, d1
    ret
compare_signal_zero:
    fcmpe s0, #0.0
    ret
"""


def capture_signaling(output, engine, objdump, assemble):
    source = output / "signaling.s"
    executable = output / "signaling"
    store = output / "signaling-store"
    source.write_text(SIGNALING_ASSEMBLY)
    assemble(source, executable)

    def cuts(*arguments):
        completed = subprocess.run(
            [engine, *map(str, arguments), "--store", str(store)],
            check=True,
            capture_output=True,
        )
        return json.loads(completed.stdout)

    disassembly = subprocess.check_output([objdump, "-d", executable], text=True)
    addresses = re.findall(
        r"^([0-9a-f]+) <(?:_start|compare_signal_zero)>:$", disassembly, re.MULTILINE
    )
    assert len(addresses) == 2, addresses
    captures = []
    for address in addresses:
        address = f"0x{int(address, 16):x}"
        graph = cuts("analyze", executable, "--address", address)
        binary_id = graph["binary_id"]
        graph_id = graph["artifact_id"]
        graph_page = cuts("read", binary_id, address, "--artifact-id", graph_id)
        dec = cuts(
            "decompile-id",
            binary_id,
            "--address",
            address,
            "--graph-artifact-id",
            graph_id,
        )
        assert dec["ir_schema_version"] >= 28 and dec["status"] == "complete", dec
        capture = {"blocks": graph_page["blocks"]}
        for document in ("ir", "ssa"):
            result = cuts("read-semantic-document", binary_id, address, dec["artifact_id"], document)
            data = base64.b64decode(result["data_base64"], validate=True)
            assert result["next_offset"] is None
            assert len(data) == result["document_bytes"]
            assert hashlib.sha256(data).hexdigest() == result["document_sha256"]
            capture[document] = {"document": json.loads(data)}
        captures.append(capture)
    (output / "signaling-artifacts.json").write_text(json.dumps(captures, indent=2) + "\n")
    return captures

#!/usr/bin/env python3
"""Offline stdlib IPC roundtrip test for the Triton sidecar worker."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

WORKER = Path(__file__).resolve().parent / "worker.py"


class TritonSidecarIpcTest(unittest.TestCase):
    def test_stdio_ipc_roundtrip(self) -> None:
        reqs = [
            {"id": 1, "op": "ping"},
            {"id": 2, "op": "solve_opaque_predicate", "expr": "((x ^ y) + 2 * (x & y)) == (x + y)"},
            {
                "id": 3,
                "op": "dse_block",
                "statements": ["r1 = 10", "r2 = 20", "r0 = r1 + 1"],
                "live_out": ["r0"],
            },
            {
                "id": 4,
                "op": "collapse_vm_handlers",
                "handlers": [
                    {"opcode": 1, "semantic_class": "alu_add"},
                    {"opcode": 2, "semantic_class": "alu_add"},
                    {"opcode": 3, "semantic_class": "vm_exit"},
                ],
            },
        ]
        stdin_data = "\n".join(json.dumps(r) for r in reqs) + "\n"
        proc = subprocess.run(
            [sys.executable, str(WORKER)],
            input=stdin_data,
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0]["ok"])
        self.assertEqual(lines[1]["result"], "always_true")
        self.assertEqual(lines[2]["removed"], 1)
        self.assertEqual(lines[2]["statements"], ["r1 = 10", "r0 = r1 + 1"])
        self.assertEqual(lines[3]["unique_classes"], 2)


if __name__ == "__main__":
    unittest.main()

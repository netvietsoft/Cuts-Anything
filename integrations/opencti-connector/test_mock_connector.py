#!/usr/bin/env python3
"""Offline stdlib unit test for the OpenCTI sidecar connector."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tools"))

import connector  # noqa: E402
import validate_stix2  # noqa: E402


class MockHelper:
    def __init__(self) -> None:
        self.sent: list[str] = []

    def send_stix2_bundle(self, payload: str, update: bool = True) -> dict:
        self.sent.append(payload)
        return {"update": update, "size": len(payload)}


class OpenCtiConnectorTest(unittest.TestCase):
    def test_process_sample_invokes_cuts_and_forwards_valid_stix2(self) -> None:
        sample_bundle = {
            "type": "bundle",
            "id": "bundle--11111111-1111-5111-8111-111111111111",
            "objects": [
                {
                    "type": "file",
                    "id": "file--22222222-2222-5222-8222-222222222222",
                    "hashes": {"SHA-256": "a" * 64},
                },
                {
                    "type": "malware-analysis",
                    "id": "malware-analysis--33333333-3333-5333-8333-333333333333",
                    "spec_version": "2.1",
                    "created": "2026-12-23T00:00:00Z",
                    "modified": "2026-12-23T00:00:00Z",
                    "product": "cuts-anything",
                },
            ],
        }
        helper = MockHelper()
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "sim.zip"
            sample.write_bytes(b"PK\x03\x04dummy")
            work = Path(td) / "work"

            def fake_run(cmd, **_kwargs):
                out_idx = cmd.index("--export-stix2") + 1
                Path(cmd[out_idx]).write_text(json.dumps(sample_bundle), encoding="utf-8")
                return mock.Mock(returncode=0, stdout="{}", stderr="")

            with mock.patch("connector.subprocess.run", side_effect=fake_run) as mocked:
                bundle = connector.process_sample(
                    sample,
                    helper,
                    workdir=work,
                    cuts_bin="cuts",
                    zip_password="infected",
                )
            self.assertEqual(validate_stix2.validate_bundle(bundle), [])
            self.assertEqual(len(helper.sent), 1)
            called_cmd = mocked.call_args[0][0]
            self.assertIn("--zip-password", called_cmd)
            self.assertIn("infected", called_cmd)


if __name__ == "__main__":
    unittest.main()

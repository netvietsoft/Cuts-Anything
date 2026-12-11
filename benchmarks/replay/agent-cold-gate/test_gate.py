import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import gate
import model_gate


class AuthoredGateTest(unittest.TestCase):
    def test_reference_detects_changed_instruction(self):
        for stores in (0, gate.DENSE_STORES):
            with self.subTest(stores=stores), TemporaryDirectory() as work:
                path = Path(work) / gate.FILE_NAME
                gate.write_fixture(path, stores)
                self.assertEqual(gate.oracle(path, stores), gate.RETURN_VALUE)
                data = bytearray(path.read_bytes())
                data[gate.SOURCE_OFFSET + stores * gate.STORE_SIZE + 1] ^= 1
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    gate.oracle(path, stores)


class ReceiptTest(unittest.TestCase):
    answer = {
        "value": gate.RETURN_VALUE,
        "address": hex(gate.ENTRY),
        "bytes": gate.MOV.hex(),
    }
    done = {
        "type": "turn.completed",
        "usage": {"input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 20},
    }

    def call(self, text, status="completed"):
        return {
            "type": "item.completed",
            "item": {
                "id": "call_1", "type": "mcp_tool_call", "server": "subject",
                "tool": "decompile", "status": status,
                "result": {"content": [{"type": "text", "text": text}]},
            },
        }

    def score(self, events, answer=None):
        return model_gate.analyze(events, answer or self.answer, gate.RETURN_VALUE)

    def test_requires_verified_tool_bytes_and_answer(self):
        witness = json.dumps({"lines": [{"source": self.answer}]})
        result = self.score([self.call(witness), self.done])
        self.assertTrue(result["correct"])
        self.assertEqual(result["mcp_tool_calls"], 1)
        self.assertEqual(result["tokens"], self.done["usage"])
        self.assertFalse(self.score([self.done])["correct"])
        self.assertFalse(self.score([self.call(witness, "failed"), self.done])["correct"])
        self.assertFalse(self.score([self.call(witness), self.done], {**self.answer, "value": 99})[
            "correct"
        ])
        self.assertFalse(self.score([self.call(witness), self.done], {**self.answer, "bytes": "00"})[
            "correct"
        ])

    def test_checks_explicit_bytes_in_disassembly_text(self):
        line = f"  {hex(gate.ENTRY)}  b8 2a 00 00 00  mov eax, 0x2a"
        self.assertTrue(self.score([self.call(line), self.done])["correct"])
        no_byte_column = f"  {hex(gate.ENTRY)}  mov eax, 0x2a"
        self.assertFalse(self.score([self.call(no_byte_column), self.done])["correct"])

    def test_external_tool_use_and_unreceipted_turn_are_visible(self):
        witness = json.dumps({"lines": [{"source": self.answer}]})
        shell = {"type": "item.started", "item": {"type": "command_execution"}}
        result = self.score([self.call(witness), shell, self.done])
        self.assertFalse(result["correct"])
        self.assertEqual(result["failure"], "outside_mcp_workflow")
        denied = self.score([self.call(witness, "failed"), {"type": "turn.failed"}])
        self.assertFalse(denied["correct"])
        self.assertIsNone(denied["tokens"])

    def test_records_client_event_timing(self):
        completed = self.call("")
        events = [{"type": "turn.started"}, {**completed, "type": "item.started"},
                  completed, self.done]
        script = f"print({chr(10).join(json.dumps(event) for event in events)!r})"
        with TemporaryDirectory() as work:
            code, wall, timings, lines = model_gate.run_agent(
                [sys.executable, "-c", script], Path(work), 10
            )
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(line) for line in lines], events)
        self.assertLessEqual(timings["process_to_turn_started_ms"],
                             timings["process_to_first_mcp_call_ms"])
        self.assertLessEqual(timings["process_to_first_mcp_call_ms"],
                             timings["process_to_turn_completed_ms"])
        self.assertLessEqual(timings["process_to_turn_completed_ms"], wall)
        self.assertEqual(timings["mcp_call_events"][0]["tool"], completed["item"]["tool"])

    def test_wsl_wrapper_adds_env_options_before_assignments(self):
        with patch.object(model_gate, "wsl_output", return_value="/tmp/run"):
            settings = model_gate.server_override(
                "borer", "/usr/bin/borer", "/tmp/input.exe", Path("run"), "Ubuntu"
            )
        self.assertIn('"env", "--", "XDG_CACHE_HOME=/tmp/run/cache"', settings)


if __name__ == "__main__":
    unittest.main()

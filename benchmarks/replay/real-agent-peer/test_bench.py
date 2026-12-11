"""Exercise real-workload receipt qualification without provider calls."""

from base64 import b64encode
import unittest

from bench import analyze, summarize


ORACLE = {
    "returns": [13, 4110], "bias": 13,
    "citations": {
        "shift": {"address": "0x112da", "bytes": "48c1e80c"},
        "bias": {"address": "0x112e2", "bytes": "488d44070d"},
    },
}
USAGE = {"input_tokens": 100, "cached_input_tokens": 20, "output_tokens": 30}


def completed_call(result, server="subject", sequence="tool-1", status="completed"):
    return {"type": "item.completed", "item": {
        "type": "mcp_tool_call", "server": server, "id": sequence,
        "status": status, "tool": "decompile", "result": result,
    }}


def completed_turn(usage=USAGE):
    return {"type": "turn.completed", "usage": usage}


class ReceiptTests(unittest.TestCase):
    def test_a_successful_compact_reply_can_supply_all_witnesses(self):
        rows = list(ORACLE["citations"].values())
        result = {"structuredContent": {"instruction_evidence": {"rows": rows}}}
        scored = analyze([completed_call(result), completed_turn()], ORACLE, ORACLE)
        self.assertTrue(scored["correct"])
        self.assertEqual(scored["tokens"], USAGE)
        self.assertEqual(scored["mcp_tool_calls"], 1)

    def test_borer_byte_columns_and_cuts_preview_capture(self):
        branch = bytes.fromhex(ORACLE["citations"]["bias"]["bytes"])
        borer = {"content": [{"type": "text", "text": "0x112da 48 c1 e8 0c shr rax, 12"}]}
        preview = {"structuredContent": {"observed": [
            {"address": 0x112E2, "size": len(branch), "data_base64": b64encode(branch).decode()},
        ]}}
        scored = analyze([
            completed_call(borer), completed_call(preview, sequence="tool-2"), completed_turn(),
        ], ORACLE, ORACLE)
        self.assertTrue(scored["correct"])
        self.assertEqual(scored["mcp_tool_calls"], 2)

    def test_failed_and_incomplete_mcp_witnesses_are_rejected(self):
        result = {"structuredContent": {"rows": list(ORACLE["citations"].values())}}
        for error in (
            completed_call(result, status="failed"),
            completed_call(result | {"isError": True}),
            completed_call({"structuredContent": {"row": ORACLE["citations"]["shift"]}}),
        ):
            with self.subTest(error=error):
                score = analyze([error, completed_turn()], ORACLE, ORACLE)
                self.assertEqual(score["failure"], "missing_mcp_evidence")
                self.assertFalse(score["correct"])

    def test_wrong_behavior_dropped_citation_and_other_tools_fail(self):
        result = completed_call({"structuredContent": {"rows": list(ORACLE["citations"].values())}})
        for final in (ORACLE | {"bias": 14}, ORACLE | {"citations": {"bias": ORACLE["citations"]["bias"]}}):
            self.assertFalse(analyze([result, completed_turn()], final, ORACLE)["correct"])
        outside = completed_call({}, server="another", sequence="out")
        score = analyze([result, outside, completed_turn()], ORACLE, ORACLE)
        self.assertEqual(score["failure"], "outside_mcp_workflow")

    def test_partial_cohort_cannot_rank(self):
        row = {
            "correct": True, "tokens": USAGE, "process_to_turn_completed_ms": 10,
            "process_wall_ms": 12, "mcp_tool_calls": 1,
        }
        good = summarize([row | {"arm": "cuts"}, row | {"arm": "borer"}], 1)
        self.assertTrue(good["qualifies"])
        self.assertEqual(good["cuts_wins"], 0)
        partial = summarize([row | {"arm": "cuts"}, row | {"arm": "borer", "tokens": None}], 1)
        self.assertFalse(partial["qualifies"])
        self.assertNotIn("cuts_wins", partial)


if __name__ == "__main__":
    unittest.main()

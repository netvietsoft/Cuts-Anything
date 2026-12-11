import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from reply_usage import summarize


def reply(result, server="subject", status="completed"):
    return {
        "type": "item.completed",
        "item": {"type": "mcp_tool_call", "server": server, "status": status,
                 "tool": "decompile", "result": result},
    }


def write_trace(cohort, pair, arm, events):
    path = cohort / f"{pair:02d}-{arm}" / "events.jsonl"
    path.parent.mkdir()
    path.write_text("".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events),
                    encoding="utf-8")


def write_results(cohort, trials):
    (cohort / "results.json").write_text(
        json.dumps({"complete": True, "trials_planned": len(trials), "trials": trials}),
        encoding="utf-8",
    )


class ReplyUsageTest(unittest.TestCase):
    def test_measures_utf8_text_and_distinct_structured_fields(self):
        with TemporaryDirectory() as directory:
            cohort = Path(directory)
            tokens = {"input_tokens": 100, "cached_input_tokens": 80, "output_tokens": 10}
            write_results(cohort, [{"pair": 1, "arm": "sample", "correct": True, "tokens": tokens}])
            text = '{"rendered":"å\u2028"}'
            write_trace(cohort, 1, "sample", [
                reply({"content": [{"type": "text", "text": text}],
                       "structured_content": {"rendered": "å\u2028", "status": "ready"}}),
                reply({"content": [{"type": "text", "text": '{"rendered":"a"}'}]}),
                reply({"content": [{"type": "text", "text": "ignored"}]}, server="other"),
                reply({"content": [{"type": "text", "text": "ignored"}]}, status="failed"),
                {"type": "turn.completed"},
            ])
            arm = summarize(cohort)["arms"]["sample"]
        tool = arm["mcp_replies_by_tool"]["decompile"]
        self.assertEqual(tool["successful_calls"], 2)
        self.assertEqual(arm["mcp_text_bytes_per_trial"]["median"],
                         len(text.encode()) + len('{"rendered":"a"}'))
        self.assertEqual(tool["field_value_json_bytes"]["rendered"],
                         {"median": 5, "samples": 2, "missing": 0})
        self.assertEqual(tool["field_value_json_bytes"]["status"],
                         {"median": 7, "samples": 1, "missing": 1})
        self.assertEqual(arm["provider_tokens"]["input_plus_output_tokens"]["median"], 110)
        self.assertEqual(arm["provider_tokens"]["uncached_input_tokens"]["median"], 20)

    def test_distinguishes_missing_and_incomplete_traces_from_empty_replies(self):
        with TemporaryDirectory() as directory:
            cohort = Path(directory)
            write_results(cohort, [{"pair": pair, "arm": "sample", "tokens": None}
                                   for pair in range(1, 5)])
            write_trace(cohort, 2, "sample", [
                reply({"structuredContent": {"status": "ready"}}), {"type": "turn.completed"},
            ])
            write_trace(cohort, 3, "sample", [reply(None)])
            write_trace(cohort, 4, "sample", [{"type": "turn.completed"}])
            arm = summarize(cohort)["arms"]["sample"]
        self.assertEqual(arm["trace_counts"],
                         {"complete": 2, "incomplete": 1, "missing": 1, "invalid": 0})
        self.assertEqual(arm["mcp_text_bytes_per_trial"], {"median": 0, "samples": 1, "missing": 3})
        self.assertEqual(arm["provider_tokens"]["input_tokens"],
                         {"median": None, "samples": 0, "missing": 4})
        tool = arm["mcp_replies_by_tool"]["decompile"]
        self.assertEqual(tool["structured_value_json_bytes"],
                         {"median": 18, "samples": 1, "missing": 1})


if __name__ == "__main__":
    unittest.main()

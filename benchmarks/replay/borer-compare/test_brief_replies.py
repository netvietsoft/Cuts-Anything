"""cuts's one-call commands answer briefly by default (batch 7). The harness parsers
must read the same answer from a brief reply as from the full reply they were written
for (python3 -m unittest test_brief_replies).

Synthetic examples cover both reply shapes for the six m6 tasks. Set
CUTS_ONECALL_REPLIES to an authorized warm-store capture to exercise the
same comparators on historical replies. Checked here:
- m6_agent.cuts_listing, which the gate's reference verdicts read;
- every field the m6 correctness checks read (the checks are closures, so their field
  reads are repeated here verbatim);
- the peer-compare and mainstream-compare cuts adapter's task parsers, with its
  sandbox run replaced by the recorded reply."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import m6_agent  # noqa: E402
from onecall_tools import answered  # noqa: E402


def synthetic_replies():
    entry = {"address": "0x100", "name": "sample_leaf"}
    caller = {"address": "0x200", "name": "sample_call",
              "fragment_of": {"address": "0x180"}}
    replies = {
        "find_by_name": {"match": "exact", "matches": [dict(entry, kind="function", decompilable=True)],
                         "total": 1},
        "find_by_address": {"match": "exact", "function": entry},
        "find_by_string": {"strings": [{"text": "sample marker", "functions": [caller]}], "total": 1},
        "decompile_json": {"address": entry["address"], "pseudocode": "return 7;",
                           "complete_text": True, "decompilation": {"line_count": 1, "status": "complete"}},
        "xrefs_to": {"references": [{"source": "0x210", "kind": "call"}],
                     "total": 1, "by_kind": {"call": 1}},
        "callers": {"callers": [caller], "total": 1, "next_offset": 1},
    }
    return {
        "binaries": {
            "synthetic": {
                task: {
                    "brief": {"status": "complete", "detail": "brief", **fields},
                    "full": {"status": "complete", "binary_id": "0" * 64, **fields},
                }
                for task, fields in replies.items()
            }
        }
    }


fixture_path = os.getenv("CUTS_ONECALL_REPLIES")
DATA = json.loads(Path(fixture_path).read_text()) if fixture_path else synthetic_replies()
M6_TASK = {"find_by_string": "find_by_string", "xrefs_to": "xrefs_to", "callers": "callers"}


def load_adapter():
    path = HERE.parent / "peer-compare" / "adapters" / "cuts.py"
    sys.path.insert(0, str(path.parents[1]))
    spec = importlib.util.spec_from_file_location("cuts_peer_adapter", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def m6_fields(task, reply):
    """What the m6 correctness checks read from a reply (m6_agent.cuts_one_call_rows)."""
    if task == "find_by_name":
        return sorted(f.get("address") for f in (reply.get("matches") or reply.get("functions") or []))
    if task == "find_by_string":
        rows = reply.get("strings", [])
        return (sorted({f["address"] for s in rows for f in s.get("functions", [])}),
                [s.get("text") for s in rows],
                sorted({f["address"] for s in rows for f in s.get("functions", []) if f.get("via_fragment")}))
    if task == "find_by_address":
        return (reply.get("function") or {}).get("address"), reply.get("match")
    if task == "decompile_json":
        dec = reply.get("decompilation") or {}
        return ((reply.get("pseudocode") or "").splitlines(), reply.get("complete_text"),
                reply.get("next_offset"), dec.get("line_count"), dec.get("status"), reply.get("address"))
    if task == "xrefs_to":
        return (sorted({r["source"] for r in reply.get("references", [])}), reply.get("total"),
                reply.get("by_kind"))
    callers = reply.get("callers", [])
    return (reply.get("total"),
            [{k: c.get(k) for k in ("address", "name", "demangled", "fragment_of") if c.get(k)}
             for c in callers])


class BriefReplies(unittest.TestCase):
    def test_the_fixture_has_both_shapes(self):
        for name, tasks in DATA["binaries"].items():
            for task, shapes in tasks.items():
                self.assertEqual(shapes["brief"].get("detail"), "brief", (name, task))
                self.assertNotIn("detail", shapes["full"], (name, task))
                self.assertLess(len(json.dumps(shapes["brief"])), len(json.dumps(shapes["full"])), (name, task))

    def test_m6_reads_the_same_answer(self):
        for name, tasks in DATA["binaries"].items():
            for task, shapes in tasks.items():
                brief, full = shapes["brief"], shapes["full"]
                self.assertEqual(answered(brief), answered(full), (name, task))
                self.assertTrue(answered(brief), (name, task))
                self.assertEqual(m6_fields(task, brief), m6_fields(task, full), (name, task))
                if task in M6_TASK:
                    self.assertEqual(m6_agent.cuts_listing(M6_TASK[task], brief),
                                     m6_agent.cuts_listing(M6_TASK[task], full), (name, task))

    def test_peer_and_mainstream_adapter_parse_the_same_answer(self):
        work = self.enterContext(tempfile.TemporaryDirectory(prefix="cuts-test-brief-replies-"))
        with patch.dict(os.environ, {"PEERS_WORK": work, "CUTS_VERSION": "reply parser test"}):
            adapter = load_adapter()
        calls = {"find_by_name": lambda b: adapter.find_by_name(b, "x"),
                 "find_by_string": lambda b: adapter.find_by_string(b, "x"),
                 "find_by_address": lambda b: adapter.find_by_address(b, "0x1"),
                 "xrefs_to": lambda b: adapter.xrefs_to(b, "0x1"),
                 "callers": lambda b: adapter.callers(b, "0x1")}
        for name, tasks in DATA["binaries"].items():
            for task, shapes in tasks.items():
                answers = []
                for shape in ("full", "brief"):
                    reply = shapes[shape]
                    adapter.box.run = lambda argv, reply=reply, **_: {
                        "stdout": json.dumps(reply), "stderr": "", "wall": 0, "cpu": 0, "rss": 0}
                    adapter._state = lambda binary: {}
                    if task == "decompile_json":
                        answers.append(adapter.decompile(name, "0x1"))
                    else:
                        answers.append((calls[task](name), dict(adapter.last_cost()).get("truncated")))
                self.assertEqual(answers[0], answers[1], (name, task))
                self.assertIsNotNone(answers[1][0], (name, task))


if __name__ == "__main__":
    unittest.main()

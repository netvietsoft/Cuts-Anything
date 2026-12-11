import json
import unittest

from audit_rereads import audit_trace


BINARY = "1" * 64
OTHER_BINARY = "2" * 64
ROW = {"address": "0x401000", "bytes": "90", "file_offset": 512, "instruction": "nop"}
OTHER_ROW = {**ROW, "address": "0x401001", "file_offset": 513}


def started(ident, tool, arguments=None):
    return {"type": "item.started", "item": {
        "type": "mcp_tool_call", "server": "subject", "id": ident,
        "tool": tool, "arguments": arguments or {},
    }}


def completed(start, body):
    return {"type": "item.completed", "item": {
        **start["item"], "status": "completed",
        "result": {"content": [{"type": "text", "text": json.dumps(body)}]},
    }}


def window(start, *rows, binary=BINARY):
    return completed(start, {"status": "complete", "binary_id": binary, "instructions": list(rows)})


def decompile(start, *rows, binary=BINARY, observed=True):
    return completed(start, {"binary_id": binary, "instruction_evidence": {
        "observed": observed, "source": "original_file_bytes" if observed else "analysis_graph",
        "rows": list(rows),
    }})


def audit(*events):
    return audit_trace([{"type": "turn.started"}, *events, {"type": "turn.completed"}], BINARY)


class AuditTest(unittest.TestCase):
    def test_union_of_prior_decompile_and_standalone_rows(self):
        code = started("code", "decompile", {"path": "fixture.exe"})
        first = started("first", "instructions_at")
        follow = started("follow", "instructions_at")
        result = audit(code, decompile(code, ROW), first, window(first, OTHER_ROW), follow,
                       window(follow, {**ROW, "source_index": 0, "size": 1}, OTHER_ROW))
        self.assertEqual(result["audited_windows"], 2)
        self.assertEqual(result["previously_observed_rows"], 2)
        self.assertEqual(result["confirmed_byte_only_rereads"], 1)

    def test_only_evidence_before_start_counts_with_overlapping_calls(self):
        code = started("code", "decompile")
        overlapping = started("parallel", "instructions_at")
        after = started("after", "instructions_at")
        result = audit(code, overlapping, decompile(code, ROW), window(overlapping, ROW),
                       after, window(after, ROW))
        self.assertEqual(result["audited_windows"], 2)
        self.assertEqual(result["fully_observed_windows"], 1)

    def test_binary_source_offsets_and_original_provenance_must_agree(self):
        code = started("code", "decompile")
        wrong = started("other-binary", "decompile")
        unobserved = started("unobserved", "decompile")
        follow = started("follow", "instructions_at")
        result = audit(code, decompile(code, {**ROW, "source_index": 1},
                                      {**ROW, "file_offset": 900}),
                       wrong, decompile(wrong, ROW, binary=OTHER_BINARY),
                       unobserved, decompile(unobserved, ROW, observed=False),
                       follow, window(follow, ROW))
        self.assertEqual(result["audited_windows"], 1)
        self.assertEqual(result["previously_observed_rows"], 0)

    def test_metadata_additions_are_separate_from_redundant_bytes(self):
        code = started("code", "decompile")
        first = started("first", "instructions_at", {"immediates": True})
        next_read = started("next", "instructions_at", {"immediates": True})
        immediate_row = {**ROW, "immediates": [{"decimal": "0", "width_bits": 8}]}
        result = audit(code, decompile(code, ROW), first, window(first, immediate_row),
                       next_read, window(next_read, immediate_row))
        self.assertEqual(result["fully_observed_windows"], 2)
        self.assertEqual(result["fully_observed_requesting_immediates"], 2)
        self.assertEqual(result["fully_observed_with_new_immediates"], 1)
        self.assertEqual(result["exact_rereads_without_new_metadata"], 1)
        self.assertEqual(result["confirmed_byte_only_rereads"], 0)

    def test_wrapped_linear_search_rows_match_and_graph_hits_do_not(self):
        search = started("search", "invoke_tool", {"name": "search_instructions", "arguments": {}})
        follow = started("follow", "instructions_at")
        result = audit(search, completed(search, {"status": "complete", "binary_id": BINARY,
                                                 "hits": [{**ROW, "reached": "linear_scan"},
                                                          {**OTHER_ROW, "reached": "function_graph"}]}),
                       follow, window(follow, ROW, OTHER_ROW))
        self.assertEqual(result["partially_observed_windows"], 1)
        self.assertEqual(result["previously_observed_rows"], 1)

    def test_missing_start_prevents_a_duplicate_claim(self):
        code = started("code", "decompile")
        follow = started("not-in-trace", "instructions_at")
        result = audit(code, decompile(code, ROW), window(follow, ROW))
        self.assertEqual(result["successful_windows"], 1)
        self.assertEqual(result["windows_without_matched_start"], 1)
        self.assertEqual(result["audited_windows"], 0)


if __name__ == "__main__":
    unittest.main()

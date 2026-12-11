"""Offline controls for the holdout tasks, scorer adapter and runner.

Set HOLDOUT_CORPUS to a directory holding `tar`, `notepad.exe`,
`BootabilityBrain`, `python3.12` and `ntdll.dll` (or the cuts-bench corpus
names) to also re-derive the frozen answers from the original files.
"""

from base64 import b64encode
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

from binfmt import Elf64, Pe64
import holdout
from holdout import base, check_codex, record_progress, score_turn, write_json
import oracles
from oracles import ORACLES, authenticate, masked
from tasks import TASKS, answer_schema

# Frozen 2026-12-02 from the original files; see README.md for the validation.
FROZEN = {
    "tar-syscall": {
        "hex_fields": ["function_address", "call_address"],
        "answer": {
            "function_address": "0x501f0", "call_address": "0x50237",
            "syscall_number": 437, "fallback_errno": 38,
            "citations": {
                "number_load": {"address": "0x50223", "bytes": "bfb5010000"},
                "import_call": {"address": "0x50237", "bytes": "e854b2fbff"},
                "errno_compare": {"address": "0x50248", "bytes": "833826"},
            },
        },
    },
    "notepad-bom": {
        "hex_fields": ["function_address"],
        "answer": {
            "function_address": "0x14000ca10", "read_request_bytes": 1024,
            "utf16le_result": 2, "utf16be_result": 3, "utf8_result": 4,
            "utf8_third_byte": 191,
            "citations": {
                "read_size_load": {"address": "0x14000ca8a", "bytes": "41b800040000"},
                "utf16le_compare": {"address": "0x14000caca", "bytes": "3dfffe0000"},
                "utf16be_compare": {"address": "0x14000cad1", "bytes": "3dfeff0000"},
                "utf8_word_compare": {"address": "0x14000cac3", "bytes": "3defbb0000"},
                "utf8_third_byte_compare": {"address": "0x14000cb2f", "bytes": "807c2452bf"},
            },
        },
    },
    "macho-asn1-depth": {
        "hex_fields": ["function_address", "message_address"],
        "answer": {
            "function_address": "0x38194", "message_address": "0x35ccad",
            "max_accepted_depth": 128, "depth_argument_register": 4, "rejected_return": 0,
            "citations": {
                "depth_compare": {"address": "0x381e0", "bytes": "9f000271"},
                "depth_branch": {"address": "0x381e4", "bytes": "4d010054"},
                "message_page": {"address": "0x381e8", "bytes": "21190090"},
                "message_offset": {"address": "0x381ec", "bytes": "21b43291"},
            },
        },
    },
    # Second batch, frozen 2026-12-02 after the three above had been run.
    "python-method-table": {
        "hex_fields": ["method_record_address", "function_address", "fallback_object_address"],
        "answer": {
            "method_record_address": "0xa619a0", "function_address": "0x4f1ac0",
            "method_flags": 4, "library_call_argument": 84,
            "fallback_object_address": "0xa408a0",
            "citations": {
                "argument_load": {"address": "0x4f1ac5", "bytes": "bf54000000"},
                "library_call": {"address": "0x4f1acd", "bytes": "e86eedf2ff"},
                "fallback_load": {"address": "0x4f1adf", "bytes": "b8a008a400"},
            },
        },
    },
    "ntdll-rtluniform": {
        "hex_fields": ["function_address"],
        "answer": {
            "function_address": "0x1800e78d0", "multiplier": 2147483629,
            "increment": 2147483587, "modulus": 2147483647,
            "citations": {
                "seed_multiply": {"address": "0x1800e78d5", "bytes": "4c69c8edffff7f"},
                "increment_add": {"address": "0x1800e78e6", "bytes": "4981c1c3ffff7f"},
                "modulus_multiply": {"address": "0x1800e7900", "bytes": "4969c8ffffff7f"},
                "seed_store": {"address": "0x1800e790a", "bytes": "45890a"},
            },
        },
    },
}
CORPUS_NAMES = {"tar-syscall": ("tar", "elf-x64-tar"),
                "notepad-bom": ("notepad.exe", "pe-x64-notepad.exe"),
                "macho-asn1-depth": ("BootabilityBrain", "macho-arm64-BootabilityBrain"),
                "python-method-table": ("python3.12", "elf-x64-python3.12"),
                "ntdll-rtluniform": ("ntdll.dll", "pe-x64-ntdll.dll")}


def fixture(name):
    oracle = copy.deepcopy(FROZEN[name])
    final = copy.deepcopy(oracle["answer"])
    observed = [{"address": row["address"], "size": len(bytes.fromhex(row["bytes"])),
                 "data_base64": b64encode(bytes.fromhex(row["bytes"])).decode()}
                for row in final["citations"].values()]
    events = [
        {"type": "item.started", "item": {"type": "mcp_tool_call", "server": "subject",
                                            "id": "one", "tool": "instructions_at"}},
        {"type": "item.completed", "item": {"type": "mcp_tool_call", "server": "subject",
                                              "id": "one", "tool": "instructions_at",
                                              "status": "completed",
                                              "result": {"structuredContent": {"observed": observed}}}},
        {"type": "turn.completed", "usage": {"input_tokens": 400, "cached_input_tokens": 100,
                                               "output_tokens": 50}},
    ]
    resource = {"peak_rss_kib": 9000, "user_seconds": 1.0, "system_seconds": 0.1}
    return events, final, oracle, resource


class EveryTask(unittest.TestCase):
    def each(self):
        """One fresh fixture per task; a failure message names the task."""
        for name in TASKS:
            self._task = name
            yield (name, *fixture(name))

    def _formatMessage(self, msg, standardMsg):
        return super()._formatMessage(f"[{getattr(self, '_task', '')}] {msg or ''}", standardMsg)

    def test_task_table_matches_the_frozen_answers(self):
        self.assertEqual(TASKS.keys(), FROZEN.keys())
        self.assertEqual(TASKS.keys(), ORACLES.keys())
        self.assertEqual(len({task["sha256"] for task in TASKS.values()}), len(TASKS))
        self.assertEqual(len({task["fixture"] for task in TASKS.values()}), len(TASKS))

    def test_accepts_correct_answer_only_with_original_mcp_bytes(self):
        for _, events, final, oracle, resource in self.each():
            result = score_turn(events, final, oracle, 0, resource)
            self.assertTrue(result["correct"], result)
            self.assertEqual(result["mcp_tool_calls"], 1)
            self.assertEqual(result["tokens"]["input_tokens"], 400)

    def test_rejects_each_wrong_scalar_even_with_correct_citations(self):
        for _, events, final, oracle, resource in self.each():
            for name, value in oracle["answer"].items():
                if name == "citations":
                    continue
                wrong = copy.deepcopy(final)
                wrong[name] = hex(int(value, 16) + 4) if isinstance(value, str) else value + 1
                result = score_turn(events, wrong, oracle, 0, resource)
                self.assertEqual(result["failure"], "wrong_or_missing_answer", name)
                self.assertTrue(result["citations_correct"])
                wrong[name] = None
                self.assertEqual(score_turn(events, wrong, oracle, 0, resource)["failure"],
                                 "wrong_or_missing_answer", name)

    def test_rejects_each_wrong_citation(self):
        for _, events, final, oracle, resource in self.each():
            for label, row in oracle["answer"]["citations"].items():
                wrong = copy.deepcopy(final)
                wrong["citations"][label]["bytes"] = f"{int(row['bytes'][:2], 16) ^ 1:02x}" + row["bytes"][2:]
                result = score_turn(events, wrong, oracle, 0, resource)
                self.assertEqual(result["failure"], "wrong_or_missing_answer", label)
                self.assertTrue(result["semantic_correct"])

    def test_rejects_citation_without_successful_tool_evidence(self):
        for _, events, final, oracle, resource in self.each():
            events[1]["item"]["status"] = "failed"
            result = score_turn(events, final, oracle, 0, resource)
            self.assertEqual(result["failure"], "missing_original_byte_mcp_evidence")

    def test_rejects_evidence_with_one_cited_instruction_missing(self):
        for _, events, final, oracle, resource in self.each():
            events[1]["item"]["result"]["structuredContent"]["observed"].pop()
            result = score_turn(events, final, oracle, 0, resource)
            self.assertEqual(result["failure"], "missing_original_byte_mcp_evidence")

    def test_rejects_other_tools_and_missing_usage(self):
        for _, events, final, oracle, resource in self.each():
            outside = [{"type": "item.completed", "item": {"type": "command_execution",
                                                            "status": "completed"}}, *events]
            self.assertEqual(score_turn(outside, final, oracle, 0, resource)["failure"],
                             "outside_subject_mcp")
            events[-1].pop("usage")
            self.assertEqual(score_turn(events, final, oracle, 0, resource)["failure"],
                             "missing_provider_usage")

    def test_stops_on_automatic_approval_rejection(self):
        for _, events, final, oracle, resource in self.each():
            events[1]["item"].update(status="failed", result=None,
                                     error={"message": "MCP approval rejected by automatic review"})
            result = score_turn(events, final, oracle, 0, resource)
            self.assertEqual(result["failure"], "approval_rejected")
            self.assertEqual(len(result["approval_errors"]), 1)

    def test_rejects_timeout_failed_cli_and_missing_resource(self):
        for _, events, final, oracle, resource in self.each():
            self.assertEqual(score_turn(events, final, oracle, None, resource)["failure"],
                             "cli_timeout")
            self.assertEqual(score_turn(events, final, oracle, 1, resource)["failure"],
                             "cli_failed")
            self.assertEqual(score_turn(events, final, oracle, 0,
                                        {"peak_rss_kib": None})["failure"],
                             "missing_server_resource_receipt")
            self.assertEqual(score_turn(events, None, oracle, 0, resource)["failure"],
                             "wrong_or_missing_answer")

    def test_rejects_wrong_json_kinds(self):
        for _, events, final, oracle, resource in self.each():
            for name, value in oracle["answer"].items():
                if name == "citations":
                    continue
                wrong = copy.deepcopy(final)
                # An integer where a hexadecimal string is required, and the reverse.
                wrong[name] = int(value, 16) if isinstance(value, str) else hex(value)
                self.assertEqual(score_turn(events, wrong, oracle, 0, resource)["failure"],
                                 "wrong_or_missing_answer", name)
                if type(value) is int and value in (0, 1):
                    wrong[name] = bool(value)
                    self.assertEqual(score_turn(events, wrong, oracle, 0, resource)["failure"],
                                     "wrong_or_missing_answer", name)

    def test_rejects_extra_and_missing_fields(self):
        for _, events, final, oracle, resource in self.each():
            for extra in ("explanation", *holdout.BASE_HEX_FIELDS,
                          "field_set_differs_from_schema"):
                wrong = {**copy.deepcopy(final), extra: "0x0"}
                self.assertEqual(score_turn(events, wrong, oracle, 0, resource)["failure"],
                                 "wrong_or_missing_answer", extra)
            wrong = copy.deepcopy(final)
            wrong.pop(next(iter(wrong)))
            self.assertEqual(score_turn(events, wrong, oracle, 0, resource)["failure"],
                             "wrong_or_missing_answer")

    def test_schema_is_strict_and_matches_the_answer(self):
        for _, _, final, oracle, _ in self.each():
            schema = answer_schema(oracle)
            self.assertEqual(schema["additionalProperties"], False)
            self.assertEqual(list(schema["properties"]), list(final))
            self.assertEqual(schema["required"], list(final))
            for name in oracle["hex_fields"]:
                self.assertEqual(schema["properties"][name]["type"], ["string", "null"])
            citations = schema["properties"]["citations"]
            self.assertEqual(citations["required"], list(final["citations"]))
            self.assertEqual(citations["additionalProperties"], False)

    def test_prompt_has_clue_but_no_answer_address_or_name(self):
        clues = {"tar-syscall": "`syscall`", "notepad-bom": "0xFEFF",
                 "macho-asn1-depth": "`Max depth exceeded`",
                 "python-method-table": "`cpu_count`", "ntdll-rtluniform": "`RtlUniform`"}
        for name, _, final, oracle, _ in self.each():
            text = TASKS[name]["prompt"](f"/tmp/input/{TASKS[name]['fixture']}")
            self.assertIn(clues[name], text)
            self.assertIn("only the configured subject MCP server", text)
            self.assertIn("use null rather than guessing", text)
            secrets = [final[field] for field in oracle["hex_fields"]]
            secrets += [row["address"] for row in final["citations"].values()]
            secrets += [row["bytes"] for row in final["citations"].values()]
            for secret in secrets:
                self.assertNotIn(secret[2:] if secret.startswith("0x") else secret, text.lower())
            for word in ("asn1", "openat", "sub_", "binary_id"):
                self.assertNotIn(word, text.lower())

    def test_required_routes_are_in_the_recorded_stock_catalogs(self):
        recorded = {
            "cuts": {"callees", "caller_args", "callers", "decompile", "discover_tools",
                      "emulate_function", "find_function", "find_string", "function_at",
                      "import_artifact", "inspect_artifact", "instructions_at",
                      "invoke_read_tool", "invoke_tool", "list_functions", "list_store",
                      "metadata", "read_class", "read_decompilation", "search_constants",
                      "search_instructions", "xrefs"},
            "borer": {"annotations", "binary_info", "callgraph", "cfg", "class_layout",
                      "decompile", "decompile_batch", "disassemble", "disassemble_function",
                      "entropy", "fetch_pdb", "find_crypto_constants",
                      "find_function_by_string", "function", "function_strings",
                      "function_summary", "functions", "hexdump", "load_binary",
                      "load_project", "query", "reaches", "read", "reload", "save_project",
                      "script", "search", "set_comment", "set_name", "set_type", "strings",
                      "symbols", "types", "xrefs"},
        }
        for name, task in TASKS.items():
            for arm, tools in task["required_tools"].items():
                self.assertLessEqual(set(tools), recorded[arm], (name, arm))


class AdapterParity(unittest.TestCase):
    def test_base_scorer_is_called_with_unchanged_rules(self):
        """The base answer under renamed hexadecimal fields scores as base scores it."""
        from test_trial import fixture as base_fixture  # the base harness's own control
        rename = {"helper_address": "function_address", "failure_payload_value": "payload"}

        def renamed(row):
            return {rename.get(name, name): value for name, value in row.items()}

        mutations = (
            lambda row, name: None,
            lambda row, name: row.update({name("invalid_cursor_advance"): 2}),
            lambda row, name: row.update({name("failure_code_value"): True}),
            lambda row, name: row.update({name("helper_address"): "0x140001001"}),
            lambda row, name: row.update({name("helper_address"): "140001000"}),
            lambda row, name: row.update({name("helper_address"): 0x140001000}),
            lambda row, name: row.update({name("failure_payload_value"): None}),
            lambda row, name: row.update(explanation="unverified"),
            lambda row, name: row.pop(name("zero_return")),
            lambda row, name: row["citations"]["cursor_store"].update(bytes="488903"),
            lambda row, name: row["citations"].pop("cursor_store"),
        )
        for index, mutate in enumerate(mutations):
            for exit_code, resource_override in ((0, None), (None, None), (1, None),
                                                 (0, {"peak_rss_kib": None})):
                events, final, oracle, resource = base_fixture()
                theirs, ours = copy.deepcopy(final), renamed(copy.deepcopy(final))
                mutate(theirs, lambda name: name)
                mutate(ours, lambda name: rename.get(name, name))
                resource = resource_override or resource
                expected = base.score_turn(events, theirs, oracle, exit_code, resource)
                observed = score_turn(events, ours, {"answer": renamed(oracle["answer"]),
                                                     "hex_fields": list(rename.values())},
                                      exit_code, resource)
                self.assertEqual(observed, expected, index)

    def test_hexadecimal_spelling_follows_base_int_or_none(self):
        events, final, oracle, resource = fixture("notepad-bom")
        for spelling, accepted in (("0x14000CA10", True), ("14000ca10", True),
                                   ("0x14000ca11", False), ("", False), ("entry", False)):
            answer = {**copy.deepcopy(final), "function_address": spelling}
            self.assertEqual(score_turn(events, answer, oracle, 0, resource)["correct"],
                             accepted, spelling)
            self.assertEqual(base.int_or_none(spelling) == 0x14000CA10, accepted)


class RunnerTests(unittest.TestCase):
    def rows(self, pairs, failing=None):
        events, final, oracle, resource = fixture("tar-syscall")
        resource["peak_rss_source"] = "procfs_tree_vmrss"
        rows = []
        for pair in range(1, pairs + 1):
            for arm in ("cuts", "borer"):
                scored = score_turn(events, None if (pair, arm) == failing else final,
                                    oracle, 0, resource)
                rows.append({"pair": pair, "arm": arm,
                             "process_to_turn_completed_ms": 80.0 if arm == "cuts" else 100.0,
                             **scored})
        return rows

    def test_results_are_written_after_every_trial_and_stay_unranked_until_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rows = self.rows(2)
            for count in range(len(rows) + 1):
                summary = record_progress(output, rows[:count], 2)
                saved = json.loads((output / "results.json").read_text())
                self.assertEqual(saved["trials_recorded"], count)
                self.assertEqual(len(json.loads((output / "trials.json").read_text())), count)
                self.assertEqual(saved["complete"], count == 4)
                self.assertEqual(saved["summary"], json.loads(json.dumps(summary)))
                if count < 4:
                    self.assertEqual(summary["paired_speed_score"], "unranked")
            self.assertEqual(summary, base.summarize(rows, 2))
            self.assertEqual(summary["paired_speed_score"], "pilot")
            self.assertFalse(list(output.glob("*.tmp")))

    def test_one_unqualified_trial_keeps_the_cohort_unranked_as_in_base(self):
        with tempfile.TemporaryDirectory() as directory:
            summary = record_progress(Path(directory), self.rows(2, failing=(2, "borer")), 2)
            self.assertEqual(summary["paired_speed_score"], "unranked")
            self.assertEqual(summary["borer"], {"qualified": 1, "attempted": 2})

    def test_approval_stop_is_recorded_as_unranked_and_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            record_progress(output, self.rows(2), 2, "automatic_approval_rejected")
            saved = json.loads((output / "results.json").read_text())
            self.assertFalse(saved["complete"])
            self.assertEqual(saved["summary"], {"paired_speed_score": "unranked",
                                                "stop_reason": "automatic_approval_rejected"})

    def test_write_json_replaces_the_previous_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trials.json"
            write_json(path, [1])
            write_json(path, [1, 2])
            self.assertEqual(json.loads(path.read_text()), [1, 2])
            self.assertEqual([item.name for item in Path(directory).iterdir()], ["trials.json"])

    def test_codex_path_is_checked_and_only_live_runs_require_it(self):
        missing = str(Path(tempfile.gettempdir()) / "no-such-codex-for-holdout-test")
        for path in (None, missing):
            self.assertIsNone(check_codex(path, live=False))
            with self.assertRaisesRegex(ValueError, "--codex"):
                check_codex(path, live=True)
        self.assertIn("Python", check_codex(sys.executable, live=True))

    def test_bad_launch_is_refused_before_the_output_directory_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "cohort"
            common = ["--task", "tar-syscall", "--input", str(Path(directory) / "absent"),
                      "--source-revision", "0" * 40, "--cuts", "/nonexistent/cuts-mcp",
                      "--borer", "/nonexistent/borer", "--output", str(output)]
            cases = (
                [*common, "--live", "--codex", str(Path(directory) / "no-codex")],
                [*common, "--live", "--codex", sys.executable, "--sandbox", "read-only"],
                [*common, "--codex", sys.executable],          # input fails the oracle
                [*common[:-1], directory, "--codex", sys.executable],  # output exists
            )
            for arguments in cases:
                with self.subTest(arguments=arguments[len(common):]):
                    with contextlib.redirect_stderr(io.StringIO()), \
                            self.assertRaises(SystemExit) as stopped:
                        holdout.main(arguments)
                    self.assertEqual(stopped.exception.code, 2)
                    self.assertFalse(output.exists())


class OracleTests(unittest.TestCase):
    def test_wrong_file_is_refused_before_any_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tar"
            path.write_bytes(b"\x7fELF not the pinned file")
            for name, oracle in ORACLES.items():
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    oracle(path)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                authenticate(path, "0" * 64)

    def test_masked_layout_fixes_opcodes_and_frees_only_operand_bytes(self):
        layout = ("bf", None, None, "c3")
        self.assertEqual(masked(b"\x90\xbf\x54\x00\xc3", 1, layout, "run"), b"\xbf\x54\x00\xc3")
        for changed in (b"\x90\xbe\x54\x00\xc3", b"\x90\xbf\x54\x00\xc2", b"\x90\xbf\x54\x00"):
            with self.assertRaisesRegex(ValueError, "run changed"):
                masked(changed, 1, layout, "run")

    def test_second_batch_refuses_a_changed_function_or_table(self):
        """With the digest check bypassed, a moved operand or opcode still raises."""
        corpus = os.environ.get("HOLDOUT_CORPUS")
        if not corpus:
            self.skipTest("set HOLDOUT_CORPUS to mutate the original files")
        # Addresses of an opcode byte in the function, its last byte, and for the
        # table task the record's function pointer and name pointer.
        cases = {"python-method-table": (0x4F1AC0 + 18, 0x4F1AC0 + 37, 0xA619A8, 0xA619A0),
                 "ntdll-rtluniform": (0x1800E78D0 + 29, 0x1800E78D0 + 64)}
        for name, addresses in cases.items():
            path = next(Path(corpus) / item for item in CORPUS_NAMES[name]
                        if (Path(corpus) / item).is_file())
            original = path.read_bytes()
            if name == "ntdll-rtluniform":
                image = Pe64(original)
                offsets = [image.offset(address - image.base) for address in addresses]
            else:
                offsets = [Elf64(original).offset(address) for address in addresses]
            for offset in offsets:
                with self.subTest(task=name, offset=hex(offset)):
                    changed = bytearray(original)
                    changed[offset] ^= 0x10
                    with mock.patch.object(oracles, "authenticate",
                                           return_value=bytes(changed)), \
                            self.assertRaises((ValueError, KeyError, struct.error)):
                        ORACLES[name](path)
            with mock.patch.object(oracles, "authenticate", return_value=original):
                self.assertEqual(ORACLES[name](path)["answer"], FROZEN[name]["answer"])

    def test_original_files_reproduce_the_frozen_answers(self):
        corpus = os.environ.get("HOLDOUT_CORPUS")
        if not corpus:
            self.skipTest("set HOLDOUT_CORPUS to re-derive answers from the original files")
        for name, names in CORPUS_NAMES.items():
            with self.subTest(task=name):
                path = next(Path(corpus) / item for item in names
                            if (Path(corpus) / item).is_file())
                derived = ORACLES[name](path)
                self.assertEqual(derived["answer"], FROZEN[name]["answer"])
                self.assertEqual(derived["hex_fields"], FROZEN[name]["hex_fields"])
                self.assertEqual(derived["input_sha256"], TASKS[name]["sha256"])


if __name__ == "__main__":
    unittest.main()

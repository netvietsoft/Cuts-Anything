"""Tests of the gate self-check in summarize.py (python3 -m unittest test_summarize).

The expected FAILED rows are worked out by hand from the rules in summarize.py's
docstring, and, for the committed batch results, from what batch 4's NOTES.md
reports as regressions."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import summarize

RESULTS = Path(__file__).resolve().parents[3] / "benchmarks" / "results"


def m6(correct_cold, name="SHELL32_IconCache_ExpandEnvAndSearchPath", borer=True):
    return {"named_function": {"name": name, "address": "0x18011bb00"}, "address": "0x180001000",
            "tasks": {"find_function_by_name": {
                "cuts_one_call": {"cli_cold": {"answer_correct": correct_cold},
                                   "cli_warm": {"answer_correct": correct_cold}},
                "borer": {"cli": {"answer_correct": borer}}}}}


class SelfCheck(unittest.TestCase):
    def test_zero_evidence_on_the_fixture_fails_for_either_tool(self):
        current = {"fixture": {"cuts": {"ran": True, "vectors_passed": 0, "evidence": 0},
                               "borer": {"ran": True, "vectors_passed": 3444, "evidence": 97}}}
        previous = {"fixture": {"cuts": {"ran": True, "vectors_passed": 3936, "evidence": 252}}}
        failed = summarize.self_check(current, previous, "batch 3")
        measures = sorted((f["tool"], f["measure"]) for f in failed)
        self.assertEqual(measures, [
            ("cuts", "behaviour replay passed no oracle vector"),
            ("cuts", "behaviour replay produced no instruction evidence")])
        # The same rule for Borer.
        swapped = {"fixture": {"borer": {"ran": True, "vectors_passed": 0, "evidence": 0}}}
        self.assertEqual({f["tool"] for f in summarize.self_check(swapped, None, "")}, {"borer"})

    def test_a_fixture_passed_before_and_not_run_now_fails(self):
        current = {"fixture": {"cuts": {"ran": False}}}
        previous = {"fixture": {"cuts": {"ran": True, "vectors_passed": 10, "evidence": 4}}}
        failed = summarize.self_check(current, previous, "")
        self.assertEqual([f["measure"] for f in failed], ["behaviour replay did not run"])

    def test_an_answer_that_turned_wrong_fails_and_says_whether_the_question_changed(self):
        before = {"m6": {"pe-x64-shell32.dll": m6(True)}}
        after = {"m6": {"pe-x64-shell32.dll": m6(False, name="Ordinal_270")}}
        failed = summarize.self_check(after, before, "batch 3")
        self.assertEqual(sorted(f["measure"] for f in failed), [
            "agent task find_function_by_name (cli_cold): correct before, wrong now",
            "agent task find_function_by_name (cli_warm): correct before, wrong now"])
        self.assertIn("the question changed", failed[0]["note"])
        # Wrong before and wrong now, or right now: nothing new to flag.
        self.assertEqual(summarize.self_check(after, after, ""), [])
        self.assertEqual(summarize.self_check(before, after, ""), [])
        # Borer's answers are held to the same rule.
        turned = {"m6": {"pe-x64-shell32.dll": m6(True, borer=False)}}
        failed = summarize.self_check(turned, before, "")
        self.assertEqual([(f["tool"], f["measure"]) for f in failed],
                         [("borer", "agent task find_function_by_name (cli): correct before, wrong now")])

    def test_an_answer_that_disappeared_fails(self):
        # The binary's agent tasks ran again, but cuts's cli_warm answer is
        # gone (a crash before judging, or a dropped mode).
        before = {"m6": {"pe-x64-shell32.dll": m6(True)}}
        gone = m6(True)
        del gone["tasks"]["find_function_by_name"]["cuts_one_call"]["cli_warm"]
        failed = summarize.self_check({"m6": {"pe-x64-shell32.dll": gone}}, before, "batch 3")
        self.assertEqual([(f["tool"], f["measure"]) for f in failed],
                         [("cuts", "agent task find_function_by_name (cli_warm): correct before, "
                                    "no judged answer now")])
        # A binary whose agent tasks did not run at all this time (BENCH_ONLY)
        # is not compared.
        self.assertEqual(summarize.self_check({"m6": {}}, before, ""), [])

    def test_zero_output_native_and_sweep_rows_fail(self):
        current = {"native": {"x": {"cuts": {"sampled": 100, "output_present": 100, "passed": 0},
                                    "borer": {"sampled": 100, "output_present": 90, "passed": 40}}},
                   "m4": {"x": {"cuts": 1.0, "borer": 0.0}},
                   "m1": {"x": {"cuts": 0, "borer": 523}}}
        failed = summarize.self_check(current, None, "")
        self.assertEqual(sorted((f["tool"], f["measure"]) for f in failed), [
            ("borer", "quality sample: no function with output"),
            ("cuts", "native replay: no function with passed"),
            ("cuts", "sweep: no function found")])

    @unittest.skipUnless((RESULTS / "borer-compare-batch4" / "raw").exists() and
                         (RESULTS / "borer-compare-batch3" / "raw").exists(), "committed results absent")
    def test_batch_4_regressions_would_have_been_flagged(self):
        """Batch 4 against batch 3, from the committed raw results: the fixture
        export with no instruction evidence and shell32's find_function_by_name
        turning wrong (NOTES.md of batch 4) are both FAILED rows."""
        now = summarize.gate_evidence(RESULTS / "borer-compare-batch4" / "raw")
        then = summarize.gate_evidence(RESULTS / "borer-compare-batch3" / "raw")
        failed = summarize.self_check(now, then, "batch 3")
        flagged = {(f["binary"], f["tool"], f["measure"]) for f in failed}
        self.assertIn(("aarch64-whole fixture", "cuts", "behaviour replay produced no instruction evidence"), flagged)
        self.assertIn(("aarch64-whole fixture", "cuts", "behaviour replay passed no oracle vector"), flagged)
        for mode in ("cli_cold", "cli_warm", "mcp_live"):
            self.assertIn(("pe-x64-shell32.dll", "cuts",
                           f"agent task find_function_by_name ({mode}): correct before, wrong now"), flagged)
        # Borer's tar callers answer was judged correct in batch 3 and wrong in
        # batch 4 (the gate reference: 16 of 42 callers); the rule flags it too.
        borer = {(f["binary"], f["measure"]) for f in failed if f["tool"] == "borer"}
        self.assertEqual(borer, {("elf-x64-tar", f"agent task callers ({mode}): correct before, wrong now")
                                 for mode in ("cli", "cli_cold", "mcp_live")})


def fn(address, cuts, borer):
    """One metric 5 native replay function record: (output, passed) per tool."""
    return {"address": address, "tools": {
        "cuts": {"output": cuts[0], "passed": cuts[1]}, "borer": {"output": borer[0], "passed": borer[1]}}}


class FinishedAndPassing(unittest.TestCase):
    def test_counts_only_functions_marked_complete_that_also_pass(self):
        statuses = {"0x10": {"status": "complete"}, "0x20": {"status": "partial"},
                    "0x30": {"status": "complete"}, "0x40": {"status": "failed"}}
        m5n = {"functions": [
            fn("0x10", (True, True), (True, True)),     # both complete and passing
            fn("0x20", (True, True), (True, True)),     # cuts passes but flags it partial
            fn("0x30", (True, False), (True, False)),   # complete, fails replay
            fn("0x40", (False, False), (False, False)),  # no output: Borer's panic case
            fn("0x50", (True, True), (True, True)),     # no recorded cuts status
        ]}
        self.assertEqual(summarize.finished_and_passing(m5n, statuses), {"cuts": (1, 5), "borer": (3, 5)})
        self.assertIsNone(summarize.finished_and_passing({"functions": []}, statuses))
        self.assertIsNone(summarize.finished_and_passing(None, statuses))

    def test_the_completeness_rule_matches_the_sweep_row(self):
        record = fn("0x10", (True, True), (False, False))
        self.assertTrue(summarize.marked_complete("cuts", record, {"0x10": {"status": "complete"}}))
        for status in ("partial", "unsupported", "failed", "pending"):
            self.assertFalse(summarize.marked_complete("cuts", record, {"0x10": {"status": status}}))
        self.assertFalse(summarize.marked_complete("cuts", record, {}))
        # Borer has no partial state: it is complete unless it produced nothing (a panic).
        self.assertFalse(summarize.marked_complete("borer", record, {}))
        self.assertTrue(summarize.marked_complete("borer", fn("0x10", (True, True), (True, False)), {}))

    @unittest.skipUnless((RESULTS / "borer-compare-batch6" / "raw" / "inventory").exists(), "committed results absent")
    def test_batch_6_tar_by_hand(self):
        """elf-x64-tar, seed 20261119: 85 of 100 sampled entries have sweep status
        complete; 71 of those pass, against Borer's 58 passing (all 100 with text)."""
        raw = RESULTS / "borer-compare-batch6" / "raw"
        statuses = summarize.load(raw / "inventory" / "elf-x64-tar.json.gz")["cuts"]
        m5n = summarize.load(raw / "m5-native" / "elf-x64-tar.json")
        self.assertEqual(summarize.finished_and_passing(m5n, statuses), {"cuts": (71, 100), "borer": (58, 100)})
        self.assertEqual(m5n["tools"]["borer"]["passed"], 58)
        self.assertLessEqual(71, m5n["tools"]["cuts"]["passed"])


class Informational(unittest.TestCase):
    """The owner decision of 2026-11-25: "finished without a partial flag" is published
    with its note and the tool ahead, but counts as neither a win nor a loss."""
    MEASURE = "share of functions finished without a partial/failed/panic flag"

    def test_the_row_is_published_but_not_counted(self):
        row = summarize.scored_row("bin", "1 sweep", self.MEASURE, 0.8, 1.0, summarize.HIGHER, "%", note="n")
        self.assertEqual(row["winner"], summarize.INFORMATIONAL)
        self.assertEqual(row["leader"], "borer")
        self.assertEqual((row["cuts"], row["borer"]), (0.8, 1.0))
        self.assertTrue(row["note"].startswith(summarize.INFORMATIONAL_NOTE))
        self.assertTrue(row["note"].endswith("; n"))
        other = summarize.scored_row("bin", "1 sweep", "functions discovered", 10, 9, summarize.HIGHER, "")
        loss = summarize.scored_row("bin", "4 quality", "x", 0.1, 0.2, summarize.HIGHER, "%")
        tie = summarize.scored_row("bin", "4 quality", "y", 1, 1, summarize.HIGHER, "")
        counts = summarize.tally_rows([row, other, loss, tie])
        self.assertEqual((counts["cuts_wins"], counts["borer_wins"], counts["ties_or_not_comparable"],
                          counts["informational"]), (1, 1, 1, 1))
        # A cuts lead is not counted either.
        ahead = summarize.scored_row("bin", "1 sweep", self.MEASURE, 1.0, 0.9, summarize.HIGHER, "%")
        self.assertEqual((ahead["winner"], ahead["leader"]), (summarize.INFORMATIONAL, "cuts"))
        self.assertEqual(summarize.tally_rows([ahead])["cuts_wins"], 0)

    def test_the_passing_row_still_counts(self):
        label = "share of the replay sample finished without a partial/failed/panic flag AND passing replay"
        row = summarize.scored_row("bin", "5 native replay", label, 0.7, 0.6, summarize.HIGHER, "%")
        self.assertEqual(row["winner"], "cuts")
        self.assertNotIn("informational", row)

    @unittest.skipUnless((RESULTS / "borer-compare-batch6" / "raw").exists(), "committed results absent")
    def test_batch_6_tally_without_the_row(self):
        """Batch 6 counted the eight rows (Borer ahead on all, 100% by construction) as
        Borer wins; rescored, they are informational and Borer's wins drop by eight."""
        before = json.loads((RESULTS / "borer-compare-batch6" / "summary.json").read_text())
        rows = [r for r in before["rows"] if r["measure"] == self.MEASURE]
        self.assertEqual(len(rows), 8)
        # A unique scratch directory of this test; everything it writes stays inside it.
        with tempfile.TemporaryDirectory(prefix=f"cuts-test-informational-{os.getpid()}-") as tmp:
            out, work = Path(tmp) / "work" / "out", Path(tmp) / "work" / "bench"
            shutil.copytree(RESULTS / "borer-compare-batch6", out)
            env = dict(os.environ, BENCH_OUT=str(out), BENCH_WORK=str(work), BENCH_PREVIOUS="none",
                       PYTHONDONTWRITEBYTECODE="1", CUTS_BIN="unused", CUTS_MCP_BIN="unused",
                       BORER_BIN="unused", BENCH_CORPUS=str(Path(tmp) / "work" / "corpus"))
            env.pop("BENCH_FAST", None)
            here = Path(summarize.__file__).resolve().parent
            done = subprocess.run([sys.executable, str(here / "summarize.py")], env=env, cwd=str(here),
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr[-2000:])
            after = json.loads((out / "summary.json").read_text())
        now = [r for r in after["rows"] if r["measure"] == self.MEASURE]
        self.assertEqual(len(now), 8)
        self.assertTrue(all(r["winner"] == summarize.INFORMATIONAL for r in now))
        self.assertEqual(after["tally"]["informational"], 8)
        borer_before = sum(1 for r in before["rows"] if r["winner"] == "borer")
        self.assertEqual(after["tally"]["borer_wins"],
                         borer_before - sum(1 for r in rows if r["winner"] == "borer"))


if __name__ == "__main__":
    unittest.main()

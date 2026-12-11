"""Tests of the fast gate's summaries (python3 -m unittest test_fast_gate, from this directory):
timing rows are "not measured: fast gate", never dropped and never given a value;
correctness rows are compared with the baseline and regressions are named.

The summarize test runs the Borer gate's summarize.py in fast mode on the committed batch 6
results with metrics 2 and 3 removed, as the fast gate leaves them."""
import importlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "competitor-cache"))
sys.path.insert(0, str(HERE.parent / "borer-compare"))
import compare_baseline as CB  # noqa: E402

RESULTS = HERE.parents[1] / "results"
BATCH6 = RESULTS / "borer-compare-batch6"


def gate_row(metric, measure, z, b, winner, better="higher", binary="bin", **extra):
    return dict({"metric": metric, "binary": binary, "measure": measure, "cuts": z, "borer": b,
                 "winner": winner, "better": better, "unit": ""}, **extra)


def compare(base, now):
    key = lambda r: (r["metric"], r["binary"], r["measure"])  # noqa: E731
    vals = lambda r: {"cuts": r.get("cuts"), "borer": r.get("borer")}  # noqa: E731
    return {tuple(r["key"]): r for r in CB.compare_rows(base, now, key, CB.gate_timing, ("borer",), vals)}


class FactDirection(unittest.TestCase):
    def test_a_check_that_stops_holding_regresses(self):
        self.assertTrue(CB.cuts_fact_regressed("m6/x/decompile/cuts_one_call/cli_cold", True, False))
        self.assertFalse(CB.cuts_fact_regressed("m6/x/decompile/cuts_one_call/cli_cold", False, True))

    def test_a_defect_that_goes_away_is_not_a_regression(self):
        # The bounded preview held the whole function where it was truncated.
        fact = "m6/elf-x64-tar/decompile/cuts_baseline_route/one_call_truncated"
        self.assertFalse(CB.cuts_fact_regressed(fact, True, False))
        self.assertTrue(CB.cuts_fact_regressed(fact, False, True))
        self.assertTrue(CB.cuts_fact_regressed(fact, None, True))


class RowStatus(unittest.TestCase):
    def test_timing_rows_are_not_measured_even_when_absent(self):
        base = [gate_row("1 sweep", "wall, whole sweep", 0.7, 2.9, "cuts", "lower"),
                gate_row("2 first answer", "CLI: CPU", 0.1, 0.2, "cuts", "lower"),
                gate_row("3 warm read", "live MCP server: wall per read", 0.001, 0.002, "cuts", "lower")]
        now = [gate_row("1 sweep", "wall, whole sweep", None, None, CB.NOT_MEASURED, "lower", timing=True)]
        rows = compare(base, now)
        self.assertEqual(rows[("1 sweep", "bin", "wall, whole sweep")]["status"], CB.NOT_MEASURED)
        self.assertEqual(rows[("2 first answer", "bin", "CLI: CPU")]["status"], CB.NOT_MEASURED + " (row absent)")
        self.assertEqual(rows[("3 warm read", "bin", "live MCP server: wall per read")]["status"],
                         CB.NOT_MEASURED + " (row absent)")
        # Timing rows count in no tally.
        self.assertEqual(CB.tally(list(rows.values()), "winner_now"), {})
        self.assertEqual(CB.tally(list(rows.values()), "winner_baseline"), {})

    def test_correctness_statuses(self):
        base = [gate_row("4 quality", "share structured", 0.70, 0.60, "cuts"),
                gate_row("4 quality", "lines per instruction (median)", 0.6, 0.5, "borer", "lower"),
                gate_row("1 sweep", "functions discovered", 100, 90, "cuts"),
                gate_row("6 agent task", "decompile in one call", True, True, "tie"),
                gate_row("5 native replay", "functions passing", 80, 60, "cuts"),
                gate_row("5 native replay", "functions compiled", 99, 90, "cuts")]
        now = [gate_row("4 quality", "share structured", 0.70, 0.60, "cuts"),
               gate_row("4 quality", "lines per instruction (median)", 0.55, 0.5, "borer", "lower"),
               gate_row("1 sweep", "functions discovered", 85, 90, "borer"),
               gate_row("6 agent task", "decompile in one call", False, True, "borer"),
               gate_row("5 native replay", "functions passing", 80, 61, "cuts"),
               gate_row("4 quality", "a new measure", 1, 1, "tie")]
        rows = compare(base, now)
        status = {k[2]: r["status"] for k, r in rows.items()}
        self.assertEqual(status["share structured"], "same")
        self.assertEqual(status["lines per instruction (median)"], "improved")
        self.assertEqual(status["functions discovered"], "REGRESSED")
        self.assertEqual(status["decompile in one call"], "REGRESSED")
        self.assertEqual(status["functions passing"], "COMPETITOR CHANGED")
        self.assertEqual(status["functions compiled"], "MISSING")
        self.assertEqual(status["a new measure"], "new row")

    def test_losing_the_lead_to_a_tie_is_a_regression(self):
        rows = compare([gate_row("4 quality", "x", 0.8, 0.7, "cuts")], [gate_row("4 quality", "x", 0.7, 0.7, "tie")])
        self.assertEqual(rows[("4 quality", "bin", "x")]["status"], "REGRESSED")

    def test_an_informational_row_is_judged_on_cuts_value_alone(self):
        m = "share of functions finished without a partial/failed/panic flag"
        # The batch 6 baseline counted it as a Borer win; now it is informational: same values, same row.
        rows = compare([gate_row("1 sweep", m, 0.9, 1.0, "borer")], [gate_row("1 sweep", m, 0.9, 1.0, "informational")])
        self.assertEqual(rows[("1 sweep", "bin", m)]["status"], "same")
        rows = compare([gate_row("1 sweep", m, 0.9, 1.0, "informational")],
                       [gate_row("1 sweep", m, 0.95, 1.0, "informational")])
        self.assertEqual(rows[("1 sweep", "bin", m)]["status"], "improved")
        # cuts's own value still regresses.
        rows = compare([gate_row("1 sweep", m, 0.9, 1.0, "informational")],
                       [gate_row("1 sweep", m, 0.8, 1.0, "informational")])
        self.assertEqual(rows[("1 sweep", "bin", m)]["status"], "REGRESSED")
        # It is not a loss and not a win in the tally.
        tally = CB.tally(list(rows.values()), "winner_now")
        self.assertEqual(tally, {"informational": 1})

    def test_ghidra_rows_of_an_uncached_binary_are_not_measured(self):
        key = lambda r: (r["axis"], r["binary"], r["measure"])  # noqa: E731
        base = [{"axis": "4 quality", "binary": "b", "measure": "m", "values": {"cuts": 1, "borer": 1, "ghidra": 2},
                 "winner": "Ghidra", "better": "high"}]
        now = [{"axis": "4 quality", "binary": "b", "measure": "m", "values": {"cuts": 1, "borer": 1, "ghidra": None},
                "winner": "tie (cuts, Borer)", "better": "high"}]
        rows = CB.compare_rows(base, now, key, CB.gc_timing, ("borer", "ghidra"), lambda r: dict(r["values"]), {"b"})
        self.assertEqual(rows[0]["status"], CB.NOT_CACHED)

    def test_a_cuts_regression_is_named_even_when_a_competitor_moved_too(self):
        rows = compare([gate_row("4 quality", "x", 0.80, 0.70, "cuts")], [gate_row("4 quality", "x", 0.60, 0.75, "borer")])
        r = rows[("4 quality", "bin", "x")]
        self.assertEqual(r["status"], "REGRESSED")
        self.assertTrue(r["competitor_changed"])

    def test_a_competitor_change_with_a_changed_sample_is_not_a_cache_fault(self):
        key = lambda r: (r["metric"], r["binary"], r["measure"])  # noqa: E731
        vals = lambda r: {"cuts": r.get("cuts"), "borer": r.get("borer")}  # noqa: E731
        base = [gate_row("4 quality", "x", 0.8, 0.7, "cuts"), gate_row("1 sweep", "functions discovered", 9, 8, "cuts"),
                gate_row("4 quality", "x", 0.8, 0.7, "cuts", binary="other")]
        now = [gate_row("4 quality", "x", 0.8, 0.6, "cuts"), gate_row("1 sweep", "functions discovered", 9, 7, "cuts"),
               gate_row("4 quality", "x", 0.8, 0.6, "cuts", binary="other")]
        rows = {tuple(r["key"]): r["status"] for r in CB.compare_rows(
            base, now, key, CB.gate_timing, ("borer",), vals, inputs_changed={"bin"},
            input_bound=lambda k: not k[0].startswith("1"))}
        self.assertEqual(rows[("4 quality", "bin", "x")], CB.COMPETITOR_INPUTS_CHANGED)
        # Metric 1 reads the whole binary: a changed Borer count there is a cache fault.
        self.assertEqual(rows[("1 sweep", "bin", "functions discovered")], "COMPETITOR CHANGED")
        # A binary whose sample is unchanged: also a fault.
        self.assertEqual(rows[("4 quality", "other", "x")], "COMPETITOR CHANGED")
        self.assertNotIn(CB.COMPETITOR_INPUTS_CHANGED, CB.FAILING)

    def test_fast_only_rows_are_not_run_and_aggregates_not_comparable(self):
        key = lambda r: (r["metric"], r["binary"], r["measure"])  # noqa: E731
        vals = lambda r: {"cuts": r.get("cuts"), "borer": r.get("borer")}  # noqa: E731
        base = [gate_row("5 native replay", "passing", 592, 450, "cuts", binary="all binaries"),
                gate_row("5 native replay", "passing", 85, 60, "cuts", binary="pe-x64-notepad.exe"),
                gate_row("5 native replay", "passing", 77, 50, "cuts", binary="elf-x64-tar")]
        now = [gate_row("5 native replay", "passing", 85, 60, "cuts", binary="all binaries"),
               gate_row("5 native replay", "passing", 85, 60, "cuts", binary="pe-x64-notepad.exe")]
        rows = {tuple(r["key"]): r for r in CB.compare_rows(base, now, key, CB.gate_timing, ("borer",), vals,
                                                            ran={"pe-x64-notepad.exe"})}
        self.assertEqual(rows[("5 native replay", "all binaries", "passing")]["status"], CB.NOT_COMPARABLE_SUBSET)
        self.assertEqual(rows[("5 native replay", "elf-x64-tar", "passing")]["status"], CB.NOT_RUN)
        self.assertEqual(rows[("5 native replay", "pe-x64-notepad.exe", "passing")]["status"], "same")
        self.assertEqual(CB.tally(list(rows.values()), "winner_now"), {"cuts": 1})

    def test_a_cuts_check_that_stops_holding_is_a_regression(self):
        out = CB.compare_facts({"m6/b/decompile/cuts_one_call/cli_warm": True, "m1/b/cuts/status": "complete",
                                "m5/1/b/cuts/passed": 10},
                               {"m6/b/decompile/cuts_one_call/cli_warm": False, "m1/b/cuts/status": "budget_exhausted",
                                "m5/1/b/cuts/passed": 9}, names=["b"])
        self.assertEqual([x["fact"] for x in out["cuts_regressed"]],
                         ["m1/b/cuts/status", "m6/b/decompile/cuts_one_call/cli_warm"])
        self.assertEqual(len(out["cuts_changed"]), 3)

    def test_facts_of_binaries_not_run_are_not_compared(self):
        out = CB.compare_facts({"m1/a/cuts/complete": 5, "m1/b/cuts/complete": 6}, {"m1/a/cuts/complete": 5},
                               names=["a", "b"], ran={"a"})
        self.assertEqual((out["compared"], out["not_run"], out["missing_now"]), (1, 1, []))

    def test_facts(self):
        out = CB.compare_facts({"m1/b/cuts/complete": 5, "m1/b/borer/status": "complete", "inventory/b/target": "0x1"},
                               {"m1/b/cuts/complete": 6, "m1/b/borer/status": "timeout"})
        self.assertEqual([x["fact"] for x in out["cuts_changed"]], ["m1/b/cuts/complete"])
        self.assertEqual([x["fact"] for x in out["competitor_changed"]], ["m1/b/borer/status"])
        self.assertEqual(out["missing_now"], ["inventory/b/target"])


import speed_guard as SG  # noqa: E402


def speed_rec(binary, instructions, rss=40000, counts=None, status="measured", steps=None, **extra):
    if steps is None and instructions is not None:
        steps = {"import": instructions // 100, "prepare": instructions // 10,
                 "run": instructions - instructions // 100 - instructions // 10}
    return dict({"schema": SG.SCHEMA, "binary": binary, "status": status, "instructions": instructions,
                 "peak_rss_kib": rss, "prepare_args": ["--max-candidates", "20000"],
                 "counts": counts or {"candidate_count": 10, "complete": 9, "partial": 1, "unsupported": 0,
                                      "failed": 0, "pending": 0},
                 "steps": {k: {"instructions": v, "peak_rss_kib": rss, "exit_code": 0, "timed_out": False}
                           for k, v in (steps or {}).items()}}, **extra)


def speed_baseline(**binaries):
    return SG.make_baseline([{b: speed_rec(b, n) for b, n in binaries.items()}], commit="abc1234")


class SpeedGuard(unittest.TestCase):
    def test_perf_csv(self):
        self.assertEqual(SG.parse_perf_csv("167320961632,,instructions:u,22071450000,100.00,,\n"),
                         (167320961632, None))
        count, why = SG.parse_perf_csv("<not supported>,,instructions:u,0,100.00,,\n")
        self.assertIsNone(count)
        self.assertIn("not supported", why)
        self.assertEqual(SG.parse_perf_csv("")[0], None)

    def test_statuses_against_the_threshold(self):
        base = speed_baseline(a=1_000_000, b=1_000_000, c=1_000_000, d=1_000_000)
        now = {"a": speed_rec("a", 1_029_000), "b": speed_rec("b", 1_031_000), "c": speed_rec("c", 969_000),
               "d": speed_rec("d", 1_000_000, rss=44_500)}
        rows = {r["binary"]: r for r in SG.compare(now, base)}
        self.assertEqual(rows["a"]["status"], "same")
        self.assertEqual(rows["b"]["status"], "REGRESSED")
        self.assertIn("instructions +3.10% > 3.0%", rows["b"]["why"])
        self.assertEqual(rows["c"]["status"], "improved")
        self.assertEqual(rows["d"]["status"], "REGRESSED")
        self.assertIn("peak RSS", rows["d"]["why"])
        self.assertEqual(rows["b"]["delta_pct"], 3.1)
        # An explicit threshold overrides the baseline's.
        self.assertEqual(SG.compare({"b": speed_rec("b", 1_031_000)}, base, threshold_pct=5)[1]["status"], "same")

    def test_not_measured_missing_and_not_run(self):
        base = speed_baseline(a=100, b=100, c=100)
        now = {"a": speed_rec("a", None, status=SG.NOT_MEASURED, reason="perf unavailable (no perf binary found)"),
               "x": speed_rec("x", 5)}
        rows = {r["binary"]: r["status"] for r in SG.compare(now, base)}
        self.assertEqual(rows["a"], "not measured: perf unavailable (no perf binary found)")
        self.assertEqual(rows["b"], "MISSING")
        self.assertEqual(rows["x"], "new binary")
        rows = {r["binary"]: r["status"] for r in SG.compare({}, base, ran={"a"})}
        self.assertEqual(rows["b"], "not run")

    def test_changed_work_is_reported_and_still_judged(self):
        base = speed_baseline(a=1000)
        more = {"candidate_count": 10, "complete": 10, "partial": 0, "unsupported": 0, "failed": 0, "pending": 0}
        row = SG.compare({"a": speed_rec("a", 1200, counts=more)}, base)[0]
        self.assertEqual(row["status"], "REGRESSED")
        self.assertEqual(row["work_changed"], {"complete": [9, 10], "partial": [1, 0]})
        other = speed_rec("a", 1000, prepare_args=["--max-candidates", "4096"])
        self.assertTrue(SG.compare({"a": other}, base)[0]["status"].startswith("not comparable"))

    def test_a_build_of_another_profile_is_not_comparable(self):
        runs = [{"a": speed_rec("a", 1000, build_profile="gate")}]
        base = SG.make_baseline(runs, commit="c")
        self.assertEqual(base["build_profile"], "gate")
        self.assertEqual(SG.compare({"a": speed_rec("a", 1000, build_profile="gate")}, base)[0]["status"], "same")
        row = SG.compare({"a": speed_rec("a", 900, build_profile="release")}, base)[0]
        self.assertTrue(row["status"].startswith("not comparable: measured a release build"), row["status"])
        self.assertIn("--profile gate", row["status"])
        sec = self._section({"a": speed_rec("a", 1000, build_profile=None)}, base, enabled=True)
        self.assertEqual(sec["reasons"], [])
        self.assertIn("not comparable", sec["partial"][0])
        # A baseline without a profile (written before the rule) judges any build.
        self.assertEqual(SG.compare({"a": speed_rec("a", 1000, build_profile="release")},
                                    speed_baseline(a=1000))[0]["status"], "same")
        with self.assertRaises(SystemExit):
            SG.make_baseline([{"a": speed_rec("a", 1000, build_profile="gate")},
                              {"a": speed_rec("a", 1000, build_profile="release")}])

    def test_build_profile_is_read_from_the_build(self):
        with tempfile.TemporaryDirectory() as d:
            for rel, want in (("target/gate/cuts", "gate"), ("target/x86_64-unknown-linux-gnu/dist/cuts", "dist"),
                              ("target/debug/cuts", "dev"), ("bin/cuts", None)):
                path = Path(d) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("")
                self.assertEqual(SG.build_profile(str(path))[0], want, rel)
            (Path(d) / "bin" / "build-info.json").write_text(json.dumps({"profile": "dist", "pgo": True}))
            self.assertEqual(SG.build_profile(str(Path(d) / "bin" / "cuts"))[0], "dist + PGO")

    def test_baseline_takes_the_median_of_runs(self):
        runs = [{"a": speed_rec("a", n)} for n in (1000, 1006, 1002)]
        base = SG.make_baseline(runs, commit="c")
        self.assertEqual(base["binaries"]["a"]["instructions"], 1002)
        self.assertEqual(base["binaries"]["a"]["runs"], 3)
        self.assertEqual(base["binaries"]["a"]["spread_pct"], 0.6)
        self.assertEqual(base["threshold_pct"], SG.DEFAULT_THRESHOLD_PCT)

    def _section(self, records, baseline, **kw):
        with tempfile.TemporaryDirectory() as d:
            for b, rec in records.items():
                path = Path(d) / "raw" / "speed" / f"{b}.json"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(rec))
            base_path = Path(d) / "baseline.json"
            if baseline is not None:
                base_path.write_text(json.dumps(baseline))
            return SG.section(d, baseline_path=base_path, **kw)

    def test_section_verdict_parts(self):
        base = speed_baseline(a=1000, b=1000)
        sec = self._section({"a": speed_rec("a", 1000), "b": speed_rec("b", 1100)}, base, enabled=True)
        self.assertEqual(len(sec["reasons"]), 1)
        self.assertIn("(b)", sec["reasons"][0])
        self.assertEqual(sec["partial"], [])
        md = "\n".join(SG.markdown(sec))
        self.assertIn("| b | REGRESSED (instructions +10.00% > 3.0%) | 1,100 | 1,000 | +10.00% |", md)
        # perf unavailable: nothing fails, the run is partial and says why.
        nm = speed_rec("a", None, status=SG.NOT_MEASURED, reason="perf unavailable (x)")
        sec = self._section({"a": nm, "b": dict(nm, binary="b")}, base, enabled=True)
        self.assertEqual(sec["reasons"], [])
        self.assertIn("not measured: perf unavailable (x)", sec["partial"][0])
        # No baseline.
        sec = self._section({"a": speed_rec("a", 1000)}, None, enabled=True)
        self.assertTrue(any("no baseline" in p for p in sec["partial"]))
        # FAST_SPEED=0, and a run recorded before the guard existed.
        self.assertIn("FAST_SPEED=0", self._section({}, base, enabled=False)["partial"][0])
        old = self._section({}, base, enabled=None)
        self.assertEqual((old["reasons"], old["partial"]), ([], []))
        self.assertIn("predates", old["skipped"])

    @unittest.skipUnless(os.name == "posix", "fake perf scripts need a POSIX shell")
    def test_find_perf_refuses_a_perf_that_cannot_count(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "perf"
            fake.write_text("#!/bin/sh\necho '<not supported>,,instructions:u,0,100.00,,' >&2\n")
            fake.chmod(0o755)
            saved = os.environ.get("FAST_PERF")
            os.environ["FAST_PERF"] = str(fake)
            try:
                perf, why = SG.find_perf()
                self.assertIsNone(perf)
                self.assertIn("not supported", why)
                fake.write_text("#!/bin/sh\necho '123,,instructions:u,0,100.00,,' >&2\n")
                self.assertEqual(SG.find_perf(), (str(fake), None))
            finally:
                if saved is None:
                    os.environ.pop("FAST_PERF", None)
                else:
                    os.environ["FAST_PERF"] = saved

    def test_committed_baseline_is_well_formed(self):
        base = json.loads(SG.BASELINE.read_text())
        self.assertEqual(base["schema"], SG.BASELINE_SCHEMA)
        self.assertEqual(len(base["binaries"]), 8)
        for name, b in base["binaries"].items():
            self.assertGreater(b["instructions"], 0, name)
            self.assertEqual(sum(b["steps"].values()) > 0, True)
            self.assertEqual(b["counts"]["pending"], 0, name)


@unittest.skipUnless((BATCH6 / "summary.json").exists(), "the committed batch 6 results are needed")
class FastSummarize(unittest.TestCase):
    """summarize.py with BENCH_FAST=1 on batch 6's raw results minus metrics 2 and 3."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        out = Path(cls.dir.name) / "out"
        shutil.copytree(BATCH6, out, ignore=shutil.ignore_patterns("m3-warm", "samples", "*.texts.json.gz"))
        # A truncated one-call answer (latent on bbf46c8): its note must keep the line
        # counts and drop only the latency.
        m6 = out / "raw" / "m6-agent" / "elf-x64-tar.json"
        data = json.loads(m6.read_text())
        data["tasks"]["decompile"]["cuts_one_call"].update(one_call_truncated=True, preview_lines=67,
                                                              full_pseudocode_lines=68)
        m6.write_text(json.dumps(data))
        saved = dict(os.environ)
        try:
            os.environ.update(BENCH_OUT=str(out), BENCH_WORK=str(Path(cls.dir.name) / "work"), BENCH_FAST="1",
                              BENCH_PREVIOUS="none", CUTS_BIN="/bin/true", CUTS_MCP_BIN="/bin/true",
                              BORER_BIN="/bin/true", BENCH_CORPUS=str(Path(cls.dir.name) / "corpus"))
            import summarize
            summarize = importlib.reload(summarize)
            summarize.main()
        finally:
            os.environ.clear()
            os.environ.update(saved)
            import summarize
            importlib.reload(summarize)
        cls.now = json.loads((out / "summary.json").read_text())
        cls.md = (out / "summary.md").read_text()
        cls.base = json.loads((BATCH6 / "summary.json").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_every_timing_row_is_present_and_not_measured(self):
        key = lambda r: (r["metric"], r["binary"], r["measure"])  # noqa: E731
        now = {key(r): r for r in self.now["rows"]}
        timing = [r for r in self.base["rows"] if CB.gate_timing(r)]
        self.assertEqual(len(timing), 112)
        for r in timing:
            got = now.get(key(r))
            self.assertIsNotNone(got, f"timing row dropped: {key(r)}")
            self.assertEqual(got["winner"], CB.NOT_MEASURED)
            self.assertIsNone(got["cuts"])
            self.assertIsNone(got["borer"])
            self.assertTrue(got["timing"])
        self.assertEqual(self.now["tally"]["not_measured_fast_gate"], 112)
        self.assertIn("not measured: fast gate", self.md)

    def test_correctness_rows_equal_the_full_summary(self):
        key = lambda r: (r["metric"], r["binary"], r["measure"])  # noqa: E731
        now = {key(r): r for r in self.now["rows"]}
        for r in self.base["rows"]:
            if CB.gate_timing(r):
                continue
            got = now[key(r)]
            # Since 2026-11-25 the "finished without a partial flag" rows are informational:
            # the same values and the same tool ahead, but no winner.
            winner = got["leader"] if got["winner"] == "informational" else got["winner"]
            self.assertEqual((got["cuts"], got["borer"], winner), (r["cuts"], r["borer"], r["winner"]), key(r))
        t, b = self.now["tally"], self.base["tally"]
        informational = [r for r in self.now["rows"] if r["winner"] == "informational"]
        self.assertEqual(len(informational), 8)
        self.assertEqual(t["informational"], 8)
        self.assertTrue(all(r["leader"] == "borer" for r in informational))
        # Rows summarize.py added after batch 6 ("finished and passes replay", batch 7):
        # correctness rows, so the fast gate scores them too.
        base_keys = {key(r) for r in self.base["rows"]}
        added = [r for r in self.now["rows"] if key(r) not in base_keys]
        self.assertTrue(all("AND passing replay" in r["measure"] for r in added) and len(added) == 8, [key(r) for r in added])
        self.assertEqual((t["cuts_wins"], t["borer_wins"], t["ties_or_not_comparable"]),
                         (82 + sum(r["winner"] == "cuts" for r in added), 12 - 8 + sum(r["winner"] == "borer" for r in added),
                          69))  # batch 6: 194 cuts wins of which 112 timing; 12 Borer, 8 of them now informational; 69 others
        self.assertEqual(b["borer_wins"], 12)

    def test_metric_2_correctness_is_kept_without_its_timings(self):
        # Batch 6's preview of elf-x64-tar returned 67 of 68 lines: a cuts correctness fact.
        self.assertTrue(any("elf-x64-tar: cuts's one-call preview returned 67 of 68" in n for n in self.now["notes"]))
        self.assertFalse(any(" ms " in n or "answered in" in n for n in self.now["notes"] if "preview" in n))
        info = self.now["per_binary"]["elf-x64-tar"]["m2"]["routes"]["cuts_mcp_preview"]
        self.assertEqual((info["lines"], info["complete_answer"]), (67, False))
        self.assertNotIn("median_wall_s", info)

    def test_a_truncation_note_keeps_its_line_counts(self):
        row = next(r for r in self.now["rows"] if r["binary"] == "elf-x64-tar" and r["measure"] == "decompile in one call")
        self.assertIn("returned 67 of 68 lines", row["note"])
        self.assertIn(CB.NOT_MEASURED, row["note"])

    def test_no_timing_value_of_this_run_is_left_in_the_details(self):
        for name, info in self.now["per_binary"].items():
            for tool in ("cuts", "borer"):
                part = (info.get("m1") or {}).get(tool) or {}
                for k in ("wall_s", "cpu_s", "peak_rss_kib", "throughput_functions_per_s"):
                    if k in part:
                        self.assertEqual(part[k], CB.NOT_MEASURED, (name, tool, k))
            self.assertNotIn("m1_all_runs_wall_s", info)
            for task in (info.get("m6") or {}).values():
                if "cuts_latency_s" in task:
                    self.assertEqual(task["cuts_latency_s"], CB.NOT_MEASURED)


class ReplaySetAside(unittest.TestCase):
    """The native replay's inputs whose original run is not reproducible, in the facts and in
    the summary; and which timeouts are timing-dependent (native-replay/README.md,
    "Reproducible original runs")."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.out = Path(self.dir.name)
        raw = self.out / "raw" / "m5-native"
        raw.mkdir(parents=True)
        tool = {"output": True, "structured": True, "compiled": True, "ran": True, "passed": True}
        counts = {"sampled": 4, "output_present": 4, "structured": 4, "compiled": 4, "ran": 3, "passed": 3,
                  "structured_and_passed": 3, "failures": {"original_not_reproducible": 1}}
        functions = [
            # Ends at the instruction budget on one input: the same in every run.
            {"address": "0x10", "native": {"ok": 7, "timeout": 1}, "native_timeouts": {"instructions": 1},
             "native_defined_vectors": [0, 1, 2, 3, 4, 5, 6], "tools": {"cuts": tool, "borer": tool}},
            # Ends at the CPU-time limit on one input: depends on load, set aside.
            {"address": "0x20", "native": {"ok": 7, "timeout": 1}, "native_timeouts": {"cpu-time": 1},
             "native_defined_vectors": [0, 1, 2, 3, 4, 5, 6],
             "native_set_aside": [{"vector": 7, "reason": "time_limit", "detail": "cpu-time", "completed": False}],
             "tools": {"cuts": tool, "borer": tool}},
            # Two executions pass another signed pointer: set aside, nothing left to compare.
            {"address": "0x30", "native": {"ok": 1, "fault": 7}, "native_defined_vectors": [],
             "native_set_aside": [{"vector": 4, "reason": "arguments", "detail": "call 0 to 0xbd9e4, argument 1: "
                                   "0x32000000042fb4 / 0x50000000042fb4", "completed": True}],
             "tools": {"cuts": dict(tool, passed=False, ran=False, failure="original_not_reproducible"),
                       "borer": dict(tool, passed=False, failure="timeout", detail="timeout wall")}},
            {"address": "0x40", "native": {"ok": 8}, "native_defined_vectors": list(range(8)),
             "tools": {"cuts": tool, "borer": dict(tool, passed=False, failure="timeout",
                                                    detail="timeout instructions 0x0")}},
        ]
        rec = {"binary": "bin", "sampled": 4, "replayable": 3, "tools": {"cuts": counts, "borer": counts},
               "functions": functions,
               "set_aside": {"functions": 2, "vectors": 2, "completed_vectors": 1,
                             "functions_without_a_reproducible_vector": 1, "reasons": {"time_limit": 1, "arguments": 1},
                             "examples": [{"address": "0x30", "vector": 4, "reason": "arguments",
                                           "detail": "call 0 to 0xbd9e4, argument 1: 0x32000000042fb4 / 0x50000000042fb4"}]},
               "original_runs": {"budget": "instructions", "second_execution_seconds": 12.5}}
        (raw / "bin.json").write_text(json.dumps(rec))
        (raw / "summary.json").write_text(json.dumps({"seed": 20261119, "binaries": {"bin": {}}}))
        self.rec, self.raw = rec, raw

    def tearDown(self):
        self.dir.cleanup()

    def test_what_was_set_aside_is_a_fact(self):
        facts = CB.gate_facts(self.out)
        self.assertEqual(facts["m5/20261119/bin/set_aside/functions"], 2)
        self.assertEqual(facts["m5/20261119/bin/set_aside/vectors"], 2)
        self.assertEqual(facts["m5/20261119/bin/set_aside/completed_vectors"], 1)
        self.assertEqual(facts["m5/20261119/bin/set_aside/functions_without_a_reproducible_vector"], 1)
        self.assertEqual(facts["m5/20261119/bin/budget"], "instructions")
        # Which inputs, not only how many: another input set aside is another fact.
        before = facts["m5/20261119/bin/set_aside/vectors_sha256"]
        self.rec["functions"][2]["native_set_aside"][0]["vector"] = 5
        (self.raw / "bin.json").write_text(json.dumps(self.rec))
        self.assertNotEqual(CB.gate_facts(self.out)["m5/20261119/bin/set_aside/vectors_sha256"], before)

    def test_a_result_older_than_the_rule_has_no_such_facts(self):
        for key in ("set_aside", "original_runs"):
            del self.rec[key]
        (self.raw / "bin.json").write_text(json.dumps(self.rec))
        self.assertFalse([k for k in CB.gate_facts(self.out) if "set_aside" in k or k.endswith("/budget")])
        self.assertEqual(CB.replay_set_aside(self.out), [])

    def test_only_a_load_dependent_limit_is_a_timing_dependent_outcome(self):
        events = CB.timing_dependent_events(self.out)
        self.assertEqual(len(events), 2, events)
        self.assertIn("0x20: original run timed out on 1 input(s) at a load-dependent limit ['cpu-time']; set aside",
                      events[0])
        self.assertIn("0x30: borer text timed out (timeout wall)", events[1])
        # A result that does not say which limit ended a run: every timeout is listed, as before.
        for f in self.rec["functions"]:
            f.pop("native_timeouts", None)
        (self.raw / "bin.json").write_text(json.dumps(self.rec))
        self.assertEqual(sum("original run timed out" in e for e in CB.timing_dependent_events(self.out)), 2)

    def test_the_summary_has_one_row_per_seed_and_binary(self):
        rows = CB.replay_set_aside(self.out)
        self.assertEqual([(r["seed"], r["binary"], r["functions"], r["vectors"], r["completed_vectors"],
                           r["functions_without_a_reproducible_vector"], r["budget"]) for r in rows],
                         [(20261119, "bin", 2, 2, 1, 1, "instructions")])
        text = CB.markdown({"verdict": "PASS", "reasons": [], "conditions": {}, "baselines": {"borer": "b", "ghidra": None},
                            "replay_set_aside": rows, "timing_dependent_by_design": [], "timing_dependent_events": []})
        self.assertIn("## Native replay: original runs set aside", text)
        self.assertIn("Set aside in this run: 2 input(s) of 2 function(s); budget: instructions", text)
        self.assertIn("| 20261119 | bin | 2 | 2 | 1 | 1 | time_limit 1, arguments 1 | 12.5 |", text)
        self.assertIn("0x30 input 4: arguments: call 0 to 0xbd9e4, argument 1", text)


if __name__ == "__main__":
    unittest.main()

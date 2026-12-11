"""Tests of Borer's side of the competitor-output cache (python3 -m unittest test_borer_cache).

A fake Borer stands in for the binary: like the real one, its answers carry a counter of
the requests its session has seen (`# evidence: <n>-...`)."""
import atexit
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

import borer_cache
import competitor_cache as CC


class FakeBorer:
    started = 0

    def __init__(self, cfg, state, path, stderr_path=None):
        FakeBorer.started += 1
        self.seen = []
        self.mcp = types.SimpleNamespace(proc=types.SimpleNamespace(poll=lambda: None))

    def decompile(self, address):
        self.seen.append(address)
        return [f"void f_{address}(void) {{", "}", f"# evidence: {len(self.seen)}-abc"]

    def call(self, tool, _timeout=None, **arguments):
        self.seen.append(tool)
        return f"{tool} {sorted(arguments.items())} # evidence: {len(self.seen)}"

    def functions(self):
        self.seen.append("functions")
        return [{"address": "0x10", "name": "main"}], "# header"

    def close(self):
        return {"closed": True}


INDEX_RUNS = []


def fake_borer_cli(cfg, env, *args, timeout=None):
    """`borer index` leaves cache/borer/index/<hash>.pcidx in the state, like the real one."""
    INDEX_RUNS.append(args)
    if args and args[0] == "index":
        d = Path(env["XDG_CACHE_HOME"]) / "borer" / "index"
        d.mkdir(parents=True, exist_ok=True)
        (d / "abc.pcidx").write_bytes(b"idx")
    return {"exit_code": 0, "timed_out": False, "stdout": f"cli {' '.join(map(str, args))}", "stderr": ""}


class Cfg:
    def __init__(self, root):
        self.borer = str(root / "borer")
        Path(self.borer).write_bytes(b"\x7fELF fake borer")
        self.out = root / "out"
        self.out.mkdir()
        self.cpu = "3"
        self.call_timeout_s = 120.0
        self.sweep_budget_s = 900.0
        self.sweep_cpus = "3"

    def borer_env(self, cache_dir):
        return {"XDG_CACHE_HOME": str(Path(cache_dir) / "cache"), "HOME": str(Path(cache_dir) / "home")}


class CachedBorerTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        self.cfg = Cfg(root)
        self.input = root / "input.bin"
        self.input.write_bytes(b"MZ input")
        self.env = dict(os.environ)
        os.environ.update(COMPETITOR_CACHE=str(root / "cache"), COMPETITOR_CACHE_MODE="reuse", BENCH_FAST="1")
        self.tools = sys.modules.get("tools")
        sys.modules["tools"] = types.SimpleNamespace(Borer=FakeBorer, BORER_ALL=1000000, borer_cli=fake_borer_cli)
        FakeBorer.started = 0
        INDEX_RUNS.clear()
        self.reset()

    def reset(self):
        for cache in borer_cache._CACHES.values():
            atexit.unregister(cache.write_proof)
        borer_cache._CACHES.clear()
        borer_cache._IDENTITY.clear()
        borer_cache._INPUTS.clear()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env)
        if self.tools is not None:
            sys.modules["tools"] = self.tools
        else:
            sys.modules.pop("tools", None)
        self.reset()
        self.dir.cleanup()

    def session(self, addresses):
        b = borer_cache.borer(self.cfg, "m4_quality", Path(self.dir.name) / "state", self.input)
        return [b.decompile(a) for a in addresses], b

    def test_records_once_then_reuses_without_starting_borer(self):
        first, _ = self.session(["0x10", "0x20"])
        self.assertEqual(FakeBorer.started, 1)
        self.assertEqual(first[1][-1], "# evidence: 2-abc")
        self.reset()
        again, b = self.session(["0x10", "0x20"])
        self.assertEqual(again, first)
        self.assertEqual(FakeBorer.started, 1, "every answer came from the cache: no Borer process")
        self.assertEqual(b.close(), {"server": "not started: every answer came from the cache"})
        events = [e["event"] for e in borer_cache.cache_for(self.cfg, "m4_quality").events]
        self.assertEqual(events, ["reused", "reused"])

    def test_a_refusal_mid_session_replays_the_earlier_requests_first(self):
        self.session(["0x10", "0x20"])
        self.reset()
        texts, b = self.session(["0x10", "0x20", "0x30"])
        self.assertEqual(FakeBorer.started, 2)
        # The new server was given 0x10 and 0x20 before 0x30, so 0x30 is its third request.
        self.assertEqual(b._real.seen, ["0x10", "0x20", "0x30"])
        self.assertEqual(texts[2][-1], "# evidence: 3-abc")
        refused = [e for e in borer_cache.cache_for(self.cfg, "m4_quality").events if e["event"] == "refused"]
        self.assertEqual([e["item"] for e in refused], ["0x30"])
        self.assertIn("not cached", refused[0]["refusal"]["reason"])

    def test_another_position_in_the_session_is_another_key(self):
        self.session(["0x10", "0x20"])
        self.reset()
        self.session(["0x20"])  # 0x20 first: Borer would print another evidence counter
        refused = [e for e in borer_cache.cache_for(self.cfg, "m4_quality").events if e["event"] == "refused"][0]
        names = {m["component"] for m in refused["refusal"]["mismatches"]}
        self.assertIn("settings.session.position", names)
        self.assertIn("settings.session.earlier_requests_sha256", names)

    def test_a_changed_borer_binary_is_refused_and_named(self):
        self.session(["0x10"])
        self.reset()
        Path(self.cfg.borer).write_bytes(b"\x7fELF another borer build")
        self.session(["0x10"])
        refused = [e for e in borer_cache.cache_for(self.cfg, "m4_quality").events if e["event"] == "refused"][0]
        self.assertEqual([m["component"] for m in refused["refusal"]["mismatches"]], ["tool.binary_sha256"])
        self.assertEqual(FakeBorer.started, 2)

    def test_require_mode_raises_instead_of_running_borer(self):
        os.environ["COMPETITOR_CACHE_MODE"] = "require"
        with self.assertRaises(CC.CacheRefusal):
            self.session(["0x10"])
        self.assertEqual(FakeBorer.started, 0)

    def test_timed_steps_of_the_full_gate_always_run_borer(self):
        os.environ.pop("BENCH_FAST")
        self.assertEqual(borer_cache.mode_for("m6_agent")[1], "record")
        self.assertEqual(borer_cache.mode_for("m1_sweep")[1], "record")
        self.assertEqual(borer_cache.mode_for("m4_quality")[1], "reuse")
        os.environ["BENCH_FAST"] = "1"
        self.assertEqual(borer_cache.mode_for("m6_agent")[1], "reuse")
        os.environ.pop("COMPETITOR_CACHE")
        self.assertEqual(borer_cache.mode_for("m4_quality")[1], "off")

    def test_a_timed_step_records_after_the_timed_calls(self):
        os.environ.pop("BENCH_FAST")
        b = borer_cache.borer(self.cfg, "m6_agent", Path(self.dir.name) / "state", self.input)
        first = [b.call("functions", filter="main"), b.call("functions", filter="main")]
        cache = borer_cache.cache_for(self.cfg, "m6_agent")
        self.assertEqual(cache.mode, "record")
        self.assertEqual(cache.events, [], "nothing is keyed or written inside the timed calls")
        cache.write_proof(self.cfg.out / "proof.json")
        self.assertEqual([e["event"] for e in cache.events], ["stored", "stored"])
        self.reset()
        os.environ["BENCH_FAST"] = "1"
        b = borer_cache.borer(self.cfg, "m6_agent", Path(self.dir.name) / "state", self.input)
        again = [b.call("functions", filter="main"), b.call("functions", filter="main")]
        self.assertEqual(again, first)
        self.assertEqual(FakeBorer.started, 1)

    def test_a_server_for_a_refused_request_meets_an_indexed_state(self):
        # The fast gate takes metric 1's index from the cache, so the state is empty: the
        # index is built before Borer answers a request keyed as "indexed".
        state = Path(self.dir.name) / "state"
        b = borer_cache.borer(self.cfg, "m4_quality", state, self.input)
        b.decompile("0x10")
        self.assertEqual(INDEX_RUNS, [("index", str(self.input))])
        self.assertTrue(borer_cache.has_index(state))
        stored = [e for e in borer_cache.cache_for(self.cfg, "m4_quality").events if e["event"] == "stored"][0]
        self.assertIn("borer index ran", stored["provenance"]["state"])
        # An indexed state (the full gate's, after metric 1) is not indexed again.
        self.reset()
        b = borer_cache.borer(self.cfg, "m4_quality", state, self.input)
        b.decompile("0x20")
        self.assertEqual(len(INDEX_RUNS), 1)

    def test_indexed_cli_answers_build_the_index_first(self):
        state = Path(self.dir.name) / "cli-state"
        run = borer_cache.cli(self.cfg, "m6_agent", self.cfg.borer_env(state), "xrefs", str(self.input), "0x10",
                              state=borer_cache.STATE_INDEXED)
        self.assertEqual(run["stdout"], f"cli xrefs {self.input} 0x10")
        self.assertEqual(INDEX_RUNS[0], ("index", str(self.input)))
        fresh = Path(self.dir.name) / "fresh-state"
        borer_cache.cli(self.cfg, "m6_agent", self.cfg.borer_env(fresh), "xrefs", str(self.input), "0x10",
                        state=borer_cache.STATE_FRESH)
        self.assertFalse(borer_cache.has_index(fresh), "a fresh state is left empty")

    def test_a_server_started_late_is_given_requests_answered_from_the_cache(self):
        self.session(["0x10", "0x20", "0x30"])
        # Drop the stored 0x20, so the next session misses it, then hits 0x30 from the
        # cache, then misses 0x40: the server must have seen 0x30 before answering 0x40.
        cache_dir = Path(os.environ["COMPETITOR_CACHE"])
        import gzip
        import json
        for path in (cache_dir / "objects").rglob("*.json.gz"):
            if json.loads(gzip.decompress(path.read_bytes()))["components"]["item"] == "0x20":
                path.unlink()
        self.reset()
        texts, b = self.session(["0x10", "0x20", "0x30", "0x40"])
        self.assertEqual(b._real.seen, ["0x10", "0x20", "0x30", "0x40"])
        self.assertEqual(texts[3][-1], "# evidence: 4-abc")
        events = [(e["item"], e["event"]) for e in borer_cache.cache_for(self.cfg, "m4_quality").events]
        self.assertIn(("0x30", "reused"), events)

    def test_a_changed_call_timeout_is_refused(self):
        self.session(["0x10"])
        self.reset()
        self.cfg.call_timeout_s = 5.0
        self.session(["0x10"])
        refused = [e for e in borer_cache.cache_for(self.cfg, "m4_quality").events if e["event"] == "refused"][0]
        names = {m["component"] for m in refused["refusal"]["mismatches"]}
        self.assertIn("settings.request_timeout_s", names)

    def test_seed_without_a_borer_binary_refuses_clearly(self):
        args = types.SimpleNamespace(baseline=str(Path(self.dir.name)), borer=None)
        (Path(self.dir.name) / "manifest.json").write_text('{"tools": {"borer": {"sha256": "x"}}, "corpus": []}')
        (Path(self.dir.name) / "targets.json").write_text("{}")
        with self.assertRaises(SystemExit) as ctx:
            borer_cache.seed(args)
        self.assertIn("no Borer binary", str(ctx.exception))

    def test_seed_refuses_a_harness_tree_it_cannot_check(self):
        args = types.SimpleNamespace(harness_src=self.dir.name, git_dir=None, unverified_harness=False)
        with self.assertRaises(SystemExit) as ctx:
            borer_cache.harness_reader(args, "bbf46c8", [], {})
        self.assertIn("--git-dir", str(ctx.exception))

    def test_off_without_a_cache_is_the_plain_adapter(self):
        os.environ.pop("COMPETITOR_CACHE")
        b = borer_cache.borer(self.cfg, "m4_quality", Path(self.dir.name) / "state", self.input)
        self.assertIsInstance(b, FakeBorer)

    def test_fixture_argv_drops_pinning_and_interpreter(self):
        argv = ["taskset", "-c", "12", "/usr/bin/python3",
                "/root/cuts-bench/src-bbf46c8/benchmarks/replay/aarch64-whole/capture_competitor.py",
                "borer", "borer/trial-1"]
        self.assertEqual(borer_cache.fixture_argv(argv),
                         ["<replay>/aarch64-whole/capture_competitor.py", "borer", "borer/trial-1"])

    def test_producers_hash_the_unchanged_runner_code(self):
        # The wrappers live here; the functions that start Borer and read its answers are
        # the producers, so adding the cache did not change them.
        p = borer_cache.producer_for("decompile")
        self.assertIn("borer-compare/tools.py::py:Borer.decompile", p["parts"])
        self.assertIn("borer-compare/mcpclient.py", p["parts"])
        self.assertNotIn("borer-compare/borer_cache.py", p["parts"])
        # An output produced by a server the cache started (and brought to the session's
        # point) is stored under the producer that includes that code.
        q = borer_cache.producer_for("decompile+session")
        self.assertIn("borer-compare/borer_cache.py::py:CachedBorer.real", q["parts"])
        self.assertIn("borer-compare/borer_cache.py::py:ensure_index", q["parts"])


if __name__ == "__main__":
    unittest.main()

"""Tests of the replay-result key of the competitor-output cache (python3 -m unittest
test_replay_cache, from this directory): what the producer hashes, and that a text whose
run timed out is never stored."""
import atexit
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "borer-compare"))
sys.path.insert(0, str(HERE.parent / "competitor-cache"))

import borer_cache  # noqa: E402
import competitor_cache as CC  # noqa: E402
import replay  # noqa: E402


class ProducerTest(unittest.TestCase):
    def test_the_image_reader_is_part_of_the_producer(self):
        # Names and sanitize read the image's symbols, imports and thunks to map calls and
        # globals, so a change to image.py changes every competitor replay result.
        def read(rel, edit=False):
            text = (HERE.parent / rel).read_text(encoding="utf-8")
            if edit and rel == "native-replay/image.py":
                text = text.replace("def sanitize(", "def sanitize_(", 1) + "\n\ndef sanitize(n):\n    return 'X' + n\n"
            return text
        before = CC.producer(replay.REPLAY_PRODUCER, read=read)
        after = CC.producer(replay.REPLAY_PRODUCER, read=lambda rel: read(rel, True))
        self.assertIn("native-replay/image.py", before["parts"])
        self.assertNotEqual(before["sha256"], after["sha256"])
        self.assertEqual([p for p in before["parts"] if before["parts"][p] != after["parts"][p]],
                         ["native-replay/image.py"])


class Cfg:
    def __init__(self, root):
        self.borer = str(root / "borer")
        Path(self.borer).write_bytes(b"\x7fELF fake borer")
        self.out = root / "out"
        self.out.mkdir()
        self.cpu = "3"
        self.seed = 20261119


class CacheCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        self.cfg = Cfg(root)
        self.input = root / "input.bin"
        self.input.write_bytes(b"MZ")
        self.env = dict(os.environ)
        os.environ.update(COMPETITOR_CACHE=str(root / "cache"), COMPETITOR_CACHE_MODE="reuse", BENCH_FAST="1")
        self.runs = 0

    def tearDown(self):
        for cache in borer_cache._CACHES.values():
            atexit.unregister(cache.write_proof)
        borer_cache._CACHES.clear()
        borer_cache._INPUTS.clear()
        os.environ.clear()
        os.environ.update(self.env)
        self.dir.cleanup()


class TimeoutTest(CacheCase):
    def result(self, failure):
        run = {"native": [{"status": "ok"}], "defined": [0], "patches": [], "exits": [], "transparent": set()}

        def execute():
            self.runs += 1
            return {"compiled": True, "ran": True, "passed": failure is None, "failure": failure}
        context = {"image_sha256": "i", "names_sha256": "n", "abi": "sysv", "arch": "x86_64", "seed": 1,
                   "toolchain": {"clang": {"path": "/usr/bin/clang", "sha256": "c"}}}
        return replay.competitor_result(self.cfg, "borer", {"path": str(self.input)}, "0x10", ["int f(void) {}"],
                                        None, run, [[1, 2]], 16, context, execute)

    def test_a_timed_out_text_is_replayed_again(self):
        self.result("timeout")
        self.result("timeout")
        self.assertEqual(self.runs, 2, "a timeout is never stored")
        events = [e["event"] for e in borer_cache.cache_for(self.cfg, "m5_native").events]
        self.assertEqual(events, ["refused", "not_stored", "refused", "not_stored"])

    def test_a_real_result_is_stored_and_reused(self):
        self.result("mismatch")
        self.result("mismatch")
        self.assertEqual(self.runs, 1)

    def test_a_timeout_at_the_instruction_budget_is_a_result(self):
        # The budget ends a run at the same point on every host, so that outcome is stored;
        # a run that ended at the CPU-time or wall limit is not.
        self.assertTrue(replay.storable({"failure": "timeout", "detail": "timeout instructions 0x0"}))
        self.assertFalse(replay.storable({"failure": "timeout", "detail": "timeout cpu-time 0x0"}))
        self.assertFalse(replay.storable({"failure": "timeout", "detail": "timeout wall"}))
        self.assertFalse(replay.storable({"failure": "timeout"}))
        self.assertTrue(replay.storable({"failure": "mismatch_args", "detail": "call 0"}))
        self.assertTrue(replay.storable({"passed": True}))


class OriginalRunKeyTest(CacheCase):
    """A stored result is a comparison with one original run. Until batch 9 the key held
    only the statuses of the original run. These authored records share statuses
    and call sites but differ in an argument that affects the comparison."""

    def result_against(self, native, defined=(0,), set_aside=None):
        run = {"native": native, "defined": list(defined), "patches": [], "exits": [], "transparent": set(),
               "set_aside": set_aside or {}}

        def execute():
            self.runs += 1
            return {"compiled": True, "ran": True, "passed": False, "failure": "mismatch_args"}
        context = {"image_sha256": "i", "names_sha256": "n", "abi": "aapcs64", "arch": "aarch64", "seed": 1,
                   "toolchain": {"clang": {"path": "/usr/bin/clang", "sha256": "c"}}}
        return replay.competitor_result(self.cfg, "borer", {"path": str(self.input)}, "0x4800", ["int f(void) {}"],
                                        None, run, [[1, 2]], 16, context, execute)

    @staticmethod
    def native(arg):
        return [{"status": "ok", "events": [("0x4100", 8, [("0x2a", 42), (hex(arg), arg)])],
                 "ret": (0, 0), "diffs": [], "summary": (0, "0xcbf29ce484222325")}]

    def test_another_original_record_with_the_same_statuses_is_not_served(self):
        self.result_against(self.native(0x19000000005120))
        self.result_against(self.native(0x2D000000005120))
        self.assertEqual(self.runs, 2, "the stored result was compared with another original run")
        self.result_against(self.native(0x19000000005120))
        self.assertEqual(self.runs, 2, "the same original run is served from the cache")
        refused = [e for e in borer_cache.cache_for(self.cfg, "m5_native").events if e["event"] == "refused"]
        # The refusal names the component that differs: the original run's record.
        self.assertEqual(len(refused), 2)
        self.assertIn("settings.original_sha256", str(refused[1]["refusal"]["mismatches"]))

    def test_the_status_detail_and_the_instruction_count_are_not_in_the_key(self):
        # They are not compared (the fault line and the count are for the reader), so two
        # runs that differ only there are the same original run.
        first = self.native(1)
        second = [dict(first[0], detail="x", fault=("0x1", "0x2"), instructions=123456)]
        self.result_against(first)
        self.result_against(second)
        self.assertEqual(self.runs, 1)

    def test_an_input_set_aside_changes_the_key(self):
        native = self.native(1) + self.native(2)
        self.result_against(native, defined=(0, 1))
        self.result_against(native, defined=(0,), set_aside={1: {"reason": "arguments", "detail": "", "completed": True}})
        self.assertEqual(self.runs, 2)


if __name__ == "__main__":
    unittest.main()

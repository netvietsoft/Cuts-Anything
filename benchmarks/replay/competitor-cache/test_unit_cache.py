"""Tests for unit_cache.py (python3 -m unittest test_unit_cache)."""
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

import competitor_cache as CC
import unit_cache as UC

ADAPTER = '''VERSION = "1"
def helper():
    return 1
def analyse(b):
    return helper()
def warm_read(b, a):
    return 2
def decompile(b, a):
    return warm_read(b, a)
'''


class Spec:
    def __init__(self, root, adapter):
        self.root, self.adapter = Path(root), adapter

    def files(self, tool, binary, phase):
        return [f"raw/{binary}/{tool}.{phase}.json", f"raw/{binary}/texts/{tool}.{phase}.txt"]

    def identity(self, tool):
        return {"name": tool, "binary_sha256": "ab"}

    def input_sha256(self, binary):
        return "cd"

    def settings(self, tool, binary, phase, out=None):
        out = Path(out or self.root)
        s = {"phase": phase}
        if phase == "ask":
            s["analyse_record_sha256"] = UC.file_sha256(out / f"raw/{binary}/{tool}.analyse.json")
        return s

    def producer(self, tool, phase, read=None):
        text = read("a.py") if read else self.adapter
        specs = UC.module_parts("a.py", read=lambda rel: text,
                                unused=UC.ASK_ENTRY_POINTS if phase == "analyse" else ())
        return CC.producer(specs, read=lambda rel: text)


def write_unit(out, tool, binary, phase, record, text="t"):
    p = Path(out) / f"raw/{binary}/{tool}.{phase}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(record))
    t = Path(out) / f"raw/{binary}/texts/{tool}.{phase}.txt"
    t.parent.mkdir(parents=True, exist_ok=True)
    t.write_text(text)


class UnitCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "out"
        self.spec = Spec(self.out, ADAPTER)
        self.uc = UC.UnitCache("peer-compare", self.tmp / "cache", "record", self.spec)

    def test_storable(self):
        self.assertTrue(UC.storable({"unit_seconds": 1, "steps": {"a": {"status": "done"}}}))
        self.assertFalse(UC.storable({"unit_seconds": 1, "timed_out": True, "steps": {}}))
        self.assertFalse(UC.storable({"unit_seconds": 1, "steps": {"a": {"status": "timeout"}}}))
        self.assertFalse(UC.storable({"steps": {}}))  # the child never finished
        self.assertTrue(UC.storable({"unsupported": True, "steps": {}}))

    def test_analyse_producer_ignores_ask_entry_points_only(self):
        a = self.spec.producer("t", "analyse")
        changed = Spec(self.out, ADAPTER.replace("return 2", "return 3"))
        self.assertEqual(a, changed.producer("t", "analyse"))  # warm_read is not an analyse part
        self.assertNotEqual(self.spec.producer("t", "ask"), changed.producer("t", "ask"))
        helper = Spec(self.out, ADAPTER.replace("return 1", "return 4"))
        self.assertNotEqual(a, helper.producer("t", "analyse"))  # a helper analyse uses is

    def test_entry_point_named_by_another_part_is_kept(self):
        parts = UC.module_parts("a.py", read=lambda rel: "def warm_read():\n    pass\ndef analyse():\n    warm_read()\n",
                                unused=("warm_read",))
        self.assertIn("py:warm_read", parts[0][1])

    def test_round_trip_and_cuts_only_refusal(self):
        write_unit(self.out, "peer", "bin", "analyse", {"unit_seconds": 1, "steps": {}}, "A")
        write_unit(self.out, "peer", "bin", "ask", {"unit_seconds": 1, "steps": {}}, "B")
        self.assertIsNotNone(self.uc.store(self.out, "peer", "bin", "analyse"))
        self.assertIsNotNone(self.uc.store(self.out, "peer", "bin", "ask"))
        fresh = self.tmp / "fresh"
        req = UC.UnitCache("peer-compare", self.tmp / "cache", "require", Spec(fresh, ADAPTER))
        units = [("peer", "bin", "analyse"), ("peer", "bin", "ask")]
        self.assertEqual(req.require_all(fresh, units), [])
        self.assertEqual((fresh / "raw/bin/texts/peer.ask.txt").read_text(), "B")
        # The adapter's warm_read changed: the ask unit is refused, the analyse unit is not,
        # and nothing is restored into a new directory.
        other = self.tmp / "other"
        req2 = UC.UnitCache("peer-compare", self.tmp / "cache", "require",
                            Spec(other, ADAPTER.replace("return 2", "return 3")))
        missing = req2.require_all(other, units)
        self.assertEqual([(m["phase"]) for m in missing], ["ask"])
        self.assertTrue(any("warm_read" in mm["component"] for mm in missing[0]["mismatches"]))
        self.assertFalse((other / "raw").exists())
        self.assertIn("--cuts-only refused", UC.refusal_text(missing))

    def test_timed_out_unit_is_not_stored(self):
        write_unit(self.out, "peer", "bin", "analyse", {"unit_seconds": 5, "timed_out": True, "steps": {}})
        self.assertIsNone(self.uc.store(self.out, "peer", "bin", "analyse"))

    def test_archive_reader_checks_commit(self):
        tar_path = self.tmp / "h.tar"
        with tarfile.open(tar_path, "w", format=tarfile.PAX_FORMAT, pax_headers={"comment": "0e09d2a" + "0" * 33}) as tf:
            data = b"x = 1\n"
            info = tarfile.TarInfo("benchmarks/replay/peer-compare/a.py")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        read = UC.archive_reader(tar_path, "0e09d2a")
        self.assertEqual(read("peer-compare/a.py"), "x = 1\n")
        with self.assertRaises(SystemExit):
            UC.archive_reader(tar_path, "e34d85c")

    def test_seed_marks_units_before_the_checked_tree_unverified(self):
        src = self.tmp / "published"
        write_unit(src, "peer", "bin", "analyse", {"unit_seconds": 1, "started": 100, "steps": {}})
        write_unit(src, "peer", "bin", "ask", {"unit_seconds": 1, "started": 300, "steps": {"x": {"status": "timeout"}}})
        read = lambda rel: ADAPTER  # noqa: E731
        report = UC.new_report()
        UC.seed_units(self.uc, src, [("peer", "bin", "analyse"), ("peer", "bin", "ask")], read, read, 200, False,
                      "c0ffee", "test", report)
        self.assertEqual([s[2] for s in report["stored"]], ["ask"])  # analyse ran before the tree: refused
        self.assertEqual(len(report["not_storable"]), 1)  # the ask unit has a timeout: timing-dependent
        report = UC.new_report()
        UC.seed_units(self.uc, src, [("peer", "bin", "analyse")], read, read, 200, True, "c0ffee", "test", report)
        self.assertEqual(report["stored"], [["peer", "bin", "analyse", False]])


if __name__ == "__main__":
    unittest.main()

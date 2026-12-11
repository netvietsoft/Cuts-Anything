"""Tests of Ghidra's side of the competitor-output cache (python3 -m unittest test_ghidra_cache,
from this directory): the list context of a text's key, the refusal of a seed whose texts
the context rule does not describe, timing-dependent records, materialize's cache-only
reads, and the producer parts of ZwBench.java. No Ghidra install is needed."""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "competitor-cache"))
import competitor_cache as CC  # noqa: E402
import ghidra_cache as GC  # noqa: E402

NAME = "elf-x64-tar"
TOOL = {"name": "ghidra", "zip_sha256": "2c2c" + "0" * 60, "tree_sha256": "6fe0" + "0" * 60}
INPUT = "ab" * 32
INVENTORY = {"functions": [{"address": "0x1000"}, {"address": "0x3000"}]}


def fake_compare():
    """Only what settings_text reads: the m1 settings and the delta are memoized here."""
    GC._MEMO[("m1", NAME)] = {"argv": ["analyzeHeadless", "..."], "heap": "4g", "jvm": [], "config": "default analysis"}
    GC._MEMO[("delta", NAME)] = 0x100000
    return types.SimpleNamespace(bo=lambda *a: ["borer", *a], BORER_ENV={"BORER_NO_UPDATE_CHECK": "1"})


class ListContextTest(unittest.TestCase):
    def test_only_earlier_entries_without_a_function_count(self):
        ctx = GC.list_contexts(["0x1000", "0x2000", "0x3000", "0x4000"], INVENTORY)
        self.assertEqual([ctx[a]["earlier_created"] for a in ("0x1000", "0x2000", "0x3000", "0x4000")], [0, 0, 1, 1])
        self.assertEqual(ctx["0x3000"]["earlier_created_sha256"], CC.digest(["0x2000"]))
        # 0x4000 itself lacks a function, but only earlier entries shape its text.
        self.assertEqual(ctx["0x4000"]["earlier_created_sha256"], CC.digest(["0x2000"]))

    def test_a_new_sample_entry_before_an_address_changes_its_key(self):
        C = fake_compare()
        old = GC.list_contexts(["0x1000", "0x3000"], INVENTORY)
        new = GC.list_contexts(["0x1000", "0x2000", "0x3000"], INVENTORY)  # 0x2000 is created before 0x3000
        k_old = GC.text_key(C, TOOL, NAME, INPUT, "0x3000", old["0x3000"], {"ghidra_texts": {"sha256": "p", "parts": {}}})
        k_new = GC.text_key(C, TOOL, NAME, INPUT, "0x3000", new["0x3000"], {"ghidra_texts": {"sha256": "p", "parts": {}}})
        self.assertNotEqual(k_old["key"], k_new["key"])
        with tempfile.TemporaryDirectory() as d:
            cache = CC.Cache(d, mode="require")
            CC.Cache(d, mode="record").store(k_old, {"status": "ok", "c": "int f(void) { return func_0x2000(); }"})
            with self.assertRaises(CC.CacheRefusal) as ctx:
                cache.lookup(k_new)
            names = {m["component"] for m in ctx.exception.mismatches}
            self.assertIn("settings.list_context.earlier_created", names)
            self.assertIn("settings.list_context.earlier_created_sha256", names)
        # An entry before it that Ghidra already has a function at changes nothing.
        same = GC.list_contexts(["0x1000", "0x1800", "0x3000"], {"functions": INVENTORY["functions"] +
                                                                   [{"address": "0x1800"}]})
        self.assertEqual(same["0x3000"], old["0x3000"])


class SeedTest(unittest.TestCase):
    def test_texts_out_of_list_order_are_refused(self):
        data = {"0x3000": {"status": "ok"}, "0x1000": {"status": "ok"}}
        self.assertIn("order", GC.seed_texts_refusal(data, INVENTORY)["why"])

    def test_a_created_function_at_an_inventory_entry_is_refused(self):
        data = {"0x1000": {"status": "ok", "created": True}, "0x2000": {"status": "ok", "created": True}}
        refusal = GC.seed_texts_refusal(data, INVENTORY)
        self.assertEqual(refusal["examples"], ["0x1000"])

    def test_consistent_texts_are_accepted(self):
        data = {"0x1000": {"status": "ok", "created": False}, "0x2000": {"status": "ok", "created": True}}
        self.assertIsNone(GC.seed_texts_refusal(data, INVENTORY))

    def test_a_decompile_timeout_is_timing_dependent(self):
        self.assertTrue(GC.timing_dependent({"status": "timeout", "decompile_ms": 31517.9}))
        self.assertFalse(GC.timing_dependent({"status": "ok"}))
        self.assertFalse(GC.timing_dependent(None))


class ProducerTest(unittest.TestCase):
    def test_the_counts_producer_hashes_the_helpers_that_format_the_counts(self):
        parts = CC.producer(GC.PRODUCERS["ghidra_m1.counts"], root=HERE.parent)["parts"]
        for method in ("decompileAll", "mapJson", "q", "hex", "trim", "count"):
            self.assertIn(f"{GC.GH}::java:{method}", parts)
        self.assertIn(f"{GC.GH}::java-field:options", parts)

    def test_an_edit_to_mapjson_changes_the_counts_producer(self):
        text = (HERE / "ghidra_scripts" / "ZwBench.java").read_text(encoding="utf-8")
        files = {GC.GH: text}

        def read(rel):
            return files[rel] if rel in files else (HERE.parent / rel).read_text(encoding="utf-8")
        before = CC.producer(GC.PRODUCERS["ghidra_m1.counts"], read=read)
        i = text.index("private static String mapJson(")
        files[GC.GH] = text[:i] + text[i:].replace("{", "{ /* changed */ int unused = 0;", 1)
        after = CC.producer(GC.PRODUCERS["ghidra_m1.counts"], read=read)
        changed = [p for p in before["parts"] if before["parts"][p] != after["parts"][p]]
        self.assertEqual(changed, [f"{GC.GH}::java:mapJson"])


class MaterializeTest(unittest.TestCase):
    """materialize reads only the cache: a text whose list context differs is not served."""

    def test_materialize_reports_uncached_texts_and_timing_dependent_ones(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            C = fake_compare()
            corpus = d / "corpus"
            corpus.mkdir()
            (corpus / NAME).write_bytes(b"\x7fELF tar")
            sha = CC.sha256_file(corpus / NAME)
            C.CORPUS = corpus
            C.sample_addresses = lambda name: ["0x1000", "0x2000", "0x3000"]
            C.task_argument = lambda name, task: None
            C.read_json = lambda p: json.loads(Path(p).read_text()) if Path(p).exists() else {}

            def write_json(p, data):
                Path(p).parent.mkdir(parents=True, exist_ok=True)
                Path(p).write_text(json.dumps(data))
            C.write_json = write_json
            borer = d / "borer"
            borer.write_bytes(b"borer")
            prods = {k: {"sha256": k, "parts": {}} for k in GC.PRODUCERS}
            GC._PRODUCED.update(prods)
            store = CC.Cache(d / "cache", mode="record", label="test-seed")
            ks = GC.keys(C, TOOL, GC.borer_identity(borer), NAME, sha, prods)
            store.store(ks[("ghidra_texts", "inventory")], INVENTORY)
            # Seeded under a list without 0x2000: 0x1000 keeps its context, 0x3000 does not.
            old = GC.list_contexts(["0x1000", "0x3000"], INVENTORY)
            store.store(GC.text_key(C, TOOL, NAME, sha, "0x1000", old["0x1000"], prods),
                        {"status": "timeout", "decompile_ms": 31517.9})
            store.store(GC.text_key(C, TOOL, NAME, sha, "0x3000", old["0x3000"], prods), {"status": "ok", "c": "x"})
            saved = (GC.compare_module, GC.identity)
            GC.compare_module = lambda: C
            GC.identity = lambda memo: TOOL
            try:
                GC.materialize(types.SimpleNamespace(out=str(d / "out"), gate=str(d), scratch=str(d / "s"),
                                                     binary=NAME, cache=str(d / "cache"), borer=str(borer)))
            finally:
                GC.compare_module, GC.identity = saved
                for k in prods:
                    GC._PRODUCED.pop(k, None)
            report = json.loads((d / "out" / "raw" / "ghidra-cache" / f"{NAME}.json").read_text())
            missing = {(m["step"], m["item"]) for m in report["missing"]}
            self.assertIn(("ghidra_texts", "0x2000"), missing)  # never listed
            self.assertIn(("ghidra_texts", "0x3000"), missing)  # listed after another context
            self.assertNotIn(("ghidra_texts", "0x1000"), missing)
            self.assertFalse(report["complete"])
            self.assertEqual(len(report["timing_dependent"]), 1)
            self.assertIn("0x1000", report["timing_dependent"][0])
            texts = json.loads((d / "out" / "raw" / "ghidra-texts" / f"{NAME}.json.gz").read_text())
            self.assertEqual(list(texts), ["0x1000"])


if __name__ == "__main__":
    unittest.main()

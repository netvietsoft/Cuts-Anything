"""Tests of the competitor-output cache: the key, an explicit refusal for each kind of
mismatch, the modes, producer hashing and the proof record.
Run: python3 -m unittest test_competitor_cache (from this directory)."""
import json
import os
import tempfile
import unittest
from pathlib import Path

import competitor_cache as CC

TOOL = {"name": "borer", "binary_sha256": "7c16" + "0" * 60}
INPUT = "468f" + "1" * 60
PRODUCER = {"sha256": "p" * 64, "parts": {"borer-compare/tools.py::py:Borer.decompile": "a" * 64}}
SETTINGS = {"route": "mcp", "tool": "decompile", "arguments": {"address": "0x1400011bc", "limit": 1000000}}


def key(tool=TOOL, input_sha=INPUT, step="m4_quality.decompile", settings=SETTINGS, producer=PRODUCER,
        item="0x1400011bc"):
    return CC.make_key(tool, input_sha, step, item, settings, producer)


class KeyTest(unittest.TestCase):
    def test_key_is_sha256_of_canonical_components(self):
        k = key()
        self.assertEqual(k["key"], CC.digest(k["components"]))
        self.assertEqual(len(k["key"]), 64)
        self.assertEqual(set(k["components"]), {"schema", "tool", "input_sha256", "step", "item", "settings", "producer"})

    def test_key_ignores_dict_order(self):
        a = key(settings={"x": 1, "y": [1, 2]})
        b = key(settings={"y": [1, 2], "x": 1})
        self.assertEqual(a["key"], b["key"])

    def test_every_component_changes_the_key(self):
        base = key()["key"]
        variants = [key(tool=dict(TOOL, binary_sha256="f" * 64)), key(tool=dict(TOOL, tree_sha256="e" * 64)),
                    key(input_sha="2" * 64), key(step="m5_native.decompile"),
                    key(settings=dict(SETTINGS, arguments={"address": "0x1400011bd", "limit": 1000000})),
                    key(producer={"sha256": "q" * 64, "parts": {}})]
        keys = {v["key"] for v in variants}
        self.assertNotIn(base, keys)
        self.assertEqual(len(keys), len(variants))

    def test_sets_are_canonical(self):
        self.assertEqual(key(settings={"s": {3, 1, 2}})["key"], key(settings={"s": {2, 3, 1}})["key"])

    def test_unserializable_setting_is_an_error(self):
        with self.assertRaises(TypeError):
            key(settings={"f": object()})


class RefusalTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cache = CC.Cache(self.dir.name, mode="reuse")
        self.cache.store(key(), ["int f(void) {", "}"], {"source": "test"})

    def tearDown(self):
        self.dir.cleanup()

    def refusal(self, k):
        with self.assertRaises(CC.CacheRefusal) as ctx:
            self.cache.lookup(k)
        return ctx.exception

    def test_hit(self):
        payload, prov = self.cache.lookup(key())
        self.assertEqual(payload, ["int f(void) {", "}"])
        self.assertEqual(prov["source"], "test")
        self.assertIsInstance(prov["stored_unix"], float)  # when it was stored, for the proof record

    def test_empty_slot(self):
        r = self.refusal(key(item="0x140009999"))
        self.assertIn("not cached", r.reason)
        self.assertEqual(r.mismatches, [])

    def test_changed_tool_binary(self):
        r = self.refusal(key(tool=dict(TOOL, binary_sha256="f" * 64)))
        self.assertIn("key mismatch", r.reason)
        self.assertEqual([m["component"] for m in r.mismatches], ["tool.binary_sha256"])
        self.assertEqual(r.mismatches[0]["cached"], TOOL["binary_sha256"])
        self.assertEqual(r.mismatches[0]["now"], "f" * 64)

    def test_changed_tool_tree(self):
        r = self.refusal(key(tool=dict(TOOL, tree_sha256="e" * 64)))
        self.assertEqual([m["component"] for m in r.mismatches], ["tool.tree_sha256"])
        self.assertEqual(r.mismatches[0]["cached"], "<absent>")

    def test_changed_input_is_another_slot(self):
        # The input hash is part of the slot: a changed corpus file has nothing stored.
        r = self.refusal(key(input_sha="2" * 64))
        self.assertIn("not cached", r.reason)

    def test_changed_argv(self):
        r = self.refusal(key(settings=dict(SETTINGS, arguments={"address": "0x1400011bc", "limit": 128})))
        self.assertEqual([m["component"] for m in r.mismatches], ["settings.arguments.limit"])
        self.assertEqual((r.mismatches[0]["cached"], r.mismatches[0]["now"]), ("1000000", "128"))

    def test_changed_producer_names_the_part(self):
        changed = {"sha256": "q" * 64, "parts": {"borer-compare/tools.py::py:Borer.decompile": "b" * 64}}
        r = self.refusal(key(producer=changed))
        names = [m["component"] for m in r.mismatches]
        self.assertIn("producer.parts.borer-compare/tools.py::py:Borer.decompile", names)
        self.assertIn("producer.sha256", names)

    def test_changed_step_is_another_slot(self):
        self.assertIn("not cached", self.refusal(key(step="m5_native.decompile")).reason)

    def test_corrupt_object_is_refused(self):
        k = key()
        path = self.cache._object_path(k["key"])
        import gzip
        obj = json.loads(gzip.decompress(path.read_bytes()))
        obj["components"]["settings"] = {"tampered": True}
        path.write_bytes(gzip.compress(json.dumps(obj).encode()))
        r = self.refusal(k)
        self.assertIn("does not hold the components", r.reason)


class ModeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.runs = 0

    def tearDown(self):
        self.dir.cleanup()

    def produce(self):
        self.runs += 1
        return {"run": self.runs}

    def test_reuse_runs_once_then_reuses(self):
        cache = CC.Cache(self.dir.name, mode="reuse", label="t")
        self.assertEqual(cache.fetch(key(), self.produce), {"run": 1})
        self.assertEqual(cache.fetch(key(), self.produce), {"run": 1})
        self.assertEqual(self.runs, 1)
        events = [e["event"] for e in cache.events]
        self.assertEqual(events, ["refused", "stored", "reused"])
        proof = cache.proof()
        self.assertEqual(proof["counts"]["m4_quality.decompile"], {"refused": 1, "stored": 1, "reused": 1})
        # Every component is in the proof: the tool and producer in full, by reference.
        e = proof["events"][2]
        self.assertEqual(proof["tools"][e["tool"]], TOOL)
        self.assertEqual(proof["producers"][e["producer"]], PRODUCER)
        self.assertEqual(e["settings"], SETTINGS)
        self.assertEqual(e["input_sha256"], INPUT)

    def test_refusal_on_mismatch_runs_the_tool(self):
        cache = CC.Cache(self.dir.name, mode="reuse")
        cache.fetch(key(), self.produce)
        other = key(tool=dict(TOOL, binary_sha256="f" * 64))
        self.assertEqual(cache.fetch(other, self.produce), {"run": 2})
        refused = [e for e in cache.events if e["event"] == "refused"][-1]
        self.assertEqual(refused["refusal"]["mismatches"][0]["component"], "tool.binary_sha256")

    def test_require_raises(self):
        cache = CC.Cache(self.dir.name, mode="require")
        with self.assertRaises(CC.CacheRefusal):
            cache.fetch(key(), self.produce)
        self.assertEqual(self.runs, 0)

    def test_record_always_runs(self):
        cache = CC.Cache(self.dir.name, mode="record")
        cache.fetch(key(), self.produce)
        cache.fetch(key(), self.produce)
        self.assertEqual(self.runs, 2)

    def test_off_and_no_root(self):
        cache = CC.Cache(None, mode="reuse")
        self.assertEqual(cache.mode, "off")
        cache.fetch(key(), self.produce)
        self.assertEqual(cache.events, [])
        self.assertIsNone(cache.write_proof(Path(self.dir.name) / "p.json"))

    def test_bad_mode(self):
        with self.assertRaises(ValueError):
            CC.Cache(self.dir.name, mode="sometimes")

    def test_keep_rejects_a_timed_out_run(self):
        cache = CC.Cache(self.dir.name, mode="reuse")
        timed_out = lambda: {"failure": "timeout"}  # noqa: E731
        keep = lambda r: r.get("failure") != "timeout"  # noqa: E731
        self.assertEqual(cache.fetch(key(), timed_out, keep=keep), {"failure": "timeout"})
        self.assertEqual([e["event"] for e in cache.events], ["refused", "not_stored"])
        with self.assertRaises(CC.CacheRefusal):
            cache.lookup(key())  # never stored: the next run produces it again
        self.assertEqual(cache.fetch(key(), self.produce, keep=keep), {"run": 1})
        self.assertEqual(cache.fetch(key(), self.produce, keep=keep), {"run": 1})

    def test_record_deferred_without_defer_stores_at_once(self):
        cache = CC.Cache(self.dir.name, mode="record", label="t")
        cache.record_deferred(lambda: key(), {"x": 1})
        self.assertEqual(cache.lookup(key())[0], {"x": 1})
        cache.defer()
        cache.record_deferred(lambda: key(item="other"), {"x": 2})
        with self.assertRaises(CC.CacheRefusal):
            cache.lookup(key(item="other"))
        cache.flush()
        self.assertEqual(cache.lookup(key(item="other"))[0], {"x": 2})

    def test_reuse_names_where_the_output_came_from(self):
        seed = CC.Cache(self.dir.name, mode="record", label="seed")
        seed.store(key(), ["x"], {"source": "seeded from a finished gate run", "baseline": "results/batch6"})
        run = CC.Cache(self.dir.name, mode="record", label="m4_quality.1", run="fast gate X")
        run.store(key(item="b"), ["y"])
        cache = CC.Cache(self.dir.name, mode="reuse", label="m4")
        cache.fetch(key(), self.produce)
        cache.fetch(key(item="b"), self.produce)
        provs = [e["provenance"] for e in cache.events]
        self.assertTrue(all(p.get("stored_unix") for p in provs))
        sources = CC.reuse_sources(cache.events)["m4_quality.decompile"]
        self.assertEqual(set(sources), {"seeded from a finished gate run: results/batch6", "stored by run fast gate X"})
        self.assertTrue(all(s["first_stored"] for s in sources.values()))

    def test_merge_proofs(self):
        a, b = CC.Cache(self.dir.name, label="a"), CC.Cache(self.dir.name, label="b")
        a.fetch(key(), self.produce)
        b.fetch(key(), self.produce)
        merged = CC.merge_proofs([a.proof(), b.proof()])
        self.assertEqual(merged["counts"]["m4_quality.decompile"], {"refused": 1, "stored": 1, "reused": 1})
        self.assertEqual({e["process"] for e in merged["events"]}, {"a", "b"})


class ProducerTest(unittest.TestCase):
    PY = ("import os\nROW = 1\n\nclass Borer:\n    def call(self):\n        return 1\n\n"
          "    def decompile(self, a):\n        return self.call()\n\n\ndef helper():\n    return 2\n")
    JAVA = ('class Z {\n\tprivate void list(String a) throws Exception {\n\t\tString s = "}{";\n'
            '\t\tif (a != null) { x(); } // }\n\t}\n\tprivate String one(String t) {\n\t\treturn t;\n\t}\n}\n')

    def test_python_parts(self):
        self.assertEqual(CC.python_source(self.PY, "Borer.call"), "def call(self):\n        return 1")
        self.assertEqual(CC.python_source(self.PY, "helper"), "def helper():\n    return 2")
        self.assertEqual(CC.python_source(self.PY, "ROW"), "ROW = 1")
        with self.assertRaises(KeyError):
            CC.python_source(self.PY, "Borer.missing")

    def test_java_method(self):
        src = CC.java_method_source(self.JAVA, "list")
        self.assertTrue(src.startswith("\tprivate void list("))
        self.assertTrue(src.endswith("\t}"))
        self.assertNotIn("one(", src)
        self.assertIn("return t;", CC.java_method_source(self.JAVA, "one"))

    def test_java_overloads_and_fields(self):
        java = ("class Z {\n\tprivate static final int LIMIT = 30;\n\tprivate DecompInterface ifc;\n"
                "\tint f(int a) {\n\t\treturn a;\n\t}\n\tint f(String s) {\n\t\treturn LIMIT;\n\t}\n}\n")
        both = CC.java_method_source(java, "f")
        self.assertIn("return a;", both)
        self.assertIn("return LIMIT;", both)  # the second overload is hashed too
        self.assertNotEqual(CC.java_method_source(java.replace("return LIMIT;", "return 5;"), "f"), both)
        self.assertEqual(CC.java_field_source(java, "LIMIT"), "\tprivate static final int LIMIT = 30;")
        self.assertNotEqual(CC.code_part(java.replace("= 30", "= 5"), "java-field:LIMIT"),
                            CC.code_part(java, "java-field:LIMIT"))
        self.assertIn("ifc;", CC.code_part(java, "java-fields:"))
        self.assertNotEqual(CC.code_part(java.replace("= 30", "= 5"), "java-fields:"), CC.code_part(java, "java-fields:"))

    def test_a_tree_is_checked_against_its_commit(self):
        spec = [("a.py", ["py:Borer.call"])]
        commit = {"a.py": self.PY}
        tree = {"a.py": self.PY}
        self.assertEqual(CC.verify_tree(spec, tree.__getitem__, commit.__getitem__), [])
        tree["a.py"] = self.PY.replace("return 1", "return 9")
        self.assertEqual(CC.verify_tree(spec, tree.__getitem__, commit.__getitem__), ["a.py::py:Borer.call"])

    def test_producer_changes_only_with_its_parts(self):
        files = {"a.py": self.PY}
        spec = [("a.py", ["py:Borer.decompile", "py:Borer.call"])]
        p1 = CC.producer(spec, read=files.__getitem__)
        files["a.py"] = self.PY.replace("return 2", "return 3")  # helper is not a part
        self.assertEqual(CC.producer(spec, read=files.__getitem__), p1)
        files["a.py"] = self.PY.replace("return 1", "return 4")
        p2 = CC.producer(spec, read=files.__getitem__)
        self.assertNotEqual(p2["sha256"], p1["sha256"])
        self.assertNotEqual(p2["parts"]["a.py::py:Borer.call"], p1["parts"]["a.py::py:Borer.call"])
        self.assertEqual(p2["parts"]["a.py::py:Borer.decompile"], p1["parts"]["a.py::py:Borer.decompile"])


class TreeTest(unittest.TestCase):
    def test_tree_hash_and_memo(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "tool"
            (root / "lib").mkdir(parents=True)
            (root / "lib" / "a.jar").write_bytes(b"one")
            (root / "bin").write_bytes(b"two")
            memo = Path(d) / "memo.json"
            first = CC.tree_sha256(root, memo)
            again = CC.tree_sha256(root, memo)
            self.assertFalse(first["from_memo"])
            self.assertTrue(again["from_memo"])
            self.assertEqual(first["sha256"], again["sha256"])
            (root / "lib" / "a.jar").write_bytes(b"ONE")
            changed = CC.tree_sha256(root, memo)
            self.assertFalse(changed["from_memo"])
            self.assertNotEqual(changed["sha256"], first["sha256"])

    @unittest.skipIf(os.name == "nt", "Windows reports the creation time as st_ctime; the harness runs on Linux")
    def test_memo_sees_an_edit_whose_mtime_was_put_back(self):
        # cp -p, rsync -a and tar keep the mtime; the ctime (and for a new file the inode)
        # still changes, and the stamp holds it.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "tool"
            root.mkdir()
            f = root / "lib.jar"
            f.write_bytes(b"a" * 64)
            memo = Path(d) / "memo.json"
            first = CC.tree_sha256(root, memo)
            st = os.stat(f)
            import time
            time.sleep(0.02)
            with open(f, "r+b") as h:
                h.write(b"b")  # same size
            os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
            again = CC.tree_sha256(root, memo)
            self.assertFalse(again["from_memo"])
            self.assertNotEqual(again["sha256"], first["sha256"])
            self.assertEqual(CC.file_sha256_memo(f, Path(d) / "files.json"), CC.sha256_file(f))
            with open(f, "r+b") as h:
                h.write(b"c")
            os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(CC.file_sha256_memo(f, Path(d) / "files.json"), CC.sha256_file(f))

    def test_identity(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "borer"
            exe.write_bytes(b"\x7fELF")
            ident = CC.tool_identity("borer", binary=exe, extra={"version": "0.3.0"})
            self.assertEqual(ident["binary_sha256"], CC.sha256_file(exe))
            self.assertEqual(ident["version"], "0.3.0")


if __name__ == "__main__":
    unittest.main()

"""Ghidra's (and the Ghidra comparison's Borer) side of the competitor-output cache
(../competitor-cache).

Cached per corpus file, under the keys documented in ../competitor-cache/README.md:

  ghidra_m1.counts   item "default": functions found, decompiled, timeouts, failures of the
                     whole-binary run with default analysis (the counts the correctness rows
                     read; its timings are not cached: they are timing rows)
  ghidra_texts       item <address>: Ghidra's C and sidecar for one entry (ZwBench.java list
                     on the saved default project); item "inventory": Ghidra's function list
  ghidra_m6          item <task>: Ghidra's agent-task entry (verdict per mode, reply heads;
                     the full replies when the run stored them)
  peers_m1.borer     item "whole": Borer's whole-binary record through the comparison's
                     sandbox wrapper (functions indexed, panics)

Ghidra's `tool` component is the verified install: the release zip and JDK tarball SHA-256
(checked against the published values) and the content hash of the installed trees
(competitor_cache.tree_sha256, memoized by a stat stamp under <cache>/memo/).

  python3 ghidra_cache.py seed --cache DIR --results <ghidra-compare-N> --gate <its gate> \\
      --harness-src <tree that ran the texts and agent steps> \\
      --m1-harness-src <tree> [--m1-harness-src <tree> ...]
  python3 ghidra_cache.py materialize --cache DIR --gate <fast gate results> --out <dir> --binary NAME

`seed` runs the reuse proof's checks (corpus, archives, trees) first and refuses on any
failure. A producer is seeded only when it hashes identically in every --m1-harness-src
tree (ghidra-compare-2 did not record which revision ran its reused whole-binary runs).
`materialize` writes the Ghidra files the fast gate's replay and summary read, from the
cache only; every item it cannot find is listed in its report as not cached."""
import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parent
for sub in ("competitor-cache", "borer-compare", "native-replay"):
    sys.path.insert(0, str(REPLAY / sub))
sys.path.insert(0, str(HERE))

import competitor_cache as CC  # noqa: E402

GH = "ghidra-compare/ghidra_scripts/ZwBench.java"
PRODUCERS = {
    # The analysis, per-function decompile loop and counts of `ZwBench.java all`. The
    # process itself (JVM, heap, analyzeHeadless arguments, scripts) is the recorded argv in
    # the settings, which must equal the argv this harness builds now, as in compare.py's
    # reuse proof; the Python that builds it is therefore not part of the producer. Not the
    # cold agent answers `all` also prints (answer, coldAnswers): the counts do not depend
    # on them and the fast gate does not read them.
    "ghidra_m1.counts": [
        (GH, ["java:run", "java:openDecompiler", "java:decompile", "java:status", "java:decompileAll",
              "java:count", "java:writeGz", "java:writeText", "java:mapJson", "java:q", "java:hex", "java:trim",
              "java:clock", "java-field:ifc", "java-field:options", "java-field:startNanos"]),
        ("ghidra-compare/ghidra_adapter.py", ["py:Ghidra.env"])],
    "ghidra_texts": [
        (GH, None), ("ghidra-compare/ghidra_adapter.py", None),
        ("ghidra-compare/compare.py", ["py:step_ghidra_texts", "py:shift_record", "py:ghidra_delta",
                                       "py:expected_delta", "py:ghidra"])],
    "ghidra_m6": [
        (GH, None), ("ghidra-compare/ghidra_adapter.py", None),
        ("ghidra-compare/compare.py", ["py:step_ghidra_agent", "py:task_argument", "py:ghidra_listing",
                                       "py:ghidra_check", "py:reference_for", "py:ok_record", "py:summarize",
                                       "py:gaddr", "py:faddr", "py:expected_delta", "py:ghidra"]),
        ("borer-compare/reference.py", None), ("borer-compare/m6_agent.py", ["py:verdict"])],
    "peers_m1.borer": [
        ("ghidra-compare/compare.py", ["py:borer_index", "py:measured_peer", "py:bo", "py:BORER_ENV",
                                       "py:peer_ro", "py:combine", "py:step_peers_m1"]),
        ("ghidra-compare/ghidra_adapter.py", ["py:sandbox", "py:measured"])],
}
TASKS = ["find_function_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]
_PRODUCED = {}


def compare_module():
    import compare as C
    return C


def producer_for(kind, read=None):
    return CC.producer(PRODUCERS[kind], root=REPLAY, read=read)


def _producer(kind):
    if kind not in _PRODUCED:
        _PRODUCED[kind] = producer_for(kind)
    return _PRODUCED[kind]


def identity(memo_dir):
    """The verified Ghidra install: archive hashes and installed-tree content hash."""
    import ghidra_adapter as G
    root = G.GHIDRA_ROOT
    memo = Path(memo_dir) / "ghidra-tree.json"
    zip_path = root / "ghidra_12.2_PUBLIC_20261016.zip"
    jdk_path = root / "OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz"
    tree = CC.tree_sha256([root / G.GHIDRA_DIR, root / "jdk"], memo)
    # Memoized under each archive's stat stamp, ctime and inode included (see
    # competitor_cache.tree_sha256), so an edit with its mtime put back is hashed again.
    archives = Path(memo_dir) / "ghidra-archives-v2.json"
    known = {"zip_sha256": CC.file_sha256_memo(zip_path, archives),
             "jdk_sha256": CC.file_sha256_memo(jdk_path, archives)}
    return {"name": "ghidra", "release": G.GHIDRA_DIR, "jdk": G.JDK_DIR, **known,
            "tree_sha256": tree["sha256"], "tree_files": tree["files"]}


def borer_identity(binary):
    return CC.tool_identity("borer", binary=binary)


# ------------------------------------------------------------------ settings (shared by seed and lookups)

# One process sees one gate's targets, so these are computed once per binary: building the
# argv and the address delta parses the corpus file (Image), which took about 0.3 s per
# exported entry on BootabilityBrain when it was done for each of them.
_MEMO = {}


def _memo(key, compute):
    if key not in _MEMO:
        _MEMO[key] = compute()
    return _MEMO[key]


def settings_m1(C, name):
    import ghidra_adapter as G
    return _memo(("m1", name), lambda: {
        "argv": C.whole_argv(name, C.DEFAULT_HOME, (), True), "heap": C.heap_for(name),
        "jvm": G.LAUNCH_VMARGS + G.HEADLESS_VMARGS, "config": "default analysis"})


def project_of(C, name):
    """The saved project the texts and agent tasks read: the default whole-binary run's."""
    return CC.digest(settings_m1(C, name))


def delta_of(C, name):
    return _memo(("delta", name), lambda: C.expected_delta(name))


def settings_text(C, name, address, list_context):
    """list_context: list_contexts()[address]. ZwBench.java `list` decompiles its whole
    address list in one transaction and creates a function at every entry Ghidra has none
    at (disassembling it first), so an entry's text depends on the entries listed before it
    that Ghidra lacked: a call to one prints as FUN_<b> rather than func_0x<b>, and its
    signature applies. The key names exactly those earlier entries."""
    return {"script": "ZwBench.java list", "project": project_of(C, name), "address": address,
            "address_delta": delta_of(C, name), "export": "C text and sidecar, file address space",
            "list_context": list_context}


def list_contexts(addresses, inventory):
    """{address: {"rule", "earlier_created", "earlier_created_sha256"}} for a `list` run
    over `addresses` in that order on a project whose functions are `inventory`'s (file
    address space): the earlier entries the run creates a function at (or tries to)."""
    have = {int(f["address"], 16) for f in (inventory or {}).get("functions", [])}
    out, created = {}, []
    for a in addresses:
        out[a] = {"rule": "sample entries listed before this one, in list order, at which the saved project has "
                          "no function (each is disassembled and created in the list's open transaction)",
                  "earlier_created": len(created), "earlier_created_sha256": CC.digest(created)}
        if int(a, 16) not in have:
            created.append(a)
    return out


def settings_inventory(C, name):
    return {"script": "ZwBench.java list (inventory)", "project": project_of(C, name),
            "address_delta": delta_of(C, name)}


def settings_m6(C, name, task):
    t = C.targets()[name]
    return {"task": task, "argument": C.task_argument(name, task), "project": project_of(C, name),
            "reference_target": (t.get("target") or {}).get("address"),
            "reference_string": (t.get("string") or {}).get("text"),
            "modes": "cli_warm (one headless process), live (one serving process), cli_cold (the metric 1 process)"}


def settings_peers_borer(C, name):
    return {"argv": C.bo("index", f"/corpus/{name}"), "env": C.BORER_ENV, "wrapper": "ghidra_adapter.measured (bwrap)"}


def keys(C, cache_tool, borer_tool, name, input_sha, producers=None):
    """Every key of one binary, by (step, item)."""
    p = producers or {k: _producer(k) for k in PRODUCERS}
    out = {("ghidra_m1.counts", "default"): CC.make_key(cache_tool, input_sha, "ghidra_m1.counts", "default",
                                                        settings_m1(C, name), p["ghidra_m1.counts"]),
           ("ghidra_texts", "inventory"): CC.make_key(cache_tool, input_sha, "ghidra_texts", "inventory",
                                                      settings_inventory(C, name), p["ghidra_texts"]),
           ("peers_m1.borer", "whole"): CC.make_key(borer_tool, input_sha, "peers_m1.borer", "whole",
                                                    settings_peers_borer(C, name), p["peers_m1.borer"])}
    for task in TASKS:
        if C.task_argument(name, task):
            out[("ghidra_m6", task)] = CC.make_key(cache_tool, input_sha, "ghidra_m6", task,
                                                   settings_m6(C, name, task), p["ghidra_m6"])
    return out


def text_key(C, cache_tool, name, input_sha, address, list_context, producers=None):
    p = (producers or {}).get("ghidra_texts") or _producer("ghidra_texts")
    return CC.make_key(cache_tool, input_sha, "ghidra_texts", address, settings_text(C, name, address, list_context), p)


def timing_dependent(record):
    """A Ghidra text record that is a time limit's outcome, not Ghidra's output: its
    decompile hit the 30 s default timeout. Kept (the fast gate never runs Ghidra) but
    marked, and listed by the fast gate as a timing-dependent outcome."""
    return (record or {}).get("status") == "timeout"


def counts_payload(rec):
    summary = rec.get("summary") or {}
    return {"binary": rec.get("binary"), "config": rec.get("config"), "heap": rec.get("heap"),
            "status": rec.get("status"),
            "summary": {k: summary.get(k) for k in ("functions", "thunks", "external_functions", "decompiled",
                                                    "timeouts", "failures", "statuses", "decompile_timeout_s")}}


# ------------------------------------------------------------------ seed

def _set_env(results, gate, work):
    os.environ.update(GC_OUT=str(results), GC_GATE=str(gate), GC_WORK=str(work))


def seed(args):
    results, gate = Path(args.results).resolve(), Path(args.gate).resolve()
    _set_env(results, gate, args.scratch)
    C = compare_module()
    import ghidra_adapter as G
    manifest = C.read_json(results / "manifest.json")
    report = {"results": str(results), "gate": str(gate), "checks": {}, "producers": {}, "stored": {}, "refused": []}
    c = report["checks"]
    root = G.GHIDRA_ROOT
    zsha = CC.sha256_file(root / "ghidra_12.2_PUBLIC_20261016.zip")
    jsha = CC.sha256_file(root / "OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz")
    c["ghidra_zip_sha256"] = {"now": zsha, "then": manifest["ghidra"]["zip_sha256"], "published": G.GHIDRA_ZIP_SHA256,
                              "ok": zsha == manifest["ghidra"]["zip_sha256"] == G.GHIDRA_ZIP_SHA256}
    c["jdk_sha256"] = {"now": jsha, "then": manifest["jdk"]["sha256"], "published": G.JDK_SHA256,
                       "ok": jsha == manifest["jdk"]["sha256"] == G.JDK_SHA256}
    c["ghidra_tree_equals_zip"] = C._tree_matches_zip(root / "ghidra_12.2_PUBLIC_20261016.zip", root)
    c["jdk_tree_equals_tarball"] = C._tree_matches_tar(root / "OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz",
                                                       root / "jdk")
    corpus = {r["name"]: r["sha256"] for r in manifest["corpus"]}
    c["corpus_sha256_identical"] = {n: CC.sha256_file(C.CORPUS / n) == corpus.get(n) for n in C.ORDER}
    c["jvm_arguments_identical"] = manifest["ghidra_jvm"] == G.LAUNCH_VMARGS + G.HEADLESS_VMARGS
    c["heap_identical"] = manifest["heap"] == {n: C.heap_for(n) for n in C.ORDER}
    borer_tool = borer_identity(args.borer)
    c["borer_sha256_identical"] = borer_tool["binary_sha256"] == manifest["borer"]["sha256"]
    ok = (c["ghidra_zip_sha256"]["ok"] and c["jdk_sha256"]["ok"] and not c["ghidra_tree_equals_zip"]["mismatches"]
          and not c["jdk_tree_equals_tarball"]["mismatches"] and all(c["corpus_sha256_identical"].values())
          and c["jvm_arguments_identical"] and c["heap_identical"] and c["borer_sha256_identical"])
    report["all_checks_pass"] = ok
    if not ok:
        print(json.dumps(report, indent=1))
        raise SystemExit("seed refused: a check failed")
    tool = identity(Path(args.cache) / "memo")
    report["identity"] = tool

    def tree_read(tree):
        # "git:<commit>" reads the harness code from the commit itself (--git-dir), so the
        # producer is verified against it; a directory is a tree taken on the caller's word
        # (the report says which).
        if str(tree).startswith("git:"):
            if not args.git_dir:
                raise SystemExit(f"seed refused: {tree} needs --git-dir")
            return CC.git_reader(args.git_dir, str(tree)[4:])
        report.setdefault("unverified_trees", []).append(str(tree))
        base = Path(tree) / "benchmarks" / "replay"
        return lambda rel: (base / rel).read_text(encoding="utf-8")

    producers = {}
    for kind in PRODUCERS:
        trees = args.m1_harness_src if kind == "ghidra_m1.counts" else [args.harness_src]
        try:
            hashes = {str(t): producer_for(kind, tree_read(t)) for t in trees}
        except (KeyError, OSError) as error:
            report["refused"].append({"producer": kind, "missing_in_a_tree": str(error)})
            continue
        now = producer_for(kind)
        first = next(iter(hashes.values()))
        same = all(h == first for h in hashes.values())
        report["producers"][kind] = {"trees": list(hashes), "identical_in_every_tree": same,
                                     "equal_to_this_checkout": first == now, "sha256": first["sha256"]}
        if not same:
            parts = sorted({p for h in hashes.values() for p in h["parts"] if h["parts"][p] != first["parts"].get(p)})
            report["refused"].append({"producer": kind, "differs_between_trees": parts})
            continue
        producers[kind] = first
    cache = CC.Cache(args.cache, mode="record", label="ghidra-seed")
    prov = {"source": "seeded from a finished Ghidra comparison", "results": str(results),
            "reuse_proof": str(results / "raw" / "reuse.json")}
    for name in C.ORDER:
        sha = corpus[name]
        ks = keys(C, tool, borer_tool, name, sha, {k: producers.get(k, {"sha256": "refused", "parts": {}})
                                                    for k in PRODUCERS})

        def put(step, item, payload, origin, context=None, extra=None):
            kind = step
            if kind not in producers:
                return
            k = ks[(step, item)] if (step, item) in ks else text_key(C, tool, name, sha, item, context, producers)
            cache.store(k, payload, dict(prov, file=origin, **(extra or {})))
            report["stored"][step] = report["stored"].get(step, 0) + 1

        m1 = results / "raw" / "ghidra-m1" / f"{name}.default.json"
        rec = C.read_json(m1)
        if rec.get("run", {}).get("argv") != settings_m1(C, name)["argv"]:
            report["refused"].append({"binary": name, "step": "ghidra_m1.counts", "why": "recorded argv differs"})
        elif rec.get("status") == "complete":
            put("ghidra_m1.counts", "default", counts_payload(rec), str(m1))
        texts = results / "raw" / "ghidra-texts" / f"{name}.json.gz"
        inv = results / "raw" / "ghidra-texts" / f"{name}.inventory.json.gz"
        inventory = C.read_json(inv)
        put("ghidra_texts", "inventory", inventory, str(inv))
        # The committed results keep no third-party pseudocode of the proprietary inputs
        # (benchmarks/results/RIGHTS-AUDIT.md): seed those texts from the private archive.
        data = C.read_json(texts) if texts.exists() else None
        refusal = ({"why": f"{texts} is absent (proprietary-subject texts are kept outside the repository)"}
                   if data is None else seed_texts_refusal(data, inventory))
        if refusal:
            report["refused"].append(dict(refusal, binary=name, step="ghidra_texts"))
        else:
            contexts = list_contexts(list(data), inventory)
            for address, record in data.items():
                extra = {"timing_dependent": "Ghidra's decompile hit its 30 s timeout (decompile_ms "
                                             f"{record.get('decompile_ms')}): a time limit's outcome"} \
                    if timing_dependent(record) else None
                put("ghidra_texts", address, record, str(texts), contexts[address], extra)
                if extra:
                    report.setdefault("timing_dependent", []).append(f"{name} {address}: {extra['timing_dependent']}")
        m6 = C.read_json(results / "raw" / "ghidra-m6" / f"{name}.json")
        replies_path = results / "raw" / "ghidra-m6" / f"{name}.replies.json.gz"
        replies = C.read_json(replies_path) if replies_path.exists() else {}
        for task in TASKS:
            if ("ghidra_m6", task) in ks and task in m6.get("tasks", {}):
                put("ghidra_m6", task, {"entry": m6["tasks"][task], "replies": replies.get(task)},
                    str(results / "raw" / "ghidra-m6" / f"{name}.json"))
        peers = C.read_json(results / "raw" / "peers-m1" / f"{name}.json")
        put("peers_m1.borer", "whole", peers["borer"], str(results / "raw" / "peers-m1" / f"{name}.json"))
    print(json.dumps(report, indent=1))
    if args.report:
        C.write_json(args.report, report)


def seed_texts_refusal(data, inventory):
    """Why a finished run's texts cannot be keyed by list_contexts, or None. The stored
    file must keep the list's order (sorted by address, as compare.py lists them), and
    every entry Ghidra created a function at must be one the inventory lacks; else the
    context rule does not describe that run and none of the binary's texts is seeded."""
    order = list(data)
    have = {int(f["address"], 16) for f in (inventory or {}).get("functions", [])}
    odd = [a for a, r in data.items() if r.get("created") and int(a, 16) in have]
    if order != sorted(order, key=lambda a: int(a, 16)):
        return {"why": "the texts are not in the list's order: the list context of each is unknown"}
    if odd:
        return {"why": "Ghidra created a function at an entry its inventory lists", "examples": odd[:5]}
    return None


# ------------------------------------------------------------------ materialize for the fast gate

def materialize(args):
    """Writes, from the cache only, the Ghidra files one binary's fast-gate steps read:
    <out>/raw/ghidra-texts/<name>.json.gz (+ .inventory.json.gz, identity.json),
    <out>/raw/ghidra-m1/<name>.default.json, <out>/raw/ghidra-m6/<name>.json and the Borer
    part of <out>/raw/peers-m1/<name>.json. Report: <out>/raw/ghidra-cache/<name>.json."""
    out = Path(args.out).resolve()
    _set_env(out, Path(args.gate).resolve(), args.scratch)
    C = compare_module()
    name = args.binary
    cache = CC.Cache(args.cache, mode="require", label=f"ghidra-materialize.{name}")
    tool = identity(Path(args.cache) / "memo")
    borer_tool = borer_identity(args.borer)
    sha = CC.sha256_file(C.CORPUS / name)
    report = {"binary": name, "missing": [], "found": {}}

    def get(k):
        try:
            payload, prov = cache.lookup(k)
            cache._log("reused", k, provenance=prov)
            report["found"][k["components"]["step"]] = report["found"].get(k["components"]["step"], 0) + 1
            return payload
        except CC.CacheRefusal as refusal:
            cache._log("refused", k, refusal=refusal.record())
            report["missing"].append({"step": k["components"]["step"], "item": k["components"]["item"],
                                      "reason": refusal.reason, "mismatches": refusal.mismatches[:12]})
            return None

    ks = keys(C, tool, borer_tool, name, sha)
    raw = out / "raw"
    counts = get(ks[("ghidra_m1.counts", "default")])
    if counts:
        C.write_json(raw / "ghidra-m1" / f"{name}.default.json",
                     dict(counts, run={}, cached="counts only: the timing rows are not measured by the fast gate"))
    inv = get(ks[("ghidra_texts", "inventory")])
    if inv is not None:
        C.write_json(raw / "ghidra-texts" / f"{name}.inventory.json.gz", inv)
    texts = {}
    addresses = C.sample_addresses(name)  # the list a real `list` run would get, in its order
    contexts = list_contexts(addresses, inv) if inv is not None else {}
    for address in addresses:
        if address not in contexts:
            report["missing"].append({"step": "ghidra_texts", "item": address,
                                      "reason": "no cached inventory: the list context is unknown"})
            continue
        rec = get(text_key(C, tool, name, sha, address, contexts[address]))
        if rec is not None:
            texts[address] = rec
            if timing_dependent(rec):
                report.setdefault("timing_dependent", []).append(
                    f"Ghidra text {name} {address}: decompile timed out ({rec.get('decompile_ms')} ms against the "
                    "30 s default); reused as the outcome ghidra-compare recorded")
    C.write_json(raw / "ghidra-texts" / f"{name}.json.gz", texts)
    (raw / "ghidra-texts").mkdir(parents=True, exist_ok=True)
    (raw / "ghidra-texts" / "identity.json").write_text(json.dumps(tool, indent=1))
    m6 = {"binary": name, "tasks": {}, "cached": "Ghidra's agent-task entries from the competitor-output cache"}
    for task in TASKS:
        if ("ghidra_m6", task) not in ks:
            m6["tasks"][task] = {"argument": None, "status": "no_argument"}
            continue
        entry = get(ks[("ghidra_m6", task)])
        if entry is not None:
            m6["tasks"][task] = rescore_m6(C, name, task, entry)
    C.write_json(raw / "ghidra-m6" / f"{name}.json", m6)
    peers = get(ks[("peers_m1.borer", "whole")])
    if peers is not None:
        path = raw / "peers-m1" / f"{name}.json"
        rec = C.read_json(path) if path.exists() else {"binary": name}
        rec["borer"] = peers
        C.write_json(path, rec)
    report["complete"] = not report["missing"]
    C.write_json(raw / "ghidra-cache" / f"{name}.json", report)
    cache.write_proof(raw / "competitor-cache" / f"ghidra-materialize.{name}.json")
    print(f"ghidra cache {name}: found {report['found']}, missing {len(report['missing'])}", flush=True)


def rescore_m6(C, name, task, cached):
    """Ghidra's agent-task entry. When the comparison stored Ghidra's full replies, every
    verdict is judged again with the current judge code (rescored: true); else the stored
    verdicts are used (rescored: false, said in the entry)."""
    entry = json.loads(json.dumps(cached["entry"]))
    replies = cached.get("replies")
    if not replies:
        entry["rescored"] = False
        entry["rescore_note"] = "the comparison stored only reply heads, so the cached verdicts are used"
        return entry
    probe = set()
    if task == "xrefs_to":
        for reply in replies.values():
            probe |= C.ghidra_listing(name, task, reply)[0]
    ref = C.reference_for(name, probe) if task in ("xrefs_to", "callers", "find_by_string") else None
    for mode, reply in replies.items():
        verdict = C.ghidra_check(name, task, reply, ref)
        entry.setdefault(mode, {})["answer_correct"] = bool(verdict.get("pass"))
    entry["rescored"] = True
    return entry


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("seed")
    s.add_argument("--cache", required=True)
    s.add_argument("--results", required=True, help="a finished Ghidra comparison (benchmarks/results/ghidra-compare-N)")
    s.add_argument("--gate", required=True, help="the gate results it ran against (targets.json, m6)")
    s.add_argument("--harness-src", required=True, help="harness of the commit that ran its texts and agent steps: "
                                                         "git:<commit> (with --git-dir, verified) or a tree")
    s.add_argument("--m1-harness-src", action="append", required=True,
                   help="every harness (git:<commit> or a tree) that may have run its whole-binary runs")
    s.add_argument("--git-dir", help="the cuts repository's .git, for git:<commit> harnesses")
    s.add_argument("--borer", default=os.environ.get("BORER_BIN", "/root/cuts-bench/peers/borer-v0.3.0/borer"))
    s.add_argument("--scratch", default="/tmp/ghidra-cache-scratch")
    s.add_argument("--report")
    m = sub.add_parser("materialize")
    m.add_argument("--cache", required=True)
    m.add_argument("--gate", required=True, help="results directory whose targets.json and inventory say what to read")
    m.add_argument("--out", required=True)
    m.add_argument("--binary", required=True)
    m.add_argument("--borer", default=os.environ.get("BORER_BIN", "/root/cuts-bench/peers/borer-v0.3.0/borer"))
    m.add_argument("--scratch", default="/tmp/ghidra-cache-scratch")
    args = parser.parse_args()
    {"seed": seed, "materialize": materialize}[args.command](args)


if __name__ == "__main__":
    main()

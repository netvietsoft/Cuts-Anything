"""Unit-level competitor cache for the peer and mainstream comparisons (Python 3 stdlib only).

peer-compare and mainstream-compare run every tool as child processes, one per tool, binary
and phase (`analyse`, `ask`, `texts`). A unit's raw output is a set of files under the
results directory: `raw/<binary>/<tool>.<phase>.json` and the texts the unit wrote. This
module stores those files once, under a competitor_cache key, and restores them byte for
byte for the identical request, so a batch reruns only cuts and rescoring (judge,
quality, replay, summarize) runs on the restored files.

Key components (competitor_cache.make_key):
  tool          the competitor's identity (binary or tree SHA-256, adapter VERSION)
  input_sha256  SHA-256 of the corpus file
  step          "<harness>.<phase>"
  item          the binary's name
  settings      everything the unit's output depends on: the environment the harness
                passes, the targets and sample the unit was given, and the SHA-256 of the
                earlier unit records it read (an `ask` unit runs on the state its
                `analyse` unit left)
  producer      every top-level definition of the tool's adapter (one part each, so a
                refusal names the changed function) plus the harness functions that run a
                unit and write its files

Rules (../competitor-cache/README.md):
  - a timed-out or failed unit is never stored (`storable`);
  - `--cuts-only` looks every competitor unit up in `require` mode and refuses before
    running anything when one is missing, naming each missing entry and the components
    that differ;
  - `seed` imports a published run: the producer is read from the harness commit that
    ran (git), a run copy of the harness is checked against that commit part by part, and
    a unit that ran before that run copy existed is stored only with
    `--accept-unverified`, marked `harness_verified: false` in its provenance.
"""
import ast
import base64
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import competitor_cache as CC  # noqa: E402


def module_parts(rel, read=None, root=None, unused=()):
    """[(rel, ["py:<name>", ...])]: every top-level function, class and assignment of a
    Python file, so the producer has one part per definition. `unused`: entry points the
    unit never calls (an analyse unit calls only supports() and analyse()); each is left out
    when no other definition of the file names it, so a change to warm_read() does not
    refuse the adapter's analyse units, while a helper they share still does."""
    root = Path(root) if root else HERE.parent
    text = read(rel) if read else (root / rel).read_text(encoding="utf-8")
    defs = {}  # name -> identifiers its code uses (names and attributes; strings and docstrings are not code)
    for node in ast.parse(text).body:
        targets = [node.name] if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else \
            [t.id for t in node.targets if isinstance(t, ast.Name)] if isinstance(node, ast.Assign) else []
        used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | \
            {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}
        for t in targets:
            defs[t] = used
    drop = {name for name in unused if name in defs and not any(
        name in used for other, used in defs.items() if other != name and other not in unused)}
    names = ["py:" + n for n in defs if n not in drop]
    return [(rel, names or None)]


# Interface entry points (adapters/README.md) only an `ask` unit calls.
ASK_ENTRY_POINTS = ("first_answer", "warm_read", "decompile", "find_by_name", "find_by_string", "find_by_address",
                    "xrefs_to", "callers", "list_functions", "list_meta", "mcp_live_read", "last_cost")


def storable(record):
    """A unit record that may be stored: it finished (not killed at the unit limit, not a
    crashed child) and no step is `timeout` or `running` (timing-dependent, not output)."""
    if not isinstance(record, dict) or record.get("timed_out"):
        return False
    if record.get("unit_seconds") is None and not record.get("unsupported"):
        return False
    return not any((s or {}).get("status") in ("timeout", "running") for s in (record.get("steps") or {}).values())


def read_files(out, rels):
    """{rel: base64 bytes} of the unit's files that exist under `out`."""
    got = {}
    for rel in rels:
        p = Path(out) / rel
        if p.is_file():
            got[rel] = base64.b64encode(p.read_bytes()).decode()
    return got


def write_files(out, files):
    for rel, data in files.items():
        p = Path(out) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".restore")
        tmp.write_bytes(base64.b64decode(data))
        os.replace(tmp, p)


def file_sha256(path):
    p = Path(path)
    return CC.sha256_file(p) if p.is_file() else None


class UnitCache:
    """A competitor_cache.Cache holding whole units. `harness` names the comparison
    ("peer-compare", "mainstream-compare"); `spec` is the harness's glue object with
      files(tool, binary, phase) -> [rel]
      identity(tool) -> tool component
      input_sha256(binary)
      settings(tool, binary, phase) -> dict
      producer(tool, phase, read=None) -> producer component"""

    def __init__(self, harness, root, mode, spec, label=None):
        self.harness, self.spec = harness, spec
        self.cache = CC.Cache(root, mode=mode, label=label or f"{harness}.{os.getpid()}")

    def key(self, tool, binary, phase, producer=None, settings=None, identity=None, input_sha=None):
        return CC.make_key(identity or self.spec.identity(tool), input_sha or self.spec.input_sha256(binary),
                           f"{self.harness}.{phase}", f"{binary} {tool}", settings or self.spec.settings(tool, binary, phase),
                           producer or self.spec.producer(tool, phase))

    def store(self, out, tool, binary, phase, provenance=None, key=None, timing_dependent_ok=False):
        """Stores a finished unit's files. Returns the key, or None when the unit may not
        be stored (timeout, crash) and is logged `not_stored`. timing_dependent_ok: a
        published unit that hit a limit and had one step rerun (rerun-step) is stored
        marked `timing_dependent`, as `seed` stores it."""
        k = key or self.key(tool, binary, phase, settings=self.spec.settings(tool, binary, phase, out=out))
        rels = self.spec.files(tool, binary, phase)
        record = json.loads((Path(out) / rels[0]).read_text()) if (Path(out) / rels[0]).is_file() else None
        if record is not None and not storable(record) and timing_dependent_ok:
            provenance = dict(provenance or {}, timing_dependent=True)
        elif not storable(record):
            self.cache._log("not_stored", k, provenance={"why": "unit timed out, crashed or has a timeout step"})
            return None
        self.cache.store(k, {"files": read_files(out, rels)}, provenance)
        self.cache._log("stored", k, provenance=provenance)
        return k

    def restore(self, out, tool, binary, phase):
        """Writes the stored unit's files into `out`. Raises CacheRefusal when not stored."""
        k = self.key(tool, binary, phase)
        payload, prov = self.cache.lookup(k)
        write_files(out, payload["files"])
        self.cache._log("reused", k, provenance=prov)
        return prov

    def require_all(self, out, units, inputs=()):
        """--cuts-only: every competitor unit restored into `out`, or the list of missing
        ones (then nothing in `out` is changed). Units are restored into a staging
        directory first, in the order given (analyse before ask and texts), because a later
        unit's settings name the earlier unit's record. `inputs`: files under `out` the
        settings read (targets.json, samples.json), copied into the staging directory."""
        import shutil
        staging = Path(out) / ".competitor-cache-staging"
        shutil.rmtree(staging, ignore_errors=True)
        for rel in inputs:
            if (Path(out) / rel).is_file():
                (staging / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(Path(out) / rel, staging / rel)
        missing, restored = [], []
        for tool, binary, phase in units:
            k = self.key(tool, binary, phase, settings=self.spec.settings(tool, binary, phase, out=staging))
            try:
                payload, prov = self.cache.lookup(k)
            except CC.CacheRefusal as refusal:
                self.cache._log("refused", k, refusal=refusal.record())
                missing.append({"tool": tool, "binary": binary, "phase": phase, "reason": refusal.reason,
                                "mismatches": refusal.mismatches[:8]})
                continue
            write_files(staging, payload["files"])
            self.cache._log("reused", k, provenance=prov)
            restored += list(payload["files"])
        if not missing:
            for rel in restored:
                (Path(out) / rel).parent.mkdir(parents=True, exist_ok=True)
                os.replace(staging / rel, Path(out) / rel)
        shutil.rmtree(staging, ignore_errors=True)
        return missing

    def reuse_summary(self):
        """Counts of the reused units by provenance: harness verified or not, and the
        timing-dependent ones (a time limit's outcome), each listed."""
        out = {"reused": 0, "harness_unverified": [], "timing_dependent": [], "sources": {}}
        for e in self.cache.events:
            if e["event"] != "reused":
                continue
            p = e.get("provenance") or {}
            out["reused"] += 1
            label = CC.source_label(p)
            out["sources"][label] = out["sources"].get(label, 0) + 1
            if p.get("harness_verified") is False:
                out["harness_unverified"].append(e["item"] + " " + e["step"].split(".")[-1])
            if p.get("timing_dependent"):
                out["timing_dependent"].append(e["item"] + " " + e["step"].split(".")[-1])
            if p.get("producer_delta"):
                d = out.setdefault("producer_delta", {"reason": p.get("producer_delta_reason"), "units": 0, "parts": []})
                d["units"] += 1
                d["parts"] = sorted(set(d["parts"]) | set(p["producer_delta"]))
        return out

    def write_proof(self, path):
        return self.cache.write_proof(path)


def refusal_text(missing):
    lines = [f"--cuts-only refused: {len(missing)} competitor unit(s) are not in the cache; nothing was run."]
    for m in missing[:60]:
        lines.append(f"  {m['binary']} {m['tool']} {m['phase']}: {m['reason']}")
        for mm in m["mismatches"][:4]:
            lines.append(f"      {mm['component']}: cached {str(mm['cached'])[:90]} now {str(mm['now'])[:90]}")
    if len(missing) > 60:
        lines.append(f"  ... and {len(missing) - 60} more")
    lines.append("Run those units (without --cuts-only) or seed them from a finished run (`seed`).")
    return "\n".join(lines)


def archive_reader(tar_path, commit, prefix="benchmarks/replay"):
    """read(rel) over a `git archive <commit>` tar. The tar's pax header holds the commit id
    git wrote (`git get-tar-commit-id`); a tar of another commit is refused."""
    import tarfile
    tf = tarfile.open(tar_path)
    got = (tf.pax_headers or {}).get("comment", "")
    if not got or not (got.startswith(commit) or commit.startswith(got)):
        raise SystemExit(f"seed refused: {tar_path} is a git archive of {got or 'no commit'}, not {commit}")

    def read(rel):
        import posixpath
        name = posixpath.normpath(f"{prefix}/{rel}")
        try:
            return tf.extractfile(name).read().decode("utf-8")
        except (KeyError, AttributeError):
            raise KeyError(f"{commit}:{name} not in {tar_path}")
    return read


def harness_reads(git_dir, commit, tree=None):
    """(commit_read, tree_read or None) for producer(read=...). `git_dir` may be a
    repository's .git or a `git archive <commit>` tar (archive_reader)."""
    commit_read = archive_reader(git_dir, commit) if str(git_dir).endswith(".tar") else CC.git_reader(git_dir, commit)
    tree_read = None
    if tree:
        base = Path(tree) / "benchmarks" / "replay"
        tree_read = lambda rel: (base / rel).read_text(encoding="utf-8")  # noqa: E731
    return commit_read, tree_read


def seed_units(ucache, src_out, units, commit_read, tree_read, tree_since, accept_unverified, commit,
               source_label, report, delta_reason=None, delta_allow=None):
    """Imports the published units `units` [(tool, binary, phase)] of results dir `src_out`.
    For each: the producer as the harness commit holds it; when a run copy of the harness is
    given, its parts must equal the commit's for that tool (else the tool is refused); a
    unit that started before the run copy existed (`tree_since`) ran under a harness that
    cannot be checked and is stored only with accept_unverified, marked so."""
    checked = {}
    for tool, binary, phase in units:
        rels = ucache.spec.files(tool, binary, phase)
        rec_path = Path(src_out) / rels[0]
        if not rec_path.is_file():
            report["refused"].append({"unit": [tool, binary, phase], "why": "no record in the published run"})
            continue
        record = json.loads(rec_path.read_text())
        # A published unit that hit a time limit or crashed is that run's outcome, which the
        # harness cannot reproduce without running the tool: stored marked
        # `timing_dependent` (README rule 3), and every reuse lists it.
        timing_dependent = not storable(record)
        if timing_dependent:
            report["not_storable"].append({"unit": [tool, binary, phase],
                                           "why": "timed out or crashed: stored marked timing_dependent"})
        if ("then", tool, phase) not in checked:
            checked[("then", tool, phase)] = ucache.spec.producer(tool, phase, read=commit_read)
        prod_then = checked[("then", tool, phase)]
        verified, why = True, f"producer read from commit {commit}"
        if tree_read is not None:
            if (tool, phase) not in checked:
                prod_tree = ucache.spec.producer(tool, phase, read=tree_read)
                checked[(tool, phase)] = sorted(p for p in prod_then["parts"] if prod_then["parts"][p] != prod_tree["parts"].get(p))
            if checked[(tool, phase)]:
                report["refused"].append({"unit": [tool, binary, phase], "why": "the run copy of the harness differs "
                                          "from the commit", "parts": checked[(tool, phase)][:6]})
                continue
            started = record.get("started") or 0
            if started and tree_since and started < tree_since:
                verified = False
                why = ("ran before the checked run copy of the harness existed: the harness it ran under is not "
                       "available, so its code is taken on the commit's word")
        if not verified and not accept_unverified:
            report["refused"].append({"unit": [tool, binary, phase], "why": why})
            continue
        # A declared producer delta (delta_reason): the unit is stored under the CURRENT
        # producer although some parts changed since the commit that ran it, because the
        # change does not alter what the unit holds or the figures it altered were measured
        # again (the reason says which). Every differing part must match delta_allow, is
        # listed in the unit's provenance, and every cuts-only run lists the unit.
        producer_key, delta = prod_then, []
        if delta_reason:
            prod_now = ucache.spec.producer(tool, phase)
            delta = sorted(p for p in set(prod_then["parts"]) | set(prod_now["parts"])
                           if prod_then["parts"].get(p) != prod_now["parts"].get(p))
            bad = [p for p in delta if not (delta_allow and delta_allow.search(p))]
            if bad:
                report["refused"].append({"unit": [tool, binary, phase], "why": "producer parts changed that the "
                                          "declared delta does not allow", "parts": bad[:8]})
                continue
            producer_key = prod_now
        try:
            settings = ucache.spec.settings(tool, binary, phase, out=src_out)
            k = ucache.key(tool, binary, phase, producer=producer_key, settings=settings)
        except Exception as error:  # noqa: BLE001
            report["refused"].append({"unit": [tool, binary, phase], "why": f"key not computable: {error!r}"[:300]})
            continue
        prov = {"source": source_label, "results": str(src_out), "harness_commit": commit,
                "harness_verified": verified, "why": why, "cpu": record.get("cpu"),
                "unit_started": record.get("started")}
        if timing_dependent:
            prov["timing_dependent"] = True
        if delta:
            prov.update(producer_delta=delta, producer_delta_reason=delta_reason)
            report.setdefault("producer_delta", {})[f"{tool} {phase}"] = delta
        ucache.cache.store(k, {"files": read_files(src_out, rels)}, prov)
        ucache.cache._log("stored", k, provenance=prov)
        report["stored"].append([tool, binary, phase, verified])
    return report


def new_report(**kw):
    return dict(kw, stored=[], refused=[], not_storable=[], date=time.strftime("%Y-%m-%d %H:%M:%S"))

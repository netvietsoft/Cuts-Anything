"""Content-addressed cache of competitor outputs (Python 3 standard library only).

A competitor's raw output (texts, inventories, replay results, agent answers and the
tool's own timings) is stored once under a key made of five components:

  tool          the competitor's identity: SHA-256 of its binary and, for a tool that is a
                directory tree (Ghidra and its JDK), SHA-256 of the tree's contents
  input_sha256  SHA-256 of the corpus file the tool read
  step          the harness step that asked (for example "m4_quality.decompile")
  settings      the exact argv and settings that step gives the tool (paths replaced by
                stable placeholders), plus any context the output depends on
  producer      SHA-256 of the harness code that PRODUCES the raw output (the functions
                that start the tool and read its answer, never the scoring code)

plus `item`, the one output within the step (a function address, a task). key = SHA-256
of the canonical JSON of those components. A lookup whose key is not stored
is refused explicitly: the refusal names every component that differs from the entries
stored for the same slot (same tool, step, input and item), or says nothing is stored for
the slot. The caller then runs the tool for real and stores the result. Every lookup,
refusal and store is an event of the cache's proof record (`proof()`), which lists every
key component with its value. See README.md for the API and how other harnesses adopt it.
"""
import ast
import gzip
import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

try:  # POSIX only; the harnesses run on Linux. Without it, slot updates are not locked.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

SCHEMA = "competitor-cache-v1"
MODES = ("off", "record", "reuse", "require")


# ------------------------------------------------------------------ hashing

def _default(value):
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=repr)
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError(f"not JSON-serializable in a cache key: {type(value).__name__}")


def canonical(obj):
    """Canonical JSON text: sorted keys, no whitespace, sets as sorted lists."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_default)


def digest(obj):
    """SHA-256 of an object's canonical JSON (a str is hashed as its UTF-8 bytes)."""
    data = obj.encode("utf-8") if isinstance(obj, str) else canonical(obj).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def stat_stamp(st):
    """What a memoized hash is keyed by: size, mode, mtime, ctime, inode and device."""
    return [st.st_size, st.st_mode, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_dev]


def file_sha256_memo(path, memo):
    """SHA-256 of one file, memoized in the JSON file `memo` under the file's path and
    stat_stamp (see tree_sha256 for why the ctime makes the stamp safe)."""
    path = Path(path)
    stamp = digest([str(path.resolve())] + stat_stamp(os.stat(path)))
    data = {}
    if memo and Path(memo).exists():
        try:
            data = json.loads(Path(memo).read_text())
        except ValueError:
            data = {}
    if stamp in data:
        return data[stamp]
    value = sha256_file(path)
    if memo:
        data[stamp] = value
        _write_atomic(Path(memo), json.dumps(data, indent=1).encode())
    return value


def tree_sha256(roots, memo=None, exclude=()):
    """Content hash of one or more directory trees: every regular file's relative path,
    size and SHA-256, every symlink's target, in sorted order. Hashing a large tree
    (Ghidra and its JDK, about 1.3 GB) takes seconds, so `memo` (a JSON file) remembers
    the content hash under a stamp of every file's path, size, mode, mtime, ctime, inode
    and device: when the stamp is unchanged the recorded hash is used and `from_memo` says
    so. The ctime is in the stamp because a same-size edit whose mtime is put back
    (`cp -p`, `rsync -a`, tar extraction, os.utime) keeps path, size and mtime but always
    sets a new ctime, which no user call can set back; a replaced file also has a new
    inode."""
    roots = [Path(r) for r in ([roots] if isinstance(roots, (str, Path)) else roots)]
    entries = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for name in sorted(filenames):
                full = Path(dirpath) / name
                rel = f"{root.name}/{full.relative_to(root).as_posix()}"
                if any(rel.startswith(x) for x in exclude):
                    continue
                st = os.lstat(full)
                entries.append((rel, full, st))
    stamp = digest([[rel] + stat_stamp(st) for rel, _f, st in entries])
    memo_data = {}
    if memo and Path(memo).exists():
        try:
            memo_data = json.loads(Path(memo).read_text())
        except ValueError:
            memo_data = {}
    if stamp in memo_data:
        return dict(memo_data[stamp], stamp=stamp, from_memo=True)
    h = hashlib.sha256()
    for rel, full, st in entries:
        if os.path.islink(full):
            h.update(f"L {rel} {os.readlink(full)}\n".encode())
        else:
            h.update(f"F {rel} {st.st_size} {sha256_file(full)}\n".encode())
    result = {"sha256": h.hexdigest(), "files": len(entries), "roots": [str(r) for r in roots]}
    if memo:
        memo_data[stamp] = result
        _write_atomic(Path(memo), json.dumps(memo_data, indent=1).encode())
    return dict(result, stamp=stamp, from_memo=False)


def tool_identity(name, binary=None, tree=None, memo=None, extra=None):
    """The `tool` key component. `binary`: the executable whose SHA-256 identifies the
    tool. `tree`: a directory (or list) whose contents identify it (see tree_sha256).
    `extra`: further recorded identities (for example a published archive hash)."""
    ident = {"name": name}
    if binary:
        ident["binary_sha256"] = sha256_file(binary)
    if tree:
        ident["tree_sha256"] = tree_sha256(tree, memo)["sha256"]
    if extra:
        ident.update(extra)
    return ident


# ------------------------------------------------------------------ producer code

def python_source(text, qualname):
    """Source text of a top-level function, class, method (`Class.method`) or module-level
    assignment (`NAME`) in a Python module's text. Raises KeyError when absent."""
    tree = ast.parse(text)
    parts = qualname.split(".")
    body = tree.body
    node = None
    for depth, part in enumerate(parts):
        node = None
        for item in body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and item.name == part:
                node = item
            elif depth == 0 and isinstance(item, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == part for t in item.targets):
                node = item
        if node is None:
            raise KeyError(f"{qualname}: no {part!r} in the source")
        body = getattr(node, "body", [])
    segment = ast.get_source_segment(text, node)
    decorators = getattr(node, "decorator_list", [])
    if decorators:
        lines = text.splitlines()
        segment = "\n".join(lines[decorators[0].lineno - 1:node.lineno - 1]) + "\n" + segment
    return segment


_JAVA_MODIFIERS = r"(?:(?:public|private|protected|static|final|synchronized|abstract)\s+)*"
# A declaration, not a statement that names the identifier (return x; throw x;).
_NOT_STATEMENT = r"(?!(?:return|throw|else|case|new|yield|assert)\b)"


def java_method_source(text, name):
    """Source text of every declaration of the Java method `name` (all overloads, in file
    order, joined by newlines): each from its signature line through the matching closing
    brace. String and character literals and comments are skipped while braces are
    counted. Raises KeyError when absent."""
    found = list(re.finditer(r"(?m)^[ \t]*" + _JAVA_MODIFIERS + r"[\w<>\[\], ?.]+\s+" + re.escape(name) + r"\s*\(",
                             text))
    if not found:
        raise KeyError(f"java method {name!r} not found")
    return "\n".join(_java_body(text, m, name) for m in found)


def java_field_source(text, name):
    """Source text of every Java field or constant declaration named `name` (through its
    terminating semicolon, literals skipped). Raises KeyError when absent."""
    found = list(re.finditer(r"(?m)^[ \t]*" + _NOT_STATEMENT + _JAVA_MODIFIERS + r"[\w<>\[\], ?.]+\s+"
                             + re.escape(name) + r"\s*[=;]", text))
    if not found:
        raise KeyError(f"java field {name!r} not found")
    out = []
    for m in found:
        j, n, depth = m.end() - 1, len(text), 0
        while j < n:
            c = text[j]
            if c in "\"'":
                quote, j = c, j + 1
                while j < n and text[j] != quote:
                    j += 2 if text[j] == "\\" else 1
            elif c in "({":
                depth += 1
            elif c in ")}":
                depth -= 1
            elif c == ";" and depth <= 0:
                break
            j += 1
        out.append(text[m.start():j + 1])
    return "\n".join(out)


def java_fields(text):
    """Source text of every field declaration of the file's classes (lines at class-member
    indentation that declare a field), so a changed constant changes a producer that names
    `java-fields:`."""
    out = []
    for m in re.finditer(r"(?m)^\t" + _NOT_STATEMENT + r"(?:(?:public|private|protected|static|final|volatile|transient)\s+)*"
                         r"[\w<>\[\], ?.]+\s+(\w+)\s*[=;]", text):
        out.append(java_field_source(text, m.group(1)))
    return "\n".join(dict.fromkeys(out))


def _java_body(text, m, name):
    i = text.index("{", m.end())
    depth, j, n = 0, i, len(text)
    while j < n:
        c = text[j]
        if c in "\"'":
            quote, j = c, j + 1
            while j < n and text[j] != quote:
                j += 2 if text[j] == "\\" else 1
        elif text.startswith("//", j):
            j = text.find("\n", j)
            j = n if j < 0 else j
        elif text.startswith("/*", j):
            j = text.find("*/", j + 2)
            j = n if j < 0 else j + 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():j + 1]
        j += 1
    raise KeyError(f"java method {name!r}: unbalanced braces")


def code_part(text, selector):
    """One producer part. selector None: the whole file; "py:<qualname>": a Python
    definition; "java:<method>": every declaration of a Java method; "java-field:<name>":
    a Java field or constant; "java-fields:": every field declaration of the file."""
    if selector is None:
        return text
    kind, _, name = selector.partition(":")
    if kind == "py":
        return python_source(text, name)
    if kind == "java":
        return java_method_source(text, name)
    if kind == "java-field":
        return java_field_source(text, name)
    if kind == "java-fields":
        return java_fields(text)
    raise ValueError(f"unknown producer selector {selector!r}")


def git_reader(git_dir, commit, prefix="benchmarks/replay"):
    """read(rel) for producer(): the file as committed at `commit` in the repository
    `git_dir` (`git show <commit>:<prefix>/<rel>`). The text is the one that commit holds,
    so a producer hashed this way is verified against the commit, not taken from a tree
    whose origin is only claimed."""
    import posixpath
    import subprocess

    def read(rel):
        path = posixpath.normpath(f"{prefix}/{rel}")
        r = subprocess.run(["git", f"--git-dir={git_dir}", "show", f"{commit}:{path}"], capture_output=True)
        if r.returncode:
            raise KeyError(f"{commit}:{path}: {r.stderr.decode(errors='replace').strip()[:200]}")
        return r.stdout.decode("utf-8")
    return read


def verify_tree(specs, tree_read, commit_read):
    """Producer parts that differ between a harness tree and the commit it claims to be:
    [] when the tree holds the commit's code for every part."""
    a, b = producer(specs, read=tree_read), producer(specs, read=commit_read)
    return sorted(p for p in set(a["parts"]) | set(b["parts"]) if a["parts"].get(p) != b["parts"].get(p))


def producer(specs, root=None, read=None):
    """The `producer` key component: SHA-256 of each named part of the harness code that
    produces a tool's raw output, and of all parts together.

    specs: [(relative path, [selector, ...] or None for the whole file), ...]
    root:  directory the paths are relative to (default: this file's parent's parent)
    read:  optional function(relative path) -> text, to hash another revision (for example
           `git show <commit>:<path>`) without checking it out."""
    root = Path(root) if root else Path(__file__).resolve().parent.parent
    read = read or (lambda rel: (root / rel).read_text(encoding="utf-8"))
    parts = {}
    for rel, selectors in specs:
        text = read(rel)
        for selector in (selectors or [None]):
            label = rel if selector is None else f"{rel}::{selector}"
            parts[label] = hashlib.sha256(code_part(text, selector).encode("utf-8")).hexdigest()
    return {"sha256": digest(parts), "parts": parts}


# ------------------------------------------------------------------ keys and refusals

def make_key(tool, input_sha256, step, item, settings, producer_):
    """The key components and their SHA-256 (`key`). `item` names the one output within
    the step (a function address, a task, or "whole" for a whole-binary output)."""
    components = {"schema": SCHEMA, "tool": tool, "input_sha256": input_sha256, "step": step,
                  "item": item, "settings": settings, "producer": producer_}
    return {"key": digest(components), "components": components}


def diff_components(cached, now, prefix=""):
    """Leaf-level differences between two component dicts: [{component, cached, now}].
    The producer's per-part hashes are compared part by part."""
    out = []
    if isinstance(cached, dict) and isinstance(now, dict):
        for k in sorted(set(cached) | set(now), key=str):
            path = f"{prefix}.{k}" if prefix else str(k)
            if k not in cached:
                out.append({"component": path, "cached": "<absent>", "now": _short(now[k])})
            elif k not in now:
                out.append({"component": path, "cached": _short(cached[k]), "now": "<absent>"})
            elif cached[k] != now[k]:
                out.extend(diff_components(cached[k], now[k], path))
        return out
    return [{"component": prefix, "cached": _short(cached), "now": _short(now)}]


def _short(value, limit=300):
    text = value if isinstance(value, str) else canonical(value)
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} chars, sha256 {digest(text)[:16]})"


class CacheRefusal(Exception):
    """The cache holds no output for this key. `mismatches` names each component that
    differs from what is stored for the same slot (empty when the slot is empty)."""

    def __init__(self, reason, slot, key, mismatches=()):
        super().__init__(reason)
        self.reason = reason
        self.slot = slot
        self.key = key
        self.mismatches = list(mismatches)

    def record(self):
        return {"reason": self.reason, "slot": self.slot, "key": self.key, "mismatches": self.mismatches}


def _write_atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


class Cache:
    """A cache directory:

      objects/<k[:2]>/<key>.json.gz   {"key", "components", "slot", "payload", "provenance"}
      slots/<s[:2]>/<slot>.json       every key stored for one slot, with its components

    A slot is one logical item: (tool name, step, input SHA-256, item id), for example one
    function address of one binary. Modes:
      off      fetch() always produces; nothing is read, stored or logged
      record   fetch() always produces and stores (a timed step, which must run the tool)
      reuse    fetch() returns the stored payload; on refusal it produces and stores
      require  fetch() returns the stored payload; a refusal is raised to the caller
    """

    def __init__(self, root, mode="reuse", label=None, run=None):
        if mode not in MODES:
            raise ValueError(f"cache mode {mode!r} is not one of {MODES}")
        self.root = Path(root) if root else None
        self.mode = mode if root else "off"
        self.label = label
        # Which run stores (every stored object says where it came from): the caller's
        # `run`, else COMPETITOR_CACHE_RUN (the fast gate and run_gate.sh set it).
        self.run = run or os.environ.get("COMPETITOR_CACHE_RUN")
        self.events = []
        self.tools = {}
        self.producers = {}
        self.pending = None

    def defer(self):
        """Hold stores in memory until flush(): a timed step records outputs without
        writing files inside the timed region."""
        if self.pending is None:
            self.pending = []

    def flush(self):
        """Writes the deferred stores. A deferred key may be a function returning the key,
        so not even the key is computed inside the timed region."""
        pending, self.pending = self.pending or [], None
        for key, payload, provenance in pending:
            deferred = callable(key)
            key = key() if deferred else key
            self.store(key, payload, provenance)
            if deferred:  # fetch() logged the others when it deferred them
                self._log("stored", key, provenance=provenance)

    def record_deferred(self, key_fn, payload, provenance=None):
        """Keep an output produced by the caller, computing its key and writing it at
        flush() when defer() is in effect, else at once."""
        if self.pending is None:
            k = key_fn()
            self.store(k, payload, provenance)
            self._log("stored", k, provenance=provenance)
            return
        self.pending.append((key_fn, payload, provenance))

    # ---- paths
    @staticmethod
    def slot_of(components):
        return {"tool": components["tool"].get("name"), "step": components["step"],
                "input_sha256": components["input_sha256"], "item": components["item"]}

    def _object_path(self, key):
        return self.root / "objects" / key[:2] / f"{key}.json.gz"

    def _slot_path(self, slot):
        s = digest(slot)
        return self.root / "slots" / s[:2] / f"{s}.json"

    # ---- read and write
    def lookup(self, key):
        """(payload, provenance) stored for `key` (from make_key), else CacheRefusal. The
        provenance says where the stored output came from and carries `stored_unix`, when
        it was stored."""
        obj = self.lookup_object(key)
        return obj["payload"], dict(obj.get("provenance") or {}, stored_unix=obj.get("stored_unix"))

    def lookup_object(self, key):
        """The whole stored object for `key`, else CacheRefusal."""
        comps = key["components"]
        slot = self.slot_of(comps)
        path = self._object_path(key["key"])
        if path.exists():
            with gzip.open(path, "rt", encoding="utf-8") as f:
                obj = json.load(f)
            if obj.get("components") != comps:
                raise CacheRefusal("the stored object does not hold the components of its key", slot, key["key"],
                                   diff_components(obj.get("components") or {}, comps))
            return obj
        known = self._slot_entries(slot)
        if not known:
            raise CacheRefusal("not cached: no output is stored for this tool, step, input and item", slot, key["key"])
        latest = max(known.values(), key=lambda e: e.get("stored_unix", 0))
        mismatches = diff_components(latest["components"], comps)
        raise CacheRefusal(f"key mismatch: {len(known)} stored output(s) for this slot, none with this key",
                           slot, key["key"], mismatches)

    def _slot_entries(self, slot):
        path = self._slot_path(slot)
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text()).get("entries", {})
        except ValueError:
            return {}

    def store(self, key, payload, provenance=None):
        if self.pending is not None:
            self.pending.append((key, payload, provenance))
            return
        comps = key["components"]
        slot = self.slot_of(comps)
        prov = dict(provenance or {})
        prov.setdefault("stored_by", self.label)
        if self.run:
            prov.setdefault("run", self.run)
        obj = {"schema": SCHEMA, "key": key["key"], "components": comps, "slot": slot,
               "payload": payload, "provenance": prov, "stored_unix": time.time()}
        _write_atomic(self._object_path(key["key"]), gzip.compress(canonical(obj).encode("utf-8")))
        spath = self._slot_path(slot)
        spath.parent.mkdir(parents=True, exist_ok=True)
        with open(str(spath) + ".lock", "a") as lock:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX)
            entries = self._slot_entries(slot)
            entries[key["key"]] = {"components": comps, "stored_unix": obj["stored_unix"]}
            _write_atomic(spath, json.dumps({"slot": slot, "entries": entries}, indent=1).encode())

    # ---- the one call harness code makes
    def fetch(self, key, produce, provenance=None, keep=None):
        """The payload for `key`: stored, or produced by `produce()` (which runs the tool)
        according to the mode. Every outcome is logged with its components.

        keep: optional predicate on a produced payload. A payload it rejects (a timed-out
        or failed run: timing-dependent, not the tool's output) is returned but never
        stored, and logged as `not_stored`."""
        if self.mode == "off":
            return produce()
        if self.mode in ("reuse", "require"):
            try:
                payload, stored_prov = self.lookup(key)
                self._log("reused", key, provenance=stored_prov)
                return payload
            except CacheRefusal as refusal:
                self._log("refused", key, refusal=refusal.record())
                if self.mode == "require":
                    raise
        payload = produce()
        if keep is not None and not keep(payload):
            self._log("not_stored", key, provenance=dict(provenance or {},
                                                         why="rejected by keep(): timed out or failed, not reusable"))
            return payload
        self.store(key, payload, provenance)
        self._log("stored", key, provenance=provenance)
        return payload

    def _log(self, event, key, refusal=None, provenance=None):
        comps = key["components"]
        tool_ref = digest(comps["tool"])
        self.tools[tool_ref] = comps["tool"]
        self.producers[comps["producer"]["sha256"]] = comps["producer"]
        record = {"event": event, "step": comps["step"], "item": comps["item"], "key": key["key"],
                  "tool": tool_ref, "input_sha256": comps["input_sha256"], "settings": comps["settings"],
                  "producer": comps["producer"]["sha256"], "unix": round(time.time(), 3)}
        if refusal:
            record["refusal"] = refusal
        if provenance:
            record["provenance"] = provenance
        self.events.append(record)

    def proof(self):
        """Every lookup, refusal and store of this process, with every key component:
        tools and producers are listed once in full and referenced by hash."""
        counts = {}
        for e in self.events:
            counts.setdefault(e["step"], {}).setdefault(e["event"], 0)
            counts[e["step"]][e["event"]] += 1
        return {"schema": SCHEMA + "-proof", "cache": str(self.root), "mode": self.mode, "label": self.label,
                "key_rule": "key = sha256(canonical JSON of {schema, tool, input_sha256, step, item, settings, producer})",
                "counts": counts, "tools": self.tools, "producers": self.producers, "events": self.events}

    def write_proof(self, path):
        if self.pending:
            self.flush()
        if self.mode == "off" or not self.events:
            return None
        path = Path(path)
        data = json.dumps(self.proof(), indent=1).encode()
        _write_atomic(path, gzip.compress(data) if path.suffix == ".gz" else data)
        return path


def merge_proofs(proofs):
    """One proof record from several processes' proofs (for example a parallel run)."""
    out = {"schema": SCHEMA + "-proof", "caches": sorted({p.get("cache") for p in proofs if p.get("cache")}),
           "modes": sorted({p.get("mode") for p in proofs if p.get("mode")}),
           "key_rule": "key = sha256(canonical JSON of {schema, tool, input_sha256, step, item, settings, producer})",
           "counts": {}, "tools": {}, "producers": {}, "events": []}
    for p in proofs:
        out["tools"].update(p.get("tools") or {})
        out["producers"].update(p.get("producers") or {})
        for e in p.get("events") or []:
            e = dict(e, process=p.get("label"))
            out["events"].append(e)
            out["counts"].setdefault(e["step"], {}).setdefault(e["event"], 0)
            out["counts"][e["step"]][e["event"]] += 1
    out["events"].sort(key=lambda e: (e["step"], str(e["item"]), e["event"]))
    out["reuse_sources"] = reuse_sources(out["events"])
    return out


def source_label(provenance):
    """Where one stored output came from, in one line: the import it was seeded by (and
    the results directory), or the run that stored it."""
    p = provenance or {}
    if p.get("source"):
        origin = p.get("results") or p.get("baseline") or p.get("from") or ""
        if p.get("from") and not (p.get("results") or p.get("baseline")):
            origin = str(Path(str(p["from"])).parent)
        return f"{p['source']}: {origin}".rstrip(": ")
    if p.get("run"):
        return f"stored by run {p['run']}"
    if p.get("stored_by"):
        return f"stored by {str(p['stored_by']).split('.')[0]} (run not recorded)"
    return "origin not recorded (stored before provenance was kept)"


def reuse_sources(events):
    """{step: {source label: {"reused": n, "first_stored": iso, "last_stored": iso}}} over
    the reused events: where every cached competitor value of a run came from, and when it
    was stored."""
    out = {}
    for e in events:
        if e.get("event") != "reused":
            continue
        prov = e.get("provenance") or {}
        slot = out.setdefault(e["step"], {}).setdefault(source_label(prov), {"reused": 0, "first": None, "last": None})
        slot["reused"] += 1
        t = prov.get("stored_unix")
        if t:
            slot["first"] = t if slot["first"] is None else min(slot["first"], t)
            slot["last"] = t if slot["last"] is None else max(slot["last"], t)
    for step in out.values():
        for slot in step.values():
            for k in ("first", "last"):
                t = slot.pop(k)
                slot[k + "_stored"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t)) if t else None
    return out

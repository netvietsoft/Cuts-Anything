"""Borer's side of the competitor-output cache (../competitor-cache) for the Borer gate.

Every place a gate step asks Borer for something goes through this module when
COMPETITOR_CACHE names a cache directory:

  m1_sweep     borer_index()          `borer index` + `borer functions` (counts and timings)
  inventory    borer(cfg, "inventory", ...).functions(), pick_string()
  m4_quality   borer(cfg, "m4_quality", ...).decompile(address)
  m5 native    borer(cfg, "m5_native", ...).decompile(address); competitor replay results
               (native-replay/replay.py, replay_key())
  m5 fixture   fixture_capture()      capture_competitor.py borer (retained C and timing)
  m6_agent     cli(), borer(cfg, "m6_agent", ...).call()  (answers and Borer's own timings)

The code that starts Borer and reads its answer is unchanged (tools.Borer, tools.borer_cli,
m1_sweep.borer_index, inventory.pick_string, capture_competitor.py); this module wraps it.
Each key's producer component hashes exactly those functions, so a change to how Borer is
asked refuses every entry it produced.

COMPETITOR_CACHE_MODE: reuse (default), record, require or off. Timed steps (m1_sweep,
m6_agent) of the full gate always run Borer (record): their rows are Borer timings. With
BENCH_FAST=1 (the fast gate) every step reuses. Each process writes its proof record to
$BENCH_OUT/raw/competitor-cache/<step>.<pid>.json at exit.

`python3 borer_cache.py seed ...` imports a finished gate's Borer outputs (see --help)."""
import argparse
import atexit
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parent
sys.path.insert(0, str(REPLAY / "competitor-cache"))

import competitor_cache as CC  # noqa: E402
from common import read_json, sha256_file, write_json  # noqa: E402
from mcpclient import McpError  # noqa: E402

ENV_ROOT, ENV_MODE = "COMPETITOR_CACHE", "COMPETITOR_CACHE_MODE"
TIMING_STEPS = {"m1_sweep", "m6_agent"}
BORER_ALL = 1000000  # tools.BORER_ALL
STATE_INDEXED = "the index cache `borer index` (metric 1) leaves in the state directory"
STATE_FRESH = "a new empty state directory"

_MCP = [("borer-compare/mcpclient.py", None),
        ("borer-compare/tools.py", ["py:Borer.__init__", "py:Borer.call"]),
        ("borer-compare/common.py", ["py:Config.borer_env"])]
# The code that brings a server started for a refused request to the state its key names:
# the earlier requests of the session, and the metric 1 index in the state directory. An
# output Borer gave in the gate's own session (a seeded one) was produced without it, so a
# lookup accepts either producer (KIND and KIND + SESSION_REPLAY); an output produced
# through CachedBorer.real is stored under KIND + SESSION_REPLAY, so a change to this code
# refuses exactly those.
SESSION_REPLAY = [("borer-compare/borer_cache.py", ["py:CachedBorer.real", "py:CachedBorer._catch_up",
                                                    "py:ensure_index", "py:has_index", "py:decompile_request"])]
PRODUCERS = {
    "m1_sweep.borer_index": [("borer-compare/m1_sweep.py", ["py:borer_index"]),
                             ("borer-compare/common.py", ["py:run_measured", "py:strip", "py:tree_bytes",
                                                          "py:loadavg", "py:Config.borer_env"])],
    "inventory.functions": _MCP + [("borer-compare/tools.py", ["py:Borer.functions", "py:FUNCTION_ROW"])],
    "inventory.pick_string": _MCP + [("borer-compare/inventory.py", ["py:pick_string"])],
    "decompile": _MCP + [("borer-compare/tools.py", ["py:Borer.decompile", "py:BORER_ALL"])],
    "mcp": _MCP,
    # Every m6 CLI answer of an indexed state goes through ensure_index (a no-op when the
    # metric 1 index is there, as in the full gate).
    "cli": [("borer-compare/tools.py", ["py:borer_cli"]),
            ("borer-compare/common.py", ["py:run_measured", "py:Config.borer_env"]),
            ("borer-compare/borer_cache.py", ["py:ensure_index", "py:has_index"])],
    "m5_fixture.capture": [("aarch64-whole/capture_competitor.py", None),
                           ("aarch64-whole/competitor_mcp.py", None),
                           ("borer-compare/m5_replay.py", ["py:step"])],
}

_IDENTITY = {}
_CACHES = {}
_INPUTS = {}


# ------------------------------------------------------------------ components

def identity(binary):
    """Borer's `tool` component: the SHA-256 of the binary under BORER_BIN."""
    binary = str(binary)
    if binary not in _IDENTITY:
        _IDENTITY[binary] = CC.tool_identity("borer", binary=binary)
    return _IDENTITY[binary]


def producer_for(kind, read=None):
    if kind.endswith("+session"):
        return CC.producer(PRODUCERS[kind[:-len("+session")]] + SESSION_REPLAY, root=REPLAY, read=read)
    return CC.producer(PRODUCERS[kind], root=REPLAY, read=read)


_PRODUCED = {}


def _producer(kind):
    if kind not in _PRODUCED:
        _PRODUCED[kind] = producer_for(kind)
    return _PRODUCED[kind]


# ------------------------------------------------------------------ the indexed state

def has_index(state):
    """True when a Borer state directory holds an index (`borer index` writes
    cache/borer/index/<hash>.pcidx under XDG_CACHE_HOME)."""
    return any((Path(state) / "cache").rglob("*.pcidx")) if (Path(state) / "cache").exists() else False


def ensure_index(cfg, state, path):
    """Makes `state` the state STATE_INDEXED names before Borer runs for real on it: in the
    full gate metric 1 left the index there (no-op); in the fast gate metric 1's index came
    from the cache, so `borer index <input>` runs here first, untimed and unrecorded.
    Returns what was done, for the stored output's provenance."""
    if has_index(state):
        return "the state directory already held a Borer index"
    import tools
    run = tools.borer_cli(cfg, cfg.borer_env(state), "index", str(path), timeout=cfg.sweep_budget_s)
    if run.get("timed_out") or run.get("exit_code") not in (0, None) or not has_index(state):
        raise McpError(f"borer index did not leave an index in {state}: exit {run.get('exit_code')}, "
                       f"{(run.get('stderr') or '')[-200:]}")
    return "borer index ran in the state directory first (borer_cache.ensure_index)"


def input_sha256(cfg, path):
    """SHA-256 of a corpus file: manifest.json's value when the manifest of this run lists
    the path (manifest.py hashed it at the start), else hashed now."""
    path = str(path)
    if path not in _INPUTS:
        try:
            rows = read_json(cfg.out / "manifest.json")["corpus"]
            found = {str(r.get("path")): r.get("sha256") for r in rows}
        except (OSError, ValueError, KeyError):
            found = {}
        _INPUTS[path] = found.get(path) or sha256_file(path)
    return _INPUTS[path]


def placeholder(arg, path):
    """An argv element with the corpus path replaced by <input>."""
    arg = str(arg)
    return "<input>" if arg == str(path) else arg


# Settings builders: one per kind of Borer request, shared by the live lookups and by
# `seed`, so a seeded entry has exactly the key a gate run computes.

def settings_index(budget_s):
    return {"argv": [["index", "<input>"], ["functions", "<input>", "", "0", "1"]], "budget_s": float(budget_s),
            "env": "BORER_NO_UPDATE_CHECK=1, LC_ALL=C, XDG_*_HOME and HOME in a new state directory",
            "result": "m1_sweep.borer_index's record: counts, panics, the index process's wall/CPU/RSS, disk"}


def session(history):
    """Where a request sits in its MCP session. Borer's answers end with a comment line
    `# evidence: <n>-<hash>` whose <n> counts the session's requests, so the same request
    prints a different line at another point of a session: the key names the position and
    the requests before it, and a refused request is answered by a server that is first
    given those same requests (CachedBorer.real)."""
    return {"position": len(history), "earlier_requests_sha256": CC.digest(history)}


def timeouts(call_timeout_s, request_timeout_s=None):
    """The MCP time limits a request meets (tools.Borer): load_binary waits
    max(CALL_TIMEOUT_S, 600) s, a request its own limit or CALL_TIMEOUT_S. A request that
    exceeds its limit fails and restarts the session, so the limit is part of the key."""
    return {"request_timeout_s": float(request_timeout_s or call_timeout_s),
            "load_binary_timeout_s": float(max(call_timeout_s, 600))}


def settings_mcp(tool, arguments, history, call_timeout_s, request_timeout_s=None, state=STATE_INDEXED):
    return {"route": "stdio MCP (`borer` with no arguments), after load_binary of <input>", "tool": tool,
            "arguments": arguments, "state": state, "session": session(history),
            **timeouts(call_timeout_s, request_timeout_s)}


def settings_functions(call_timeout_s, history=()):
    return settings_mcp("functions", {"limit": 300, "offset": "0, 300, ... until a short page"}, list(history),
                        call_timeout_s, 600)


def settings_decompile(address, call_timeout_s, history=()):
    return settings_mcp("decompile", {"address": address, "limit": BORER_ALL}, list(history), call_timeout_s)


def decompile_request(address):
    """One decompile request as a session history entry."""
    return ["decompile", {"address": address}]


def settings_pick_string(addresses, call_timeout_s):
    return {"addresses": list(addresses[:120]), "rule": "inventory.pick_string: the first of these whose "
            "function_strings lists a plain ASCII string of 8..40 characters that the file contains", **timeouts(call_timeout_s)}


def settings_cli(args, path, state, timeout_s):
    return {"route": "CLI", "argv": [placeholder(a, path) for a in args], "state": state, "timeout_s": float(timeout_s)}


def fixture_argv(argv):
    """The capture's argv without its pinning and interpreter, the replay scripts' path as
    <replay>/...: what identifies the request, not where it ran."""
    out, skip = [], 0
    for a in (str(x) for x in argv):
        if skip:
            skip -= 1
            continue
        if a == "taskset":
            skip = 2  # "-c" and the CPU list
            continue
        if Path(a).name.startswith("python"):
            continue
        out.append("<replay>/" + a.split("/benchmarks/replay/", 1)[1] if "/benchmarks/replay/" in a else a)
    return out


def settings_fixture(argv):
    return {"argv": fixture_argv(argv), "env": "BORER_NO_UPDATE_CHECK=1; REPLAY, SPECIMEN as m5_replay sets them",
            "result": "the capture directory (retained.c, evidence.json, mcp.err) and the timing line"}


def key(cfg_or_tool, input_sha, step, item, settings, kind):
    tool = cfg_or_tool if isinstance(cfg_or_tool, dict) else identity(cfg_or_tool.borer)
    return CC.make_key(tool, input_sha, step, item, settings, _producer(kind))


# ------------------------------------------------------------------ the cache of a step

def mode_for(step):
    root = os.environ.get(ENV_ROOT)
    if not root:
        return None, "off"
    mode = os.environ.get(ENV_MODE, "reuse")
    if step in TIMING_STEPS and os.environ.get("BENCH_FAST") != "1" and mode != "off":
        mode = "record"  # a timed row of the full gate: Borer runs, its output is recorded
    return root, mode


def cache_for(cfg, step):
    """The process's cache for one gate step; its proof is written at exit."""
    if step not in _CACHES:
        root, mode = mode_for(step)
        cache = CC.Cache(root, mode=mode, label=f"{step}.{os.getpid()}")
        if mode == "record" and step in TIMING_STEPS:
            cache.defer()  # no cache writes inside a timed Borer call; flushed at exit
        _CACHES[step] = cache
        if cache.mode != "off":
            out = Path(cfg.out) / "raw" / "competitor-cache" / f"{step}.{os.getpid()}.json"
            atexit.register(cache.write_proof, out)  # flushes deferred stores first
    return _CACHES[step]


def enabled(cfg, step):
    return cache_for(cfg, step).mode != "off"


def _fetch(cfg, step, k, produce, provenance=None, keep=None, also=()):
    """cache.fetch for one Borer request. `also`: further keys an equally valid stored
    output may be under (the same request under the gate's own-session producer); the
    first is tried first and is the one a produced output is stored under."""
    cache = cache_for(cfg, step)
    if cache.mode in ("reuse", "require"):
        for alt in also:
            try:
                payload, prov = cache.lookup(alt)
            except CC.CacheRefusal:
                continue
            cache._log("reused", alt, provenance=prov)
            return payload
    return cache.fetch(k, produce, provenance, keep=keep)


class _NotStored(Exception):
    def __init__(self, payload):
        super().__init__("not stored")
        self.payload = payload


# ------------------------------------------------------------------ wrappers

def borer_index(cfg, row, work):
    """m1_sweep.borer_index through the cache. A record that did not complete (timeout,
    failure) is returned but never stored."""
    import m1_sweep
    k = key(cfg, input_sha256(cfg, row["path"]), "m1_sweep.borer_index", "whole",
            settings_index(cfg.sweep_budget_s), "m1_sweep.borer_index")
    result = _fetch(cfg, "m1_sweep", k, lambda: m1_sweep.borer_index(cfg, row, work),
                    {"cpus": cfg.sweep_cpus}, keep=lambda r: r.get("status") == "complete")
    if enabled(cfg, "m1_sweep"):
        result = dict(result, competitor_cache={"key": k["key"], "event": cache_for(cfg, "m1_sweep").events[-1]["event"]})
    return result


class _Idle:
    """Stands in for the MCP process of a server that was never started."""

    class proc:  # noqa: N801
        @staticmethod
        def poll():
            return None


class CachedBorer:
    """tools.Borer with every answer taken from the cache when it holds it. The server is
    started (and load_binary sent) only when a request is refused; it is then first given
    every earlier request of this session, so its state is the one the key names."""

    def __init__(self, cfg, step, state, path, stderr_path=None, state_label=STATE_INDEXED):
        self.cfg, self.step, self.state, self.path = cfg, step, state, path
        self.stderr_path, self.state_label = stderr_path, state_label
        self._real = None
        self._seen = 0  # how many of self.history the real server has been given
        self.prepared = None
        self.input = input_sha256(cfg, path)
        self.history = []

    def real(self):
        """The real server, given every earlier request of this session it has not seen,
        so its state is the one the next request's key names (position and earlier
        requests). Requests answered from the cache in between are given to it too."""
        if self._real is None:
            import tools
            if self.state_label == STATE_INDEXED:
                self.prepared = ensure_index(self.cfg, self.state, self.path)
            self._real = tools.Borer(self.cfg, self.state, self.path, stderr_path=self.stderr_path)
        self._catch_up()
        return self._real

    def _catch_up(self):
        while self._seen < len(self.history):
            method, args = self.history[self._seen]
            if method == "decompile":
                self._real.decompile(args["address"])
            elif method == "functions":
                self._real.functions()
            else:
                self._real.call(method, **args)
            self._seen += 1

    def _ask(self, request, key_fn, produce):
        cache = cache_for(self.cfg, self.step)
        try:
            if cache.mode == "record" and cache.pending is not None:
                # A timed step of the full gate (m6's live MCP rows): only Borer's answer is
                # inside the caller's timer; the key is built and stored at exit. The gate's
                # own session: the plain producer.
                payload = produce()
                history = list(self.history)
                cache.record_deferred(lambda: key_fn(history, False), payload)
                return payload
            # Answered by this session's server when one runs; a server started for a
            # refused request is brought to this point first (real()), so the output is
            # stored under the producer that includes that code.
            provenance = {"session": "a server started for a refused request, given the session's earlier "
                                     "requests first (CachedBorer.real)"}

            def produced():
                payload = produce()
                provenance["state"] = self.prepared  # filled when real() prepared the state
                return payload
            return _fetch(self.cfg, self.step, key_fn(self.history, True), produced, provenance=provenance,
                          also=[key_fn(self.history, False)])
        finally:
            self.history.append(request)

    def _live(self, fn):
        """Runs the current request on the real server, after real() caught it up: the
        server has then seen every request of the session including this one."""
        server = self.real()
        try:
            return fn(server)
        finally:
            self._seen = len(self.history) + 1

    @property
    def mcp(self):
        return self._real.mcp if self._real else _Idle

    @property
    def summary(self):
        return self.real().summary

    @staticmethod
    def _kind(kind, replayed):
        return kind + "+session" if replayed else kind

    def call(self, tool, _timeout=None, **arguments):
        args = {k: placeholder(v, self.path) for k, v in arguments.items()}
        timeout = self.cfg.call_timeout_s

        def key_fn(history, replayed):
            return key(self.cfg, self.input, f"{self.step}.mcp", f"{len(history)} {tool} {CC.canonical(args)}"[:240],
                       settings_mcp(tool, args, history, timeout, _timeout, self.state_label),
                       self._kind("mcp", replayed))
        return self._ask([tool, arguments], key_fn,
                         lambda: self._live(lambda s: s.call(tool, _timeout=_timeout, **arguments)))

    def decompile(self, address):
        def key_fn(history, replayed):
            return key(self.cfg, self.input, f"{self.step}.decompile", address,
                       settings_decompile(address, self.cfg.call_timeout_s, history), self._kind("decompile", replayed))
        return self._ask(decompile_request(address), key_fn, lambda: self._live(lambda s: s.decompile(address)))

    def functions(self):
        def key_fn(history, replayed):
            return key(self.cfg, self.input, f"{self.step}.functions", "whole",
                       settings_functions(self.cfg.call_timeout_s, history),
                       self._kind("inventory.functions", replayed))
        rows, header = self._ask(["functions", {}], key_fn, lambda: self._live(lambda s: list(s.functions())))
        return rows, header

    def close(self):
        return self._real.close() if self._real else {"server": "not started: every answer came from the cache"}


def borer(cfg, step, state, path, stderr_path=None):
    """A Borer MCP client for a gate step: tools.Borer when the cache is off."""
    if not enabled(cfg, step):
        import tools
        return tools.Borer(cfg, state, path, stderr_path=stderr_path)
    return CachedBorer(cfg, step, state, path, stderr_path)


def pick_string(cfg, b, sample, path):
    """inventory.pick_string through the cache (keyed by the sampled addresses it reads)."""
    import inventory
    if not enabled(cfg, "inventory"):
        return inventory.pick_string(b, sample, path)
    sha = input_sha256(cfg, path)
    settings = settings_pick_string(sample, cfg.call_timeout_s)
    k = key(cfg, sha, "inventory.pick_string", "whole", settings, "inventory.pick_string+session")
    plain = key(cfg, sha, "inventory.pick_string", "whole", settings, "inventory.pick_string")
    return _fetch(cfg, "inventory", k, lambda: inventory.pick_string(b, sample, path), also=[plain])


def cli(cfg, step, env, *args, state, timeout=None):
    """tools.borer_cli through the cache. `state` says which state directory env points at
    (STATE_INDEXED or STATE_FRESH). A run that timed out is returned but never stored."""
    import tools
    if not enabled(cfg, step):
        return tools.borer_cli(cfg, env, *args, timeout=timeout)
    path = args[1] if len(args) > 1 else ""  # every Borer subcommand the gate runs takes the file second
    settings = settings_cli(args, path, state, timeout or cfg.call_timeout_s)
    k = key(cfg, input_sha256(cfg, path), f"{step}.cli", f"{state[:5]} {' '.join(settings['argv'])}"[:240],
            settings, "cli")
    provenance = {"cpu": cfg.cpu}

    def produce():
        if state == STATE_INDEXED:
            # The state the key names: the metric 1 index (built here when the fast gate
            # took metric 1 from the cache), so `indexed` answers never run on an empty state.
            provenance["state"] = ensure_index(cfg, Path(env["XDG_CACHE_HOME"]).parent, path)
        return tools.borer_cli(cfg, env, *args, timeout=timeout)
    return _fetch(cfg, step, k, produce, provenance, keep=lambda run: not run.get("timed_out"))


def fixture_capture(cfg, steps, argv, work, run_step, fixture_sha256, replay_root):
    """The m5 fixture's `capture_competitor.py borer borer/trial-1` through the cache. On
    reuse the capture directory and the timing file are restored and the stored step
    record is appended to `steps`. Returns True when the capture is there. The producer
    is hashed from the replay scripts that run (`replay_root`, CUTS_SRC's when set)."""
    if not enabled(cfg, "m5_replay"):
        return run_step()
    prod = CC.producer(PRODUCERS["m5_fixture.capture"], root=replay_root)
    k = CC.make_key(identity(cfg.borer), fixture_sha256, "m5_fixture.capture", "borer", settings_fixture(argv), prod)
    trial = work / "borer" / "trial-1"

    def produce():
        if not run_step():
            raise _NotStored(None)
        return {"files": {str(p.relative_to(trial)): p.read_text(errors="replace") for p in sorted(trial.rglob("*"))
                          if p.is_file() and "cache" not in p.relative_to(trial).parts},
                "timing": (work / "borer" / "trial-1.timing").read_text(), "step": steps[-1]}
    cache = cache_for(cfg, "m5_replay")
    try:
        payload = cache.fetch(k, produce, {"cpu": cfg.cpu})
    except _NotStored:
        return False
    if cache.events[-1]["event"] == "reused":
        trial.mkdir(parents=True, exist_ok=True)
        for rel_path, text in payload["files"].items():
            (trial / rel_path).parent.mkdir(parents=True, exist_ok=True)
            (trial / rel_path).write_text(text)
        (work / "borer" / "trial-1.timing").write_text(payload["timing"])
        steps.append(dict(payload["step"], competitor_cache={"key": k["key"], "event": "reused"}))
    return True


# ------------------------------------------------------------------ seed from a finished gate

def seed(args):
    """Imports the Borer outputs a finished gate run recorded into the cache, under the
    keys a gate run computes: the Borer binary must hash to the run's manifest value, each
    corpus file is keyed by the manifest's SHA-256, and each producer is hashed from the
    code of the harness commit that ran: the manifest's recorded source commit read from
    the repository (--git-dir), or a tree (--harness-src) checked against that commit.
    A tree that cannot be checked is refused unless --unverified-harness says to accept it
    (the report and every stored entry then say so)."""
    baseline = Path(args.baseline)
    manifest = read_json(baseline / "manifest.json")
    targets = read_json(baseline / "targets.json")
    if not args.borer:
        raise SystemExit("seed refused: no Borer binary to check against the baseline's manifest "
                         "(pass --borer or set BORER_BIN)")
    commit = args.harness_commit or (manifest.get("tools", {}).get("cuts") or {}).get("source_commit")
    report = {"baseline": str(baseline), "harness_src": args.harness_src, "harness_commit": commit,
              "git_dir": args.git_dir, "steps": {}, "refused": [], "not_seedable": []}
    tool = CC.tool_identity("borer", binary=args.borer)
    if tool["binary_sha256"] != manifest["tools"]["borer"]["sha256"]:
        raise SystemExit(f"seed refused: {args.borer} hashes to {tool['binary_sha256']}, the baseline ran "
                         f"{manifest['tools']['borer']['sha256']}")
    read, verified = harness_reader(args, commit, [s for k in SEEDED for s in PRODUCERS[k]], report)
    # A producer whose code differs between the harness that ran and this checkout is
    # still seeded under the harness's hash, so every later lookup refuses it (and says so).
    producers = {}
    for kind in SEEDED:
        then, now = producer_for(kind, read), producer_for(kind)
        producers[kind] = then
        if then != now:
            report["refused"].append({"producer": kind, "differs": [p for p in then["parts"]
                                                                   if then["parts"][p] != now["parts"].get(p)]})
    cache = CC.Cache(args.cache, mode="record", label="seed")
    conditions = manifest["conditions"]
    # The batch 6 manifest does not record CALL_TIMEOUT_S; run_gate.sh does not set it, so
    # the Config default ran. Later manifests record it (manifest.py).
    call_timeout_s = float(conditions.get("call_timeout_s") or args.call_timeout_s)
    report["call_timeout_s"] = {"value": call_timeout_s,
                                "from": "manifest" if conditions.get("call_timeout_s") else
                                "--call-timeout-s (the manifest records none; the Config default)"}

    seen = {}
    report["conflicts"] = []

    def put(step, kind, input_sha, item, settings, payload, origin):
        k = CC.make_key(tool, input_sha, step, item, settings, producers[kind])
        if k["key"] in seen:
            if seen[k["key"]][0] != CC.digest(payload):
                report["conflicts"].append({"step": step, "item": item, "first": seen[k["key"]][1], "then": origin})
            return  # the same output from two sources: stored once
        seen[k["key"]] = (CC.digest(payload), origin)
        cache.store(k, payload, {"source": "seeded from a finished gate run", "baseline": str(baseline),
                                 "from": origin, "harness_commit": commit, "harness_verified": verified})
        report["steps"][step] = report["steps"].get(step, 0) + 1

    for row in manifest["corpus"]:
        name, sha = row["name"], row["sha256"]
        m1 = baseline / "raw" / "m1-sweep" / f"{name}.borer.json"
        if m1.exists() and read_json(m1).get("status") == "complete":
            put("m1_sweep.borer_index", "m1_sweep.borer_index", sha, "whole",
                settings_index(conditions["sweep_budget_s"]), read_json(m1), str(m1))
        inv = baseline / "raw" / "inventory" / f"{name}.json.gz"
        info = targets.get(name) or {}
        if inv.exists():
            put("inventory.functions", "inventory.functions", sha, "whole", settings_functions(call_timeout_s),
                [read_json(inv)["borer"], info.get("borer_header", "")], str(inv))
        if info.get("sample") is not None and "string" in info:
            put("inventory.pick_string", "inventory.pick_string", sha, "whole",
                settings_pick_string(info["sample"], call_timeout_s), info["string"], str(baseline / "targets.json"))
        # Metric 4 asks one session for the sample in sample order; texts.json.gz keeps it.
        texts = baseline / "raw" / "m4-quality" / f"{name}.texts.json.gz"
        if texts.exists():
            data = read_json(texts)
            if list(data) != list(info.get("sample") or []):
                report["refused"].append({"binary": name, "step": "m4_quality.decompile",
                                          "why": "texts are not in the sample's order: the session positions are unknown"})
            elif any(t.get("borer") == [] for t in data.values()):
                report["refused"].append({"binary": name, "step": "m4_quality.decompile",
                                          "why": "an empty Borer text (an error) restarts the session"})
            else:
                history = []
                for address, t in data.items():
                    put("m4_quality.decompile", "decompile", sha, address, settings_decompile(address, call_timeout_s, history),
                        t["borer"], str(texts))
                    history.append(decompile_request(address))
        # The native replay asks one session per seed for that seed's sample in order.
        for directory in args.replay_texts or []:
            path = Path(directory) / name / "texts.json.gz"
            if not path.exists():
                continue
            data = read_json(path)
            order = list(data)
            seed_of = {s: a for s, a in replay_samples(baseline, row, args.seeds).items() if a == order}
            if not seed_of or any((t.get("errors") or {}).get("borer") for t in data.values()):
                report["refused"].append({"binary": name, "step": "m5_native.decompile", "from": str(path),
                                          "why": "not one seed's sample in order, or a Borer error restarted the session"})
                continue
            history = []
            for address, t in data.items():
                put("m5_native.decompile", "decompile", sha, address, settings_decompile(address, call_timeout_s, history),
                    t["borer"], str(path))
                history.append(decompile_request(address))
    replay = baseline / "raw" / "m5-replay" / "replay.json"
    if args.fixture_work and replay.exists():
        result = read_json(replay)
        work = Path(args.fixture_work)
        trial = work / "borer" / "trial-1"
        record = next((s for s in result.get("steps", []) if s.get("step") == "borer capture"), None)
        if record and record.get("exit_code") == 0 and trial.exists():
            payload = {"files": {str(p.relative_to(trial)): p.read_text(errors="replace") for p in sorted(trial.rglob("*"))
                                 if p.is_file() and "cache" not in p.relative_to(trial).parts},
                       "timing": (work / "borer" / "trial-1.timing").read_text(), "step": record}
            put("m5_fixture.capture", "m5_fixture.capture", result["fixture_sha256"], "borer",
                settings_fixture(record["argv"]), payload, str(trial))
    report["not_seedable"].append("m6_agent: the gate stores only the first 300 characters of Borer's answers "
                                  "(answer_head), not the full answers the checks read; the first fast gate run "
                                  "records them by running Borer once per request")
    report["cache_events"] = len(cache.events)
    print(json.dumps(report, indent=1))
    if args.report:
        write_json(args.report, report)


# The kinds a finished gate's files can seed (m6's answers are only stored as heads).
SEEDED = ("m1_sweep.borer_index", "inventory.functions", "inventory.pick_string", "decompile", "m5_fixture.capture")


def harness_reader(args, commit, specs, report):
    """(read, verified) for hashing the producers of the harness that ran. With --git-dir
    the code is read from the recorded commit itself; a --harness-src tree given as well is
    checked part by part against it, and a difference refuses the seed. A tree with no
    repository to check it against is refused unless --unverified-harness."""
    tree_read = None
    if args.harness_src:
        src = Path(args.harness_src) / "benchmarks" / "replay"
        tree_read = lambda rel: (src / rel).read_text(encoding="utf-8")  # noqa: E731
    if args.git_dir:
        if not commit:
            raise SystemExit("seed refused: the manifest records no source commit; pass --harness-commit")
        commit_read = CC.git_reader(args.git_dir, commit)
        if tree_read:
            differs = CC.verify_tree(specs, tree_read, commit_read)
            report["harness_tree_check"] = {"tree": args.harness_src, "commit": commit, "differs": differs}
            if differs:
                print(json.dumps(report, indent=1))
                raise SystemExit(f"seed refused: {args.harness_src} is not commit {commit}: {differs[:6]}")
        return commit_read, f"read from commit {commit}"
    if tree_read and args.unverified_harness:
        report["harness_tree_check"] = {"tree": args.harness_src, "verified": False,
                                        "why": "no --git-dir: the tree was accepted as the harness on the caller's word"}
        return tree_read, False
    raise SystemExit("seed refused: pass --git-dir (the producers are then read from the manifest's commit, and "
                     "a --harness-src tree is checked against it), or --harness-src with --unverified-harness")


def replay_samples(baseline, row, seeds):
    """{seed: the native replay's sample, in order} as sample.draw picks it from the run's
    inventory."""
    sys.path.insert(0, str(REPLAY / "native-replay"))
    import sample as S
    from image import Image

    class _Cfg:
        out = Path(baseline)
    image = Image(row["path"])
    return {seed: S.draw(_Cfg, image, row["name"], 100, seed)[0] for seed in seeds}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("seed", help="import a finished gate run's Borer outputs into the cache")
    s.add_argument("--cache", required=True)
    s.add_argument("--baseline", required=True, help="results directory of the gate run (borer-compare-batch<N>)")
    s.add_argument("--harness-src", help="source tree of the harness commit that ran it (checked against the "
                                         "commit with --git-dir)")
    s.add_argument("--git-dir", help="the cuts repository's .git: producers are read from the harness commit")
    s.add_argument("--harness-commit", help="the harness commit (default: the manifest's cuts source_commit)")
    s.add_argument("--unverified-harness", action="store_true",
                   help="accept --harness-src without checking it against the commit (recorded as unverified)")
    s.add_argument("--call-timeout-s", type=float, default=120.0,
                   help="CALL_TIMEOUT_S of the run when its manifest records none (the Config default)")
    s.add_argument("--borer", default=os.environ.get("BORER_BIN"), help="the Borer binary (must match the manifest)")
    s.add_argument("--replay-texts", action="append",
                   help="a native-replay work directory holding <binary>/texts.json.gz (repeat per seed)")
    s.add_argument("--fixture-work", help="the run's behaviour-replay work directory (borer/trial-1)")
    s.add_argument("--seeds", type=lambda t: [int(x) for x in t.split(",")], default=[20261119, 20261120],
                   help="the native replay seeds of the run")
    s.add_argument("--report")
    args = parser.parse_args()
    if args.command == "seed":
        seed(args)


if __name__ == "__main__":
    main()

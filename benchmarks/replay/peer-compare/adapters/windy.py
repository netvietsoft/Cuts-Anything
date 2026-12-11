"""Adapter for windy (https://github.com/morcoan/windy-public), an agent-first static
Windows PE / minidump MCP server ("Evidence Query VM v3").

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux.
The host paths default to cuts-bench under the current user's home directory and
can be set with PEER_ROOT and BENCH_CORPUS.

Build (commit 1f927e0, windy 0.3.2): `cargo fetch --locked` in the network sandbox, then
`cargo build --release --offline --locked` in the offline sandbox (Rust 1.100.0, default
features; `beta` and `gclsd-archive` off; `/etc/alternatives` read-only plus CC=gcc and
the gcc linker so `ring` compiles). Only the `windy` package is built (not
eval/agent-bench). The README says MSVC is required, but it builds and runs on Linux.

What windy offers headlessly:
- `windy serve-mcp --bind 127.0.0.1:PORT`: streamable-HTTP MCP (rmcp) with exactly six
  public tools: windy_status, investigation_start, investigation_step, evidence_read,
  change_commit, target_close. Every other operator (decompile_function, list_functions,
  xrefs, search, ...) is private: a non-test build answers UNKNOWN_TOOL. Work happens
  through server-issued opaque action tickets. The server binds loopback inside the
  sandbox's own network namespace, so `windy_session.py` (mounted read-only at /adapter)
  drives it from inside the same sandbox.
- CLI: `windy --data-dir D doctor --open FILE` runs the full project open (PE parse,
  function discovery, instruction index) and prints the function count. This is the only
  CLI path to whole-binary analysis. (`bench sketch --pe` streams compact sketches only.)
  No CLI decompile, listing, xrefs or search.
- No pseudocode reaches a client. The closest thing is the `agent_text` of a function's
  evidence card: annotated disassembly per basic block with a `fn FUN_x(arg1: ...)`
  signature line. It is returned as `disassembly` (`text` stays None). The native
  decompiler exists in the source but is reachable only by private tools.
- Persistence: under the data dir (WINDY_HOME / --data-dir, here /out/home/<binary>) windy
  keeps only a small SHA-keyed catalog and path-hash cache (hundreds of bytes to tens of KB).
  The full project (functions, CFGs, evidence) is rebuilt in memory by every fresh process.
- Public symbol download is on by default; every call sets WINDY_SYMBOL_DOWNLOAD=never
  (the sandbox has no network anyway).
- PE only: ELF and Mach-O fail with "DOS header is malformed", so 3 of the 8 corpus files
  load (pe-x64-notepad.exe, pe-x64-ntdll.dll, pe-x64-shell32.dll).

How the adapter reaches function-level answers through the public surface:
- Opening: investigation_start(path, intent "dump") plus its `__poll_open` continuation
  steps. For a PE below windy's bounded-pipeline thresholds (512 MiB image, 64 MiB code),
  the "dump" intent promotes the target to a full project (an ordinary "locate" question
  stays on compact sketches). `open_calls` counts these requests (2-3).
- A get_function_evidence ticket: investigation_start(target_id, "trace", "which function
  calls others") returns "verify candidate" tickets for the top-ranked sketches.
  investigation_step merges `inputs` into the ticket's bound arguments (documented
  "inputs" field; the server does not restrict keys), so the adapter passes
  {va, include_agent_text, max_agent_instructions, max_items} to read the evidence card of
  any function entry. This retargeting is the adapter's use of the protocol, not a flow
  the server suggests by itself (`retargeted_ticket: True`).
- Evidence cards above the 8 KiB inline ceiling come back as artifacts and are paged with
  evidence_read (each page counts as a call).
- `find_by_address` uses investigation_start(path, "locate", "function at ADDR"). Sketch
  ranking treats a hex address as a hard constraint that matches only an exact function
  entry; an interior address gets "no matching sketch".
- Names, strings, full listing: no public operation. find_by_name, find_by_string and
  list_functions are unsupported.
- xrefs/callers come from the evidence card's `callers` list (call sites with the
  caller's name, at most 64 = max_items). Callers are entry addresses parsed from
  `FUN_<hex>` names; other names are kept unresolved in last_cost(). Only direct calls are
  covered, so xrefs_to is `approximate`. Observed on notepad: windy's caller attribution can
  disagree with its own sketches (call sites 0x140001abe/0x140001ace are attributed to
  FUN_140001820 while the sketch of 0x140001a94 lists that call).

Timing: each MCP measurement is one sandboxed process `taskset -c CPU bwrap ... python3 -I
/adapter/windy_session.py SPEC`; `wall` is client time from server start to the last
reply, `cpu`/`rss` are the server's own (from /proc just before it is stopped; the
Python client is excluded). The CLI measurement uses GNU time inside bwrap.
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import time
from pathlib import Path

NAME = "windy"
VERSION = "1f927e04bd397b9c8a0620fc5fdd723b142578dd"

BENCH_ROOT = Path.home() / "cuts-bench"
PEER_ROOT = Path(os.environ.get("PEER_ROOT", BENCH_ROOT / "peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", BENCH_ROOT / "corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
ADAPTER_DIR = Path(__file__).resolve().parent
GNU_TIME = "/usr/bin/time"
EXE = "/tool/windy"
TIME_FILE = ".gnu-time"
MAX_ITEMS = 64
AGENT_INSNS = 1_000_000
TICKET_QUESTIONS = ["which function calls others", "string length loop",
                    "linked list next pointer accumulator", "hash xor multiply"]
FUN_RE = re.compile(r"^FUN_([0-9A-Fa-f]+)$")

_last_cost = {}
_supports = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    the adapter dir read-only at /adapter, only PEER/out writable (at /out)."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(CORPUS), "/corpus",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(ADAPTER_DIR), "/adapter",
        "--bind", str(PEER / "out"), "/out",
        "--clearenv",
        "--setenv", "HOME", "/tmp",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--setenv", "RUST_LOG", "warn",
        "--setenv", "WINDY_SYMBOL_DOWNLOAD", "never",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def home(binary, kind, fresh):
    """Host and sandbox paths of a per-binary windy data dir under PEER/out/home."""
    host = PEER / "out" / "home" / kind / Path(binary).name
    if fresh:
        shutil.rmtree(host, ignore_errors=True)
    host.mkdir(parents=True, exist_ok=True)
    return host, "/out/home/%s/%s" % (kind, Path(binary).name)


def _tree_bytes(path):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
            if n == TIME_FILE:
                continue
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def _gnu_time(tfile):
    try:
        lines = Path(tfile).read_text().strip().splitlines()
    except OSError:
        lines = []
    nums = lines[-1].split() if lines else []
    if len(nums) == 4 and all(n.replace(".", "", 1).isdigit() for n in nums):
        e, u, s, m = nums
        return {"wall": float(e), "cpu": float(u) + float(s), "rss": int(m)}
    return None


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


# ------------------------------------------------------------------ CLI

def run_cli(args, binary, fresh=True):
    """One sandboxed `windy --data-dir D <args>` under GNU time inside bwrap."""
    host, inner = home(binary, "cli", fresh)
    tfile = f"{inner}/{TIME_FILE}"
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", tfile,
                     EXE, "--data-dir", inner, *args])]
    start = time.perf_counter()
    timed_out = False
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(_gnu_time(host / TIME_FILE) or {"wall": wall, "cpu": None, "rss": None})
    res["disk"] = _tree_bytes(host)
    return res


def _cli_error(r):
    if r["timed_out"]:
        return "timeout"
    lines = [ln.strip() for ln in (r["stderr"] + "\n" + r["stdout"]).splitlines() if ln.strip()]
    errs = [ln for ln in lines if "failed" in ln.lower() or ln.lower().startswith("error")]
    return ((errs or lines or [f"exit {r['exit']}"])[-1])[:300]


_DOCTOR = re.compile(r"PE: ok \((\d+) functions, (\d+) indexed instructions\)")


def _doctor(binary):
    r = run_cli(["doctor", "--open", corpus_path(binary)], binary)
    m = _DOCTOR.search(r["stdout"])
    r["functions"] = int(m.group(1)) if m else None
    r["instructions"] = int(m.group(2)) if m else None
    return r


# ------------------------------------------------------------------ MCP session

def run_session(binary, ops, kind="mcp", fresh=True, port=8765):
    """One sandboxed windy MCP server plus the in-sandbox client running `ops`."""
    host, inner = home(binary, kind, fresh)
    spec = {"exe": EXE, "data_dir": inner, "port": port, "call_timeout_s": TIMEOUT,
            "ops": ops}
    cmd = ["taskset", "-c", CPU,
           *sandbox(["python3", "-I", "/adapter/windy_session.py", json.dumps(spec)])]
    start = time.perf_counter()
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=TIMEOUT * max(1, len(ops)))
        raw = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        raw, err = (e.stdout or b"").decode("utf-8", "replace"), "timeout"
    outer = time.perf_counter() - start
    try:
        doc = json.loads(raw.strip().splitlines()[-1])
    except (ValueError, IndexError):
        doc = {"ok": False, "error": (err or raw)[-500:], "results": []}
    doc["wall_outer"] = outer
    doc["disk"] = _tree_bytes(host)
    srv = doc.get("server") or {}
    res = doc.get("results") or []
    doc["wall"] = res[-1]["since_start_s"] if res else None
    doc["cpu"] = srv.get("cpu_s")
    doc["rss"] = srv.get("peak_rss_kib")
    doc["calls"] = sum(r.get("calls", 0) for r in res)
    return doc


def _data(env):
    if isinstance(env, dict) and isinstance(env.get("data"), dict):
        return env["data"]
    return env if isinstance(env, dict) else {}


def _body(rec):
    """The tool's own result for one record: the reassembled artifact or the inline data."""
    if rec.get("artifact_body") is not None:
        return _data(rec["artifact_body"])
    return _data(rec.get("final"))


def _open_ops(binary):
    return [{"op": "start", "path": corpus_path(binary), "intent": "dump",
             "question": "dump the target", "budget": "tiny", "read_artifacts": False}]


def _evidence_ops(binary, addr, agent_text, repeat=1):
    ops = _open_ops(binary) + [{"op": "ticket", "questions": TICKET_QUESTIONS}]
    for _ in range(repeat):
        op = {"op": "evidence", "va": _hex(addr), "max_items": MAX_ITEMS,
              "include_agent_text": agent_text}
        if agent_text:
            op["max_agent_instructions"] = AGENT_INSNS
        ops.append(op)
    return ops


def _hex(v):
    return hex(v if isinstance(v, int) else int(str(v), 16))


def _target_ready(doc):
    """True when the open op reached a full project (state complete, target_id set)."""
    res = doc.get("results") or []
    if not res:
        return False
    env = res[0].get("final") or {}
    return env.get("state") == "complete" and bool(_data(env).get("target_id")
                                                    or env.get("target_id"))


def _open_error(doc):
    res = doc.get("results") or []
    if not res:
        return doc.get("error") or "no reply"
    d = _data(res[0].get("final"))
    e = d.get("error") or res[0].get("final", {}).get("error")
    if isinstance(e, dict):
        return e.get("message") or json.dumps(e)[:300]
    return str(e or d.get("completeness_reason") or res[0].get("final"))[:300]


def _cost_from(doc, **extra):
    _last_cost.clear()
    res = doc.get("results") or []
    open_calls = res[0]["calls"] if res else 0
    _last_cost.update(wall=doc.get("wall"), cpu=doc.get("cpu"), rss=doc.get("rss"),
                      processes=1, mcp_requests=doc.get("calls"), open_calls=open_calls,
                      **extra)
    if not doc.get("ok"):
        _last_cost["error"] = doc.get("error")


# ------------------------------------------------------------------ interface

def supports(binary):
    """`windy doctor --open FILE` (one process). PE x86/x64 parses; anything else fails
    with windy's PE parse error and is `unsupported`."""
    name = Path(binary).name
    if name in _supports:
        return dict(_supports[name])
    r = _doctor(binary)
    if r["exit"] == 0 and r["functions"] is not None:
        out = {"status": "partial", "functions": r["functions"],
               "detail": "PE loads (full project: functions + instruction index); no "
                         "pseudocode, name/string search or listing on the public MCP "
                         "surface"}
    else:
        detail = _cli_error(r)
        st = "unsupported" if "pe parse failed" in detail.lower() or "dos header" in \
            detail.lower() else "failed"
        out = {"status": st, "detail": detail}
    _supports[name] = out
    return dict(out)


def _gate(binary):
    s = supports(binary)
    return s if s["status"] in ("unsupported", "failed") else None


def analyse(binary):
    """Whole-binary analysis from an empty data dir, REPEAT times (medians):
    `windy doctor --open FILE` (full project open: PE parse, function discovery, the
    whole-image instruction index; GNU time inside bwrap). Each repeat also runs one MCP
    session (`mcp_open`): investigation_start(path, "dump") until the full project is
    ready, then windy_status for the function count; its figures are the server's.
    `disk` is what the MCP run left in the data dir (catalog cache only). windy has no
    whole-binary decompilation on any public surface, so the status is `partial`."""
    g = _gate(binary)
    if g:
        return {"wall": None, "cpu": None, "rss": None, "functions": None, "disk": None,
                "status": g["status"], "error": g["detail"], "runs": 0}
    runs, mcp = [], []
    for _ in range(REPEAT):
        runs.append(_doctor(binary))
        mcp.append(run_session(binary, _open_ops(binary) +
                               [{"op": "status", "id": "$target"}], kind="analyse"))
    ok = [r for r in runs if r["exit"] == 0 and r["functions"] is not None]
    pick = ok or runs
    m_ok = [d for d in mcp if _target_ready(d)]
    mcp_funcs = None
    if m_ok:
        st = _data(m_ok[-1]["results"][-1].get("final"))
        mcp_funcs = (st.get("target") or {}).get("functions")
    out = {
        "wall": _med(r["wall"] for r in pick), "cpu": _med(r["cpu"] for r in pick),
        "rss": _med(r["rss"] for r in pick),
        "functions": pick[-1].get("functions"),
        "instructions": pick[-1].get("instructions"),
        "disk": max(d["disk"] for d in mcp) if mcp else None,
        "status": "partial" if ok else "failed",
        "runs": len(runs),
        "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "functions")}
                    for r in runs],
        "mcp_open": {"wall": _med(d["wall"] for d in m_ok), "cpu": _med(d["cpu"] for d in m_ok),
                     "rss": _med(d["rss"] for d in m_ok), "functions": mcp_funcs,
                     "requests": m_ok[-1]["calls"] if m_ok else None,
                     "ok": len(m_ok), "runs": len(mcp)},
        "persisted": "catalog cache only (no functions, CFGs or pseudocode)",
        "whole_binary_pseudocode": False,
        "mode": "doctor --open (CLI) + MCP investigation_start dump",
    }
    if not ok:
        out["error"] = _cli_error(runs[-1])
    return out


def _evidence_read(binary, addr, agent_text, kind, fresh, repeat=1):
    doc = run_session(binary, _evidence_ops(binary, addr, agent_text, repeat), kind=kind,
                      fresh=fresh)
    ev = [r for r in doc.get("results", []) if r["op"] == "evidence"]
    return doc, ev


def _answer_shape(doc, ev, **extra):
    body = _body(ev[0]) if ev else {}
    text = body.get("agent_text")
    err = body.get("error")
    first = ev[0] if ev else {}
    out = {"wall": first.get("since_start_s", doc.get("wall")),
           "cpu": first.get("server_cpu_s", doc.get("cpu")), "rss": doc.get("rss"),
           "text": None, "disassembly": text, "approximate": True,
           "mcp_requests": doc.get("calls"), "disk": doc.get("disk"),
           "retargeted_ticket": True}
    if text is None:
        out["error"] = (err.get("message") if isinstance(err, dict) else err) or \
            ("open failed: " + _open_error(doc) if not _target_ready(doc) else
             doc.get("error") or "no agent_text")
    out.update(extra)
    return out


def _median_answer(samples, **extra):
    out = dict(samples[-1])
    for k in ("wall", "cpu", "rss"):
        out[k] = _med(s[k] for s in samples)
    out["samples"] = [{k: s.get(k) for k in ("wall", "cpu", "rss", "mcp_requests")}
                      for s in samples]
    out.update(extra)
    return out


def first_answer(binary, addr):
    """A function's text from an empty data dir in a fresh server process (medians of
    REPEAT): open as a full project ("dump" intent + polls), get a get_function_evidence
    ticket, then the retargeted evidence card with include_agent_text. windy returns no
    pseudocode, so `text` is None and the card's agent_text (annotated disassembly) is
    in `disassembly`. `wall` runs from server start to the last reply."""
    g = _gate(binary)
    if g:
        return {"wall": None, "cpu": None, "rss": None, "text": None, "status": g["status"],
                "error": g["detail"]}
    samples = []
    for _ in range(REPEAT):
        doc, ev = _evidence_read(binary, addr, True, "first", fresh=True)
        samples.append(_answer_shape(doc, ev))
    return _median_answer(samples, persisted=False)


def warm_read(binary, addr):
    """The same flow on the data dir that the first run left behind. windy persists only
    a catalog cache, so a fresh process re-runs the full project open
    (`warm_cache_used: "catalog only"`). `live` is the median latency of REPEAT more
    evidence-card requests on the same running server."""
    g = _gate(binary)
    if g:
        return {"wall": None, "cpu": None, "rss": None, "text": None, "status": g["status"],
                "error": g["detail"]}
    _evidence_read(binary, addr, True, "warm", fresh=True)  # leave a persisted data dir
    samples, live = [], []
    for _ in range(REPEAT):
        doc, ev = _evidence_read(binary, addr, True, "warm", fresh=False, repeat=1 + REPEAT)
        samples.append(_answer_shape(doc, ev[:1]))
        # rpc_s: HTTP request -> full reply body, without client-side decoding.
        live.extend(r.get("rpc_s", r["latency_s"]) for r in ev[1:])
    return _median_answer(samples, persisted=True, warm_cache_used="catalog only",
                          live=_med(live))


def list_functions(binary):
    """Unsupported: no public listing (list_functions is a private operator). Returns []
    and records the function count windy reports in last_cost()."""
    _last_cost.clear()
    s = supports(binary)
    _last_cost.update(unsupported="no public function listing", functions=s.get("functions"))
    return []


def decompile(binary, addr):
    """None: windy exposes no pseudocode publicly. See agent_text()."""
    return None


def agent_text(binary, addr):
    """The evidence card's agent_text (annotated disassembly) for a function entry."""
    if _gate(binary):
        return None
    doc, ev = _evidence_read(binary, addr, True, "task", fresh=True)
    _cost_from(doc)
    return _body(ev[0]).get("agent_text") if ev else None


# ------------------------------------------------------------------ agent tasks
# calls_needed counts MCP requests after the target is open (investigation_start with
# the path plus its polls); those opening requests are in last_cost()['open_calls'].

def find_by_name(binary, name):
    """Unsupported: no public name lookup (sketch ranking matches structural motifs only)."""
    _last_cost.clear()
    _last_cost.update(unsupported="no name lookup on the public surface", processes=0)
    return None, 0


def find_by_string(binary, text):
    """Unsupported: no public string search or string-to-function lookup."""
    _last_cost.clear()
    _last_cost.update(unsupported="no string search on the public surface", processes=0)
    return None, 0


def find_by_address(binary, addr):
    """investigation_start(path, "locate", "function at ADDR") plus the open poll. The
    address is a hard ranking constraint that only matches a function entry exactly, so an
    interior address returns None (windy says "no matching sketch"). This flow stays on
    compact sketches, so it opens nothing else; all requests count (1 + polls)."""
    if _gate(binary):
        return None, 0
    doc = run_session(binary, [{"op": "start", "path": corpus_path(binary),
                                "intent": "locate", "question": f"function at {_hex(addr)}",
                                "budget": "tiny"}], kind="task")
    _cost_from(doc)
    _last_cost["open_calls"] = 0
    res = doc.get("results") or []
    if not res:
        return None, 0
    ans = _data(res[0].get("final")).get("answer")
    if isinstance(ans, dict) and ans.get("address"):
        return {"address": ans["address"].lower(), "exact_entry_only": True}, res[0]["calls"]
    return None, res[0]["calls"]


def _card(binary, addr):
    doc, ev = _evidence_read(binary, addr, False, "task", fresh=True)
    _cost_from(doc)
    if not ev:
        return None, 0
    calls = sum(r["calls"] for r in doc["results"][1:])
    body = _body(ev[0])
    if "callers" not in body:
        e = body.get("error")
        _last_cost["error"] = (e.get("message") if isinstance(e, dict) else e) or \
            _open_error(doc)
        return None, calls
    return body, calls


def xrefs_to(binary, addr):
    """Call sites of the function at ADDR from its evidence card (`callers[].va`; direct
    calls only, at most 64). ADDR must be a function entry. `approximate`."""
    if _gate(binary):
        return None, 0
    body, calls = _card(binary, addr)
    if body is None:
        return None, calls
    sites = sorted({c["va"].lower() for c in body["callers"] if c.get("va")},
                   key=lambda a: int(a, 16))
    _last_cost.update(approximate=True, truncated=len(body["callers"]) >= MAX_ITEMS)
    return (sites or None), calls


def callers(binary, addr):
    """Entries of the calling functions, parsed from the evidence card's `FUN_<hex>`
    caller names (one card, so the same calls as xrefs_to). Named callers have no address
    in the card and are listed in last_cost()['unresolved_names']."""
    if _gate(binary):
        return None, 0
    body, calls = _card(binary, addr)
    if body is None:
        return None, calls
    found, unresolved = set(), set()
    for c in body["callers"]:
        m = FUN_RE.match(c.get("name") or "")
        if m:
            found.add(hex(int(m.group(1), 16)))
        elif c.get("name"):
            unresolved.add(c["name"])
    _last_cost.update(unresolved_names=sorted(unresolved),
                      truncated=len(body["callers"]) >= MAX_ITEMS)
    return (sorted(found, key=lambda a: int(a, 16)) or None), calls


def mcp_argv(binary=None, data_dir="/out/home/mcp/manual", port=8765):
    """The sandboxed MCP server command line (HTTP on 127.0.0.1 inside the sandbox's own
    network namespace; a client must run in the same sandbox)."""
    return ["taskset", "-c", CPU, *sandbox([EXE, "--data-dir", data_dir, "serve-mcp",
                                            "--bind", f"127.0.0.1:{port}"])]

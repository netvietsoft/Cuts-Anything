"""mytechnotalent-rea adapter (https://github.com/mytechnotalent/rea, v7.1.0,
commit a9015811dcdc0ebdbc8ca843b646a8523094bb03).

Interface: see README.md in this directory. Every rea process runs inside the
offline bubblewrap sandbox (no network, --clearenv so no OPENROUTER_API_KEY /
REA_* reaches it, no .env anywhere under /out), with the corpus read-only at
/corpus, the built binary read-only at /tool and only the peer's out/ writable
at /out.

What rea offers, from its README, --help and source (crates/rea/src):
- whole binary: `rea <file>` writes re-<stem>.md/.pdf/.json/.evidence.json/.asm
  NEXT TO THE TARGET, so the corpus file is first copied into /out/work/.
  The recovered function count is evidence.json coverage.functions.
- no persistence or cache: every CLI process re-analyses the whole file;
  `rea serve` (stdio MCP) keeps one analysis in memory per session.
- decompile: `rea decompile <file> <name|0xentry>` prints per-instruction
  pseudo-C (each line annotated with the source instruction; call arguments
  are `(...)`). Only exact function entries match.
- function list: no command lists every function. MCP `list_functions` shows
  at most 20 "key functions"; the report names a subset. list_functions()
  therefore returns that partial set and marks it partial (list_meta()).
- callers: MCP `disasm_function` prints CALLERS (entry addresses, or names
  for named functions, resolved here with extra requests).
- xrefs: `rea xrefs` prints the program entry point as the caller of any
  queried address and MCP `find_xrefs` prints a hard-coded 0x1000; neither is
  a real cross-reference, so xrefs_to() reports that rea cannot answer.
- strings: MCP `search_strings` returns file offsets only (no referring
  functions); find_by_string() uses the one-shot report's per-function
  "References text" / "works with the text" lines (partial).

Measurement: `/usr/bin/time` OUTSIDE bwrap reports 0 CPU and ~2 MiB RSS
(bwrap --unshare-pid does not let the tool's rusage reach the waiting
process), so CPU and peak RSS come from /usr/bin/time running INSIDE the
sandbox around the tool itself; wall is measured outside around the whole
taskset+bwrap command.

Python 3 standard library only. Run inside WSL/Linux as root.
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
import uuid
from pathlib import Path

NAME = "mytechnotalent-rea"
VERSION = "a9015811dcdc0ebdbc8ca843b646a8523094bb03"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))

TOOL = "/tool/rea"
TIMEFMT = "%e %U %S %M"

_last_cost = {}
_list_meta = {}


def bwrap_argv(argv):
    """The offline sandbox: no network, empty environment, read-only system,
    corpus and tool; only /out writable."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(CORPUS), "/corpus",
        "--bind", str(PEER / "out"), "/out",
        "--clearenv",
        "--setenv", "HOME", "/tmp", "--setenv", "LC_ALL", "C",
        "--setenv", "PATH", "/usr/bin",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out/work",
        *argv,
    ]


def _timed(argv):
    """Sandboxed argv wrapped in an in-sandbox GNU time writing to /out/.time."""
    (PEER / "out" / ".time").mkdir(parents=True, exist_ok=True)
    (PEER / "out" / "work").mkdir(parents=True, exist_ok=True)
    tname = f".time/{uuid.uuid4().hex}"
    full = ["taskset", "-c", CPU, *bwrap_argv(
        ["/usr/bin/time", "-q", "-f", TIMEFMT, "-o", f"/out/{tname}", *argv])]
    return full, PEER / "out" / tname


def _read_time(tfile, rec):
    try:
        fields = tfile.read_text().strip().splitlines()[-1].split()
        rec.update(cpu=float(fields[1]) + float(fields[2]), rss=int(fields[3]),
                   inner_wall=float(fields[0]))
    except (IndexError, ValueError, OSError):
        pass
    finally:
        tfile.unlink(missing_ok=True)


def run(argv, timeout=None):
    """One sandboxed rea process pinned to CPU. Returns wall/cpu (user+sys)
    seconds, rss KiB, exit code, stdout, stderr."""
    full, tfile = _timed(argv)
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall = time.perf_counter() - start
    rec = {"wall": wall, "cpu": None, "rss": None, "exit": code, "timed_out": timed_out}
    _read_time(tfile, rec)
    rec["stdout"] = out.decode("utf-8", "replace")
    rec["stderr"] = err.decode("utf-8", "replace")
    return rec


def _ok(rec):
    return rec["exit"] == 0 and not rec["timed_out"]


def _err(rec):
    if rec["timed_out"]:
        return "timeout"
    text = (rec["stderr"] or rec["stdout"]).strip()
    return text[-300:] or f"exit {rec['exit']}"


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _summary(recs):
    return {"wall": _median(recs, "wall"), "cpu": _median(recs, "cpu"),
            "rss": _median(recs, "rss"), "runs": len(recs),
            "ok_runs": sum(1 for r in recs if _ok(r))}


def _cost(recs):
    global _last_cost
    _last_cost = {"wall": sum(r["wall"] for r in recs),
                  "cpu": sum(r["cpu"] or 0 for r in recs),
                  "rss": max((r["rss"] or 0 for r in recs), default=0),
                  "processes": len(recs)}


def last_cost():
    return dict(_last_cost)


def list_meta():
    """Completeness of the last list_functions() answer."""
    return dict(_list_meta)


def _norm(addr):
    return hex(int(addr, 16)) if isinstance(addr, str) else hex(addr)


# ------------------------------------------------------------ one-shot report

def _work(binary):
    return PEER / "out" / "work" / binary


def _stem(binary):
    return Path(binary).stem


def _report_files(binary):
    d = PEER / "out" / "work"
    return [d / f"re-{_stem(binary)}.{ext}"
            for ext in ("md", "pdf", "json", "evidence.json", "asm")]


def _fresh_copy(binary):
    """Copy the corpus file into /out/work (rea writes its reports beside the
    target) and remove earlier reports for it. Not timed."""
    dst = _work(binary)
    dst.parent.mkdir(parents=True, exist_ok=True)
    for f in _report_files(binary):
        f.unlink(missing_ok=True)
    if not dst.exists():
        shutil.copyfile(CORPUS / binary, dst)
    for stray in ("mcp_config.json", "opencode.jsonc", ".env"):
        (dst.parent / stray).unlink(missing_ok=True)
    return f"/out/work/{binary}"


def _oneshot(binary):
    return run([TOOL, _fresh_copy(binary)])


def _coverage(binary):
    ev = PEER / "out" / "work" / f"re-{_stem(binary)}.evidence.json"
    try:
        return json.loads(ev.read_text()).get("coverage")
    except (OSError, ValueError):
        return None


def _report_md(binary):
    md = PEER / "out" / "work" / f"re-{_stem(binary)}.md"
    return md.read_text(errors="replace") if md.exists() else None


def _ensure_report(binary):
    md = _report_md(binary)
    if md is None:
        rec = _oneshot(binary)
        if not _ok(rec):
            raise RuntimeError(_err(rec))
        md = _report_md(binary)
    return md


# ------------------------------------------------------------ whole binary

def supports(binary):
    """`rea evidence` on a copy (analysis plus the evidence bundle, without the
    PDF): supported when code was recovered, partial when the file parsed but
    no function was found."""
    path = _fresh_copy(binary)
    rec = run([TOOL, "evidence", path])
    if not _ok(rec):
        return {"status": "failed" if rec["timed_out"] else "unsupported", "detail": _err(rec)}
    cov = _coverage(binary) or {}
    detail = json.dumps(cov)
    if cov.get("functions"):
        return {"status": "supported", "detail": detail}
    return {"status": "partial", "detail": "parsed, no functions recovered: " + detail}


def analyse(binary):
    """The one-shot `rea <copy>` REPEAT times (no cache: each run is from
    scratch and the tool keeps nothing between runs). disk is the reports
    rea writes beside the target; the tool retains no analysis database."""
    recs = []
    for _ in range(REPEAT):
        rec = _oneshot(binary)
        recs.append(rec)
        if not _ok(rec):
            break
    res = _summary(recs)
    last = recs[-1]
    if not _ok(last):
        res.update(status="failed", error=_err(last), functions=None, disk=None)
        return res
    cov = _coverage(binary) or {}
    res["status"] = "complete" if not cov.get("truncated") else "partial"
    res["functions"] = cov.get("functions")
    res["coverage"] = cov
    res["disk"] = sum(f.stat().st_size for f in _report_files(binary) if f.exists())
    res["disk_kind"] = "report files (md/pdf/json/evidence/asm), no reusable cache"
    res["persisted"] = False
    return res


_HEAD = re.compile(r"^### (\S+) at (0x[0-9a-fA-F]+)", re.M)
_ROW = re.compile(r"^\| (\S+) \| (0x[0-9a-fA-F]+) \|", re.M)
_SUB = re.compile(r"\bsub_([0-9a-fA-F]{4,16})\b")


def list_functions(binary):
    """rea has no full function listing; this returns every function the
    one-shot report names with an address (section headings, the largest-
    functions table and every sub_<addr> mentioned), marked partial in
    list_meta() against coverage.functions."""
    global _list_meta
    md = _ensure_report(binary)
    found = {}
    # Table rows only from the function tables (other tables list sections).
    tables = "".join(block for block in re.split(r"(?m)^(?=### )", md)
                     if block.startswith("### Largest Functions"))
    for name, addr in _HEAD.findall(md) + _ROW.findall(tables):
        if name not in ("Function", "---"):
            found[_norm(addr)] = name
    for hexpart in _SUB.findall(md):
        found.setdefault(_norm("0x" + hexpart), "sub_" + hexpart.lower())
    rows = sorted(found.items(), key=lambda kv: int(kv[0], 16))
    total = (_coverage(binary) or {}).get("functions")
    _list_meta = {"status": "partial" if total is None or len(rows) < total else "complete",
                  "listed": len(rows), "reported_total": total,
                  "source": "one-shot report .md (no function-list command)"}
    return rows


# ------------------------------------------------------------ one function

def _decompile_recs(binary, addr, n):
    return [run([TOOL, "decompile", f"/corpus/{binary}", _norm(addr)]) for _ in range(n)]


def first_answer(binary, addr):
    """One `rea decompile <file> <addr>` process; it analyses the whole binary
    every time (no cache exists to be empty or warm)."""
    recs = _decompile_recs(binary, addr, REPEAT)
    res = _summary(recs)
    res["text"] = recs[-1]["stdout"] if _ok(recs[-1]) else None
    res["approximate"] = True
    if res["text"] is None:
        res["error"] = _err(recs[-1])
    return res


def warm_read(binary, addr):
    """rea persists nothing, so a fresh process repeats the full analysis:
    identical work to first_answer, reported with persisted=False. The MCP
    in-session repeat read is in mcp_live_read()."""
    res = first_answer(binary, addr)
    res["persisted"] = False
    try:
        live = mcp_live_read(binary, addr)
        res["live"] = {k: live[k] for k in ("open_wall", "wall", "server_cpu", "server_rss")}
    except RuntimeError as e:
        res["live"] = {"error": str(e)}
    return res


def decompile(binary, addr):
    rec = _decompile_recs(binary, addr, 1)[0]
    return rec["stdout"] if _ok(rec) else None


# ------------------------------------------------------------ MCP (stdio)

class Mcp:
    """`rea serve` in the sandbox; line-delimited JSON-RPC."""

    def __init__(self):
        argv, self.tfile = _timed([TOOL, "serve"])
        self.start = time.perf_counter()
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, bufsize=0)
        self.next_id = 1
        self.requests = 0
        self.walls = []
        self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                    "clientInfo": {"name": "peer-compare", "version": "0"}},
                     count=False)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _send(self, msg):
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def request(self, method, params, count=True):
        rid = self.next_id
        self.next_id += 1
        t0 = time.perf_counter()
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("rea serve exited")
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == rid:
                break
        if count:
            self.requests += 1
            self.walls.append(time.perf_counter() - t0)
        return msg

    def call(self, tool, **args):
        msg = self.request("tools/call", {"name": tool, "arguments": args})
        content = (msg.get("result") or {}).get("content") or []
        return "".join(c.get("text", "") for c in content if c.get("type") == "text")

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=TIMEOUT)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()
            self.proc.wait()
        rec = {"wall": time.perf_counter() - self.start, "cpu": None, "rss": None,
               "exit": self.proc.returncode, "timed_out": False}
        _read_time(self.tfile, rec)
        return rec


def _mcp_session(binary, fn):
    """open_binary + fn(mcp); returns (fn's answer, requests incl. open)."""
    m = Mcp()
    try:
        opened = m.call("open_binary", path=f"/corpus/{binary}")
        ans = fn(m) if opened.startswith("Opened:") else None
    finally:
        rec = m.close()
    _cost([rec])
    return ans, m.requests


def mcp_live_read(binary, addr, rounds=None):
    """Repeat decompile_function calls on one live `rea serve` after one
    open_binary: per-request wall medians (the server's analysis is held in
    memory only)."""
    m = Mcp()
    try:
        m.call("open_binary", path=f"/corpus/{binary}")
        open_wall = m.walls[-1]
        texts = [m.call("decompile_function", symbol=_norm(addr))
                 for _ in range(rounds or REPEAT)]
    finally:
        rec = m.close()
    return {"open_wall": open_wall, "wall": statistics.median(m.walls[1:]),
            "server_cpu": rec["cpu"], "server_rss": rec["rss"], "text": texts[-1]}


_FUNC = re.compile(r"^FUNCTION (\S+) at (0x[0-9a-fA-F]+):", re.M)


def _disasm(m, target):
    text = m.call("disasm_function", address=target)
    hit = _FUNC.search(text)
    return text, hit


# ------------------------------------------------------------ agent tasks

def find_by_name(binary, name):
    """MCP open_binary + disasm_function(name): the header gives the entry.
    Exact name match only (rea's own matcher). disasm_function matches only
    symbol names; for a synthesized sub_<hex> name the agent's fallback is
    decompile_function (which matches it) and the address in the name."""
    def fn(m):
        _, hit = _disasm(m, name)
        if hit:
            return [(_norm(hit.group(2)), hit.group(1))]
        sub = re.fullmatch(r"sub_([0-9a-fA-F]+)", name)
        if sub:
            text = m.call("decompile_function", symbol=name)
            if text.lstrip().startswith(("void", "int", "uint")) and f" {name}(" in text:
                return [(_norm("0x" + sub.group(1)), name)]
        return None
    return _mcp_session(binary, fn)


def find_by_address(binary, addr):
    """rea only resolves exact function entries (no containing-function
    lookup); a non-entry address is a failed attempt."""
    def fn(m):
        _, hit = _disasm(m, _norm(addr))
        if not hit:
            return None
        name = hit.group(1)
        return (_norm(hit.group(2)), None if name == "?" else name)
    return _mcp_session(binary, fn)


def callers(binary, addr):
    """MCP open_binary + disasm_function(addr) -> CALLERS; named callers are
    resolved to entries with one more disasm_function each."""
    def fn(m):
        text, hit = _disasm(m, _norm(addr))
        if not hit:
            return None
        line = next((ln for ln in text.splitlines() if ln.startswith("CALLERS:")), "")
        out = set()
        for item in line[len("CALLERS:"):].split(","):
            item = item.strip()
            if not item or item == "none":
                continue
            if item.startswith("0x"):
                out.add(_norm(item))
            else:
                _, h = _disasm(m, item)
                if h:
                    out.add(_norm(h.group(2)))
        return sorted(out, key=lambda a: int(a, 16))
    return _mcp_session(binary, fn)


def xrefs_to(binary, addr):
    """rea's xrefs outputs are not cross-references (CLI: the program entry
    point for any query; MCP: hard-coded 0x1000), so rea cannot answer."""
    global _last_cost
    _last_cost = {"wall": 0.0, "cpu": 0.0, "rss": 0, "processes": 0,
                  "note": "rea xrefs/find_xrefs output is fabricated; not counted"}
    return None, None


_REF = re.compile(r'"([^"]*)"')


def find_by_string(binary, text):
    """One `rea <copy>` process; the report's per-function sections list the
    strings each ranked/analysed function references. Partial: only the
    functions the report describes are searchable. MCP search_strings gives
    file offsets with no referring function."""
    rec = _oneshot(binary)
    _cost([rec])
    if not _ok(rec):
        return None, 1
    md = _report_md(binary) or ""
    funcs = []
    for block in re.split(r"(?m)^### ", md)[1:]:
        head = re.match(r"(\S+) at (0x[0-9a-fA-F]+)", block)
        if not head:
            continue
        refs = [s for ln in block.splitlines()
                if ln.startswith("- References") or "works with the text" in ln
                for s in _REF.findall(ln)]
        if any(text in s for s in refs):
            item = (_norm(head.group(2)), head.group(1))
            if item not in funcs:
                funcs.append(item)
    return funcs, 1


if __name__ == "__main__":
    # python3 mytechnotalent-rea.py <binary>: quick manual check.
    print(json.dumps(supports(sys.argv[1])))

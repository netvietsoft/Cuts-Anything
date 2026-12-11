"""Adapter for aletheia (https://github.com/eddinos2/aletheia): the `redump` CLI and
the `aletheia-mcp` stdio server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux.

What aletheia offers headlessly (commit d8d2ccb, built with
`cargo build --release --offline -p aletheia -p aletheia-mcp`):
- `redump <file> --json`: function entries (`va`, `name`, `source`) of the recovered
  program. Names come from exports/symbols only; PLT and import thunks stay unnamed here.
- `redump <file> --listing=N`: symbolized listing of the first N functions: a header
  `; ======== <name>[ : <type>] @ 0x<va>  <k> block(s), <n> bytes ========` per function
  (PLT/import names included), instructions with `; "string"` and `; -> name`
  annotations, and a truncated `; xref:` list on each function label.
- `redump <file> --decompile=N`: C-like pseudocode of the first N functions in entry
  order. There is no CLI option to pick one function by address.
- `aletheia-mcp`: NOT the Model Context Protocol. It speaks the project's own
  newline-delimited JSON (`{"id","method","params"}` -> `{"id","ok","result"|"error"}`),
  methods open, functions, listing, decompile(entry), xrefs(va), locate(va), cfg, stack,
  why, rename, diff, patch_preview, patch_apply. `open` only reads the file; every later
  request reloads the image and reruns CFG recovery (and, for decompile, jump-table
  folding and the IR pipeline) from scratch.
- Nothing is persisted: there is no database, index or cache, so `disk` is 0 and a
  "warm" read is a repeat request on a live server that recomputes everything.
- calls_needed: CLI processes, or server requests after `open` (the server is assumed
  started and the file opened, as the README defines). `analyse` = `--decompile=all`,
  the tool's only whole-binary pass; its output is counted and deleted, not kept.
- `patch_apply` / `--patch-apply*` write `<input>.patched`; this adapter never calls them
  (and /corpus is read-only anyway).

Measurement: every peer process runs in the offline bubblewrap sandbox below, pinned with
taskset. With `--unshare-pid`, GNU time OUTSIDE bwrap only sees bwrap itself (about 2 MiB
and ~0 s CPU; checked on elf-x64-tar: outer 0.00 s user / 2040 KiB versus inner 0.56 s /
37296 KiB), because the tool runs below bwrap's namespace init and its rusage never
reaches the outer wait4. So GNU time also runs INSIDE the sandbox, directly above the
tool, writing to /out; cpu and rss come from that inner report and wall from the host
clock around the whole sandboxed process. For a live server, per-request CPU and peak RSS
are read from the tool's /proc entry on the host.
"""
import json
import os
import re
import statistics
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

NAME = "aletheia"
VERSION = "d8d2ccb541fc662a14f90e3090d9a005e4d2b669"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"
CLK_TCK = os.sysconf("SC_CLK_TCK")

REDUMP = "/tool/redump"
MCP = "/tool/aletheia-mcp"
ALL = 1 << 40  # a function count past the end: "every function"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, bin/ at /tool,
    only PEER/out writable (at /out); empty environment except PATH, HOME, LC_ALL."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(CORPUS), "/corpus",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--bind", str(PEER / "out"), "/out",
        "--clearenv",
        "--setenv", "HOME", "/tmp",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/tmp",
        *argv,
    ]


def _timed_argv(argv, tag):
    """taskset + bwrap + inner GNU time writing its report to /out/<tag>."""
    return ["taskset", "-c", CPU,
            *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/" + tag, *argv])]


def _read_time(tag):
    path = PEER / "out" / tag
    try:
        fields = path.read_text().split()
        path.unlink()
    except OSError:
        return None, None
    nums = [f for f in fields if re.fullmatch(r"\d+(\.\d+)?", f)]
    if len(nums) < 4:
        return None, None
    _e, u, s, m = nums[-4:]
    return float(u) + float(s), int(m)


def mcp_argv():
    """The sandboxed command line of aletheia's stdio server (custom NDJSON, not MCP)."""
    return ["taskset", "-c", CPU, *sandbox([MCP])]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def run_measured(argv, stdout_file=None):
    """One sandboxed process. stdout goes to `stdout_file` (a host path) when given,
    else is returned. Returns wall (host clock), cpu and rss (inner GNU time)."""
    (PEER / "out").mkdir(parents=True, exist_ok=True)
    tag = f".time-{uuid.uuid4().hex}"
    cmd = _timed_argv(argv, tag)
    out_handle = open(stdout_file, "wb") if stdout_file else tempfile.TemporaryFile()
    err_handle = tempfile.TemporaryFile()
    timed_out = False
    start = time.perf_counter()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out_handle, stderr=err_handle)
    try:
        code = proc.wait(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        code, timed_out = None, True
    wall = time.perf_counter() - start
    cpu, rss = _read_time(tag)
    err_handle.seek(0)
    stderr = err_handle.read().decode("utf-8", "replace")
    err_handle.close()
    stdout = ""
    if stdout_file:
        out_handle.close()
    else:
        out_handle.seek(0)
        stdout = out_handle.read().decode("utf-8", "replace")
        out_handle.close()
    return {"wall": wall, "cpu": cpu, "rss": rss, "exit": code, "timed_out": timed_out,
            "stdout": stdout, "stderr": stderr[-2000:]}


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _summary(runs):
    return {"wall": _median([r["wall"] for r in runs]),
            "cpu": _median([r["cpu"] for r in runs]),
            "rss": _median([r["rss"] for r in runs]),
            "runs": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                     for r in runs]}


def _cost(runs):
    global _last_cost
    _last_cost = {"wall": sum(r["wall"] or 0 for r in runs),
                  "cpu": sum(r["cpu"] or 0 for r in runs),
                  "rss": max((r["rss"] or 0 for r in runs), default=0),
                  "processes": len(runs)}


# ------------------------------------------------------------------ live server

def _children_map():
    kids = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        rest = stat[stat.rfind(")") + 2:].split()
        kids.setdefault(int(rest[1]), []).append(int(entry))
    return kids


def _find_tool_pid(root, comm, deadline=5.0):
    """The sandboxed tool process below bwrap (bwrap -> bwrap init -> time -> tool)."""
    end = time.time() + deadline
    while time.time() < end:
        kids = _children_map()
        stack = [root]
        while stack:
            pid = stack.pop()
            try:
                if Path(f"/proc/{pid}/comm").read_text().strip() == comm[:15]:
                    return pid
            except OSError:
                pass
            stack.extend(kids.get(pid, []))
        time.sleep(0.01)
    return None


def _pid_cpu(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    rest = stat[stat.rfind(")") + 2:].split()
    return (int(rest[11]) + int(rest[12])) / CLK_TCK


def _pid_hwm(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except OSError:
        pass
    return None


class Server:
    """One sandboxed aletheia-mcp process with one open session."""

    def __init__(self, binary):
        self.tag = f".time-{uuid.uuid4().hex}"
        self.started = time.perf_counter()
        self.proc = subprocess.Popen(_timed_argv([MCP], self.tag), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.pid = _find_tool_pid(self.proc.pid, "aletheia-mcp")
        self.next_id = 0
        self.requests = 0
        opened = self.call("open", path=corpus_path(binary))
        self.session = opened["session_id"]
        self.arch = opened.get("arch")
        self.requests = 0  # calls_needed counts requests after the binary is open

    def call(self, method, **params):
        """Returns the result object; raises RuntimeError on an error reply."""
        self.next_id += 1
        self.requests += 1
        # The server's hand-rolled extractors expect compact JSON (no space after ':').
        line = json.dumps({"id": self.next_id, "method": method, "params": params},
                          separators=(",", ":"))
        cpu0 = _pid_cpu(self.pid) if self.pid else None
        t0 = time.perf_counter()
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()
        reply = self.proc.stdout.readline()
        self.last_wall = time.perf_counter() - t0
        cpu1 = _pid_cpu(self.pid) if self.pid else None
        self.last_cpu = cpu1 - cpu0 if cpu0 is not None and cpu1 is not None else None
        if not reply:
            raise RuntimeError(f"aletheia-mcp exited during {method}")
        msg = json.loads(reply.decode("utf-8", "replace"), strict=False)
        if not msg.get("ok"):
            raise RuntimeError(str(msg.get("error"))[:400])
        return msg["result"]

    def hwm(self):
        return _pid_hwm(self.pid) if self.pid else None

    def close(self):
        """Ends the server; returns (wall since start, cpu, rss) of the whole process."""
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        wall = time.perf_counter() - self.started
        cpu, rss = _read_time(self.tag)
        return wall, cpu, rss


# ------------------------------------------------------------------ parsing

HEADER = re.compile(r"^; ======== (.+?) @ 0x([0-9a-fA-F]+)  \d+ blocks?, \d+ bytes ========$")
INSN = re.compile(r"^  0x([0-9a-fA-F]+)  ")
STRING_NOTE = re.compile(r';\s+"(.*)"\s*$')


def _hex(value):
    return "0x%x" % value


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _header_name(raw):
    name = raw.split(" : ", 1)[0]
    return None if re.fullmatch(r"sub_[0-9a-f]+", name) else name


def _listing(binary):
    """One `redump --listing=all` process; returns (run, path of the stdout file)."""
    fd, path = tempfile.mkstemp(prefix="aletheia-listing-", dir=str(PEER / "out"))
    os.close(fd)
    run = run_measured([REDUMP, corpus_path(binary), f"--listing={ALL}"], stdout_file=path)
    return run, path


def _iter_listing(path):
    """Yields (function entry, name, instruction address or None, line)."""
    entry = name = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = HEADER.match(line)
            if m:
                entry, name = int(m.group(2), 16), _header_name(m.group(1))
                yield entry, name, None, line
                continue
            if entry is None:
                continue
            m = INSN.match(line)
            yield entry, name, int(m.group(1), 16) if m else None, line


def _listing_functions(path):
    seen = {}
    for entry, name, insn, _line in _iter_listing(path):
        if insn is None and entry not in seen:
            seen[entry] = name
    return seen


def _containing(path, addresses):
    """First function (ascending entry, the order `locate` uses) holding an instruction
    that starts at each address. The listing repeats shared blocks in every function."""
    want = set(addresses)
    found = {}
    for entry, _name, insn, _line in _iter_listing(path):
        if insn in want and insn not in found:
            found[insn] = entry
    return found


# ------------------------------------------------------------------ interface

def supports(binary):
    run = run_measured([REDUMP, corpus_path(binary), "--json"])
    if run["timed_out"]:
        return {"status": "failed", "detail": "timeout"}
    if run["exit"] != 0:
        return {"status": "failed", "detail": (run["stderr"] or run["stdout"])[:300]}
    try:
        total = json.loads(run["stdout"], strict=False)["total"]
    except (ValueError, KeyError) as e:
        return {"status": "failed", "detail": f"unparsable --json: {e}"}
    if total == 0:
        return {"status": "partial", "detail": "loads, recovers no functions"}
    return {"status": "supported", "detail": f"{total} functions"}


def analyse(binary):
    """Whole-binary analysis = `redump --decompile=all` (discovery, jump-table folding,
    lifting, SSA, structuring and pseudocode for every function), stdout written under
    /out and deleted after counting; plus one `--json` run for the function count.
    aletheia persists nothing, so disk is 0 and nothing is reused by later calls."""
    path = corpus_path(binary)
    runs = []
    for _ in range(REPEAT):
        fd, out = tempfile.mkstemp(prefix="aletheia-dec-", dir=str(PEER / "out"))
        os.close(fd)
        run = run_measured([REDUMP, path, f"--decompile={ALL}"], stdout_file=out)
        size = decompiled = no_ssa = 0
        with open(out, encoding="utf-8", errors="replace") as f:
            for line in f:
                size += len(line)
                if line.startswith("// ") and " (pseudo)" in line:
                    decompiled += 1
                elif line.startswith("// ") and ": no ssa (" in line:
                    no_ssa += 1
        os.unlink(out)
        run.update(output_bytes=size, decompiled=decompiled, no_ssa=no_ssa)
        runs.append(run)
    listing = run_measured([REDUMP, path, "--json"])
    try:
        functions = json.loads(listing["stdout"], strict=False)["total"]
    except (ValueError, KeyError):
        functions = None
    last = runs[-1]
    ok = all(r["exit"] == 0 and not r["timed_out"] for r in runs)
    status = "complete" if ok and last["decompiled"] else ("failed" if not ok else "partial")
    result = _summary(runs)
    result.update(functions=functions, disk=0, status=status, persisted=False,
                  decompiled=last["decompiled"], no_ssa=last["no_ssa"],
                  output_bytes=last["output_bytes"],
                  json_list={"wall": listing["wall"], "cpu": listing["cpu"],
                             "rss": listing["rss"]})
    if not ok:
        result["error"] = (last["stderr"] or "timeout")[:300]
    return result


def _decompile_once(binary, addr):
    """Fresh server: open + decompile. Returns (wall, cpu, rss, text|None, error)."""
    server = Server(binary)
    text, error = None, None
    try:
        reply = server.call("decompile", session=server.session, entry=_hex(_int(addr)))
        text = reply.get("pseudocode") or None
    except RuntimeError as e:
        error = str(e)
    first = time.perf_counter() - server.started
    _wall, cpu, rss = server.close()
    return first, cpu, rss, text, error


def first_answer(binary, addr):
    """Pseudocode of one function from nothing: one fresh aletheia-mcp process, two
    requests (open, decompile). The CLI cannot select a function by address."""
    rows = [_decompile_once(binary, addr) for _ in range(REPEAT)]
    text, error = rows[-1][3], rows[-1][4]
    result = {"wall": _median([r[0] for r in rows]), "cpu": _median([r[1] for r in rows]),
              "rss": _median([r[2] for r in rows]), "text": text, "processes": 1,
              "requests": 2}
    if error:
        result["error"] = error
    return result


def warm_read(binary, addr):
    """aletheia persists nothing, so a fresh-process read is the same work as
    first_answer (reported as such, warm_cache_used False). `live` adds the closest warm
    read the tool has: repeat `decompile` requests on a live server that already opened
    the file and answered once. Every request still reloads the image and recomputes
    CFG, folding and the IR pipeline. Live figures: per-request wall from the host clock,
    CPU from /proc of the tool process, rss = its VmHWM."""
    result = first_answer(binary, addr)
    result.update(persisted=False, warm_cache_used=False, live=_live_read(binary, addr))
    return result


def _live_read(binary, addr):
    server = Server(binary)
    entry = _hex(_int(addr))
    walls, cpus, text, error = [], [], None, None
    try:
        server.call("decompile", session=server.session, entry=entry)  # unrecorded warm-up
        for _ in range(REPEAT):
            reply = server.call("decompile", session=server.session, entry=entry)
            walls.append(server.last_wall)
            cpus.append(server.last_cpu)
            text = reply.get("pseudocode") or None
    except RuntimeError as e:
        error = str(e)
    rss = server.hwm()
    server.close()
    result = {"wall": _median(walls), "cpu": _median(cpus), "rss": rss,
              "answered": text is not None, "rounds": len(walls)}
    if error:
        result["error"] = error
    return result


def list_functions(binary):
    """Every function entry from the full listing, with listing names (symbols, exports,
    PLT/import thunk names); None for `sub_<hex>`."""
    run, path = _listing(binary)
    try:
        if run["exit"] != 0:
            raise RuntimeError((run["stderr"] or "timeout")[:300])
        return [(_hex(va), name) for va, name in sorted(_listing_functions(path).items())]
    finally:
        os.unlink(path)


def decompile(binary, addr):
    _first, _cpu, _rss, text, _error = _decompile_once(binary, addr)
    return text


# ------------------------------------------------------------------ agent tasks

def find_by_name(binary, name):
    """One CLI process: the full listing, matched on function header names."""
    run, path = _listing(binary)
    try:
        _cost([run])
        if run["exit"] != 0:
            return None, 1
        hits = sorted(va for va, n in _listing_functions(path).items() if n == name)
        return ([_hex(v) for v in hits] or None), 1
    finally:
        os.unlink(path)


def find_by_string(binary, text):
    """One CLI process: the full listing; functions with an instruction annotated
    `; "<string>"` whose string contains `text`. Shared blocks appear under every
    function that reaches them, so all such functions are reported."""
    run, path = _listing(binary)
    try:
        _cost([run])
        if run["exit"] != 0:
            return None, 1
        hits = set()
        for entry, _name, insn, line in _iter_listing(path):
            if insn is None:
                continue
            m = STRING_NOTE.search(line)
            if m and text in m.group(1):
                hits.add(entry)
        return ([_hex(v) for v in sorted(hits)] or None), 1
    finally:
        os.unlink(path)


def _server_task(binary, fn):
    server = Server(binary)
    try:
        answer = fn(server)
    except RuntimeError:
        answer = None
    requests = server.requests
    wall, cpu, rss = server.close()
    _cost([{"wall": wall, "cpu": cpu, "rss": rss}])
    return answer, requests


def find_by_address(binary, addr):
    """Server with the file open + one `locate` request: the entry of the first function,
    by ascending entry, with a block covering addr (aletheia names none here)."""
    def task(server):
        return server.call("locate", session=server.session, va=_hex(_int(addr))).get("function")
    return _server_task(binary, task)


def xrefs_to(binary, addr):
    """Server with the file open + one `xrefs` request; answer is the sorted unique `from`
    addresses of every reference kind (call, branch, cbranch, read, write, addr, imm)."""
    def task(server):
        reply = server.call("xrefs", session=server.session, va=_hex(_int(addr)))
        froms = sorted({_int(x["from"]) for x in reply.get("to", [])})
        return [_hex(v) for v in froms] or None
    return _server_task(binary, task)


def callers(binary, addr):
    """Server with the file open + one `xrefs` request, keeping `call` refs; then each call
    site is mapped to its function with one `locate` when there is a single site (2
    calls), else with one full-listing CLI process (2 calls), the fewer an agent needs.
    Shared blocks map to the first function by ascending entry, as `locate` does."""
    server = Server(binary)
    sites, answer = [], None
    try:
        reply = server.call("xrefs", session=server.session, va=_hex(_int(addr)))
        sites = sorted({_int(x["from"]) for x in reply.get("to", []) if x.get("kind") == "call"})
        if len(sites) <= 1:
            funcs = set()
            for site in sites:
                loc = server.call("locate", session=server.session, va=_hex(site))
                func = loc.get("function")
                if func is not None:
                    funcs.add(_int(func))
            answer = [_hex(v) for v in sorted(funcs)] or None
    except RuntimeError:
        answer = None
    requests = server.requests
    wall, cpu, rss = server.close()
    runs = [{"wall": wall, "cpu": cpu, "rss": rss}]
    if len(sites) > 1:
        run, path = _listing(binary)
        runs.append(run)
        try:
            found = _containing(path, sites) if run["exit"] == 0 else {}
        finally:
            os.unlink(path)
        answer = [_hex(v) for v in sorted(set(found.values()))] or None
        requests += 1
    _cost(runs)
    return answer, requests

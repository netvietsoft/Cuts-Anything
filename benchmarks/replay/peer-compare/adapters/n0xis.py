"""Adapter for N0xis (https://github.com/Structio-labs/n0xis), the `n0xis` CLI, its `serve`
session and the `n0xis-mcp` stdio server.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

License: PolyForm Noncommercial 1.0.0 (Copyright (c) 2026 Tymofii Kosovskyi). Built and run
here only for internal, noncommercial benchmarking; no N0xis code is copied into cuts.

Build (commit 0bd7ea3, version 0.3.9): `cargo fetch` in the network sandbox, then
`cargo build --release --offline -p n0xis-cli -p n0xis-mcp` in the offline sandbox
(Rust stable 1.100.0, default features; /etc/alternatives bound read-only so `cc` resolves
for ring). Binaries: PEER/bin/n0xis and PEER/bin/n0xis-mcp. The self-update client is
linked in but inert here: N0X_NO_UPDATE_CHECK=1, stderr is never a terminal and the
sandbox has no network.

What N0xis offers headlessly:
- Every CLI command prints one JSON envelope (`{"ok":true,"data":...}` or
  `{"ok":false,"error":{"code":...}}`, exit 2). Commands take `--file <image>`.
- Persistence: a project directory `.n0x/` found by walking up from the cwd (else a
  global dir under HOME, which here is a tmpfs). The adapter gives each corpus file its
  own project, PEER/out/proj/<binary>/.n0x (cwd /out/proj/<binary>). It holds a
  content-addressed discover cache, IR (CFG) cache, reverse-xref index, decomp cache,
  RTTI names and an answers cache.
- `analyse` = `analyze --file F` (discovery, RTTI names, reverse-xref index, IR cache for
  every function; it decompiles nothing) followed by a whole-binary decompile: one
  `serve --file F` process fed `decomp pseudo --addr A` for every function the
  `function discover --limit 0` list gives (stdout to a file under /out). Wall/CPU are
  summed per run, RSS is the larger. Per-phase figures are in `pipeline`, `listing` and
  `decompile_all`. `disk` is the project dir (the serve dump is not counted, it is
  reported as `dump_bytes`). If the serve process dies mid-way it is restarted after the
  last answered address (the unanswered one counts as failed), within SWEEP_BUDGET_S.
- `first_answer` = one `decomp pseudo --file F --addr A` process in an empty project
  (it discovers what it needs on its own); `warm_read` = the same process in the
  persisted project (decomp cache hit after `analyse`), plus `live`: repeated
  `decomp_pseudo` calls on one `n0xis-mcp` stdio server.
- Pseudocode is `data.pseudo` (list of lines) of `n0x.decomp.pseudo.v1`; `quality` and
  `flags` are kept by `decompile_meta`.
- Agent tasks run in the persisted project (N0XIS_TASK_MODE=cold: an empty one per call):
  find_by_name: `function discover --limit 0` (1; there is no name-search command, the
    adapter filters the list's `name`);
  find_by_string: `xref string --query T --limit 1000` + `function discover --limit 0`
    to map each referencing instruction to its containing function (2; the xref rows
    carry no function);
  find_by_address: `why --addr A` (1; `data.function.found.start`);
  xrefs_to: `xref to --addr A` (1; code refs and data words);
  callers: `xref to --addr A` (`call` rows only) + `function discover --limit 0` (2).
- Formats: PE and ELF (x86-64, x86, AArch64, ARMv7). Mach-O is refused with
  `load-failed`, so macho-* binaries are `unsupported`.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the
tool's rusage; see README.md).
"""
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "n0xis"
VERSION = "0bd7ea3e77d3ec2e01ae7e512de852f19c638304"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
TASK_MODE = os.environ.get("N0XIS_TASK_MODE", "warm")
DECOMPILE_ALL = os.environ.get("N0XIS_DECOMPILE_ALL", "1") != "0"
MIN_FUNCTIONS = int(os.environ.get("N0XIS_MIN_FUNCTIONS", "10"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/n0xis"
MCP = "/tool/n0xis-mcp"
TIME_FILE = ".gnu-time"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def _proj_dir(binary):
    """Persistent project of one corpus file: PEER/out/proj/<binary> (holds .n0x/)."""
    d = PEER / "out" / "proj" / Path(binary).name
    (d / ".n0x").mkdir(parents=True, exist_ok=True)
    return d


def _inner(path):
    return "/out/" + str(Path(path).relative_to(PEER / "out"))


def sandbox(argv, cwd="/tmp"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). HOME is a tmpfs; cwd selects the .n0x project."""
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
        "--setenv", "HOME", "/tmp",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--setenv", "N0X_NO_UPDATE_CHECK", "1",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", cwd,
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _fresh_dir():
    root = PEER / "out" / "work"
    root.mkdir(parents=True, exist_ok=True)
    d = Path(tempfile.mkdtemp(prefix="run-", dir=root))
    (d / ".n0x").mkdir()
    return d


def _tree_bytes(path):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def _wipe_project(binary):
    d = PEER / "out" / "proj" / Path(binary).name
    shutil.rmtree(d, ignore_errors=True)
    return _proj_dir(binary)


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


def run_measured(argv, project=None, timeout=None, stdin=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    `project` is the host project dir used as cwd (default: a fresh empty project under
    PEER/out/work, removed afterwards, i.e. a cold cache)."""
    scratch = _fresh_dir()
    cwd = project if project is not None else scratch
    tfile = scratch / TIME_FILE
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", _inner(tfile), *argv],
                    cwd=_inner(cwd))]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, input=stdin,
                              stdin=None if stdin is not None else subprocess.DEVNULL,
                              capture_output=True, timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(tfile)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    res["doc"] = _envelope(res["stdout"])
    shutil.rmtree(scratch, ignore_errors=True)
    return res


def _envelope(text):
    for ln in text.splitlines():
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                return json.loads(ln)
            except ValueError:
                return None
    return None


def _ok(r):
    d = r.get("doc")
    return bool(d and d.get("ok"))


def _error(r):
    if r["timed_out"]:
        return "timeout"
    d = r.get("doc")
    if d and not d.get("ok"):
        e = d.get("error") or {}
        return f"{e.get('code')}: {str(e.get('message'))[:250]}"
    tail = [ln for ln in r["stderr"].strip().splitlines() if ln.strip()]
    return (tail[-1] if tail else f"exit {r['exit']}")[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _median_runs(runs, **extra):
    ok = [r for r in runs if r.get("exit") == 0]
    pick = ok or runs
    out = {"wall": _med(r["wall"] for r in pick), "cpu": _med(r["cpu"] for r in pick),
           "rss": _med(r["rss"] for r in pick),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                       for r in runs]}
    out.update(extra)
    return out


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max((r["rss"] or 0) for r in runs), processes=len(runs),
                      task_mode=TASK_MODE, **extra)
    bad = [r for r in runs if not _ok(r)]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _n0x(binary, *args, project=None, **kw):
    return run_measured([CLI, *args, "--file", corpus_path(binary), "--quiet"],
                        project=project, **kw)


def _task_project(binary):
    return None if TASK_MODE == "cold" else _proj_dir(binary)


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------------ parsing

def _functions_from(r):
    """[(va, name, end|None)] from a `function discover` envelope, or None."""
    if not _ok(r):
        return None
    rows = []
    for f in r["doc"]["data"].get("functions", []):
        rows.append((_hex(f["va"]), f.get("name") or "", _hex(f["end"]) if f.get("end") else None))
    return rows


def _pseudo_doc(doc):
    if not doc or not doc.get("ok"):
        return None
    lines = (doc.get("data") or {}).get("pseudo")
    if not lines:
        return None
    text = "\n".join(lines)
    return text if "{" in text else None


def _pseudo_text(r):
    return _pseudo_doc(r.get("doc"))


def _discover(binary, project):
    return _n0x(binary, "function", "discover", "--limit", "0", project=project)


# ------------------------------------------------------------------ interface

def supports(binary):
    """`function discover` and `decomp pseudo` of the first listed function, in the
    binary's project. Mach-O answers `load-failed` (unsupported)."""
    proj = _proj_dir(binary)
    r = _discover(binary, proj)
    rows = _functions_from(r)
    if rows is None:
        detail = _error(r)
        st = "unsupported" if any(k in detail for k in ("load-failed", "bad-arch", "unsupported")) \
            else "failed"
        return {"status": st, "detail": detail}
    if not rows:
        return {"status": "failed", "functions": 0, "detail": "no functions discovered"}
    probe = rows[0][0]
    d = _n0x(binary, "decomp", "pseudo", "--addr", probe, project=proj)
    text = _pseudo_text(d)
    n = len(rows)
    status = "supported" if (text and n >= MIN_FUNCTIONS) else "partial"
    detail = f"functions={n} decompile({probe})={'ok' if text else _error(d)}"
    if "a64" in binary or "arm64" in binary:
        status = "partial" if status == "supported" else status
        detail += "; AArch64: no SSA optimization or flag-precise conditions (x64-only, per docs)"
    return {"status": status, "functions": n, "detail": detail}


def _decompile_all(binary, proj, addrs, budget):
    """One `serve --file F` process per attempt, fed `decomp pseudo --addr A` lines;
    stdout goes to PEER/out/decomp/<binary>.jsonl. Restarts after a crash. Returns
    (runs, answered, ok_count, failed_addrs, dump_bytes)."""
    dump_dir = PEER / "out" / "decomp"
    dump_dir.mkdir(parents=True, exist_ok=True)
    dump = dump_dir / (Path(binary).name + ".jsonl")
    try:
        dump.unlink()
    except OSError:
        pass
    runs, ok_count, failed, pos = [], 0, [], 0
    t0 = time.perf_counter()
    while pos < len(addrs):
        left = budget - (time.perf_counter() - t0)
        if left <= 1:
            break
        req = dump_dir / (Path(binary).name + ".req")
        part = dump_dir / (Path(binary).name + f".part{len(runs)}")
        req.write_text("".join(f"decomp pseudo --addr {a}\n" for a in addrs[pos:]))
        r = run_measured(["/bin/sh", "-c", f'exec {CLI} serve --file "$1" < "$2" > "$3"', "sh",
                          corpus_path(binary), _inner(req), _inner(part)],
                         project=proj, timeout=left)
        runs.append(r)
        answered = 0
        with open(part, "r", encoding="utf-8", errors="replace") as f, \
                open(dump, "a", encoding="utf-8") as out:
            first = True
            for ln in f:
                if first:  # ready banner
                    first = False
                    continue
                try:
                    doc = json.loads(ln)
                except ValueError:
                    break  # a line cut by a crash
                if _pseudo_doc(doc):
                    ok_count += 1
                else:
                    failed.append(addrs[pos + answered])
                answered += 1
                out.write(ln)
        part.unlink()
        req.unlink()
        pos += answered
        if r["exit"] == 0 and pos >= len(addrs):
            break
        if r["timed_out"]:
            break
        if pos < len(addrs):  # the process died on addrs[pos]
            failed.append(addrs[pos])
            pos += 1
    dump_bytes = dump.stat().st_size if dump.exists() else 0
    return runs, pos, ok_count, failed, dump_bytes


def analyse(binary):
    """Whole-binary analysis from an empty project, REPEAT times: `analyze` (discovery,
    RTTI, xref index, IR cache) + `function discover --limit 0` (the list, from the
    discover cache) + a whole-binary decompile through one `serve` session
    (N0XIS_DECOMPILE_ALL=0 skips it). The project of the last run stays."""
    pipe_runs, list_runs, dec_runs, sums = [], [], [], []
    functions, extra, dec = 0, {}, None
    for _ in range(REPEAT):
        proj = _wipe_project(binary)
        a = _n0x(binary, "analyze", project=proj, timeout=SWEEP_BUDGET)
        pipe_runs.append(a)
        if not _ok(a):
            sums.append(dict(a))
            continue
        data = a["doc"]["data"]
        functions = data.get("functions", 0)
        extra = {k: data.get(k) for k in ("xref_targets", "cached_functions", "rtti_classes")}
        parts = [a]
        if DECOMPILE_ALL:
            lst = _discover(binary, proj)
            list_runs.append(lst)
            parts.append(lst)
            rows = _functions_from(lst) or []
            addrs = [va for va, _n, _e in rows]
            dr, answered, okc, failed, dump_bytes = _decompile_all(
                binary, proj, addrs, max(1.0, SWEEP_BUDGET - a["wall"] - lst["wall"]))
            parts.extend(dr)
            dec_runs.extend(dr)
            dec = {"listed": len(addrs), "answered": answered, "decompiled": okc,
                   "failed": len(failed), "failed_sample": failed[:20],
                   "processes": len(dr), "dump_bytes": dump_bytes,
                   "complete": answered == len(addrs)}
        sums.append({"wall": sum(p["wall"] for p in parts),
                     "cpu": sum(p["cpu"] or 0 for p in parts),
                     "rss": max(p["rss"] or 0 for p in parts),
                     "exit": 0 if all(p["exit"] == 0 for p in parts) else parts[-1]["exit"],
                     "timed_out": any(p["timed_out"] for p in parts)})
    last = pipe_runs[-1]
    proj = _proj_dir(binary)
    disk = _tree_bytes(proj / ".n0x")
    out = _median_runs(sums, functions=functions, disk=disk, persisted=True,
                       pipeline=_median_runs(pipe_runs),
                       listing=_median_runs(list_runs) if list_runs else None,
                       decompile_all=dict(_median_runs(dec_runs), **(dec or {})) if dec_runs else None,
                       mode="analyze + function discover + serve(decomp pseudo per function)"
                       if DECOMPILE_ALL else "analyze", **extra)
    if not _ok(last):
        out.update(status="failed", error=_error(last))
    elif functions == 0:
        out["status"] = "failed"
    elif DECOMPILE_ALL and not (dec and dec["complete"] and dec["failed"] == 0):
        out["status"] = "partial"
    else:
        out["status"] = "complete"
    if out.get("status") != "failed" and ("a64" in binary or "arm64" in binary):
        out["note"] = "AArch64 decompile is partial per N0xis's own ledger"
    return out


def _decomp_proc(binary, addr, project=None):
    return _n0x(binary, "decomp", "pseudo", "--addr", _hex(addr), project=project)


def first_answer(binary, addr):
    """One `decomp pseudo --file F --addr A` process in an empty project, REPEAT times."""
    runs = [_decomp_proc(binary, addr) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    out = _median_runs(runs, text=text, processes=1)
    if not text:
        out["error"] = _error(runs[-1])
    return out


def _proc_cpu_tree(root_pid):
    """utime+stime (seconds) of root_pid and its descendants, read from the host /proc."""
    tck = os.sysconf("SC_CLK_TCK")
    kids, stats = {}, {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            raw = Path(f"/proc/{p}/stat").read_text()
        except OSError:
            continue
        rest = raw[raw.rfind(")") + 2:].split()
        kids.setdefault(int(rest[1]), []).append(int(p))
        stats[int(p)] = (int(rest[11]) + int(rest[12])) / tck
    total, todo = 0.0, [root_pid]
    while todo:
        p = todo.pop()
        total += stats.get(p, 0.0)
        todo.extend(kids.get(p, []))
    return total


def mcp_argv(binary=None):
    """The sandboxed command line of the `n0xis-mcp` stdio server, cwd in the binary's
    project (so it shares the persisted .n0x caches). Tools take `file` per call
    (`/corpus/<name>`) or an `attach` first."""
    cwd = _inner(_proj_dir(binary)) if binary else "/tmp"
    return ["taskset", "-c", CPU, *sandbox([MCP], cwd=cwd)]


class McpSession:
    """`n0xis-mcp` in the offline sandbox (pinned), driven over stdio (newline JSON-RPC)."""

    def __init__(self, binary):
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(mcp_argv(binary), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.next_id = 0
        self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                    "clientInfo": {"name": "bench", "version": "0"}})
        self.proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.proc.stdin.flush()
        self.ready_s = time.perf_counter() - t0
        self.ready_cpu = _proc_cpu_tree(self.proc.pid)

    def request(self, method, params):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("n0xis-mcp exited")
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if doc.get("id") == self.next_id:
                return doc

    def call(self, tool, **args):
        doc = self.request("tools/call", {"name": tool, "arguments": args})
        if "error" in doc:
            return None, doc["error"].get("message")
        parts = doc.get("result", {}).get("content", [])
        return "".join(p.get("text", "") for p in parts), None

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=30)
        except Exception:  # noqa: BLE001
            self.proc.kill()


def live_read(binary, addr, k=None):
    """Latency of `decomp_pseudo` on one running MCP server (persisted project), the
    first request discarded: medians of k requests. CPU from the host /proc of the
    sandboxed process tree (supervisor + worker)."""
    k = k or max(REPEAT, 5)
    s = McpSession(binary)
    try:
        args = {"file": corpus_path(binary), "addr": _hex(addr)}
        s.call("decomp_pseudo", **args)
        walls, cpus, text, err = [], [], None, None
        for _ in range(k):
            c0 = _proc_cpu_tree(s.proc.pid)
            t0 = time.perf_counter()
            text, err = s.call("decomp_pseudo", **args)
            walls.append(time.perf_counter() - t0)
            cpus.append(_proc_cpu_tree(s.proc.pid) - c0)
        ok = False
        try:
            ok = bool(_pseudo_doc(json.loads(text))) if text else False
        except ValueError:
            ok = bool(text and "{" in text)
        return {"wall": _med(walls), "cpu": _med(cpus), "requests": k,
                "server_ready_s": s.ready_s, "server_ready_cpu": s.ready_cpu,
                "text_ok": ok, "error": err, "via": "n0xis-mcp decomp_pseudo"}
    finally:
        s.close()


def warm_read(binary, addr, with_live=True):
    """A fresh `decomp pseudo` process in the persisted project (after `analyse`, the
    decomp cache holds the function). `live`: MCP repeat requests."""
    proj = _proj_dir(binary)
    if not any((proj / ".n0x").iterdir()):
        _n0x(binary, "analyze", project=proj, timeout=SWEEP_BUDGET)
    runs = [_decomp_proc(binary, addr, project=proj) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    out = _median_runs(runs, text=text, processes=1, persisted=True,
                       warm_cache_used=(proj / ".n0x" / "decomp-cache").is_dir())
    if not text:
        out["error"] = _error(runs[-1])
    if with_live:
        try:
            out["live"] = live_read(binary, addr)
        except Exception as e:  # noqa: BLE001
            out["live"] = {"error": str(e)[:300]}
    return out


def list_functions(binary):
    """Every function `function discover --limit 0` lists (persisted project)."""
    rows = _functions_from(_discover(binary, _proj_dir(binary))) or []
    return sorted(((a, n) for a, n, _e in rows), key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """`decomp pseudo` text (`data.pseudo` lines joined) in the persisted project; None
    when the command fails or returns no body."""
    return _pseudo_text(_decomp_proc(binary, addr, project=_proj_dir(binary)))


def decompile_meta(binary, addr):
    """The `decomp pseudo` envelope's quality/flags/instruction_count, or the error."""
    r = _decomp_proc(binary, addr, project=_proj_dir(binary))
    if not _ok(r):
        return {"error": _error(r)}
    d = r["doc"]["data"]
    return {k: d.get(k) for k in ("quality", "flags", "instruction_count", "end_address",
                                  "signature", "cut")}


# ------------------------------------------------------------------ agent tasks

def _name_matches(sym, name):
    bare = name.lstrip("_")
    s = sym.split("@", 1)[0]
    return sym == name or s == name or s.lstrip("_") == bare


def _containing(rows, addr):
    """Entry of the listed function containing addr: the nearest start at or below it
    whose stated end is past it; a start with no stated end counts only if it is the
    nearest (same rule as `why`)."""
    a = int(addr, 16)
    below = [(int(va, 16), va, end) for va, _n, end in rows if int(va, 16) <= a]
    if not below:
        return None
    below.sort()
    _v, va, end = below[-1]
    if end is None or int(end, 16) > a:
        return va
    for _v, va, end in reversed(below[:-1]):
        if end is not None and int(end, 16) > a:
            return va
    return None


def find_by_name(binary, name):
    """One `function discover --limit 0`; the adapter keeps the rows whose `name` matches
    (leading underscores and `@...` suffixes ignored)."""
    r = _discover(binary, _task_project(binary))
    _cost([r])
    rows = _functions_from(r)
    if rows is None:
        return None, 1
    hits = [va for va, n, _e in rows if _name_matches(n, name)]
    return (_by_addr(hits) or None), 1


def find_by_string(binary, text, limit=1000):
    """`xref string --query TEXT --limit N` (UTF-8, and UTF-16LE for 2+ code units) and
    `function discover --limit 0` to map each referencing instruction to its function."""
    proj = _task_project(binary)
    r = _n0x(binary, "xref", "string", "--query", text, "--limit", str(limit), project=proj)
    runs = [r]
    if not _ok(r):
        _cost(runs)
        return None, 1
    hits = r["doc"]["data"].get("hits", [])
    froms = {x["from"] for h in hits for x in h.get("xrefs", []) if x.get("from")}
    if not froms:
        _cost(runs, strings_matched=len(hits))
        return None, 1
    fr = _discover(binary, proj)
    runs.append(fr)
    rows = sorted(_functions_from(fr) or [], key=lambda x: int(x[0], 16))
    found, unattributed = set(), set()
    for f in froms:
        c = _containing(rows, f)
        (found.add(c) if c else unattributed.add(f))
    _cost(runs, strings_matched=len(hits), references=len(froms),
          unattributed_sources=_by_addr(unattributed)[:50])
    return (_by_addr(found) or None), len(runs)


def find_by_address(binary, addr):
    """One `why --addr A`: the listed function containing A (`data.function.found`)."""
    r = _n0x(binary, "why", "--addr", _hex(addr), project=_task_project(binary))
    _cost([r])
    if not _ok(r):
        return None, 1
    fn = r["doc"]["data"].get("function") or {}
    found = fn.get("found")
    if not found:
        return None, 1
    ans = {"address": _hex(found["start"])}
    end = (found.get("end") or {}).get("va")
    if end:
        ans["end"] = _hex(end)
    name = (found.get("name") or {}).get("name")
    if name:
        ans["name"] = name
    return ans, 1


def _xref_to(binary, addr, proj):
    r = _n0x(binary, "xref", "to", "--addr", _hex(addr), project=proj)
    refs = r["doc"]["data"].get("refs", []) if _ok(r) else []
    return r, refs


def xrefs_to(binary, addr):
    """One `xref to --addr A`: sorted distinct `from` of every reference row (code refs,
    data words, jump-table entries)."""
    r, refs = _xref_to(binary, addr, _task_project(binary))
    kinds = {}
    for x in refs:
        kinds[x.get("kind")] = kinds.get(x.get("kind"), 0) + 1
    _cost([r], by_kind=kinds)
    if not _ok(r):
        return None, 1
    return (_by_addr(_hex(x["from"]) for x in refs if x.get("from")) or None), 1


def callers(binary, addr):
    """`xref to --addr A` (rows of kind `call`; tail-call jumps are not counted) + `function discover
    --limit 0` to map each call site to its containing function's entry."""
    proj = _task_project(binary)
    r, refs = _xref_to(binary, addr, proj)
    runs = [r]
    if not _ok(r):
        _cost(runs)
        return None, 1
    sites = {_hex(x["from"]) for x in refs if x.get("kind") == "call" and x.get("from")}
    if not sites:
        _cost(runs, call_sites=0)
        return None, 1
    fr = _discover(binary, proj)
    runs.append(fr)
    rows = sorted(_functions_from(fr) or [], key=lambda x: int(x[0], 16))
    found, unattributed = set(), set()
    for s in sites:
        c = _containing(rows, s)
        (found.add(c) if c else unattributed.add(s))
    _cost(runs, call_sites=len(sites), unattributed_sites=_by_addr(unattributed)[:50])
    return (_by_addr(found) or None), len(runs)

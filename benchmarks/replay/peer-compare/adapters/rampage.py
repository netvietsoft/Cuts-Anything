"""Adapter for rampage (https://github.com/dsablic/rampage), the `rampage` CLI and its stdio
MCP server (`rampage server serve`).

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit a72bc45, rampage 1.8.0, Apache-2.0; vendored Ghidra 12.1.4 decompiler C++):
`cargo fetch` in the network sandbox, then
`cargo build --release --offline -p rampage-cli -p rampage-worker` in the offline sandbox
(Rust 1.100.0 as pinned by rust-toolchain.toml; `/etc/alternatives` bound read-only so `cc`
resolves for the cc-crate builds of the Ghidra C++, capstone, SQLite). Binaries:
PEER/bin/rampage and PEER/bin/rampage-worker (the worker must sit beside rampage).

What rampage offers headlessly:
- One process per question: `rampage [--json] <noun> <verb> FILE ...`. Function discovery
  (functions, blocks, xrefs, switch tables, noreturn facts) is kept in a per-user SQLite
  "analysis store" keyed by the file's SHA-256 + the rampage executable, and reused by any
  later process. The adapter points `RAMPAGE_ANALYSIS_CACHE` at one file per corpus binary,
  PEER/out/store/<binary>/store.sqlite. The store holds discovery only, not pseudocode:
  every `decompile` decompiles again.
- Decompilation runs the embedded Ghidra decompiler in a supervised `rampage-worker` child
  (30 s deadline and 1 GiB memory limit per request as shipped; no CLI flag changes them
  for `function decompile`). The worker extracts the bundled SLEIGH specs (about 8 MB) to
  `$HOME/.cache/rampage/specs-<hash>` on first use. Cold runs get a fresh, empty HOME;
  warm runs and tasks use PEER/out/home (specs already extracted).
- There is no whole-binary decompile command (`binary analyze` takes at most 16 explicit
  functions). `analyse` is therefore whole-binary discovery: `function list --json` from an
  empty store, which also writes the store. `decompile_sweep()` decompiles every listed
  function through one MCP session (budget SWEEP_BUDGET_S) and is reported separately.
- `first_answer` = one `function decompile FILE --at ADDR` process with an empty store and
  empty HOME (discovery + spec extraction + worker). `warm_read` = the same process on the
  persisted store and spec cache, plus `live`: repeated MCP `decompile` requests on one
  running server (not cached there either, so each request starts a worker).
- `function decompile --at` is a containing-function query: a non-entry address decompiles
  the function around it.
- Agent tasks (one CLI process each unless stated), on the binary's persisted store by
  default (`RAMPAGE_TASK_MODE=cold` gives every call an empty store):
  find_by_name: `function list --json --name NAME` (case-insensitive substring), exact
  names kept (leading underscores and `@plt`/`@...` suffixes ignored) (1);
  find_by_string: `binary search --query-json` with mode `functions_referencing` and a
  `string` reference (substring match) in utf8, then utf16_le when utf8 found nothing
  (1 or 2);
  find_by_address: `function summarize --json --view summary --at ADDR`: the function
  containing ADDR (`graph.address`) (1);
  xrefs_to: `function xrefs --json --to ADDR`, sorted distinct `from` (1);
  callers: the same xrefs rows of kind call/tail-call; rows carry the caller's name only,
  so names that are not `sub_<hex>` are mapped through one `function list --json`
  (1, or 2 when such a name occurs).
- Corpus coverage (smoke run 2026-11-20): all 8 files load and list functions (notepad
  477, ntdll 4645, shell32 24741, tar 821, python3.12 17210, elf-a64-gofmt 3181,
  macho-arm64-gofmt 3233, BootabilityBrain 13953). On macho-arm64-BootabilityBrain every
  sampled decompile fails (`decompiler: Syntax error at line 0 in stream / extern {_`),
  so it is `partial`; the other 7 decompile. Functions far above ~10k instructions hit
  the worker's 30 s deadline (notepad 0x140013154).
- `<binary>.rampage` annotation sidecars are written only on edits; nothing here edits, so
  the read-only /corpus mount is fine.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed, under
taskset with /usr/bin/time INSIDE bwrap (outside it the PID namespace hides the tool's
rusage; see README.md). The worker is a waited child of rampage, so its CPU and RSS are in
the figures (RSS is the max of the two processes, not the sum).
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "rampage"
VERSION = "a72bc452845499c77a230257f3c25304b09cb6f9"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
TASK_MODE = os.environ.get("RAMPAGE_TASK_MODE", "warm")
MIN_FUNCTIONS = int(os.environ.get("RAMPAGE_MIN_FUNCTIONS", "10"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/rampage"
TIME_FILE = ".gnu-time"
WARM_HOME = "/out/home"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def _store_dir(binary):
    d = PEER / "out" / "store" / Path(binary).name
    d.mkdir(parents=True, exist_ok=True)
    return d


def _inner(path):
    return "/out/" + str(Path(path).relative_to(PEER / "out"))


def _warm_home():
    (PEER / "out" / "home").mkdir(parents=True, exist_ok=True)
    return WARM_HOME


def sandbox(argv, work="/tmp", home="/tmp", store="off"):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    only PEER/out writable (at /out). cwd is `work`, HOME is `home`;
    RAMPAGE_ANALYSIS_CACHE is `store` (a file path, or `off`)."""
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
        "--setenv", "HOME", home,
        "--setenv", "PATH", "/tool:/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--setenv", "RAMPAGE_ANALYSIS_CACHE", store,
        "--unsetenv", "RAMPAGE_WORKER",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", work,
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _fresh_work():
    root = PEER / "out" / "work"
    root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="run-", dir=root))


def _tree_bytes(path):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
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


def run_measured(argv, store=None, warm_home=False, timeout=None):
    """One sandboxed process: `taskset -c CPU bwrap ... /usr/bin/time -o ... <argv>`.
    cwd is a fresh dir under PEER/out/work, removed afterwards. `store` is the host store
    dir (default: an empty one inside the work dir, i.e. a cold store). HOME is the work
    dir (cold: no extracted specs) unless `warm_home`."""
    work = _fresh_work()
    inner = "/out/work/" + work.name
    store_file = (_inner(store) if store is not None else inner + "/store") + "/store.sqlite"
    home = _warm_home() if warm_home else inner
    cmd = ["taskset", "-c", CPU,
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"{inner}/{TIME_FILE}", *argv],
                    work=inner, home=home, store=store_file)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    shutil.rmtree(work, ignore_errors=True)
    return res


def _error(r):
    if r["timed_out"]:
        return "timeout"
    lines = [ln for ln in (r["stderr"].strip() or r["stdout"].strip()).splitlines() if ln.strip()]
    errs = [ln for ln in lines if "error" in ln.lower() or ln.startswith("rampage:")]
    return ((errs or lines or [f"exit {r['exit']}"])[-1])[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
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
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _rampage(binary, *args, store=None, warm_home=False, json_out=True, **kw):
    """`rampage [--json] <args...>` where the literal FILE in args is replaced by the
    corpus path."""
    argv = [CLI] + (["--json"] if json_out else []) + \
        [corpus_path(binary) if a is FILE else a for a in args]
    return run_measured(argv, store=store, warm_home=warm_home, **kw)


FILE = object()  # placeholder for the corpus path in _rampage args


def _task_store(binary):
    return None if TASK_MODE == "cold" else _store_dir(binary)


def _task_warm():
    return TASK_MODE != "cold"


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _by_addr(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


def _wipe(path):
    shutil.rmtree(path, ignore_errors=True)
    Path(path).mkdir(parents=True, exist_ok=True)


def _json(r):
    if r["exit"] != 0:
        return None
    try:
        return json.loads(r["stdout"])
    except ValueError:
        return None


# ------------------------------------------------------------------ parsing

def _functions_from(r):
    doc = _json(r)
    if not isinstance(doc, list):
        return None
    return [(_hex(row["address"]), row.get("name", ""), row.get("size")) for row in doc]


_RECOVERY = re.compile(r"/\* Recovery: (.*?) \*/\s*$")


def _pseudo_text(r):
    if r["exit"] != 0:
        return None
    text = r["stdout"].strip("\n")
    return text if "{" in text else None


def _recovery(text):
    m = _RECOVERY.search(text or "")
    return m.group(1) if m else ("no_reported_issues" if text else None)


# ------------------------------------------------------------------ interface

def supports(binary):
    """`function list` (discovery, stored) and `function decompile` of the first listed
    non-stub function. `unsupported` when the loader rejects the file."""
    store = _store_dir(binary)
    r = _rampage(binary, "function", "list", FILE, store=store)
    rows = _functions_from(r)
    if rows is None:
        detail = _error(r)
        low = detail.lower()
        st = "unsupported" if ("unsupported" in low or "not a" in low or "unknown" in low) \
            else "failed"
        return {"status": st, "detail": detail}
    if not rows:
        return {"status": "failed", "functions": 0, "detail": "no functions discovered"}
    probe = next((a for a, n, s in rows if "@" not in n and (s or 0) >= 16), rows[0][0])
    d = _rampage(binary, "function", "decompile", FILE, "--at", probe, store=store,
                 warm_home=True, json_out=False)
    text = _pseudo_text(d)
    n = len(rows)
    status = "supported" if (text and n >= MIN_FUNCTIONS) else "partial"
    return {"status": status, "functions": n,
            "detail": f"functions={n} decompile({probe})="
                      f"{_recovery(text) if text else _error(d)}"}


def analyse(binary):
    """Whole-binary discovery from an empty store, REPEAT times: `function list --json`
    (loads the image, discovers every function, writes the analysis store). rampage has no
    whole-binary decompile command, so `decompiled` is False; see decompile_sweep(). The
    store of the last run stays for warm_read, list_functions and the tasks; `disk` is its
    size."""
    store = _store_dir(binary)
    runs = []
    for _ in range(REPEAT):
        _wipe(store)
        runs.append(_rampage(binary, "function", "list", FILE, store=store,
                             timeout=SWEEP_BUDGET))
    last = runs[-1]
    rows = _functions_from(last)
    if rows is None:
        out = _median_runs(runs, functions=0, disk=0, status="failed", persisted=False)
        out["error"] = _error(last)
        return out
    named = sum(1 for _a, n, _s in rows if not n.startswith("sub_"))
    stubs = sum(1 for _a, n, _s in rows if "@" in n)
    disk = _tree_bytes(store)
    status = "complete" if len(rows) >= MIN_FUNCTIONS else "partial"
    return _median_runs(runs, functions=len(rows), named=named, plt_or_stub=stubs,
                        disk=disk, persisted=True, decompiled=False, status=status,
                        mode="function list --json (discovery + analysis store)",
                        output_bytes=len(last["stdout"]))


def _decompile_proc(binary, addr, store=None, warm_home=False):
    return _rampage(binary, "function", "decompile", FILE, "--at", _hex(addr), store=store,
                    warm_home=warm_home, json_out=False)


def first_answer(binary, addr):
    """One `function decompile FILE --at ADDR` process with an empty store and an empty
    HOME (discovery + SLEIGH spec extraction + worker), REPEAT times."""
    runs = [_decompile_proc(binary, addr) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    out = _median_runs(runs, text=text, processes=1, recovery=_recovery(text))
    if not text:
        out["error"] = _error(runs[-1])
    return out


def _proc_cpu_tree(root_pid):
    """utime+stime (seconds) of root_pid and its live descendants, from the host /proc.
    Reaped children (the per-request workers) are included through cutime/cstime."""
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
        stats[int(p)] = sum(int(x) for x in rest[11:15]) / tck
    total, todo = 0.0, [root_pid]
    while todo:
        p = todo.pop()
        total += stats.get(p, 0.0)
        todo.extend(kids.get(p, []))
    return total


class McpSession:
    """`rampage server serve --require-worker` in the offline sandbox (pinned), driven
    over stdio (newline-delimited JSON-RPC). Binary tools take `path` per call."""

    def __init__(self, binary, store=None, warm_home=True):
        self.binary = binary
        self.path = corpus_path(binary)
        store = store if store is not None else _store_dir(binary)
        self.work = _fresh_work()
        inner = "/out/work/" + self.work.name
        home = _warm_home() if warm_home else inner
        cmd = ["taskset", "-c", CPU,
               *sandbox([CLI, "server", "serve", "--require-worker"], work=inner, home=home,
                        store=_inner(store) + "/store.sqlite")]
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
        self.next_id = 0
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "bench", "version": "0"}})
        self.ready_s = time.perf_counter() - t0
        self.proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.proc.stdin.flush()
        self.requests = 0

    def request(self, method, params):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("rampage server exited")
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if doc.get("id") == self.next_id:
                return doc

    def call(self, tool, **args):
        """(parsed JSON or text, error message or None)."""
        self.requests += 1
        args.setdefault("path", self.path)
        doc = self.request("tools/call", {"name": tool, "arguments": args})
        if "error" in doc:
            return None, doc["error"].get("message")
        res = doc.get("result", {})
        text = "".join(p.get("text", "") for p in res.get("content", []))
        if res.get("isError"):
            return None, text[:300]
        try:
            return json.loads(text), None
        except ValueError:
            return text, None

    def cpu(self):
        return _proc_cpu_tree(self.proc.pid)

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=30)
        except Exception:  # noqa: BLE001
            self.proc.kill()
        shutil.rmtree(self.work, ignore_errors=True)


def _code_of(doc):
    if isinstance(doc, dict):
        return doc.get("code")
    return None


def live_read(binary, addr, k=None):
    """Latency of MCP `decompile` on one running server (persisted store), the first
    request discarded: medians of k requests. CPU is read from the host /proc of the
    sandboxed process tree (reaped workers included via cutime/cstime)."""
    k = k or max(REPEAT, 5)
    s = McpSession(binary)
    try:
        doc, err = s.call("decompile", at=_hex(addr))
        walls, cpus = [], []
        rpc = s.request

        def timed_rpc(method, params):
            # Wall = request write -> matching reply only; call()'s json.loads of the
            # tool's text payload stays outside it.
            t0 = time.perf_counter()
            reply = rpc(method, params)
            walls.append(time.perf_counter() - t0)
            return reply

        s.request = timed_rpc
        for _ in range(k):
            c0 = s.cpu()
            doc, err = s.call("decompile", at=_hex(addr))
            cpus.append(s.cpu() - c0)
        return {"wall": _med(walls), "cpu": _med(cpus), "requests": k,
                "server_ready_s": s.ready_s, "text_ok": bool(_code_of(doc)),
                "decompiler": doc.get("decompiler") if isinstance(doc, dict) else None,
                "error": err, "via": "rampage server serve: decompile"}
    finally:
        s.close()


def warm_read(binary, addr, with_live=True):
    """A fresh `function decompile` process on the persisted store and spec cache
    (discovery is loaded, the function is decompiled again: pseudocode is not stored).
    `live`: MCP repeat requests on one server."""
    store = _store_dir(binary)
    if not any(store.glob("*.sqlite")):
        _rampage(binary, "function", "list", FILE, store=store, timeout=SWEEP_BUDGET)
    runs = [_decompile_proc(binary, addr, store=store, warm_home=True) for _ in range(REPEAT)]
    text = next((_pseudo_text(r) for r in runs if _pseudo_text(r)), None)
    out = _median_runs(runs, text=text, processes=1, persisted=True, warm_cache_used=True,
                       pseudocode_cached=False, recovery=_recovery(text))
    if not text:
        out["error"] = _error(runs[-1])
    if with_live:
        try:
            out["live"] = live_read(binary, addr)
        except Exception as e:  # noqa: BLE001
            out["live"] = {"error": str(e)[:300]}
    return out


def list_functions(binary):
    """Every function `function list --json` prints (persisted store)."""
    r = _rampage(binary, "function", "list", FILE, store=_store_dir(binary))
    rows = _functions_from(r) or []
    return sorted(((a, n) for a, n, _s in rows), key=lambda row: int(row[0], 16))


def decompile(binary, addr):
    """C from `function decompile --at ADDR` on the persisted store; a trailing
    `/* Recovery: ... */` line is kept. None when the command fails (worker timeout,
    refusal, no containing function)."""
    return _pseudo_text(_decompile_proc(binary, addr, store=_store_dir(binary),
                                        warm_home=True))


def decompile_sweep(binary, budget_s=None, limit=None):
    """Optional: one MCP session that decompiles every listed function (`list_functions`
    pages of 1000, then `decompile` with view `code` per entry; each request starts a
    supervised worker) within `budget_s` (default SWEEP_BUDGET_S). Nothing is persisted.
    Returns counts by recovery status and the session's CPU (host /proc, reaped workers
    included)."""
    budget_s = float(budget_s or SWEEP_BUDGET)
    s = McpSession(binary)
    try:
        funcs, offset = [], 0
        while True:
            page, err = s.call("list_functions", offset=offset, limit=1000)
            if not isinstance(page, dict):
                break
            items = page.get("items", [])
            funcs.extend(it["address"] for it in items)
            offset += len(items)
            if not items or offset >= page.get("total", 0):
                break
        funcs = funcs[:limit]
        c0, t0 = s.cpu(), time.perf_counter()
        ok = failed = 0
        statuses, errors, chars = {}, {}, 0
        for a in funcs:
            if time.perf_counter() - t0 > budget_s:
                break
            # view "code": the default full view (tokens + structure) refuses past the
            # 60,000-byte tool budget, which large functions exceed.
            doc, err = s.call("decompile", at=a, view="code")
            code = _code_of(doc)
            if code:
                ok += 1
                chars += len(code)
                st = doc.get("recovery_status", "?")
                statuses[st] = statuses.get(st, 0) + 1
            else:
                failed += 1
                key = (err or "no code")[:80]
                errors[key] = errors.get(key, 0) + 1
        wall = time.perf_counter() - t0
        return {"functions": len(funcs), "attempted": ok + failed, "decompiled": ok,
                "failed": failed, "recovery": statuses,
                "errors": dict(sorted(errors.items(), key=lambda kv: -kv[1])[:10]),
                "chars": chars, "wall": wall, "cpu": s.cpu() - c0,
                "complete": ok + failed == len(funcs), "budget_s": budget_s,
                "persisted": False}
    finally:
        s.close()


# ------------------------------------------------------------------ agent tasks

def _norm_name(n):
    return n.split("@", 1)[0].lstrip("_")


def find_by_name(binary, name):
    """One `function list --json --name NAME` (case-insensitive substring); exact names
    kept (leading underscores and `@...` suffixes ignored, exact spelling preferred)."""
    r = _rampage(binary, "function", "list", FILE, "--name", name, store=_task_store(binary),
                 warm_home=_task_warm())
    _cost([r])
    rows = _functions_from(r)
    if rows is None:
        return None, 1
    exact = [a for a, n, _s in rows if n == name]
    loose = [a for a, n, _s in rows if _norm_name(n) == _norm_name(name)]
    return (_by_addr(exact or loose) or None), 1


def _search_strings(binary, text, encoding):
    req = {"mode": {"kind": "functions_referencing",
                    "reference": {"kind": "string", "text": text, "encoding": encoding}},
           "limit": 1000}
    r = _rampage(binary, "binary", "search", FILE, "--query-json", json.dumps(req),
                 store=_task_store(binary), warm_home=_task_warm())
    doc = _json(r)
    hits = doc.get("hits", []) if isinstance(doc, dict) else []
    found = []
    for h in hits:
        fn = (h.get("function") or {}).get("address") or h.get("address")
        if fn:
            found.append(_hex(fn))
    meta = {"total": doc.get("total") if isinstance(doc, dict) else None,
            "stop_reason": doc.get("stop_reason") if isinstance(doc, dict) else None,
            "more": doc.get("more") if isinstance(doc, dict) else None}
    return r, found, meta


def find_by_string(binary, text):
    """`binary search` mode functions_referencing / string (substring of a referenced
    string) in utf8; if nothing is found, again in utf16_le (1 or 2 processes)."""
    runs, found, metas = [], [], {}
    for enc in ("utf8", "utf16_le"):
        r, f, meta = _search_strings(binary, text, enc)
        runs.append(r)
        metas[enc] = meta
        found = f
        if found or r["exit"] != 0:
            break
    _cost(runs, search=metas)
    if all(r["exit"] != 0 for r in runs):
        return None, len(runs)
    return (_by_addr(found) or None), len(runs)


def find_by_address(binary, addr):
    """One `function summarize --json --view summary --at ADDR`: the function containing
    ADDR (`graph.address`); None when rampage reports no containing function."""
    r = _rampage(binary, "function", "summarize", FILE, "--at", _hex(addr), "--view",
                 "summary", store=_task_store(binary), warm_home=_task_warm())
    _cost([r])
    doc = _json(r)
    g = doc.get("graph") if isinstance(doc, dict) else None
    if not g or not g.get("address"):
        return None, 1
    return {"address": _hex(g["address"]), "name": g.get("name")}, 1


def _xrefs_rows(binary, addr):
    r = _rampage(binary, "function", "xrefs", FILE, "--to", _hex(addr),
                 store=_task_store(binary), warm_home=_task_warm())
    doc = _json(r)
    return r, (doc if isinstance(doc, list) else None)


def xrefs_to(binary, addr):
    """One `function xrefs --json --to ADDR`: sorted distinct sources of every kind."""
    r, rows = _xrefs_rows(binary, addr)
    kinds = {}
    for row in rows or []:
        kinds[row.get("kind")] = kinds.get(row.get("kind"), 0) + 1
    _cost([r], by_kind=kinds)
    if rows is None:
        return None, 1
    return (_by_addr(_hex(row["from"]) for row in rows) or None), 1


_SUB = re.compile(r"^sub_([0-9a-fA-F]+)$")
_CALL_KINDS = ("call", "tail_call", "tailcall", "call_indirect", "indirect_call")


def callers(binary, addr):
    """`function xrefs --json --to ADDR`, rows of call kinds; their `from_function` names
    are turned into entries directly for `sub_<hex>`, otherwise through one
    `function list --json` (1 or 2 processes)."""
    r, rows = _xrefs_rows(binary, addr)
    runs = [r]
    if rows is None:
        _cost(runs)
        return None, 1
    calls = [row for row in rows if str(row.get("kind", "")).lower() in _CALL_KINDS
             or "call" in str(row.get("kind", "")).lower()]
    names = {row.get("from_function") for row in calls}
    unattributed = sorted({row["from"] for row in calls if not row.get("from_function")})
    names.discard(None)
    found = set()
    need, unmapped = [], []
    for n in names:
        m = _SUB.match(n)
        if m:
            found.add(hex(int(m.group(1), 16)))
        else:
            need.append(n)
    if need:
        fr = _rampage(binary, "function", "list", FILE, store=_task_store(binary),
                      warm_home=_task_warm())
        runs.append(fr)
        by_name = {}
        for a, n, _s in _functions_from(fr) or []:
            by_name.setdefault(n, []).append(a)
        for n in need:
            found.update(by_name.get(n, []))
            if n not in by_name:
                unmapped.append(n)
    _cost(runs, call_rows=len(calls), unattributed_sites=unattributed[:50],
          unmapped_names=sorted(unmapped)[:20])
    return (_by_addr(found) or None), len(runs)


def mcp_argv(binary=None):
    """The sandboxed command line of rampage's stdio MCP server, with the persisted store
    of `binary` (tools take the file as `path`, e.g. /corpus/<binary>)."""
    store = _inner(_store_dir(binary)) + "/store.sqlite" if binary else "off"
    return ["taskset", "-c", CPU,
            *sandbox([CLI, "server", "serve", "--require-worker"], work="/tmp",
                     home=_warm_home(), store=store)]

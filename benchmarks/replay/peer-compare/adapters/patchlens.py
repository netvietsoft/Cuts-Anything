"""Adapter for patchlens (https://github.com/RivaExits0/patchlens), CLI `patchlens` and
stdio MCP server `patchlens-mcp`.

Interface: see README.md in this directory. Standard library only; run inside WSL/Linux
as root (the peer directories are under /root).

Build (commit c09d89f, MIT): `cargo fetch` in the network sandbox, then
`cargo build --release --offline` in the offline sandbox with CC=gcc, CXX=g++ and
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc (capstone-sys compiles its bundled C
sources; /usr/bin/cc points into /etc/alternatives, which the sandbox does not mount).
Default features. `patchlens` and `patchlens-mcp` are copied to bin/.

What patchlens is, read from crates/*/src: a *two-build PE64 diff and AOB-signature
tool*, not a decompiler. Every command takes OLD and NEW binaries. This adapter asks
it about one binary by passing the same corpus file as OLD and NEW (a self-diff); the
in-memory cache keys on path+size+mtime, so the file is analysed once per process.
- Loader: goblin PE only, PE32+ x64 only. ELF and Mach-O fail with "Not a PE file",
  so 3 of the 8 corpus files load (notepad, ntdll, shell32).
- Function starts: exports + entry point + every .pdata RUNTIME_FUNCTION + a byte
  scan of executable sections for three prologue patterns (`55 48 89 E5`, `55 8B EC`,
  `40 55`; inferred, not observed). Each start is disassembled with capstone up to
  the next start (64 KiB cap); size = .pdata extent, else up to the first `ret`.
  Names are export names only (no PDB, no symbols); unnamed rows return name None.
- Per function it keeps: size, opcode hash, xxh3 hashes of referenced ASCII strings
  (the strings themselves are not kept or printed), direct `call` targets that are
  known starts (callees) and the reverse (callers), import call names, block count.
- No pseudocode, no IR, no types: `first_answer`/`warm_read`/`decompile` give
  `text: None`. `first_answer` still measures `explain` (the per-function view) and
  returns its listing in `disassembly`: address, mnemonic and raw bytes only, no
  operands.
- No persistence: the analysis cache is a DashMap in process memory (`disk` 0). The
  MCP server keeps that cache across requests, which `warm_read`'s `live` figure uses.
- `export OLD NEW -s SIGS -f json` with an empty signature set is the only CLI
  command that prints the *unpaginated* function list (CiReport JSON, every function
  with callers/callees). `diff --limit` is capped at 500 per category, and MCP
  `diff_builds` likewise; `export` is used for `analyse` and the tasks. Its cost
  includes patchlens's 5-phase self-diff (exact phase matches everything).

Agent tasks (each `calls_needed` counts sandboxed CLI processes or MCP requests after
initialize):
- find_by_name: 1 `export` (exact export name).
- find_by_address: 1 `export` (entry <= addr < entry + size; sizes are .pdata extents
  or "up to first ret", so `approximate: True`).
- callers: 1 `export` (the function's `callers`; direct calls to the entry only),
  flagged `approximate`. patchlens collects callees from the disassembly up to the
  *next start*, not up to the function's size, so when a gap holds undiscovered code
  its calls are credited to the previous function. Measured on notepad: 0x140009798
  has 33 listed callers, but only 1 of them (0x140005e90) has a call to it inside its
  own extent; 0x140003624 (size 670) lists it, although no call within its 670 bytes
  targets it.
- xrefs_to: 1 `export` for the callers, then one MCP `explain_change` per caller
  (plus extra pages when a listing exceeds 500 lines) whose raw bytes the adapter
  decodes for rel32/rel8 call/jmp targets equal to ADDR. Direct branches only
  (`approximate: True`); call sites past a function's computed size are missed
  (patchlens collects callees up to the next start but `explain` lists only `size`).
- find_by_string: unsupported (None, 0): only xxh3 hashes of string references are
  exposed, so no query can map a string to its users.

Wall times on the shared host: CPU `PEER_CPU` is shared with other benchmark tools,
so wall is far above CPU (notepad export: about 24 s wall for 4.8 s CPU, 1277
involuntary context switches). Compare `cpu`, not `wall`. The large DLLs are slow:
ntdll's export took 102 s CPU, 427 s wall and 347 MiB RSS. shell32's took 776 s CPU,
3218 s wall and 2.1 GiB RSS, and returned 23475 functions in 717 MB of JSON. Both exceed
the default 600 s CALL_TIMEOUT_S, so raise it (e.g. 5400) for them.

Every peer process runs inside the offline bubblewrap sandbox below and, when timed,
under /usr/bin/time (inside bwrap, see README.md) and taskset.
"""
import json
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "patchlens"
VERSION = "c09d89fc6d895cc7fd97ac2bdc992ff5a0d5aac2"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "1")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
GNU_TIME = "/usr/bin/time"

CLI = "/tool/patchlens"
MCP = "/tool/patchlens-mcp"
SIGS = "/out/cfg/empty-sigs.toml"
MCP_PAGE = 500  # explain_change limit cap (MAX_PAGE_SIZE)

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, work=None):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, bin/ at /tool,
    only PEER/out writable (at /out)."""
    home = "/out/" + work if work else "/tmp"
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
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
        "--setenv", "RUST_LOG", "warn",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", home,
        *argv,
    ]


def mcp_argv():
    """Sandboxed stdio MCP server (tools: diff_builds, check_signatures, explain_change,
    ci_report, export_offsets; paths are /corpus/<binary>)."""
    return sandbox([MCP])


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _ensure_sigs():
    p = PEER / "out" / "cfg" / "empty-sigs.toml"
    if not p.is_file():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("signatures = []\n")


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


def _rm_tree(path):
    for base, dirs, names in os.walk(path, topdown=False):
        for n in names:
            os.unlink(os.path.join(base, n))
        for d in dirs:
            os.rmdir(os.path.join(base, d))
    os.rmdir(path)


TIME_FILE = ".gnu-time"


def timed_argv(argv, work):
    """`taskset -c CPU bwrap ... /usr/bin/time -o /out/<work>/.gnu-time <argv>` (GNU time
    inside the sandbox so it sees the tool's own rusage; README.md, Warning)."""
    return ["taskset", "-c", CPU,
            *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/{work}/{TIME_FILE}", *argv],
                     work=work)]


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


def run_measured(argv):
    """One sandboxed process under taskset and /usr/bin/time."""
    _ensure_sigs()
    work = _fresh_work()
    cmd = timed_argv(argv, f"work/{work.name}")
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall = time.perf_counter() - start
    figures = _gnu_time(work / TIME_FILE)
    _rm_tree(work)
    res = {"wall_outer": wall, "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
    res.update(figures or {"wall": wall, "cpu": None, "rss": None})
    return res


def _error(r):
    if r.get("timed_out"):
        return f"timeout after {TIMEOUT}s"
    tail = (r.get("stderr", "").strip() or r.get("stdout", "").strip()).splitlines()
    return (tail[-1] if tail else f"exit {r.get('exit')}")[:300]


def _median_runs(runs, **extra):
    ok = [r for r in runs if r["exit"] == 0]
    pick = ok or runs

    def med(k):
        vals = [r[k] for r in pick if r.get(k) is not None]
        return statistics.median(vals) if vals else None

    out = {"wall": med("wall"), "cpu": med("cpu"), "rss": med("rss"),
           "samples": [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit")} for r in runs]}
    out.update(extra)
    return out


def _cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] or 0.0 for r in runs),
                      cpu=sum(r["cpu"] or 0.0 for r in runs),
                      rss=max(((r["rss"] or 0) for r in runs), default=0), processes=len(runs), **extra)
    bad = [r for r in runs if r["exit"] != 0]
    if bad:
        _last_cost["error"] = _error(bad[-1])


def _hex(v):
    return hex(v) if isinstance(v, int) else hex(int(str(v), 16))


def _int(v):
    return v if isinstance(v, int) else int(str(v), 16)


# ------------------------------------------------------------------ patchlens calls

def _export(binary):
    """One `patchlens export F F -s empty.toml -f json` process. Returns (run, functions)
    where functions is {address: FunctionInfo dict} built from the OLD side of every
    unchanged/modified/removed match (a self-diff, so this is the whole list)."""
    p = corpus_path(binary)
    r = run_measured([CLI, "export", p, p, "-s", SIGS, "-f", "json"])
    if r["exit"] != 0:
        return r, None
    try:
        doc = json.loads(r["stdout"])
    except ValueError:
        r["exit"] = -1
        r["stderr"] += "\nexport output is not JSON"
        return r, None
    funcs = {}
    for cat in ("unchanged", "modified", "removed"):
        for m in (doc.get("functions") or {}).get(cat) or []:
            f = m.get("old")
            if f:
                funcs[f["address"]] = f
    r["summary"] = doc.get("summary") or {}
    r["output_bytes"] = len(r["stdout"])
    r["stdout"] = ""  # do not keep MBs of JSON in run records
    return r, funcs


def _containing(funcs, addr):
    best = None
    for a, f in funcs.items():
        if a <= addr < a + max(1, f.get("size") or 1):
            if best is None or a > best["address"]:
                best = f
    return best


# ------------------------------------------------------------------ MCP (stdio)

class Mcp:
    """`patchlens-mcp` in the sandbox, GNU time inside; newline-delimited JSON-RPC."""

    def __init__(self):
        self.work = _fresh_work()
        argv = timed_argv([MCP], f"work/{self.work.name}")
        self.start = time.perf_counter()
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, bufsize=0)
        self.next_id = 1
        self.requests = 0
        self.walls = []
        self.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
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
                raise RuntimeError("patchlens-mcp exited")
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
        """Returns the tool's text, or None for an error result."""
        msg = self.request("tools/call", {"name": tool, "arguments": args})
        res = msg.get("result")
        if not res or res.get("isError"):
            return None
        return "".join(c.get("text", "") for c in res.get("content") or [] if c.get("type") == "text")

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=TIMEOUT)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()
            self.proc.wait()
        rec = {"wall": time.perf_counter() - self.start, "cpu": None, "rss": None,
               "exit": self.proc.returncode, "timed_out": False, "stderr": "", "stdout": ""}
        figures = _gnu_time(self.work / TIME_FILE)
        if figures:
            rec.update(cpu=figures["cpu"], rss=figures["rss"], wall=figures["wall"])
        _rm_tree(self.work)
        return rec


def _explain_lines(m, path, addr):
    """Every disassembly line of explain_change(F, F, addr), paging by 500.
    Returns (lines or None, requests)."""
    lines, offset, reqs = [], 0, 0
    while True:
        text = m.call("explain_change", old_path=path, new_path=path, function=_hex(addr),
                      limit=MCP_PAGE, offset=offset)
        reqs += 1
        if text is None:
            return None, reqs
        page = json.loads(text).get("disassembly_diff") or []
        lines += page
        if len(page) < MCP_PAGE:
            return lines, reqs
        offset += MCP_PAGE


def _branch_target(addr, hexbytes):
    """Direct rel32/rel8 call/jmp/jcc target decoded from raw bytes, else None."""
    raw = bytes.fromhex(hexbytes or "")
    end = addr + len(raw)
    i = 0
    while i < len(raw) and raw[i] in (0x66, 0xF2, 0xF3, 0x2E, 0x3E):  # bnd/notrack prefixes
        i += 1
    b = raw[i:]
    if len(b) == 5 and b[0] in (0xE8, 0xE9):
        return end + int.from_bytes(b[1:5], "little", signed=True)
    if len(b) == 2 and (b[0] == 0xEB or 0x70 <= b[0] <= 0x7F):
        return end + int.from_bytes(b[1:2], "little", signed=True)
    if len(b) == 6 and b[0] == 0x0F and 0x80 <= b[1] <= 0x8F:
        return end + int.from_bytes(b[2:6], "little", signed=True)
    return None


def _listing(lines):
    return "\n".join(f"{_hex(ln['address'])}  {ln.get('old_mnemonic') or '?':<8} {ln.get('old_bytes') or ''}"
                     for ln in lines)


# ------------------------------------------------------------------ interface

def supports(binary):
    """One `export` self-diff. PE32+ x64 loads (`partial`: functions, call graph and
    disassembly, but no pseudocode); everything else is `unsupported`."""
    r, funcs = _export(binary)
    if funcs is None:
        detail = _error(r)
        return {"status": "unsupported" if "Not a PE" in detail or "PE32" in detail else "failed",
                "detail": detail}
    n = len(funcs)
    named = sum(1 for f in funcs.values() if f.get("name"))
    return {"status": "partial" if n else "failed", "functions": n, "named": named,
            "pseudocode": False,
            "detail": f"PE64 x64 functions={n} named(exports)={named} pseudocode=False"}


def analyse(binary):
    """`patchlens export F F -s empty.toml -f json` from a fresh process (load, function
    extraction, fingerprints, call graph, self-diff, full JSON). Nothing is persisted:
    `disk` 0, `output_bytes` is the JSON size. Status `partial` (no decompilation)."""
    runs, funcs, summary = [], None, None
    for _ in range(REPEAT):
        r, f = _export(binary)
        runs.append(r)
        if f is not None and funcs is None:
            funcs, summary = f, r.get("summary")
    if funcs is None:
        err = _error(runs[-1])
        return _median_runs(runs, functions=None, disk=None,
                            status="unsupported" if "Not a PE" in err else "failed", error=err)
    edges = sum(len(f.get("callees") or []) for f in funcs.values())
    return _median_runs(runs, functions=len(funcs), disk=0, persisted=False,
                        status="partial" if funcs else "failed", decompiled=0,
                        named=sum(1 for f in funcs.values() if f.get("name")),
                        call_edges=edges, summary=summary,
                        output_bytes=max(r.get("output_bytes") or 0 for r in runs))


def first_answer(binary, addr):
    """One `patchlens explain F F --function ADDR --limit 1000000` process from nothing.
    No pseudocode exists: `text` is None; the function's listing (address, mnemonic,
    bytes; no operands) is returned in `disassembly`. ADDR must be a function start."""
    p = corpus_path(binary)
    runs = [run_measured([CLI, "explain", p, p, "--function", _hex(addr), "--limit", "1000000"])
            for _ in range(REPEAT)]
    lines = None
    for r in runs:
        if r["exit"] == 0:
            try:
                lines = json.loads(r["stdout"]).get("disassembly_diff") or []
                break
            except ValueError:
                pass
    out = _median_runs(runs, text=None, processes=1, unsupported="no decompiler",
                       disassembly=_listing(lines) if lines else None,
                       instructions=len(lines) if lines is not None else None)
    if lines is None:
        out["error"] = _error(runs[-1])
    return out


def warm_read(binary, addr):
    """Nothing is persisted, so a fresh process equals first_answer (persisted False).
    `live`: one MCP server; first explain_change loads the binary (`open_wall`), then
    REPEAT repeated requests are timed client-side (in-memory cache hits)."""
    out = first_answer(binary, addr)
    out["persisted"] = False
    out["warm_cache_used"] = False
    p = corpus_path(binary)
    m = Mcp()
    try:
        m.call("explain_change", old_path=p, new_path=p, function=_hex(addr), limit=MCP_PAGE)
        open_wall = m.walls[-1]
        for _ in range(REPEAT):
            m.call("explain_change", old_path=p, new_path=p, function=_hex(addr), limit=MCP_PAGE)
        live = {"open_wall": open_wall, "wall": statistics.median(m.walls[1:])}
    except (RuntimeError, ValueError) as e:
        live = {"error": str(e)}
    finally:
        rec = m.close()
    live.update(server_cpu=rec["cpu"], server_rss=rec["rss"])
    out["live"] = live
    return out


def list_functions(binary):
    """Every function from one `export` (address, export name or None)."""
    r, funcs = _export(binary)
    if funcs is None:
        raise RuntimeError(f"export failed: {_error(r)}")
    return [(_hex(a), funcs[a].get("name")) for a in sorted(funcs)]


def decompile(binary, addr):
    """patchlens has no decompiler."""
    return None


# ------------------------------------------------------------------ agent tasks

def find_by_name(binary, name):
    """One `export`; exact export-name match (the only names patchlens has)."""
    r, funcs = _export(binary)
    _cost([r])
    if funcs is None:
        return None, 1
    hits = sorted(a for a, f in funcs.items() if f.get("name") == name)
    return ([_hex(a) for a in hits] or None), 1


def find_by_address(binary, addr):
    """One `export`; the agent applies entry <= addr < entry + size (approximate)."""
    r, funcs = _export(binary)
    _cost([r], approximate=True)
    if funcs is None:
        return None, 1
    f = _containing(funcs, _int(addr))
    return ({"address": _hex(f["address"]), "name": f.get("name")} if f else None), 1


def callers(binary, addr):
    """One `export`; the `callers` list of the function starting at ADDR (direct `call`
    instructions to known starts only)."""
    r, funcs = _export(binary)
    if funcs is None:
        _cost([r])
        return None, 1
    f = funcs.get(_int(addr))
    _cost([r], is_entry=f is not None, approximate=True)
    if not f:
        return None, 1
    return ([_hex(a) for a in sorted(f.get("callers") or [])] or None), 1


def xrefs_to(binary, addr):
    """1 `export` (callers of ADDR), then one MCP server with one explain_change per
    caller (extra pages over 500 lines); raw bytes decoded for direct branches to ADDR.
    calls_needed = 1 + explain requests. approximate (direct branches only)."""
    target = _int(addr)
    r, funcs = _export(binary)
    if funcs is None:
        _cost([r])
        return None, 1
    f = funcs.get(target)
    cl = sorted(f.get("callers") or []) if f else []
    if not cl:
        _cost([r], approximate=True, is_entry=f is not None)
        return None, 1
    p = corpus_path(binary)
    sites, missed, reqs = set(), 0, 0
    m = Mcp()
    try:
        for c in cl:
            lines, n = _explain_lines(m, p, c)
            reqs += n
            found = [ln["address"] for ln in lines or []
                     if _branch_target(ln["address"], ln.get("old_bytes")) == target]
            sites.update(found)
            missed += 0 if found else 1
    finally:
        rec = m.close()
    _cost([r, rec], approximate=True, callers=len(cl), callers_without_site=missed,
          mcp_requests=reqs)
    return ([_hex(s) for s in sorted(sites)] or None), 1 + reqs


def find_by_string(binary, text):
    """Unsupported: patchlens exposes only xxh3 hashes of referenced strings."""
    _cost([], unsupported="string references are exposed only as xxh3 hashes")
    return None, 0

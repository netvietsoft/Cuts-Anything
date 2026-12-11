"""fathom adapter (https://github.com/qompassai/fathom, commit 081abb9).

Interface: see README.md in this directory.

fathom is an MCP server plus a one-shot CLI (`fathom tool <name> '<json>'`)
that prints one evidence envelope per call. Every function-level tool
(function inventory, decompile, xrefs, call graph, search) is served by
Ghidra's `analyzeHeadless`, which fathom runs as a bounded child process with
its own Java export script. fathom's pure-Rust paths cover container layout
(`inspect_binary_layout`) and non-native artifact families (.NET metadata,
JS/ASAR, game engines, archives), not native functions.

Two engine modes, chosen with FATHOM_ENGINE:

- `ghidra` (default): Ghidra 12.1.4 PUBLIC, a third-party Java engine, sits
  read-only inside the peer's bin/ (bin/ghidra_12.1.4_PUBLIC, mounted at
  /tool) and is passed to fathom through `ghidra_headless` in its config.
  All numbers in this mode are fathom+Ghidra: the analysis is Ghidra's.
- `none`: no Ghidra in the sandbox. Every function-level tool then returns
  fathom's typed `provider_unavailable` error; only `inspect_binary_layout`
  answers.

Persistence: fathom caches one Ghidra project per subject SHA-256 under its
state_dir, plus one export JSON per (mode, query, script digest). The first
call on a subject imports and auto-analyses (fathom's bound: 1800 s); later
calls reopen the project with `-noanalysis` and run only the export script
(bound: 330 s), unless that exact export is already cached, in which case no
Ghidra process runs at all. The function inventory export keeps at most
5000 functions (FUNCTION_COUNT_MAX); `functions` in analyse() is Ghidra's
total and `functions_retained` what the listing can return.

fathom finds its Java export scripts beside its source tree at build time
(CARGO_MANIFEST_DIR); in the sandbox they are a copy of the clone's
crates/fathom-native/ghidra/*.java in bin/ghidra-scripts, passed through
FATHOM_GHIDRA_SCRIPT_DIR. The config uses tool_profile "full" (the default
"core" profile serves neither the ghidra nor the native-layout tools).

Addresses: Ghidra loads a zero-based 64-bit ELF PIE at 0x100000; the adapter
converts file virtual addresses in and out (see offset()).

Every process runs in the offline bubblewrap sandbox (no network), with the
corpus read-only at /corpus, bin/ read-only at /tool and only out/ writable at
/out. Java needs /etc/alternatives and /etc/java-21-openjdk read-only (both
config symlink targets of the system JDK). HOME is /out/home so Ghidra's user
settings directory persists across processes, as on a user's machine.

Python 3 standard library only. Run inside WSL/Linux as root.
"""
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NAME = "fathom"
VERSION = "081abb923a988e70c10dbdf491b6abc456f8c604"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
# A first import runs Ghidra's full auto-analysis; fathom's own bound is 1800 s.
ANALYSE_TIMEOUT = float(os.environ.get("FATHOM_ANALYSE_TIMEOUT_S", "1900"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
ENGINE = os.environ.get("FATHOM_ENGINE", "ghidra")
GHIDRA_DIR = "ghidra_12.1.4_PUBLIC"
PAGE = 5000  # FUNCTION_COUNT_MAX, the most rows one list_functions page returns

TOOL = "/tool/fathom"
TOOL_MCP_ARGS = ["serve"]

_last_cost = {}


def bwrap_argv(argv):
    """The offline sandbox: no network, read-only system, corpus and tool."""
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind-try", "/etc/java-21-openjdk", "/etc/java-21-openjdk",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(CORPUS), "/corpus",
        "--bind", str(PEER / "out"), "/out",
        "--setenv", "HOME", "/out/home", "--setenv", "LC_ALL", "C",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "JAVA_HOME", "/usr/lib/jvm/java-21-openjdk-amd64",
        "--setenv", "FATHOM_GHIDRA_SCRIPT_DIR", "/tool/ghidra-scripts",
        "--unsetenv", "FATHOM_GHIDRA_HEADLESS",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out",
        *argv,
    ]


def run(argv, timeout=None):
    """One sandboxed process under taskset and GNU time. Returns a dict with
    wall/cpu (user+sys) seconds, rss KiB, exit code, stdout, stderr.

    GNU time runs INSIDE the sandbox. With --unshare-all, bwrap puts the tool
    in a new PID namespace and the outer bwrap never wait4()s it, so a GNU
    time outside bwrap reports ~0 CPU and bwrap's own ~2 MiB RSS (measured:
    a 2.2 s busy loop read as 0.00 s). Inside, GNU time is the tool's parent
    and its rusage covers the tool and every waited-for descendant, so
    Ghidra's JVM is included."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tfile = tempfile.mkstemp(prefix="t-", dir=tdir)
    os.close(fd)
    inner = ["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{Path(tfile).name}",
             *argv]
    full = ["taskset", "-c", CPU, *bwrap_argv(inner)]
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall = time.perf_counter() - start
    rec = {"wall": wall, "cpu": None, "rss": None, "exit": code, "timed_out": timed_out}
    try:
        fields = Path(tfile).read_text().strip().splitlines()[-1].split()
        rec.update(wall=float(fields[0]), cpu=float(fields[1]) + float(fields[2]),
                   rss=int(fields[3]))
    except (IndexError, ValueError, OSError):
        pass
    finally:
        os.unlink(tfile)
    rec["stdout"] = out.decode("utf-8", "replace")
    rec["stderr"] = err.decode("utf-8", "replace")
    return rec


# ------------------------------------------------------------ config and state

def _host(path):
    return PEER / "out" / path[len("/out/"):]


def _config(tag):
    """Writes /out/cfg/<tag>.toml: corpus as the only target root, the state
    dir /out/state/<tag>, and Ghidra when ENGINE is ghidra. Returns its
    sandbox path."""
    state = f"/out/state/{tag}"
    lines = ['target_roots = ["/corpus"]', f'state_dir = "{state}"', 'tool_profile = "full"']
    if ENGINE == "ghidra":
        lines.append(f'ghidra_headless = "/tool/{GHIDRA_DIR}/support/analyzeHeadless"')
    cfg = f"/out/cfg/{ENGINE}-{tag}.toml"
    host = _host(cfg)
    host.parent.mkdir(parents=True, exist_ok=True)
    host.write_text("\n".join(lines) + "\n")
    _host(state).mkdir(parents=True, exist_ok=True)
    _host("/out/home/x").parent.mkdir(parents=True, exist_ok=True)
    return cfg


def _state_tag(binary, tag):
    return f"{ENGINE}/{tag}/{binary}"


def _fresh(binary, tag):
    t = _state_tag(binary, tag)
    host = _host(f"/out/state/{t}")
    if host.exists():
        shutil.rmtree(host)
    return t


def _clone(binary, src_tag, dst_tag):
    """A copy of an analysed state dir, so a warm run that writes a new
    export does not leave it cached for the next round."""
    src = _host(f"/out/state/{_state_tag(binary, src_tag)}")
    dst_t = _fresh(binary, dst_tag)
    shutil.copytree(src, _host(f"/out/state/{dst_t}"), symlinks=True)
    return dst_t


def cli(binary, tool, args=None, tag="main", state=None, timeout=None):
    """`fathom --config <cfg> tool <tool> '{"target": "/corpus/<binary>", ...}'`."""
    payload = {"target": f"/corpus/{binary}"}
    payload.update(args or {})
    cfg = _config(state or _state_tag(binary, tag))
    rec = run([TOOL, "--config", cfg, "tool", tool, json.dumps(payload)], timeout=timeout)
    rec["json"] = None
    text = rec["stdout"].strip() or rec["stderr"].strip()
    if text:
        try:
            rec["json"] = json.loads(text)
        except ValueError:
            # stderr may carry Ghidra noise before the error envelope
            last = text.rfind('{"error"')
            if last >= 0:
                try:
                    rec["json"] = json.loads(text[last:])
                except ValueError:
                    pass
    return rec


def _ok(rec):
    return (rec["exit"] == 0 and not rec["timed_out"] and isinstance(rec["json"], dict)
            and "error" not in rec["json"])


def _err(rec):
    if rec["timed_out"]:
        return "timeout"
    j = rec.get("json")
    if isinstance(j, dict) and "error" in j:
        e = j["error"]
        return f"{e.get('code')}: {e.get('message')}"[:300]
    return (rec["stderr"] or rec["stdout"])[-300:] or f"exit {rec['exit']}"


def _findings(j, kind):
    return [f for f in (j or {}).get("findings", []) if f.get("kind") == kind]


def _facts(j, kind):
    found = _findings(j, kind)
    return found[0].get("facts", {}) if found else None


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _summary(recs):
    return {"wall": _median(recs, "wall"), "cpu": _median(recs, "cpu"),
            "rss": _median(recs, "rss"), "runs": len(recs),
            "ok_runs": sum(1 for r in recs if _ok(r)),
            "per_run": [{k: r[k] for k in ("wall", "cpu", "rss", "exit", "timed_out")}
                        for r in recs]}


def _cost(recs):
    global _last_cost
    _last_cost = {"wall": sum(r["wall"] for r in recs),
                  "cpu": sum(r["cpu"] or 0 for r in recs),
                  "rss": max((r["rss"] or 0 for r in recs), default=0),
                  "processes": len(recs)}


def last_cost():
    return dict(_last_cost)


def _norm(addr):
    """Ghidra prints addresses as bare hex (`140001000`) or with a space
    prefix (`ram:00401000`)."""
    if addr is None:
        return None
    if isinstance(addr, int):
        return hex(addr)
    text = str(addr).split(":")[-1].strip()
    try:
        return hex(int(text, 16))
    except ValueError:
        return None


_offsets = {}


def _elf_pie_zero_base(binary):
    """True for an ELF ET_DYN whose lowest PT_LOAD vaddr is 0. Ghidra loads
    those at image base 0x100000, so its addresses differ from the file's
    virtual addresses that cuts, Borer and the drivers use."""
    try:
        with open(CORPUS / binary, "rb") as f:
            head = f.read(64)
            if head[:4] != b"\x7fELF" or head[4] != 2:
                return False
            little = head[5] == 1
            order = "little" if little else "big"
            e_type = int.from_bytes(head[16:18], order)
            if e_type != 3:
                return False
            phoff = int.from_bytes(head[32:40], order)
            phentsize = int.from_bytes(head[54:56], order)
            phnum = int.from_bytes(head[56:58], order)
            f.seek(phoff)
            table = f.read(phentsize * phnum)
        loads = []
        for i in range(phnum):
            ph = table[i * phentsize:(i + 1) * phentsize]
            if int.from_bytes(ph[0:4], order) == 1:
                loads.append(int.from_bytes(ph[16:24], order))
        return bool(loads) and min(loads) == 0
    except OSError:
        return False


def offset(binary):
    """Ghidra address minus file virtual address: 0, except for a zero-based
    64-bit ELF PIE, which Ghidra's ELF loader places at 0x100000. analyse()
    records the image base Ghidra reports so this can be checked."""
    if binary not in _offsets:
        _offsets[binary] = 0x100000 if _elf_pie_zero_base(binary) else 0
    return _offsets[binary]


def _to_tool(binary, addr):
    return hex(int(addr, 16) + offset(binary))


def _from_tool(binary, addr):
    a = _norm(addr)
    return hex(int(a, 16) - offset(binary)) if a else None


def _bytes(path):
    total = 0
    for root, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(root, n)).st_size
            except OSError:
                pass
    return total


# ------------------------------------------------------------ whole binary

def supports(binary):
    """`inspect_binary_layout` (fathom's own Rust parser, no engine) and
    `binary_overview` (Ghidra). supported: Ghidra analysed it; partial: only
    the layout; unsupported/failed otherwise."""
    layout = cli(binary, "inspect_binary_layout", tag="probe", state=_fresh(binary, "probe"))
    lay = layout["json"].get("status") if _ok(layout) else None
    overview = cli(binary, "binary_overview", state=_fresh(binary, "probe"), timeout=ANALYSE_TIMEOUT)
    shutil.rmtree(_host(f"/out/state/{_state_tag(binary, 'probe')}"), ignore_errors=True)
    if _ok(overview):
        prog = _facts(overview["json"], "program") or {}
        return {"status": "supported", "detail": json.dumps(
            {"layout": lay, "overview": overview["json"].get("status"),
             "language_id": prog.get("language_id"), "format": prog.get("executable_format"),
             "image_base": prog.get("image_base"),
             "inventory": _facts(overview["json"], "inventory"),
             "coverage": overview["json"].get("coverage"),
             "first_import": {k: overview[k] for k in ("wall", "cpu", "rss")}})}
    if lay is not None:
        return {"status": "partial", "detail": f"layout {lay}; functions: {_err(overview)}"}
    return {"status": "failed" if layout["timed_out"] else "unsupported",
            "detail": f"layout: {_err(layout)}; overview: {_err(overview)}"}


def analyse(binary):
    """`binary_overview` from an empty state dir, REPEAT times: the first
    import runs Ghidra's auto-analysis and the overview export (function,
    symbol and string inventories). The last state dir stays (tag main) for
    warm reads, the listing and the agent tasks."""
    recs = []
    for _ in range(REPEAT):
        rec = cli(binary, "binary_overview", state=_fresh(binary, "main"), timeout=ANALYSE_TIMEOUT)
        recs.append(rec)
        if not _ok(rec):
            break
    res = _summary(recs)
    res["engine"] = ENGINE
    last = recs[-1]
    if not _ok(last):
        res.update(status="failed", error=_err(last), functions=None, disk=None)
        return res
    j = last["json"]
    res["envelope_status"] = j.get("status")
    res["status"] = "complete" if j.get("coverage", {}).get("exhaustive") else "partial"
    res["disk"] = _bytes(_host(f"/out/state/{_state_tag(binary, 'main')}"))
    res["program"] = _facts(j, "program")
    res["inventory"] = _facts(j, "inventory")
    lf = cli(binary, "list_functions", {"limit": 1})
    facts = _facts(lf["json"], "functions") if _ok(lf) else None
    res["functions"] = facts.get("total") if facts else None
    res["functions_retained"] = facts.get("retained") if facts else None
    return res


def _inventory(binary):
    """One `list_functions` call (limit 5000, the bound) against the state
    analyse() left: [(file_addr, name, body_size)] plus its facts."""
    rec = cli(binary, "list_functions", {"offset": 0, "limit": PAGE})
    if not _ok(rec):
        return rec, None, None
    f = _facts(rec["json"], "functions") or {}
    rows = [(_from_tool(binary, it.get("address")), it.get("name"), it.get("body_size") or 0)
            for it in f.get("functions", [])]
    return rec, rows, f


def list_functions(binary):
    """Every row `list_functions` retains, against the state analyse() left.
    fathom's overview export keeps only what fits its budget (519 of
    Ghidra's 853 functions on notepad), so this list can be shorter than
    Ghidra's total; analyse()["functions"] is the total."""
    rows, offset_ = [], 0
    while True:
        rec = cli(binary, "list_functions", {"offset": offset_, "limit": PAGE})
        if not _ok(rec):
            raise RuntimeError(_err(rec))
        f = _facts(rec["json"], "functions") or {}
        items = f.get("functions", [])
        rows += [(_from_tool(binary, it.get("address")), it.get("name")) for it in items]
        offset_ += len(items)
        if not items or not f.get("more"):
            return rows


# ------------------------------------------------------------ one function

def _decompile_text(j):
    facts = _facts(j, "decompile")
    return facts.get("c") if facts else None


def _ghidra_addr(binary, addr):
    """analyze_function matches a function name, then an entry point by
    Ghidra's own address text (at least 8 hex digits, no 0x)."""
    return f"{int(addr, 16) + offset(binary):08x}"


def _function_call(binary, addr, state):
    return cli(binary, "analyze_function",
               {"function": _ghidra_addr(binary, addr), "detail": "complete"},
               state=state, timeout=ANALYSE_TIMEOUT)


def _one_function(recs, extra=None):
    res = _summary(recs)
    last = recs[-1]
    res["text"] = _decompile_text(last["json"]) if _ok(last) else None
    if res["text"] is None:
        res["error"] = _err(last) if not _ok(last) else json.dumps(
            (last["json"] or {}).get("unknowns"))[:300]
    else:
        ident = _facts(last["json"], "function") or {}
        res["function"] = {"ghidra_address": ident.get("address"), "name": ident.get("name"),
                           "matched_via": ident.get("matched_via"),
                           "body_size": ident.get("body_size")}
    res.update(extra or {})
    return res


def first_answer(binary, addr):
    """One `analyze_function` process on an empty state dir: fathom imports
    the file, Ghidra auto-analyses it, then exports that one function with
    its listing, callers, callees and decompile (one process, one call)."""
    recs = [_function_call(binary, addr, _fresh(binary, "cold")) for _ in range(REPEAT)]
    return _one_function(recs, {"engine": ENGINE, "calls": 1})


def warm_read(binary, addr):
    """Warm reads against the analysed project analyse() left.

    Top-level numbers: a fresh `analyze_function` process on a copy of that
    state dir per round, so Ghidra reopens the project with -noanalysis and
    exports this function (the export is not yet cached). `cached` adds the
    median of repeat calls once that export is cached (no Ghidra process)."""
    main = _host(f"/out/state/{_state_tag(binary, 'main')}")
    if not main.exists():
        raise RuntimeError("run analyse(binary) first")
    recs = [_function_call(binary, addr, _clone(binary, "main", "warm")) for _ in range(REPEAT)]
    res = _one_function(recs, {"engine": ENGINE, "persisted": True, "warm_cache_used": True})
    state = _state_tag(binary, "warm")
    cached = [_function_call(binary, addr, state) for _ in range(REPEAT)]
    res["cached"] = _summary(cached)
    return res


def decompile(binary, addr):
    rec = _function_call(binary, addr, _state_tag(binary, "main"))
    return _decompile_text(rec["json"]) if _ok(rec) else None


# ------------------------------------------------------------ agent tasks
# Each task is answered from the state analyse() left (project imported and
# analysed). A call whose export is not cached yet starts Ghidra once with
# -noanalysis (tens of seconds); a cached export answers in ~0.1 s.
# last_cost() reports the sum.

def _task(binary, steps):
    """steps: list of (tool, args, pick); args may be a function of the
    previous value returning None to stop; pick(json, previous) returns the
    next value. Returns (value, calls) and sets last_cost()."""
    recs, value = [], None
    for tool, args, pick in steps:
        a = args(value) if callable(args) else args
        if a is None:
            break
        rec = cli(binary, tool, a, timeout=ANALYSE_TIMEOUT)
        recs.append(rec)
        if not _ok(rec):
            _cost(recs)
            return None, len(recs)
        value = pick(rec["json"], value)
    _cost(recs)
    return value, len(recs)


def _matches(j):
    return _facts(j, "matches") or {}


def find_by_name(binary, name):
    """`search_inventory` substring search over the retained inventory;
    function rows whose name contains `name`. 1 call."""
    def pick(j, _):
        return [(_from_tool(binary, r.get("address")), r.get("name"))
                for r in _matches(j).get("function_matches", [])]
    return _task(binary, [("search_inventory", {"query": name}, pick)])


def find_by_string(binary, text):
    """`search_inventory` gives the string's address; `get_xrefs_to` on it
    gives the referencing instructions and their function NAMES (no entry
    address). Names of the form FUN_<hex> carry the entry; any other name is
    resolved through one `list_functions` call. Calls: 1 + one per matching
    string (at most 8) + 1 when a name needs resolving."""
    def strings(j, _):
        m = _matches(j)
        addrs = []
        for r in m.get("string_matches", []) + m.get("data_string_matches", []):
            if r.get("address") and r["address"] not in addrs:
                addrs.append(r["address"])
        return {"pending": addrs[:8], "names": []}

    def refs(j, state):
        for f in _findings(j, "references_to"):
            for r in f.get("facts", {}).get("references", []):
                name = r.get("from_function")
                if name and name not in state["names"]:
                    state["names"].append(name)
        return state

    steps = [("search_inventory", {"query": text}, strings)]
    for i in range(8):
        steps.append(("get_xrefs_to",
                      (lambda i: lambda s: {"address": s["pending"][i]}
                       if s and len(s["pending"]) > i else None)(i), refs))
    state, calls = _task(binary, steps)
    if state is None:
        return None, calls
    cost = last_cost()
    out, unresolved = [], []
    for name in state["names"]:
        if name.startswith("FUN_"):
            out.append((_from_tool(binary, name[4:]), name))
        else:
            unresolved.append(name)
    if unresolved:
        rec, rows, _f = _inventory(binary)
        calls += 1
        by_name = {n: a for a, n, _s in (rows or [])}
        out += [(by_name.get(n), n) for n in unresolved]
        _last_cost.update(wall=cost["wall"] + rec["wall"], cpu=cost["cpu"] + (rec["cpu"] or 0),
                          rss=max(cost["rss"], rec["rss"] or 0), processes=calls)
    return sorted(set(out), key=lambda x: int(x[0], 16) if x[0] else -1), calls


def find_by_address(binary, addr):
    """fathom has no "function containing address" tool: the per-address
    export records the containing function but no tool returns it
    (get_xrefs_to, get_comment and disassemble_bytes drop it). Answered from
    one `list_functions` call: the retained function whose entry <= addr <
    entry + body_size. Approximate: body_size is Ghidra's body byte count,
    exact only for contiguous bodies, and functions beyond the retained
    inventory are missed."""
    target = int(addr, 16)
    rec, rows, _f = _inventory(binary)
    _cost([rec])
    if rows is None:
        return None, 1
    best = None
    for a, n, size in rows:
        if a and int(a, 16) <= target < int(a, 16) + max(size, 1):
            if best is None or int(a, 16) > int(best[0], 16):
                best = (a, n)
    return best, 1


def xrefs_to(binary, addr):
    """`get_xrefs_to`, one call (limit at the 5000 bound)."""
    def pick(j, _):
        out = set()
        for f in _findings(j, "references_to"):
            for r in f.get("facts", {}).get("references", []):
                a = _from_tool(binary, r.get("from"))
                if a:
                    out.add(a)
        return sorted(out, key=lambda a: int(a, 16))
    return _task(binary, [("get_xrefs_to", {"address": _to_tool(binary, addr), "limit": PAGE},
                           pick)])


def callers(binary, addr):
    """`get_function_call_graph` with direction callers and depth 1 (resolved
    call references only)."""
    def pick(j, _):
        facts = _facts(j, "call_graph") or {}
        out = {_from_tool(binary, n.get("address")) for n in facts.get("nodes", [])
               if n.get("hops") == 1}
        return sorted((a for a in out if a), key=lambda a: int(a, 16))
    return _task(binary, [("get_function_call_graph",
                           {"function": _ghidra_addr(binary, addr), "direction": "callers",
                            "depth": 1}, pick)])


# ------------------------------------------------------------ MCP (optional)

def mcp_argv(binary=None, tag="main"):
    """Sandboxed stdio MCP server (`fathom --config <cfg> serve`). Tools take
    `target` paths under /corpus; state is the same per-binary state dir.

    The server speaks only the stateless MCP revision 2026-07-28: no
    `initialize`; start with `server/discover`, and every request carries
    params._meta {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {}}. A 2025-06-18
    `initialize` is refused with -32022. tools/list returns 198 tools under the
    "full" profile. The server keeps nothing in memory between calls: each
    call reads the cached export from disk or starts Ghidra, as the CLI does."""
    cfg = _config(_state_tag(binary, tag) if binary else f"{ENGINE}/{tag}/mcp")
    return ["taskset", "-c", CPU, *bwrap_argv([TOOL, "--config", cfg, *TOOL_MCP_ARGS])]


if __name__ == "__main__":
    # python3 fathom.py <binary> [tool] [json-args]: quick manual check.
    b = sys.argv[1]
    if len(sys.argv) > 2:
        r = cli(b, sys.argv[2], json.loads(sys.argv[3]) if len(sys.argv) > 3 else {})
        print(json.dumps({k: r[k] for k in ("wall", "cpu", "rss", "exit")}))
        print(r["stdout"][:4000] or r["stderr"][-4000:])
    else:
        print(json.dumps(supports(b)))

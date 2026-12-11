"""knife adapter (https://github.com/bl4ckr0ss3/knife, crate `reknife`, commit f260b87).

Interface: see README.md in this directory. Every knife process runs inside the
offline bubblewrap sandbox with the corpus read-only at /corpus, the built
binary read-only at /tool and only the peer's out/ writable at /out.

knife keeps two pieces of state, both redirected into /out:
- KNIFE_DB_DIR: the SHA-256-keyed annotation database (names, notes, types).
- KNIFE_CACHE_DIR: the whole-binary analysis cache (bincode, keyed by SHA-256,
  knife version, analysis budget and the user-name digest). Every CLI command
  that needs functions loads it or runs the whole-binary analysis and saves it.
So "analyse" is one `knife --json funcs` on an empty cache, and later commands
are fresh processes that reload the cache.

`knife pseudo` lifts x86/x64 only ("the pseudocode view is x86/x64 only");
on AArch64 targets decompile/first_answer/warm_read report unsupported and
return no text. Function recovery, xrefs and callers work on every format.

Never invoked: update, tui (agent), gdb/ghidra/rizin/capa providers, artifact.
(/usr/bin/gdb and /usr/bin/curl are visible in the sandbox through the /usr
bind; neither is reached by the commands used here, gdb needs an exact SHA-256
authorization, and there is no network.)

Build: `cargo build --release --offline` in the offline sandbox, knife 1.8.3,
bin/knife SHA-256 a9148307ff76c27a179df93288fadbbd39d3126d0ea7aa202ce3c03b41f245b6.
The build sandbox needs `--ro-bind /etc/alternatives /etc/alternatives`
(read-only) because /usr/bin/cc is an alternatives symlink.

Corpus (smoke, 2026-11-20): all 8 load and analyse; the 5 x86-64 binaries
also decompile; the 3 AArch64 binaries have functions/xrefs only, and
knife recovers far fewer functions there (elf-a64-gofmt 695,
macho-arm64-BootabilityBrain 1309) than Borer or cuts do.

Python 3 standard library only. Run inside WSL/Linux as root.
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NAME = "knife"
VERSION = "f260b87ffc54ae5c8c56cc31351334d209228745"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))

TOOL = "/tool/knife"
X86 = ("pe-x64-", "elf-x64-")  # corpus name prefixes knife can lift

_last_cost = {}


def bwrap_argv(argv, tag="main", env=()):
    """The offline sandbox: no network, read-only system, corpus and tool.
    knife's database and analysis cache for `tag` live under /out/<tag>/."""
    extra = []
    for key, value in env:
        extra += ["--setenv", key, value]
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
        "--setenv", "HOME", "/tmp", "--setenv", "LC_ALL", "C",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "NO_COLOR", "1",
        "--setenv", "KNIFE_DB_DIR", f"/out/state/{tag}/db",
        "--setenv", "KNIFE_CACHE_DIR", f"/out/state/{tag}/cache",
        *extra,
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out",
        *argv,
    ]


def run(argv, tag="main", timeout=None):
    """One sandboxed process under GNU time and taskset. Returns a dict with
    wall/cpu (user+sys) seconds, rss KiB, exit code, stdout, stderr.

    GNU time runs INSIDE the sandbox, around the tool. Wrapped outside
    (`time taskset bwrap ...`) it reports bwrap's own rusage only: with
    --unshare-pid the tool is reaped by bwrap's namespace init, so its CPU and
    RSS never reach the outer wait4 (measured: a 5 s busy loop showed 0.02 s
    CPU and 2 MiB RSS). `outer_wall` is the wall time including bwrap setup."""
    timing = PEER / "out" / "timing"
    timing.mkdir(parents=True, exist_ok=True)
    fd, tfile = tempfile.mkstemp(prefix="knife-time-", dir=timing)
    os.close(fd)
    inner = f"/out/timing/{Path(tfile).name}"
    full = ["taskset", "-c", CPU,
            *bwrap_argv(["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", inner, *argv], tag)]
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall = time.perf_counter() - start
    rec = {"wall": wall, "outer_wall": wall, "cpu": None, "rss": None, "exit": code,
           "timed_out": timed_out}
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


def _state(tag):
    return PEER / "out" / "state" / tag


def _fresh(tag):
    """Empty database and cache directories for `tag`."""
    host = _state(tag)
    shutil.rmtree(host, ignore_errors=True)
    (host / "db").mkdir(parents=True)
    (host / "cache").mkdir(parents=True)
    return tag


def cli(binary, command, *args, tag="main"):
    """`knife --json <command> /corpus/<binary> args...`."""
    rec = run([TOOL, "--json", command, f"/corpus/{binary}", *args], tag=tag)
    rec["json"] = None
    if rec["exit"] == 0 and rec["stdout"].strip():
        try:
            rec["json"] = json.loads(rec["stdout"])
        except ValueError:
            pass
    return rec


def query(binary, tool, args, tag="main"):
    """`knife query <binary> <operation> --args <json>`: the MCP operation
    registry from the command line (output is always JSON)."""
    rec = run([TOOL, "query", f"/corpus/{binary}", tool, "--args", json.dumps(args)], tag=tag)
    rec["json"] = None
    if rec["exit"] == 0 and rec["stdout"].strip():
        try:
            rec["json"] = json.loads(rec["stdout"])
        except ValueError:
            pass
    return rec


def _ok(rec):
    return rec["exit"] == 0 and not rec["timed_out"] and rec["json"] is not None


def _err(rec):
    if rec["timed_out"]:
        return "timeout"
    text = re.sub(r"\x1b\[[0-9;]*m", "", rec["stderr"] or rec["stdout"])  # ignores NO_COLOR
    return text.strip()[:300] or f"exit {rec['exit']}"


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _summary(recs):
    return {"wall": _median(recs, "wall"), "outer_wall": _median(recs, "outer_wall"),
            "cpu": _median(recs, "cpu"),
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


def _norm(addr):
    if addr is None:
        return None
    return hex(int(addr, 16)) if isinstance(addr, str) else hex(addr)


def _tree_bytes(path):
    total = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def lifts(binary):
    return binary.startswith(X86)


# ------------------------------------------------------------ whole binary

def supports(binary):
    """`info` parses the headers; whole-binary analysis needs `funcs`."""
    rec = cli(binary, "info", tag=_fresh("probe"))
    shutil.rmtree(_state("probe"), ignore_errors=True)
    if not _ok(rec):
        return {"status": "failed" if rec["timed_out"] else "unsupported", "detail": _err(rec)}
    info = rec["json"] if isinstance(rec["json"], dict) else {}
    detail = {k: info.get(k) for k in ("format", "arch", "functions", "truncated") if k in info}
    detail["pseudocode"] = "x86/x64 only" if not lifts(binary) else "yes"
    return {"status": "supported" if lifts(binary) else "partial", "detail": json.dumps(detail)}


def analyse(binary):
    """`funcs` on an empty database and cache, REPEAT times: the whole-binary
    control-flow analysis, saved to the analysis cache. The last state stays in
    /out/state/main for warm reads, listing and agent tasks."""
    recs = []
    for _ in range(REPEAT):
        rec = cli(binary, "funcs", tag=_fresh("main"))
        recs.append(rec)
        if not _ok(rec):
            break
    res = _summary(recs)
    last = recs[-1]
    if not _ok(last):
        res.update(status="failed", error=_err(last), functions=None, disk=None)
        return res
    rows = last["json"]
    res["status"] = "complete"
    res["functions"] = len(rows)
    res["named_functions"] = sum(1 for r in rows if r.get("named"))
    res["disk"] = _tree_bytes(_state("main"))
    if "budget reached" in last["stderr"]:
        res["status"] = "partial"
    info = cli(binary, "info")
    if _ok(info) and isinstance(info["json"], dict):
        res["info"] = {k: v for k, v in info["json"].items()
                       if not isinstance(v, (list, dict))}
    return res


def list_functions(binary):
    """Every row of `funcs --json` (one process, from the cache)."""
    rec = cli(binary, "funcs")
    if not _ok(rec):
        raise RuntimeError(_err(rec))
    return [(_norm(r["addr"]), r.get("name")) for r in rec["json"]]


# ------------------------------------------------------------ one function

def _pseudo_text(j):
    if not isinstance(j, dict) or not isinstance(j.get("lines"), list):
        return None
    out = []
    for line in j["lines"]:
        text = line.get("text", "") if isinstance(line, dict) else str(line)
        label = isinstance(line, dict) and line.get("label")
        out.append(text if label else "    " + text)
    return "\n".join(out)


def _pseudo_runs(binary, addr, tag_for_run):
    recs = [cli(binary, "pseudo", addr, tag=tag_for_run()) for _ in range(REPEAT)]
    res = _summary(recs)
    last = recs[-1]
    res["text"] = _pseudo_text(last["json"]) if _ok(last) else None
    if res["text"] is None:
        res["error"] = _err(last)
    elif _norm(last["json"].get("addr")) != _norm(addr):
        # knife resolves an interior address to its containing function.
        res["resolved_addr"] = _norm(last["json"].get("addr"))
    return res


def first_answer(binary, addr):
    """One `pseudo` process on an empty database and cache: knife analyses the
    whole binary in that process (and saves the cache) before lifting."""
    if not lifts(binary):
        return {"wall": None, "cpu": None, "rss": None, "text": None,
                "status": "unsupported", "error": "knife pseudo is x86/x64 only"}
    res = _pseudo_runs(binary, addr, lambda: _fresh("cold"))
    shutil.rmtree(_state("cold"), ignore_errors=True)
    return res


def warm_read(binary, addr):
    """Fresh `pseudo` process against the cache `analyse` persisted."""
    if not lifts(binary):
        return {"wall": None, "cpu": None, "rss": None, "text": None,
                "status": "unsupported", "error": "knife pseudo is x86/x64 only"}
    if not any((_state("main") / "cache").glob("*.bin")):
        raise RuntimeError("run analyse(binary) first")
    return _pseudo_runs(binary, addr, lambda: "main")


def decompile(binary, addr):
    if not lifts(binary):
        return None
    rec = cli(binary, "pseudo", addr)
    return _pseudo_text(rec["json"]) if _ok(rec) else None


# ------------------------------------------------------------ agent tasks
# Each is one CLI process given only the path and the query; it reuses the
# analysis cache when `analyse` left one, else analyses from scratch.

def _task(rec, pick):
    _cost([rec])
    if not _ok(rec):
        return None, 1
    try:
        return pick(rec["json"]), 1
    except (KeyError, TypeError, ValueError, AttributeError):
        return None, 1


def _data(j):
    """Evidence-envelope operations put their payload under `data`."""
    return j["data"] if isinstance(j, dict) and isinstance(j.get("data"), dict) else j


def find_by_name(binary, name):
    """`query list_functions {"filter": name}`: name substring match."""
    def pick(j):
        return [(_norm(r.get("addr") or r.get("address")), r.get("name"))
                for r in j.get("functions", [])]
    return _task(query(binary, "list_functions", {"filter": name, "limit": 1000}), pick)


def find_by_string(binary, text):
    """`xrefs --str TEXT`: referenced strings containing TEXT, each reference
    carrying the containing function's name; trace_string_usage gives entries."""
    def pick(j):
        funcs = []
        for s in _data(j).get("strings", []):
            for site in s.get("references", []):
                f = site.get("function")
                if not f:
                    continue
                item = (_norm(f["address"]), f.get("name"))
                if item not in funcs:
                    funcs.append(item)
        return funcs
    return _task(query(binary, "trace_string_usage", {"query": text, "limit": 20}), pick)


def find_by_address(binary, addr):
    def pick(j):
        f = _data(j)
        return (_norm(f["address"]), f.get("name"))
    return _task(query(binary, "resolve_containing_function", {"address": addr}), pick)


def xrefs_to(binary, addr):
    """`xrefs FILE ADDR --json`: every reference (call, jump, data) to ADDR."""
    return _task(cli(binary, "xrefs", addr),
                 lambda j: sorted({_norm(x["from"]) for row in j for x in row.get("refs", [])},
                                  key=lambda a: int(a, 16)))


def callers(binary, addr):
    """`callers FILE --function ADDR --json`: incoming call sites. Each row has
    the call site (`source`) and `source_label` = `<function>+0x<off>` (or the
    bare function name when the site is the entry), so the caller's entry is
    source - off."""
    def pick(j):
        out = set()
        for r in j:
            src = r["source"]
            src = int(src, 16) if isinstance(src, str) else int(src)
            label = r.get("source_label", "")
            off = 0
            if "+0x" in label:
                try:
                    off = int(label.rsplit("+0x", 1)[1], 16)
                except ValueError:
                    off = 0
            out.add(hex(src - off))
        return sorted(out, key=lambda a: int(a, 16))
    return _task(cli(binary, "callers", "--function", addr), pick)


# ------------------------------------------------------------ MCP

def mcp_argv(binary=None, tag="main"):
    """Sandboxed stdio MCP server (`knife mcp [--file PATH]`); newline JSON-RPC.
    Tools take `file`, `selector` / `address`; the analysis is cached per target."""
    argv = [TOOL, "mcp"] + (["--file", f"/corpus/{binary}"] if binary else [])
    return ["taskset", "-c", CPU, *bwrap_argv(argv, tag)]


if __name__ == "__main__":
    # python3 knife.py <binary> [addr]: quick manual check.
    b = sys.argv[1]
    print(json.dumps(supports(b)))
    if len(sys.argv) > 2:
        print(json.dumps(first_answer(b, sys.argv[2]))[:2000])

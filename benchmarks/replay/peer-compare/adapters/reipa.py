"""reipa adapter (https://github.com/JRBusiness/REipa, commit b0d4759, MIT).

Interface: see README.md in this directory. Built with
`cargo build --release --offline -p reipa -p reipa-bench` inside the offline
sandbox (Cargo.lock generated at fetch time is kept in the peer's out/).

What reipa is: a Mach-O arm64 (thin, fat or .ipa) loader, disassembler and
"first-cut" CFG-structured decompiler. It has no PE/ELF loader, no persisted
analysis, no MCP server and no xref/caller command. Consequences here:

* PE and ELF inputs fail with "bad magic"; supports() reports unsupported.
* Function entries come only from LC_FUNCTION_STARTS, or from Objective-C
  method IMPs when that table is empty. A Mach-O without either (the Go
  macho-arm64-gofmt) gets 0 functions from whole-binary analysis; single
  function decompile by address still works but is bounded only by the
  instruction cap (default 512), so it runs past the function end.
* analyse() is `decompile --project /out/proj/<binary>` (every function
  decompiled to a source tree plus manifest.csv). That tree is the only thing
  reipa writes; it is reported as `disk`, but reipa never reads it back, so
  warm_read() is the same cold process (`cache: "none"`).
* xrefs_to/callers/find_by_string/find_by_address have no direct command.
  They are answered the way an agent would with this CLI: run `disasm`,
  `decompile --all` or `strings` once and search the text. Those answers are
  flagged derived/partial in last_cost() and only see what the text shows
  (direct branch/literal operands; folded adrp+add constants; `name();` calls).

Measurement note: with `--unshare-pid` (part of `--unshare-all`) GNU time
outside bwrap only sees bwrap itself (about 2 MiB, 0 s CPU), because the tool
runs under bwrap's pid-1 reaper. CPU time and peak RSS are therefore taken by
/usr/bin/time *inside* the sandbox, directly around the reipa process; wall
time is measured around the whole sandboxed command.

Python 3 standard library only. Run inside WSL/Linux as root.
"""
import csv
import io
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

NAME = "reipa"
VERSION = "b0d4759451ed20796892a059fa53d9dbb130af61"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "2")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))

TOOL = "/tool/reipa"
DEFAULT_COUNT = 512  # reipa decompile's default instruction cap

_last_cost = {}
HEADER = re.compile(r"^// (.*?)  @0x([0-9a-f]+)  \((\d+) blocks, (\d+) instructions\)$")
INSN = re.compile(r"^0x([0-9a-f]+):\s+[0-9a-f]{8}\s+(\S+)\s*(.*)$")


def bwrap_argv(argv):
    """The offline sandbox: no network, read-only system, corpus and tool;
    only the peer's out/ is writable."""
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
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out",
        *argv,
    ]


def run(argv, timeout=None):
    """One sandboxed reipa process pinned with taskset. CPU (user+sys) and
    peak RSS KiB come from GNU time inside the sandbox; wall from outside."""
    tdir = PEER / "out" / ".time"
    tdir.mkdir(parents=True, exist_ok=True)
    tname = f"{uuid.uuid4().hex}.txt"
    inner = ["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", f"/out/.time/{tname}", *argv]
    full = ["taskset", "-c", CPU, *bwrap_argv(inner)]
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall = time.perf_counter() - start
    rec = {"wall": wall, "cpu": None, "rss": None, "inner_wall": None,
           "exit": code, "timed_out": timed_out}
    tfile = tdir / tname
    try:
        lines = [l for l in tfile.read_text().splitlines() if l.strip()]
        fields = lines[-1].split()
        rec.update(inner_wall=float(fields[0]), cpu=float(fields[1]) + float(fields[2]),
                   rss=int(fields[3]))
    except (IndexError, ValueError, OSError):
        pass
    finally:
        tfile.unlink(missing_ok=True)
    rec["stdout"] = out.decode("utf-8", "replace")
    rec["stderr"] = err.decode("utf-8", "replace")
    return rec


def cli(binary, command, *args, timeout=None):
    """`reipa <command> /corpus/<binary> args...`."""
    return run([TOOL, command, f"/corpus/{binary}", *args], timeout=timeout)


def _ok(rec):
    return rec["exit"] == 0 and not rec["timed_out"]


def _err(rec):
    if rec["timed_out"]:
        return "timeout"
    return (rec["stderr"].strip() or rec["stdout"].strip())[:300] or f"exit {rec['exit']}"


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _summary(recs):
    return {"wall": _median(recs, "wall"), "cpu": _median(recs, "cpu"),
            "rss": _median(recs, "rss"), "runs": len(recs),
            "ok_runs": sum(1 for r in recs if _ok(r))}


def _cost(recs, **flags):
    global _last_cost
    _last_cost = {"wall": sum(r["wall"] for r in recs),
                  "cpu": sum(r["cpu"] or 0 for r in recs),
                  "rss": max((r["rss"] or 0 for r in recs), default=0),
                  "processes": len(recs), **flags}


def last_cost():
    return dict(_last_cost)


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _norm(addr):
    return hex(_int(addr))


def _tree_bytes(path):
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
    """`verify` then `info`: Mach-O arm64 loads; a Mach-O with no function
    starts and no ObjC IMPs is partial (single-address decompile only)."""
    rec = cli(binary, "verify")
    if not _ok(rec):
        return {"status": "failed" if rec["timed_out"] or rec["exit"] not in (0, 1)
                else "unsupported", "detail": _err(rec)}
    if "ENCRYPTED:  YES" in rec["stdout"]:
        return {"status": "unsupported", "detail": "FairPlay-encrypted"}
    info = cli(binary, "info")
    m = re.search(r"func starts:\s*(\d+)", info["stdout"])
    starts = int(m.group(1)) if m else None
    detail = {"verify": rec["stdout"].strip().splitlines()[:3], "function_starts": starts}
    if not starts:
        detail["note"] = ("no LC_FUNCTION_STARTS; whole-binary analysis falls back to ObjC "
                          "IMPs only, single-address decompile is capped by --count")
        return {"status": "partial", "detail": json.dumps(detail)}
    return {"status": "supported", "detail": json.dumps(detail)}


def _proj(binary):
    return f"/out/proj/{binary}"


def _host(path):
    return PEER / "out" / path[len("/out/"):]


def analyse(binary):
    """`decompile --project` into an empty directory, REPEAT times; the last
    tree stays for list_functions. reipa has no other persisted state."""
    recs = []
    host = _host(_proj(binary))
    for _ in range(REPEAT):
        shutil.rmtree(host, ignore_errors=True)
        rec = cli(binary, "decompile", "--project", _proj(binary))
        recs.append(rec)
        if not _ok(rec):
            break
    res = _summary(recs)
    last = recs[-1]
    res["cache"] = "none (project tree is output only; never read back)"
    if not _ok(last):
        res.update(status="unsupported" if "bad magic" in last["stderr"] else "failed",
                   error=_err(last), functions=None, disk=None)
        return res
    res["summary_line"] = last["stdout"].strip()
    res["functions"] = len(list_functions(binary))
    res["disk"] = _tree_bytes(host)
    res["status"] = "complete" if res["functions"] else "partial"
    if not res["functions"]:
        res["note"] = "no LC_FUNCTION_STARTS and no ObjC IMPs: zero function entries"
    return res


def list_functions(binary):
    """Rows of the manifest.csv written by analyse()."""
    manifest = _host(_proj(binary)) / "manifest.csv"
    if not manifest.exists():
        raise RuntimeError("run analyse(binary) first")
    with open(manifest, newline="") as f:
        return [(_norm(r["address"]), r["name"]) for r in csv.DictReader(f)]


# ------------------------------------------------------------ one function

def _one(binary, addr, tag):
    recs = [cli(binary, "decompile", addr) for _ in range(REPEAT)]
    res = _summary(recs)
    last = recs[-1]
    res["text"] = last["stdout"] if _ok(last) and last["stdout"].strip() else None
    res["cache"] = "none"
    res["route"] = tag
    if res["text"] is None:
        res["error"] = _err(last)
    else:
        m = HEADER.match(res["text"].splitlines()[0])
        if m:
            res["instructions"] = int(m.group(4))
            res["hit_instruction_cap"] = int(m.group(4)) >= DEFAULT_COUNT
    return res


def first_answer(binary, addr):
    """One `decompile <path> <addr>` process (reipa has no cache)."""
    return _one(binary, addr, "cold")


def warm_read(binary, addr):
    """Identical to first_answer: reipa persists nothing it can read back."""
    return _one(binary, addr, "warm_same_as_cold")


def decompile(binary, addr):
    rec = cli(binary, "decompile", addr)
    return rec["stdout"] if _ok(rec) and rec["stdout"].strip() else None


# ------------------------------------------------------------ agent tasks

def _fail(rec, calls):
    """(None, None) when reipa cannot answer at all (format it does not load),
    else (None, calls) for a failed attempt."""
    if "bad magic" in rec["stderr"]:
        _last_cost["error"] = "unsupported format"
        return None, None
    _last_cost["error"] = _err(rec)
    return None, calls


def _no_entries():
    _last_cost["error"] = "no function entries (no LC_FUNCTION_STARTS, no ObjC IMPs)"
    return None, None


def _all_functions(binary):
    """`decompile --all`: [(entry, name, body_text)] in address order."""
    rec = cli(binary, "decompile", "--all")
    funcs, cur = [], None
    if _ok(rec):
        for line in rec["stdout"].splitlines():
            m = HEADER.match(line)
            if m:
                cur = [int(m.group(2), 16), m.group(1), []]
                funcs.append(cur)
            elif cur is not None:
                cur[2].append(line)
    return rec, [(e, n, "\n".join(b)) for e, n, b in funcs]


def find_by_name(binary, name):
    """`symbols` (one call), filtered client-side: exact name (ignoring a
    leading underscore) first, else substring matches."""
    rec = cli(binary, "symbols")
    _cost([rec])
    if not _ok(rec):
        return _fail(rec, 1)
    rows = []
    for line in rec["stdout"].splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[0].startswith("0x"):
            rows.append((_norm(parts[0]), parts[1]))
    exact = [r for r in rows if r[1] == name or r[1].lstrip("_") == name.lstrip("_")]
    hits = exact or [r for r in rows if name in r[1]]
    return hits, 1


def find_by_string(binary, text):
    """`strings` to locate the string, then `decompile --all` and keep the
    functions whose pseudocode mentions its address (adrp+add constants
    are folded by reipa). Two calls; derived."""
    srec = cli(binary, "strings")
    if not _ok(srec):
        _cost([srec])
        return _fail(srec, 1)
    targets = set()
    for line in srec["stdout"].splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[0].startswith("0x") and text in parts[1]:
            targets.add(int(parts[0], 16))
    if not targets:
        _cost([srec], derived=True)
        return [], 1
    drec, funcs = _all_functions(binary)
    _cost([srec, drec], derived=True, partial=True)
    if not _ok(drec):
        return _fail(drec, 2)
    pats = [re.compile(r"\b0x%x\b" % t) for t in targets]
    hits = [(hex(e), n) for e, n, body in funcs if any(p.search(body) for p in pats)]
    return hits, 2


def find_by_address(binary, addr):
    """`decompile --all` (one call); the nearest entry at or below addr.
    reipa reports no function sizes, so containment is not proven."""
    a = _int(addr)
    rec, funcs = _all_functions(binary)
    _cost([rec], derived=True, partial=True)
    if not _ok(rec):
        return _fail(rec, 1)
    if not funcs:
        return _no_entries()
    best = None
    for e, n, _ in funcs:
        if e <= a:
            best = (hex(e), n)
        else:
            break
    return best, 1


def xrefs_to(binary, addr):
    """`disasm` of all of __text (one call); instructions whose operand is the
    literal target (b, bl, b.cond, cbz/tbz, adr, ldr literal). Misses
    adrp-page pairs and data references."""
    a = _int(addr)
    rec = cli(binary, "disasm")
    _cost([rec], derived=True, partial=True)
    if not _ok(rec):
        return _fail(rec, 1)
    pat = re.compile(r"(?<![0-9a-fx])0x%x\b" % a)
    srcs = []
    for line in rec["stdout"].splitlines():
        m = INSN.match(line)
        if m and pat.search(m.group(3)):
            srcs.append(hex(int(m.group(1), 16)))
    return sorted(set(srcs), key=lambda s: int(s, 16)), 1


def callers(binary, addr):
    """`decompile --all` (one call); functions whose pseudocode calls the
    target by its rendered name (`name();`). Tail branches are not calls in
    reipa's output and are missed."""
    a = _int(addr)
    rec, funcs = _all_functions(binary)
    _cost([rec], derived=True, partial=True)
    if not _ok(rec):
        return _fail(rec, 1)
    if not funcs:
        return _no_entries()
    names = {e: n for e, n, _ in funcs}
    callee = names.get(a, f"sub_{a:x}")
    needle = f"{callee}();"
    hits = sorted({e for e, _n, body in funcs if needle in body})
    return [hex(e) for e in hits], 1


def mcp_argv():
    """reipa has no MCP server."""
    return None


if __name__ == "__main__":
    # python3 reipa.py <binary> [addr]: quick manual check.
    b = sys.argv[1]
    print(json.dumps(supports(b)))
    if len(sys.argv) > 2:
        r = first_answer(b, sys.argv[2])
        print(json.dumps({k: v for k, v in r.items() if k != "text"}))
        print((r.get("text") or "")[:2000])

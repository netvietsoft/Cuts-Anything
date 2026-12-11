"""r2sleigh adapter (https://github.com/radareorg/r2sleigh, commit 9ccbda8).

Implements the contract in README.md. The tool is `r2s` (built with
`cargo build --release --offline -p r2s --features sleigh`, so x86/x86-64,
AArch64/ARM and RISC-V lift). It is a radare2-style shell over the r2sleigh
engine: `r2s -q -c '<cmds>' FILE` runs a script and exits; `r2s -q FILE` reads
commands from stdin, one line at a time (a failed line does not stop later
lines in that mode). It has no MCP or other server, and it persists nothing:
every process re-reads the file and redoes discovery, so `disk` is 0 and
`warm_read` is a fresh process like `first_answer` (`persisted: False`), plus a
`live` figure for a repeated `pdd` inside one running REPL process.

Every r2s process runs in the offline bubblewrap sandbox from `_sandbox()`:
read-only /usr, the peer's bin/ read-only at /tool, the corpus read-only at
/corpus, only peers/r2sleigh/out writable (at /out), HOME=/tmp (tmpfs), no
network. GNU time runs *inside* bwrap, around r2s, so CPU and RSS are the
tool's own (see the README warning about PID namespaces).

How each question maps onto r2s:

  analyse         two processes: `aflj` (discovery: every function, confidence,
                  size, blocks), then one REPL process fed `pddj ADDR` for every
                  listed function on stdin, with `?e` markers between them. A
                  process that dies mid-way is restarted at the next function
                  (counted in `restarts`). `functions` is the discovered count;
                  `decompiled` counts records with `refused: null`, `refused`
                  the ones the certifying decompiler declined, `failed` the
                  ones that returned an error. Import thunks (`sym.imp.*`) are
                  listed but skipped for decompilation and reported apart.
  first_answer    `-c 'pdd ADDR'` in a fresh process.
  warm_read       the same fresh process (nothing is persisted) + `live`.
  list_functions  `aflj`.
  decompile       `-c 'pdd ADDR'`.
  find_by_name    `-c 'aflj'`, exact match on NAME, `sym.NAME` or `sym.imp.NAME`
                  (1 call). The answer is the entry address.
  find_by_string  `-c 'iz'` to find the string's address(es), then `-c 'axt S;...;aflj'`
                  (2 calls). r2s lists only ASCII strings in data sections
                  (`iz`); UTF-16 strings, common in PE files, are not found.
                  Answer: sorted entry addresses of the referencing functions.
  find_by_address `-c 'aflj'`, then the greatest entry <= addr whose `size`
                  covers addr (1 call). r2s has a containing-function query only
                  inside its visual mode; `afi ADDR` treats ADDR as an entry.
  xrefs_to        `-c 'axt ADDR'`: the reference sites (1 call).
  callers         `-c 'axt ADDR;aflj'`: the functions holding those sites, named
                  in axt's first column, mapped to entries with the listing in
                  the same process (1 call).

axt ends with an explicit coverage note ("absence is not proof"); it is kept in
`last_cost()['note']`.
"""
import json
import os
import re
import signal
import statistics
import subprocess
import time
import uuid
from pathlib import Path

NAME = "r2sleigh"
VERSION = "9ccbda83a2930f2eaba438d247e0ec4d003ba744 (r2s, --features sleigh, rustc 1.99.0)"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
ANALYSE_TIMEOUT = float(os.environ.get("ANALYSE_TIMEOUT_S", "7200"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
LIVE_REPEAT = int(os.environ.get("PEER_LIVE_REPEAT", "5"))

# Recorded by the smoke run on the 8-binary corpus (2026-11-20, CPU 11).
SUPPORT_NOTES = {
    # Function counts are aflj rows. Borer/cuts counts are from borer-compare-batch3 targets.json.
    # Discovery does not use the PE exception directory (.pdata), so PE counts are low.
    "pe-x64-notepad.exe": "supported: 200 functions (Borer 481, cuts 518); target 0x140009798 decompiles but is not listed",
    "pe-x64-ntdll.dll": "supported: 3900 functions (Borer 4441, cuts 6335)",
    "pe-x64-shell32.dll": "supported: 3175 functions (Borer 33242, cuts 32839)",
    "elf-x64-tar": "supported: 776 functions incl. 214 PLT thunks (Borer 606 + 214 thunks)",
    "elf-x64-python3.12": "supported: 8462 functions (Borer 11399, cuts 12221)",
    "elf-a64-gofmt": "supported: 835 functions (Borer 3179, cuts 3181): no Go pclntab discovery",
    "macho-arm64-BootabilityBrain": "supported: 13957 functions (Borer 13352, cuts 13945)",
    "macho-arm64-gofmt": "supported: 3322 functions (Borer 3185, cuts 3232)",
}
SUPPORTED = list(SUPPORT_NOTES)

_last_cost = {}
_listing = {}


def capabilities():
    return {
        "analyse": "native discovery (aflj) + every function decompiled (pddj) in one REPL process; nothing persisted",
        "first_answer": "native (pdd ADDR)",
        "warm_read": "no persistence: fresh process again; live = repeat pdd in one REPL",
        "list_functions": "native (aflj)",
        "decompile": "native (pdd ADDR)",
        "find_by_name": "native listing (aflj) + exact name match",
        "find_by_string": "two calls (iz, then axt); ASCII data-section strings only",
        "find_by_address": "emulated (aflj + entry/size containment)",
        "xrefs_to": "native (axt ADDR, reference sites)",
        "callers": "native (axt ADDR + aflj in one process)",
        "mcp": None,
    }


# ---------------------------------------------------------------- sandbox

def _sandbox():
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--bind", str(PEER / "out"), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LC_ALL", "C",
        "--setenv", "NO_COLOR", "1",
        "--chdir", "/out",
    ]


def _run(binary, script=None, stdin_text=None, timeout=None, cpu=None):
    """One measured r2s process. `script` goes to -c; `stdin_text` feeds the REPL."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    tname = f"{uuid.uuid4().hex}.txt"
    args = ["-q"] + (["-c", script] if script is not None else []) + [f"/corpus/{binary}"]
    argv = ["taskset", "-c", str(cpu or CPU), *_sandbox(),
            "/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{tname}",
            "/tool/r2s", *args]
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        out, err = proc.communicate(stdin_text.encode() if stdin_text is not None else None,
                                    timeout=timeout or TIMEOUT)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()
    outer_wall = time.perf_counter() - start
    wall = cpu_s = rss = None
    tfile = tdir / tname
    try:
        lines = [l for l in tfile.read_text().splitlines() if re.match(r"^[\d.]+ [\d.]+ [\d.]+ \d+$", l)]
        if lines:
            f = lines[-1].split()
            wall, cpu_s, rss = float(f[0]), float(f[1]) + float(f[2]), int(f[3])
    except OSError:
        pass
    finally:
        try:
            tfile.unlink()
        except OSError:
            pass
    return {
        "argv": ["r2s", *args] + (["<stdin>"] if stdin_text is not None else []),
        "wall": wall if wall is not None else outer_wall, "outer_wall": outer_wall,
        "cpu": cpu_s, "rss": rss, "exit": proc.returncode, "timed_out": timed_out,
        "stdout": out.decode("utf-8", "replace"), "stderr": err[: 1 << 20].decode("utf-8", "replace"),
    }


def _cost(runs, **extra):
    global _last_cost
    _last_cost = {
        "wall": sum(r["wall"] or 0 for r in runs),
        "cpu": sum(r["cpu"] or 0 for r in runs),
        "rss": max((r["rss"] or 0 for r in runs), default=0),
        "processes": len(runs),
    }
    _last_cost.update(extra)
    return _last_cost


def last_cost():
    return dict(_last_cost)


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _summ(runs, **extra):
    res = {
        "wall": _median([r["wall"] for r in runs]),
        "cpu": _median([r["cpu"] for r in runs]),
        "rss": _median([r["rss"] for r in runs]),
        "runs": [{k: r[k] for k in ("wall", "cpu", "rss", "exit", "timed_out")} for r in runs],
        "command": runs[-1]["argv"] if runs else None,
    }
    res.update(extra)
    if runs and runs[-1]["exit"] != 0:
        res["stderr_head"] = runs[-1]["stderr"][:400]
    return res


def _hex(addr):
    return addr if isinstance(addr, str) else hex(addr)


def _int(addr):
    return int(addr, 16) if isinstance(addr, str) else int(addr)


def _ok(run):
    return run["exit"] == 0 and not run["timed_out"]


# ---------------------------------------------------------------- listing

def _parse_aflj(text):
    start = text.find("[")
    if start < 0:
        return None
    try:
        rows, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return None
    return rows if isinstance(rows, list) else None


def _rows(binary):
    """aflj rows (cached per process of this adapter); the run is kept for costs."""
    if binary not in _listing:
        run = _run(binary, "aflj")
        rows = _parse_aflj(run["stdout"]) if _ok(run) else None
        _listing[binary] = (rows, run)
    return _listing[binary]


def list_functions(binary):
    rows, run = _rows(binary)
    _cost([run])
    return [(hex(r["addr"]), r["name"]) for r in rows or []]


def supports(binary):
    _listing.pop(binary, None)
    rows, run = _rows(binary)
    if run["timed_out"]:
        return {"status": "failed", "detail": "listing timed out"}
    if not rows:
        detail = (run["stderr"] or run["stdout"]).strip().splitlines()
        return {"status": "unsupported" if run["exit"] != 0 else "failed",
                "detail": (detail[-1] if detail else f"exit {run['exit']}")[:300]}
    conf = {}
    for r in rows:
        conf[r.get("confidence")] = conf.get(r.get("confidence"), 0) + 1
    return {"status": "supported", "detail": f"{len(rows)} functions listed",
            "functions": len(rows), "confidence": conf,
            "wall": run["wall"], "cpu": run["cpu"], "rss": run["rss"]}


# ---------------------------------------------------------------- decompilation

def _has_body(text):
    return "{" in text and any(l.strip() and not l.lstrip().startswith("r2s:") for l in text.splitlines())


def decompile(binary, addr):
    run = _run(binary, f"pdd {_hex(addr)}")
    _cost([run])
    return run["stdout"] if _ok(run) and _has_body(run["stdout"]) else None


def first_answer(binary, addr, repeat=None):
    runs = [_run(binary, f"pdd {_hex(addr)}") for _ in range(repeat or REPEAT)]
    last = runs[-1]
    text = last["stdout"] if _ok(last) and _has_body(last["stdout"]) else None
    _cost(runs[-1:])
    extra = {"text": text, "status": "complete" if text else "failed", "persisted": False}
    if text is None:
        extra["error"] = (last["stderr"].strip() or f"exit {last['exit']}")[:300]
    return _summ(runs, **extra)


def warm_read(binary, addr, repeat=None):
    """No persisted state exists, so a 'warm' read is another fresh process.

    `live`: the extra CPU/wall of LIVE_REPEAT further `pdd ADDR` lines in the
    same REPL process (the engine's in-memory reuse), as per-call medians from
    the difference between a 1-line and a (1+N)-line stdin script."""
    res = first_answer(binary, addr, repeat)
    res.update(persisted=False, warm_cache_used=False, disk=0)
    one = f"pdd {_hex(addr)}\n"
    base = [_run(binary, stdin_text=one) for _ in range(repeat or REPEAT)]
    many = [_run(binary, stdin_text=one * (1 + LIVE_REPEAT)) for _ in range(repeat or REPEAT)]
    bw, bc = _median([r["wall"] for r in base]), _median([r["cpu"] for r in base])
    mw, mc = _median([r["wall"] for r in many]), _median([r["cpu"] for r in many])
    if None not in (bw, bc, mw, mc):
        res["live"] = {"wall": max(mw - bw, 0) / LIVE_REPEAT, "cpu": max(mc - bc, 0) / LIVE_REPEAT,
                       "calls": LIVE_REPEAT, "method": "difference of 1-line and 1+N-line REPL scripts"}
    return res


MARK = "R2SNEXTMARK"


def _decompile_all(binary, addrs, deadline):
    """pddj for every address in one REPL process, restarting after a crash."""
    records, runs, restarts, i = {}, [], 0, 0
    while i < len(addrs):
        left = deadline - time.monotonic()
        if left <= 0:
            break
        script = "".join(f"?e {MARK} {a:#x}\npddj {a:#x}\n" for a in addrs[i:])
        run = _run(binary, stdin_text=script, timeout=left)
        runs.append(run)
        current, buf = None, []
        for line in run["stdout"].splitlines():
            if line.startswith(MARK):
                if current is not None:
                    records[current] = "\n".join(buf)
                current, buf = int(line.split()[1], 16), []
            else:
                buf.append(line)
        if current is not None and (run["exit"] == 0 and not run["timed_out"]):
            records[current] = "\n".join(buf)
        if run["timed_out"] or current is None:
            break
        if run["exit"] == 0:
            break
        # Crashed inside `current`: record it as failed and go on after it.
        records[current] = None
        restarts += 1
        i = addrs.index(current) + 1
    return records, runs, restarts


def _classify(text):
    if not text:
        return "failed"
    start = text.find("{")
    if start < 0:
        return "failed"
    try:
        doc, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return "failed"
    if not isinstance(doc, dict):
        return "failed"
    return "decompiled" if doc.get("refused") is None and doc.get("code") else "refused"


def analyse(binary, repeat=None):
    """Discovery + decompile every non-import function, from nothing (no cache exists)."""
    trials = []
    for _ in range(repeat or REPEAT):
        _listing.pop(binary, None)
        rows, lrun = _rows(binary)
        if not rows:
            trials.append({"runs": [lrun], "functions": 0, "status": "failed",
                           "error": (lrun["stderr"].strip() or f"exit {lrun['exit']}")[:300]})
            break
        addrs = [r["addr"] for r in rows if not r["name"].startswith("sym.imp.")]
        deadline = time.monotonic() + ANALYSE_TIMEOUT
        records, druns, restarts = _decompile_all(binary, addrs, deadline)
        counts = {"decompiled": 0, "refused": 0, "failed": 0}
        for a in addrs:
            if a in records:
                counts[_classify(records[a])] += 1
        missing = len(addrs) - sum(counts.values())
        trials.append({"runs": [lrun, *druns], "functions": len(rows), "imports": len(rows) - len(addrs),
                       "counts": counts, "not_reached": missing, "restarts": restarts,
                       "status": "complete" if missing == 0 and restarts == 0 else "partial"})
        if missing:
            break
    agg = [{"wall": sum(r["wall"] or 0 for r in t["runs"]), "cpu": sum(r["cpu"] or 0 for r in t["runs"]),
            "rss": max((r["rss"] or 0 for r in t["runs"]), default=0)} for t in trials]
    last = trials[-1]
    _cost(last["runs"])
    res = {"wall": _median([a["wall"] for a in agg]), "cpu": _median([a["cpu"] for a in agg]),
           "rss": _median([a["rss"] for a in agg]), "runs": agg,
           "discovery": {"wall": last["runs"][0]["wall"], "cpu": last["runs"][0]["cpu"],
                         "rss": last["runs"][0]["rss"]},
           "disk": 0, "persisted": False}
    res.update({k: v for k, v in last.items() if k != "runs"})
    return res


# ---------------------------------------------------------------- agent tasks

def _by_name(rows, name):
    for r in rows:
        if r["name"] in (name, f"sym.{name}", f"sym.imp.{name}"):
            return r
    return None


def find_by_name(binary, name):
    _listing.pop(binary, None)
    rows, run = _rows(binary)
    _cost([run])
    hit = _by_name(rows or [], name)
    return (hex(hit["addr"]) if hit else None), 1


AXT_ROW = re.compile(r"^(\S+)\s+0x([0-9a-fA-F]+)\s+\[")


def _axt(text):
    sites, holders, note = [], [], []
    for line in text.splitlines():
        m = AXT_ROW.match(line)
        if m:
            holders.append(m.group(1))
            sites.append(int(m.group(2), 16))
        elif line.startswith(";"):
            note.append(line[1:].strip())
    return sites, holders, " / ".join(note)


def xrefs_to(binary, addr):
    run = _run(binary, f"axt {_hex(addr)}")
    if not _ok(run):
        _cost([run])
        return None, 1
    sites, _, note = _axt(run["stdout"])
    _cost([run], note=note)
    return sorted({hex(s) for s in sites}, key=lambda h: int(h, 16)), 1


def _holders_to_entries(holders, rows):
    by_name = {r["name"]: r["addr"] for r in rows}
    out = set()
    for h in holders:
        if h in by_name:
            out.add(by_name[h])
        elif re.fullmatch(r"fcn\.[0-9a-fA-F]+", h):
            out.add(int(h[4:], 16))
    return sorted(out)


def callers(binary, addr):
    run = _run(binary, f"axt {_hex(addr)};aflj")
    if not _ok(run):
        _cost([run])
        return None, 1
    # axt text comes first, then the aflj array on its own line.
    text = run["stdout"]
    cut = text.find("\n[")
    rows = _parse_aflj(text[cut:]) if cut >= 0 else None
    sites, holders, note = _axt(text[:cut] if cut >= 0 else text)
    _cost([run], note=note)
    if rows is None:
        return None, 1
    return [hex(a) for a in _holders_to_entries(holders, rows)], 1


IZ_ROW = re.compile(r"^\s*\d+\s+0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+)\s+\d+\s+\d+\s+\S+\s+\S+\s(.*)$")


def find_by_string(binary, text):
    run1 = _run(binary, "iz")
    if not _ok(run1):
        _cost([run1])
        return None, 1
    addrs = [int(m.group(1), 16) for m in map(IZ_ROW.match, run1["stdout"].splitlines())
             if m and text in m.group(2)]
    if not addrs:
        _cost([run1], note="string not in r2s's iz listing (ASCII data-section strings only)")
        return None, 1
    script = ";".join(f"axt {a:#x}" for a in addrs[:64]) + ";aflj"
    run2 = _run(binary, script)
    _cost([run1, run2], string_addresses=[hex(a) for a in addrs])
    if not _ok(run2):
        return None, 2
    out = run2["stdout"]
    cut = out.rfind("\n[")
    rows = _parse_aflj(out[cut:]) if cut >= 0 else None
    _, holders, _ = _axt(out[:cut] if cut >= 0 else out)
    if rows is None:
        return None, 2
    return [hex(a) for a in _holders_to_entries(holders, rows)], 2


def find_by_address(binary, addr):
    _listing.pop(binary, None)
    rows, run = _rows(binary)
    _cost([run])
    target = _int(addr)
    best = None
    for r in rows or []:
        if r["addr"] <= target and (best is None or r["addr"] > best["addr"]):
            best = r
    if best is None or target >= best["addr"] + max(best.get("size") or 0, 1):
        return None, 1
    return (hex(best["addr"]), best["name"]), 1

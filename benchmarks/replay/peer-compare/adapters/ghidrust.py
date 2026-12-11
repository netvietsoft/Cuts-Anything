"""Peer adapter for Ghidrust (https://github.com/oofz/Ghidrust), CLI `ghidrust`.

Interface: see README.md in this directory. Python 3 standard library only.
Every ghidrust process runs inside the offline bubblewrap sandbox below: no
network, read-only /usr, the corpus read-only at /corpus, the peer's bin/
read-only at /tool, and only <peer>/out writable (mounted at /out).

What Ghidrust offers (commit d2c42b6, version 0.1.2, tool_surface 8), as read
from its source and checked on the corpus:
  * whole-binary analysis: `project create/import/analyze` (all 24 analyzers)
    persists results/<id>/analysis.bin (bincode) and, when that is under
    8 MiB, analysis.json with the function list. `project import` copies the
    binary into the project; `disk` leaves that copy out
    (`disk_including_imported_copy` keeps it). list_functions reads
    analysis.json; when only analysis.bin exists it falls back to a
    stateless `analyze --analyzers "Function Start Search" --json`.
  * decompile one function: `decompile <path> --addr HEX --count N --json`.
    `--count` caps decoded instructions (default 64); the adapter passes
    DECOMPILE_COUNT so the whole function is decoded. decompile reloads the
    binary from its path and never reads a project's persisted analysis, so
    warm_read is the same stateless decompile (warm_cache_used False).
    The lift (x86-64 only) reports bounds_suspect and lift_ratio, which the
    adapter passes through.
  * find by address: `function-at <path> --addr HEX --json`.
  * xrefs: `xrefs <path> --to HEX --json`. CLI rows carry from_entry = null
    (xrefs runs no function discovery), so callers and find_by_string add one
    `function-at` process per distinct site; calls_needed counts them.
  * string references: `xrefs <path> --string TEXT --json`.
  * no name search: `analyze --analyzers "Function Start Search" --json` and a
    client-side filter. Functions are named FUN_/SYNTH_<addr>; ELF symbols
    and PE exports are not used as function names, so most names miss.
    (`analyze <path>` without --analyzers fails on DLLs whose entry is the
    image base, e.g. ntdll: "decode: no instructions at 0x180000000".)
  * MCP: `ghidrust mcp` is stdio JSON-RPC and stateless (every tool call takes
    a path and reloads the binary), so it does the same work per call as the
    CLI; the adapter uses the CLI.
  * Architectures: lift/decompile is x86-64 only. AArch64 ELF decodes as
    arm64 but lifts nothing (lift_ratio 0, `/* unimplemented */` lines).
    The Mach-O loader handles only thin 64-bit images and its arm64 code is
    decoded as x86-64, so Mach-O arm64 text is wrong-ISA output; first_answer
    flags it with isa_mismatch True.
  * Memory: `project analyze` / `analyze` on macho-arm64-gofmt reached 35 GiB
    RSS and was killed by the host OOM killer. Every process therefore runs
    under `prlimit --as` (GHIDRUST_MEM_LIMIT_BYTES, default 16 GiB); with the
    cap that file fails with "memory allocation of 10737418240 bytes failed".

Corpus status (2026-11-20, CPU 11, one analyse run each; CPU seconds):
  pe-x64-notepad.exe   supported  636 functions,  0.18 s
  pe-x64-ntdll.dll     supported  8263 functions, 6.3 s
  pe-x64-shell32.dll   supported  40691 functions, 101 s
  elf-x64-tar          supported  717 functions,  0.17 s (prologue scan, ELF
                       symbols unused; 110 of Borer's 606 entries match)
  elf-x64-python3.12   supported  7054 functions, 17 s
  elf-a64-gofmt        partial    20 functions, decompile lifts 0 %
  macho-arm64-BootabilityBrain  partial  69 functions, x86-64 decode of arm64
  macho-arm64-gofmt    failed     analysis runs out of memory (see above)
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

NAME = "ghidrust"
VERSION = "d2c42b62ff56323c607346bc076e404b07ff9949"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
P = PEER_ROOT / "ghidrust"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
DECOMPILE_COUNT = int(os.environ.get("GHIDRUST_DECOMPILE_COUNT", "100000"))
GNU_TIME = "/usr/bin/time"
# Address-space cap per process (bytes); 0 disables it. A run that hits it fails
# with an allocation error and is reported as failed with that error.
MEM_LIMIT_BYTES = int(os.environ.get("GHIDRUST_MEM_LIMIT_BYTES", str(16 << 30)))
AARCH64 = {"elf-a64-gofmt", "macho-arm64-BootabilityBrain", "macho-arm64-gofmt"}

_last_cost = None


def _bwrap_argv():
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(P / "bin"), "/tool",
        "--bind", str(P / "out"), "/out",
        "--ro-bind", str(CORPUS), "/corpus",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/out/home",
        "--setenv", "LC_ALL", "C",
        "--chdir", "/out",
    ]


def run(args, *, timeout=None):
    """One ghidrust process in the offline sandbox, pinned to CPU, timed by GNU time.
    Returns wall/cpu/rss (the tool's own, via /usr/bin/time) and its output."""
    (P / "out" / "home").mkdir(parents=True, exist_ok=True)
    tdir = P / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tf = tempfile.mkstemp(prefix="t-", dir=str(tdir))
    os.close(fd)
    # GNU time runs inside the sandbox, directly around the tool: from outside
    # bwrap --unshare-all it would only see bwrap's own rusage (README warning).
    # prlimit caps the address space: unbounded, `project analyze` on
    # macho-arm64-gofmt grew to 35 GiB RSS and was killed by the host OOM killer.
    limit = ["/usr/bin/prlimit", f"--as={MEM_LIMIT_BYTES}", "--"] if MEM_LIMIT_BYTES else []
    argv = ["taskset", "-c", str(CPU), *_bwrap_argv(),
            GNU_TIME, "-f", "%e %U %S %M", "-o", f"/out/time/{Path(tf).name}",
            *limit, "/tool/ghidrust", *args]
    start = time.perf_counter()
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        rc, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        rc, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall_outer = time.perf_counter() - start
    rec = {"argv": list(args), "exit_code": rc, "timed_out": timed_out,
           "wall": wall_outer, "cpu": None, "rss": None}
    try:
        lines = [l for l in Path(tf).read_text().splitlines() if l.strip()]
        if lines:
            parts = lines[-1].split()
            if len(parts) == 4:
                rec["wall"] = float(parts[0])
                rec["cpu"] = float(parts[1]) + float(parts[2])
                rec["rss"] = int(parts[3])
    except (OSError, ValueError):
        pass
    finally:
        os.unlink(tf)
    rec["stdout"] = out.decode("utf-8", "replace")
    rec["stderr"] = err.decode("utf-8", "replace")
    rec["ok"] = rc == 0 and not timed_out
    return rec


def _json(rec):
    if not rec["ok"]:
        return None
    try:
        return json.loads(rec["stdout"])
    except ValueError:
        return None


def _median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _corpus(binary):
    return f"/corpus/{binary}"


def _addr(value):
    return int(value, 16) if isinstance(value, str) else int(value)


def _hex(value):
    return hex(_addr(value))


def _cost(recs):
    return {
        "wall": sum(r["wall"] or 0 for r in recs),
        "cpu": sum(r["cpu"] or 0 for r in recs),
        "rss": max((r["rss"] or 0 for r in recs), default=0),
        "processes": len(recs),
        "ok": all(r["ok"] for r in recs),
    }


def last_cost():
    return _last_cost


def _tree_bytes(path):
    total = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def _err(rec):
    if rec.get("timed_out"):
        return f"timed out after {TIMEOUT:.0f} s (CALL_TIMEOUT_S): {' '.join(rec['argv'][:2])}"
    if rec.get("exit_code") in (137, -9):
        return "killed by SIGKILL (host OOM killer when it happened during development)"
    text = (rec.get("stderr") or rec.get("stdout") or "")[-400:]
    return text or f"exit code {rec.get('exit_code')} with no output"


# ---------------------------------------------------------------- analysis

def _project_dir(binary):
    return P / "out" / "proj" / binary


def _analyse_once(binary):
    host_dir = _project_dir(binary)
    shutil.rmtree(host_dir, ignore_errors=True)
    host_dir.parent.mkdir(parents=True, exist_ok=True)
    sandbox_dir = f"/out/proj/{binary}"
    recs = [run(["project", "create", sandbox_dir, "--json"])]
    if recs[-1]["ok"]:
        recs.append(run(["project", "import", sandbox_dir, _corpus(binary), "--json"]))
    file_id = None
    imported = _json(recs[-1]) if len(recs) == 2 else None
    if isinstance(imported, dict):
        file_id = imported.get("id")
    if recs[-1]["ok"] and file_id:
        recs.append(run(["project", "analyze", sandbox_dir, "--file", file_id]))
    return recs, file_id


def _analysis_summary(binary, file_id):
    """Function records of the persisted analysis (analysis.json when the tool
    wrote it, the summary JSON otherwise)."""
    res = _project_dir(binary) / "results" / file_id
    full = res / "analysis.json"
    if full.is_file():
        try:
            data = json.loads(full.read_text())
            funcs = (data.get("analysis") or {}).get("functions")
            if isinstance(funcs, list):
                return funcs, "analysis.json"
        except ValueError:
            pass
    return None, None


def analyse(binary):
    runs = []
    file_id = None
    for _ in range(REPEAT):
        recs, file_id = _analyse_once(binary)
        runs.append(recs)
    last = runs[-1]
    ok = all(r["ok"] for r in last) and len(last) == 3
    costs = [_cost(r) for r in runs if all(x["ok"] for x in r) and len(r) == 3]
    result = {
        "status": "complete" if ok else "failed",
        "wall": _median([c["wall"] for c in costs]),
        "cpu": _median([c["cpu"] for c in costs]),
        "rss": _median([c["rss"] for c in costs]),
        "analyze_step": {
            "wall": _median([r[2]["wall"] for r in runs if len(r) == 3 and r[2]["ok"]]),
            "cpu": _median([r[2]["cpu"] for r in runs if len(r) == 3 and r[2]["ok"]]),
            "rss": _median([r[2]["rss"] for r in runs if len(r) == 3 and r[2]["ok"]]),
        },
        "repeats": REPEAT,
        "ok_repeats": len(costs),
        "runs": [_cost(r) for r in runs],
        "route": "project create + project import + project analyze (all analyzers)",
        "functions": None,
        "disk": None,
    }
    if not ok:
        result["error"] = _err(last[-1])
        return result
    stdout = last[2]["stdout"]
    # "analyzed <name> — N functions, M listing lines"
    for token in stdout.split("—")[1:2]:
        try:
            result["functions"] = int(token.strip().split()[0])
        except (ValueError, IndexError):
            pass
    host_dir = _project_dir(binary)
    total = _tree_bytes(host_dir)
    binary_copy = 0
    for path in (host_dir / "imports").glob("*"):
        if path.is_file() and path.name.endswith(binary):
            binary_copy += path.stat().st_size
    result["disk"] = total - binary_copy
    result["disk_including_imported_copy"] = total
    result["file_id"] = file_id
    return result


def _arch(binary):
    """Machine of a corpus file from its header (read by the adapter, not the tool)."""
    with open(CORPUS / binary, "rb") as f:
        head = f.read(4096)
    if head[:4] == bytes.fromhex("7f454c46"):
        return {62: "x86-64", 183: "aarch64"}.get(int.from_bytes(head[18:20], "little"), "other")
    if head[:4] == bytes.fromhex("cffaedfe"):
        return {0x01000007: "x86-64", 0x0100000C: "aarch64"}.get(
            int.from_bytes(head[4:8], "little"), "other")
    if head[:2] == b"MZ":
        pe = int.from_bytes(head[0x3C:0x40], "little")
        return {0x8664: "x86-64", 0xAA64: "aarch64"}.get(
            int.from_bytes(head[pe + 4:pe + 6], "little"), "other")
    return "other"


def supports(binary):
    """`load` must parse the file; x86-64 PE/ELF is the only fully supported
    pair. AArch64 ELF is partial (decoded, not lifted); Mach-O arm64 is
    partial and its decompile output is wrong-ISA."""
    rec = run(["load", _corpus(binary), "--json"])
    data = _json(rec)
    if not rec["ok"] or not isinstance(data, dict):
        return {"status": "unsupported" if rec["exit_code"] not in (None, 0) else "failed",
                "detail": _err(rec).strip()}
    fmt = data.get("format") or ""
    arch = _arch(binary)
    detail = f"format={fmt} arch={arch} entry={data.get('entry')}"
    if arch == "x86-64" and not fmt.startswith("Mach-O"):
        return {"status": "supported", "detail": detail}
    if fmt.startswith("Mach-O") and arch != "x86-64":
        return {"status": "partial",
                "detail": detail + "; loader is x86-64 only, arm64 code is decoded as x86-64"}
    return {"status": "partial", "detail": detail + "; decode only, no lift/decompile"}


def _ensure_analysis(binary):
    proj = _project_dir(binary)
    for meta in proj.glob("results/*/analysis.bin"):
        return meta.parent.name
    recs, file_id = _analyse_once(binary)
    return file_id if all(r["ok"] for r in recs) else None


def list_functions(binary):
    file_id = _ensure_analysis(binary)
    if not file_id:
        return []
    funcs, _src = _analysis_summary(binary, file_id)
    if funcs is None:
        data = _json(_function_search(binary))
        funcs = list(_iter_functions(data)) if isinstance(data, dict) else []
    out = {}
    for f in funcs:
        entry = f.get("entry")
        if entry is None:
            continue
        out[int(entry)] = f.get("name") or ""
    return [(hex(a), n) for a, n in sorted(out.items())]


# --------------------------------------------------------------- decompile

def _decompile_rec(binary, addr):
    return run(["decompile", _corpus(binary), "--addr", _hex(addr),
                "--count", str(DECOMPILE_COUNT), "--json"])


def _decompile_text(rec):
    data = _json(rec)
    if not isinstance(data, dict):
        return None
    dec = data.get("decompile") or {}
    return dec.get("pseudo_c")


def decompile(binary, addr):
    global _last_cost
    rec = _decompile_rec(binary, addr)
    _last_cost = _cost([rec])
    return _decompile_text(rec)


def _timed_text(binary, addr):
    recs = [_decompile_rec(binary, addr) for _ in range(REPEAT)]
    good = [r for r in recs if r["ok"]]
    text = _decompile_text(good[-1]) if good else None
    out = {
        "wall": _median([r["wall"] for r in good]),
        "cpu": _median([r["cpu"] for r in good]),
        "rss": _median([r["rss"] for r in good]),
        "text": text,
        "processes": 1,
        "repeats": REPEAT,
        "ok_repeats": len(good),
    }
    if not good:
        out["error"] = _err(recs[-1])
        return out
    meta = _json(good[-1]) or {}
    resolve = meta.get("resolve") or {}
    out["resolve_status"] = resolve.get("resolve_status")
    out["resolved_entry"] = resolve.get("resolved_entry")
    out["bounds_suspect"] = meta.get("bounds_suspect")
    out["lift_ratio"] = (meta.get("stage1") or {}).get("lift_ratio")
    out["isa_mismatch"] = binary.startswith("macho-") and _arch(binary) != "x86-64"
    if text is None or not text.strip():
        out["error"] = "no pseudo_c in output"
    return out


def first_answer(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "decompile <path> --addr (stateless, one process)"
    return out


def warm_read(binary, addr):
    out = _timed_text(binary, addr)
    out["route"] = "decompile <path> --addr (no persisted cache is read by decompile)"
    out["warm_cache_used"] = False
    return out


# ------------------------------------------------------------- agent tasks

def _task(recs, answer):
    global _last_cost
    _last_cost = _cost(recs)
    return answer, len(recs)


def _function_search(binary):
    return run(["analyze", _corpus(binary), "--analyzers", "Function Start Search", "--json"])


def find_by_name(binary, name):
    """No name lookup command: one stateless Function Start Search
    (`analyze --analyzers ... --json`) and a client-side filter of the names."""
    rec = _function_search(binary)
    data = _json(rec)
    if not isinstance(data, dict):
        return _task([rec], None)
    hits = set()
    for f in _iter_functions(data):
        fname = f.get("name") or ""
        if fname == name or fname.split("@")[0] == name:
            hits.add(int(f["entry"]))
    return _task([rec], [hex(a) for a in sorted(hits)] or None)


def _iter_functions(data):
    """Yields the function records (entry/end/name) of an `analyze --json` bundle."""
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if isinstance(cur.get("entry"), int) and "end" in cur and "name" in cur:
                yield cur
                continue
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def _attribute(binary, sites):
    """Containing function of each site via `function-at` (one process per
    distinct site): CLI xref rows leave from_entry empty because `xrefs` does
    not run function discovery."""
    recs, entries = [], set()
    for site in sorted(set(sites)):
        rec = run(["function-at", _corpus(binary), "--addr", hex(site), "--json"])
        recs.append(rec)
        data = _json(rec)
        if isinstance(data, dict) and data.get("entry"):
            entries.add(_addr(data["entry"]))
    return entries, recs


def find_by_string(binary, text):
    """`xrefs --string` then `function-at` per referencing site. Rows whose
    preview marks a reference into the middle of the string (`" +0x..`) are
    dropped: they point at other data that happens to sit inside the string."""
    rec = run(["xrefs", _corpus(binary), "--string", text, "--json"])
    data = _json(rec)
    if not isinstance(data, list):
        return _task([rec], None)
    sites = [_addr(r["from"]) for r in data
             if not re.search(r'" \+0x[0-9a-f]+$', str(r.get("preview", "")))]
    known = {_addr(r["from_entry"]) for r in data if r.get("from_entry")}
    entries, recs = _attribute(binary, sites) if not known else (known, [])
    return _task([rec, *recs], [hex(a) for a in sorted(entries)] or None)


def find_by_address(binary, addr):
    rec = run(["function-at", _corpus(binary), "--addr", _hex(addr), "--json"])
    data = _json(rec)
    if not isinstance(data, dict) or not data.get("entry"):
        return _task([rec], None)
    return _task([rec], {"entry": _hex(data["entry"]), "name": data.get("name")})


def xrefs_to(binary, addr):
    rec = run(["xrefs", _corpus(binary), "--to", _hex(addr), "--json"])
    data = _json(rec)
    if not isinstance(data, list):
        return _task([rec], None)
    return _task([rec], sorted({_hex(r["from"]) for r in data}, key=_addr) or None)


def callers(binary, addr):
    """`xrefs --to` (call rows) then `function-at` per call site."""
    rec = run(["xrefs", _corpus(binary), "--to", _hex(addr), "--json"])
    data = _json(rec)
    if not isinstance(data, list):
        return _task([rec], None)
    sites = [_addr(r["from"]) for r in data if str(r.get("kind", "")).lower() == "call"]
    entries, recs = _attribute(binary, sites)
    return _task([rec, *recs], [hex(a) for a in sorted(entries)] or None)

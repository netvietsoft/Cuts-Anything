"""rust-disasm (`rdisasm`) adapter (https://github.com/malganis13/rust-disasm,
commit 0546607e0169741a6ba166a4e2e2060b19f6eb97, workspace version 2.0.0).

Interface: see README.md in this directory. The file is named rust-disasm.py,
so load it by path (importlib.util.spec_from_file_location).

Built from source with `cargo build --release --offline --locked -p rdisasm`
inside the offline sandbox (the CLI only; the GUI crate is not built). The
committed dist/ prebuilt binaries are never used.

What the tool is, as far as the adapter is concerned:
- Headless CLI only. No MCP server, no persistence and no cache: every
  `rdisasm` process loads the file and reruns the whole analysis
  (Analysis::run: discovery, CFGs, xrefs, strings) before it answers. So
  `disk` is 0, `warm_read` is the same cold process (`persisted: False`) and
  every agent task costs one whole-binary analysis.
- x86 / x86-64 only (iced-x86). ARM64 ELF and Mach-O load, but the analysis
  is "loader-only": zero functions, so `supports` reports them `unsupported`
  and decompile answers nothing.
- Decompiler output is real C-like pseudocode (SSA IR, structuring), so
  `approximate` is False.

Commands used (all through the offline bwrap sandbox, corpus read-only at
/corpus, the built binary read-only at /tool, only the peer's out/ writable):
  info <f>                 whole-binary analysis + counts
  functions <f> [-f s]     function list (address, size, insns, blocks, cc, name)
  decompile <f> <addr>     one function (the function containing addr)
  disasm <f> <addr>        first line names the function containing addr
  xrefs <f> <addr|name>    refs to addr: from, kind, owner function name
  strings <f>              string addresses (no xrefs attached)
  export <f> -f json       functions with calls and callers, symbols, strings

Timing: see run(). cpu/rss/wall come from a GNU time inside the sandbox,
because the outer GNU time around bwrap only sees bwrap (~0 s, ~2 MiB).

Known answer limits (tool behaviour, not adapter bugs): function_containing
matches instruction start addresses only, so find_by_address on an address
inside an instruction answers nothing; PE functions without a symbol are all
sub_<addr>, so names such as __chkstk are not found.

Python 3 standard library only. Run inside WSL/Linux as root.
"""
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NAME = "rust-disasm"
VERSION = "0546607e0169741a6ba166a4e2e2060b19f6eb97"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))

TOOL = "/tool/rdisasm"

_last_cost = {}


def bwrap_argv(argv):
    """The offline sandbox: no network, read-only system, corpus and tool."""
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
        "--unsetenv", "RUST_LOG",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--chdir", "/out",
        *argv,
    ]


def run(argv, timeout=None):
    """One sandboxed process, `/usr/bin/time ... taskset -c CPU bwrap ...`.
    Returns wall/cpu (user+sys) seconds, rss KiB, exit code, stdout, stderr.

    The outer GNU time sees only bwrap: with --unshare-pid, bwrap's outer
    process learns the child's exit status without wait4()ing it, so the
    outer rusage reads ~0 s CPU and bwrap's own ~2 MiB RSS. A second GNU time
    therefore runs inside the sandbox around the tool itself (writing to
    /out/.time/) and supplies `cpu`, `rss` and `wall` (the tool's own).
    `wall_wrapper` is the outer wall including sandbox setup."""
    tdir = PEER / "out" / ".time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, outer = tempfile.mkstemp(prefix="outer-", dir=tdir)
    os.close(fd)
    fd, inner = tempfile.mkstemp(prefix="inner-", dir=tdir)
    os.close(fd)
    inner_in_box = "/out/.time/" + os.path.basename(inner)
    full = ["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", outer,
            "taskset", "-c", CPU,
            *bwrap_argv(["/usr/bin/time", "-q", "-f", "%e %U %S %M", "-o", inner_in_box,
                         *argv])]
    start = time.perf_counter()
    try:
        proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as e:
        code, out, err, timed_out = None, e.stdout or b"", e.stderr or b"", True
    wall = time.perf_counter() - start
    rec = {"wall": wall, "wall_wrapper": wall, "cpu": None, "rss": None, "exit": code,
           "timed_out": timed_out}
    try:
        fields = Path(outer).read_text().strip().splitlines()[-1].split()
        rec["wall_wrapper"] = float(fields[0])
        rec["wall"] = rec["wall_wrapper"]
    except (IndexError, ValueError, OSError):
        pass
    try:
        fields = Path(inner).read_text().strip().splitlines()[-1].split()
        rec.update(wall=float(fields[0]), cpu=float(fields[1]) + float(fields[2]),
                   rss=int(fields[3]))
    except (IndexError, ValueError, OSError):
        pass
    finally:
        for f in (outer, inner):
            try:
                os.unlink(f)
            except OSError:
                pass
    rec["stdout"] = out.decode("utf-8", "replace")
    rec["stderr"] = err.decode("utf-8", "replace")
    return rec


def cli(binary, command, *rest, timeout=None):
    """`rdisasm <command> /corpus/<binary> rest...`."""
    return run([TOOL, command, f"/corpus/{binary}", *rest], timeout=timeout)


def _ok(rec):
    return rec["exit"] == 0 and not rec["timed_out"]


def _err(rec):
    if rec["timed_out"]:
        return "timeout"
    return (rec["stderr"] or rec["stdout"]).strip()[:300] or f"exit {rec['exit']}"


def _median(recs, key):
    vals = [r[key] for r in recs if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def _summary(recs):
    return {"wall": _median(recs, "wall"), "cpu": _median(recs, "cpu"),
            "rss": _median(recs, "rss"), "wall_wrapper": _median(recs, "wall_wrapper"),
            "runs": len(recs),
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
    return hex(int(addr, 16)) if isinstance(addr, str) else hex(addr)


def _sorted(addrs):
    return sorted(set(addrs), key=lambda a: int(a, 16))


# ------------------------------------------------------------ parsing

_INFO_KEYS = ("symbols", "functions", "instructions", "xrefs", "strings")


def _parse_info(text):
    info = {}
    for line in text.splitlines():
        m = re.match(r"(format|arch|image base)\s*:\s*(\S+)", line)
        if m:
            info[m.group(1).replace(" ", "_")] = m.group(2)
        m = re.match(r"\s+(symbols|functions|instructions|xrefs|strings)\s+(\d+)", line)
        if m:
            info[m.group(1)] = int(m.group(2))
        m = re.match(r"\s+data-in-code\s+(\d+)", line)
        if m:
            info["data_in_code_regions"] = int(m.group(1))
        m = re.match(r"analysis \((.*)\):", line)
        if m:
            info["internal_elapsed"] = m.group(1)
    return info


_FUNC_ROW = re.compile(r"^(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s\s(.*)$")


def _parse_functions(text):
    rows = []
    for line in text.splitlines():
        m = _FUNC_ROW.match(line)
        if m:
            rows.append((_norm(m.group(1)), m.group(6)))
    return rows


_XREF_ROW = re.compile(r"^(0x[0-9a-fA-F]+)\s+(\w+)\s+(.*)$")


def _parse_xrefs(text):
    rows = []
    for line in text.splitlines():
        m = _XREF_ROW.match(line.strip())
        if m:
            rows.append((_norm(m.group(1)), m.group(2), m.group(3).strip()))
    return rows


def _decomp_text(rec):
    """Pseudocode, or None when the tool printed only an error comment."""
    if not _ok(rec):
        return None
    text = rec["stdout"].rstrip("\n")
    body = [l for l in text.splitlines() if l.strip()]
    if not body or (len(body) == 1 and body[0].startswith("//")):
        return None
    return text


# ------------------------------------------------------------ whole binary

def supports(binary):
    rec = cli(binary, "info")
    if not _ok(rec):
        return {"status": "failed" if rec["timed_out"] else "unsupported", "detail": _err(rec)}
    info = _parse_info(rec["stdout"])
    detail = json.dumps(info)
    if info.get("arch") not in ("X86", "X86_64"):
        return {"status": "unsupported",
                "detail": f"loads, but the x86-only engine runs loader-only analysis: {detail}"}
    if not info.get("functions"):
        return {"status": "partial", "detail": detail}
    return {"status": "supported", "detail": detail}


def analyse(binary):
    """`info` (load + full analysis + counts) REPEAT times. Nothing is
    persisted, so disk is 0 and later calls re-analyse."""
    recs = []
    for _ in range(REPEAT):
        rec = cli(binary, "info")
        recs.append(rec)
        if not _ok(rec):
            break
    res = _summary(recs)
    res["disk"] = 0
    res["persisted"] = False
    last = recs[-1]
    if not _ok(last):
        res.update(status="failed", error=_err(last), functions=None)
        return res
    info = _parse_info(last["stdout"])
    res["info"] = info
    res["functions"] = info.get("functions")
    if info.get("arch") not in ("X86", "X86_64"):
        res["status"] = "partial"
        res["note"] = "no decoder for this architecture: loader-only analysis"
    else:
        res["status"] = "complete"
    return res


def analyse_decompile_all(binary):
    """Optional extra: `decompile --all` (analysis + C for every function)
    once, output to stdout (counted, not kept)."""
    rec = cli(binary, "decompile", "--all")
    res = _summary([rec])
    res["status"] = "complete" if _ok(rec) else "failed"
    if _ok(rec):
        out = rec["stdout"]
        res["bytes"] = len(out)
        res["functions_emitted"] = len(re.findall(r"^// address: 0x", out, re.M))
    else:
        res["error"] = _err(rec)
    return res


def list_functions(binary):
    rec = cli(binary, "functions")
    _cost([rec])
    if not _ok(rec):
        raise RuntimeError(_err(rec))
    return _parse_functions(rec["stdout"])


# ------------------------------------------------------------ one function

def _decompile_runs(binary, addr, n):
    recs = [cli(binary, "decompile", addr) for _ in range(n)]
    res = _summary(recs)
    res["text"] = _decomp_text(recs[-1])
    res["approximate"] = False
    res["persisted"] = False
    if res["text"] is None:
        res["error"] = _err(recs[-1]) if not _ok(recs[-1]) else recs[-1]["stdout"].strip()[:300]
    return res


def first_answer(binary, addr):
    """One `decompile <addr>` process: rdisasm analyses the whole binary in
    that process, then decompiles the function containing addr."""
    return _decompile_runs(binary, addr, REPEAT)


def warm_read(binary, addr):
    """rdisasm persists nothing, so a warm read is the same fresh process as
    the first answer (only the page cache is warm)."""
    res = _decompile_runs(binary, addr, REPEAT)
    res["warm_cache_used"] = False
    return res


def decompile(binary, addr):
    rec = cli(binary, "decompile", addr)
    _cost([rec])
    return _decomp_text(rec)


# ------------------------------------------------------------ agent tasks
# Every call is one fresh process that re-analyses the whole binary.

def find_by_name(binary, name):
    """`functions -f <name>` (substring filter), exact matches first."""
    rec = cli(binary, "functions", "-f", name)
    _cost([rec])
    if not _ok(rec):
        return None, 1
    rows = _parse_functions(rec["stdout"])
    exact = [r for r in rows if r[1] == name]
    return (exact or rows) or None, 1


def find_by_string(binary, text):
    """No single command answers (`strings` and `export` carry no string
    xrefs). So: `strings` for the string addresses, one `xrefs <string addr>`
    per matching string (at most 16; owner names), then `functions` to map
    owner names to entries. calls_needed counts every process."""
    recs = []
    srec = cli(binary, "strings")
    recs.append(srec)
    if not _ok(srec):
        _cost(recs)
        return None, len(recs)
    addrs = []
    for line in srec["stdout"].splitlines():
        m = re.match(r"^(0x[0-9a-fA-F]+)\s+\w+\s+(\".*\")\s*$", line)
        if not m:
            continue
        try:
            value = json.loads(m.group(2))
        except ValueError:
            value = m.group(2)[1:-1]
        if text in value:
            addrs.append(_norm(m.group(1)))
    owners = []
    for a in addrs[:16]:
        x = cli(binary, "xrefs", a)
        recs.append(x)
        if _ok(x):
            owners += [o for _f, _k, o in _parse_xrefs(x["stdout"]) if o != "-"]
    if not owners:
        _cost(recs)
        return ([] if addrs else None), len(recs)
    frec = cli(binary, "functions")
    recs.append(frec)
    _cost(recs)
    by_name = {}
    if _ok(frec):
        for entry, nm in _parse_functions(frec["stdout"]):
            by_name.setdefault(nm, entry)
    funcs = []
    for o in owners:
        item = (by_name.get(o), o)
        if item not in funcs:
            funcs.append(item)
    return funcs, len(recs)


def find_by_address(binary, addr):
    """`disasm <addr>`: its first line is `; function <name> @ <entry>` for
    the function containing addr. One call."""
    rec = cli(binary, "disasm", addr)
    _cost([rec])
    if not _ok(rec):
        return None, 1
    m = re.search(r"^; function (.*) @ (0x[0-9a-fA-F]+)", rec["stdout"], re.M)
    return ((_norm(m.group(2)), m.group(1)) if m else None), 1


def xrefs_to(binary, addr):
    rec = cli(binary, "xrefs", addr)
    _cost([rec])
    if not _ok(rec):
        return None, 1
    return _sorted(f for f, _k, _o in _parse_xrefs(rec["stdout"])), 1


def callers(binary, addr):
    """`export -f json` lists each function with `callers` (call-site
    addresses of xrefs to its entry) and every function's extent, so one call
    gives the calling functions' entries. Only Call-kind refs count, so
    `xrefs` is not used (it mixes jumps and data refs)."""
    rec = cli(binary, "export", "-f", "json")
    _cost([rec])
    if not _ok(rec):
        return None, 1
    try:
        db = json.loads(rec["stdout"])
    except ValueError:
        return None, 1
    target = int(addr, 16)
    # Callers by the call graph: functions whose `calls` contain the target.
    # (`size` is the sum of instruction lengths, not an extent, so call sites
    # are not mapped back to functions by range.)
    out = {hex(f["entry"]) for f in db.get("functions", []) if target in f.get("calls", [])}
    return _sorted(out), 1


if __name__ == "__main__":
    # python3 rust-disasm.py <binary> [addr]: quick manual check.
    b = sys.argv[1]
    print(json.dumps(supports(b)))
    if len(sys.argv) > 2:
        print(decompile(b, sys.argv[2]))

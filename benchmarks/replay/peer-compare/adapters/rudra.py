"""Adapter for Rudra (https://github.com/wirsbf/Rudra), a Rust port of Ghidra 12.0.4's
decompiler core that uses vendored kuna SLEIGH crates.

Interface: see README.md in this directory. Standard library only. Run it inside WSL/Linux
as root, because the peer directories are under /root.

Build (commit 8dc983e, default features): `cargo fetch` runs in the network sandbox. Then,
in the offline sandbox, `cargo build --release --offline` builds `--bin rudra`,
`--example rudra_decompile_func` and `--example gen_decompile`, all with upstream's
release profile (fat LTO, codegen-units 1). The binaries are copied to PEER/bin.

What Rudra offers headlessly (read from src/bin/rudra.rs and examples/):
- `rudra <binary> [max_functions]` is the only [[bin]]. At this commit it never builds an
  Architecture, so every function panics ("FuncProto::effect_iter requires a prototype
  model"): on elf-x64-tar it printed 0 bodies and reported 12 failed. This adapter does not
  use it.
- `examples/gen_decompile.rs` is upstream's whole-binary driver for arbitrary ELF x86-64
  files. Its doc calls it the "bare generalization driver":
    `gen_decompile FILE --list` lists the discovered functions on stderr as
      `[GEN] idx 0xADDR size name`;
    `gen_decompile FILE --one IDX` decompiles one function;
    `gen_decompile FILE [--jobs N]` runs a coordinator that decompiles every function in its
      own `timeout`-wrapped child (RUDRA_GEN_TIMEOUT_SECS, default 60) and prints
      `/* ---- 0xADDR: NAME (SIZE bytes) ---- */` + C for each one, or a
      `... PANICKED/TIMEOUT/FAILED ...` header;
    `RUDRA_GEN_ONLY=<name|0xaddr>` limits that run to one function (one coordinator and one
      child).
  Function discovery uses symbols only: .symtab FUNC, .dynsym FUNC and PLT JUMP_SLOT stubs.
  There is no discovery from code, so a stripped binary keeps only its exports and PLT.
  Addresses are base 0 (the PIE file's own VAs). At startup the coordinator hashes the
  source tree in cwd and compares it with the digest embedded at build time (the
  "stale guard"), so cwd is a read-only bind of the clone at /src. That bind also supplies
  `sleigh_specs/`, which the engine opens by relative path. The hash is part of every
  coordinator process's cost.
- `examples/rudra_decompile_func.rs FILE NAME|ADDR` is a linear-lift single-function entry
  for upstream's alignment gate. It resolves addresses through .symtab only, so the adapter
  does not use it.
- File formats: ELF only. goblin parses PE and Mach-O, but the drivers reject them ("not an
  ELF binary"). Everything is lifted as x86-64 with no machine check, so the adapter
  reports AArch64 ELF as unsupported instead of trusting the garbage output.
- No MCP or other server, no JSON, no xrefs, and no string or name query.
- Persistence: none for the analysis. The only cache is a SLEIGH table snapshot
  (RUDRA_SLEIGH_SNAPSHOT_DIR, default /dev/shm). Cold runs get a fresh empty snapshot dir,
  and warm runs reuse the one that analyse() filled. `disk` is the size of that snapshot.
  The whole-binary C dump the adapter keeps for parsing is reported as `dump_bytes`.

How the functions map:
- analyse: one `gen_decompile FILE --jobs 1` per repeat (one CPU is measured). CPU and RSS
  include the reaped per-function children (GNU time runs inside bwrap around the
  coordinator; RSS is the largest single process). `functions` is the number of bodies
  printed; `discovered` and the panic/timeout/failure counts come from the run itself.
- first_answer: one coordinator run with RUDRA_GEN_ONLY=0xADDR and a cold snapshot.
- warm_read: the same run with the persisted snapshot. Nothing else persists.
- list_functions, find_by_name, find_by_address: one `--list` process each.
  find_by_address uses the listed symbol sizes as extents.
- find_by_string, callers: parsed from one whole-binary dump. That is 1 process, or 0 with
  RUDRA_REUSE_DUMP=1, which parses analyse()'s dump and marks the result `reused_dump`.
  gen_decompile prints string pointers as hex constants, not literals. find_by_string
  therefore matches the addresses of strings it finds by scanning the file's sections
  (`agent_side_scan`), plus any literals. callers matches direct `NAME(` calls. Both are
  `approximate`: flow follows past a symbol's end (tar's 24-byte argp_usage prints
  argp_error's code), so a body can contain its neighbours' references.
- xrefs_to is unsupported: the C has no instruction addresses and there is no xref query.

Every process runs in the offline bubblewrap sandbox below, pinned with taskset, with GNU
time INSIDE bwrap. Outside bwrap the PID namespace hides the tool's rusage (see README.md).
"""
import os
import re
import shutil
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

NAME = "rudra"
VERSION = "8dc983e8b2a96623dcd5dd4701c24b9b05820258"

PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
PEER = PEER_ROOT / NAME
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "0")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))
# Whole-binary budget (the Borer gate's SWEEP_BUDGET_S is 900 s).
ANALYSE_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "900"))
REUSE_DUMP = os.environ.get("RUDRA_REUSE_DUMP") == "1"
# Upstream default per-function child timeout of gen_decompile's coordinator.
FUNC_TIMEOUT = os.environ.get("RUDRA_GEN_TIMEOUT_SECS", "60")
GNU_TIME = "/usr/bin/time"

GEN = "/tool/gen_decompile"

_last_cost = {}


def last_cost():
    return dict(_last_cost)


# ------------------------------------------------------------------ sandbox

def sandbox(argv, snap, env=None):
    """Offline bwrap: no network, read-only /usr, corpus at /corpus, PEER/bin at /tool,
    the clone read-only at /src (cwd: sleigh_specs/ and the stale-guard source tree),
    only PEER/out writable at /out. `snap` is the SLEIGH snapshot dir under /out."""
    extra = []
    for k, v in (env or {}).items():
        extra += ["--setenv", k, v]
    return [
        "bwrap",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(CORPUS), "/corpus",
        "--ro-bind", str(PEER / "bin"), "/tool",
        "--ro-bind", str(PEER / "src"), "/src",
        "--bind", str(PEER / "out"), "/out",
        "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LC_ALL", "C",
        "--setenv", "RUDRA_SLEIGH_SNAPSHOT_DIR", snap,
        "--setenv", "RUDRA_GEN_TIMEOUT_SECS", FUNC_TIMEOUT,
        *extra,
        "--chdir", "/src",
        *argv,
    ]


def corpus_path(binary):
    name = Path(binary).name
    if not (CORPUS / name).is_file():
        raise FileNotFoundError(f"{name} is not in {CORPUS}")
    return "/corpus/" + name


def _tree_bytes(path):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def _warm_snap():
    p = PEER / "out" / "snap" / "warm"
    p.mkdir(parents=True, exist_ok=True)
    return p


def run_measured(argv, *, cold=True, env=None, timeout=None):
    """One sandboxed process tree: `taskset -c CPU bwrap ... /usr/bin/time -o ... argv`.
    Cold runs get a fresh, empty SLEIGH snapshot dir (removed afterwards)."""
    tdir = PEER / "out" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    fd, tf = tempfile.mkstemp(prefix="t-", dir=str(tdir))
    os.close(fd)
    if cold:
        root = PEER / "out" / "snap"
        root.mkdir(parents=True, exist_ok=True)
        snap = Path(tempfile.mkdtemp(prefix="cold-", dir=root))
    else:
        snap = _warm_snap()
    inner_snap = "/out/" + str(snap.relative_to(PEER / "out"))
    cmd = ["taskset", "-c", str(CPU),
           *sandbox([GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/time/{Path(tf).name}",
                     *argv], inner_snap, env)]
    start = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout or TIMEOUT)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code, timed_out = e.stdout or b"", e.stderr or b"", None, True
    wall_outer = time.perf_counter() - start
    res = {"argv": list(argv), "env": dict(env or {}), "wall_outer": wall_outer,
           "exit": code, "timed_out": timed_out,
           "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace"),
           "wall": wall_outer, "cpu": None, "rss": None}
    try:
        lines = [l for l in Path(tf).read_text().splitlines() if l.strip()]
        nums = lines[-1].split() if lines else []
        if len(nums) == 4:
            res["wall"] = float(nums[0])
            res["cpu"] = float(nums[1]) + float(nums[2])
            res["rss"] = int(nums[3])
    except (OSError, ValueError):
        pass
    finally:
        os.unlink(tf)
    res["snapshot_bytes"] = _tree_bytes(snap)
    if cold:
        shutil.rmtree(snap, ignore_errors=True)
    res["ok"] = code == 0 and not timed_out
    return res


def _error(r):
    if r.get("timed_out"):
        return "timeout"
    text = r["stderr"].strip() or r["stdout"].strip()
    m = re.search(r"panicked at [^\n]*\n[^\n]*", text)
    if m:
        return m.group(0)[:300]
    lines = [ln for ln in text.splitlines() if ln.strip()]
    errs = [ln for ln in lines if "FAIL" in ln or "rror" in ln or "not an ELF" in ln
            or "STALE" in ln]
    return ((errs or lines or [f"exit {r['exit']}"])[-1])[:300]


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _samples(runs):
    return [{k: r.get(k) for k in ("wall", "cpu", "rss", "exit", "timed_out")} for r in runs]


def _set_cost(runs, **extra):
    _last_cost.clear()
    _last_cost.update(wall=sum(r["wall"] or 0 for r in runs),
                      cpu=sum(r["cpu"] or 0 for r in runs),
                      rss=max((r["rss"] or 0 for r in runs), default=0),
                      processes=len(runs), **extra)
    bad = [r for r in runs if not r["ok"]]
    if bad:
        _last_cost["error"] = _error(bad[-1])


# ------------------------------------------------------------ format checks

EM_X86_64 = 62


def _elf_info(binary):
    """Observed header bytes: (is_elf, e_machine, has_symtab)."""
    with open(CORPUS / Path(binary).name, "rb") as fh:
        data = fh.read()
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return False, None, False
    e = "<" if data[5] == 1 else ">"
    machine = struct.unpack_from(e + "H", data, 18)[0]
    has_symtab = False
    if data[4] == 2:
        shoff = struct.unpack_from(e + "Q", data, 0x28)[0]
        shentsize, shnum = struct.unpack_from(e + "HH", data, 0x3A)
        for i in range(shnum):
            off = shoff + i * shentsize
            if off + 8 <= len(data) and struct.unpack_from(e + "I", data, off + 4)[0] == 2:
                has_symtab = True
                break
    return True, machine, has_symtab


def _x64_elf(binary):
    is_elf, machine, _ = _elf_info(binary)
    return is_elf and machine == EM_X86_64


# ------------------------------------------------------------ output parsing

_ANY_HDR = re.compile(r"^/\* ---- 0x([0-9a-f]+): (.*) ---- \*/$")
_OK_HDR = re.compile(r"^(.*) \((\d+) bytes\)$")
_LIST = re.compile(r"^\[GEN\]\s+(\d+)\s+0x\s*([0-9a-f]+)\s+(\d+)\s+(.*)$")
_DISC = re.compile(r"\[GEN\] (\d+) functions discovered")
_OKN = re.compile(r"\[GEN\] ok=(\d+)/(\d+) functions")


def parse_dump(text):
    """{entry: {name, size, text}} for the decompiled bodies, plus {entry: header} for
    the failed blocks (PANICKED / TIMEOUT / FAILED / STALL)."""
    funcs, failed = {}, {}
    cur = None
    for line in text.splitlines():
        m = _ANY_HDR.match(line)
        if m:
            entry, rest = int(m.group(1), 16), m.group(2)
            ok = _OK_HDR.match(rest)
            if ok:
                cur = {"name": ok.group(1), "size": int(ok.group(2)), "lines": []}
                funcs[entry] = cur
            else:
                failed[entry] = rest
                cur = None
            continue
        if cur is not None:
            cur["lines"].append(line)
    for f in funcs.values():
        f["text"] = "\n".join(f.pop("lines")).strip("\n") + "\n"
    return funcs, failed


def parse_list(stderr):
    return [{"index": int(m.group(1)), "addr": int(m.group(2), 16),
             "size": int(m.group(3)), "name": m.group(4)}
            for m in map(_LIST.match, stderr.splitlines()) if m]


def _dump_path(binary, tag):
    return PEER / "out" / "dumps" / tag / (Path(binary).name + ".c")


def _gen_all(binary, tag, *, cold=True, only=None, timeout=None):
    env = {"RUDRA_GEN_ONLY": only} if only else None
    rec = run_measured([GEN, corpus_path(binary), "--jobs", "1"], cold=cold, env=env,
                       timeout=timeout)
    text = rec["stdout"] if rec["ok"] else None
    if text is not None and tag:
        host = _dump_path(binary, tag)
        host.parent.mkdir(parents=True, exist_ok=True)
        host.write_text(text)
        rec["dump_bytes"] = host.stat().st_size
    m = _DISC.search(rec["stderr"])
    rec["discovered"] = int(m.group(1)) if m else None
    m = _OKN.search(rec["stderr"])
    rec["ok_count"] = int(m.group(1)) if m else None
    return rec, text


def _dump(binary):
    """(rec or None, funcs or None) for the dump-based tasks."""
    path = _dump_path(binary, "analyse")
    if REUSE_DUMP and path.is_file():
        return None, parse_dump(path.read_text("utf-8", "replace"))[0]
    rec, text = _gen_all(binary, "task")
    return rec, (parse_dump(text)[0] if text is not None else None)


def _list(binary):
    rec = run_measured([GEN, corpus_path(binary), "--list"])
    return rec, (parse_list(rec["stderr"]) if rec["ok"] else None)


# ---------------------------------------------------------------- analysis

def supports(binary):
    is_elf, machine, has_symtab = _elf_info(binary)
    if not is_elf:
        rec = run_measured([GEN, corpus_path(binary), "--list"])
        return {"status": "unsupported", "detail": f"not ELF; rudra says: {_error(rec)}"}
    if machine != EM_X86_64:
        return {"status": "unsupported",
                "detail": f"ELF e_machine {machine}: rudra lifts every file as x86-64 "
                          "(no machine check), so its output for this file is meaningless"}
    rec, funcs = _list(binary)
    if funcs is None:
        return {"status": "failed", "detail": _error(rec)}
    stripped = not has_symtab
    note = ("; stripped (no .symtab): only .dynsym exports and PLT stubs are seen"
            if stripped else "")
    return {"status": "partial" if stripped or not funcs else "supported",
            "detail": f"{len(funcs)} functions listed (symbols + PLT only, no code "
                      f"discovery){note}"}


def analyse(binary):
    if not _x64_elf(binary):
        return {"status": "failed", "unsupported": True, "error": supports(binary)["detail"],
                "wall": None, "cpu": None, "rss": None, "functions": None, "disk": None,
                "runs": []}
    runs, text = [], None
    for _ in range(REPEAT):
        rec, t = _gen_all(binary, "analyse", timeout=ANALYSE_BUDGET)
        runs.append(rec)
        if t is not None:
            text = t
        elif not rec["ok"]:
            break
    good = [r for r in runs if r["ok"]]
    out = {"wall": _med(r["wall"] for r in good), "cpu": _med(r["cpu"] for r in good),
           "rss": _med(r["rss"] for r in good), "runs": _samples(runs),
           "route": "gen_decompile FILE --jobs 1 (child process per function, cold "
                    "SLEIGH snapshot)",
           "functions": None, "disk": None, "persisted": False}
    if text is None:
        out.update(status="failed", error=_error(runs[-1]))
        if runs[-1].get("timed_out"):
            out["budget_s"] = ANALYSE_BUDGET
        return out
    funcs, failed = parse_dump(text)
    last = good[-1]
    kinds = {}
    for h in failed.values():
        k = next((w for w in ("PANICKED", "TIMEOUT", "STALL", "FAILED") if w in h), "OTHER")
        kinds[k] = kinds.get(k, 0) + 1
    out.update(functions=len(funcs), discovered=last.get("discovered"),
               failed_functions=len(failed), failure_kinds=kinds,
               dump_bytes=last.get("dump_bytes"), per_function_timeout_s=int(FUNC_TIMEOUT))
    # Fill the persistent SLEIGH snapshot once (untimed) for warm_read.
    first = next(iter(sorted(funcs)), None)
    if first is not None:
        run_measured([GEN, corpus_path(binary), "--jobs", "1"], cold=False,
                     env={"RUDRA_GEN_ONLY": hex(first)})
    out["disk"] = _tree_bytes(_warm_snap())
    out["persisted"] = "SLEIGH table snapshot only (no analysis state)"
    disc = out["discovered"] or 0
    out["status"] = "complete" if disc and len(funcs) == disc else "partial"
    return out


def list_functions(binary):
    if not _x64_elf(binary):
        _set_cost([], unsupported=True)
        return []
    rec, funcs = _list(binary)
    _set_cost([rec], route="gen_decompile FILE --list")
    return [(hex(f["addr"]), f["name"]) for f in sorted(funcs or [], key=lambda f: f["addr"])]


# --------------------------------------------------------------- decompile

def _timed(binary, addr, cold):
    if not _x64_elf(binary):
        return {"wall": None, "cpu": None, "rss": None, "text": None, "unsupported": True,
                "error": supports(binary)["detail"]}
    target = hex(int(addr, 16))
    runs, text = [], None
    for _ in range(REPEAT):
        rec, out = _gen_all(binary, None, cold=cold, only=target)
        runs.append(rec)
        if out is not None and text is None:
            text = parse_dump(out)[0].get(int(addr, 16), {}).get("text")
            if text is None:
                hdr = parse_dump(out)[1].get(int(addr, 16))
                rec["block_error"] = hdr or "no block for this address (not a listed entry)"
        if not rec["ok"]:
            break
    good = [r for r in runs if r["ok"]]
    res = {"wall": _med(r["wall"] for r in good), "cpu": _med(r["cpu"] for r in good),
           "rss": _med(r["rss"] for r in good), "text": text, "processes": 1,
           "route": f"RUDRA_GEN_ONLY={target} gen_decompile FILE --jobs 1 "
                    "(coordinator + one child)",
           "samples": _samples(runs)}
    if text is None:
        res["error"] = runs[-1].get("block_error") or _error(runs[-1])
    return res


def first_answer(binary, addr):
    out = _timed(binary, addr, cold=True)
    out["cache"] = "empty SLEIGH snapshot dir"
    return out


def warm_read(binary, addr):
    out = _timed(binary, addr, cold=False)
    out["persisted"] = "SLEIGH table snapshot only; the function is decompiled again"
    out["warm_cache_used"] = True
    return out


def decompile(binary, addr):
    """Body from analyse()'s dump when it exists, else one RUDRA_GEN_ONLY run."""
    path = _dump_path(binary, "analyse")
    if path.is_file():
        f = parse_dump(path.read_text("utf-8", "replace"))[0].get(int(addr, 16))
        _set_cost([], reused_dump=True)
        return f["text"] if f else None
    if not _x64_elf(binary):
        _set_cost([], unsupported=True)
        return None
    rec, out = _gen_all(binary, None, only=hex(int(addr, 16)))
    _set_cost([rec])
    if out is None:
        return None
    f = parse_dump(out)[0].get(int(addr, 16))
    return f["text"] if f else None


# ------------------------------------------------------------- agent tasks

def _unsupported_task(binary):
    if not _x64_elf(binary):
        _set_cost([], unsupported=supports(binary)["detail"])
        return True
    return False


def _task(rec, answer, **extra):
    _set_cost([rec] if rec else [], reused_dump=rec is None, **extra)
    return answer, 1


def find_by_name(binary, name):
    """One `--list` process; exact name match."""
    if _unsupported_task(binary):
        return None, None
    rec, funcs = _list(binary)
    if funcs is None:
        return _task(rec, None)
    hits = sorted({f["addr"] for f in funcs if f["name"] == name})
    return _task(rec, [hex(a) for a in hits] or None, route="gen_decompile FILE --list")


def find_by_address(binary, addr):
    """One `--list` process; the listed function whose [addr, addr+size) contains it."""
    if _unsupported_task(binary):
        return None, None
    rec, funcs = _list(binary)
    if funcs is None:
        return _task(rec, None)
    t = int(addr, 16)
    hit = [f for f in funcs if f["addr"] <= t < f["addr"] + max(f["size"], 1)]
    if not hit:
        return _task(rec, None, route="gen_decompile FILE --list")
    f = max(hit, key=lambda f: f["addr"])
    return _task(rec, {"address": hex(f["addr"]), "name": f["name"]},
                 route="gen_decompile FILE --list (symbol sizes as extents)")


_STR_LIT = re.compile(r'"([^"\n]*)"')


def _string_addrs(binary, text):
    """Start VAs of the NUL-terminated strings containing `text` in the ELF's allocated,
    non-executable sections. This scans observed bytes on the adapter side, because rudra
    has no string query."""
    data = (CORPUS / Path(binary).name).read_bytes()
    e = "<" if data[5] == 1 else ">"
    shoff = struct.unpack_from(e + "Q", data, 0x28)[0]
    shentsize, shnum = struct.unpack_from(e + "HH", data, 0x3A)
    needle = text.encode()
    found = set()
    for i in range(shnum):
        o = shoff + i * shentsize
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            e + "IQQQQ", data, o + 4)
        if sh_type != 1 or not (sh_flags & 0x2) or (sh_flags & 0x4):  # PROGBITS, ALLOC, !EXEC
            continue
        sec = data[sh_offset:sh_offset + sh_size]
        pos = sec.find(needle)
        while pos >= 0:
            start = sec.rfind(b"\0", 0, pos) + 1
            found.add(sh_addr + start)
            pos = sec.find(needle, pos + 1)
    return found


def find_by_string(binary, text):
    """Functions whose printed C contains `text` in a string literal, or that use the
    address of a matching string as a constant. gen_decompile registers no string table,
    so it prints string pointers as hex constants. The string addresses come from an
    adapter-side scan of the file (`agent_side_scan`)."""
    if _unsupported_task(binary):
        return None, None
    rec, funcs = _dump(binary)
    if funcs is None:
        return _task(rec, None)
    addrs = _string_addrs(binary, text)
    pats = [re.compile(r"\b0x0*%x\b" % a) for a in sorted(addrs)]
    hits = [e for e, f in funcs.items()
            if any(text in s for s in _STR_LIT.findall(f["text"]))
            or any(p.search(f["text"]) for p in pats)]
    return _task(rec, [hex(e) for e in sorted(hits)] or None, approximate=True,
                 agent_side_scan=True, matching_strings=len(addrs),
                 source="string literals or matching string addresses in printed C "
                        "(bodies can run past the symbol's end)")


def xrefs_to(binary, addr):
    """Unsupported: Rudra exposes no xrefs and prints no instruction addresses."""
    _set_cost([], unsupported="no xref surface; pseudocode has no source addresses")
    return None, None


def callers(binary, addr):
    """Functions whose printed body calls the target by name (direct calls only)."""
    if _unsupported_task(binary):
        return None, None
    rec, funcs = _dump(binary)
    if funcs is None:
        return _task(rec, None)
    target = funcs.get(int(addr, 16))
    if target is None:
        return _task(rec, None, error="target is not a decompiled function entry")
    pat = re.compile(r"(?<![\w$.])" + re.escape(target["name"]) + r"\s*\(")
    hits = []
    for e, f in funcs.items():
        if e == int(addr, 16):
            body = f["text"].split("{", 1)[1] if "{" in f["text"] else ""
        else:
            body = f["text"]
        if pat.search(body):
            hits.append(e)
    return _task(rec, [hex(e) for e in sorted(hits)] or None, approximate=True,
                 source="direct calls by name in printed pseudocode; flow follows past "
                        "the symbol's end, so a body can include a neighbour's calls")

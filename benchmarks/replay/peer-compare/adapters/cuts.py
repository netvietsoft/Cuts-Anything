"""Adapter for cuts (the build under test), run through the same offline bubblewrap
wrapper as every peer (../sandbox.py): build directory read-only at /tool, corpus
read-only at /corpus, its work directory writable at /out, no network, taskset to
PEER_CPU, GNU time inside the sandbox.

- analyse: `import` + `sweep-prepare` + `sweep-run --all --workers 1` + `prepare --wait`
  (function, reference and string indexes) from an empty store, REPEAT times; the last
  store is kept at /out/store/<binary>. Wall, CPU and RSS cover all four processes and
  `disk` is measured after the index build (the fairness review of peer-compare-1 found
  the index build outside the figures and the disk size taken before it). `decompiled`
  counts complete + partial sweep entries only.
- first_answer: one `cuts decompile <path> <addr> --budget-ms 600000` process on a new
  empty store (the one-call route, metric 2 `cuts_cli_onecall` with the m6 budget).
- warm_read: one `cuts decompile <binary-id> <addr>` process on the persisted store;
  `live` is the median of 5 repeat `decompile` calls on one cuts-mcp stdio server.
- tasks: the one-call commands (`find-function`, `find-string`, `function-at`,
  `decompile`, `xrefs`, `callers`). The recorded figure is a fresh process on the
  persisted store (`warm`); `last_cost()['cold']` is the same command on a new empty
  store with `--budget-ms 600000` (import and index preparation inside the one call).
"""
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sandbox as sb  # noqa: E402

NAME = "cuts"
# The build under test must be named explicitly: an old default once measured a stale
# build without anyone noticing. Without CUTS_SRC or CUTS_BIN_DIR every unit fails
# with that reason instead of running.
_SRC_ENV = os.environ.get("CUTS_SRC")
_BIN_ENV = os.environ.get("CUTS_BIN_DIR")
SRC = Path(_SRC_ENV) if _SRC_ENV else None
BIN = Path(_BIN_ENV) if _BIN_ENV else (SRC / "target/release" if SRC else Path("/nonexistent/cuts-build"))


def _reported_version():
    try:
        import subprocess
        out = subprocess.run([str(BIN / "cuts"), "--version"], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


VERSION = os.environ.get("CUTS_VERSION") or (f"{_reported_version()} ({BIN})" if (_SRC_ENV or _BIN_ENV) else "not set")

def _build_info():
    """build-info.json of an install by scripts/pgo-build.sh (profile, PGO, features), if any."""
    path = BIN / "build-info.json"
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {"profile": "not recorded", "pgo": None, "note": "no build-info.json beside the binary: "
                "not installed by scripts/pgo-build.sh (a plain cargo build has none)"}


BUILD = _build_info() if (_SRC_ENV or _BIN_ENV) else None
OUT = Path(os.environ.get("PEERS_WORK", "/root/cuts-bench/work/peers-1")) / "cuts"
Z = "/tool/cuts"
BUDGET = ["--budget-ms", "600000"]
SWEEP_BUDGET = int(float(os.environ.get("SWEEP_BUDGET_S", "1700")))

box = sb.Box(BIN, OUT)
_last = {}


def last_cost():
    return dict(_last)


def mcp_argv(binary=None):
    return ["taskset", "-c", sb.CPU, *box.argv(["/tool/cuts-mcp", "--store", "/out/store/" + (binary or "x"),
                                                 "--import-root", "/corpus", "--jobs", "1", "--sweep-jobs", "1"])]


def supports(binary):
    if not (_SRC_ENV or _BIN_ENV):
        raise RuntimeError("cuts build not named: set CUTS_SRC (source tree with target/release) or CUTS_BIN_DIR")
    if not (BIN / "cuts").exists():
        raise RuntimeError(f"no cuts executable at {BIN / 'cuts'}")
    return {"status": "supported", "detail": "ELF/PE/Mach-O x86-64 and AArch64"}


def _json(res):
    try:
        return json.loads(res["stdout"])
    except ValueError:
        return {}


def _state(binary):
    p = OUT / "state" / (binary + ".json")
    return json.loads(p.read_text()) if p.exists() else {}


def _sweep_once(binary, store):
    runs = []
    imp = box.run([Z, "import", "/corpus/" + binary, "--store", store])
    runs.append(imp)
    bid = _json(imp).get("binary_id")
    if not bid:
        return runs, None, None, {"error": "import failed: " + imp["stderr"][:300]}
    prep = box.run([Z, "sweep-prepare", bid, "--store", store])
    runs.append(prep)
    sid = _json(prep).get("sweep_id")
    if not sid:
        return runs, bid, None, {"error": "sweep-prepare failed: " + prep["stderr"][:300]}
    run = box.run([Z, "sweep-run", bid, sid, "--store", store, "--all", "--workers", "1",
                   "--time-budget", str(SWEEP_BUDGET)], timeout=SWEEP_BUDGET + 300)
    runs.append(run)
    prog = box.run([Z, "sweep-progress", bid, sid, "--store", store])
    # The indexes the warm reads and the agent tasks use (functions, references,
    # strings) belong to the analysis: every peer's whole-binary figure includes its
    # own index build, so cuts's does too.
    prep = box.run([Z, "prepare", bid, "--store", store, "--wait"])
    runs.append(prep)
    return runs, bid, sid, _json(prog)


def analyse(binary):
    samples, progress, bid, sid = [], {}, None, None
    for k in range(sb.REPEAT):
        store = OUT / "store" / (binary + ".a")
        sb.fresh(store)
        runs, bid, sid, progress = _sweep_once(binary, "/out/store/" + binary + ".a")
        samples.append(sb.combine(runs))
    keep = OUT / "store" / binary
    import shutil
    shutil.rmtree(keep, ignore_errors=True)
    os.replace(OUT / "store" / (binary + ".a"), keep)
    disk = sb.tree_bytes(keep)  # after the index build, i.e. everything the store keeps
    (OUT / "state").mkdir(parents=True, exist_ok=True)
    (OUT / "state" / (binary + ".json")).write_text(json.dumps({"binary_id": bid, "sweep_id": sid}))
    out = sb.median_of(samples)
    # Only functions that got pseudocode count as decompiled; failed and unsupported
    # sweep entries are reported but not counted.
    done = sum(progress.get(k) or 0 for k in ("complete", "partial"))
    out.update(functions=progress.get("candidate_count"), disk=disk,
               status="complete" if progress.get("pending") == 0 else ("failed" if not progress else "partial"),
               decompiled=done, complete=progress.get("complete"), partial=progress.get("partial"),
               failed=progress.get("failed"), unsupported=progress.get("unsupported"),
               processes=4, route="import + sweep-prepare + sweep-run --all --workers 1 + prepare --wait",
               samples=samples, error=progress.get("error"))
    return out


def _decompile_text(res):
    reply = _json(res)
    if reply.get("complete_text") and reply.get("pseudocode"):
        return reply["pseudocode"], reply
    return None, reply


def first_answer(binary, addr):
    samples, text, err = [], None, None
    for _ in range(sb.REPEAT):
        sb.fresh(OUT / "cold")
        res = box.run([Z, "decompile", "/corpus/" + binary, addr, "--store", "/out/cold", *BUDGET])
        t, reply = _decompile_text(res)
        s = sb.combine([res])
        s["ok"] = s["ok"] and t is not None
        samples.append(s)
        text = text or t
        if t is None:
            err = (reply.get("message") or reply.get("status") or res["stderr"])[:300]
    out = sb.median_of(samples)
    out.update(text=text, processes=1, route="cuts decompile <path> <addr> --budget-ms 600000 (empty store)",
               samples=samples)
    if text is None:
        out["error"] = err
    return out


def _live(binary, addr):
    st = _state(binary)
    try:
        m = sb.StdioMcp(box, ["/tool/cuts-mcp", "--store", "/out/store/" + binary, "--import-root", "/corpus",
                              "--jobs", "1", "--sweep-jobs", "1"])
    except Exception as error:  # noqa: BLE001
        return {"error": str(error)[:300]}
    import time
    walls, cpus = [], []
    try:
        # The timed reads run back to back with nothing between them (angr's client has
        # nothing between its requests either): the first read warms, five are timed. The
        # /proc CPU scan used to run between every two reads; it now brackets a second
        # batch of five, so it is outside every timed window and between none of them.
        m.call("decompile", binary_id=st.get("binary_id"), address=addr)
        for _ in range(5):
            m.call("decompile", binary_id=st.get("binary_id"), address=addr)
            walls.append(m.last_round_trip)  # request written -> matching reply read
        c0 = m.cpu()
        for _ in range(5):
            m.call("decompile", binary_id=st.get("binary_id"), address=addr)
        cpus = [(m.cpu() - c0) / 5]
        hwm = m.hwm()
    except Exception as error:  # noqa: BLE001
        m.kill()
        return {"error": str(error)[:300]}
    m.close()
    import statistics
    return {"wall": statistics.median(walls), "cpu": statistics.median(cpus), "rss": hwm, "repeats": len(walls)}


def warm_read(binary, addr):
    st = _state(binary)
    target = st.get("binary_id") or "/corpus/" + binary
    samples, text = [], None
    for _ in range(sb.REPEAT):
        res = box.run([Z, "decompile", target, addr, "--store", "/out/store/" + binary])
        t, _reply = _decompile_text(res)
        s = sb.combine([res])
        s["ok"] = s["ok"] and t is not None
        samples.append(s)
        text = text or t
    out = sb.median_of(samples)
    out.update(text=text, persisted=True, processes=1, samples=samples, live=_live(binary, addr),
               route="cuts decompile <binary-id> <addr> on the persisted sweep store")
    return out


def list_functions(binary):
    st = _state(binary)
    rows, offset = [], 0
    while offset is not None:
        res = box.run([Z, "sweep-page", st["binary_id"], st["sweep_id"], "--store", "/out/store/" + binary,
                       "--offset", str(offset), "--limit", "128"])
        page = _json(res)
        if not page:
            break
        for e in page.get("entries", []):
            a = (e.get("candidate") or {}).get("address")
            if a is not None:
                rows.append((hex(a), None))
        offset = page.get("next_offset")
    return rows


def decompile(binary, addr):
    st = _state(binary)
    res = box.run([Z, "decompile", st.get("binary_id") or "/corpus/" + binary, addr,
                   "--store", "/out/store/" + binary])
    _last.clear()
    _last.update({k: res.get(k) for k in ("wall", "cpu", "rss")}, processes=1)
    return _decompile_text(res)[0]


def _task(binary, command, args, parse):
    st = _state(binary)
    warm = box.run([Z, command, st.get("binary_id") or "/corpus/" + binary, *args, "--store", "/out/store/" + binary])
    sb.fresh(OUT / "cold")
    cold = box.run([Z, command, "/corpus/" + binary, *args, "--store", "/out/cold", *BUDGET])
    _last.clear()
    _last.update({k: warm.get(k) for k in ("wall", "cpu", "rss")}, processes=1, mode="warm",
                 cold={k: cold.get(k) for k in ("wall", "cpu", "rss")})
    reply = _json(warm)
    if reply.get("status") not in ("complete", "partial"):
        _last["status"] = reply.get("status")
        return None, 1
    return parse(reply), 1


def _entries(functions):
    out = set()
    for f in functions:
        for each in (f, f.get("fragment_of") or {}):
            if each.get("address"):
                out.add(each["address"])
    return sorted(out, key=lambda a: int(a, 16))


def find_by_name(binary, name):
    return _task(binary, "find-function", [name],
                 # "functions": replies recorded before find-function renamed its rows to "matches".
                 lambda r: [f.get("address") for f in (r.get("matches") or r.get("functions") or [])
                            if f.get("address")] or None)


def find_by_string(binary, text):
    def parse(r):
        out = set()
        for s in r.get("strings", []):
            out.update(_entries(s.get("functions", [])))
        return sorted(out, key=lambda a: int(a, 16))
    return _task(binary, "find-string", [text, "--max-references", "128", "--limit", "32"], parse)


def find_by_address(binary, addr):
    return _task(binary, "function-at", [addr], lambda r: (r.get("function") or {}).get("address"))


def xrefs_to(binary, addr):
    def parse(r):
        _last["truncated"] = r.get("next_offset") is not None
        return sorted({x["source"] for x in r.get("references", []) if x.get("source")}, key=lambda a: int(a, 16))
    return _task(binary, "xrefs", [addr, "--limit", "256"], parse)


def callers(binary, addr):
    def parse(r):
        _last["truncated"] = r.get("next_offset") is not None
        return _entries(r.get("callers", []))
    return _task(binary, "callers", [addr, "--limit", "256"], parse)

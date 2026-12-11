"""Adapter for Borer v0.3.0, run through the same offline bubblewrap wrapper as every
peer (../sandbox.py). Borer's state (index cache, config, data) is confined to
/out/state/<binary> through XDG_*_HOME and HOME, and its update check is off.

- analyse: `borer index <path>` from an empty state (borer-compare metric 1), REPEAT
  times; the last state is kept. `functions` is the indexed count.
- first_answer: `borer decompile <path> <addr> full 0 1000000` on an empty state.
- warm_read: the same command on the indexed state; `live` is the median of 5 repeat
  `decompile` calls on one Borer stdio MCP server after `load_binary`.
- tasks (one CLI process each, the borer-compare m6 commands): `functions <path> NAME`,
  `findstr`, `addr`, `decompile`, `xrefs`, `callgraph ... callers`. The recorded figure
  uses the indexed state (`warm`); `last_cost()['cold']` uses a new empty state.
"""
import os
import re
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "borer-compare"))
import sandbox as sb  # noqa: E402
from onecall_tools import (borer_direct_callers, borer_same_code_labels, borer_string_functions,  # noqa: E402
                           borer_xref_sites, resolve_label_list)

NAME = "borer"
VERSION = "0.3.0 (sha256 7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a)"
BIN = Path(os.environ.get("BORER_DIR", "/root/cuts-bench/peers/borer-v0.3.0"))
OUT = Path(os.environ.get("PEERS_WORK", "/root/cuts-bench/work/peers-1")) / "borer"
B = "/tool/borer"
ALL = "1000000"
ROW = re.compile(r"^(0x[0-9a-f]+) (\d+) (\d+) (\d+) (\d+) (\d+) (\S+) (.*)$")
_last = {}
_names = {}


def last_cost():
    return dict(_last)


def _box(state):
    s = "/out/state/" + state
    for sub in ("cache", "config", "data", "home"):
        (OUT / "state" / state / sub).mkdir(parents=True, exist_ok=True)
    return sb.Box(BIN, OUT, env={"BORER_NO_UPDATE_CHECK": "1", "XDG_CACHE_HOME": s + "/cache",
                                 "XDG_CONFIG_HOME": s + "/config", "XDG_DATA_HOME": s + "/data"})


def _run(state, args, home=True, **kw):
    return _box(state).run([B, *args], home="/out/state/%s/home" % state, **kw)


def mcp_argv(binary=None):
    return ["taskset", "-c", sb.CPU, *_box(binary or "x").argv([B])]


def supports(binary):
    return {"status": "supported", "detail": "PE/ELF/Mach-O x86-64 and AArch64"}


def _cold():
    sb.fresh(OUT / "state" / "cold")
    return "cold"


def analyse(binary):
    samples, res = [], None
    for _ in range(sb.REPEAT):
        sb.fresh(OUT / "state" / (binary + ".a"))
        res = _run(binary + ".a", ["index", "/corpus/" + binary], timeout=float(os.environ.get("SWEEP_BUDGET_S", "1700")))
        samples.append(sb.combine([res]))
    keep = OUT / "state" / binary
    import shutil
    shutil.rmtree(keep, ignore_errors=True)
    os.replace(OUT / "state" / (binary + ".a"), keep)
    m = re.search(r"indexed (\d+) functions, (\d+) bytes of pseudo-C", res["stdout"])
    out = sb.median_of(samples)
    out.update(functions=int(m.group(1)) if m else None, disk=sb.tree_bytes(keep),
               status="timeout" if res["timed_out"] else ("complete" if res["exit"] == 0 and m else "failed"),
               decompiled=int(m.group(1)) if m else None,
               decompile_panics=len(re.findall(r"panicked at", res["stderr"])),
               processes=1, route="borer index <path>", samples=samples)
    if out["status"] != "complete":
        out["error"] = (res["stderr"] or res["stdout"])[-300:]
    return out


def _clean(text):
    """The CLI numbers every line (`   12  code`) under a `// showing` header; the
    text itself (as the MCP decompile tool returns it) is what follows the number."""
    out = []
    for line in text.splitlines():
        if line.startswith("// showing "):
            continue
        m = re.match(r"^\s*\d+  (.*)$", line)
        out.append(m.group(1) if m else line)
    return "\n".join(out) + "\n"


def _body(text):
    return any(l.strip() and not l.startswith(("//", "#")) for l in text.splitlines())


def first_answer(binary, addr):
    samples, text = [], None
    for _ in range(sb.REPEAT):
        res = _run(_cold(), ["decompile", "/corpus/" + binary, addr, "full", "0", ALL])
        s = sb.combine([res])
        s["ok"] = s["ok"] and _body(res["stdout"])
        samples.append(s)
        if s["ok"]:
            text = text or _clean(res["stdout"])
    out = sb.median_of(samples)
    out.update(text=text, processes=1, samples=samples, route="borer decompile <path> <addr> full (empty state)")
    return out


def _live(binary, addr):
    try:
        m = sb.StdioMcp(_box(binary), [B], home="/out/state/%s/home" % binary)
        m.call("load_binary", path="/corpus/" + binary)
    except Exception as error:  # noqa: BLE001
        return {"error": str(error)[:300]}
    walls, cpus = [], []
    try:
        # The timed reads run back to back with nothing between them (angr's client has
        # nothing between its requests either): the first read warms, five are timed. The
        # /proc CPU scan used to run between every two reads; it now brackets a second
        # batch of five, so it is outside every timed window and between none of them.
        m.call("decompile", address=addr, limit=int(ALL))
        for _ in range(5):
            m.call("decompile", address=addr, limit=int(ALL))
            walls.append(m.last_round_trip)  # request written -> matching reply read
        c0 = m.cpu()
        for _ in range(5):
            m.call("decompile", address=addr, limit=int(ALL))
        cpus = [(m.cpu() - c0) / 5]
        hwm = m.hwm()
    except Exception as error:  # noqa: BLE001
        m.kill()
        return {"error": str(error)[:300]}
    m.close()
    return {"wall": statistics.median(walls), "cpu": statistics.median(cpus), "rss": hwm, "repeats": len(walls)}


def warm_read(binary, addr):
    samples, text = [], None
    for _ in range(sb.REPEAT):
        res = _run(binary, ["decompile", "/corpus/" + binary, addr, "full", "0", ALL])
        s = sb.combine([res])
        s["ok"] = s["ok"] and _body(res["stdout"])
        samples.append(s)
        if s["ok"]:
            text = text or _clean(res["stdout"])
    out = sb.median_of(samples)
    out.update(text=text, persisted=True, processes=1, samples=samples, live=_live(binary, addr),
               route="borer decompile on the indexed state")
    return out


def list_functions(binary):
    rows, offset = [], 0
    while True:
        res = _run(binary, ["functions", "/corpus/" + binary, "", str(offset), "300"])
        got = 0
        for line in res["stdout"].splitlines():
            m = ROW.match(line)
            if m:
                got += 1
                rows.append((m.group(1), m.group(8)))
        if got < 300:
            break
        offset += got
    _names[binary] = {}
    for a, n in rows:
        _names[binary].setdefault(n, set()).add(a)
    return rows


def decompile(binary, addr):
    res = _run(binary, ["decompile", "/corpus/" + binary, addr, "full", "0", ALL])
    _last.clear()
    _last.update({k: res.get(k) for k in ("wall", "cpu", "rss")}, processes=1)
    return _clean(res["stdout"]) if res["exit"] == 0 and _body(res["stdout"]) else None


def _task(binary, args, parse):
    warm = _run(binary, [args[0], "/corpus/" + binary, *args[1:]])
    cold = _run(_cold(), [args[0], "/corpus/" + binary, *args[1:]])
    _last.clear()
    _last.update({k: warm.get(k) for k in ("wall", "cpu", "rss")}, processes=1, mode="warm",
                 cold={k: cold.get(k) for k in ("wall", "cpu", "rss")})
    if warm["exit"] != 0:
        return None, 1
    return parse(warm["stdout"]), 1


def _truncated(text):
    shown = re.search(r"showing (\d+) of (\d+)", text)
    hidden = re.search(r"(\d+) (?:callers|callees) not shown", text)
    return bool(shown and int(shown.group(1)) < int(shown.group(2))) or bool(hidden and int(hidden.group(1)) > 0)


def find_by_name(binary, name):
    def parse(text):
        got = [m.group(1) for m in map(ROW.match, text.splitlines()) if m and m.group(8) == name]
        return got or None
    return _task(binary, ["functions", name], parse)


def find_by_string(binary, text):
    if binary not in _names:
        list_functions(binary)

    def parse(out):
        entries = set(borer_string_functions(out))
        for listed in borer_same_code_labels(out):
            entries.update(resolve_label_list(listed, _names[binary])[0])
        _last["truncated"] = _truncated(out)
        return sorted(entries, key=lambda a: int(a, 16))
    return _task(binary, ["findstr", text], parse)


def find_by_address(binary, addr):
    def parse(out):
        m = re.search(r"^function:.*\(entry (0x[0-9a-f]+)\)", out, re.M)
        return m.group(1) if m else None
    return _task(binary, ["addr", addr], parse)


def xrefs_to(binary, addr):
    def parse(out):
        _last["truncated"] = _truncated(out)
        return sorted(borer_xref_sites(out)[0], key=lambda a: int(a, 16))
    return _task(binary, ["xrefs", addr], parse)


def callers(binary, addr):
    if binary not in _names:
        list_functions(binary)

    def parse(out):
        _last["truncated"] = _truncated(out)
        entries = set()
        for label in borer_direct_callers(out):
            entries.update(_names[binary].get(label, ()))
            u = re.fullmatch(r"sub_([0-9a-f]+)", label)
            if u:
                entries.add("0x" + u.group(1))
        return sorted(entries, key=lambda a: int(a, 16))
    return _task(binary, ["callgraph", addr, "callers"], parse)

"""The tools of the mainstream comparison and how the runner drives each adapter.

Every tool is driven through its adapter (benchmarks/replay/peer-compare/adapters/README.md
interface): cuts and Borer through the peer-compare adapters, the mainstream tools through
./adapters. This module adds only what the runner needs on top of the interface, the same
way for every tool:

- `discovery(binary)`: one from-empty whole-binary analysis (the runner repeats it).
- `sweep(binary)`: one whole-binary decompile-all within SWEEP_BUDGET_S, returning the
  per-function texts it produced, so the quality and replay samples use the texts the
  sweep printed. cuts (`sweep-run --all`), Borer (`index`) and RetDec (the default
  whole-program pipeline) decompile everything in their analysis already, so for them the
  analysis is the sweep.
- `batch_texts(binary, addrs, deadline)`: the sample functions the sweep did not reach,
  decompiled the cheapest documented way the tool offers (one process or session for the
  whole batch where it has one), until the deadline; the rest are `not_reached`.
- `set_repeat(n)`: the adapters loop REPEAT times internally; the runner sets 1 and
  repeats calls itself, so a run longer than LONG_RUN_S is not repeated (same rule for
  every tool).

A text is kept for a sampled entry only when the tool's answer is for that entry. Tools
that answer an address inside a function with the containing function (Ghidra through
GhidraMCP, RetDec's `// Address range` blocks) are checked against the entry they report.
"""
import gzip
import importlib.util
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import agentcost

HERE = Path(__file__).resolve().parent
PEER = HERE.parent / "peer-compare"
SWEEP_BUDGET = float(os.environ.get("SWEEP_BUDGET_S", "1200"))
FUNC_TIMEOUT = float(os.environ.get("FUNC_TIMEOUT_S", "60"))

REGISTRY = {
    "cuts": {"path": PEER / "adapters" / "cuts.py", "sweep": "analysis"},
    "borer": {"path": PEER / "adapters" / "borer.py", "sweep": "analysis"},
    "radare2": {"path": HERE / "adapters" / "radare2.py", "sweep": "own"},
    "rizin": {"path": HERE / "adapters" / "rizin.py", "sweep": "own"},
    "ghidra-mcp": {"path": HERE / "adapters" / "ghidra-mcp.py", "sweep": "own", "supports_after": True},
    "angr": {"path": HERE / "adapters" / "angr.py", "sweep": "own"},
    "retdec": {"path": HERE / "adapters" / "retdec.py", "sweep": "analysis", "supports_after": True},
}
# Variants share the base tool's install and state; they add rows, never replace them.
VARIANTS = {
    "radare2-mcp": {"base": "radare2", "env": {"R2_TASK_MODE": "mcp"}, "phases": ["ask"],
                    "note": "radare2's tasks through r2mcp 1.9.0 (stdio MCP), open_file + analyze level 2 as setup"},
    "rizin-mcp": {"base": "rizin", "env": {"RIZIN_TASK_MODE": "mcp"}, "phases": ["ask"],
                  "note": "rizin's tasks through rizin-mcp 4ee627c (stdio MCP), open_file analysis=full as setup"},
    "radare2-pdd": {"base": "radare2", "env": {}, "phases": ["texts"], "decompiler": "pdd",
                    "note": "radare2 with r2dec 6.2.0 (`pdd`) instead of r2ghidra for the quality and replay texts"},
}
MAIN_TOOLS = list(REGISTRY)
ALL_TOOLS = MAIN_TOOLS + list(VARIANTS)


def base_of(tool):
    return VARIANTS[tool]["base"] if tool in VARIANTS else tool


def phases_of(tool):
    return VARIANTS[tool]["phases"] if tool in VARIANTS else ["analyse", "ask", "texts"]


def load(tool):
    """Load the adapter module for a tool (variant env applied before import)."""
    for k, v in VARIANTS.get(tool, {}).get("env", {}).items():
        os.environ[k] = v
    base = base_of(tool)
    path = REGISTRY[base]["path"]
    spec = importlib.util.spec_from_file_location("adapter_" + re.sub(r"\W", "_", base), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return Tool(tool, mod)


class Tool:
    def __init__(self, name, mod):
        self.name = name
        self.base = base_of(name)
        self.mod = mod
        self.decompiler = VARIANTS.get(name, {}).get("decompiler")
        if self.base in ("cuts", "borer"):
            _exclude_cold_copies(self.base, mod)

    # -------------------------------------------------------------- repeats
    def set_repeat(self, n):
        for attr in ("REPEAT", "ANALYSE_REPEAT"):
            if hasattr(self.mod, attr):
                setattr(self.mod, attr, n)
        sb = getattr(self.mod, "sb", None)
        if sb is not None:
            sb.REPEAT = n

    def supports_after(self):
        return REGISTRY[self.base].get("supports_after", False)

    # -------------------------------------------------------------- analysis
    def discovery(self, binary):
        m = self.mod
        if self.base in ("radare2", "rizin"):
            return m.analyse(binary, repeat=1, decompile_all=False)
        if self.base in ("angr", "ghidra-mcp"):
            return m.analyse(binary, repeat=1)
        return m.analyse(binary)

    def sweep(self, binary):
        """(result dict, {entry int: text or None}, {entry int: status})."""
        m = self.mod
        if REGISTRY[self.base]["sweep"] == "analysis":
            return {"status": "same_as_analyse",
                    "note": "this tool's analysis decompiles every function; see analyse"}, {}, {}
        if self.base in ("radare2", "rizin"):
            captured = {}
            real = m._sweep

            def spy(*a, **kw):
                records, runs, restarts, timeouts = real(*a, **kw)
                captured.update(records)
                return records, runs, restarts, timeouts
            m._sweep = spy
            m.SWEEP_BUDGET = SWEEP_BUDGET
            try:
                res = m.analyse(binary, repeat=1, decompile_all=True)
            finally:
                m._sweep = real
            texts = {a: (t if _pseudo(t) else None) for a, t in captured.items()}
            status = {a: ("text" if texts[a] else "failed") for a in texts}
            for a in (res.get("timeouts") or res.get("fn_timeout_addrs") or []):
                status[int(a, 16)] = "timeout"
            return res, texts, status
        if self.base == "angr":
            res = m.decompile_sweep(binary, budget=SWEEP_BUDGET, func_timeout=FUNC_TIMEOUT)
            texts, status = {}, {}
            for r in m.sweep_records(binary):
                a = int(r["addr"], 16)
                texts[a] = r.get("text") if r.get("status") == "complete" else None
                status[a] = "text" if texts[a] else (r.get("status") or "failed")
            return res, texts, status
        if self.base == "ghidra-mcp":
            texts, status = {}, {}
            real = m.Session.tool

            def spy(s, name, args, count=True, timeout=m.TIMEOUT):
                try:
                    res = real(s, name, args, count=count, timeout=timeout)
                except m.McpError:
                    if name == "decompile_function_by_address":
                        a = int(m._from_tool(s.binary, args["address"]), 16)
                        texts[a], status[a] = None, "failed"
                    raise
                if name == "decompile_function_by_address":
                    a = int(m._from_tool(s.binary, args["address"]), 16)
                    texts[a] = res.get("code") or None
                    status[a] = "text" if texts[a] else "failed"
                return res
            m.Session.tool = spy
            try:
                res = m.decompile_sweep(binary, budget=SWEEP_BUDGET)
            finally:
                m.Session.tool = real
            return res, texts, status
        raise NotImplementedError(self.base)

    # -------------------------------------------------------------- texts
    def batch_texts(self, binary, addrs, deadline):
        """{entry int: (text or None, status)} for addrs, cheapest documented batch route."""
        if not addrs:
            return {}
        b = self.base
        if b == "radare2":
            return _r2_batch(self.mod, binary, addrs, deadline, self.decompiler or "pdg")
        if b == "rizin":
            return _rizin_batch(self.mod, binary, addrs, deadline)
        if b == "angr":
            return _angr_batch(self.mod, binary, addrs, deadline)
        if b == "ghidra-mcp":
            return _ghidra_batch(self.mod, binary, addrs, deadline)
        out = {}
        for a in addrs:
            if time.time() > deadline:
                out[a] = (None, "not_reached")
                continue
            try:
                if b == "cuts":
                    t = _cuts_text(self.mod, binary, a)
                elif b == "retdec":
                    t = _retdec_text(self.mod, binary, a)
                    if t is None and not self.mod._have(self.mod._state_dir(binary), binary, "c"):
                        t = self.mod.decompile(binary, hex(a))
                        t = t if t and _retdec_starts_at(t, a) else None
                else:
                    t = self.mod.decompile(binary, hex(a))
                out[a] = (t if isinstance(t, str) and t.strip() else None, "text" if t else "no_text")
            except NotImplementedError:
                out[a] = (None, "unsupported")
            except Exception as e:  # noqa: BLE001
                out[a] = (None, "failed: " + repr(e)[:160])
        return out


def _pseudo(text):
    return isinstance(text, str) and "{" in text and not text.lstrip().lower().startswith(("ghidra decompiler error", "error"))


# ------------------------------------------------------------------ cuts / Borer
def _exclude_cold_copies(base, mod):
    """The cuts and Borer adapters run every task command twice: on the persisted state
    (the recorded figure) and on a new empty state (`cost.cold`). The second copy is an
    extra measurement, not part of the agent's answer, so its bytes are excluded."""
    sb = mod.sb
    real_run = sb.Box.run

    def run(self, inner, *a, **kw):
        cold = any(str(x).startswith(("/out/cold", "/out/state/cold")) for x in inner) or \
            "/out/state/cold" in json.dumps(getattr(self, "env", {}))
        if cold:
            with agentcost.excluded():
                return real_run(self, inner, *a, **kw)
        return real_run(self, inner, *a, **kw)
    if not getattr(sb.Box.run, "_ms_wrapped", False):
        run._ms_wrapped = True
        sb.Box.run = run
    if base == "borer":
        real_list = mod.list_functions

        def list_functions(binary):
            with agentcost.excluded():
                return real_list(binary)
        mod.list_functions = list_functions


def _cuts_text(z, binary, a):
    """The whole function's text: `cuts decompile` pages a long function by its byte
    budget (`next_offset`); the pages are joined, at the largest page size it accepts."""
    st = z._state(binary)
    target = st.get("binary_id") or "/corpus/" + binary
    parts, offset = [], 0
    for _ in range(64):
        res = z.box.run([z.Z, "decompile", target, hex(a), "--store", "/out/store/" + binary,
                         "--max-bytes", "1048576", "--offset", str(offset)])
        reply = z._json(res)
        text = reply.get("pseudocode")
        if not isinstance(text, str):
            return None
        parts.append(text if text.endswith("\n") or not text else text + "\n")
        if reply.get("complete_text") or reply.get("next_offset") is None:
            return "".join(parts)
        offset = reply["next_offset"]
    return None


# ------------------------------------------------------------------ radare2
def _r2_batch(r2, binary, addrs, deadline, dec):
    """One project reload per process, `af @ A; <dec> @ A` per function (af defines the
    function when aaa did not; it is a no-op on an existing entry), per-function CPU
    watchdog as in the adapter's sweep, restart after a crash or timeout."""
    out, i = {}, 0
    if not r2.ensure_project(binary):
        return {a: (None, "failed: no project") for a in addrs}
    pd = r2._proj_dir(binary)
    while i < len(addrs):
        left = deadline - time.time()
        if left <= 0:
            break
        lines = [f"Po {r2.PROJECT}"]
        for a in addrs[i:]:
            lines += [f"?e {r2.MARK} {a:#x}", f"af @ {a:#x}", f"{dec} @ {a:#x}"]
        lines.append(f"?e {r2.MARK} END")
        run = r2._run(binary, lines, timeout=left, project_dir=pd, watch=(r2.MARK, FUNC_TIMEOUT))
        secs = r2._sections(run["stdout"])
        last = None
        for k, v in secs.items():
            if k.startswith("0x"):
                out[int(k, 16)] = (v if _pseudo(v) else None, "text" if _pseudo(v) else "failed")
                last = int(k, 16)
        if "END" in secs and run["exit"] == 0:
            break
        if run["timed_out"] or last is None:
            break
        out[last] = (None, "timeout" if run["item_timeout"] else "failed: crash")
        i = addrs.index(last) + 1
    for a in addrs:
        out.setdefault(a, (None, "not_reached"))
    return out


# ------------------------------------------------------------------ rizin
def _rizin_batch(rz, binary, addrs, deadline):
    """The adapter's sweep loop with `af @ A` before `pdg @ A` (see _r2_batch)."""
    out, i = {}, 0
    proj = rz._proj(binary)
    if not proj.exists():
        rz.ensure_project(binary)
    while i < len(addrs) and time.time() < deadline:
        (rz.OUT / "time").mkdir(parents=True, exist_ok=True)
        (rz.OUT / "scripts").mkdir(parents=True, exist_ok=True)
        sfile = rz.OUT / "scripts" / f"{uuid.uuid4().hex}.rz"
        sfile.write_text("".join(f"echo {rz.MARK} {a:#x}\naf @ {a:#x}\npdg @ {a:#x}\n" for a in addrs[i:])
                         + f"echo {rz.MARK} end\n")
        tname = f"{uuid.uuid4().hex}.txt"
        argv, _args = rz._argv(binary, None, rz._inner(sfile), proj, tname)
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        q = queue.Queue()

        def pump(stream=proc.stdout, q=q):
            for raw in stream:
                q.put(raw)
            q.put(None)
        threading.Thread(target=pump, daemon=True).start()
        current, buf, last_mark, killed = None, [], time.monotonic(), None
        mark_cpu = 0.0
        while True:
            try:
                raw = q.get(timeout=1.0)
            except queue.Empty:
                if current not in (None, "end") and (rz._tool_cpu(proc.pid) - mark_cpu > FUNC_TIMEOUT
                                                     or time.monotonic() - last_mark > 4 * FUNC_TIMEOUT):
                    killed = "timeout"
                elif time.time() > deadline:
                    killed = "budget"
                if killed:
                    rz._kill_tool(proc.pid)
                    while q.get() is not None:
                        pass
                    break
                continue
            if raw is None:
                break
            line = rz.ANSI.sub("", raw.decode("utf-8", "replace")).rstrip("\n")
            if line.startswith(rz.MARK):
                if current not in (None, "end"):
                    t = "\n".join(buf)
                    out[current] = (rz._pseudo(t), "text" if rz._pseudo(t) else "failed")
                tok = line.split()[1]
                current = "end" if tok == "end" else int(tok, 16)
                buf, last_mark, mark_cpu = [], time.monotonic(), rz._tool_cpu(proc.pid)
            else:
                buf.append(line)
        proc.wait()
        rz._read_time(tname)
        sfile.unlink(missing_ok=True)
        if current == "end" or killed == "budget" or current is None:
            break
        out[current] = (None, "timeout" if killed == "timeout" else "failed: crash")
        i = addrs.index(current) + 1
    for a in addrs:
        out.setdefault(a, (None, "not_reached"))
    return out


# ------------------------------------------------------------------ angr
def _angr_batch(angr, binary, addrs, deadline):
    """One `serve` session over the persisted project (the adapter's JSON-lines REPL over
    angr's Python API): one decompile request per function."""
    angr._ensure_state(binary)
    reqs = "".join(json.dumps({"op": "decompile", "arg": hex(a)}) + "\n" for a in addrs) + '{"op": "quit"}\n'
    run = angr._run(["serve", angr._file(binary), angr._state(binary)], stdin_text=reqs,
                    timeout=max(deadline - time.time(), 30))
    replies = [json.loads(l) for l in run["stdout"].splitlines() if l.startswith("{")]
    replies = [r for r in replies if "ready" not in r]
    out = {}
    for a, r in zip(addrs, replies):
        t = r.get("text")
        out[a] = (t or None, "text" if t else (r.get("status") or "failed"))
    for a in addrs[len(replies):]:
        out[a] = (None, "timeout" if run["timed_out"] else "failed: session ended")
    return out


# ------------------------------------------------------------------ GhidraMCP
def _ghidra_batch(g, binary, addrs, deadline):
    """One server over the persisted project, decompile_function_by_address per function.
    The answer counts only when the function it reports starts at the entry asked for."""
    state = g._ensure_state(binary)
    out = {}
    s = g.Session(binary, state, discard=True)
    try:
        s.wait_ready()
        g._set_bias(binary, s)
        for a in addrs:
            if time.time() > deadline:
                out[a] = (None, "not_reached")
                continue
            try:
                text, meta = g._decompile_one(s, binary, hex(a))
            except g.McpError as e:
                out[a] = (None, "failed: " + str(e)[:120])
                if "server closed" in str(e) or "no reply" in str(e):
                    break
                continue
            fn = meta.get("function")
            if text and fn and int(fn, 16) != a:
                out[a] = (None, f"different_function {fn}")
            else:
                out[a] = (text or None, "text" if text else "no_text")
    except g.McpError as e:
        for a in addrs:
            out.setdefault(a, (None, "failed: " + str(e)[:120]))
    finally:
        s.close()
    for a in addrs:
        out.setdefault(a, (None, "failed: session ended"))
    return out


# ------------------------------------------------------------------ RetDec
def _retdec_starts_at(text, a):
    m = re.search(r"// Address range: 0x([0-9a-fA-F]+)", text or "")
    return bool(m) and int(m.group(1), 16) == a


def _retdec_text(rd, binary, a):
    o = rd._outputs(rd._state_dir(binary), binary)
    if not rd._have(rd._state_dir(binary), binary, "c"):
        return None
    t = rd._extract(rd._host(o["c"]), hex(a))
    return t if t and _retdec_starts_at(t, a) else None


def write_gz(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def read_gz(path):
    path = Path(path)
    if not path.exists():
        return None
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return json.load(f)

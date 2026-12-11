"""Peer comparison runner: cuts, Borer and every built peer, through the same offline
bubblewrap wrapper and the same method as benchmarks/replay/borer-compare.

Usage (inside WSL as root, see README.md):
    python3 peers.py prepare                      # targets, inventory, text samples
    python3 peers.py run [--tools a,b] [--binaries x,y] [--force]
    python3 peers.py judge|quality|replay [--binaries x,y]
    python3 peers.py unit TOOL BINARY PHASE        # internal: one child process
Results: $PEERS_OUT/raw/<binary>/<tool>.<phase>.json, judged.json, quality.json,
replay.json; summarize.py writes summary.md/summary.json.

Per binary and tool there are two child processes, each killed at UNIT_TIMEOUT_S
(default 1800 s): phase `analyse` (supports + whole-binary analysis) and phase `ask`
(first answer, warm read, agent tasks, function list, decompiled text sample). A step
that never finished is recorded as `timeout`, a step that raised as `failed` with the
error, and an `unsupported` answer from the adapter as `unsupported`; nothing is dropped.
"""
import argparse
import gzip
import importlib.util
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPLAY / "borer-compare"))
sys.path.insert(0, str(REPLAY / "native-replay"))
sys.path.insert(0, str(REPLAY / "competitor-cache"))

OUT = Path(os.environ.get("PEERS_OUT", "/root/cuts-bench/results/peers-1"))
WORK = Path(os.environ.get("PEERS_WORK", "/root/cuts-bench/work/peers-1"))
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
PEER_ROOT = Path(os.environ.get("PEER_ROOT", "/root/cuts-bench/peers"))
BATCH3 = Path(os.environ.get("BATCH3_RESULTS", "/root/cuts-bench/results/batch3"))
CPU = os.environ.setdefault("PEER_CPU", "11")
os.environ.setdefault("PEER_REPEAT", "3")
os.environ.setdefault("CALL_TIMEOUT_S", "600")
os.environ.setdefault("SWEEP_BUDGET_S", "540")
os.environ.setdefault("BENCH_CORPUS", str(CORPUS))
os.environ.setdefault("PEERS_WORK", str(WORK))
UNIT_TIMEOUT = float(os.environ.get("UNIT_TIMEOUT_S", "1800"))
TEXT_SAMPLE = int(os.environ.get("TEXT_SAMPLE", "20"))
TEXT_BUDGET = float(os.environ.get("TEXT_BUDGET_S", "600"))
SEED = int(os.environ.get("BENCH_SEED", "20261119"))
REPS = int(os.environ["PEER_REPEAT"])
ORDER = ["pe-x64-notepad.exe", "elf-x64-tar", "macho-arm64-gofmt", "elf-a64-gofmt", "pe-x64-ntdll.dll",
         "elf-x64-python3.12", "macho-arm64-BootabilityBrain", "pe-x64-shell32.dll"]
TASKS = ["find_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]
HELPERS = {"rd_session", "windy_session"}
# Task modes (fairness review of peer-compare-1). cuts's and Borer's tasks run on the
# analysis their analyse() persisted, so mosura's do too: its adapter's default ("cold")
# rebuilt a session (add + analyze) for every task and counted those as calls.
# admiralgrace answers from fresh CLI processes (default) and from a running `ag mcp`
# server; both are measured (`task@mcp:<name>`) and its better answer ranks. ura's MCP
# mode is not added: its adapter's cost covers the whole server process, open and
# analysis included, so it cannot come out cheaper than its CLI figure.
os.environ.setdefault("MOSURA_TASK_MODE", "warm")
# AArch64 native replay runs the original code and every text under qemu-aarch64 user
# mode. peer-compare-1 ran `peers.py replay` without run_peers.sh, so QEMU_AARCH64 was
# unset, qemu-aarch64 is not on PATH, and every AArch64 original run ended `error no
# qemu-aarch64`: 0 of 20 replayable for every tool, recorded as `not_replayable`. The
# default is now set here too, and replay_binary refuses an AArch64 binary without QEMU.
_QEMU_DEFAULT = Path.home() / "cuts-bench" / "tools" / "qemu-aarch64"
if not os.environ.get("QEMU_AARCH64") and not shutil.which("qemu-aarch64") and _QEMU_DEFAULT.is_file():
    os.environ["QEMU_AARCH64"] = str(_QEMU_DEFAULT)
GENERIC_SUFFIX = "@generic"
ALT_TASK_MODES = {"admiralgrace": [("AG_TASK_MODE", "mcp")]}


# ------------------------------------------------------------------ helpers

def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    if path.suffix == ".gz":
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            json.dump(data, f)
    else:
        tmp.write_text(json.dumps(data, indent=1, default=str) + "\n")
    os.replace(tmp, path)


def read_json(path):
    path = Path(path)
    if not path.exists():
        return None
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)
    return json.loads(path.read_text())


def adapter_path(tool):
    return HERE / "adapters" / f"{tool}.py"


def load_adapter(tool):
    spec = importlib.util.spec_from_file_location(re.sub(r"\W", "_", tool), adapter_path(tool))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def all_tools():
    """cuts, Borer, then every adapter whose peer has a built bin/ directory."""
    tools = ["cuts", "borer"]
    for p in sorted((HERE / "adapters").glob("*.py")):
        name = p.stem
        if name in tools or name in HELPERS:
            continue
        if "def analyse" not in p.read_text(errors="replace"):
            continue
        bin_dir = PEER_ROOT / name / "bin"
        if bin_dir.is_dir() and any(bin_dir.iterdir()):
            tools.append(name)
    return tools


def targets():
    return read_json(OUT / "targets.json")


def to_ints(answer):
    """Every address an adapter answer names (hex strings, ints, lists, dicts)."""
    out = set()
    if answer is None:
        return None
    if isinstance(answer, bool):
        return out
    if isinstance(answer, int):
        return {answer}
    if isinstance(answer, str):
        return {int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", answer)} or (
            {int(answer, 16)} if re.fullmatch(r"[0-9a-fA-F]+", answer) else set())
    if isinstance(answer, dict):
        for k in ("address", "entry", "function", "source", "from", "site", "start", "addr", "va"):
            if k in answer:
                got = to_ints(answer[k])
                if got:
                    out |= got
        return out
    if isinstance(answer, (list, tuple, set)):
        for a in answer:
            got = to_ints(a[0] if isinstance(a, (list, tuple)) and a and not isinstance(a[0], (list, dict)) else a)
            if got:
                out |= got
        return out
    return out


def slim(value, limit=4000):
    try:
        text = json.dumps(value, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return value if len(text) <= limit else text[:limit] + "...(cut)"


def pick(d, keys):
    return {k: d.get(k) for k in keys if isinstance(d, dict) and k in d}


# ------------------------------------------------------------------ prepare

def prepare(args):
    """targets.json and the batch-3 inventory (same cuts build, same Borer), then the
    seeded text sample per binary (native-replay's sample rule)."""
    OUT.mkdir(parents=True, exist_ok=True)
    src_targets = BATCH3 / "targets.json"
    shutil.copyfile(src_targets, OUT / "targets.json")
    inv = OUT / "raw" / "inventory"
    inv.mkdir(parents=True, exist_ok=True)
    for f in (BATCH3 / "raw" / "inventory").glob("*.json.gz"):
        shutil.copyfile(f, inv / f.name)
    import sample as S
    from image import Image

    class Cfg:
        out = OUT
    samples = {}
    for name in ORDER:
        image = Image(str(CORPUS / name))
        picked, rule, _inv = S.draw(Cfg, image, name, TEXT_SAMPLE, SEED)
        samples[name] = {"sample": picked, "rule": rule}
    write_json(OUT / "samples.json", samples)
    print("prepared", OUT)


# ------------------------------------------------------------------ one unit

class Recorder:
    def __init__(self, path, base):
        self.path = path
        self.data = base
        self.flush()

    def flush(self):
        write_json(self.path, self.data)

    def step(self, name, fn):
        started = time.time()
        self.data.setdefault("steps", {})[name] = {"status": "running", "started": started}
        self.flush()
        try:
            value = fn()
            rec = {"status": "done", "seconds": round(time.time() - started, 3), "result": value}
        except NotImplementedError as error:
            rec = {"status": "unsupported", "error": str(error)[:500]}
        except Exception as error:  # noqa: BLE001  a crash is recorded, never dropped
            rec = {"status": "failed", "error": repr(error)[:800], "trace": traceback.format_exc()[-1500:]}
        rec["seconds"] = round(time.time() - started, 3)
        self.data["steps"][name] = rec
        self.flush()
        return rec


def clean_result(value):
    if isinstance(value, dict):
        v = dict(value)
        for k in ("samples",):
            if k in v and isinstance(v[k], list) and len(json.dumps(v[k], default=str)) > 6000:
                v[k] = v[k][:5]
        if isinstance(v.get("runs"), list) and len(json.dumps(v["runs"], default=str)) > 6000:
            v["runs"] = v["runs"][:5]
        return v
    return value


def unit(tool, binary, phase):
    mod = load_adapter(tool)
    tg = targets()[binary]
    path = OUT / "raw" / binary / f"{tool}.{phase}.json"
    rec = Recorder(path, {"tool": tool, "binary": binary, "phase": phase, "cpu": CPU,
                          "version": getattr(mod, "VERSION", None), "build": getattr(mod, "BUILD", None),
                          "started": time.time(),
                          "load_average_1m": os.getloadavg()[0]})
    deadline = time.time() + UNIT_TIMEOUT - 30
    if phase == "analyse":
        sup = rec.step("supports", lambda: mod.supports(binary))
        verdict = sup.get("result") if isinstance(sup.get("result"), dict) else {}
        if verdict.get("status") == "unsupported":
            rec.data["steps"]["analyse"] = {"status": "unsupported", "error": str(verdict.get("detail"))[:500]}
        else:
            rec.step("analyse", lambda: clean_result(mod.analyse(binary)))
        rec.data["finished"] = time.time()
        rec.flush()
        return
    address = tg["target"]["address"]
    inside = tg["target"]["inside_address"]
    named = tg.get("named_function")
    string = tg.get("string")

    def answer(fn):
        def run():
            value = fn()
            text = value.get("text") if isinstance(value, dict) else None
            out = clean_result({k: v for k, v in value.items() if k != "text"}) if isinstance(value, dict) else value
            if isinstance(out, dict):
                out["text_lines"] = len(text.splitlines()) if isinstance(text, str) else None
                out["text_head"] = text[:1500] if isinstance(text, str) else None
                if isinstance(text, str):
                    (OUT / "raw" / binary / "texts").mkdir(parents=True, exist_ok=True)
                    (OUT / "raw" / binary / "texts" / f"{tool}.target.txt").write_text(text)
            return out
        return run
    rec.step("first_answer", answer(lambda: mod.first_answer(binary, address)))
    rec.step("warm_read", answer(lambda: mod.warm_read(binary, address)))

    def task(name, call, mod=mod):
        def run():
            reps = []
            for i in range(REPS):
                if i and time.time() > deadline - 4 * (reps[0]["seconds"] + 1):
                    break
                t0 = time.time()
                got = call()
                seconds = time.time() - t0
                if isinstance(got, tuple) and len(got) == 2:
                    ans, calls = got
                else:
                    ans, calls = got, None
                cost = dict(mod.last_cost()) if hasattr(mod, "last_cost") else {}
                reps.append({"answer": ans, "calls": calls, "cost": cost, "seconds": seconds})
            first = reps[0]
            med = {}
            for k in ("wall", "cpu", "rss"):
                vals = [r["cost"].get(k) for r in reps if isinstance(r["cost"].get(k), (int, float))]
                med[k] = statistics.median(vals) if vals else None
            if med["wall"] is None:
                med["wall_driver"] = statistics.median(r["seconds"] for r in reps)
            cold = [r["cost"].get("cold") for r in reps if isinstance(r["cost"].get("cold"), dict)]
            if cold:
                med["cold"] = {k: statistics.median([c[k] for c in cold if c.get(k) is not None])
                               if any(c.get(k) is not None for c in cold) else None for k in ("wall", "cpu", "rss")}
            ints = to_ints(first["answer"]) if not isinstance(first["answer"], str) or name != "decompile" else None
            return {"answer": slim(first["answer"]) if name != "decompile" else None,
                    "answer_text_lines": len(first["answer"].splitlines()) if name == "decompile" and isinstance(first["answer"], str) else None,
                    "addresses": sorted(hex(a) for a in ints)[:512] if ints else ([] if ints is not None else None),
                    "calls": first["calls"], "repeats": len(reps), "median": med,
                    "cost_detail": slim(first["cost"], 2500),
                    "consistent": all(json.dumps(r["answer"], default=str) == json.dumps(first["answer"], default=str)
                                      for r in reps)}
        return run

    def make_plan(mod):
        def decompile_task():
            text = mod.decompile(binary, address)
            return text, 1
        plan = []
        if named:
            plan.append(("find_by_name", lambda: mod.find_by_name(binary, named["name"])))
        if string:
            plan.append(("find_by_string", lambda: mod.find_by_string(binary, string["text"])))
        plan += [("find_by_address", lambda: mod.find_by_address(binary, inside)),
                 ("decompile", decompile_task),
                 ("xrefs_to", lambda: mod.xrefs_to(binary, address)),
                 ("callers", lambda: mod.callers(binary, address))]
        return plan
    # A tool's other documented task mode (its own warm session, or its MCP server)
    # is measured too, as `task@<mode>:<name>`; judge and summarize keep each tool's
    # better answer, so no peer is held to a slower setup than it documents. It runs
    # first: the default mode of such a tool (fresh CLI processes) is the slow one and
    # must not use up the unit's time limit before the server mode is measured.
    for var, value in ALT_TASK_MODES.get(tool, []):
        saved = os.environ.get(var)
        os.environ[var] = value
        alt = load_adapter(tool)
        for name, call in make_plan(alt):
            rec.step(f"task@{value}:{name}", task(name, call, alt))
        if hasattr(alt, "close_sessions"):
            alt.close_sessions()
        if saved is None:
            os.environ.pop(var, None)
        else:
            os.environ[var] = saved
    for name, call in make_plan(mod):
        rec.step("task:" + name, task(name, call))
    for name in TASKS:
        if "task:" + name not in rec.data["steps"]:
            rec.data["steps"]["task:" + name] = {"status": "no_target",
                                                 "error": "no target for this task on this binary (batch-3 targets)"}
    rec.flush()

    def listing():
        rows = mod.list_functions(binary)
        if rows is None:
            return {"count": None}
        addrs = to_ints([r[0] if isinstance(r, (list, tuple)) else r for r in rows]) or set()
        return {"count": len(rows), "distinct_addresses": len(addrs),
                "target_listed": int(address, 16) in addrs}
    rec.step("list_functions", listing)

    def texts():
        sample = read_json(OUT / "samples.json")[binary]["sample"]
        got, status, started = {}, {}, time.time()
        stop = min(started + TEXT_BUDGET, deadline - 15)
        for a in sample:
            if time.time() > stop:
                status[a] = "timeout"
                continue
            try:
                t = mod.decompile(binary, a)
                if isinstance(t, list):
                    t = "\n".join(t)
                got[a] = t if isinstance(t, str) and t.strip() else None
                status[a] = "text" if got[a] else "no_text"
            except NotImplementedError:
                status[a] = "unsupported"
            except Exception as error:  # noqa: BLE001
                status[a] = "failed: " + repr(error)[:200]
        write_json(OUT / "raw" / binary / "texts" / f"{tool}.sample.json.gz", got)
        return {"requested": len(sample), "with_text": sum(1 for v in got.values() if v),
                "statuses": status, "seconds": round(time.time() - started, 1)}
    rec.step("text_sample", texts)
    rec.data["finished"] = time.time()
    rec.flush()


# ------------------------------------------------------------------ run

def run_child(tool, binary, phase):
    path = OUT / "raw" / binary / f"{tool}.{phase}.json"
    log = OUT / "logs" / f"{binary}.{tool}.{phase}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()  # a child that dies before writing must not leave an older record in place
    started = time.time()
    with open(log, "wb") as lf:
        proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "unit", tool, binary, phase],
                                stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = proc.wait(timeout=UNIT_TIMEOUT)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            code = None
    data = read_json(path) or {"tool": tool, "binary": binary, "phase": phase, "steps": {}}
    for name, step in data.get("steps", {}).items():
        if step.get("status") == "running":
            step["status"] = "timeout" if timed_out else "failed"
            step["error"] = (f"unit killed at the {UNIT_TIMEOUT:.0f} s limit" if timed_out else
                             f"child exited with {code} during this step")
    expected = ["supports", "analyse"] if phase == "analyse" else \
        ["first_answer", "warm_read", *["task:" + t for t in TASKS], "list_functions", "text_sample"]
    for name in expected:
        if name not in data.get("steps", {}):
            data.setdefault("steps", {})[name] = {
                "status": "timeout" if timed_out else "failed",
                "error": "not reached: " + ("unit time limit" if timed_out else f"child exited with {code}")}
    data.update(exit_code=code, timed_out=timed_out, unit_seconds=round(time.time() - started, 1),
                unit_timeout_s=UNIT_TIMEOUT)
    write_json(path, data)
    return data


def unsupported_record(tool, binary, phase, detail):
    expected = ["supports", "analyse"] if phase == "analyse" else \
        ["first_answer", "warm_read", *["task:" + t for t in TASKS], "list_functions", "text_sample"]
    steps = {n: {"status": "unsupported", "error": detail} for n in expected}
    write_json(OUT / "raw" / binary / f"{tool}.{phase}.json",
               {"tool": tool, "binary": binary, "phase": phase, "steps": steps, "unsupported": True})


def run(args, post_tools=None):
    """post_tools: the tools judge, quality and replay score (default: the tools run)."""
    tools = args.tools.split(",") if args.tools else all_tools()
    binaries = args.binaries.split(",") if args.binaries else ORDER
    # A competitor unit that ran is recorded in the unit cache (COMPETITOR_CACHE): its
    # rows are its timings, so a run never reuses; --cuts-only reuses (cuts_only()).
    uc = unit_cache("record")
    for binary in binaries:
        for tool in tools:
            for phase in ("analyse", "ask"):
                path = OUT / "raw" / binary / f"{tool}.{phase}.json"
                old = read_json(path)
                if old and old.get("unit_seconds") is not None and not args.force:
                    continue
                if phase == "ask":
                    sup = ((read_json(OUT / "raw" / binary / f"{tool}.analyse.json") or {}).get("steps", {})
                           .get("supports", {}).get("result") or {})
                    if isinstance(sup, dict) and sup.get("status") == "unsupported":
                        unsupported_record(tool, binary, phase, "supports(): " + str(sup.get("detail"))[:300])
                        if uc is not None and tool != "cuts":
                            uc.store(OUT, tool, binary, phase, provenance={"cpu": CPU, "run": str(OUT)})
                        continue
                t0 = time.time()
                data = run_child(tool, binary, phase)
                if uc is not None and tool != "cuts":
                    uc.store(OUT, tool, binary, phase, provenance={"cpu": CPU, "run": str(OUT)})
                summary = {k: v.get("status") for k, v in data.get("steps", {}).items()}
                print(f"{time.strftime('%H:%M:%S')} {binary:28} {tool:20} {phase:7} {time.time() - t0:7.1f}s "
                      f"{'TIMEOUT ' if data.get('timed_out') else ''}{json.dumps(summary)[:220]}", flush=True)
        for step in (judge_binary, quality_binary, replay_binary):
            try:
                step(binary, post_tools or tools)
            except Exception as error:  # noqa: BLE001
                print(f"!!! {step.__name__} {binary}: {error!r}", flush=True)
                traceback.print_exc()


# ------------------------------------------------------------------ judge

def judge_binary(binary, tools=None):
    """Correctness of every tool's task answers against the borer-compare m6 oracle:
    symbol-table address (name), the sampled function start (address), a non-empty
    text (decompile), and reference.py's independent disassembly + metadata reference
    (xrefs_to, callers, find_by_string), one rule for every tool."""
    import reference
    tools = tools or all_tools()
    tg = targets()[binary]
    target = int(tg["target"]["address"], 16)
    rows = {t: read_json(OUT / "raw" / binary / f"{t}.ask.json") for t in tools}
    probe = set()
    for t, d in rows.items():
        for sname, st in (d or {}).get("steps", {}).items():
            if sname == "task:xrefs_to" or (sname.startswith("task@") and sname.endswith(":xrefs_to")):
                r = (st or {}).get("result") or {}
                probe |= {int(a, 16) for a in r.get("addresses") or []}
    started = time.time()
    try:
        ref = reference.reference(str(CORPUS / binary), target, (tg.get("string") or {}).get("text"), probe)
    except Exception as error:  # noqa: BLE001
        ref = None
        ref_error = repr(error)
    out = {"binary": binary, "reference_seconds": round(time.time() - started, 1), "tools": {}}
    if ref is None:
        out["reference_error"] = ref_error
    else:
        out["reference"] = {"call_sites": len(ref["call_sites"]), "jump_sites": len(ref["jump_sites"]),
                            "string_sites": len(ref["string_sites"])}
    named = tg.get("named_function")
    for t, d in rows.items():
        verdicts = {}
        steps = (d or {}).get("steps", {})
        keys = [(task, "task:" + task) for task in TASKS]
        for sname in steps:
            m = re.fullmatch(r"task@([\w-]+):(\w+)", sname)
            if m and m.group(2) in TASKS:
                keys.append((m.group(2) + "@" + m.group(1), sname))
        for vkey, sname in keys:
            task = vkey.split("@")[0]
            st = steps.get(sname) or {"status": "missing"}
            if st.get("status") != "done":
                verdicts[vkey] = {"status": st.get("status"), "correct": None, "error": st.get("error")}
                continue
            r = st["result"]
            addrs = {int(a, 16) for a in r.get("addresses") or []}
            cost = r.get("cost_detail") if isinstance(r.get("cost_detail"), dict) else {}
            truncated = bool(cost.get("truncated"))
            approximate = bool(cost.get("approximate"))
            v = {"status": "answered" if (r.get("answer") is not None or r.get("answer_text_lines")) else "no_answer",
                 "calls": r.get("calls"), "approximate": approximate}
            if task == "find_by_name":
                v["correct"] = int(named["address"], 16) in addrs
                v["basis"] = "address of the name in the binary's symbols (batch-3 target)"
            elif task == "find_by_address":
                v["correct"] = addrs == {target} or (len(addrs) == 1 and target in addrs)
                v["basis"] = "the function start the interior address was sampled from"
            elif task == "decompile":
                v["correct"] = bool(r.get("answer_text_lines"))
                v["basis"] = "non-empty pseudocode for the target in one answer"
            elif ref is None:
                v["correct"] = None
                v["basis"] = "reference failed"
            elif task == "xrefs_to":
                j = reference.judge_sites(ref, addrs, truncated)
                v.update(correct=bool(j["pass"]), judge=j)
            elif task == "callers":
                j = reference.judge_cover(ref, ref["call_sites"], addrs, truncated)
                v.update(correct=bool(j["pass"]), judge=j)
            else:
                sites = sorted({s for s, _ in ref["string_sites"]})
                if not sites:
                    v.update(correct=bool(addrs), judge={"inconclusive": True})
                else:
                    j = reference.judge_cover(ref, sites, addrs, truncated)
                    v.update(correct=bool(j["pass"]), judge=j)
            if r.get("answer") is None and not r.get("answer_text_lines"):
                v["correct"] = False
            verdicts[vkey] = v
        out["tools"][t] = verdicts
    write_json(OUT / "raw" / binary / "judged.json", out)
    print(f"judged {binary} ({out['reference_seconds']} s)", flush=True)


# ------------------------------------------------------------------ quality (m4)

def instr_counts(binary):
    inv = read_json(OUT / "raw" / "inventory" / f"{binary}.json.gz") or {}
    return {r["address"]: r.get("instrs") for r in inv.get("borer", [])}


def tool_texts(binary, tool):
    return read_json(OUT / "raw" / binary / "texts" / f"{tool}.sample.json.gz")


def quality_binary(binary, tools=None):
    import quality
    tools = tools or all_tools()
    sample = read_json(OUT / "samples.json")[binary]["sample"]
    instrs = instr_counts(binary)
    out = {"binary": binary, "sample": sample, "rules": quality.__doc__, "tools": {}}
    for t in tools:
        texts = tool_texts(binary, t)
        if texts is None:
            out["tools"][t] = {"status": "no_text_sample"}
            continue
        rows = [quality.analyze(texts.get(a), instrs.get(a)) for a in sample]
        out["tools"][t] = quality.summarize(rows)
    write_json(OUT / "raw" / binary / "quality.json", out)
    print(f"quality {binary}", flush=True)


# ------------------------------------------------------------------ replay (m5)

def sandboxed_toolchain(work):
    """native-replay's Toolchain whose harness runs execute inside an offline bwrap: the
    text runs execute code compiled from tool output, so they get the peer sandbox."""
    import replay as R

    class Boxed(R.Toolchain):
        def run(self, argv, timeout=60, **kw):
            if argv and argv[0] == R.CC:
                return super().run(argv, timeout=timeout, **kw)
            binds = ["--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                     "--symlink", "usr/bin", "/bin", "--ro-bind", "/etc/passwd", "/etc/passwd",
                     "--ro-bind", "/etc/group", "/etc/group", "--proc", "/proc", "--dev", "/dev",
                     "--tmpfs", "/tmp", "--bind", str(self.work), str(self.work)]
            if self.qemu:
                binds += ["--ro-bind", str(Path(self.qemu).resolve().parent), str(Path(self.qemu).resolve().parent)]
            box = ["bwrap", *binds, "--unshare-net", "--unshare-ipc", "--unshare-pid", "--unshare-uts",
                   "--die-with-parent", *argv]
            return subprocess.run(["taskset", "-c", str(self.cpu), *box], capture_output=True, timeout=timeout, **kw)
    return Boxed(work, CPU)


def replay_binary(binary, tools=None):
    import replay as R
    tools = tools or all_tools()
    if os.environ.get("PEERS_M5", "1") == "0":
        return
    sample = read_json(OUT / "samples.json")[binary]["sample"]
    texts, dialects, missing = {}, {}, {}
    for t in tools:
        got = tool_texts(binary, t)
        if got is None:
            missing[t] = "no text sample"
            continue
        texts[t] = {a: (got.get(a).splitlines() if isinstance(got.get(a), str) else None) for a in sample}
        dialects[t] = t if t in ("cuts", "borer") else "generic"
        if t in ("cuts", "borer"):
            # The identical-rules check (fairness review): cuts's and Borer's texts
            # also go through the one generic rule set every peer gets.
            texts[t + GENERIC_SUFFIX] = texts[t]
            dialects[t + GENERIC_SUFFIX] = "generic"

    class Cfg:
        out = OUT
        seed = SEED
        work = WORK
    work = WORK / "native-replay" / binary
    tc = sandboxed_toolchain(WORK / "native-replay")
    from image import Image
    if Image(str(CORPUS / binary)).arch != "x86_64" and not (tc.qemu and os.path.isfile(tc.qemu)):
        # Not a replay result: without QEMU every original run errors and every tool
        # would read 0 of N. Refused, and the binary's replay.json says why.
        write_json(OUT / "raw" / binary / "replay.json",
                   {"binary": binary, "status": "failed", "error": "AArch64 binary and no qemu-aarch64 "
                    "(set QEMU_AARCH64 or put qemu-aarch64 on PATH)", "tools": {}})
        raise RuntimeError(f"replay {binary}: no qemu-aarch64; refused instead of scoring 0 for every tool")
    (WORK / "native-replay").mkdir(parents=True, exist_ok=True)
    import quality
    row = {"name": binary, "path": str(CORPUS / binary)}
    result = R.replay_texts(Cfg, row, sample, texts, dialects, tc,
                            lambda tool, lines, address: quality.structured_of(lines), work=work)
    result["tools_without_text"] = missing
    write_json(OUT / "raw" / binary / "replay.json", result)
    print(f"replay {binary} n={result['sampled']} replayable={result['replayable']} {result['seconds']} s", flush=True)


# ------------------------------------------------------------------ competitor cache

PHASES = ("analyse", "ask")
_ENV_PATHLIKE = re.compile(r"(CPU|ROOT|WORK|OUT|DIR|CORPUS|PATH|SRC|HOME|BIN)$")
_UNIT_PARTS = [("peer-compare/peers.py", ["py:unit", "py:run_child", "py:unsupported_record", "py:Recorder",
                                          "py:clean_result", "py:to_ints", "py:slim", "py:write_json",
                                          "py:load_adapter", "py:adapter_path", "py:ALT_TASK_MODES", "py:TASKS",
                                          "py:HELPERS"]),
               ("peer-compare/sandbox.py", None)]


class PeerSpec:
    """peer-compare's glue for ../competitor-cache/unit_cache.py: which files a unit
    writes, and the key components of a unit."""

    def __init__(self, memo_dir=None):
        self.memo_dir = Path(memo_dir) if memo_dir else None
        self._ident, self._inputs = {}, {}

    def files(self, tool, binary, phase):
        base = f"raw/{binary}/"
        rels = [base + f"{tool}.{phase}.json"]
        if phase == "ask":
            rels += [base + f"texts/{tool}.target.txt", base + f"texts/{tool}.sample.json.gz"]
        return rels

    def identity(self, tool):
        import competitor_cache as CC
        if tool not in self._ident:
            version = getattr(load_adapter(tool), "VERSION", None)
            if tool == "borer":
                path = Path(os.environ.get("BORER_DIR", "/root/cuts-bench/peers/borer-v0.3.0")) / "borer"
                self._ident[tool] = CC.tool_identity("borer", binary=path, extra={"version": version})
            else:
                memo = self.memo_dir / f"{tool}.tree.json" if self.memo_dir else None
                self._ident[tool] = CC.tool_identity(tool, tree=[PEER_ROOT / tool / "bin"], memo=memo,
                                                     extra={"version": version})
        return self._ident[tool]

    def input_sha256(self, binary):
        import competitor_cache as CC
        if binary not in self._inputs:
            self._inputs[binary] = CC.sha256_file(CORPUS / binary)
        return self._inputs[binary]

    def settings(self, tool, binary, phase, out=None):
        """The environment the unit's adapter and runner read (every os.environ name in the
        adapter, except paths and the CPU), the unit limits, the binary's targets, and for
        `ask` the text sample and the SHA-256 of the analyse record whose state it ran on."""
        import competitor_cache as CC
        out = Path(out or OUT)
        text = adapter_path(tool).read_text(errors="replace")
        names = sorted(set(re.findall(r"os\.environ(?:\.get)?\(\s*[\"']([A-Z0-9_]+)[\"']", text) +
                           re.findall(r"os\.environ\[[\"']([A-Z0-9_]+)[\"']\]", text)))
        env = {n: os.environ.get(n) for n in names if not _ENV_PATHLIKE.search(n)}
        tg = (read_json(out / "targets.json") or {}).get(binary)
        s = {"phase": phase, "env": env, "unit_timeout_s": UNIT_TIMEOUT, "repeat": REPS,
             "alt_task_modes": [list(m) for m in ALT_TASK_MODES.get(tool, [])], "targets_sha256": CC.digest(tg)}
        if phase == "ask":
            s.update(text_sample=TEXT_SAMPLE, text_budget_s=TEXT_BUDGET, seed=SEED,
                     sample_sha256=CC.digest(((read_json(out / "samples.json") or {}).get(binary) or {}).get("sample")),
                     analyse_record_sha256=_file_sha(out / "raw" / binary / f"{tool}.analyse.json"))
        return s

    def producer(self, tool, phase, read=None):
        if read is None:  # the current code: computed once per tool and phase
            memo = self.__dict__.setdefault("_producers", {})
            if (tool, phase) not in memo:
                memo[(tool, phase)] = self._producer(tool, phase)
            return memo[(tool, phase)]
        return self._producer(tool, phase, read)

    def _producer(self, tool, phase, read=None):
        import competitor_cache as CC
        import unit_cache as UC
        # An analyse unit calls supports() and analyse() only (unit()).
        specs = UC.module_parts(f"peer-compare/adapters/{tool}.py", read=read,
                                unused=UC.ASK_ENTRY_POINTS if phase == "analyse" else ())
        src = read(f"peer-compare/adapters/{tool}.py") if read else adapter_path(tool).read_text()
        for helper in sorted(HELPERS):
            if helper in src:
                specs += UC.module_parts(f"peer-compare/adapters/{helper}.py", read=read)
        return CC.producer(specs + _UNIT_PARTS, root=REPLAY, read=read)


def _file_sha(path):
    import competitor_cache as CC
    return CC.sha256_file(path) if Path(path).is_file() else None


def unit_cache(mode):
    """The peer comparison's unit cache (COMPETITOR_CACHE), or None when unset."""
    sys.path.insert(0, str(REPLAY / "competitor-cache"))
    import unit_cache as UC
    root = os.environ.get("COMPETITOR_CACHE")
    if not root:
        return None
    return UC.UnitCache("peer-compare", root, mode, PeerSpec(Path(root) / "memo"))


def competitor_units(tools, binaries):
    return [(t, b, p) for b in binaries for t in tools if t != "cuts" for p in PHASES]


def cuts_only(args):
    """Reruns cuts only: every competitor unit of the binaries comes from the cache
    (refused, with each missing entry named, before anything runs), then cuts's units,
    then judge, quality and replay for every tool."""
    uc = unit_cache("require")
    if uc is None:
        raise SystemExit("--cuts-only refused: COMPETITOR_CACHE is not set, so no competitor output can be reused")
    import unit_cache as UC
    tools = args.tools.split(",") if args.tools else all_tools()
    binaries = args.binaries.split(",") if args.binaries else ORDER
    missing = uc.require_all(OUT, competitor_units(tools, binaries), inputs=("targets.json", "samples.json"))
    proof = OUT / "raw" / "competitor-cache" / f"cuts-only.{os.getpid()}.json"
    if missing:
        uc.write_proof(proof)
        write_json(OUT / "raw" / "competitor-cache" / "cuts-only-refused.json", missing)
        raise SystemExit(UC.refusal_text(missing))
    uc.write_proof(proof)
    reuse = uc.reuse_summary()
    write_json(OUT / "raw" / "competitor-cache" / "cuts-only-reuse.json", reuse)
    print(f"--cuts-only: {reuse['reused']} competitor units from the cache; harness unverified: "
          f"{len(reuse['harness_unverified'])}; timing-dependent (a time limit's outcome): "
          f"{len(reuse['timing_dependent'])}", flush=True)
    args.tools, args.force = "cuts", True
    run(args, post_tools=tools)


def seed(args):
    """Imports a published run's competitor units into the cache (see unit_cache.seed_units)."""
    uc = unit_cache("record")
    if uc is None:
        raise SystemExit("seed refused: COMPETITOR_CACHE is not set")
    import unit_cache as UC
    src = Path(args.source)
    commit_read, tree_read = UC.harness_reads(args.git_dir, args.commit, args.harness_src)
    tree_since = Path(args.harness_src).stat().st_mtime if args.harness_src else None
    if args.tree_since:
        tree_since = float(args.tree_since)
    tools = args.tools.split(",") if args.tools else [t for t in all_tools() if t != "cuts"]
    binaries = args.binaries.split(",") if args.binaries else ORDER
    report = UC.new_report(source=str(src), commit=args.commit, harness_src=args.harness_src, tree_since=tree_since,
                           accept_unverified=args.accept_unverified)
    # The run copies of each peer's bin/ (review lanes) must hold what PEER_ROOT holds: the
    # identity is hashed from PEER_ROOT now, since the run recorded only the adapter VERSION.
    for lane in args.lane_roots or []:
        for t in tools:
            if t == "borer" or not (Path(lane) / t / "bin").is_dir():
                continue
            import competitor_cache as CC
            a = CC.tree_sha256([Path(lane) / t / "bin"])["sha256"]
            if a != uc.spec.identity(t)["tree_sha256"]:
                report["refused"].append({"tool": t, "why": f"lane copy {lane}/{t}/bin differs from {PEER_ROOT}/{t}/bin"})
                tools = [x for x in tools if x != t]
    # A unit record's adapter VERSION must be the adapter's VERSION at the commit.
    units = []
    for t, b, p in competitor_units(tools, binaries):
        rec = read_json(src / "raw" / b / f"{t}.{p}.json") or {}
        if rec.get("version") not in (None, uc.spec.identity(t)["version"]):
            report["refused"].append({"unit": [t, b, p], "why": f"record version {rec.get('version')} is not the "
                                      f"adapter's {uc.spec.identity(t)['version']}"})
            continue
        if rec.get("unit_timeout_s") not in (None, UNIT_TIMEOUT):
            report["refused"].append({"unit": [t, b, p], "why": f"unit limit {rec.get('unit_timeout_s')} != {UNIT_TIMEOUT}"})
            continue
        units.append((t, b, p))
    UC.seed_units(uc, src, units, commit_read, tree_read, tree_since, args.accept_unverified, args.commit,
                  f"seeded from a published peer-compare run", report,
                  delta_reason=args.delta_reason,
                  delta_allow=re.compile(args.delta_allow) if args.delta_allow else None)
    uc.write_proof(Path(args.report).with_suffix(".proof.json") if args.report else OUT / "raw" / "competitor-cache" / "seed.json")
    summary = {"stored": len(report["stored"]), "verified": sum(1 for s in report["stored"] if s[3]),
               "refused": len(report["refused"]), "not_storable": len(report["not_storable"])}
    report["summary"] = summary
    if args.report:
        write_json(args.report, report)
    print(json.dumps(summary))


def unit_step(tool, binary, step):
    """Internal: one step of an `ask` unit (`rerun-step`), written to <tool>.ask.<step>.json."""
    mod = load_adapter(tool)
    tg = targets()[binary]
    address = tg["target"]["address"]
    path = OUT / "raw" / binary / f"{tool}.ask.{step}.json"
    rec = Recorder(path, {"tool": tool, "binary": binary, "phase": "ask", "step": step, "cpu": CPU,
                          "version": getattr(mod, "VERSION", None), "started": time.time(),
                          "load_average_1m": os.getloadavg()[0]})
    if step not in ("first_answer", "warm_read"):
        raise SystemExit(f"rerun-step: {step} is not first_answer or warm_read")
    fn = getattr(mod, step)

    def run_step():
        value = fn(binary, address)
        text = value.get("text") if isinstance(value, dict) else None
        out = clean_result({k: v for k, v in value.items() if k != "text"})
        out["text_lines"] = len(text.splitlines()) if isinstance(text, str) else None
        out["text_head"] = text[:1500] if isinstance(text, str) else None
        return out
    rec.step(step, run_step)
    rec.data["finished"] = time.time()
    rec.flush()


def rerun_step(args):
    """Reruns one step of finished `ask` units (a measurement defect fixed in an adapter)
    and puts it into each ask record, keeping the old step under `reruns`."""
    tools, binaries = args.tools.split(","), (args.binaries.split(",") if args.binaries else ORDER)
    for binary in binaries:
        for tool in tools:
            path = OUT / "raw" / binary / f"{tool}.ask.json"
            data = read_json(path)
            if not data or data.get("unsupported"):
                print(f"{binary} {tool}: no ask record (or unsupported), skipped", flush=True)
                continue
            tmp = OUT / "raw" / binary / f"{tool}.ask.{args.step}.json"
            log = OUT / "logs" / f"{binary}.{tool}.ask.{args.step}.log"
            log.parent.mkdir(parents=True, exist_ok=True)
            timed_out = False
            with open(log, "wb") as lf:
                proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "unit-step", tool, binary,
                                         args.step], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    code = proc.wait(timeout=UNIT_TIMEOUT)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    code, timed_out = None, True
            new = read_json(tmp) or {}
            tmp.unlink(missing_ok=True)
            st = (new.get("steps") or {}).get(args.step) or {"status": "failed", "error": f"child exited {code}"}
            if timed_out or st.get("status") == "running":
                st = {"status": "timeout", "error": f"step killed at the {UNIT_TIMEOUT:.0f} s unit limit"}
            old = data["steps"].get(args.step)
            data["steps"][args.step] = st
            data.setdefault("reruns", []).append({
                "step": args.step, "cpu": new.get("cpu"), "started": new.get("started"),
                "finished": new.get("finished"), "load_average_1m": new.get("load_average_1m"),
                "unit_cpu": data.get("cpu"), "reason": args.reason,
                "previous": {k: v for k, v in (old or {}).items() if k != "result"} | {
                    "result": {k: (old or {}).get("result", {}).get(k) for k in ("wall", "cpu", "rss", "via", "text_lines")}}})
            write_json(path, data)
            r = st.get("result") or {}
            print(f"{binary:28} {tool:14} {args.step}: {st.get('status')} wall {r.get('wall')} cpu {r.get('cpu')} "
                  f"rss {r.get('rss')} via {r.get('via')} (cpu {new.get('cpu')})", flush=True)
            uc = unit_cache("record")
            if uc is not None:
                k = uc.store(OUT, tool, binary, "ask", provenance={
                    "source": f"published ask unit with step {args.step} rerun ({args.reason}); its other steps "
                              "are the published unit's (the seed report says whether that unit's harness was verified)",
                    "results": str(OUT), "rerun_cpu": new.get("cpu"), "rerun_started": new.get("started")},
                    timing_dependent_ok=True)
                uc.write_proof(OUT / "raw" / "competitor-cache" / f"rerun-step.{os.getpid()}.json")
                print("  stored" if k else "  not stored (timeout or failure)", flush=True)


# ------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command")
    ap.add_argument("rest", nargs="*")
    ap.add_argument("--tools")
    ap.add_argument("--binaries")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--cuts-only", action="store_true",
                    help="run: every competitor unit from COMPETITOR_CACHE (refused when one is missing), cuts run")
    ap.add_argument("--source", help="seed: the published results directory")
    ap.add_argument("--git-dir", help="seed: the cuts repository's .git")
    ap.add_argument("--commit", help="seed: the harness commit that recorded the run")
    ap.add_argument("--harness-src", help="seed: the run copy of the harness, checked against --commit")
    ap.add_argument("--tree-since", help="seed: unix time from which units ran under --harness-src (default its mtime)")
    ap.add_argument("--accept-unverified", action="store_true",
                    help="seed: also store units that ran before --harness-src existed, marked unverified")
    ap.add_argument("--lane-roots", action="append", help="seed: a lane's PEER_ROOT copy, checked against PEER_ROOT")
    ap.add_argument("--delta-reason", help="seed: store under the current producer although parts changed since "
                                           "--commit; the reason is recorded with the differing parts")
    ap.add_argument("--delta-allow", help="seed: regex every differing producer part must match")
    ap.add_argument("--report", help="seed: report JSON path")
    ap.add_argument("--step", help="rerun-step: first_answer or warm_read")
    ap.add_argument("--reason", default="", help="rerun-step: why the step is rerun (recorded)")
    a = ap.parse_args()
    if a.command == "prepare":
        prepare(a)
    elif a.command == "unit":
        unit(*a.rest)
    elif a.command == "unit-step":
        unit_step(*a.rest)
    elif a.command == "run":
        cuts_only(a) if a.cuts_only else run(a)
    elif a.command == "seed":
        seed(a)
    elif a.command == "rerun-step":
        rerun_step(a)
    elif a.command in ("judge", "quality", "replay"):
        fn = {"judge": judge_binary, "quality": quality_binary, "replay": replay_binary}[a.command]
        tools = a.tools.split(",") if a.tools else None
        for b in (a.binaries.split(",") if a.binaries else ORDER):
            fn(b, tools)
    elif a.command == "tools":
        print("\n".join(all_tools()))
    else:
        raise SystemExit("unknown command " + a.command)


if __name__ == "__main__":
    main()

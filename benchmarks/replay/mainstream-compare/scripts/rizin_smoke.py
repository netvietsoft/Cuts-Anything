"""Smoke test of adapters/rizin.py (single runs, not a benchmark).

Inputs (address, name, string, interior address and their expected answers) come from the
Borer gate's m6 agent records (benchmarks/results/borer-compare-batch4/raw/m6-agent).
Writes one JSON per binary to benchmarks/results/mainstream-compare-1/rizin/smoke/.

  python3 -I rizin_smoke.py [binary ...]     (default: the 3 smoke binaries, then the rest)
"""
import importlib.util
import json
import os
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
spec = importlib.util.spec_from_file_location("rizin_adapter", HERE.parent / "adapters" / "rizin.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

M6 = REPO / "benchmarks" / "results" / "borer-compare-batch4" / "raw" / "m6-agent"
OUTDIR = REPO / "benchmarks" / "results" / "mainstream-compare-1" / "rizin" / "smoke"
SMOKE = ["pe-x64-notepad.exe", "elf-x64-tar", "macho-arm64-BootabilityBrain"]
REST = ["pe-x64-ntdll.dll", "pe-x64-shell32.dll", "elf-x64-python3.12", "elf-a64-gofmt", "macho-arm64-gofmt"]


def load_avg():
    return float(Path("/proc/loadavg").read_text().split()[0])


def step(rec, key, fn, *args, **kw):
    t0 = time.perf_counter()
    try:
        val = fn(*args, **kw)
        rec[key] = {"result": val, "cost": A.last_cost(), "outer_s": time.perf_counter() - t0}
    except Exception as e:  # noqa: BLE001
        rec[key] = {"exception": repr(e), "trace": traceback.format_exc()[-1500:]}
    return rec[key]


def trim(v):
    if isinstance(v, dict):
        return {k: trim(x) for k, x in v.items()}
    if isinstance(v, list) and len(v) > 40:
        return [trim(x) for x in v[:40]] + [f"... {len(v) - 40} more"]
    if isinstance(v, str) and len(v) > 4000:
        return v[:4000] + f"... [{len(v)} chars]"
    return v


def run(binary, full):
    m6 = json.loads((M6 / f"{binary}.json").read_text())
    addr, inside = m6["address"], m6["inside_address"]
    name = m6["named_function"]["name"]
    string = (m6.get("string") or {}).get("text")
    rec = {"binary": binary, "cpu": A.CPU, "load_average_1m_start": load_avg(),
           "inputs": {"address": addr, "inside_address": inside, "name": name, "string": string},
           "expected": {"name": m6["named_function"]["address"],
                        "string_function": (m6.get("string") or {}).get("function")}}
    tasks_only = os.environ.get("SMOKE_TASKS_ONLY") == "1" and (OUTDIR / f"{binary}.json").exists()
    if tasks_only:
        # Re-run only the agent tasks after an adapter fix; keep the earlier timed steps.
        old = json.loads((OUTDIR / f"{binary}.json").read_text())
        rec.update({k: v for k, v in old.items() if not k.startswith("tasks_") and k not in rec})
        rec["tasks_rerun_after_adapter_fix"] = time.strftime("%Y-%m-%d %H:%M:%S")
    else:
        step(rec, "supports", A.supports, binary)
    if tasks_only:
        pass
    elif full:
        step(rec, "analyse", A.analyse, binary, repeat=1)
        step(rec, "first_answer", A.first_answer, binary, addr, repeat=1)
        step(rec, "warm_read", A.warm_read, binary, addr, repeat=1)
    else:
        step(rec, "ensure_project", A.ensure_project, binary)
        step(rec, "decompile", A.decompile, binary, addr)
    lf = rec["list_functions"] if tasks_only else step(rec, "list_functions", A.list_functions, binary)
    if "result" in lf and isinstance(lf["result"], list):
        rows = lf["result"]
        lf["result"] = {"count": len(rows), "imports": sum(1 for _, n in rows if n.startswith("sym.imp.")),
                        "head": rows[:5]}
    for mode in (["project", "mcp"] if full else ["project"]):
        A.TASK_MODE = mode
        t = rec.setdefault(f"tasks_{mode}", {})
        step(t, "find_by_name", A.find_by_name, binary, name)
        if string:
            step(t, "find_by_string", A.find_by_string, binary, string)
        step(t, "find_by_address", A.find_by_address, binary, inside)
        step(t, "xrefs_to", A.xrefs_to, binary, addr)
        step(t, "callers", A.callers, binary, addr)
    A.TASK_MODE = "project"
    if full:
        rec["mcp_server_exit_time"] = A.close_sessions()
    rec["load_average_1m_end"] = load_avg()
    OUTDIR.mkdir(parents=True, exist_ok=True)
    (OUTDIR / f"{binary}.json").write_text(json.dumps(trim(rec), indent=1, default=str))
    print(binary, "done", flush=True)


def main():
    todo = sys.argv[1:] or SMOKE + REST
    for b in todo:
        run(b, full=b in SMOKE)


if __name__ == "__main__":
    main()

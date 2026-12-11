"""Smoke test of adapters/radare2.py on a few corpus files (run in WSL as root).

python3 -I radare2_smoke.py OUT.json BINARY [BINARY ...]

Uses the batch-4 targets (target address, inside address, named function and
string) so the questions are the ones the Borer gate asks. Function counts and
`supports` are recorded for each binary; full measurement belongs to the
mainstream comparison driver, so `analyse` here runs SMOKE_ANALYSE_REPEAT times
(default 1) while first/warm reads use PEER_REPEAT (default 3).
"""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("radare2_adapter", HERE.parent / "adapters" / "radare2.py")
r2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r2)

TARGETS = json.loads((HERE.parents[1] / ".." / "results" / "borer-compare-batch4" / "targets.json").resolve().read_text())


def short(v, n=600):
    if isinstance(v, str) and len(v) > n:
        return v[:n] + f"... [{len(v)} bytes]"
    return v


def step(rec, key, fn, *a, **kw):
    t = time.perf_counter()
    try:
        res = fn(*a, **kw)
        rec[key] = res
    except Exception as e:  # noqa: BLE001
        rec[key] = {"exception": repr(e)}
    rec.setdefault("_client_s", {})[key] = round(time.perf_counter() - t, 2)
    print(f"  {key}: {time.perf_counter() - t:.1f}s", flush=True)


def main():
    out = Path(sys.argv[1])
    doc = json.loads(out.read_text()) if out.exists() else {}
    doc["adapter"] = {"name": r2.NAME, "version": r2.VERSION, "cpu": r2.CPU, "repeat": r2.REPEAT,
                      "capabilities": r2.capabilities()}
    for b in sys.argv[2:]:
        t = TARGETS[b]
        addr = t["target"]["address"]
        inside = t["target"]["inside_address"]
        rec = {"target": addr, "inside": inside, "named": t["named_function"], "string": t["string"]}
        print(b, flush=True)
        if os.environ.get("SMOKE_ONLY") == "analyse":
            rec = doc.get(b, rec)
            step(rec, "analyse", r2.analyse, b, repeat=int(os.environ.get("SMOKE_ANALYSE_REPEAT", "1")))
            doc[b] = rec
            out.write_text(json.dumps(doc, indent=1, default=str))
            continue
        step(rec, "supports", r2.supports, b)
        step(rec, "analyse", r2.analyse, b, repeat=int(os.environ.get("SMOKE_ANALYSE_REPEAT", "1")))
        step(rec, "list_functions_n", lambda: len(r2.list_functions(b)))
        step(rec, "first_answer", r2.first_answer, b, addr)
        step(rec, "warm_read", r2.warm_read, b, addr)
        step(rec, "decompile_pdd", r2.decompile, b, addr, decompiler="pdd")
        for task, arg in (("find_by_name", t["named_function"]["name"]), ("find_by_string", t["string"]["text"]),
                          ("find_by_address", inside), ("xrefs_to", addr), ("callers", addr)):
            step(rec, task, lambda f=getattr(r2, task), x=arg: {"answer": f(b, x), "cost": r2.last_cost()})
        os.environ["R2_TASK_MODE"] = "mcp"
        r2.TASK_MODE = "mcp"
        step(rec, "mcp_open", r2.mcp_open_cost, b, repeat=1)
        for task, arg in (("find_by_name", t["named_function"]["name"]), ("find_by_string", t["string"]["text"]),
                          ("find_by_address", inside), ("xrefs_to", addr), ("callers", addr)):
            step(rec, "mcp_" + task, lambda f=getattr(r2, task), x=arg: {"answer": f(b, x), "cost": r2.last_cost()})
        step(rec, "mcp_decompile", lambda: short(r2.mcp_decompile(b, addr)))
        r2.close_sessions()
        r2.TASK_MODE = "warm"
        for k in ("first_answer", "warm_read"):
            if isinstance(rec.get(k), dict):
                rec[k]["text"] = short(rec[k].get("text"))
        rec["decompile_pdd"] = short(rec.get("decompile_pdd"))
        doc[b] = rec
        out.write_text(json.dumps(doc, indent=1, default=str))
    print("wrote", out)


if __name__ == "__main__":
    main()

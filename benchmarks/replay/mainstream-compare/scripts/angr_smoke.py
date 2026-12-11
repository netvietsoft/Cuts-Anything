"""Smoke test for adapters/angr.py (run as root in WSL with the host python3).

    python3 angr_smoke.py OUTDIR BINARY [BINARY...]      full smoke per binary
    python3 angr_smoke.py --support OUTDIR BINARY...     supports() + one analyse run only

Writes OUTDIR/smoke-<binary>.json (or support-<binary>.json). Targets: the function at
ANGR_SMOKE_ADDR_<n> / a fixed address for notepad, else the median-address code function
with at least one caller among the first 40 tried; a named function from the listing; a
fixed search string per binary.
"""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("angr_adapter", HERE.parent / "adapters" / "angr.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

ADDR = {"pe-x64-notepad.exe": "0x140009798"}
STRING = {"pe-x64-notepad.exe": "Notepad", "elf-x64-tar": "Usage",
          "macho-arm64-BootabilityBrain": "Bootability", "pe-x64-ntdll.dll": "Ldr",
          "pe-x64-shell32.dll": "Shell", "elf-x64-python3.12": "Usage",
          "elf-a64-gofmt": "gofmt", "macho-arm64-gofmt": "gofmt"}


def slim(res):
    res = dict(res)
    if isinstance(res.get("text"), str):
        res["text_lines"] = res["text"].count("\n") + 1
        res["text_head"] = res["text"][:1500]
        del res["text"]
    return res


def timed(fn, *args):
    t = time.perf_counter()
    answer, calls = fn(*args)
    cost = A.last_cost()
    return {"args": [str(a) for a in args[1:]], "answer": answer if not isinstance(answer, list) or len(answer) <= 64
            else answer[:64] + [f"... {len(answer)} total"], "calls_needed": calls,
            "count": len(answer) if isinstance(answer, list) else None,
            "wall": cost.get("wall"), "cpu": cost.get("cpu"), "rss": cost.get("rss"),
            "client_wall": round(time.perf_counter() - t, 3)}


def smoke(outdir, binary):
    rep = {"tool": A.NAME, "version": A.VERSION, "binary": binary, "cpu": A.CPU, "repeat": A.REPEAT,
           "started": time.strftime("%Y-%m-%dT%H:%M:%S"), "load_avg_start": os.getloadavg()}
    rep["supports"] = A.supports(binary)
    rep["analyse"] = A.analyse(binary)
    if rep["analyse"]["status"] != "complete":
        return rep
    rep["analyse_light"] = A.analyse_light(binary)
    rows = A.list_functions(binary)
    rep["list_functions"] = {"count": len(rows), "head": rows[:10], "cost": A.last_cost()}
    named = [(a, n) for a, n in rows if not n.startswith("sub_")]
    addr = ADDR.get(binary)
    if addr is None:
        code = sorted(rows, key=lambda r: int(r[0], 16))
        mid = len(code) // 2
        for a, _n in code[mid:mid + 40]:
            got, _ = A.callers(binary, a)
            if got:
                addr = a
                break
        addr = addr or code[mid][0]
    rep["target"] = addr
    rep["first_answer"] = slim(A.first_answer(binary, addr))
    rep["warm_read"] = slim(A.warm_read(binary, addr))
    tasks = {}
    if named:
        tasks["find_by_name"] = timed(A.find_by_name, binary, named[len(named) // 2][1])
    tasks["find_by_string"] = timed(A.find_by_string, binary, STRING.get(binary, "error"))
    tasks["find_by_address"] = timed(A.find_by_address, binary, hex(int(addr, 16) + 4))
    tasks["xrefs_to"] = timed(A.xrefs_to, binary, addr)
    tasks["callers"] = timed(A.callers, binary, addr)
    rep["tasks"] = tasks
    rep["sweep"] = A.decompile_sweep(binary, budget=float(os.environ.get("SMOKE_SWEEP_BUDGET_S", "300")))
    rep["load_avg_end"] = os.getloadavg()
    return rep


def support_only(binary):
    rep = {"tool": A.NAME, "version": A.VERSION, "binary": binary, "cpu": A.CPU,
           "started": time.strftime("%Y-%m-%dT%H:%M:%S"), "load_avg_start": os.getloadavg()}
    rep["supports"] = A.supports(binary)
    rep["analyse_once"] = A.analyse(binary, repeat=1)
    if rep["analyse_once"]["status"] == "complete":
        rows = sorted(A.list_functions(binary), key=lambda r: int(r[0], 16))
        rep["list_functions"] = {"count": len(rows), "cost": A.last_cost()}
        code = [a for a, n in rows]
        if code:
            target = code[len(code) // 2]
            rep["warm_read_once"] = slim(A.warm_read(binary, target, repeat=1, live_repeat=2))
            rep["warm_read_once"]["target"] = target
    rep["load_avg_end"] = os.getloadavg()
    return rep


def main():
    args = sys.argv[1:]
    support = args and args[0] == "--support"
    if support:
        args = args[1:]
    outdir = Path(args[0])
    outdir.mkdir(parents=True, exist_ok=True)
    for binary in args[1:]:
        rep = support_only(binary) if support else smoke(outdir, binary)
        name = ("support-" if support else "smoke-") + binary + ".json"
        (outdir / name).write_text(json.dumps(rep, indent=1, default=str))
        print(binary, "done", flush=True)


if __name__ == "__main__":
    main()

"""Smoke test and corpus support check for the RetDec adapter.

Run inside WSL as root: python3 retdec_smoke.py OUT.json support [BINARY...] | smoke BINARY...
`support` runs adapters/retdec.py supports() on every corpus file; `smoke` runs every
interface function on the given binaries (analyse with RETDEC_ANALYSE_REPEAT runs).
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "adapters"))
import retdec as A  # noqa: E402

CORPUS = ["pe-x64-notepad.exe", "pe-x64-ntdll.dll", "pe-x64-shell32.dll", "elf-x64-tar",
          "elf-x64-python3.12", "elf-a64-gofmt", "macho-arm64-BootabilityBrain",
          "macho-arm64-gofmt"]
QUERIES = {
    "pe-x64-notepad.exe": {"names": ["GetProcAddress", "wWinMain", "WinMain"], "string": "Notepad",
                           # matched by RetDec as statically linked library code (MSVC)
                           "extra_first": ["0x1400041f0"]},
    "elf-x64-tar": {"names": ["abort", "main", "malloc"], "string": "Cannot"},
    "macho-arm64-BootabilityBrain": {"names": ["_objc_msgSend"], "string": "Bootability"},
}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


def task(fn, *args):
    t = time.time()
    try:
        ans, calls = fn(*args)
        return {"answer": ans if not isinstance(ans, list) or len(ans) <= 20 else ans[:20] + ["..."],
                "answer_count": len(ans) if isinstance(ans, list) else None,
                "calls_needed": calls, "cost": A.last_cost(), "client_s": round(time.time() - t, 2)}
    except Exception as e:  # recorded, not hidden
        return {"exception": repr(e)}


def strip_text(d):
    d = dict(d)
    if d.get("text"):
        d["text_bytes"] = len(d["text"])
        d["text_head"] = d["text"][:600]
        del d["text"]
    return d


def smoke(binary):
    out = {"binary": binary}
    log(binary, "supports")
    out["supports"] = A.supports(binary)
    if out["supports"]["status"] not in ("supported", "partial"):
        return out
    log(binary, "analyse")
    out["analyse"] = A.analyse(binary)
    funcs = A.list_functions(binary)
    out["list_functions"] = {"count": len(funcs), "head": funcs[:5], "meta": A.list_meta(binary)}
    q = QUERIES.get(binary, {"names": [], "string": "error"})
    out["find_by_name"] = {n: task(A.find_by_name, binary, n) for n in q["names"]}
    imp = next((v["answer"][0] for v in out["find_by_name"].values() if v.get("answer")), None)
    if imp:
        out["callers_of_first_name_hit"] = {"addr": imp, **task(A.callers, binary, imp)}
    # target: a function that calls the first name hit (so it is reachable code with a
    # caller chain), else the middle of the list
    hits = (out.get("callers_of_first_name_hit") or {}).get("answer") or []
    entries = {a for a, _n in funcs}
    target = next(((a, n) for a, n in funcs if a == hits[0]), None) if hits and hits[0] in entries else None
    target = target or funcs[len(funcs) // 2]
    out["target"] = target
    out["find_by_address"] = task(A.find_by_address, binary, A._hex(A._int(target[0]) + 4))
    out["xrefs_to"] = task(A.xrefs_to, binary, target[0])
    out["callers"] = task(A.callers, binary, target[0])
    out["find_by_string"] = {q["string"]: task(A.find_by_string, binary, q["string"])}
    log(binary, "first_answer", target[0])
    out["first_answer"] = strip_text(A.first_answer(binary, target[0]))
    out["warm_read"] = strip_text(A.warm_read(binary, target[0]))
    d = A.decompile(binary, target[0])
    out["decompile_bytes"] = len(d or "")
    # a named function (on notepad these are the statically linked library functions)
    meta_lib = [n for a, n in funcs if not (n or "").startswith("function_")]
    lib = next(((a, n) for a, n in funcs if n in meta_lib[:1]), None)
    if lib:
        log(binary, "first_answer named", lib[0])
        out["named_target"] = lib
        out["first_answer_named"] = strip_text(A.first_answer(binary, lib[0]))
        out["warm_read_named"] = strip_text(A.warm_read(binary, lib[0]))
    for a in q.get("extra_first", []):
        log(binary, "first_answer extra", a)
        out.setdefault("first_answer_extra", {})[a] = strip_text(A.first_answer(binary, a))
    return out


def main():
    dest = Path(sys.argv[1])
    mode = sys.argv[2]
    res = {"tool": A.NAME, "version": A.VERSION, "cpu": A.CPU, "repeat": A.REPEAT,
           "analyse_repeat": A.ANALYSE_REPEAT, "analyse_budget_s": A.ANALYSE_BUDGET,
           "task_mode": A.TASK_MODE, "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    if mode == "support":
        res["support"] = {}
        for b in sys.argv[3:] or CORPUS:
            log(b, "supports")
            res["support"][b] = A.supports(b)
            dest.write_text(json.dumps(res, indent=1))
    else:
        res["smoke"] = {}
        for b in sys.argv[3:]:
            res["smoke"][b] = smoke(b)
            dest.write_text(json.dumps(res, indent=1, default=str))
    res["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    dest.write_text(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    main()

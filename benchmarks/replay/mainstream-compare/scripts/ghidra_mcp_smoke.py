"""Smoke test of adapters/ghidra-mcp.py (run as root in WSL with python3 -I).

  python3 -I ghidra_mcp_smoke.py OUT_JSON BINARY [BINARY ...]

Queries are the m6-agent samples of benchmarks/results/borer-compare-batch4 (named function,
string and its sampled function, interior target address). PEER_REPEAT applies to analyse,
first_answer and warm_read. Writes one JSON document with every figure and answer.
"""
import importlib.util
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
spec = importlib.util.spec_from_file_location("ghidra_mcp", HERE.parent / "adapters" / "ghidra-mcp.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

M6 = REPO / "benchmarks" / "results" / "borer-compare-batch4" / "raw" / "m6-agent"


def queries(binary):
    d = json.loads((M6 / f"{binary}.json").read_text())

    def find(o, key, depth=0):
        if isinstance(o, dict):
            if key in o:
                return o[key]
            for v in o.values():
                if depth < 2:
                    r = find(v, key, depth + 1)
                    if r is not None:
                        return r
        return None
    return {"named": find(d, "named_function"), "string": find(d, "string"), "target": find(d, "target")}


def main(out, binaries):
    doc = {"adapter": A.NAME, "version": A.VERSION, "cpu": A.CPU, "repeat": A.REPEAT, "rows": {}}
    for b in binaries:
        q = queries(b)
        row = {"queries": q}
        doc["rows"][b] = row
        t = time.time()
        row["analyse"] = A.analyse(b)
        print(b, "analyse", {k: row["analyse"].get(k) for k in ("status", "functions", "wall", "cpu", "rss", "ready_s", "disk", "error")}, flush=True)
        row["supports"] = A.supports(b)
        print(b, "supports", row["supports"], flush=True)
        fn = q["string"]["function"] if q.get("string") else (q["named"]["address"] if q.get("named") else None)
        if fn:
            fa = A.first_answer(b, fn)
            fa["text_head"] = (fa.pop("text") or "")[:600] or None
            row["first_answer"] = fa
            print(b, "first_answer", {k: fa.get(k) for k in ("wall", "cpu", "rss", "answer_s", "error")}, flush=True)
            wr = A.warm_read(b, fn)
            wr["text_len"] = len(wr.get("text") or "")
            wr["text_head"] = (wr.pop("text") or "")[:600] or None
            row["warm_read"] = wr
            print(b, "warm_read", {k: wr.get(k) for k in ("wall", "open_s", "answer_s", "live", "cpu", "rss", "error")}, flush=True)
        tasks = {}
        if q.get("named"):
            tasks["find_by_name"] = (A.find_by_name, q["named"]["name"], q["named"]["address"])
        if q.get("string"):
            tasks["find_by_string"] = (A.find_by_string, q["string"]["text"], q["string"]["function"])
        if q.get("target") is not None:
            tasks["find_by_address"] = (A.find_by_address, "0x%x" % q["target"], None)
        if fn:
            tasks["xrefs_to"] = (A.xrefs_to, fn, None)
            tasks["callers"] = (A.callers, fn, None)
        row["tasks"] = {}
        for name, (f, arg, want) in tasks.items():
            ans, calls = f(b, arg)
            cost = A.last_cost()
            shown = ans if not isinstance(ans, list) or len(ans) <= 20 else ans[:20] + [f"... {len(ans)} total"]
            row["tasks"][name] = {"arg": arg, "answer": shown, "answer_count": len(ans) if isinstance(ans, list) else None,
                                  "calls_needed": calls, "want_contains": want,
                                  "matches_sample": (want in ans if isinstance(ans, list) else ans == want) if want else None,
                                  "cost": cost}
            print(b, name, arg, "->", shown if not isinstance(shown, list) else shown[:6], "calls", calls,
                  "lat", cost.get("call_latencies"), "bytes", cost.get("reply_bytes_total"), cost.get("error", ""), flush=True)
        lf = A.list_functions(b)
        row["list_functions"] = {"count": len(lf), "head": lf[:5], "cost": A.last_cost()}
        row["elapsed_s"] = round(time.time() - t, 1)
        Path(out).write_text(json.dumps(doc, indent=1, default=str))
    Path(out).write_text(json.dumps(doc, indent=1, default=str))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])

"""Which corpus files radare2 supports (run in WSL as root).

python3 -I radare2_support.py OUT.json [BINARY ...]   (default: all 8)

Per file: supports() (load + aa), aaa function count and cost (one run; the
smoke/driver gives medians), and one af + pdg decompile of the batch-4 target
address. A file is `supported` when it loads, `aaa` lists functions and the
target decompiles; `partial` when one of these is missing.
"""
import importlib.util
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("radare2_adapter", HERE.parent / "adapters" / "radare2.py")
r2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r2)
TARGETS = json.loads((HERE.parents[1] / ".." / "results" / "borer-compare-batch4" / "targets.json").resolve().read_text())

out = Path(sys.argv[1])
names = sys.argv[2:] or list(TARGETS)
doc = json.loads(out.read_text()) if out.exists() else {}
os.environ["R2_FIRST_VARIANTS"] = "0"
r2.FIRST_VARIANTS = False
for b in names:
    t = TARGETS[b]
    rec = {"supports": r2.supports(b)}
    print(b, rec["supports"]["status"], flush=True)
    lv = r2.analyse_level(b, "aaa", repeat=1)
    rec["aaa"] = lv
    fa = r2.first_answer(b, t["target"]["address"], repeat=1)
    rec["target"] = t["target"]["address"]
    rec["first_answer"] = {k: fa.get(k) for k in ("wall", "cpu", "rss", "status", "error")}
    rec["first_answer"]["text_head"] = (fa.get("text") or "")[:300]
    rec["borer_functions"] = t.get("borer_functions")
    rec["cuts_candidates"] = t.get("cuts_candidates")
    ok_load = rec["supports"]["status"] == "supported"
    ok_fun = bool(lv.get("functions")) and lv["functions"] > 1
    ok_dec = fa.get("status") == "complete"
    rec["status"] = "supported" if (ok_load and ok_fun and ok_dec) else ("partial" if ok_load else "unsupported")
    print("  aaa", lv.get("functions"), lv.get("cpu"), "pdg", fa.get("status"), flush=True)
    doc[b] = rec
    out.write_text(json.dumps(doc, indent=1, default=str))
print("wrote", out)

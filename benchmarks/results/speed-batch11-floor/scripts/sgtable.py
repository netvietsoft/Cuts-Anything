"""usage: sgtable.py <dist json> <release json>: the summary table: feature, cell, target, dist median (min-max)
and verdict, plain release median and verdict."""
import json, sys
d, r = (json.load(open(p)) for p in sys.argv[1:3])
rk = {(x["feature"], x["cell"]): x for x in r["rows"]}
def num(v):
    return "n/a" if v is None else (f"{v:,.3g}" if isinstance(v, float) else str(v))
print("| Feature | Cell | Target | dist `f89b8302`, median (min-max), unit | verdict | release int8 `5db97b0a`, median | verdict |")
print("|---|---|---|---|---|---|---|")
for x in d["rows"]:
    y = rk.get((x["feature"], x["cell"])) or {}
    print(f"| {x['feature']} | {x['cell']} | {x['target']} | {num(x.get('median'))} ({num(x.get('min'))}-{num(x.get('max'))}) {x.get('unit') or ''} | "
          f"{x['verdict']} | {num(y.get('median'))} | {y.get('verdict', 'n/a')} |")
print()
print("dist conditions:", json.dumps(d["conditions"])[:600])
print("release conditions:", json.dumps(r["conditions"])[:600])

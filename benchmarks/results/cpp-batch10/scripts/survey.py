"""Survey: decompile class methods and slot functions, count resolved and unresolved virtual calls."""
import json, subprocess, sys
z, store, target = sys.argv[1:4]
limit = int(sys.argv[4]) if len(sys.argv) > 4 else 60
def run(*args):
    out = subprocess.run([z, *args, "--store", store], capture_output=True, text=True).stdout
    try:
        return json.loads(out)
    except Exception:
        return {}
listing = run("classes", target, "--limit", "500")
functions = []
for row in listing.get("classes", []):
    if row.get("inferred"):
        continue
    cls = run("class", target, row["name"], "--slot-limit", "64")
    c = cls.get("class", {})
    for m in c.get("methods", []) + c.get("constructors", []) + c.get("destructors", []):
        functions.append(m["address"])
    for t in c.get("vtables", []):
        functions += [s["target"] for s in t["slots"] if "target" in s]
seen = []
for f in functions:
    if f not in seen:
        seen.append(f)
resolved = unresolved = with_indirect = 0
examples = []
for f in seen[:limit]:
    d = run("decompile", target, f)
    c = d.get("classes") or {}
    r, u = len(c.get("virtual_calls", [])), len(c.get("unresolved", []))
    if c:
        with_indirect += 1
    resolved += r
    unresolved += u
    if r and len(examples) < 5:
        examples.append((f, [(x["name"], x["basis"], x["dynamic"]) for x in c["virtual_calls"][:3]]))
print("functions", min(len(seen), limit), "with_vcall_shapes", with_indirect, "resolved", resolved, "unresolved", unresolved)
for e in examples:
    print(e)

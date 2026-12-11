#!/usr/bin/env python3
"""analyze.py <results.tsv> [<mutations.tsv>]: flag slow, killed or crashed runs."""
import collections
import sys

rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip()]
labels = {}
if len(sys.argv) > 2:
    for l in open(sys.argv[2]):
        name, _, what = l.rstrip("\n").partition("\t")
        labels[name] = what
orig = {}
for name, stage, code, ms, status in rows:
    if name.endswith(".orig"):
        orig[(name[:-5], stage)] = int(ms)
flagged = []
stats = collections.Counter()
for name, stage, code, ms, status in rows:
    if name.endswith(".orig"):
        continue
    base = name.split(".m")[0]
    o = orig.get((base, stage), 0)
    ms = int(ms)
    budgeted = stage in ("prepare", "find_string")
    limit = max(4000, 2 * o + 1000) if budgeted else 2 * o + 2000
    reason = None
    if code == "137":
        reason = "killed at wall limit"
    elif "PANIC" in status:
        reason = "panic"
    elif code not in ("0", "1", "-"):
        reason = f"exit {code}"
    elif ms > limit:
        reason = f"slow: {ms} ms > {limit} (orig {o})"
    stats[(stage, status.split(":")[0])] += 1
    if reason:
        flagged.append((name, stage, reason, status, labels.get(name, "")))
for key, n in sorted(stats.items()):
    print("status", *key, n, sep="\t")
print(f"{len(rows)} rows, {len(flagged)} flagged")
for f in flagged:
    print(*f, sep="\t")

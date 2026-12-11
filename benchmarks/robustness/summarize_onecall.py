"""Summary of a run_onecall.py run.

    python3 -I summarize_onecall.py RESULTS.jsonl > onecall-summary.md

Per tool: calls by class (ok, unsupported, failed_explicit, preparing,
skipped, and the defect classes), median and largest wall seconds and reply
bytes; then every defect with its file and message, and the strata covered."""
import collections
import json
import statistics
import sys

DEFECTS = ("timeout", "crash", "panic", "oom", "unbounded_output", "bad_output", "failed_silent")
rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
by_tool = collections.defaultdict(list)
for r in rows:
    for c in r.get("calls", []):
        by_tool[c["tool"]].append((r, c))
classes = ["ok", "unsupported", "failed_explicit", "preparing", "skipped_file_limit", "file_limit", *DEFECTS]
print("Files: %d; outcome %s; strata %d" % (
    len(rows), dict(collections.Counter(r["outcome"] for r in rows)), len({r["stratum"] for r in rows})))
print("Largest server peak RSS: %.0f MiB; largest file wall: %.1f s\n" % (
    max((r.get("peak_rss_kib") or 0) for r in rows) / 1024, max((r.get("wall_s") or 0) for r in rows)))
print("| tool | calls | " + " | ".join(classes) + " | median s | max s | max bytes |")
print("| --- | ---: | " + " | ".join("---:" for _ in classes) + " | ---: | ---: | ---: |")
for tool, items in by_tool.items():
    count = collections.Counter(c.get("class") for _, c in items)
    secs = [c.get("s") or 0 for _, c in items]
    print("| %s | %d | %s | %.3f | %.2f | %d |" % (
        tool, len(items), " | ".join(str(count.get(k, 0)) for k in classes), statistics.median(secs), max(secs),
        max((c.get("bytes") or 0) for _, c in items)))
print("\nDefects:")
n = 0
for tool, items in by_tool.items():
    for r, c in items:
        if c.get("class") in DEFECTS:
            n += 1
            print("- id %d (%s, %s): %s %s: %s" % (r["id"], r["stratum"], r.get("arch"), tool, c["class"],
                                                    (c.get("message") or "").replace("\n", " ")[:300]))
if not n:
    print("- none")
print("\nExplicit refusals (unsupported / failed_explicit), distinct messages per tool:")
for tool, items in by_tool.items():
    msgs = collections.Counter((c.get("class"), (c.get("message") or "")[:150]) for _, c in items
                               if c.get("class") in ("unsupported", "failed_explicit"))
    for (cls, msg), k in msgs.most_common(4):
        print("- %s %s x%d: %s" % (tool, cls, k, msg))

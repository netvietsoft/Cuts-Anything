"""Summarize robustness runs into benchmarks/results/robustness-1/ (stdlib only).

    python3 -I summarize.py MANIFEST.json DEST_DIR DEFECTS.json RESULTS-before.jsonl [RESULTS-after.jsonl]

Writes DEST_DIR/manifest.json (paths, sizes, hashes and reasons; no file
contents), DEST_DIR/results.json (the last run, per file, with per-step
numbers), DEST_DIR/results-before.json when two runs are given, and
DEST_DIR/summary.md. DEFECTS.json is the hand-written triage list
({"conditions": {...}, "defects": [...]}) that summary.md reproduces."""
import json
import os
import re
import sys
from collections import Counter, defaultdict

BAD = ("crash", "panic", "oom", "timeout", "hang", "unbounded_output", "bad_output", "failed_silent",
       "silent_problem", "runner_error", "mcp_crash", "mcp_panic", "mcp_timeout", "mcp_oom")


def load(path):
    rows = {}
    for line in open(path):
        line = line.strip()
        if line:
            r = json.loads(line)
            rows[r["id"]] = r
    return rows


def table(rows, key, title):
    counts = defaultdict(Counter)
    for r in rows:
        counts[key(r)][r["outcome"]] += 1
    outcomes = sorted({o for c in counts.values() for o in c})
    out = [f"### {title}", "", "| %s | files | %s |" % (title.split(" by ")[-1], " | ".join(outcomes)),
           "| --- | ---: | %s |" % " | ".join("---:" for _ in outcomes)]
    for k in sorted(counts, key=lambda x: str(x)):
        c = counts[k]
        out.append("| %s | %d | %s |" % (k, sum(c.values()), " | ".join(str(c.get(o, "")) for o in outcomes)))
    return out + [""]


def mib(kib):
    return "%.1f" % ((kib or 0) / 1024)


def main():
    man_path, dest, defects_path, *runs = sys.argv[1:]
    os.makedirs(dest, exist_ok=True)
    manifest = json.load(open(man_path))["files"]
    by_id = {e["id"]: e for e in manifest}
    slim = [{k: e.get(k) for k in ("id", "stratum", "producer", "reason", "source_path", "size", "size_class",
                                   "sha256", "format", "arch", "features", "header", "select")} for e in manifest]
    json.dump({"count": len(slim), "note": "files were copied read-only into the WSL work directory; "
               "no file contents are stored here", "files": slim}, open(os.path.join(dest, "manifest.json"), "w"),
              indent=1)
    loaded = [load(p) for p in runs]
    last = loaded[-1]

    def slim_run(run):
        # The command lines are the same for every file (see run_sweep.py).
        out = []
        for i in sorted(run):
            r = dict(run[i])
            r["steps"] = {k: {kk: vv for kk, vv in v.items() if kk != "argv"}
                          for k, v in (r.get("steps") or {}).items()}
            out.append(r)
        return out

    json.dump(slim_run(last), open(os.path.join(dest, "results.json"), "w"), separators=(",", ":"))
    if len(loaded) > 1:
        json.dump(slim_run(loaded[0]), open(os.path.join(dest, "results-before.json"), "w"),
                  separators=(",", ":"))
    triage = json.load(open(defects_path))
    rows = [last[i] for i in sorted(last)]
    for r in rows:
        e = by_id.get(r["id"], {})
        r.setdefault("format", e.get("format"))
        r.setdefault("arch", e.get("arch"))
        r.setdefault("size_class", e.get("size_class"))
        r.setdefault("size", e.get("size"))
    md = ["# " + triage.get("title", "Robustness sweep 1"), ""]
    cond = triage.get("conditions", {})
    md += ["## Conditions", ""] + ["- %s: %s" % (k, v) for k, v in cond.items()] + [""]
    strata = Counter(e["stratum"] for e in manifest)
    md += ["## Corpus", "", "%d distinct inputs (%d strata). Per stratum:" % (len(manifest), len(strata)), "",
           "| stratum | files | producer | why |", "| --- | ---: | --- | --- |"]
    seen = set()
    reasons = defaultdict(set)
    for e in manifest:
        reasons[e["stratum"]].add(e.get("reason"))
    for e in manifest:
        if e["stratum"] in seen:
            continue
        seen.add(e["stratum"])
        why = e.get("reason") if len(reasons[e["stratum"]]) == 1 else \
            "%d different reasons, one per file (manifest.json)" % len(reasons[e["stratum"]])
        md.append("| %s | %d | %s | %s |" % (e["stratum"], strata[e["stratum"]], e.get("producer"), why))
    md.append("")

    def outcome_block(rows, name):
        out = ["## Outcomes: %s run (%d files)" % (name, len(rows)), ""]
        tot = Counter(r["outcome"] for r in rows)
        out += ["Totals: " + ", ".join("%s %d" % kv for kv in sorted(tot.items())), ""]
        bad = [r for r in rows if r["outcome"] in BAD or r.get("problems")]
        out += ["Files with a defect class outcome or a silent-problem check: %d" % len(bad), ""]
        return out, bad

    for idx, run in enumerate(loaded):
        name = "before fixes" if idx == 0 and len(loaded) > 1 else "final"
        rws = [run[i] for i in sorted(run)]
        for r in rws:
            e = by_id.get(r["id"], {})
            r.setdefault("format", e.get("format"))
            r.setdefault("arch", e.get("arch"))
            r.setdefault("size_class", e.get("size_class"))
        block, bad = outcome_block(rws, name)
        md += block
        if bad:
            md += ["| id | stratum | outcome | problems / message |", "| ---: | --- | --- | --- |"]
            for r in bad:
                msg = "; ".join(r.get("problems") or [])
                if not msg:
                    for s, v in (r.get("steps") or {}).items():
                        if v.get("class") not in ("ok", "failed_explicit", "unsupported"):
                            msg = "%s: %s %s" % (s, v.get("class"), (v.get("message") or "")[:160])
                            break
                md.append("| %d | %s | %s | %s |" % (r["id"], r.get("stratum"), r["outcome"],
                                                      msg.replace("|", "/").replace("\n", " ")[:300]))
            md.append("")
    # Every refused input must say why: an unsupported or failed_explicit
    # file with no discovery warning and no step message is a silent refusal.
    def explicit_state(r):
        for w in r.get("discovery_warnings") or []:
            if str(w).strip():
                return str(w)
        for v in (r.get("steps") or {}).values():
            if v.get("class") != "ok" and str(v.get("message") or "").strip():
                return str(v["message"])
        return ""

    refused = [r for r in rows if r["outcome"] in ("unsupported", "failed_explicit")]
    mute = [r for r in refused if not explicit_state(r)]
    md += ["## Explicit states of refused inputs (final run)", "",
           "%d files ended unsupported or failed_explicit; %d of them carry no discovery warning and no step "
           "message%s" % (len(refused), len(mute), ": " + ", ".join(str(r["id"]) for r in mute) if mute else "."),
           ""]
    md += ["## Final run by class", ""]
    md += table(rows, lambda r: r.get("format"), "Outcomes by format")
    md += table(rows, lambda r: r.get("arch"), "Outcomes by architecture")
    md += table(rows, lambda r: r.get("size_class"), "Outcomes by size class")
    md += table(rows, lambda r: r.get("stratum"), "Outcomes by stratum")
    ran = [r for r in rows if r.get("wall_s") is not None]
    md += ["## Slowest 20 files (final run, one worker thread, one pinned CPU)", "",
           "| id | stratum | size | outcome | wall s | CPU s | peak RSS MiB | functions | sweep stop |",
           "| ---: | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |"]
    for r in sorted(ran, key=lambda r: -r["wall_s"])[:20]:
        md.append("| %d | %s | %d | %s | %.1f | %.1f | %s | %s | %s |" % (
            r["id"], r["stratum"], r.get("size") or 0, r["outcome"], r["wall_s"], r.get("cpu_s") or 0,
            mib(r.get("peak_rss_kib")), (r.get("sweep") or {}).get("candidate_count"),
            (r.get("run_report") or {}).get("stop_reason")))
    md += ["", "## Largest peak RSS 20 files (final run)", "",
           "| id | stratum | size | outcome | peak RSS MiB | step | wall s | functions |",
           "| ---: | --- | ---: | --- | ---: | --- | ---: | ---: |"]
    for r in sorted(ran, key=lambda r: -(r.get("peak_rss_kib") or 0))[:20]:
        step = max((r.get("steps") or {}).items(), key=lambda kv: kv[1].get("peak_rss_kib") or 0,
                   default=("-", {}))[0]
        md.append("| %d | %s | %d | %s | %s | %s | %.1f | %s |" % (
            r["id"], r["stratum"], r.get("size") or 0, r["outcome"], mib(r.get("peak_rss_kib")), step,
            r["wall_s"], (r.get("sweep") or {}).get("candidate_count")))
    mcp = [r for r in rows if r.get("mcp")]
    md += ["", "## MCP subset (%d files)" % len(mcp), "",
           "Outcomes: " + ", ".join("%s %d" % kv for kv in sorted(Counter(r["mcp"].get("class") for r in mcp).items())),
           "", "Sweep job end states: " + ", ".join("%s %d" % kv for kv in sorted(
               Counter(str(r["mcp"].get("sweep_status")) for r in mcp).items())), ""]
    partial = Counter()
    for r in rows:
        # Counts and addresses vary per file (object layouts report them).
        for w in {re.sub(r"0x[0-9a-f]+|\d+", "N", w)[:240] for w in r.get("discovery_warnings") or []}:
            partial[w] += 1
    md += ["## Partial causes (final run, files reporting each discovery warning)", "",
           "| warning | files |", "| --- | ---: |"] + ["| %s | %d |" % (w, n) for w, n in partial.most_common(25)] + [""]
    tot = Counter()
    for r in rows:
        for k in ("complete", "partial", "unsupported", "failed", "pending"):
            tot[k] += (r.get("sweep") or {}).get(k) or 0
    md += ["Function results over all swept files: " + ", ".join("%s %d" % kv for kv in tot.items()), ""]
    if triage.get("comparison"):
        md += ["## Comparison with the previous sweep", ""] + ["- %s" % x for x in triage["comparison"]] + [""]
    md += ["## Defects found and their fixes", ""]
    for d in triage.get("defects", []):
        md += ["### %s" % d["title"], ""] + ["- %s: %s" % (k, v) for k, v in d.items() if k != "title"] + [""]
    if triage.get("open"):
        md += ["## Left open (documented)", ""] + ["- %s" % x for x in triage["open"]] + [""]
    open(os.path.join(dest, "summary.md"), "w").write("\n".join(md) + "\n")
    print("wrote", dest)


if __name__ == "__main__":
    main()

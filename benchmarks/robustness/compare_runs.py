"""Before/after comparison of two robustness runs over the same manifest.

    python3 -I compare_runs.py BEFORE_results.json AFTER_results.jsonl MANIFEST.json \
        [AFTER_independent_counts.json] > comparison.md

BEFORE is a committed results.json (a JSON list, benchmarks/results/robustness-N),
AFTER a run_sweep.py JSON-lines file. Prints outcome totals, the outcome
transition matrix, every file whose outcome changed with its new explicit
message, the relocatable objects (kernel modules, AArch64 objects) with
their function counts against the independent ELF symbol floor, and the
new state of every file that was failed_explicit before."""
import json
import sys
from collections import Counter

BAD = ("crash", "panic", "oom", "timeout", "hang", "unbounded_output", "bad_output", "failed_silent",
       "silent_problem", "runner_error", "mcp_crash", "mcp_panic", "mcp_timeout", "mcp_oom")


def load_after(path):
    rows = {}
    for line in open(path):
        if line.strip():
            r = json.loads(line)
            rows[r["id"]] = r
    return rows


def message(r):
    """The explicit state a file ended with: the first discovery warning that
    is not a layout note, else the first refusing step's message."""
    warnings = r.get("discovery_warnings") or []
    layout_notes = ("laid out by cuts", "imports of this layout", "cuts synthesized")
    for w in warnings:
        if not any(note in w for note in layout_notes):
            return w
    if warnings:
        return warnings[0]
    for name, step in (r.get("steps") or {}).items():
        if step.get("class") not in ("ok",):
            text = step.get("message") or ""
            try:
                doc = json.loads(text)
                text = "; ".join((doc.get("discovery_warnings") or [])[:1]) or doc.get("message") or text
            except (ValueError, AttributeError):
                pass
            return "%s: %s" % (name, text)
    return ""


def cell(text, n=220):
    return str(text).replace("|", "/").replace("\n", " ")[:n]


def main():
    before = {r["id"]: r for r in json.load(open(sys.argv[1]))}
    after = load_after(sys.argv[2])
    manifest = {e["id"]: e for e in json.load(open(sys.argv[3]))["files"]}
    floors = {}
    if len(sys.argv) > 4:
        floors = {x["id"]: x for x in json.load(open(sys.argv[4]))}
    ids = sorted(set(before) | set(after))
    out = ["| outcome | before | after |", "| --- | ---: | ---: |"]
    tb = Counter(before[i]["outcome"] for i in before)
    ta = Counter(after[i]["outcome"] for i in after)
    for k in sorted(set(tb) | set(ta)):
        out.append("| %s | %d | %d |" % (k, tb.get(k, 0), ta.get(k, 0)))
    out.append("| total | %d | %d |" % (len(before), len(after)))
    bad = [i for i in after if after[i]["outcome"] in BAD or after[i].get("problems")]
    out += ["", "Files with a defect class outcome (crash, panic, oom, timeout, unbounded or bad output, silent "
            "failure, runner error) or a silent-problem check after: %d" % len(bad), ""]
    for i in bad:
        r = after[i]
        out.append("- id %d (%s): %s %s" % (i, r.get("stratum"), r["outcome"], cell("; ".join(r.get("problems") or []))))
    if bad:
        out.append("")
    trans = Counter((before.get(i, {}).get("outcome"), after.get(i, {}).get("outcome")) for i in ids)
    out += ["### Outcome transitions", "", "| before | after | files |", "| --- | --- | ---: |"]
    for (b, a), n in sorted(trans.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        out.append("| %s | %s | %d |" % (b, a, n))
    out += ["", "### Files whose outcome changed", "",
            "| id | stratum | before | after | candidates | explicit state after |", "| ---: | --- | --- | --- | ---: | --- |"]
    for i in ids:
        b, a = before.get(i, {}), after.get(i, {})
        if b.get("outcome") != a.get("outcome"):
            out.append("| %d | %s | %s | %s | %s | %s |" % (
                i, a.get("stratum") or b.get("stratum"), b.get("outcome"), a.get("outcome"),
                (a.get("sweep") or {}).get("candidate_count"), cell(message(a))))
    out += ["", "### Relocatable objects", "",
            "Function counts: cuts's swept candidates (complete/partial) against the STT_FUNC symbols the "
            "object's symbol table defines (distinct section and offset; independent_counts.py). Distribution "
            "kernel modules keep only a few symbols, so most of their functions are found from code.", "",
            "| id | file | outcome | candidates | complete | partial | failed | STT_FUNC floor | wall s | CPU s |",
            "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for i in ids:
        e = manifest.get(i, {})
        a = after.get(i, {})
        rel = e.get("stratum") == "linux-kernel-module" or (
            e.get("stratum") == "aarch64-elf-bench" and before.get(i, {}).get("outcome") == "unsupported")
        if not rel:
            continue
        s = a.get("sweep") or {}
        out.append("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            i, cell((e.get("source_path") or "").rsplit("/", 1)[-1], 60), a.get("outcome"), s.get("candidate_count"),
            s.get("complete"), s.get("partial"), s.get("failed"), (floors.get(i) or {}).get("floor"),
            a.get("wall_s"), a.get("cpu_s")))
    out += ["", "### Every input that was failed_explicit before", "",
            "| id | stratum | after | explicit state after |", "| ---: | --- | --- | --- |"]
    for i in ids:
        if before.get(i, {}).get("outcome") == "failed_explicit":
            a = after.get(i, {})
            out.append("| %d | %s | %s | %s |" % (i, a.get("stratum"), a.get("outcome"), cell(message(a), 400)))
    print("\n".join(out))


if __name__ == "__main__":
    main()

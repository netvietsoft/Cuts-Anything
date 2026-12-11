"""Compare two fast gate summaries row by row.

Standard library only. Both summaries score against the same published
baselines, so their `values_now` are comparable. Prints every Borer-gate row
whose zword value, winner or status differs between the reference summary
and the new one, the speed guard rows of both, and the correctness facts
whose zword value differs.

usage: gate_diff.py <reference fast-gate-summary.json> <new fast-gate-summary.json>
"""
import json
import sys


def rows(summary):
    return {" / ".join(row["key"]): row for row in summary["gate"]["rows"]}


def facts(summary):
    out = {}
    for name in ("zword_changed", "competitor_changed", "other_changed"):
        for fact in summary["gate"]["facts"].get(name, []):
            out[fact["fact"]] = fact.get("now")
    return out


def main():
    reference, new = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:3])
    print("verdict: %s -> %s" % (reference["verdict"], new["verdict"]))
    print("winners of the non-timing rows, reference: %s" % reference["gate"]["tally_now"])
    print("winners of the non-timing rows, new:       %s" % new["gate"]["tally_now"])
    old_rows, new_rows = rows(reference), rows(new)
    changed = []
    for key, row in new_rows.items():
        old = old_rows.get(key)
        if old is None:
            changed.append((key, "absent", row["values_now"].get("zword"), "", row["winner_now"], "", row["status"]))
        elif (row["values_now"].get("zword"), row["winner_now"], row["status"]) != (
                old["values_now"].get("zword"), old["winner_now"], old["status"]):
            changed.append((key, old["values_now"].get("zword"), row["values_now"].get("zword"),
                            old["winner_now"], row["winner_now"], old["status"], row["status"]))
    for key, old in old_rows.items():
        if key not in new_rows:
            changed.append((key, old["values_now"].get("zword"), "absent", old["winner_now"], "", old["status"], ""))
    print("\nrows whose zword value, winner or status differs: %d of %d" % (len(changed), len(new_rows)))
    print("\n| row | zword reference | zword new | winner reference | winner new | status reference | status new |")
    print("|---|---:|---:|---|---|---|---|")
    for item in changed:
        print("| %s | %s | %s | %s | %s | %s | %s |" % item)

    print("\nspeed guard: one-worker sweep, user-mode instructions and peak RSS")
    print("\n| binary | instructions reference | instructions new | change | peak RSS reference (KiB) | peak RSS new (KiB) | change |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    old_speed = {row["binary"]: row for row in reference["speed"]["rows"]}
    for row in new["speed"]["rows"]:
        old = old_speed.get(row["binary"])
        if not old or not old.get("instructions") or not row.get("instructions"):
            print("| %s | not measured | | | | | |" % row["binary"])
            continue
        print("| %s | %d | %d | %+.2f%% | %d | %d | %+.2f%% |" % (
            row["binary"], old["instructions"], row["instructions"],
            100.0 * (row["instructions"] - old["instructions"]) / old["instructions"],
            old["peak_rss_kib"], row["peak_rss_kib"],
            100.0 * (row["peak_rss_kib"] - old["peak_rss_kib"]) / old["peak_rss_kib"]))

    old_facts, new_facts = facts(reference), facts(new)
    differing = sorted(key for key in set(old_facts) | set(new_facts) if old_facts.get(key) != new_facts.get(key))
    print("\ncorrectness facts: compared %d / %d, equal to the published baseline %d / %d" % (
        reference["gate"]["facts"]["compared"], new["gate"]["facts"]["compared"],
        reference["gate"]["facts"]["equal"], new["gate"]["facts"]["equal"]))
    print("facts whose value differs between the two runs: %d" % len(differing))
    for key in differing[:80]:
        print("  %s: %s -> %s" % (key, old_facts.get(key, "(as published)"), new_facts.get(key, "(as published)")))


if __name__ == "__main__":
    main()

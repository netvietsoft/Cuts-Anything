"""Tables for the review-fix section of NOTES.md: partial functions before and
after the fixes, and where every change of status comes from.

Standard library only. For each PE given it reads the per-function rows
written by the ignored test
`analysis::pe_seh::tests::exception_evidence_of_a_stored_sweep`:
  <before dir>/rows-<before tag>-<name>.jsonl   the sweep before the fixes,
  <after dir>/rows-<after tag>-<name>.jsonl     the sweep after them,
  <after dir>/rows-noeh-<name>.jsonl            the control (no exception metadata read).

usage: review_tables.py <before dir> <before tag> <after dir> <after tag> <pe file>...
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eh_report as r  # noqa: E402


def short(warning):
    warning = r.reason_group(warning).replace("Windows exception metadata: ", "")
    if "is not identified" in warning and "this code is" not in warning:
        return "handler not identified: " + warning.split("is not identified (", 1)[1].split("); expected", 1)[0][:160]
    return warning


def main():
    before_dir, before_tag, after_dir, after_tag = sys.argv[1:5]
    files = sys.argv[5:]
    data = collections.OrderedDict()
    for path in files:
        name = os.path.basename(path)
        data[name] = (
            r.load(os.path.join(before_dir, "rows-%s-%s.jsonl" % (before_tag, name))),
            r.load(os.path.join(after_dir, "rows-%s-%s.jsonl" % (after_tag, name))),
            r.load(os.path.join(after_dir, "rows-noeh-%s.jsonl" % name)),
        )

    def partial(rows):
        return sum(row["status"] == "partial" for row in rows.values())

    print("### Partial functions before and after the fixes\n")
    print("| Binary | Functions | Control: no exception metadata read | Before the fixes | After the fixes | Change | "
          "complete to partial | partial to complete | After minus control |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, (before, after, control) in data.items():
        worse = sum(1 for address, row in after.items()
                    if row["status"] == "partial" and before.get(address, {}).get("status") == "complete")
        better = sum(1 for address, row in after.items()
                     if row["status"] == "complete" and before.get(address, {}).get("status") == "partial")
        print("| %s | %d | %d | %d | %d | %+d | %d | %d | %d |" % (
            name, len(after), partial(control), partial(before), partial(after),
            partial(after) - partial(before), worse, better, partial(after) - partial(control)))

    print("\n### Functions that were complete before the fixes and are partial after, by the warnings they now carry\n")
    groups = collections.OrderedDict()
    for name, (before, after, _) in data.items():
        for address, row in after.items():
            if row["status"] == "partial" and before.get(address, {}).get("status") == "complete":
                key = " + ".join(sorted({short(w) for w in row.get("warnings", [])})) or "(no Windows exception warning)"
                groups.setdefault(key, collections.Counter())[name] += 1
    print("| Warnings | " + " | ".join(data) + " |")
    print("|---|" + "---:|" * len(data))
    for key, counter in sorted(groups.items(), key=lambda item: -sum(item[1].values())):
        print("| %s | %s |" % (key, " | ".join(str(counter.get(name, 0)) for name in data)))

    print("\n### After the fixes: functions partial for exception metadata alone (complete in the control), by the warnings they carry\n")
    groups = collections.OrderedDict()
    totals = collections.Counter()
    for name, (_, after, control) in data.items():
        for address, row in after.items():
            old = control.get(address)
            if row["status"] == "partial" and old and old["status"] == "complete":
                key = " + ".join(sorted({short(w) for w in row.get("warnings", [])})) or "(no Windows exception warning)"
                groups.setdefault(key, collections.Counter())[name] += 1
                totals[name] += 1
    print("| Warnings | " + " | ".join(data) + " |")
    print("|---|" + "---:|" * len(data))
    for key, counter in sorted(groups.items(), key=lambda item: -sum(item[1].values())):
        print("| %s | %s |" % (key, " | ".join(str(counter.get(name, 0)) for name in data)))
    print("| **Total** | %s |" % " | ".join("**%d**" % totals[name] for name in data))
    regained = {name: sum(1 for address, row in entry[1].items()
                          if row["status"] == "complete" and entry[2].get(address, {}).get("status") == "partial")
                for name, entry in data.items()}
    print("\nComplete after the fixes but partial in the control: %s" % regained)

    print("\n### After the fixes: functions by what their handler's identification rests on\n")
    print("Every function a handler covers carries one provenance warning. A function counts once in every row "
          "whose basis its handler uses. Each cell is complete / partial functions. If a basis is not accepted, "
          "the complete functions of its row become partial.\n")
    print("| Basis | " + " | ".join(data) + " |")
    print("|---|" + "---:|" * len(data))
    for label, needle in r.BASES:
        cells = []
        for _, after, _ in data.values():
            hits = [row for row in after.values() if needle in (row.get("provenance") or "")]
            cells.append("%d / %d" % (sum(row["status"] == "complete" for row in hits),
                                      sum(row["status"] == "partial" for row in hits)))
        if any(cell != "0 / 0" for cell in cells):
            print("| %s | %s |" % (label, " | ".join(cells)))
    cells = []
    for _, after, _ in data.values():
        hits = [row for row in after.values() if row.get("provenance")]
        cells.append("%d / %d" % (sum(row["status"] == "complete" for row in hits),
                                  sum(row["status"] == "partial" for row in hits)))
    print("| any handler provenance warning | %s |" % " | ".join(cells))

    print("\n### After the fixes: functions with exception evidence, by handler kind\n")
    kinds = ["gs_cookie_check", "c_scope", "fh3_catch", "fh4"]
    print("| Binary | " + " | ".join(kinds) + " | provenance note only | handler not identified | "
          "unwind information or data not read | fragment or inner entry of an owner with a continuation |")
    print("|---|" + "---:|" * (len(kinds) + 4))
    for name, (_, after, _) in data.items():
        counter = collections.Counter(row.get("kind") for row in after.values() if "kind" in row)
        note_only = sum(1 for row in after.values() if row.get("provenance") and "kind" not in row)
        warnings = [row.get("warnings", []) for row in after.values()]
        unidentified = sum(any("is not identified" in w and "this code is" not in w for w in ws) for ws in warnings)
        inner = sum(any("this code is" in w for w in ws) for ws in warnings)
        unread = sum(any(w.startswith("Windows exception metadata:") and "is not identified" not in w
                         and "this code is" not in w for w in ws) for ws in warnings)
        print("| %s | %s | %d | %d | %d | %d |" % (
            name, " | ".join(str(counter.get(kind, 0)) for kind in kinds), note_only, unidentified, unread, inner))


if __name__ == "__main__":
    main()

"""The tables of NOTES.md, from the per-function rows of three sweeps per binary.

Standard library only. For each PE given it reads
  <base dir>/rows-<name>.jsonl     the starting commit's sweep,
  <dir>/rows-noeh-<name>.jsonl     the control (no exception metadata read),
  <dir>/rows-<tag>-<name>.jsonl    the sweep after the change,
each written by the ignored test
`analysis::pe_seh::tests::exception_evidence_of_a_stored_sweep`.

usage: notes_tables.py <base dir> <dir> <tag> <pe file>...
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eh_report as r  # noqa: E402


def short(warning):
    warning = r.reason_group(warning).replace("Windows exception metadata: ", "")
    if "is not identified" in warning:
        return "handler not identified"
    return warning


def main():
    base_dir, directory, tag = sys.argv[1:4]
    files = sys.argv[4:]
    data = {}
    for path in files:
        name = os.path.basename(path)
        data[name] = (
            r.image_base(path),
            r.load(os.path.join(base_dir, "rows-%s.jsonl" % name)),
            r.load(os.path.join(directory, "rows-noeh-%s.jsonl" % name)),
            r.load(os.path.join(directory, "rows-%s-%s.jsonl" % (tag, name))),
        )

    def partial(rows):
        return sum(row["status"] == "partial" for row in rows.values())

    print("### Partial functions\n")
    print("| Binary | Functions | Starting commit | Control: no exception metadata read | After | After minus control |")
    print("|---|---:|---:|---:|---:|---:|")
    for name, (_, before, control, after) in data.items():
        print("| %s | %d | %d | %d | %d | %d |" % (
            name, len(after), partial(before), partial(control), partial(after), partial(after) - partial(control)))

    for label, pick in (("Starting commit", 1), ("After", 3)):
        print("\n### %s: partial functions that carry a Windows exception warning, by warning\n" % label)
        groups = collections.OrderedDict()
        for name, entry in data.items():
            for row in entry[pick].values():
                if row["status"] == "partial":
                    for warning in {short(w) for w in row.get("warnings", [])}:
                        groups.setdefault(warning, collections.Counter())[name] += 1
        print("| Warning | " + " | ".join(data) + " |")
        print("|---|" + "---:|" * len(data))
        for warning, counter in sorted(groups.items(), key=lambda item: -sum(item[1].values())):
            print("| %s | %s |" % (warning, " | ".join(str(counter.get(name, 0)) for name in data)))

    print("\n### After: functions partial for exception metadata alone (complete in the control), by the warnings they carry\n")
    groups = collections.OrderedDict()
    totals = collections.Counter()
    for name, (_, _, control, after) in data.items():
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
    regained = {name: sum(1 for address, row in entry[3].items()
                          if row["status"] == "complete" and entry[2].get(address, {}).get("status") == "partial")
                for name, entry in data.items()}
    print("\nComplete after but partial in the control: %s" % regained)

    print("\n### After: functions with exception evidence, by handler kind\n")
    kinds = ["gs_cookie_check", "c_scope", "fh3_catch", "fh4"]
    print("| Binary | " + " | ".join(kinds) + " | handler not identified | data does not decode |")
    print("|---|" + "---:|" * (len(kinds) + 2))
    for name, (_, _, _, after) in data.items():
        counter = collections.Counter(row.get("kind") for row in after.values() if "kind" in row)
        unidentified = sum(any("is not identified" in w for w in row.get("warnings", [])) for row in after.values())
        undecoded = sum(any(w.startswith("Windows exception metadata:") and "is not identified" not in w
                            for w in row.get("warnings", [])) for row in after.values())
        print("| %s | %s | %d | %d |" % (name, " | ".join(str(counter.get(kind, 0)) for kind in kinds), unidentified, undecoded))

    print("\n### After: complete functions by what their handler's identification rests on\n")
    print("A function counts once in every row whose basis its handler uses. "
          "If a basis is not accepted, the complete functions of its row become partial.\n")
    print("| Basis | " + " | ".join(data) + " |")
    print("|---|" + "---:|" * len(data))
    for label, needle in r.BASES:
        counts = [sum(1 for row in entry[3].values()
                      if row["status"] == "complete" and needle in (row.get("provenance") or ""))
                  for entry in data.values()]
        if any(counts):
            print("| %s | %s |" % (label, " | ".join(str(count) for count in counts)))
    print("| any handler provenance warning | %s |" % " | ".join(
        str(sum(1 for row in entry[3].values() if row["status"] == "complete" and row.get("provenance")))
        for entry in data.values()))

    print("\n### After: complete functions that name a callback outside the owner\n")
    print("These are complete because every callback is accounted for. Under the earlier rule "
          "(any FH4 owner, and any owner with a `__finally` callback, is partial) they would be partial.\n")
    print("| Binary | Complete with FH4 evidence | ...of those, with at least one unwind action | "
          "Complete C scope owners with a `__finally` callback | Complete with FH3 evidence | Sum |")
    print("|---|---:|---:|---:|---:|---:|")
    for name, (_, _, _, after) in data.items():
        done = [row for row in after.values() if row["status"] == "complete" and "kind" in row]
        fh4 = [row for row in done if row["kind"] == "fh4"]
        finally_only = [row for row in done if row["kind"] == "c_scope" and row.get("terminations")]
        fh3 = [row for row in done if row["kind"] == "fh3_catch"]
        print("| %s | %d | %d | %d | %d | %d |" % (
            name, len(fh4), sum(bool(row.get("unwind_actions")) for row in fh4), len(finally_only), len(fh3),
            len(fh4) + len(finally_only) + len(fh3)))

    print("\n### After: continuations and callbacks\n")
    print("| Binary | Functions with a continuation inside the owner | Continuation addresses | Detached blocks decoded | "
          "...detached traversal complete (functions) | `__finally` callbacks | ...complete functions | Filter funclets | ...complete | "
          "Unwind actions | ...complete functions | ...decoded veneers | ...other | Catch funclets | ...complete |")
    print("|---|" + "---:|" * 14)
    for name, (base, _, _, after) in data.items():
        stats = collections.Counter()

        def state(address):
            row = after.get(address)
            return None if row is None else row["status"]

        for row in after.values():
            if "kind" not in row:
                continue
            continuations = row.get("continuations", [])
            stats["owners"] += bool(continuations)
            stats["addresses"] += len(continuations)
            stats["blocks"] += row.get("detached_blocks", 0) if continuations else 0
            traversal_failed = any("traversal" in w or "graph limits" in w or w.startswith("Windows exception continuation: ")
                                   for w in row.get("warnings", []))
            stats["traversed"] += bool(continuations) and not traversal_failed
            for key, addresses in (("finally", row.get("terminations", [])),
                                   ("filter", [base + rva for rva in row.get("filters", [])]),
                                   ("catch", row.get("catch_functions", []))):
                for address in addresses:
                    stats[key] += 1
                    stats[key + "_complete"] += state(address) == "complete"
            for address, body_end in row.get("unwind_actions", []):
                stats["unwind"] += 1
                if body_end is not None:
                    stats["unwind_veneer"] += 1
                elif state(address) == "complete":
                    stats["unwind_complete"] += 1
                else:
                    stats["unwind_other"] += 1
        print("| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |" % (
            name, stats["owners"], stats["addresses"], stats["blocks"], stats["traversed"],
            stats["finally"], stats["finally_complete"], stats["filter"], stats["filter_complete"],
            stats["unwind"], stats["unwind_complete"], stats["unwind_veneer"], stats["unwind_other"],
            stats["catch"], stats["catch_complete"]))


if __name__ == "__main__":
    main()

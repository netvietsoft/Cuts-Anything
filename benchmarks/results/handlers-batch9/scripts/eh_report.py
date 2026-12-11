"""Tabulate the Windows exception evidence of a stored sweep.

Standard library only. Reads the JSON rows written by the ignored test
`analysis::pe_seh::tests::exception_evidence_of_a_stored_sweep` (one row per
function of a sweep) for a sweep made before and one made after, and the PE
file for its image base.

usage: eh_report.py <pe file> <before.jsonl> <after.jsonl> [<control.jsonl>]

The control is a sweep by a build with Windows exception recovery switched
off (no handler read, no function flagged for one). With it the report
lists the functions that are partial for exception metadata alone.
"""
import collections
import json
import re
import struct
import sys


def image_base(path):
    data = open(path, "rb").read(4096)
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    return struct.unpack_from("<Q", data, pe + 24 + 24)[0]


def load(path):
    rows = {}
    for line in open(path, encoding="utf-8"):
        if line.strip():
            row = json.loads(line)
            rows[row["address"]] = row
    return rows


def reason_group(warning):
    """One group per reason: callback addresses differ per function, handler addresses do not."""
    warning = re.sub(r"callback at 0x[0-9a-f]+", "callback at <address>", warning)
    warning = re.sub(r"\(\d+ such callbacks\)", "(N such callbacks)", warning)
    warning = re.sub(r"Windows exception continuation: .*", "Windows exception continuation: <a warning of the detached traversal>", warning)
    warning = re.sub(r"lies inside its owner 0x[0-9a-f]+\.\.0x[0-9a-f]+ or a fragment chained to it", "lies inside its owner or a fragment chained to it", warning)
    # A reason about a row, a fragment or an inner entry names addresses that
    # differ per function. An unidentified handler is one reason per handler.
    if warning.startswith("Windows exception metadata:") and (
            "is not identified" not in warning or "this code is" in warning):
        warning = re.sub(r"0x[0-9a-f]+", "<address>", warning)
    return warning


# What a handler's identification rests on, by a phrase of its provenance text.
BASES = (
    ("import name (observed metadata, code in another module)", "the import "),
    ("own export name and a scan of its code for the dispatcher's shape", "this image's own export"),
    ("code: every path continues the search", "identified by its code"),
    ("code: cookie wrapper in front of a named handler", "a cookie wrapper, by its code"),
    ("failure report ends in int 0x29 on every path (proved)", "ends in int 0x29 on every path"),
    ("failure report: assumes named system imports behave as documented", "assuming the named system imports"),
    ("failure report: assumes own exports are the system routines they are named after", "assuming the own exports"),
    ("bytes equal an audited statically linked runtime body", "statically linked runtime body"),
    ("the code is a chained fragment or an inner entry of the owner", "this code is "),
)


def table(title, counter, limit=40):
    print("\n" + title)
    for key, value in sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:limit]:
        print("%8d  %s" % (value, key))


def summarize(rows, label):
    statuses = collections.Counter(row["status"] for row in rows.values())
    graph = collections.Counter(row.get("graph_status", "none") for row in rows.values())
    print("%s: %d functions; result status %s; graph status %s" % (label, len(rows), dict(statuses), dict(graph)))
    return statuses


def main():
    base = image_base(sys.argv[1])
    before, after = load(sys.argv[2]), load(sys.argv[3])
    summarize(before, "before")
    summarize(after, "after")

    for label, rows in (("before", before), ("after", after)):
        reasons = collections.Counter()
        sole = collections.Counter()
        flagged = 0
        for row in rows.values():
            if row["status"] != "partial":
                continue
            groups = {reason_group(w) for w in row.get("warnings", [])}
            flagged += bool(groups)
            for group in groups:
                reasons[group] += 1
            if len(groups) == 1 and row.get("other_warnings", 0) == 0:
                sole[next(iter(groups))] += 1
        print("\n%s: %d partial functions carry a Windows exception warning" % (label, flagged))
        table("%s: partial functions by Windows exception warning" % label, reasons)
        table("%s: ...whose only graph warning is that one" % label, sole)

    changed = collections.Counter()
    for address, row in after.items():
        old = before.get(address)
        changed["%s -> %s" % (old["status"] if old else "absent", row["status"])] += 1
    for address in before:
        if address not in after:
            changed["%s -> absent" % before[address]["status"]] += 1
    table("result status, before -> after", changed)

    if len(sys.argv) > 4:
        # The control: the same build with Windows exception recovery
        # switched off. It reads no handler and flags no function for one,
        # as the earlier integration did. A function that is partial after
        # and complete in the control is partial because of exception
        # metadata and for no other reason.
        control = load(sys.argv[4])
        summarize(control, "control (no exception metadata read)")
        versus = collections.Counter()
        only = collections.Counter()
        unexplained = []
        for address, row in after.items():
            old = control.get(address)
            versus["%s -> %s" % (old["status"] if old else "absent", row["status"])] += 1
            if row["status"] == "partial" and old and old["status"] == "complete":
                groups = sorted({reason_group(w) for w in row.get("warnings", [])})
                if not groups:
                    unexplained.append(address)
                only[" + ".join(groups) or "<no Windows exception warning>"] += 1
        for address in control:
            if address not in after:
                versus["%s -> absent" % control[address]["status"]] += 1
        table("result status, control -> after", versus)
        table("after: partial only because of exception metadata (complete in the control), by the warnings it carries", only)
        if unexplained:
            print("    without a Windows warning: " + " ".join("0x%x" % a for a in unexplained[:20]))

    kinds = collections.Counter()
    handlers = collections.Counter()
    for row in after.values():
        if "kind" in row:
            kinds[row["kind"]] += 1
            handlers["%s handler 0x%x%s" % (row["kind"], row["handler"],
                                             " (import slot 0x%x)" % row["handler_slot"] if row.get("handler_slot") else "")] += 1
    table("after: functions with exception evidence, by kind", kinds)
    table("after: functions with exception evidence, by handler", handlers)
    unidentified = collections.Counter()
    for row in after.values():
        for warning in row.get("warnings", []):
            if "is not identified" in warning:
                unidentified[warning] += 1
    table("after: functions whose handler is not identified", unidentified)

    # What each identification rests on, from the provenance warning every
    # covered function carries. A function counts once per basis it uses.
    bases = BASES

    rests = collections.defaultdict(collections.Counter)
    noted = collections.Counter()
    for row in after.values():
        text = row.get("provenance")
        if not text:
            continue
        noted[row["status"]] += 1
        for label, needle in bases:
            if needle in text:
                rests[label][row["status"]] += 1
    print("\nafter: functions that carry a handler provenance warning: %s" % dict(noted))
    print("after: ...by what the identification rests on (complete / partial / other)")
    for label, _ in bases:
        counter = rests.get(label)
        if counter:
            other = sum(counter.values()) - counter["complete"] - counter["partial"]
            print("%8d %8d %6d  %s" % (counter["complete"], counter["partial"], other, label))

    def state(address):
        row = after.get(address)
        return "not a sweep function" if row is None else row["status"]

    stats = collections.Counter()
    by_role = collections.defaultdict(collections.Counter)
    for row in after.values():
        if "kind" not in row:
            continue
        continuations = row.get("continuations", [])
        stats["in-owner continuation addresses"] += len(continuations)
        stats["functions with an in-owner continuation"] += bool(continuations)
        stats["detached blocks decoded"] += row.get("detached_blocks", 0)
        if continuations:
            stats["...of those functions, detached traversal complete"] += row.get("evidence_status") == "complete" or (
                row["kind"] == "fh4" and not any("traversal" in w or "limits" in w for w in row.get("warnings", [])))
        for role, addresses in (
            ("__finally callbacks", row.get("terminations", [])),
            ("filter funclets", [base + rva for rva in row.get("filters", [])]),
            ("catch funclets", row.get("catch_functions", [])),
        ):
            for address in addresses:
                by_role[role][state(address)] += 1
        for address, body_end in row.get("unwind_actions", []):
            if body_end is not None:
                by_role["unwind actions"]["frameless veneer decoded in the owner's graph"] += 1
            else:
                by_role["unwind actions"][state(address)] += 1
    table("after: continuations", stats)
    for role, counter in by_role.items():
        table("after: %s, by what the callback is in the sweep (one per naming function)" % role, counter)


if __name__ == "__main__":
    main()

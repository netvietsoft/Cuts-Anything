#!/usr/bin/env python3
"""Compare zword's classes with the independent RTTI checker.

Usage: compare_rtti.py ZWORD STORE BINARY CHECKER_JSON

Runs `zword classes --detail full` (all pages) on BINARY and compares with
the JSON that `rtti_check/rtti_check.py BINARY --json OUT` wrote: class
count, raw names, direct base links, vtable address points and slot counts
(zword's slot counts are compared with the checker's `slots_extended` for
Itanium images, which keeps interior null words and imported pure slots as
zword does, and with `slots` for MSVC).
"""

import json
import subprocess
import sys


def zword_classes(zword, store, binary):
    rows, offset = [], 0
    answer = None
    while True:
        out = subprocess.run(
            [zword, "classes", binary, "--store", store, "--detail", "full",
             "--limit", "500", "--offset", str(offset), "--budget-ms", "600000"],
            capture_output=True, text=True, check=True).stdout
        answer = json.loads(out)
        if answer.get("status") == "preparing":
            continue
        rows += answer.get("classes", [])
        if answer.get("next_offset") is None:
            return answer, rows
        offset = answer["next_offset"]


def main():
    zword, store, binary, checker = sys.argv[1:5]
    with open(checker) as f:
        ref = json.load(f)
    answer, rows = zword_classes(zword, store, binary)
    msvc = not ref["abi"].startswith("itanium")
    ours = {r["raw_name"]: r for r in rows if r.get("raw_name")}
    theirs = {c["name"]: c for c in ref["classes"]}
    # The checker counts MSVC classes reached from locators only.
    if msvc:
        ours = {k: v for k, v in ours.items() if v["vtables"] > 0}
    only_ours = sorted(set(ours) - set(theirs))
    only_theirs = sorted(set(theirs) - set(ours))
    common = set(ours) & set(theirs)
    base_diff, vt_diff, slot_diff = [], [], []
    vt_ours = vt_theirs = slots_ours = slots_theirs = 0
    for name in sorted(common):
        o, t = ours[name], theirs[name]
        tb = len(t["direct_bases"]) if msvc else len(t["bases"])
        if len(o["bases"]) != tb:
            base_diff.append((name, len(o["bases"]), tb))
        ov = {int(v["address"], 16): v["slots"] for v in o.get("vtable_list", [])}
        tv = {}
        for v in t["vtables"]:
            ap = v["address_point"]
            ap = int(ap, 16) if isinstance(ap, str) else ap
            tv[ap] = v["slots"] if msvc else v.get("slots_extended", v["slots"])
        vt_ours += len(ov)
        vt_theirs += len(tv)
        slots_ours += sum(ov.values())
        slots_theirs += sum(tv.values())
        if set(ov) != set(tv):
            vt_diff.append((name, sorted(map(hex, set(ov) - set(tv)))[:4],
                            sorted(map(hex, set(tv) - set(ov)))[:4]))
        for ap in set(ov) & set(tv):
            if ov[ap] != tv[ap]:
                slot_diff.append((name, hex(ap), ov[ap], tv[ap]))
    report = {
        "binary": binary,
        "abi": [answer.get("abi"), ref["abi"]],
        "status": [answer.get("status"), ref["status"]],
        "classes": [len(ours), len(theirs)],
        "classes_common": len(common),
        "only_zword": only_ours[:10],
        "only_checker": only_theirs[:10],
        "only_zword_count": len(only_ours),
        "only_checker_count": len(only_theirs),
        "base_links_differ": base_diff[:10],
        "base_links_differ_count": len(base_diff),
        "vtables_common_classes": [vt_ours, vt_theirs],
        "vtable_sets_differ_count": len(vt_diff),
        "vtable_sets_differ": vt_diff[:10],
        "slots_common_classes": [slots_ours, slots_theirs],
        "slot_counts_differ_count": len(slot_diff),
        "slot_counts_differ": slot_diff[:10],
        "zword_total_rows": answer.get("total"),
        "zword_vtables": answer.get("vtables"),
        "checker_vtables": ref["vtables_total"],
    }
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()

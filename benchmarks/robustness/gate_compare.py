"""Compare cuts's gate m1_sweep and inventory rows of two gate result dirs.

    python3 -I gate_compare.py BASE_RESULTS NEW_RESULTS [BASE_LABEL] > gate-m1-inventory.md

BASE_RESULTS and NEW_RESULTS are BENCH_OUT directories of
benchmarks/replay/borer-compare (raw/m1-sweep/*.json, raw/inventory/*.json.gz).
Prints, per corpus binary, cuts's sweep counts, CPU, wall, peak RSS and
retained disk, and the inventory's function count, for both runs, plus
Borer's figures from the new run. Counts must match; CPU and wall are noisy."""
import glob
import gzip
import json
import os
import sys


def load(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt") as f:
        return json.load(f)


def m1(root, name, tool):
    path = os.path.join(root, "raw", "m1-sweep", "%s.%s.json" % (name, tool))
    return load(path) if os.path.exists(path) else {}


def inventory(root, name):
    for path in (os.path.join(root, "raw", "inventory", name + ".json.gz"),
                 os.path.join(root, "raw", "inventory", name + ".json")):
        if os.path.exists(path):
            return load(path)
    return {}


def inv_summary(doc):
    z = doc.get("cuts") or {}
    b = doc.get("borer") or {}
    def count(x):
        if isinstance(x, list):
            return len(x)
        for k in ("function_count", "functions_total", "count"):
            if isinstance(x.get(k), int):
                return x[k]
        rows = x.get("functions") or x.get("rows")
        if isinstance(rows, list):
            return len(rows)
        # inventory.py keys each function by its hexadecimal start address.
        return len(x) if x and all(str(k).startswith("0x") for k in x) else None
    return count(z), count(b)


def main():
    base, new = sys.argv[1], sys.argv[2]
    base_label = sys.argv[3] if len(sys.argv) > 3 else "base"
    names = sorted({os.path.basename(p).rsplit(".", 2)[0]
                    for p in glob.glob(os.path.join(new, "raw", "m1-sweep", "*.cuts.json"))})
    print("| binary | run | status | candidates | complete | partial | failed | CPU s | wall s | peak RSS MiB | disk MB | inventory cuts / borer |")
    print("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    for name in names:
        for label, root in ((base_label, base), ("this branch", new)):
            r = m1(root, name, "cuts")
            iz, ib = inv_summary(inventory(root, name))
            disk = (r.get("disk") or {}).get("logical_bytes")
            print("| %s | %s | %s | %s | %s | %s | %s | %.2f | %.2f | %.1f | %s | %s / %s |" % (
                name, label, r.get("status"), r.get("functions_discovered"), r.get("complete"), r.get("partial"),
                r.get("failed"), r.get("cpu_s") or 0, r.get("wall_s") or 0, (r.get("peak_rss_kib") or 0) / 1024,
                "%.1f" % (disk / 1e6) if disk else "-", iz, ib))
        b = m1(new, name, "borer")
        print("| %s | Borer (this run) | %s | %s | | | | %.2f | %.2f | %.1f | | |" % (
            name, b.get("status"), b.get("functions_discovered"), b.get("cpu_s") or 0, b.get("wall_s") or 0,
            (b.get("peak_rss_kib") or 0) / 1024))


if __name__ == "__main__":
    main()

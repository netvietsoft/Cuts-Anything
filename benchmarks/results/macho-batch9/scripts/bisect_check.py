#!/usr/bin/env python3
"""Per scanned commit: which gate sample its inventory produces (the gate's own rule), and
whether the two Go texts carry the new operations.  usage: bisect_check.py <label>..."""
import gzip, json, os, random, subprocess, sys
R = os.path.expanduser("~/zword-bench/b9-macho/runs")
G = "/root/zword-bench/results/"
def zbin(l):
    return {"a95527c": "/root/zword-bench/b9-macho-a95527c/target/release/zword", "e2ba425": "/root/zword-bench/base-e2ba425/target/release/zword",
            "dev": "/root/zword-bench/b9-macho-dev/target/release/zword"}.get(l, f"/root/zword-bench/b9-macho-bisect/bin/{l}/zword")
def text(label, name, addr):
    d = f"{R}/{label}/{name}"
    s = json.load(open(d + "/summary.json")); row = json.load(open(d + "/rows.json")).get(addr)
    if not row or not row.get("dec"): return None, None
    lines, off = [], 0
    while off is not None:
        p = subprocess.run([zbin(label), "read-decompilation", s["binary_id"], addr, row["dec"], "--store", s["store"], "--offset", str(off), "--limit", "128"], capture_output=True, text=True)
        if p.returncode: return row["status"], None
        page = json.loads(p.stdout); lines += [l["text"] for l in page["lines"]]; off = page.get("next_offset")
    return row["status"], "\n".join(lines)
bb = "macho-arm64-BootabilityBrain"
borer = {r["address"] for r in json.load(gzip.open(G + f"base-fast-e2ba425/raw/inventory/{bb}.json.gz"))["borer"]}
old = json.load(open(f"/mnt/c/zb9-macho/sample-old-{bb}.json")); new = json.load(open(f"/mnt/c/zb9-macho/sample-new-{bb}.json"))
for label in sys.argv[1:]:
    try:
        rows = json.load(open(f"{R}/{label}/{bb}/rows.json"))
    except FileNotFoundError:
        print(label, "no run"); continue
    both = sorted(set(rows) & borer, key=lambda a: int(a, 16))
    sample = random.Random(20261119).sample(both, 200)
    which = "old (int7) sample" if sample == old else ("new (e2ba425) sample" if sample == new else f"another sample ({len(set(sample) & set(old))} shared with old, {len(set(sample) & set(new))} with new)")
    s1, t1 = text(label, "elf-a64-gofmt", "0x18890"); s2, t2 = text(label, "macho-arm64-gofmt", "0x1000025f0")
    print(f"{label}: BB functions {len(rows)}, common with Borer {len(both)}, gate sample = {which}; "
          f"elf gofmt 0x18890 {s1} aese={'__aarch64_aese' in (t1 or '')}; macho gofmt 0x1000025f0 {s2} dit={' dit ' in (t2 or '') or '(dit' in (t2 or '')}")

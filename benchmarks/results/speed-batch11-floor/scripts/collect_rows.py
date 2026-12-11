"""usage: collect_rows.py <zword> <store> <binary id> <sweep id>: count and sha256 of every result row (sweep-page)."""
import hashlib, json, subprocess, sys
z, s, b, sw = sys.argv[1:5]
rows, off = [], 0
while True:
    page = json.loads(subprocess.check_output([z, "sweep-page", b, sw, "--store", s, "--offset", str(off), "--limit", "128"]))
    rows += page["entries"]
    if page.get("next_offset") is None:
        break
    off = page["next_offset"]
blob = json.dumps(rows, sort_keys=True, indent=0).encode()
print(len(rows), hashlib.sha256(blob).hexdigest()[:16])

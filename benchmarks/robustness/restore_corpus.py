"""Rebuild a robustness corpus from a committed manifest (run inside WSL).

    python3 -I restore_corpus.py copy   COMMITTED_MANIFEST OUT_DIR
    python3 -I make_hostile.py OUT_DIR
    python3 -I add_views.py CUTS OUT_DIR 24
    python3 -I restore_corpus.py verify COMMITTED_MANIFEST OUT_DIR

A committed manifest (benchmarks/results/robustness-N/manifest.json) records
each input's source path and SHA-256 but no file contents. `copy` copies the
real files (Windows through /mnt/c, WSL paths) and the Apple payloads, which
extract_apple.py must have materialized into OUT_DIR/apple-extracted first,
to OUT_DIR/files under the names build_manifest.py gives them, and writes
OUT_DIR/manifest.json with those entries. make_hostile.py and add_views.py
then append the synthetic and view entries exactly as for the original
corpus. `verify` checks that every id has the committed stratum, reason and
SHA-256, writes OUT_DIR/restore-report.json, and lists differences (a file
that changed on this machine since the original sweep keeps its id and is
reported). Nothing is downloaded."""
import hashlib
import json
import os
import shutil
import sys

GENERATED = ("hostile-synthetic", "apple-kernelcache-kext", "apple-dyld-main")
OLD_APPLE = "/apple-extracted/"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def source_of(entry, out):
    src = entry["source_path"]
    if src.startswith("C:/"):
        return "/mnt/c/" + src[3:]
    if OLD_APPLE in src:
        return os.path.join(out, "apple-extracted", src.split(OLD_APPLE, 1)[1])
    if not os.path.exists(src) and "/tests/fixtures/" in src:
        # A test fixture of an older source tree: the same file in this one.
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        return os.path.join(here, "tests", "fixtures", src.split("/tests/fixtures/", 1)[1])
    return src


def copy(committed, out):
    os.makedirs(os.path.join(out, "files"), exist_ok=True)
    entries = []
    for e in committed["files"]:
        if e["stratum"] in GENERATED:
            continue
        src = source_of(e, out)
        local = os.path.join(out, "files", "%04d-%s" % (e["id"], os.path.basename(src)[:80]))
        row = dict(e)
        row["local_path"] = local
        row.pop("select", None)
        try:
            shutil.copyfile(src, local)
            row["size"] = os.path.getsize(local)
            digest = sha256(local)
            if digest != e["sha256"]:
                row["restore_note"] = "source changed since the committed run: sha256 %s" % digest
                row["sha256"] = digest
        except OSError as error:
            row["restore_note"] = "source unavailable: %s" % error
        entries.append(row)
    assert [e["id"] for e in entries] == list(range(len(entries))), "base ids must be contiguous"
    json.dump({"files": entries}, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    missing = sum(1 for e in entries if "unavailable" in e.get("restore_note", ""))
    changed = sum(1 for e in entries if "changed" in e.get("restore_note", ""))
    print("copied", len(entries) - missing, "missing", missing, "changed", changed)


def verify(committed, out):
    restored = json.load(open(os.path.join(out, "manifest.json")))["files"]
    by_id = {e["id"]: e for e in restored}
    report = {"committed": len(committed["files"]), "restored": len(restored), "differences": []}
    for e in committed["files"]:
        r = by_id.get(e["id"])
        if r is None:
            report["differences"].append({"id": e["id"], "problem": "missing"})
            continue
        for key in ("stratum", "reason"):
            if r.get(key) != e.get(key):
                report["differences"].append({"id": e["id"], "problem": key, "committed": e.get(key),
                                              "restored": r.get(key)})
        if e.get("sha256") and r.get("sha256") != e["sha256"]:
            report["differences"].append({"id": e["id"], "problem": "sha256", "note": r.get("restore_note")})
        if (e.get("select") or {}).get("ordinal") != (r.get("select") or {}).get("ordinal"):
            report["differences"].append({"id": e["id"], "problem": "select ordinal"})
    json.dump(report, open(os.path.join(out, "restore-report.json"), "w"), indent=1)
    print("committed", report["committed"], "restored", report["restored"],
          "differences", len(report["differences"]))
    for d in report["differences"][:40]:
        print(" ", d)


def main():
    mode, manifest, out = sys.argv[1:4]
    committed = json.load(open(manifest))
    if mode == "copy":
        copy(committed, out)
    elif mode == "verify":
        verify(committed, out)
    else:
        raise SystemExit("mode is copy or verify")


if __name__ == "__main__":
    main()

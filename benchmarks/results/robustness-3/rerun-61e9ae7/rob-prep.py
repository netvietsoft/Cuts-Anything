"""Rebuild the robustness-3 inputs that the int6 repair can change: the 35
relocatable ELF objects of the main corpus (ids 432-461, 494, 495, 502, 503,
505 by their features) and the 154 extras (ids 632-785, rebuilt by
add_objects.py from the 313c5b7 fixtures, so ids and SHA-256 match).

    python3 rob-prep.py COMMITTED_MANIFEST OUT ZWORD ROBUSTNESS_DIR FIXTURES_313c5b7
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

committed, out, zword, robdir, fixtures = sys.argv[1:6]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


manifest = json.load(open(committed))
files = [e for e in manifest["files"] if not e["stratum"].startswith("extra-")]
os.makedirs(os.path.join(out, "files"), exist_ok=True)
rerun = []
for e in files:
    # The committed manifest records views' selection; the runner reads the
    # key's presence.
    if e.get("select") is None:
        e.pop("select", None)
    relocatable = e["format"] == "elf" and "relocatable" in json.dumps(e.get("features"))
    if not relocatable:
        e["local_path"] = "/nonexistent/not-rerun"
        continue
    local = os.path.join(out, "files", "%04d-%s" % (e["id"], os.path.basename(e["source_path"])))
    shutil.copyfile(e["source_path"], local)
    e["local_path"] = local
    if sha256(local) != e["sha256"]:
        sys.exit("sha256 differs for id %d" % e["id"])
    rerun.append(e["id"])
manifest["files"] = files
json.dump(manifest, open(os.path.join(out, "manifest.json"), "w"), indent=1)
subprocess.run([sys.executable, "-I", os.path.join(robdir, "add_objects.py"), zword, robdir, fixtures, out],
               check=True)
rebuilt = json.load(open(os.path.join(out, "manifest.json")))["files"]
committed_by_id = {e["id"]: e for e in json.load(open(committed))["files"]}
mismatch = []
for e in rebuilt:
    if not e["stratum"].startswith("extra-"):
        continue
    c = committed_by_id.get(e["id"])
    if c is None or c["sha256"] != e["sha256"] or c["reason"] != e["reason"]:
        mismatch.append((e["id"], e["reason"], c and c["reason"]))
    rerun.append(e["id"])
print("rerun", len(rerun), "extras mismatching the committed manifest", len(mismatch))
for m in mismatch[:40]:
    print("  ", m)
open(os.path.join(out, "rerun-ids.txt"), "w").write(",".join(map(str, rerun)))

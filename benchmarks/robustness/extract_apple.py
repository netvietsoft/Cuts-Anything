"""Open the iOS IPSW with cuts itself and materialize Apple inputs (run in WSL).

    python3 -I extract_apple.py CUTS IPSW OUT_DIR

Every IMG4 payload member and the kernelcache are materialized with
`cuts materialize`, then unwrapped with `cuts decode-img4-payload` (compressed)
or `cuts materialize-img4-payload` (stored). Results go to
OUT_DIR/apple-extracted/<member name>[.payload] and the outcome of every step
(including encrypted or unsupported payloads, which cuts reports explicitly) to
OUT_DIR/apple-extract-log.json. The unencrypted restore ramdisks are
materialized as well; their sealed APFS volumes are recorded as found."""
import json
import os
import shutil
import subprocess
import sys


def run(argv, timeout=900):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        doc = None
    return p.returncode, doc, (p.stderr or "")[-400:]


def main():
    z, ipsw, out = sys.argv[1:4]
    obj = os.path.join(out, "apple-obj")
    dst = os.path.join(out, "apple-extracted")
    os.makedirs(obj, exist_ok=True)
    os.makedirs(dst, exist_ok=True)
    log = []
    offset, members = 0, []
    while True:
        code, doc, err = run([z, "ipsw-inventory", ipsw, "--offset", str(offset), "--limit", "100"])
        if code or not doc:
            log.append({"step": "ipsw-inventory", "error": err})
            break
        members += doc["entries"]
        if not doc.get("has_more"):
            break
        offset += doc["returned"]
    for m in members:
        comp = m["component"]
        name = m["member_path"].replace("/", "_")
        if comp not in ("img4_payload", "kernelcache") and not (comp == "disk_image" and m["declared_size"] < (300 << 20)):
            continue
        rec = {"member": m["member_path"], "component": comp, "declared_size": m["declared_size"]}
        code, doc, err = run([z, "materialize", ipsw, str(m["index"]), "--output-dir", obj])
        if code or not doc:
            rec.update(materialize="failed", error=err)
            log.append(rec)
            continue
        rec["materialized_kind"] = doc.get("kind")
        path = doc["path"]
        if doc.get("kind") == "img4":
            code, dec, err = run([z, "decode-img4-payload", path, "--output-dir", obj])
            if code or not dec:
                rec["decode"] = {"exit": code, "error": err.strip()[-300:]}
                code, dec, err = run([z, "materialize-img4-payload", path, "--output-dir", obj])
                if code or not dec:
                    rec["payload"] = {"exit": code, "error": err.strip()[-300:]}
                    # Keep the wrapped IM4P itself as an input.
                    shutil.copyfile(path, os.path.join(dst, name))
                    log.append(rec)
                    continue
            rec["payload_kind"] = dec.get("kind")
            shutil.copyfile(dec["path"], os.path.join(dst, name + ".payload"))
        else:
            shutil.copyfile(path, os.path.join(dst, name))
        log.append(rec)
    json.dump(log, open(os.path.join(out, "apple-extract-log.json"), "w"), indent=1)
    print("apple members processed", len(log))


if __name__ == "__main__":
    main()

"""Append the IPSW-derived inputs that robustness-1..3 did not give cuts
(robustness-4; run inside WSL after add_objects.py).

    python3 -I add_apple_inputs.py CUTS IPSW DSC_DIR OUT_DIR [N_DYLD_IMAGES]

robustness-1..3 already hold the decoded IM4P payloads (Mach-O firmware and
raw firmware), the decoded kernelcache, 24 kexts of its fileset and the dyld
cache's main file given alone. Missing were: images of the dyld shared cache
analyzed with their subcaches, the raw firmware analyzed as firmware (it only
reached the generic import, which reports an unrecognized format), the IM4P
wrappers as the IPSW stores them, and the IPSW package itself. This script
appends, after the existing ids:

- apple-dyld-image: N images spread over the decrypted cryptex's dyld cache
  image table plus CoreFoundation; the runner pins each with
  `cuts dyld-cache <main> select --image I`, which imports the main file and
  every subcache beside it (DSC_DIR is copied to OUT_DIR/dsc first, so each
  job reads from ext4)
- apple-firmware-view: every raw (non-Mach-O) firmware payload that is code
  rather than an image, sound or device tree; the runner pins each with
  `cuts firmware select <path>`
- apple-im4p-wrapped: IM4P members of the IPSW materialized with
  `cuts materialize` and left wrapped, size-stratified, with the kernelcache
- apple-ipsw: the IPSW itself, read in place (not copied)
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

# Raw payloads of extract_apple.py that hold code (the rest are pictures,
# sounds, haptics and the device tree).
FIRMWARE = [
    "Firmware_all_flash_iBoot.v53.RELEASE.im4p.payload",
    "Firmware_all_flash_iBootData.v53.RELEASE.im4p.payload",
    "Firmware_all_flash_LLB.v53.RELEASE.im4p.payload",
    "Firmware_dfu_iBSS.v53.RELEASE.im4p.payload",
    "Firmware_dfu_iBEC.v53.RELEASE.im4p.payload",
    "Firmware_all_flash_sep-firmware.v53.RELEASE.im4p.payload",
    "Firmware_all_flash_sep-patches.v53.im4p.payload",
    "Firmware_AOP_aopfw-v53aop.RELEASE.im4p.payload",
    "Firmware_AOP2_aop2fw-v53aop2.RELEASE.im4p.payload",
    "Firmware_dcp_t8150dcp.im4p.payload",
    "Firmware_agx_armfw_g18p.im4p.payload",
    "Firmware_agx_armfw1_g18p.im4p.payload",
    "Firmware_AppleLPM_AppleLPM.v53.release.im4p.payload",
    "Firmware_V53_Multitouch.im4p.payload",
    "Firmware_WirelessPower_WirelessPower.d23_v5z.im4p.payload",
    "Firmware_image4_exclavecore_bundle.t8150.RELEASE.restore.im4p.payload",
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_json(argv):
    p = subprocess.run(argv, capture_output=True, text=True)
    try:
        return p.returncode, json.loads(p.stdout)
    except ValueError:
        return p.returncode, None


def main():
    z, ipsw, dsc_src, out = sys.argv[1:5]
    n = int(sys.argv[5]) if len(sys.argv) > 5 else 12
    man_path = os.path.join(out, "manifest.json")
    manifest = json.load(open(man_path))
    keep = ("apple-dyld-image", "apple-firmware-view", "apple-im4p-wrapped", "apple-ipsw")
    files = [e for e in manifest["files"] if e["stratum"] not in keep]

    def add(**e):
        e["id"] = len(files)
        e.setdefault("features", [])
        e.setdefault("header", {})
        files.append(e)

    # 1. dyld cache images with their subcaches.
    dsc = os.path.join(out, "dsc")
    os.makedirs(dsc, exist_ok=True)
    for name in sorted(os.listdir(dsc_src)):
        if name.startswith("dyld_shared_cache_"):
            src, dst = os.path.join(dsc_src, name), os.path.join(dsc, name)
            if not os.path.exists(dst) or os.path.getsize(dst) != os.path.getsize(src):
                shutil.copyfile(src, dst)
    main_file = os.path.join(dsc, "dyld_shared_cache_arm64e")
    source_main = os.path.abspath(os.path.join(dsc_src, os.path.basename(main_file)))
    if source_main.startswith("/mnt/c/"):
        source_main = source_main.replace("/mnt/c/", "C:/", 1)
    total = sum(os.path.getsize(os.path.join(dsc, f)) for f in os.listdir(dsc))
    images, offset = [], 0
    while True:
        code, doc = run_json([z, "dyld-cache", main_file, "images", "--offset", str(offset), "--limit", "500"])
        if code or not doc:
            raise SystemExit("dyld-cache images failed at offset %d" % offset)
        images += doc["images"]
        if len(images) >= doc["image_count"] or not doc["images"]:
            break
        offset = len(images)
    picks = sorted({round(i * (len(images) - 1) / (n - 1)) for i in range(n)} |
                   {i["index"] for i in images if i["install_name"].endswith("/CoreFoundation")})
    for idx in picks:
        img = images[idx]
        add(stratum="apple-dyld-image", producer="Apple dyld cache builder",
            reason="image %d %s of the iOS 27.2.1 dyld shared cache, pinned with dyld-cache select and its "
                   "subcaches" % (idx, img["install_name"]),
            source_path="%s image %d" % (source_main, idx),
            local_path=main_file, size=total, size_class="dyld-view", sha256=None, format="macho",
            arch="aarch64e", features=["dyld_view"], header={"install_name": img["install_name"]},
            select={"kind": "dyld_path", "container": main_file, "image_index": idx})

    # 2. Raw firmware through firmware select.
    extracted = os.path.join(out, "apple-extracted")
    for name in FIRMWARE:
        path = os.path.join(extracted, name)
        if not os.path.exists(path):
            print("missing payload", name)
            continue
        add(stratum="apple-firmware-view", producer="Apple", reason="%s pinned with firmware select" % name,
            source_path="IPSW member %s (decoded by extract_apple.py)" % name.replace(".payload", ""),
            local_path=path, size=os.path.getsize(path), size_class="firmware-view", sha256=sha256(path),
            format="other", arch=None, features=["firmware_view"],
            select={"kind": "firmware", "container": path})

    # 3. IM4P wrappers as stored in the IPSW.
    wdir = os.path.join(out, "apple-im4p")
    os.makedirs(wdir, exist_ok=True)
    members, offset = [], 0
    while True:
        code, doc = run_json([z, "ipsw-inventory", ipsw, "--offset", str(offset), "--limit", "100"])
        if code or not doc:
            raise SystemExit("ipsw-inventory failed")
        members += doc["entries"]
        if not doc.get("has_more"):
            break
        offset += doc["returned"]
    im4p = sorted((m for m in members if m["component"] in ("img4_payload", "kernelcache")),
                  key=lambda m: m["declared_size"])
    chosen = {round(i * (len(im4p) - 1) / 7) for i in range(8)}
    chosen |= {i for i, m in enumerate(im4p) if m["component"] == "kernelcache"}
    for i in sorted(chosen):
        m = im4p[i]
        code, doc = run_json([z, "materialize", ipsw, str(m["index"]), "--output-dir", wdir])
        if code or not doc or not doc.get("path"):
            print("materialize failed", m["member_path"])
            continue
        local = os.path.join(wdir, "%04d-%s" % (len(files), m["member_path"].replace("/", "_")[:80]))
        os.replace(doc["path"], local)
        add(stratum="apple-im4p-wrapped", producer="Apple (IMG4 IM4P)",
            reason="IM4P %s as stored in the IPSW (%s)" % (m["member_path"], m["component"]),
            source_path="IPSW member %s" % m["member_path"], local_path=local, size=os.path.getsize(local),
            size_class="im4p", sha256=sha256(local), format="img4", arch=None)

    # 4. The IPSW package.
    add(stratum="apple-ipsw", producer="Apple", reason="the iOS 27.2.1 restore IPSW itself (ZIP), read in place",
        source_path=ipsw.replace("/mnt/c/", "C:/"), local_path=ipsw, size=os.path.getsize(ipsw),
        size_class="huge(>=128M)", sha256=sha256(ipsw), format="zip", arch=None)

    manifest["files"] = files
    manifest["count"] = len(files)
    json.dump(manifest, open(man_path, "w"), indent=1)
    print("apple inputs", sum(1 for e in files if e["stratum"] in keep), "total", len(files))


if __name__ == "__main__":
    main()

"""Add kernelcache fileset entries (kexts) and the dyld cache's main file to the
robustness manifest (run inside WSL).

    python3 -I add_views.py CUTS OUT_DIR [N_KEXTS]

The decoded kernelcache (OUT_DIR/apple-extracted/kernelcache.release.v53.payload)
is a Mach-O fileset. cuts pins one embedded image with `fileset-select`; the
runner imports the fileset in each job's fresh store and sweeps the selected
view. Ordinals are spread over the fileset's entry table (entry 0, the kernel,
is always included). The dyld shared cache's main file is added as a plain file:
a user may well point cuts at it directly. Set CUTS_DYLD_CACHE_MAIN to that
file, or CUTS_CORPUS to the directory containing apple-work/dsc. With neither
setting, the script looks for the main file under OUT_DIR/dsc."""
import json
import os
import shutil
import subprocess
import sys


def main():
    z, out = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 24
    man_path = os.path.join(out, "manifest.json")
    manifest = json.load(open(man_path))
    files = [e for e in manifest["files"] if e["stratum"] not in ("apple-kernelcache-kext",)]
    kc = os.path.join(out, "apple-extracted", "kernelcache.release.v53.payload")
    entries, offset = [], 0
    while offset is not None:
        doc = json.loads(subprocess.run([z, "inspect", kc, "--offset", str(offset), "--limit", "100"],
                                        capture_output=True, text=True, check=True).stdout)
        fs = doc["macho_fileset"]
        entries += fs["entries"]
        offset = fs.get("next_offset")
    picks = sorted({0} | {round(i * (len(entries) - 1) / (n - 1)) for i in range(n)})
    kc_size = os.path.getsize(kc)
    for ordinal in picks:
        ent = entries[ordinal]
        files.append({
            "id": len(files), "stratum": "apple-kernelcache-kext", "producer": "Apple clang (XNU kernelcache)",
            "reason": "kext %s pinned from the iOS 27.2.1 kernelcache fileset with fileset-select" % ent["id"],
            "source_path": "kernelcache.release.v53 (IPSW) fileset entry %d" % ordinal,
            "local_path": kc, "size": kc_size, "size_class": "fileset-view", "sha256": None,
            "format": "macho", "arch": "aarch64e", "features": ["fileset_view"], "header": {"fileset_id": ent["id"]},
            "select": {"kind": "fileset", "container": kc, "ordinal": ordinal},
        })
    corpus = os.environ.get("CUTS_CORPUS")
    dsc_dir = os.path.join(corpus, "apple-work", "dsc") if corpus else os.path.join(out, "dsc")
    dsc = os.environ.get("CUTS_DYLD_CACHE_MAIN", os.path.join(dsc_dir, "dyld_shared_cache_arm64e"))
    if os.path.isfile(dsc) and not any(e.get("stratum") == "apple-dyld-main" for e in files):
        local = os.path.join(out, "files", "%04d-dyld_shared_cache_arm64e" % len(files))
        shutil.copyfile(dsc, local)
        files.append({
            "id": len(files), "stratum": "apple-dyld-main", "producer": "Apple dyld cache builder",
            "reason": "main file of the iOS 27.2.1 dyld shared cache (decrypted cryptex), given alone",
            "source_path": dsc.replace("/mnt/c/", "C:/"), "local_path": local, "size": os.path.getsize(local),
            "size_class": "small(<1M)", "sha256": None, "format": "dyld_cache", "arch": "aarch64e",
            "features": [], "header": {}})
    manifest["files"] = files
    json.dump(manifest, open(man_path, "w"), indent=1)
    print("kext views", len(picks), "total", len(files))


if __name__ == "__main__":
    main()

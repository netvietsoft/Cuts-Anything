"""PyPI helper for the angr install (standard library only, run with python3 -I).

  latest NAME                  print the latest release version of NAME on PyPI
  fetch NAME VERSION DIR       download NAME==VERSION's py3-none-any wheel from PyPI into DIR,
                               check its SHA-256 against PyPI's JSON digest, print the path
  verify DIR MANIFEST          for every wheel/sdist in DIR, look up the file under its
                               project/version on PyPI's JSON API and compare SHA-256 digests;
                               write a TSV manifest (file, sha256, pypi_sha256, url, match)
                               and exit 1 when any file does not match or is not on PyPI

Only https://pypi.org (JSON API) and https://files.pythonhosted.org (files) are contacted.
"""
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

UA = {"User-Agent": "bench-installer/1.0"}


def _get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
        return r.read()


def _json(name, version=None):
    url = f"https://pypi.org/pypi/{name}/json" if version is None else \
        f"https://pypi.org/pypi/{name}/{version}/json"
    return json.loads(_get(url))


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def latest(name):
    print(_json(name)["info"]["version"])


def fetch(name, version, dest):
    doc = _json(name, version)
    for f in doc["urls"]:
        if f["filename"].endswith("py3-none-any.whl"):
            if not f["url"].startswith("https://files.pythonhosted.org/"):
                sys.exit(f"unexpected host {f['url']}")
            data = _get(f["url"])
            digest = hashlib.sha256(data).hexdigest()
            if digest != f["digests"]["sha256"]:
                sys.exit(f"sha256 mismatch for {f['filename']}")
            out = Path(dest) / f["filename"]
            out.write_bytes(data)
            print(out)
            return
    sys.exit(f"no py3-none-any wheel for {name} {version}")


WHEEL = re.compile(r"^(?P<name>[A-Za-z0-9_.]+?)-(?P<ver>[^-]+)-")
SDIST = re.compile(r"^(?P<name>.+)-(?P<ver>[0-9][^-]*)\.(tar\.gz|zip)$")


def verify(dest, manifest):
    rows, bad = [], 0
    for path in sorted(Path(dest).iterdir()):
        m = WHEEL.match(path.name) if path.suffix == ".whl" else SDIST.match(path.name)
        if not m:
            continue
        name, ver = m.group("name"), m.group("ver")
        local = _sha(path)
        remote, url = None, None
        try:
            for f in _json(name.replace("_", "-"), ver)["urls"]:
                if f["filename"] == path.name:
                    remote, url = f["digests"]["sha256"], f["url"]
        except Exception as exc:  # noqa: BLE001 - recorded in the manifest
            url = f"lookup failed: {exc}"
        ok = remote == local
        bad += not ok
        rows.append((path.name, local, remote or "-", url or "-", "ok" if ok else "MISMATCH"))
    with open(manifest, "w") as f:
        f.write("file\tsha256\tpypi_sha256\turl\tmatch\n")
        for row in rows:
            f.write("\t".join(row) + "\n")
    print(f"{len(rows)} files, {bad} not matching PyPI")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    {"latest": latest, "fetch": fetch, "verify": verify}[cmd](*args)

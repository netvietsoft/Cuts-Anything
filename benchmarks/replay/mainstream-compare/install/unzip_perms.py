"""Extract a zip archive keeping the Unix permission bits stored in it (standard library only).

  python3 -I unzip_perms.py ARCHIVE DEST

Refuses absolute paths and '..' components. Used because the host has no `unzip` and
`python3 -m zipfile -e` drops the executable bits Ghidra's launch scripts and native
decompiler need.
"""
import os
import sys
import zipfile
from pathlib import PurePosixPath


def main(archive, dest):
    dest = os.path.realpath(dest)
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            p = PurePosixPath(info.filename)
            if p.is_absolute() or ".." in p.parts:
                sys.exit(f"unsafe member {info.filename}")
            target = os.path.join(dest, *p.parts)
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            mode = (info.external_attr >> 16) & 0o777
            os.chmod(target, mode if mode else 0o644)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

#!/bin/bash
# Installs angr (latest PyPI release, or ANGR_VERSION) into a venv under
# /root/cuts-bench/mainstream/angr/venv. Nothing is installed system-wide.
#
# Phase 1 (network, inside bwrap with --share-net): resolve versions on PyPI,
#   fetch the pip wheel (SHA-256 checked against PyPI's JSON digest) and
#   `pip download --only-binary=:all:` angr and its dependencies (pip checks
#   every file against the index's sha256 fragment).
# Phase 2 (offline, inside bwrap without network): create the venv, install
#   pip from its wheel, then `pip install --no-index --find-links` angr.
# Phase 3 (network): re-check every downloaded file's SHA-256 against PyPI's
#   JSON API and write manifest.tsv.
set -euo pipefail
ROOT=/root/cuts-bench/mainstream/angr
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$ROOT"/dl "$ROOT"/venv "$ROOT"/out "$ROOT"/meta

NET=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
     --ro-bind /etc/resolv.conf /etc/resolv.conf --ro-bind /etc/ssl /etc/ssl
     --ro-bind /etc/ca-certificates /etc/ca-certificates --ro-bind-try /etc/hosts /etc/hosts
     --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf
     --proc /proc --dev /dev --tmpfs /tmp
     --ro-bind "$HERE" /inst --bind "$ROOT/dl" /dl --bind "$ROOT/venv" /tool --bind "$ROOT/meta" /meta
     --unshare-all --share-net --die-with-parent --new-session --clearenv
     --setenv PATH /usr/bin --setenv HOME /tmp --setenv USER bench --setenv LC_ALL C.UTF-8 --chdir /tmp)
OFF=(bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin
     --proc /proc --dev /dev --tmpfs /tmp
     --ro-bind "$ROOT/dl" /dl --bind "$ROOT/venv" /tool
     --unshare-all --die-with-parent --new-session --clearenv
     --setenv PATH /usr/bin --setenv HOME /tmp --setenv USER bench --setenv LC_ALL C.UTF-8 --chdir /tmp)

VER="${ANGR_VERSION:-$("${NET[@]}" python3 -I /inst/pypi_verify.py latest angr)}"
PIPVER="$("${NET[@]}" python3 -I /inst/pypi_verify.py latest pip)"
echo "angr $VER, pip $PIPVER"
echo "$VER" > "$ROOT/meta/angr_version"
PIPWHL="$("${NET[@]}" python3 -I /inst/pypi_verify.py fetch pip "$PIPVER" /dl)"
echo "pip wheel: $PIPWHL"

# Phase 2a: venv + pip (offline).
"${OFF[@]}" python3 -I -m venv --without-pip /tool
"${OFF[@]}" /tool/bin/python -I "$PIPWHL/pip" install --no-index --no-cache-dir "$PIPWHL"

# Phase 1b: download angr and its dependency closure (network).
# Wheels wherever PyPI has one; a few pure-Python dependencies (mulpyplexer)
# publish only an sdist, so those are built offline in phase 2b with the
# setuptools/wheel wheels fetched here.
"${NET[@]}" /tool/bin/python -I -m pip download --no-cache-dir --prefer-binary \
    --dest /dl "angr==$VER" 2>&1 | tail -5
"${NET[@]}" /tool/bin/python -I -m pip download --no-cache-dir --only-binary=:all: \
    --dest /dl setuptools wheel 2>&1 | tail -2
ls /root/cuts-bench/mainstream/angr/dl | grep -v '\.whl$' | sed 's/^/sdist: /' || true

# Phase 2b: offline install.
"${OFF[@]}" /tool/bin/python -I -m pip install --no-index --no-cache-dir --find-links /dl "angr==$VER" 2>&1 | tail -3
"${OFF[@]}" /tool/bin/python -I -m pip freeze > "$ROOT/meta/freeze.txt"
"${OFF[@]}" /tool/bin/python -I -c 'import angr, sys; print("angr", angr.__version__, sys.version)'

# Phase 3: independent SHA-256 check of every downloaded file against PyPI.
"${NET[@]}" python3 -I /inst/pypi_verify.py verify /dl /meta/manifest.tsv
echo "manifest: $ROOT/meta/manifest.tsv"

#!/usr/bin/env python3
"""Apache-2.0 — Cuts Anything -> OpenCTI STIX 2.1 Sidecar Connector.

Invokes `cuts malware-triage --export-stix2` inside a hardened container (`tmpfs noexec`)
and forwards the validated OASIS STIX 2.1 bundle to OpenCTI via `send_stix2_bundle`.
Never executes malware samples on the host.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


def run_cuts_triage(
    sample_path: Path,
    stix_out: Path,
    *,
    cuts_bin: str | None = None,
    zip_password: str | None = None,
    ioc_db: Path | None = None,
) -> dict[str, Any]:
    binary = cuts_bin or os.environ.get("CUTS_BIN", "cuts")
    cmd = [binary, "malware-triage", str(sample_path), "--export-stix2", str(stix_out)]
    if zip_password:
        cmd.extend(["--zip-password", zip_password])
    if ioc_db:
        cmd.extend(["--ioc-db", str(ioc_db)])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"cuts malware-triage failed ({proc.returncode}): {proc.stderr.strip()}")
    if not stix_out.is_file():
        raise FileNotFoundError(f"expected STIX bundle not created: {stix_out}")
    bundle = json.loads(stix_out.read_text(encoding="utf-8"))
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("output JSON is not a valid STIX 2.1 bundle")
    return bundle


def send_stix2_bundle(helper: Any, bundle: dict[str, Any]) -> Any:
    """Push a STIX 2.1 bundle via an OpenCTI helper object (`pycti`)."""
    serialized = json.dumps(bundle)
    return helper.send_stix2_bundle(serialized, update=True)


def process_sample(
    sample_path: Path,
    helper: Any,
    *,
    workdir: Path | None = None,
    cuts_bin: str | None = None,
    zip_password: str | None = None,
    ioc_db: Path | None = None,
) -> dict[str, Any]:
    work = workdir or Path(os.environ.get("CUTS_WORKDIR", "/tmp/cuts-work"))
    work.mkdir(parents=True, exist_ok=True)
    stix_out = work / f"{sample_path.stem}.stix2.json"
    bundle = run_cuts_triage(
        sample_path,
        stix_out,
        cuts_bin=cuts_bin,
        zip_password=zip_password,
        ioc_db=ioc_db,
    )
    send_stix2_bundle(helper, bundle)
    return bundle


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: connector.py <sample_or_zip_path>", file=sys.stderr)
        return 2
    sample = Path(sys.argv[1])
    out = Path(os.environ.get("CUTS_WORKDIR", "/tmp/cuts-work")) / f"{sample.stem}.stix2.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    bundle = run_cuts_triage(
        sample,
        out,
        zip_password=os.environ.get("CUTS_ZIP_PASSWORD"),
    )
    print(json.dumps({"status": "ready", "objects": len(bundle["objects"]), "bundle": str(out)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

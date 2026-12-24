#!/usr/bin/env python3
"""Offline stdlib validator for OASIS STIX 2.1 bundles produced by Cuts Anything."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

UUID_RE = re.compile(
    r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")

REQUIRED_BY_TYPE: dict[str, tuple[str, ...]] = {
    "file": ("type", "id", "hashes"),
    "indicator": ("type", "id", "spec_version", "created", "modified", "pattern", "pattern_type", "valid_from"),
    "malware-analysis": ("type", "id", "spec_version", "created", "modified", "product"),
    "attack-pattern": ("type", "id", "spec_version", "created", "modified", "name"),
    "relationship": ("type", "id", "spec_version", "created", "modified", "relationship_type", "source_ref", "target_ref"),
}


def validate_bundle(doc: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["root must be a JSON object"]
    if doc.get("type") != "bundle":
        errors.append(f"bundle.type must be 'bundle', got {doc.get('type')!r}")
    bid = doc.get("id", "")
    if not isinstance(bid, str) or not bid.startswith("bundle--") or not UUID_RE.match(bid):
        errors.append(f"invalid bundle.id: {bid!r}")
    objs = doc.get("objects")
    if not isinstance(objs, list) or not objs:
        errors.append("bundle.objects must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    for idx, obj in enumerate(objs):
        if not isinstance(obj, dict):
            errors.append(f"objects[{idx}] must be an object")
            continue
        otype = obj.get("type")
        oid = obj.get("id", "")
        if not isinstance(otype, str) or not otype:
            errors.append(f"objects[{idx}] missing type")
            continue
        if not isinstance(oid, str) or not oid.startswith(f"{otype}--") or not UUID_RE.match(oid):
            errors.append(f"objects[{idx}] invalid id for type {otype}: {oid!r}")
        if oid in seen_ids:
            errors.append(f"duplicate object id: {oid}")
        seen_ids.add(oid)
        if otype != "file" and obj.get("spec_version") != "2.1":
            errors.append(f"objects[{idx}] ({otype}) spec_version must be '2.1'")
        for field in ("created", "modified", "valid_from"):
            if field in obj and (not isinstance(obj[field], str) or not RFC3339_RE.match(obj[field])):
                errors.append(f"objects[{idx}] invalid RFC3339 {field}: {obj[field]!r}")
        for req in REQUIRED_BY_TYPE.get(otype, ("type", "id")):
            if req not in obj:
                errors.append(f"objects[{idx}] ({otype}) missing required field {req!r}")
        if otype == "relationship":
            for end in ("source_ref", "target_ref"):
                ref = obj.get(end, "")
                if not isinstance(ref, str) or not UUID_RE.match(ref):
                    errors.append(f"objects[{idx}] invalid {end}: {ref!r}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate an OASIS STIX 2.1 bundle JSON file.")
    parser.add_argument("path", help="Path to STIX 2.1 JSON bundle.")
    args = parser.parse_args(argv)
    p = Path(args.path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    errors = validate_bundle(doc)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"STIX 2.1 VALID: {p} ({len(doc['objects'])} objects)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

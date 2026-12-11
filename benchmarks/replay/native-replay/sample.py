"""Seeded function sample and decompiler text capture for native replay.

The sample is drawn from function entries both tools list (the gate's
inventory), restricted by properties of the image alone: the entry lies in
mapped executable memory the harness can load and is not an import thunk.
It is fixed before either tool's text is read."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "borer-compare"))

from common import read_json, stable_sample, write_json  # noqa: E402
from mcpclient import McpError  # noqa: E402
from tools import Cuts Anything  # noqa: E402
import borer_cache  # noqa: E402


def draw(cfg, image, name, size, seed):
    inventory = read_json(cfg.out / "raw" / "inventory" / f"{name}.json.gz")
    borer = {r["address"]: r for r in inventory["borer"]}
    common = sorted(set(inventory["cuts"]) & set(borer), key=lambda a: int(a, 16))
    eligible = [a for a in common
                if image.executable(int(a, 16)) and image.mapped(int(a, 16))
                and image.forwards_to(int(a, 16)) is None]
    sample = stable_sample(eligible, size, f"native-replay:{seed}:{name}")
    return sample, {"common_entries": len(common), "eligible": len(eligible),
                    "rule": "uniform over entries both tools list whose address is mapped, executable and not an import thunk; "
                            "the lowest SHA-256 ranks of '<seed>:<address>' (common.stable_sample)",
                    "seed": f"native-replay:{seed}:{name}"}, inventory


def capture(cfg, row, sample, cache):
    """Full text of both tools for every sampled function, cached on disk."""
    if cache.exists():
        texts = read_json(cache)
        if all(a in texts for a in sample):
            return texts
    name = row["name"]
    work = cfg.work / name
    sweep = read_json(cfg.out / "raw" / "m1-sweep" / f"{name}.cuts.json")
    texts, z, b = {}, None, None
    binary_id = sweep.get("binary_id")
    for address in sample:
        entry = {"cuts": [], "cuts_meta": {}, "borer": [], "errors": {}}
        try:
            z = z or Cuts Anything(cfg, sweep["store"], stderr_path=work / "replay-cuts.err")
            binary_id = binary_id or z.import_artifact(name)
            entry["cuts"], entry["cuts_meta"] = z.decompile(binary_id, address)
        except McpError as error:
            entry["errors"]["cuts"] = str(error)[:300]
            if z and z.mcp.proc.poll() is not None:
                z.close()
                z = None
        try:
            b = b or borer_cache.borer(cfg, "m5_native", work / "borer-state", row["path"],
                                       stderr_path=work / "replay-borer.err")
            entry["borer"] = b.decompile(address)
        except McpError as error:
            entry["errors"]["borer"] = str(error)[:300]
            if b and b.mcp.proc.poll() is not None:
                b.close()
                b = None
        texts[address] = entry
    for server in (z, b):
        if server:
            server.close()
    write_json(cache, texts)
    return texts

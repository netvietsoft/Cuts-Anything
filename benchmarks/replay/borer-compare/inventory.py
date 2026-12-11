"""Step 2: list both tools' functions, fix the seeded sample and the per-binary targets."""
import collections
import re

from common import Config, read_json, stable_sample, write_json
from mcpclient import McpError
import borer_cache
from tools import Cuts Anything


def pick_string(borer, addresses, path=None):
    """First sampled function that references a plain ASCII string of 8..40 characters.

    The text is taken from Borer's listing, which shortens a long string and marks the cut
    with "...": on macho-arm64-gofmt it printed "allowmultiple..." for the Go string
    "allowmultiplevcs", and the task then asked both tools for text the file does not hold.
    With `path`, a candidate is used only when the file contains exactly those bytes; a
    shortened one is used as the prefix before the cut (Go's strings are not separated, so
    on Go binaries every listed string can be shortened), marked "prefix": true."""
    data = open(path, "rb").read() if path else None
    for address in addresses[:120]:
        try:
            text = borer.call("function_strings", address=address)
        except McpError:
            continue
        for line in text.splitlines():
            m = re.search(r'"([A-Za-z][A-Za-z0-9 _.:/%-]{7,39})"', line)
            if not m or line.startswith("#"):
                continue
            candidate, prefix = m.group(1), False
            if data is not None and candidate.endswith("...") and candidate.encode() not in data:
                candidate, prefix = candidate[:-3].rstrip("."), True
                if len(candidate) < 8:
                    continue
            if data is None or candidate.encode() in data:
                return {"function": address, "text": candidate, **({"prefix": True} if prefix else {})}
    return None


def main():
    cfg = Config()
    targets_path = cfg.out / "targets.json"
    targets = read_json(targets_path) if targets_path.exists() else {}
    for row in cfg.binaries():
        name = row["name"]
        work = cfg.work / name
        sweep = read_json(cfg.out / "raw" / "m1-sweep" / f"{name}.cuts.json")
        entry = {"binary": name, "problems": []}
        zrows = []
        if sweep.get("sweep_id"):
            z = Cuts Anything(cfg, sweep["store"], stderr_path=work / "inventory-cuts.err")
            try:
                zrows = z.sweep_rows(sweep["binary_id"], sweep["sweep_id"])
            except McpError as error:
                entry["problems"].append(f"cuts read_sweep_page: {error}")
            z.close()
        else:
            entry["problems"].append("cuts has no sweep for this binary")
        zmap = {}
        kinds = collections.Counter()
        named = 0
        for item in zrows:
            cand, res = item["candidate"], item.get("result") or {}
            address = hex(cand["address"]) if isinstance(cand["address"], int) else cand["address"]
            names = [ev.get("name") for ev in cand.get("evidence", []) if ev.get("name")]
            named += bool(names)
            for ev in cand.get("evidence", []):
                kinds[ev.get("kind")] += 1
            zmap[address] = {"status": res.get("status"), "graph": res.get("graph_artifact_id"),
                             "dec": res.get("decompilation_artifact_id"),
                             "confidence": cand.get("confidence"), "names": names[:2]}
        try:
            b = borer_cache.borer(cfg, "inventory", work / "borer-state", row["path"],
                                  stderr_path=work / "inventory-borer.err")
            brows, header = b.functions()
        except McpError as error:
            entry["problems"].append(f"borer functions: {error}")
            b, brows, header = None, [], ""
        bmap = {r["address"]: r for r in brows}
        both = sorted(set(zmap) & set(bmap), key=lambda a: int(a, 16))
        sample = stable_sample(both, cfg.sample, f"gate-sample:{cfg.seed}")
        entry.update(
            cuts_candidates=len(zmap), cuts_candidates_with_name_evidence=named,
            cuts_evidence_kinds=dict(kinds), borer_functions=len(bmap), borer_header=header,
            common_entries=len(both), cuts_only=len(set(zmap) - set(bmap)),
            borer_only=len(set(bmap) - set(zmap)), sample_size=len(sample), sample=sample,
            sample_domain="function entries reported by both tools (Borer's default listing leaves out import thunks and exception funclets)",
            sample_rule=f"the {cfg.sample} lowest SHA-256 ranks of 'gate-sample:{cfg.seed}:<address>' (common.stable_sample)",
        )
        if len(sample) < cfg.sample:
            entry["problems"].append(f"only {len(sample)} common entries; wanted {cfg.sample}")
        # Fixed function for first-answer, warm-read and agent tasks.
        def fits(a, lo, hi, blocks, callers):
            r = bmap[a]
            return lo <= r["instrs"] <= hi and r["blocks"] >= blocks and r["callers"] >= callers
        pick = next((a for a in sample if fits(a, 30, 120, 4, 1)), None) or \
            next((a for a in sample if fits(a, 12, 400, 2, 0)), None) or (sample[0] if sample else None)
        named_pick = next((a for a in stable_sample(both, len(both), f"gate-named:{cfg.seed}")
                           if bmap[a]["src"] != "-" and not bmap[a]["name"].startswith("sub_")
                           and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{5,60}", bmap[a]["name"])), None)
        entry["target"] = {"address": pick, "borer": bmap.get(pick), "cuts": zmap.get(pick),
                           "inside_address": hex(int(pick, 16) + 4) if pick else None}
        entry["named_function"] = {"address": named_pick, "name": bmap[named_pick]["name"],
                                   "src": bmap[named_pick]["src"],
                                   "cuts_names": zmap[named_pick]["names"]} if named_pick else None
        entry["string"] = borer_cache.pick_string(cfg, b, sample, row["path"]) if b else None
        if b:
            b.close()
        targets[name] = entry
        write_json(cfg.out / "raw" / "inventory" / f"{name}.json.gz",
                   {"binary": name, "cuts": zmap, "borer": brows})
        write_json(targets_path, targets)
        print(f"inventory {name:30} cuts={len(zmap)} borer={len(bmap)} common={len(both)} "
              f"target={pick} named={entry['named_function'] and entry['named_function']['name']} "
              f"string={entry['string'] and entry['string']['text']!r} {entry['problems']}", flush=True)


if __name__ == "__main__":
    main()

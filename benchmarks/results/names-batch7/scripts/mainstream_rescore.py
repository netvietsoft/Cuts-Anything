"""zword's named-call share under the mainstream comparison's own scorer
(peer-compare quality.py over the gate's m4 sample, address-derived names
unified by mainstream-compare runner.address_names), from a gate run's
stored zword texts, beside every tool's published value.

usage: python3 mainstream_rescore.py <gate results dir> [mainstream results dir]"""
import gzip
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
REPLAY = HERE.parents[3] / "replay"
sys.path.insert(0, str(REPLAY / "borer-compare"))
sys.path.insert(0, str(REPLAY / "peer-compare"))
import quality  # noqa: E402

gate = Path(sys.argv[1])
ms = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE.parents[2] / "mainstream-compare-1"
samples = json.load(open(ms / "samples.json"))

ADDR = __import__("re").compile(r"\b(?:FUN_|fcn[._]|function_|func_|sym\.func\.|sub_)(?:0x)?([0-9a-fA-F]{4,})\b")


def address_names(text):
    if not isinstance(text, str):
        text = "\n".join(text) if text else None
    if text is None:
        return None
    return ADDR.sub(lambda m: "sub_" + m.group(1).lower().lstrip("0"), text)


for binary in samples:
    texts = json.load(gzip.open(gate / "raw" / "m4-quality" / f"{binary}.texts.json.gz"))
    rows = [quality.analyze(address_names(texts.get(a, {}).get("zword"))) for a in samples[binary]["m4"]]
    now = quality.summarize(rows)
    published = json.load(open(ms / "raw" / binary / "quality.json"))["tools"]
    best = max(((t, v.get("share_named_calls") or 0) for t, v in published.items() if t != "zword"),
               key=lambda x: x[1])
    before = published.get("zword", {}).get("share_named_calls")
    print(f"{binary:30} zword before {100 * (before or 0):5.1f}  now {100 * (now['share_named_calls'] or 0):5.1f}"
          f" ({now['functions_with_calls']} with calls)  best other {best[0]} {100 * best[1]:5.1f}")

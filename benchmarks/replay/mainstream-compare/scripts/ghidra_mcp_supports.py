"""Corpus coverage of adapters/ghidra-mcp.py: one analyse (PEER_REPEAT runs) + supports per file.

  python3 -I ghidra_mcp_supports.py OUT_JSON BINARY [BINARY ...]
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ghidra_mcp", HERE.parent / "adapters" / "ghidra-mcp.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


def main(out, binaries):
    doc = {"adapter": A.NAME, "version": A.VERSION, "cpu": A.CPU, "repeat": A.REPEAT, "rows": {}}
    for b in binaries:
        a = A.analyse(b)
        a.pop("program_info", None)
        s = A.supports(b)
        doc["rows"][b] = {"analyse": a, "supports": s}
        print(b, s["status"], {k: a.get(k) for k in ("status", "functions", "wall", "cpu", "rss", "ready_s", "disk", "error")}, flush=True)
        Path(out).write_text(json.dumps(doc, indent=1, default=str))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])

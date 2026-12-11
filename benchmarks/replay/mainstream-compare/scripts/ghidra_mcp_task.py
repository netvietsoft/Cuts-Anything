"""Re-run one agent task of adapters/ghidra-mcp.py on the persisted project and append it to a JSON file.

  python3 -I ghidra_mcp_task.py OUT_JSON BINARY TASK ARG
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ghidra_mcp", HERE.parent / "adapters" / "ghidra-mcp.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

out, binary, task, arg = sys.argv[1:5]
ans, calls = getattr(A, task)(binary, arg)
row = {"binary": binary, "task": task, "arg": arg, "answer": ans, "calls_needed": calls, "cost": A.last_cost()}
p = Path(out)
doc = json.loads(p.read_text()) if p.exists() else {"adapter": A.NAME, "version": A.VERSION, "cpu": A.CPU, "rows": []}
doc["rows"].append(row)
p.write_text(json.dumps(doc, indent=1, default=str))
print(json.dumps(row, default=str)[:1500])

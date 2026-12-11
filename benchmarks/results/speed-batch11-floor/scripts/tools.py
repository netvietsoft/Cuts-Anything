import json, subprocess, sys
mcp = sys.argv[1]
p = subprocess.Popen([mcp, "--store", "/root/zword-bench/b11-floor-work/tools-store", "--import-root", "/root/zword-bench"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
def send(m):
    p.stdin.write((json.dumps(m) + "\n").encode()); p.stdin.flush()
def req(i, method, params):
    send({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
    while True:
        m = json.loads(p.stdout.readline())
        if m.get("id") == i: return m
req(1, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
tools = []
cursor = None
n = 2
while True:
    r = req(n, "tools/list", {"cursor": cursor} if cursor else {}); n += 1
    tools += r["result"]["tools"]; cursor = r["result"].get("nextCursor")
    if not cursor: break
want = sys.argv[2:] or None
for t in tools:
    if want and not any(w in t["name"] for w in want):
        continue
    props = t.get("inputSchema", {}).get("properties", {})
    print(t["name"], "|", ", ".join(f"{k}{'*' if k in t.get('inputSchema',{}).get('required',[]) else ''}" for k in props))
p.stdin.close(); p.wait()

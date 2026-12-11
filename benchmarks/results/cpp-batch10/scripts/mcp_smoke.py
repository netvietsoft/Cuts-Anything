"""Drive zword-mcp over stdio: list_classes, read_class, decompile, callers."""
import json, subprocess, sys, time

exe, store, path = sys.argv[1:4]
p = subprocess.Popen([exe, "--store", store], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
n = 0
def call(method, params):
    global n
    n += 1
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params}) + "\n")
    p.stdin.flush()
    while True:
        line = p.stdout.readline()
        msg = json.loads(line)
        if msg.get("id") == n:
            return msg
call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}})
p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"); p.stdin.flush()
tools = call("tools/list", {})["result"]["tools"]
print("tools", [t["name"] for t in tools if "class" in t["name"]])
def tool(name, args):
    t = time.time()
    r = call("tools/call", {"name": name, "arguments": args})["result"]
    text = r["content"][0]["text"]
    return json.loads(text), len(text), time.time() - t
for name, args in [
    ("list_classes", {"path": path, "limit": 3}),
    ("read_class", {"path": path, "class": "Dog", "slot_limit": 3}),
    ("decompile", {"path": path, "name": "use_animal"}),
    ("decompile", {"path": path, "name": "use_animal", "classes": False}),
    ("callers", {"path": path, "name": "_ZNK6Animal8describeEi"}),
]:
    answer, size, seconds = tool(name, args)
    print(name, size, "bytes", round(seconds * 1000), "ms", json.dumps(answer)[:400])
p.stdin.close(); p.wait()

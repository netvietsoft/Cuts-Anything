"""Drive zword-mcp over stdio through the type tools on the DWARF fixture.

usage: mcp_session.py ZWORD_MCP STORE IMPORT_ROOT
"""
import json
import subprocess
import sys
import time

exe, store, root = sys.argv[1:4]
p = subprocess.Popen([exe, "--store", store, "--import-root", root],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
n = 0


def send(method, params=None, notify=False):
    global n
    message = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        message["params"] = params
    if not notify:
        n += 1
        message["id"] = n
    p.stdin.write(json.dumps(message) + "\n")
    p.stdin.flush()
    if notify:
        return None
    while True:
        line = p.stdout.readline()
        reply = json.loads(line)
        if reply.get("id") == n:
            return reply


def call(name, arguments):
    start = time.perf_counter()
    reply = send("tools/call", {"name": name, "arguments": arguments})
    ms = (time.perf_counter() - start) * 1000
    text = reply["result"]["content"][0]["text"]
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = {"raw": text}
    print("== %s %.1f ms, %d bytes, status %s" % (name, ms, len(text), value.get("status")))
    return value


send("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
send("notifications/initialized", notify=True)
tools = send("tools/list")["result"]["tools"]
print("tools:", [t["name"] for t in tools if t["name"] in
                 ("define_types", "types", "apply_type", "load_debug_info", "remove_types")])
d = call("decompile", {"path": "c_gcc_dwarf4_O0.elf", "name": "process"})
bid = d["binary_id"]
r = call("define_types", {"binary_id": bid, "c": "struct item { struct item *next; long id; int tag[4]; unsigned f : 3; };"})
print(json.dumps(r["types"][0])[:400])
r = call("apply_type", {"binary_id": bid, "address": "0x1175",
                        "signature": "int process(struct item *items, int count, const char *label)"})
print(json.dumps(r["applied"])[:300])
r = call("decompile", {"binary_id": bid, "name": "process"})
print(r["pseudocode"][:400])
r = call("load_debug_info", {"binary_id": bid, "dry_run": True})
print(r["imported"], r["debug_file"]["match"])
r = call("load_debug_info", {"binary_id": bid})
print(r.get("skipped_declared"), r["imported"])
r = call("decompile", {"binary_id": bid, "name": "process"})
print(r["pseudocode"].splitlines()[1])
r = call("decompile", {"binary_id": bid, "name": "process", "types": False})
print(r["pseudocode"].splitlines()[1], r["types"])
r = call("types", {"binary_id": bid, "kind": "struct", "limit": 3})
print([(x["key"], x["source"]) for x in r["rows"]], r.get("next_offset"))
r = call("remove_types", {"binary_id": bid, "kind": "signature", "address": "0x1175"})
print(r["removed"])
p.stdin.close()
p.wait(timeout=30)

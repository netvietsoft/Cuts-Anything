#!/usr/bin/env python3
"""mcp_call.py <zword-mcp> <store> <import_root> <tool> <json-args> [<wall-s>]

Starts zword-mcp on stdio, initializes, makes one tools/call, prints the
elapsed milliseconds and the head of the reply, and kills the server after
the wall limit if no reply came. Exits 2 on a timeout.
"""
import json
import subprocess
import sys
import threading
import time

exe, store, root, tool, args = sys.argv[1:6]
wall = float(sys.argv[6]) if len(sys.argv) > 6 else 30.0
p = subprocess.Popen([exe, "--store", store, "--import-root", root],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def send(obj):
    p.stdin.write((json.dumps(obj) + "\n").encode())
    p.stdin.flush()


replies = {}


def reader():
    for line in p.stdout:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "id" in msg:
            replies[msg["id"]] = msg


threading.Thread(target=reader, daemon=True).start()
send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
      "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                 "clientInfo": {"name": "probe", "version": "0"}}})
deadline = time.time() + 30
while 1 not in replies and time.time() < deadline:
    time.sleep(0.01)
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
start = time.time()
send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
      "params": {"name": tool, "arguments": json.loads(args)}})
while 2 not in replies and time.time() - start < wall:
    time.sleep(0.01)
elapsed = int((time.time() - start) * 1000)
if 2 not in replies:
    print(f"TIMEOUT after {elapsed} ms")
    p.kill()
    sys.exit(2)
reply = replies[2]
text = reply.get("result", {}).get("content", [{}])[0].get("text", json.dumps(reply))
try:
    status = json.loads(text).get("status")
except ValueError:
    status = None
print(f"{elapsed} ms status={status} {text[:300]}")
# Watch CPU for a few seconds after the reply: a background build that
# keeps spinning shows here.
try:
    import os
    def ticks():
        with open(f"/proc/{p.pid}/stat") as f:
            parts = f.read().rsplit(")", 1)[1].split()
        return int(parts[11]) + int(parts[12])
    t0 = ticks(); time.sleep(5); t1 = ticks()
    print(f"server cpu after reply: {(t1 - t0) / os.sysconf('SC_CLK_TCK'):.2f} s in 5 s")
except Exception as e:
    print("cpu watch unavailable:", e)
p.kill()

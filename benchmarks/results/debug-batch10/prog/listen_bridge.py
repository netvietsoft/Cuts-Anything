#!/usr/bin/env python3
"""Test harness: listen on a Unix socket, accept one connection, and join it
to the standard input and output of a command, like
`socat UNIX-LISTEN:PATH EXEC:'gdbserver - ./prog'` (socat is not installed
here). Usage: listen_bridge.py PATH COMMAND [ARGS...]"""
import os
import selectors
import socket
import subprocess
import sys

path = sys.argv[1]
if os.path.exists(path):
    os.unlink(path)
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
server.listen(1)
conn, _ = server.accept()
child = subprocess.Popen(sys.argv[2:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
sel = selectors.DefaultSelector()
sel.register(conn, selectors.EVENT_READ, "sock")
sel.register(child.stdout, selectors.EVENT_READ, "child")
done = False
while not done:
    for key, _ in sel.select():
        if key.data == "sock":
            data = conn.recv(65536)
            if not data:
                done = True
                break
            child.stdin.write(data)
            child.stdin.flush()
        else:
            data = os.read(child.stdout.fileno(), 65536)
            if not data:
                done = True
                break
            conn.sendall(data)
conn.close()
try:
    child.stdin.close()
    child.wait(timeout=2)
except Exception:
    child.kill()
os.unlink(path)

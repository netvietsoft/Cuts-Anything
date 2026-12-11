#!/usr/bin/env python3
"""Join this process's standard input and output to a Unix socket: the
`socat - UNIX-CONNECT:PATH` a user would run, for testing zword's pipe
transport against a debug server that listens on a Unix socket."""
import os
import selectors
import socket
import sys

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(sys.argv[1])
sel = selectors.DefaultSelector()
sel.register(sys.stdin.buffer, selectors.EVENT_READ, "in")
sel.register(sock, selectors.EVENT_READ, "sock")
stdin = sys.stdin.buffer.fileno()
stdout = sys.stdout.buffer.fileno()
while True:
    for key, _ in sel.select():
        if key.data == "in":
            data = os.read(stdin, 65536)
            if not data:
                sock.close()
                sys.exit(0)
            sock.sendall(data)
        else:
            data = sock.recv(65536)
            if not data:
                sys.exit(0)
            os.write(stdout, data)

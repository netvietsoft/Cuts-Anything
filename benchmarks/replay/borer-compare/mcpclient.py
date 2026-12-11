"""Minimal newline-delimited JSON-RPC stdio MCP client (stdlib only).

Request timeouts are enforced by one watchdog thread per session, started before the first
request. A request only sets and clears a deadline. Until batch 7 every request started its
own threading.Timer inside the window `call` times, which added about 0.1 ms to each timed
cuts and Borer call; Ghidra's live client had no such timer."""
import json
import os
import subprocess
import threading
import time
import weakref

WATCH_INTERVAL_S = 0.25  # how often the watchdog looks at the deadline


class McpError(RuntimeError):
    pass


def _watch(ref):
    """The session's watchdog. It holds only a weak reference, so it ends when the client
    is closed or dropped (some callers close the server themselves)."""
    while True:
        time.sleep(WATCH_INTERVAL_S)
        mcp = ref()
        if mcp is None or mcp._closed:
            return
        deadline = mcp._deadline
        if deadline is not None and time.monotonic() > deadline:
            mcp._expire()
            return
        del mcp


class Mcp:
    def __init__(self, argv, env=None, cwd=None, stderr_path=None, preexec_cpus=None):
        self.seq = 0
        self.timed_out = False
        self._deadline = None
        self._closed = False
        self.stderr = open(stderr_path or os.devnull, "wb")
        if preexec_cpus:
            argv = ["taskset", "-c", preexec_cpus, *argv]
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr,
            env=env, cwd=cwd)
        self._start_watchdog()
        self.init = self.request("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "borer-compare", "version": "1"}})
        self.notify("notifications/initialized")

    def _write(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def notify(self, method):
        self._write({"jsonrpc": "2.0", "method": method})

    def _start_watchdog(self):
        self._watchdog = threading.Thread(target=_watch, args=(weakref.ref(self),), daemon=True)
        self._watchdog.start()

    def request(self, method, params, timeout=None):
        """A request that outlives `timeout` seconds kills the server and raises. The
        timeout is checked every WATCH_INTERVAL_S, so it can fire that much late."""
        self.seq += 1
        self._deadline = time.monotonic() + timeout if timeout else None
        try:
            return self._exchange(method, params)
        finally:
            self._deadline = None

    def _expire(self):
        self.timed_out = True
        self.proc.kill()

    def _exchange(self, method, params):
        self._write({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params})
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise McpError("timeout" if self.timed_out else
                               "server closed stdout (exit %s)" % self.proc.poll())
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == self.seq:
                if "error" in msg:
                    raise McpError(json.dumps(msg["error"])[:2000])
                return msg["result"]

    def tools(self):
        out, cursor = [], None
        while True:
            res = self.request("tools/list", {"cursor": cursor} if cursor else {})
            out += res.get("tools", [])
            cursor = res.get("nextCursor")
            if not cursor:
                return out

    def call(self, tool, _timeout=None, **arguments):
        """Returns (payload, is_error, seconds). payload is structuredContent or text."""
        start = time.perf_counter()
        res = self.request("tools/call", {"name": tool, "arguments": arguments}, _timeout)
        took = time.perf_counter() - start
        payload = res.get("structuredContent")
        if payload is None:
            text = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
            try:
                payload = json.loads(text)
            except ValueError:
                payload = text
        return payload, bool(res.get("isError")), took

    def close(self):
        """Closes the server and returns its rusage (utime+stime seconds, maxrss KiB)."""
        self._closed = True
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        reaper = threading.Timer(20, self.proc.kill)
        reaper.daemon = True
        reaper.start()
        try:
            _, status, ru = os.wait4(self.proc.pid, 0)
        except ChildProcessError:
            return None
        finally:
            reaper.cancel()
        self.proc.returncode = status
        self.stderr.close()
        return {"cpu_s": ru.ru_utime + ru.ru_stime, "peak_rss_kib": ru.ru_maxrss}

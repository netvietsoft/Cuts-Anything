"""The gate's MCP client starts no thread inside a timed call (python3 -m unittest test_mcpclient).

Until batch 7 `Mcp.request` started a threading.Timer for every request inside the window
`Mcp.call` times. That added about 0.1 ms to every timed cuts and Borer MCP call in the
Borer gate and the Ghidra comparison, where Ghidra's live client had no timer."""
import ast
import gc
import os
import sys
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import mcpclient  # noqa: E402

SERVER = r'''
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" in msg:
        result = {"structuredContent": {"ok": True}} if msg["method"] == "tools/call" else {"ok": True}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
        sys.stdout.flush()
'''
POSIX = unittest.skipUnless(hasattr(os, "wait4"), "the client reads rusage with os.wait4 (POSIX)")
HUNG = "import sys, time\nsys.stdout.write('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\\n'); sys.stdout.flush()\ntime.sleep(60)\n"


class NoThreadPerRequest(unittest.TestCase):
    @POSIX
    def test_timed_calls_start_no_thread(self):
        mcp = mcpclient.Mcp([sys.executable, "-c", SERVER])
        try:
            started = []
            original = threading.Thread.start

            def spy(self, *args, **kwargs):
                started.append(self)
                return original(self, *args, **kwargs)
            threading.Thread.start = spy
            try:
                for _ in range(20):
                    payload, is_error, took = mcp.call("anything", _timeout=30, x=1)
                    self.assertEqual(payload, {"ok": True})
                    self.assertFalse(is_error)
                    self.assertGreater(took, 0)
            finally:
                threading.Thread.start = original
            self.assertEqual(started, [], "a call started a thread inside its timed window")
            self.assertIsNone(mcp._deadline)
        finally:
            mcp.close()

    def test_request_function_constructs_no_timer_or_thread(self):
        tree = ast.parse((HERE / "mcpclient.py").read_text(encoding="utf-8"))
        bad = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in ("request", "call", "_exchange", "_write"):
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Attribute) and inner.attr in ("Timer", "Thread"):
                        bad.append((node.name, inner.attr))
        self.assertEqual(bad, [])


class Watchdog(unittest.TestCase):
    def test_a_hung_request_is_killed_and_reported_as_timeout(self):
        mcp = mcpclient.Mcp([sys.executable, "-c", HUNG])  # answers initialize, then hangs
        start = time.monotonic()
        with self.assertRaises(mcpclient.McpError) as raised:
            mcp.request("tools/list", {}, timeout=0.3)
        self.assertEqual(str(raised.exception), "timeout")
        self.assertTrue(mcp.timed_out)
        self.assertLess(time.monotonic() - start, 5)
        mcp.proc.wait(timeout=10)

    @POSIX
    def test_the_watchdog_ends_when_the_client_is_closed_or_dropped(self):
        mcp = mcpclient.Mcp([sys.executable, "-c", SERVER])
        watchdog = mcp._watchdog
        mcp.close()
        watchdog.join(timeout=5)
        self.assertFalse(watchdog.is_alive())

        mcp = mcpclient.Mcp([sys.executable, "-c", SERVER])
        watchdog, proc = mcp._watchdog, mcp.proc
        proc.stdin.close()   # a caller that closes the server itself and never calls close()
        proc.wait(timeout=10)
        del mcp
        gc.collect()
        watchdog.join(timeout=5)
        self.assertFalse(watchdog.is_alive())
        proc.stdout.close()


if __name__ == "__main__":
    unittest.main()

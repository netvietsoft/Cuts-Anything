"""The timed region of a live read holds no thread start (python3 -m unittest test_live_timing).

peer-compare-1's sandbox.StdioMcp.request started a threading.Timer inside every request,
which added about 0.1 ms to each of cuts's and Borer's live reads; angr's client had none."""
import ast
import subprocess
import sys
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sandbox  # noqa: E402

SERVER = r'''
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" in msg:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": True}}) + "\n")
        sys.stdout.flush()
'''
REQUEST_NAMES = {"request", "call", "rpc", "post", "tool"}  # one request: no thread at all
LIVE_NAMES = {"_live", "live", "_live_read", "mcp_live_read", "live_read"}  # a session: none inside the read loop
THREAD_CALLS = {"Timer", "Thread"}


def client():
    mcp = sandbox.StdioMcp.__new__(sandbox.StdioMcp)
    mcp.proc = subprocess.Popen([sys.executable, "-c", SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    mcp.seq = 0
    mcp._start_watchdog()
    return mcp


class StdioMcpTiming(unittest.TestCase):
    def test_request_starts_no_thread(self):
        mcp = client()
        try:
            started = []
            orig = threading.Thread.start

            def spy(self, *a, **k):
                started.append(self)
                return orig(self, *a, **k)
            threading.Thread.start = spy
            try:
                for _ in range(20):
                    self.assertEqual(mcp.request("ping", {}), {"ok": True})
            finally:
                threading.Thread.start = orig
            self.assertEqual(started, [], "a request started a thread inside its timed window")
            self.assertIsNone(mcp._deadline)
        finally:
            mcp.close()

    def test_watchdog_kills_a_hung_request(self):
        mcp = sandbox.StdioMcp.__new__(sandbox.StdioMcp)
        mcp.proc = subprocess.Popen([sys.executable, "-c", "import sys, time; sys.stdin.readline(); time.sleep(60)"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
        mcp.seq = 0
        mcp._start_watchdog()
        with self.assertRaises(RuntimeError):
            mcp.request("ping", {}, timeout=0.3)
        mcp.proc.wait(timeout=10)


class AdapterClientsStatic(unittest.TestCase):
    """No request function of sandbox.py or any adapter constructs a Timer or Thread, and
    no live-read function does so inside its read loop: a watchdog is per session."""

    def test_no_thread_construction_in_request_functions(self):
        files = [HERE / "sandbox.py", *sorted((HERE / "adapters").glob("*.py")),
                 *sorted((HERE.parent / "mainstream-compare" / "adapters").glob("*.py"))]
        bad = []
        for f in files:
            tree = ast.parse(f.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in REQUEST_NAMES | LIVE_NAMES:
                    scopes = [node] if node.name in REQUEST_NAMES else \
                        [n for n in ast.walk(node) if isinstance(n, (ast.For, ast.While))]
                    for sub in (s for scope in scopes for s in ast.walk(scope)):
                        if isinstance(sub, ast.Call):
                            name = sub.func.attr if isinstance(sub.func, ast.Attribute) else getattr(sub.func, "id", "")
                            if name in THREAD_CALLS:
                                bad.append(f"{f.name}:{node.name}:{sub.lineno}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()

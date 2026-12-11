"""Minimal stdio MCP client for cuts-mcp (standard library only)."""
import json, os, subprocess, time
from pathlib import Path


class Mcp:
    def __init__(self, server, store, import_root, tools="compact", extra=(), client="cuts-scorecard"):
        store = Path(store)
        store.mkdir(parents=True, exist_ok=True)
        home = store.parent
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        for name in ("CACHE", "CONFIG", "DATA", "STATE"):
            (home / name.lower()).mkdir(exist_ok=True)
            env[f"XDG_{name}_HOME"] = str(home / name.lower())
        self.argv = [str(server), "--tools", tools, "--store", str(store / "store"),
                     "--import-root", str(import_root), *extra]
        self.p = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=env, text=True, encoding="utf-8")
        self.n = 0
        self.raw = {}
        init, size = self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                             "clientInfo": {"name": client, "version": "1"}})
        self.raw["initialize_bytes"] = size
        self.instructions_bytes = len(((init or {}).get("result") or {}).get("instructions") or "")
        self.rpc("notifications/initialized", {}, notify=True)

    def rpc(self, method, params, notify=False):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.n += 1
            msg["id"] = self.n
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()
        if notify:
            return None, 0
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError(f"cuts-mcp exited (code {self.p.poll()}) during {method}")
            r = json.loads(line)
            if r.get("id") == self.n:
                return r, len(line.encode("utf-8"))

    def tools_list_bytes(self):
        _, size = self.rpc("tools/list", {})
        return size

    def call(self, tool, **args):
        """-> (body dict, reply text bytes, ms, error string or None)."""
        t = time.perf_counter()
        r, _ = self.rpc("tools/call", {"name": tool, "arguments": args})
        ms = (time.perf_counter() - t) * 1000
        if "error" in r:
            text = json.dumps(r["error"])
            return {}, len(text.encode()), ms, f"rpc error: {r['error'].get('message', '')[:200]}"
        result = r.get("result") or {}
        text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        try:
            body = json.loads(text)
        except ValueError:
            body = {"_raw": text}
        err = None
        if result.get("isError"):
            err = (body.get("error") if isinstance(body, dict) else None) or text[:200]
            err = str(err)[:200]
        return body, len(text.encode("utf-8")), ms, err

    def poll(self, tool, tries=1200, **args):
        """Repeat a call while the reply says preparing."""
        total_bytes, total_ms = 0, 0.0
        for _ in range(tries):
            body, size, ms, err = self.call(tool, **args)
            total_bytes += size
            total_ms += ms
            if not (isinstance(body, dict) and body.get("status") == "preparing"):
                return body, size, total_ms, err
            time.sleep(0.05)
        return body, size, total_ms, err

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=30)
        except Exception:  # noqa: BLE001
            self.p.kill()

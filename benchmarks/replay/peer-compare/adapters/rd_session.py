"""In-sandbox MCP session driver for rust-debugger (Python 3 stdlib only).

This file runs INSIDE the offline bubblewrap sandbox that rust-debugger.py builds:
rust-debugger's MCP server is HTTP on 127.0.0.1, and the sandbox has its own network
namespace, so the client has to live in the same namespace as the server. It never
touches the network outside the sandbox (there is none) and only talks to the server
it started.

Usage (inside the sandbox):  python3 -I /adapter/rd_session.py '<spec json>'

spec = {
  "exe": "/opt/rd/rust-debugger",
  "binary": "/corpus/<name>",
  "wait_analysis_s": 900,          # wait until the server holds an analysis
  "calls": [ {"name": tool, "args": {...}, "page": null|"decompile"|"list_functions",
              "repeat": 1} ... ],
  "call_timeout_s": 600
}

Prints one JSON object on stdout: per-call replies and latencies, the time the server
took to listen and to hold an analysis, and the server process's own CPU time and peak
RSS read from /proc just before it is stopped.
"""
import http.client
import json
import os
import subprocess
import sys
import threading
import time

TICK = os.sysconf("SC_CLK_TCK")


def proc_usage(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        utime, stime = int(fields[11]), int(fields[12])
        hwm = None
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
        return {"cpu_s": (utime + stime) / TICK, "user_s": utime / TICK, "sys_s": stime / TICK,
                "peak_rss_kib": hwm}
    except OSError:
        return None


class Client:
    def __init__(self, port, timeout):
        self.port, self.timeout, self.next_id = port, timeout, 1
        self.rpc_s = 0.0  # summed request -> full reply body, nothing else

    def rpc(self, method, params=None):
        body = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        self.next_id += 1
        if params is not None:
            body["params"] = params
        data = json.dumps(body)
        headers = {"Content-Type": "application/json", "Host": f"127.0.0.1:{self.port}"}
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            t0 = time.perf_counter()
            conn.request("POST", "/mcp", data, headers)
            resp = conn.getresponse()
            raw = resp.read()
            self.rpc_s += time.perf_counter() - t0
        finally:
            conn.close()
        return json.loads(raw.decode("utf-8", "replace"))

    def call(self, name, args):
        reply = self.rpc("tools/call", {"name": name, "arguments": args})
        if "error" in reply:
            return {"ok": False, "rpc_error": reply["error"]}
        result = reply.get("result", {})
        content = result.get("structuredContent")
        if content is None:
            try:
                content = json.loads(result["content"][0]["text"])
            except (KeyError, IndexError, ValueError):
                content = {"text": str(result)[:2000]}
        if isinstance(content, dict):
            content.setdefault("_is_error", result.get("isError"))
        return content


def payload(content):
    """The envelope may wrap the tool's own result; return the inner dict."""
    if isinstance(content, dict):
        for key in ("result", "data"):
            inner = content.get(key)
            if isinstance(inner, dict):
                return inner
    return content


def paged(client, call):
    name, args, mode = call["name"], dict(call.get("args", {})), call.get("page")
    if mode == "decompile":
        pieces, offset, replies = [], 0, 0
        while True:
            args["offset"] = offset
            reply = client.call(name, args)
            replies += 1
            inner = payload(reply)
            code = inner.get("code") if isinstance(inner, dict) else None
            if code is None:
                return {"ok": False, "reply": reply, "pages": replies}
            pieces.append(code)
            nxt = inner.get("next_offset")
            if not inner.get("truncated") or nxt is None or nxt <= offset:
                break
            offset = nxt
        return {"ok": True, "code": "\n".join(pieces), "pages": replies,
                "address": inner.get("address"), "meta": {k: v for k, v in inner.items() if k != "code"}}
    if mode == "list_functions":
        rows, offset, replies = [], 0, 0
        while True:
            args.update(offset=offset, limit=1000)
            reply = client.call(name, args)
            replies += 1
            inner = payload(reply)
            items = None
            if isinstance(inner, dict):
                for key in ("functions", "items"):
                    if isinstance(inner.get(key), list):
                        items = inner[key]
            if items is None:
                return {"ok": False, "reply": reply, "pages": replies, "rows": rows}
            rows += items
            offset += len(items)
            total = inner.get("total")
            if not items or (total is not None and offset >= total) or (total is None and len(items) < 1000):
                break
        return {"ok": True, "rows": rows, "pages": replies}
    return {"ok": True, "reply": client.call(name, args), "pages": 1}


def main():
    spec = json.loads(sys.argv[1])
    t0 = time.perf_counter()
    proc = subprocess.Popen([spec.get("exe", "/opt/rd/rust-debugger"), "--serve", "0", spec["binary"]],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    out = {"binary": spec["binary"], "calls": []}
    port, log = None, []
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip()
        log.append(line)
        if "listening on http://127.0.0.1:" in line:
            port = int(line.split("127.0.0.1:")[1].split("/")[0])
            break
    if port is None:
        proc.wait()
        out.update(ok=False, error="server did not start", exit_code=proc.returncode,
                   stdout_tail=log[-20:], stderr_tail=proc.stderr.read().decode("utf-8", "replace")[-2000:])
        print(json.dumps(out))
        return
    out["listen_s"] = time.perf_counter() - t0
    err_tail = []

    def drain(stream, keep):
        for raw in stream:
            keep.append(raw.decode("utf-8", "replace").rstrip())
            del keep[:-50]
    threading.Thread(target=drain, args=(proc.stdout, log), daemon=True).start()
    threading.Thread(target=drain, args=(proc.stderr, err_tail), daemon=True).start()

    client = Client(port, spec.get("call_timeout_s", 600))
    try:
        if spec.get("wait_analysis_s"):
            deadline = time.perf_counter() + spec["wait_analysis_s"]
            status = None
            while time.perf_counter() < deadline:
                status = client.call("get_function_count", {})
                inner = payload(status)
                count = inner.get("count", inner.get("function_count")) if isinstance(inner, dict) else None
                if status.get("ok") is not False and not status.get("_is_error") and count:
                    break
                time.sleep(0.05)
            out["analysis_ready_s"] = time.perf_counter() - t0
            out["function_count_reply"] = status
        for call in spec.get("calls", []):
            for _ in range(int(call.get("repeat", 1))):
                c0, r0 = time.perf_counter(), client.rpc_s
                res = paged(client, call)
                res["latency_s"] = time.perf_counter() - c0
                res["rpc_s"] = client.rpc_s - r0  # round trips only (every page)
                res["since_start_s"] = time.perf_counter() - t0
                res["name"] = call["name"]
                out["calls"].append(res)
        out["ok"] = True
    except Exception as error:  # noqa: BLE001 - reported, not hidden
        out.update(ok=False, error=f"{type(error).__name__}: {error}")
    out["server"] = proc_usage(proc.pid)
    out["server_alive"] = proc.poll() is None
    proc.kill()
    proc.wait()
    out["server_stdout_tail"] = log[-15:]
    out["server_stderr_tail"] = err_tail[-15:]
    out["total_s"] = time.perf_counter() - t0
    print(json.dumps(out))


if __name__ == "__main__":
    main()

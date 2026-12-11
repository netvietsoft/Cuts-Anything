"""In-sandbox MCP session driver for windy (Python 3 stdlib only).

This file runs INSIDE the offline bubblewrap sandbox that windy.py builds. windy's MCP
server is streamable HTTP on 127.0.0.1 (rmcp), and the sandbox has its own network
namespace, so the client has to live in the same namespace as the server. It only talks
to the server it started; there is no other network.

Usage (inside the sandbox):  python3 -I /adapter/windy_session.py '<spec json>'

spec = {
  "exe": "/tool/windy", "data_dir": "/out/home/<x>", "port": 8765,
  "call_timeout_s": 600,
  "ops": [ {"op": ..., ...}, ... ]
}

Ops (each appends one record to "results"; every record has "calls", the number of MCP
tools/call requests it issued, and "latency_s"):
  {"op": "start", "path"|"target_id": ..., "intent": ..., "question": ..., "budget": ...,
   "follow": true}
      investigation_start, then (follow) executes the returned `__poll_open`-style
      continuation ("continue when target is ready") while the state is `pending`.
      Records the final envelope; `$target` is set from its target_id.
  {"op": "evidence", "va": "0x..", "include_agent_text": bool, "max_agent_instructions": n,
   "max_items": n}
      Executes the most recent "verify candidate" get_function_evidence ticket with
      `inputs` that retarget it to `va` (the server merges inputs into the bound
      arguments; see windy.py docstring).
  {"op": "status", "id": "$target"|...}
  {"op": "read", "cursor": ...}  evidence_read on the last investigation.

Prints one JSON object: the records, listen time, and the server's own CPU time and peak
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
        return {"cpu_s": (utime + stime) / TICK, "peak_rss_kib": hwm}
    except OSError:
        return None


class Client:
    def __init__(self, port, timeout):
        self.port, self.timeout, self.next_id, self.session = port, timeout, 1, None
        self.calls = 0
        self.rpc_s = 0.0  # summed request -> full reply body, nothing else

    def post(self, body):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": "2025-11-25",
                   "Host": f"127.0.0.1:{self.port}"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        data = json.dumps(body)
        try:
            t0 = time.perf_counter()
            conn.request("POST", "/mcp", data, headers)
            resp = conn.getresponse()
            raw = resp.read()
            self.rpc_s += time.perf_counter() - t0
            sid = resp.getheader("Mcp-Session-Id")
            if sid:
                self.session = sid
            raw = raw.decode("utf-8", "replace")
        finally:
            conn.close()
        if not raw.strip():
            return None
        if raw.lstrip().startswith("{"):
            return json.loads(raw)
        last = None
        for line in raw.splitlines():
            if line.startswith("data:"):
                data = line[5:].strip()
                if data:
                    try:
                        msg = json.loads(data)
                    except ValueError:
                        continue
                    if isinstance(msg, dict) and ("result" in msg or "error" in msg):
                        last = msg
        return last

    def rpc(self, method, params=None, notify=False):
        body = {"jsonrpc": "2.0", "method": method}
        if not notify:
            body["id"] = self.next_id
            self.next_id += 1
        if params is not None:
            body["params"] = params
        return self.post(body)

    def initialize(self):
        r = self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "bench-adapter", "version": "1"}})
        self.rpc("notifications/initialized", notify=True)
        return r

    def call(self, name, args):
        self.calls += 1
        reply = self.rpc("tools/call", {"name": name, "arguments": args})
        if reply is None:
            return {"_rpc_error": "empty reply"}
        if "error" in reply:
            return {"_rpc_error": reply["error"]}
        result = reply.get("result", {})
        content = result.get("structuredContent")
        if content is None:
            try:
                content = json.loads(result["content"][0]["text"])
            except (KeyError, IndexError, ValueError, TypeError):
                content = {"text": str(result)[:4000]}
        if isinstance(content, dict):
            content["_is_error"] = result.get("isError")
            texts = [c.get("text") for c in result.get("content") or [] if isinstance(c, dict)]
            if texts:
                content["_text"] = texts[0][:4000] if texts[0] else None
        return content


def data_of(env):
    if isinstance(env, dict) and isinstance(env.get("data"), dict):
        return env["data"]
    return env if isinstance(env, dict) else {}


def actions_of(env):
    d = data_of(env)
    acts = d.get("next_actions") or (env.get("next_actions") if isinstance(env, dict) else None)
    return acts or []


def action_id(act):
    try:
        return act["execute"]["arguments"]["action_id"]
    except (KeyError, TypeError):
        return None


def state_of(env):
    if not isinstance(env, dict):
        return None
    return env.get("state") or data_of(env).get("state")


def artifact_of(env):
    if not isinstance(env, dict):
        return None
    art = env.get("artifact") or data_of(env).get("artifact")
    return art if isinstance(art, dict) and art.get("cursor") else None


def read_artifact(client, investigation_id, art):
    """Pages an oversized result through evidence_read and parses the reassembled JSON.
    Each page asks for at most `size` bytes of chunk inside an 8 KiB reply; when the
    escaped reply is still too large (it comes back as another artifact), the page size
    is halved."""
    pieces, cursor, size, pages = [], art["cursor"], 4096, 0
    while cursor and pages < 100000:
        env = client.call("evidence_read", {"investigation_id": investigation_id,
                                            "cursor": cursor, "max_bytes": size,
                                            "max_output_bytes": 8192})
        d = data_of(env)
        if "chunk" not in d:
            if artifact_of(env) and size > 256:
                size //= 2
                continue
            return None, pages, env
        pages += 1
        pieces.append(d["chunk"])
        cursor = d.get("next_cursor")
    body = "".join(pieces)
    try:
        return json.loads(body), pages, None
    except ValueError:
        return {"_raw": body}, pages, None


def main():
    spec = json.loads(sys.argv[1])
    port = int(spec.get("port", 8765))
    t0 = time.perf_counter()
    proc = subprocess.Popen([spec.get("exe", "/tool/windy"), "--data-dir", spec["data_dir"],
                             "serve-mcp", "--bind", f"127.0.0.1:{port}",
                             "--endpoint-file", "/tmp/endpoint.txt"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            stdin=subprocess.DEVNULL)
    logs = []

    def drain(stream):
        for raw in stream:
            logs.append(raw.decode("utf-8", "replace").rstrip())
            del logs[:-60]
    for s in (proc.stdout, proc.stderr):
        threading.Thread(target=drain, args=(s,), daemon=True).start()
    out = {"results": []}
    deadline = time.perf_counter() + 30
    up = False
    while time.perf_counter() < deadline and proc.poll() is None:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c.request("GET", "/healthz")
            up = c.getresponse().status == 200
            c.close()
            if up:
                break
        except OSError:
            time.sleep(0.01)
    out["listen_s"] = time.perf_counter() - t0
    if not up:
        proc.kill()
        proc.wait()
        out.update(ok=False, error="server did not start", log=logs[-30:])
        print(json.dumps(out))
        return
    client = Client(port, spec.get("call_timeout_s", 600))
    variables = {}
    last_evidence_ticket = None
    last_investigation = None
    try:
        client.initialize()
        for op in spec.get("ops", []):
            c0, calls0, r0 = time.perf_counter(), client.calls, client.rpc_s
            kind = op["op"]
            rec = {"op": kind}
            if kind == "start":
                args = {k: op[k] for k in ("path", "target_id", "intent", "question", "budget")
                        if k in op}
                if args.get("target_id") == "$target":
                    args["target_id"] = variables.get("target")
                env = client.call("investigation_start", args)
                trail = [env]
                polls = 0
                prev = None
                reused = 0
                while op.get("follow", True) and state_of(env) == "pending" and polls < 2000:
                    acts = actions_of(env)
                    aid = action_id(acts[0]) if acts else None
                    if not aid and prev and artifact_of(env):
                        # A pending reply over the inline budget arrives as an artifact
                        # (e.g. a large catalog). The open ticket is re-issued unchanged
                        # while the job is pending, so execute the previous one again
                        # instead of paging the artifact.
                        aid = prev
                        reused += 1
                    if not aid:
                        break
                    prev = aid
                    env = client.call("investigation_step", {"action_id": aid})
                    polls += 1
                    trail.append(env)
                rec.update(final=env, polls=polls, reused_ticket=reused,
                           trail_states=[state_of(e) for e in trail])
                d = data_of(env)
                tid = d.get("target_id") or (env.get("target_id") if isinstance(env, dict) else None)
                if tid:
                    variables["target"] = tid
                last_investigation = d.get("investigation_id") or env.get("investigation_id")
                for e in trail:
                    for a in actions_of(e):
                        if str(a.get("purpose", "")).startswith("verify candidate"):
                            last_evidence_ticket = action_id(a)
                rec["evidence_ticket"] = last_evidence_ticket
            elif kind == "ticket":
                # investigation_start on the open target with each question in turn until
                # the reply carries a "verify candidate" get_function_evidence ticket.
                last_evidence_ticket = None
                for q in op["questions"]:
                    env = client.call("investigation_start",
                                      {"target_id": variables.get("target"),
                                       "intent": op.get("intent", "trace"),
                                       "question": q, "budget": "normal"})
                    last_investigation = data_of(env).get("investigation_id") or last_investigation
                    for a in actions_of(env):
                        if str(a.get("purpose", "")).startswith("verify candidate"):
                            last_evidence_ticket = action_id(a)
                            break
                    if last_evidence_ticket:
                        break
                rec.update(evidence_ticket=last_evidence_ticket,
                           final={"state": "complete" if last_evidence_ticket else "error"})
            elif kind == "evidence":
                if not last_evidence_ticket:
                    rec["error"] = "no get_function_evidence ticket available"
                else:
                    inputs = {"va": op["va"]}
                    for k in ("include_agent_text", "max_agent_instructions", "max_items"):
                        if k in op:
                            inputs[k] = op[k]
                    rec["final"] = client.call("investigation_step",
                                               {"action_id": last_evidence_ticket,
                                                "inputs": inputs,
                                                "max_output_bytes": 8192})
            elif kind == "status":
                ident = op.get("id")
                if ident == "$target":
                    ident = variables.get("target")
                rec["final"] = client.call("windy_status", {"id": ident} if ident else {})
            elif kind == "read":
                rec["final"] = client.call("evidence_read", {"investigation_id": last_investigation,
                                                             "cursor": op["cursor"],
                                                             "max_bytes": op.get("max_bytes", 8192)})
            elif kind == "sleep":
                time.sleep(op.get("s", 1))
            art = artifact_of(rec.get("final"))
            if art and op.get("read_artifacts", True) and last_investigation:
                body, pages, err = read_artifact(client, last_investigation, art)
                rec.update(artifact_body=body, artifact_pages=pages, artifact_error=err,
                           artifact_total_bytes=art.get("total_bytes"))
            rec["calls"] = client.calls - calls0
            rec["latency_s"] = time.perf_counter() - c0
            rec["rpc_s"] = client.rpc_s - r0  # round trips only (artifact pages included)
            rec["since_start_s"] = time.perf_counter() - t0
            rec["server_cpu_s"] = (proc_usage(proc.pid) or {}).get("cpu_s")
            out["results"].append(rec)
        out["ok"] = True
    except Exception as error:  # noqa: BLE001 - reported, not hidden
        out.update(ok=False, error=f"{type(error).__name__}: {error}")
    out["server"] = proc_usage(proc.pid)
    out["server_alive"] = proc.poll() is None
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    out["server_log_tail"] = logs[-20:]
    out["total_s"] = time.perf_counter() - t0
    print(json.dumps(out))


if __name__ == "__main__":
    main()

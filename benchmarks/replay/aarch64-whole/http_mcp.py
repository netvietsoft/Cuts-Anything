import http.client, json, os, re, select, signal, subprocess
from contextlib import contextmanager
from pathlib import Path

# cuts-mcp --listen requires a bearer token on every request. A server
# started by a harness inherits this variable, so the server and this client
# agree on one token for the run. Set CUTS_MCP_HTTP_TOKEN to use another.
TOKEN_ENV = "CUTS_MCP_HTTP_TOKEN"
os.environ.setdefault(TOKEN_ENV, "cuts-replay-harness-token-" + os.urandom(16).hex())

class Client:
    def __init__(self, port):
        self.port = port
        self.connection = None
        self.session = None
        self.sequence = 0

    def __enter__(self):
        self.connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=90)
        _, initialized = self.send("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "cuts-real-artifact-speed-bench", "version": "1"},
        })
        self.session = initialized.getheader("Mcp-Session-Id")
        self.send("notifications/initialized", notification=True)
        return self

    def __exit__(self, *_):
        self.connection.close()

    def send(self, method, params=None, notification=False):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
            "Authorization": "Bearer " + os.environ[TOKEN_ENV],
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        request = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            request["params"] = params
        if not notification:
            self.sequence += 1
            request["id"] = self.sequence
        self.connection.request("POST", "/mcp", json.dumps(request), headers)
        response = self.connection.getresponse()
        body = response.read().decode()
        if notification:
            assert response.status == 202, (response.status, body)
            return None, response
        assert response.status == 200, (response.status, body)
        if "text/event-stream" in response.getheader("Content-Type", ""):
            reply = next(packet for line in body.splitlines() if line.startswith("data:")
                         and (packet := json.loads(line[5:])).get("id") == self.sequence)
        else:
            reply = json.loads(body)
        assert reply.get("id") == self.sequence and "error" not in reply, reply
        return reply["result"], response

    def call(self, tool, **args):
        result, _ = self.send("tools/call", {"name": tool, "arguments": args})
        assert not result.get("isError"), (tool, result.get("content"))
        if "structuredContent" in result:
            return result["structuredContent"]
        # cuts sends a result once, as the JSON text block, unless it is
        # started with --structured-content (no tool declares outputSchema).
        text = next(c["text"] for c in result["content"] if c.get("type") == "text")
        return json.loads(text)


@contextmanager
def server(exe, image, store, resources, cpus, jobs, sweep_jobs):
    command = ["/usr/bin/time", "-o", str(resources), "-f", "%e %U %S %M",
               "taskset", "-c", cpus, str(exe), "--jobs", str(jobs), "--listen", "127.0.0.1:0",
               "--store", str(store), "--import-root", str(image.parent)]
    if sweep_jobs is not None:
        command.extend(['--sweep-jobs', str(sweep_jobs)])
    with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as process:
        child = None
        try:
            ready, _, _ = select.select([process.stderr], [], [], 15)
            assert ready, "MCP server startup timed out"
            line = process.stderr.readline()
            match = re.search(r"http://127\.0\.0\.1:([0-9]+)/mcp", line)
            assert match, (line, process.poll())
            children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
            assert len(children) == 1, children
            child = int(children[0])
            yield int(match[1]), command, child
        finally:
            if child and process.poll() is None:
                try:
                    os.kill(child, signal.SIGINT)
                    process.communicate(timeout=15)
                except subprocess.TimeoutExpired:
                    os.kill(child, signal.SIGKILL)
                    process.communicate(timeout=15)
            elif process.poll() is None:
                process.terminate()
                process.communicate(timeout=15)

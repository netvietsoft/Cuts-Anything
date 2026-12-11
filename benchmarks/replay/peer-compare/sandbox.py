"""The one sandbox wrapper cuts and Borer run through in the peer comparison.

It is the same offline bubblewrap the peer adapters use (see adapters/README.md):
read-only /usr, the tool's binaries read-only at /tool, the corpus read-only at
/corpus, one writable directory at /out, no network (--unshare-all without
--share-net), pinned with taskset, and GNU time INSIDE the sandbox directly around
the tool, because a GNU time outside bwrap cannot see the tool's rusage through the
PID namespace. Standard library only."""
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path

GNU_TIME = "/usr/bin/time"
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CPU = os.environ.get("PEER_CPU", "11")
TIMEOUT = float(os.environ.get("CALL_TIMEOUT_S", "600"))
REPEAT = int(os.environ.get("PEER_REPEAT", "3"))


class Box:
    """One tool's sandbox: `bin_dir` read-only at /tool, `out_dir` writable at /out."""

    def __init__(self, bin_dir, out_dir, env=None):
        self.bin_dir = Path(bin_dir)
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.env = dict(env or {})

    def argv(self, inner, home="/tmp", cwd=None):
        args = ["bwrap",
                "--ro-bind", "/usr", "/usr",
                "--symlink", "usr/lib", "/lib",
                "--symlink", "usr/lib64", "/lib64",
                "--symlink", "usr/bin", "/bin",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--ro-bind", str(CORPUS), "/corpus",
                "--ro-bind", str(self.bin_dir), "/tool",
                "--bind", str(self.out_dir), "/out",
                "--clearenv",
                "--setenv", "HOME", home,
                "--setenv", "PATH", "/usr/bin",
                "--setenv", "LC_ALL", "C"]
        for key, value in self.env.items():
            args += ["--setenv", key, str(value)]
        args += ["--unshare-all", "--die-with-parent", "--chdir", cwd or "/tmp", *inner]
        return args

    def host(self, inner_path):
        """Host path of a /out/... path."""
        return self.out_dir / str(inner_path)[len("/out/"):]

    def run(self, inner, timeout=None, home="/tmp", cwd=None, stdin=None):
        """One measured process: taskset -c CPU bwrap ... /usr/bin/time <tool>."""
        tdir = self.out_dir / "time"
        tdir.mkdir(parents=True, exist_ok=True)
        fd, tfile = tempfile.mkstemp(prefix="t-", dir=tdir)
        os.close(fd)
        timed = [GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", "/out/time/" + Path(tfile).name, *inner]
        cmd = ["taskset", "-c", CPU, *self.argv(timed, home=home, cwd=cwd)]
        start = time.perf_counter()
        timed_out = False
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            out, err = proc.communicate(stdin, timeout=timeout or TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, 9)
            except ProcessLookupError:
                pass
            out, err = proc.communicate()
        wall = time.perf_counter() - start
        fields = Path(tfile).read_text().split()
        os.unlink(tfile)
        res = {"wall_outer": wall, "exit": proc.returncode, "timed_out": timed_out,
               "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}
        nums = [f for f in fields if f.replace(".", "", 1).isdigit()]
        if len(nums) >= 4:
            e, u, s, m = nums[-4:]
            res.update(wall=float(e), cpu=float(u) + float(s), rss=int(m))
        else:
            res.update(wall=wall, cpu=None, rss=None)
        return res


def combine(runs):
    """Sequential processes forming one answer: wall and CPU add up, RSS is the largest."""
    out = {"processes": len(runs),
           "wall": sum(r.get("wall") or 0 for r in runs),
           "cpu": sum(r.get("cpu") or 0 for r in runs) if all(r.get("cpu") is not None for r in runs) else None,
           "rss": max((r.get("rss") or 0 for r in runs), default=None),
           "ok": all(r.get("exit") == 0 and not r.get("timed_out") for r in runs)}
    return out


def median_of(samples, keys=("wall", "cpu", "rss")):
    good = [s for s in samples if s.get("ok", True)] or samples
    out = {}
    for k in keys:
        vals = [s[k] for s in good if s.get(k) is not None]
        out[k] = statistics.median(vals) if vals else None
    out["repeats"] = len(samples)
    out["ok_repeats"] = sum(1 for s in samples if s.get("ok", True))
    return out


def tree_bytes(path):
    total = 0
    for base, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(base, n)).st_size
            except OSError:
                pass
    return total


def fresh(path):
    path = Path(path)
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    return path


def proc_tree_cpu(root_pid):
    """CPU seconds of a live process tree from /proc schedstat (host view of the sandbox)."""
    total, todo = 0, [root_pid]
    while todo:
        p = todo.pop()
        try:
            for tid in os.listdir(f"/proc/{p}/task"):
                try:
                    total += int(Path(f"/proc/{p}/task/{tid}/schedstat").read_text().split()[0])
                except (OSError, ValueError, IndexError):
                    pass
            todo += [int(k) for k in Path(f"/proc/{p}/task/{p}/children").read_text().split()]
        except OSError:
            pass
    return total / 1e9


def proc_tree_hwm(root_pid):
    best, todo = 0, [root_pid]
    while todo:
        p = todo.pop()
        try:
            for line in Path(f"/proc/{p}/status").read_text().splitlines():
                if line.startswith("VmHWM:"):
                    best = max(best, int(line.split()[1]))
            todo += [int(k) for k in Path(f"/proc/{p}/task/{p}/children").read_text().split()]
        except (OSError, ValueError):
            pass
    return best


class StdioMcp:
    """Newline-delimited JSON-RPC MCP client for a server started inside a Box."""

    def __init__(self, box, inner, home="/tmp", cwd=None):
        cmd = ["taskset", "-c", CPU, *box.argv(inner, home=home, cwd=cwd)]
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, start_new_session=True)
        self.seq = 0
        # One watchdog thread per session, started here (outside every timed request): a
        # request only sets `_deadline`; the thread kills the server when a deadline
        # passes. peer-compare-1 started a threading.Timer inside every request's timed
        # window, which added about 0.1 ms to each live read.
        self._start_watchdog()
        self.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                    "clientInfo": {"name": "peer-compare", "version": "1"}})
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _start_watchdog(self):
        self._deadline = None
        self._wake = threading.Event()
        self._closed = False
        self._watchdog = threading.Thread(target=self._watch, daemon=True)
        self._watchdog.start()

    def _watch(self):
        while not self._closed:
            deadline = self._deadline
            if deadline is None:
                self._wake.wait(1.0)
                self._wake.clear()
                continue
            left = deadline - time.monotonic()
            if left <= 0:
                if self._deadline == deadline:
                    self.kill()
                    return
                continue
            self._wake.wait(min(left, 1.0))
            self._wake.clear()

    def _write(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def request(self, method, params, timeout=None):
        self.seq += 1
        self._deadline = time.monotonic() + (timeout or TIMEOUT)  # an assignment: no thread starts
        try:
            line = (json.dumps({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params}) + "\n").encode()
            t0 = time.perf_counter()
            self.proc.stdin.write(line)
            self.proc.stdin.flush()
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    raise RuntimeError("server closed stdout (exit %s)" % self.proc.poll())
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("id") == self.seq:
                    # The round trip: request written -> matching reply read. Decoding the
                    # tool's payload (call()) is not in it.
                    self.last_round_trip = time.perf_counter() - t0
                    if "error" in msg:
                        raise RuntimeError(json.dumps(msg["error"])[:500])
                    return msg["result"]
        finally:
            self._deadline = None

    def call(self, tool, **arguments):
        res = self.request("tools/call", {"name": tool, "arguments": arguments})
        payload = res.get("structuredContent")
        if payload is None:
            text = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
            try:
                payload = json.loads(text)
            except ValueError:
                payload = text
        if res.get("isError"):
            raise RuntimeError(str(payload)[:500])
        return payload

    def cpu(self):
        return proc_tree_cpu(self.proc.pid)

    def hwm(self):
        return proc_tree_hwm(self.proc.pid)

    def kill(self):
        try:
            os.killpg(self.proc.pid, 9)
        except ProcessLookupError:
            pass

    def close(self):
        self._closed = True
        self._wake.set()
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.kill()
            self.proc.wait()

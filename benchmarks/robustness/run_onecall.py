"""Robustness of the batch 10 one-call tools (run inside WSL; stdlib only).

    python3 -I run_onecall.py --cuts-mcp ZM --manifest M.json [--manifest M2.json] \
        --work DIR --out RESULTS.jsonl [--cpus 12-19] [--files 96] [--call-s 120] \
        [--file-s 900] [--rss-gib 4]

Picks a stratified subset (round robin over the strata of all manifests,
plain files up to 64 MiB, no container views) and, per file, in a fresh store
and a fresh cuts-mcp pinned to one CPU, calls: import_artifact,
find_function, list_functions (its middle row is the function the
later calls use), search_bytes, search_instructions,
search_constants, value_origin, value_uses, caller_args, emulate_function,
list_classes, read_class, annotate, annotations, define_types, apply_type,
load_debug_info, apply_signatures, signature_matches, diff_binaries (against
the next file of the same stratum), patch and patch_preview. A call that
answers status preparing is repeated (the documented continuation) until the
file's wall limit.

Every call has a hard wall limit: a call with no answer by then is a timeout,
the server is killed and a new one is started on the same store for the next
call. The server's resident memory is capped. Each call is classified as ok
(an answer with a status that is not failed or unsupported), unsupported,
failed_explicit (status failed, or an MCP error with a message), preparing
(still preparing at the limit), and the defect classes timeout, crash, panic,
oom, unbounded_output (over 4 MiB), bad_output (not JSON) and failed_silent
(an error with no message). One JSON line per file."""
import argparse
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_sweep import parse_cpus, proc_status  # noqa: E402

CAP = 4 << 20
DEFECTS = ("timeout", "crash", "panic", "oom", "unbounded_output", "bad_output", "failed_silent")


class Server:
    def __init__(self, a, store, root, cpu):
        self.a = a
        self.err = tempfile.TemporaryFile()
        argv = ["taskset", "-c", str(cpu), a.cuts_mcp, "--store", store, "--import-root", root,
                "--jobs", "1", "--sweep-jobs", "1"]
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err,
                                     start_new_session=True)
        self.replies = queue.Queue()
        self.peak = 0
        self.oom = False
        self.stop = threading.Event()
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._watch, daemon=True).start()
        self.seq = 0
        self.rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                "clientInfo": {"name": "robustness-onecall", "version": "1"}}, 60)
        self.proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.proc.stdin.flush()

    def _read(self):
        for line in self.proc.stdout:
            self.replies.put(line)
        self.replies.put(None)

    def _watch(self):
        while not self.stop.is_set():
            rss, hwm = proc_status(self.proc.pid)
            if hwm:
                self.peak = max(self.peak, hwm)
            if rss and rss > (self.a.rss_gib << 20):
                self.oom = True
                self.kill()
            self.stop.wait(0.1)

    def kill(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def rpc(self, method, params, timeout):
        self.seq += 1
        msg = {"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params}
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        end = time.perf_counter() + timeout
        while True:
            try:
                line = self.replies.get(timeout=max(0.05, end - time.perf_counter()))
            except queue.Empty:
                raise TimeoutError()
            if line is None:
                raise EOFError()
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if doc.get("id") == self.seq:
                return doc, len(line)

    def stderr(self):
        self.err.seek(0)
        return self.err.read().decode("utf-8", "replace")

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(20)
        except subprocess.TimeoutExpired:
            self.kill()
            self.proc.wait()
        self.stop.set()


class FileJob:
    def __init__(self, a, e, partner, cpu):
        self.a, self.e, self.partner, self.cpu = a, e, partner, cpu
        self.store = os.path.join(a.work, "stores", "%04d" % e["id"])
        self.root = os.path.dirname(e["local_path"])
        self.calls = []
        self.server = None
        self.peak = 0
        self.deadline = time.perf_counter() + a.file_s

    def start(self):
        if self.server:
            self.peak = max(self.peak, self.server.peak)
        self.server = Server(self.a, self.store, self.root, self.cpu)

    def call(self, tool, **args):
        """One tool call, repeated while it answers preparing; returns the payload or None."""
        rec = {"tool": tool, "n": 0, "s": 0.0}
        payload = None
        while True:
            left = min(self.a.call_s, self.deadline - time.perf_counter())
            if left <= 1:
                rec["class"] = rec.get("class") or "skipped_file_limit"
                break
            if self.server is None or self.server.proc.poll() is not None:
                self.start()
            t = time.perf_counter()
            rec["n"] += 1
            try:
                doc, size = self.server.rpc("tools/call", {"name": tool, "arguments": args}, left)
            except TimeoutError:
                rec["s"] += time.perf_counter() - t
                rec["class"] = "timeout" if left >= self.a.call_s else "file_limit"
                self.server.kill()
                self.server.close()
                self.peak = max(self.peak, self.server.peak)
                self.server = None
                break
            except (EOFError, OSError, BrokenPipeError):
                rec["s"] += time.perf_counter() - t
                err = self.server.stderr()
                rec["class"] = "oom" if self.server.oom else ("panic" if "panicked at" in err else "crash")
                rec["message"] = err[-400:]
                self.server.close()
                self.peak = max(self.peak, self.server.peak)
                self.server = None
                break
            rec["s"] += time.perf_counter() - t
            rec["bytes"] = size
            result = doc.get("result") or {}
            text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
            is_error = bool(result.get("isError") or doc.get("error"))
            if size > CAP:
                rec["class"] = "unbounded_output"
                break
            try:
                payload = json.loads(text) if text else (result.get("structuredContent") or None)
            except ValueError:
                payload = None
            if payload is None and result.get("structuredContent"):
                payload = result["structuredContent"]
            if is_error:
                msg = text or json.dumps(doc.get("error") or "")
                rec["class"] = "failed_explicit" if msg.strip() and msg.strip() not in ('""', "null") \
                    else "failed_silent"
                rec["message"] = msg[:300]
                if isinstance(payload, dict) and payload.get("status") == "unsupported":
                    rec["class"] = "unsupported"
                if "panicked" in msg:  # a panic the server caught and reported is still a panic
                    rec["class"] = "panic"
                break
            if not isinstance(payload, dict):
                rec["class"] = "bad_output"
                rec["message"] = text[:200]
                break
            status = payload.get("status")
            rec["status"] = status
            if status == "preparing":
                rec["class"] = "preparing"
                if payload.get("retry"):
                    args = dict(args, **{k: v for k, v in payload["retry"].items()
                                         if k in ("retry", "token")}) if isinstance(payload["retry"], dict) else args
                continue
            if status == "unsupported":
                rec["class"] = "unsupported"
            elif status in ("failed", "error"):
                rec["class"] = "failed_explicit"
            else:
                rec["class"] = "ok"
            if rec["class"] != "ok":
                rec["message"] = json.dumps({k: payload.get(k) for k in (
                    "message", "reason", "error", "unsupported_reason", "partial_reasons", "notes") if
                    payload.get(k)})[:300]
            break
        rec["s"] = round(rec["s"], 3)
        self.calls.append(rec)
        return payload if rec.get("class") == "ok" else None

    def run(self):
        e = self.e
        shutil.rmtree(self.store, ignore_errors=True)
        os.makedirs(self.store)
        t0 = time.perf_counter()
        name = os.path.basename(e["local_path"])
        b = {"path": name}
        budget = {"budget_ms": 20000}
        imp = self.call("import_artifact", path=name)
        bid = (imp or {}).get("binary_id")
        if bid:
            b = {"binary_id": bid}
        self.call("find_function", name="e", contains=True, ignore_case=True, limit=16, **b, **budget)
        listed = self.call("list_functions", limit=32, **b, **budget)
        rows = [f for f in ((listed or {}).get("functions") or []) if isinstance(f, dict)
                and f.get("kind") != "import" and f.get("address")]
        fn = rows[len(rows) // 2] if rows else None
        addr = fn["address"] if fn else None
        self.call("search_bytes", pattern="00 00 ?? 00", limit=8, **b, **budget)
        self.call("search_instructions", pattern="ret", limit=8, **b, **budget)
        self.call("search_constants", name="crc32", limit=8, **b, **budget)
        if addr:
            self.call("value_origin", at=addr, what="return", **b, **budget)
            self.call("value_uses", at=addr, what="param:1", limit=8, **b, **budget)
            self.call("caller_args", address=addr, arg=1, limit=8, **b, **budget)
            self.call("emulate_function", address=addr, args=["1", "2"], max_instructions=200000, **b,
                      **budget)
        classes = self.call("list_classes", limit=8, **b, **budget)
        crow = ((classes or {}).get("classes") or [])
        if crow and isinstance(crow[0], dict) and crow[0].get("name"):
            self.call("read_class", **{"class": crow[0]["name"]}, slot_limit=8, **b, **budget)
        if addr:
            self.call("annotate", edits=[{"kind": "function_name", "address": addr, "value": "robustness_probe"},
                                         {"kind": "address_comment", "address": addr, "value": "probe"}], **b,
                      **budget)
        self.call("annotations", limit=8, **b, **budget)
        self.call("define_types", c="struct rb_probe { int fd; char *name; unsigned long long n; };", **b,
                  **budget)
        if addr:
            self.call("apply_type", address=addr, signature="int f(struct rb_probe *p, int n)", **b, **budget)
        self.call("load_debug_info", dry_run=True, **b, **budget)
        self.call("apply_signatures", limit=8, time_limit_ms=60000, **b, **budget)
        self.call("signature_matches", limit=8, **b, **budget)
        if self.partner and os.path.dirname(self.partner["local_path"]) == self.root:
            self.call("diff_binaries", old_path=name, new_path=os.path.basename(self.partner["local_path"]),
                      view="summary", **budget)
        if addr:
            self.call("patch", set="rb", ops=[{"kind": "assemble", "address": addr, "text": "nop"}], **b, **budget)
            self.call("patch", set="rb2", ops=[{"kind": "bytes", "address": addr, "hex": "00"}], **b, **budget)
            self.call("patch_preview", set="rb2", limit=8, **b, **budget)
        if self.server:
            self.peak = max(self.peak, self.server.peak)
            err = self.server.stderr()
            self.server.close()
            if "panicked at" in err:
                self.calls.append({"tool": "<server>", "class": "panic", "message": err[err.find("panicked at"):][:400]})
        classes_seen = [c.get("class") for c in self.calls]
        worst = next((d for d in DEFECTS if d in classes_seen), None)
        rec = {"id": e["id"], "stratum": e["stratum"], "format": e.get("format"), "arch": e.get("arch"),
               "size": e["size"], "local_path": e["local_path"], "binary_id": bid, "function": addr,
               "partner": (self.partner or {}).get("id"), "outcome": worst or "no_defect",
               "wall_s": round(time.perf_counter() - t0, 2), "peak_rss_kib": self.peak, "calls": self.calls}
        shutil.rmtree(self.store, ignore_errors=True)
        return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cuts-mcp", required=True)
    ap.add_argument("--manifest", action="append", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cpus", default="12-19")
    ap.add_argument("--files", type=int, default=96)
    ap.add_argument("--call-s", type=int, default=120)
    ap.add_argument("--file-s", type=int, default=900)
    ap.add_argument("--rss-gib", type=int, default=4)
    a = ap.parse_args()
    by = {}
    for m in a.manifest:
        for e in json.load(open(m))["files"]:
            if "select" not in e and e["size"] <= (64 << 20) and os.path.exists(e["local_path"]):
                by.setdefault(e["stratum"], []).append(e)
    picks, rnd, taken = [], 0, set()
    while len(picks) < a.files and any(len(v) > rnd for v in by.values()):
        for v in by.values():
            if len(v) > rnd and len(picks) < a.files:
                i = (rnd * 7) % len(v)
                # The stride repeats in a small stratum: take the next file
                # not picked yet (two jobs on one file would share a store).
                while v[i]["id"] in taken:
                    i = (i + 1) % len(v)
                taken.add(v[i]["id"])
                picks.append((v[i], v[(i + 1) % len(v)] if len(v) > 1 else None))
        rnd += 1
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(l)["id"] for l in open(a.out) if l.strip()}
    work = queue.Queue()
    for p in sorted(picks, key=lambda p: -p[0]["size"]):
        if p[0]["id"] not in done:
            work.put(p)
    os.makedirs(os.path.join(a.work, "stores"), exist_ok=True)
    lock = threading.Lock()

    def worker(cpu):
        while True:
            try:
                e, partner = work.get_nowait()
            except queue.Empty:
                return
            try:
                rec = FileJob(a, e, partner, cpu).run()
            except Exception as error:  # a runner bug must not lose the file
                rec = {"id": e["id"], "stratum": e["stratum"], "outcome": "runner_error", "error": repr(error)[:400]}
            with lock:
                with open(a.out, "a") as f:
                    f.write(json.dumps(rec) + "\n")
                bad = [c["tool"] + ":" + c["class"] for c in rec.get("calls", []) if c.get("class") in DEFECTS]
                print("%4d %-24s %-14s %7.1fs %6.0fMiB %s" % (e["id"], e["stratum"][:24], rec["outcome"],
                                                             rec.get("wall_s", 0), (rec.get("peak_rss_kib") or 0) / 1024,
                                                             " ".join(bad)[:150]), flush=True)

    threads = [threading.Thread(target=worker, args=(c,)) for c in parse_cpus(a.cpus)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()

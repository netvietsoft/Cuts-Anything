"""Robustness sweep runner (run inside WSL; stdlib only).

    python3 -I run_sweep.py --cuts Z --cuts-mcp ZM --manifest MANIFEST.json \
        --work DIR --out RESULTS.jsonl [--cpus 3-10] [--wall-s 1200] [--rss-gib 4] \
        [--mcp-subset 60] [--only 1,2,3] [--label before]

For every manifest file, in a fresh store per file, one job pinned to one CPU:
  inspect -> import -> sweep-prepare -> sweep-run --all --workers 1 -> sweep-progress
  -> reopen + warm reads (functions page, find-function by name, decompile a mid
  function, callers, function-at)
and, for a stratified subset, the same questions through cuts-mcp
(import_artifact, start_sweep + sweep_job_status, find_function, decompile,
callers). Every process gets a wall-time limit and a resident-memory cap
enforced by a watchdog that samples /proc/PID/status (VmRSS/VmHWM) and kills
the process group when the cap is crossed. Each step is classified as ok,
failed_explicit (non-zero exit with a message, or a JSON status of failed or
unsupported), crash (killed by a signal we did not send), panic, timeout,
oom, bad_output or unbounded_output. The file then gets one outcome plus a
list of 'silent' problems found by checks that do not trust cuts's own
status: architecture versus the header (classify.py), zero functions on an
image with executable bytes, function addresses outside every segment, empty
decompiled text with a success status, and name lookups that do not
round-trip. One JSON line per file is appended to RESULTS.jsonl, so an
interrupted run resumes."""
import argparse
import json
import os
import queue
import shutil
import signal
import subprocess
import tempfile
import threading
import sys
import time

# python3 -I does not put the script's directory on sys.path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from classify import ELF_MACHINES, PE_MACHINES  # noqa: E402

READ_OUTPUT_CAP = 4 << 20  # a bounded read must not print more than this
NATIVE = ("pe", "elf", "macho", "macho-fat")


def parse_cpus(text):
    cpus = []
    for part in text.split(","):
        if "-" in part:
            a, b = part.split("-")
            cpus += list(range(int(a), int(b) + 1))
        else:
            cpus.append(int(part))
    return cpus


def proc_status(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            text = f.read()
    except OSError:
        return None, None
    rss = hwm = None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm = int(line.split()[1])
    return rss, hwm


def tree(pid):
    """pid and its descendants (via /proc/PID/task/*/children)."""
    out, todo = [], [pid]
    while todo:
        p = todo.pop()
        out.append(p)
        try:
            for t in os.listdir(f"/proc/{p}/task"):
                with open(f"/proc/{p}/task/{t}/children") as f:
                    todo += [int(c) for c in f.read().split()]
        except OSError:
            pass
    return out


GNU_TIME = "/usr/bin/time"


def measure(argv, cpu, timeout, rss_cap_kib, stdin_data=None, keep=8 << 20):
    """Run one process pinned to `cpu`. Returns a record with wall, cpu, peak
    RSS (KiB), exit code / signal, and why we killed it, if we did. Peak RSS
    comes from GNU time (it forks the measured process from its own small
    image; wait4 in this Python process would fold the driver's own size into
    a small child's figure)."""
    out = tempfile.TemporaryFile()
    err = tempfile.TemporaryFile()
    rss_fd, rss_file = tempfile.mkstemp(prefix="cuts-rb-rss-")
    os.close(rss_fd)
    start = time.perf_counter()
    proc = subprocess.Popen([GNU_TIME, "-q", "-f", "%M", "-o", rss_file, "taskset", "-c", str(cpu),
                             *map(str, argv)], stdin=subprocess.DEVNULL,
                            stdout=out, stderr=err, start_new_session=True)
    killed = {"why": None}
    peak = [0]
    done = threading.Event()

    def watch():
        deadline = start + timeout
        while not done.is_set():
            rss = 0
            for p in tree(proc.pid)[1:]:  # skip GNU time itself
                r, hwm = proc_status(p)
                rss += r or 0
                if hwm:
                    peak[0] = max(peak[0], hwm)
            if rss and rss > rss_cap_kib and not killed["why"]:
                killed["why"] = "oom"
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if time.perf_counter() > deadline and not killed["why"]:
                killed["why"] = "timeout"
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            done.wait(0.1)

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    _, status, ru = os.wait4(proc.pid, 0)
    done.set()
    watcher.join()
    wall = time.perf_counter() - start
    code = os.waitstatus_to_exitcode(status)
    try:
        lines = open(rss_file).read().split()
        os.unlink(rss_file)
    except OSError:
        lines = []
    gnu_peak = int(lines[-1]) if lines and lines[-1].isdigit() else 0
    # GNU time exits 128+N when the measured process died of signal N.
    # (cuts itself only exits 0, 1, 2 or 101.)
    if 128 < code <= 128 + 64 and not killed["why"]:
        code = -(code - 128)
    out.seek(0, 2)
    out_bytes = out.tell()
    out.seek(0)
    stdout = out.read(keep).decode("utf-8", "replace")
    err.seek(0, 2)
    err_bytes = err.tell()
    err.seek(max(0, err_bytes - 4000))
    stderr = err.read().decode("utf-8", "replace")
    out.close()
    err.close()
    rec = {"argv": [os.path.basename(str(argv[0]))] + [str(a) for a in argv[1:]][:8],
           "exit": code, "wall_s": round(wall, 3), "cpu_s": round(ru.ru_utime + ru.ru_stime, 3),
           "peak_rss_kib": max(peak[0], gnu_peak), "stdout_bytes": out_bytes,
           "stderr_bytes": err_bytes, "killed": killed["why"]}
    rec["class"], rec["message"] = classify_run(rec, stdout, stderr)
    try:
        rec["_json"] = json.loads(stdout) if stdout.strip() else None
    except ValueError:
        rec["_json"] = None
    return rec


def classify_run(rec, stdout, stderr):
    tail = stderr.strip()[-600:]
    if rec["killed"] == "oom":
        return "oom", "resident memory crossed the cap"
    if rec["killed"] == "timeout":
        return "timeout", "wall-time limit"
    if "panicked at" in stderr or rec["exit"] == 101:
        return "panic", tail
    if "memory allocation of" in stderr:
        return "oom", tail
    if rec["exit"] < 0:
        return "crash", "signal %d: %s" % (-rec["exit"], tail)
    try:
        doc = json.loads(stdout) if stdout.strip() else None
    except ValueError:
        doc = None
    if rec["exit"] != 0:
        # A refusal may be a JSON status on stdout instead of a stderr message.
        if isinstance(doc, dict) and doc.get("status") in ("unsupported", "failed", "error"):
            return ("unsupported" if doc["status"] == "unsupported" else "failed_explicit"), json.dumps(doc)[:400]
        return ("failed_explicit" if tail else "failed_silent"), tail or stdout[:300]
    if doc is None and stdout.strip():
        return "bad_output", stdout[:200]
    status = doc.get("status") if isinstance(doc, dict) else None
    if status in ("failed", "unsupported"):
        return "failed_explicit" if status == "failed" else "unsupported", json.dumps(doc)[:400]
    return "ok", None


def as_int(v):
    """An address printed as an integer or as a hexadecimal string."""
    if isinstance(v, str):
        try:
            return int(v, 0)
        except ValueError:
            return None
    return v


def norm_arch(a, fmt=None):
    if a is None:
        return None
    a = str(a).lower()
    # cuts names a machine it has no name for by its raw header number
    # (ELF "machine_21", PE/COFF "machine_0x1f0"). That is the same claim as
    # the classifier's name for that number, so translate it with the
    # classifier's own table; a different number still mismatches.
    if a.startswith("machine_"):
        try:
            number = int(a[len("machine_"):], 0)
        except ValueError:
            number = None
        if number is not None and fmt == "elf":
            a = ELF_MACHINES.get(number, "elf-machine-%s" % number)
        elif number is not None and fmt in ("pe", "coff"):
            a = PE_MACHINES.get(number, "pe-machine-0x%x" % number)
    return {"amd64": "x86_64", "x86-64": "x86_64", "x64": "x86_64", "arm64": "aarch64", "aarch64e": "aarch64",
            "arm64e": "aarch64", "i386": "x86", "x86_32": "x86", "i686": "x86", "arm": "arm32",
            "thumb": "arm32", "armv7": "arm32",
            # The batch 10 processors: cuts adds the class, byte order or ABI
            # the header's flags and EI_CLASS/EI_DATA give to the machine
            # name; the header classifier names the e_machine only.
            "riscv64": "riscv", "riscv32": "riscv", "ppc64le": "ppc64", "mips32": "mips", "mips32le": "mips",
            "mipsel": "mips", "mips64": "mips", "mips64le": "mips", "mipsn32": "mips", "mipsn32le": "mips",
            "xtensa_call0": "xtensa"}.get(a, a)


def strip(rec):
    return {k: v for k, v in rec.items() if not k.startswith("_")} if rec else None


class Job:
    def __init__(self, args, entry, cpu):
        self.a, self.e, self.cpu = args, entry, cpu
        self.store = os.path.join(args.work, "stores", "%04d" % entry["id"])
        self.steps = {}
        self.problems = []
        self.deadline = time.perf_counter() + args.wall_s

    def left(self, cap):
        return max(5, min(cap, self.deadline - time.perf_counter()))

    def step(self, name, argv, cap=300, bounded=True):
        rec = measure([self.a.cuts, *argv], self.cpu, self.left(cap), self.a.rss_gib << 20)
        if bounded and rec["stdout_bytes"] > READ_OUTPUT_CAP:
            rec["class"] = "unbounded_output"
        self.steps[name] = rec
        return rec

    def select_view(self):
        """For fileset entries and dyld images: import the container(s) and pin the view."""
        sel = self.e["select"]
        if sel["kind"] in ("dyld_path", "firmware"):
            # cuts imports the container itself: `dyld-cache <main> select`
            # finds and imports the subcaches beside the main file;
            # `firmware select <path>` imports the raw image and infers its
            # load base and architecture.
            if sel["kind"] == "dyld_path":
                argv = ["dyld-cache", sel["container"], "select", "--image", str(sel["image_index"])]
            else:
                argv = ["firmware", "select", sel["container"]]
            s = self.step("select", [*argv, "--store", self.store], cap=900)
            if s["class"] != "ok" or not isinstance(s["_json"], dict):
                return None
            return s["_json"].get("binary_id")
        imp = self.step("import", ["import", sel["container"], "--store", self.store], cap=900)
        if imp["class"] != "ok":
            return None
        cid = imp["_json"]["binary_id"]
        if sel["kind"] == "fileset":
            s = self.step("select", ["fileset-select", cid, str(sel["ordinal"]), "--store", self.store])
        else:
            extra = []
            for comp in sel.get("companions", []):
                r = self.step("import_companion", ["import", comp, "--store", self.store], cap=900)
                if r["class"] != "ok":
                    return None
                extra += ["--subcache", r["_json"]["binary_id"]]
            s = self.step("select", ["dyld-select", cid, str(sel["image_index"]), *extra, "--store", self.store],
                          cap=900)
        if s["class"] != "ok":
            return None
        return s["_json"].get("binary_id") or (s["_json"].get("view") or {}).get("binary_id")

    def run(self):
        e, st = self.e, self.store
        shutil.rmtree(st, ignore_errors=True)
        os.makedirs(st, exist_ok=True)
        t0 = time.perf_counter()
        inspect = None
        if "select" in e:
            bid = self.select_view()
        else:
            inspect = self.step("inspect", ["inspect", e["local_path"], "--limit", "100"])
            # Since e3bb873 `inspect` prints image addresses as hexadecimal
            # strings (the MCP shape); the checks below compare integers.
            img = ((inspect.get("_json") or {}).get("image")) if isinstance(inspect.get("_json"), dict) else None
            if isinstance(img, dict):
                img["entry"] = as_int(img.get("entry"))
                for s in img.get("segments") or []:
                    s["address"] = as_int(s.get("address"))
            imp = self.step("import", ["import", e["local_path"], "--store", st], cap=900)
            bid = imp["_json"].get("binary_id") if imp["class"] == "ok" and imp["_json"] else None
        sweep = None
        if bid:
            prep = self.step("prepare", ["sweep-prepare", bid, "--store", st], cap=self.a.wall_s)
            sid = prep["_json"].get("sweep_id") if prep["class"] == "ok" and prep["_json"] else None
            if sid:
                # cuts's own time budget stops the sweep with an explicit
                # stop_reason before the runner's hard limit would kill it.
                # Large images keep more time for the warm reads, which
                # build the name and reference indexes on first use.
                reserve = 360 if e["size"] > (32 << 20) else 120
                budget = max(30, int(self.deadline - time.perf_counter() - reserve))
                self.step("run", ["sweep-run", bid, sid, "--all", "--workers", "1", "--time-budget", str(budget),
                                  "--store", st], cap=self.a.wall_s, bounded=False)
                prog = self.step("progress", ["sweep-progress", bid, sid, "--store", st], cap=120)
                sweep = prog["_json"] if prog["class"] == "ok" else None
                self.warm(bid, sid, sweep, inspect)
        rec = self.finish(bid, sweep, inspect, time.perf_counter() - t0)
        if self.a.mcp and e["id"] in self.a.mcp_ids:
            rec["mcp"] = self.mcp(e)
            for p in rec["mcp"].get("problems", []):
                rec["problems"].append("mcp: " + p)
            if rec["mcp"].get("class") in ("crash", "panic", "timeout", "oom") and rec["outcome"] in (
                    "complete", "partial", "unsupported", "failed_explicit"):
                rec["outcome"] = "mcp_" + rec["mcp"]["class"]
        try:
            rec["disk_bytes"] = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(st) for f in fs)
        except OSError:
            rec["disk_bytes"] = None
        rec["retained_bytes_minus_input"] = (rec["disk_bytes"] or 0) - e["size"] if "select" not in e else None
        shutil.rmtree(st, ignore_errors=True)
        return rec

    def warm(self, bid, sid, sweep, inspect):
        st = self.store
        total = (sweep or {}).get("candidate_count") or 0
        segs = []
        if inspect and inspect.get("_json"):
            segs = ((inspect["_json"].get("image") or {}).get("segments")) or []
        addrs, mid = [], None
        for name, off in (("functions_first", 0), ("functions_mid", max(0, total // 2)),
                          ("functions_last", max(0, total - 32))):
            if total == 0:
                break
            r = self.step(name, ["functions", bid, "--sweep-id", sid, "--offset", str(off), "--limit", "32",
                                 "--store", st], cap=120)
            rows = ((r["_json"] or {}).get("functions") or []) if r["class"] == "ok" else []
            addrs += [f["address"] for f in rows]
            if name == "functions_mid" and rows:
                done = [f for f in rows if f.get("status") in ("complete", "partial")]
                mid = (done or rows)[0]["address"]
        if segs and addrs:
            outside = [a for a in addrs if not any(s["address"] <= a < s["address"] + max(s["memory_size"], 1)
                                                   for s in segs)]
            if outside:
                self.problems.append("function_address_outside_image: %s" % [hex(a) for a in outside[:4]])
        budget = ["--budget-ms", "600000", "--store", st]
        # Find by name: a name the index lists, then an exact lookup of it.
        r = self.step("find_any_name", ["find-function", bid, "e", "--contains", "--ignore-case", "--limit", "32",
                                        *budget], cap=600)
        named = [f for f in ((r["_json"] or {}).get("matches") or []) if f.get("kind") not in ("import",)
                 and f.get("name")] if r["class"] == "ok" else []
        if named:
            want = named[len(named) // 2]
            # `--` ends the options: Objective-C method names start with
            # '-[' and would otherwise be read as a flag.
            r2 = self.step("find_by_name", ["find-function", *budget, bid, "--", want["name"]], cap=600)
            hits = (r2["_json"] or {}).get("matches") or [] if r2["class"] == "ok" else []
            if r2["class"] == "ok" and not any(h.get("name") == want["name"] and h.get("address") == want["address"]
                                               for h in hits):
                self.problems.append("name_lookup_not_round_trip: %s" % want["name"][:80])
        if mid is not None:
            r = self.step("decompile_mid", ["decompile", bid, hex(mid), "--max-bytes", "262144", *budget], cap=600)
            doc = r["_json"] or {}
            if r["class"] == "ok":
                dstat = (doc.get("decompilation") or {}).get("status") or doc.get("status")
                text = doc.get("pseudocode") or doc.get("text") or ""
                if isinstance(text, list):
                    text = "\n".join(map(str, text))
                if dstat in ("complete", "partial") and not str(text).strip():
                    self.problems.append("decompile_empty_text_with_status_%s" % dstat)
            self.step("callers_mid", ["callers", bid, hex(mid), "--limit", "32", *budget], cap=600)
            fa = self.step("function_at_mid", ["function-at", bid, hex(mid), *budget], cap=600)
            fdoc = fa["_json"] or {}
            fn = fdoc.get("function") or {}
            if fa["class"] == "ok" and fn and fn.get("address") not in (hex(mid), mid):
                self.steps["function_at_mid"]["note"] = "function-at returned %s for sweep start %s" % (
                    fn.get("address"), hex(mid))

    def finish(self, bid, sweep, inspect, wall):
        e = self.e
        classes = {k: v["class"] for k, v in self.steps.items()}
        worst = None
        for bad in ("crash", "panic", "oom", "timeout", "unbounded_output", "bad_output", "failed_silent"):
            if bad in classes.values():
                worst = bad
                break
        run = self.steps.get("run", {}).get("_json") or {}
        if run.get("panicked"):
            self.problems.append("sweep worker panicked %d times (caught)" % run["panicked"])
        # Architecture check against the header classification.
        if inspect and inspect.get("_json") and e.get("format") in NATIVE and e.get("arch"):
            got = norm_arch((inspect["_json"].get("image") or {}).get("architecture"), e.get("format"))
            want = norm_arch(e["arch"])
            # A CPU type neither side knows is consistent ("unknown" versus
            # the classifier's raw "macho-cpu-0x18").
            raw = want.startswith(("macho-cpu-", "pe-machine-", "elf-machine-"))
            if got and want and "+" not in want and got != want and not (raw and got == "unknown"):
                self.problems.append("architecture_mismatch: cuts %s, header %s" % (got, want))
        # A PE entry is computed (ImageBase + AddressOfEntryPoint), so it must
        # lie inside the image's sections. ELF e_entry and a Mach-O thread pc
        # are reported verbatim as observed header values (discovery ignores
        # an unmapped one), so outside a segment they are only noted.
        if inspect and inspect.get("_json"):
            img = inspect["_json"].get("image") or {}
            entry, segs = img.get("entry"), img.get("segments") or []
            if entry is not None and segs and not any(
                    s["address"] <= entry < s["address"] + max(s["memory_size"], 1) for s in segs):
                if img.get("format") == "pe" and not e.get("hostile"):
                    self.problems.append("entry_outside_every_segment: %s" % hex(entry))
                else:
                    self.steps["inspect"]["note"] = "observed header entry %s maps to no segment" % hex(entry)
        # Zero functions on executable bytes.
        if sweep is not None and inspect and inspect.get("_json"):
            segs = ((inspect["_json"].get("image") or {}).get("segments")) or []
            code = sum(s.get("file_size", 0) for s in segs if s.get("executable"))
            if code > 64 and (sweep.get("candidate_count") or 0) == 0:
                self.problems.append("zero_functions_with_%d_executable_bytes" % code)
        if sweep is not None:
            counted = sum(sweep.get(k) or 0 for k in ("complete", "partial", "unsupported", "failed", "pending"))
            if counted != (sweep.get("candidate_count") or 0):
                self.problems.append("sweep_counts_do_not_add_up")
        if worst:
            outcome = worst
        elif self.problems and any(not p.startswith("sweep worker panicked") for p in self.problems):
            outcome = "silent_problem"
        elif run.get("panicked"):
            outcome = "panic"
        elif sweep is not None:
            pend = sweep.get("pending") or 0
            if pend:
                outcome = "partial_budget"
            elif (sweep.get("partial") or 0) + (sweep.get("failed") or 0) + (sweep.get("unsupported") or 0) == 0 \
                    and sweep.get("discovery_status") == "complete":
                outcome = "complete"
            else:
                outcome = "partial"
        else:
            # No sweep: the explicit state of the first step that refused.
            first = next((v for v in self.steps.values() if v["class"] != "ok"), None)
            outcome = first["class"] if first else "no_sweep"
            if outcome == "failed_explicit" and first and "unsupported" in (first.get("message") or "").lower():
                outcome = "unsupported"
        peak = max((v["peak_rss_kib"] for v in self.steps.values()), default=0)
        cpu = sum(v["cpu_s"] for v in self.steps.values())
        rec = {"id": e["id"], "stratum": e["stratum"], "format": e["format"], "arch": e["arch"],
               "size": e["size"], "size_class": e["size_class"], "local_path": e["local_path"],
               "label": self.a.label, "cpu": self.cpu, "outcome": outcome, "problems": self.problems,
               "binary_id": bid, "wall_s": round(wall, 2), "cpu_s": round(cpu, 2), "peak_rss_kib": peak,
               "inspect_kind": ((inspect or {}).get("_json") or {}).get("kind") if inspect else None,
               "inspect_arch": (((inspect or {}).get("_json") or {}).get("image") or {}).get("architecture")
               if inspect else None,
               "sweep": {k: (sweep or {}).get(k) for k in (
                   "status", "discovery_status", "candidate_count", "complete", "partial", "unsupported",
                   "failed", "pending", "unexplored_bytes", "decoded_bytes")} if sweep else None,
               # Without a sweep (an unsupported or failed plan) the plan's own
               # explicit state is kept in full: step messages are truncated.
               "discovery_warnings": (sweep or {}).get("discovery_warnings") or
               ((self.steps.get("prepare") or {}).get("_json") or {}).get("discovery_warnings"),
               "plan_status": ((self.steps.get("prepare") or {}).get("_json") or {}).get("status"),
               "run_report": {k: run.get(k) for k in ("stop_reason", "published", "panicked", "deadline_expired",
                                                      "retries_exhausted", "elapsed_ms")} if run else None,
               "steps": {k: strip(v) for k, v in self.steps.items()}}
        return rec

    def mcp(self, e):
        """The same questions through cuts-mcp, on a fresh store."""
        st = self.store + "-mcp"
        shutil.rmtree(st, ignore_errors=True)
        os.makedirs(st)
        root = os.path.dirname(e["local_path"])
        argv = ["taskset", "-c", str(self.cpu), self.a.cuts_mcp, "--store", st, "--import-root", root,
                "--jobs", "1", "--sweep-jobs", "1"]
        res = {"calls": {}, "problems": []}
        errf = tempfile.TemporaryFile()
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errf,
                                start_new_session=True)
        replies = queue.Queue()

        def reader():
            for line in proc.stdout:
                replies.put(line)
            replies.put(None)
        threading.Thread(target=reader, daemon=True).start()
        peak = [0]
        stop = threading.Event()

        def watch():
            while not stop.is_set():
                rss, hwm = proc_status(proc.pid)
                if hwm:
                    peak[0] = max(peak[0], hwm)
                if rss and rss > (self.a.rss_gib << 20):
                    res["class"] = "oom"
                    os.killpg(proc.pid, signal.SIGKILL)
                stop.wait(0.1)
        threading.Thread(target=watch, daemon=True).start()
        seq = [0]

        def rpc(method, params, timeout=300):
            seq[0] += 1
            msg = {"jsonrpc": "2.0", "id": seq[0], "method": method, "params": params}
            try:
                proc.stdin.write((json.dumps(msg) + "\n").encode())
                proc.stdin.flush()
            except OSError:
                raise RuntimeError("server closed stdin")
            end = time.perf_counter() + timeout
            while True:
                try:
                    line = replies.get(timeout=max(0.1, end - time.perf_counter()))
                except queue.Empty:
                    res["class"] = "timeout"
                    os.killpg(proc.pid, signal.SIGKILL)
                    raise RuntimeError("timeout in %s" % params.get("name", method))
                if line is None:
                    raise RuntimeError("server exited")
                try:
                    doc = json.loads(line)
                except ValueError:
                    continue
                if doc.get("id") == seq[0]:
                    return doc

        def call(tool, timeout=300, **arguments):
            t = time.perf_counter()
            doc = rpc("tools/call", {"name": tool, "arguments": arguments}, timeout)
            took = time.perf_counter() - t
            result = doc.get("result") or {}
            text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
            try:
                payload = json.loads(text)
            except ValueError:
                payload = text
            prev = res["calls"].get(tool, {})
            res["calls"][tool] = {"s": round(took + prev.get("s", 0), 3), "n": prev.get("n", 0) + 1,
                                  "error": bool(result.get("isError") or doc.get("error")),
                                  "bytes": len(text),
                                  "status": payload.get("status") if isinstance(payload, dict) else None}
            if len(text) > READ_OUTPUT_CAP:
                res["problems"].append("unbounded_output in %s" % tool)
            return payload, bool(result.get("isError") or doc.get("error"))

        t0 = time.perf_counter()
        try:
            rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                               "clientInfo": {"name": "robustness", "version": "1"}}, 60)
            proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            proc.stdin.flush()
            name = os.path.basename(e["local_path"])
            imp, err = call("import_artifact", 900, path=name)
            bid = imp.get("binary_id") if isinstance(imp, dict) else None
            if bid:
                call("inspect_artifact", 300, binary_id=bid)
                job, err = call("start_sweep", 300, binary_id=bid, workers=1)
                sid = job.get("sweep_id") if isinstance(job, dict) else None
                if sid:
                    end = time.perf_counter() + self.a.wall_s
                    while time.perf_counter() < end:
                        stat, err = call("sweep_job_status", 60, binary_id=bid, sweep_id=sid, wait_ms=30000)
                        if not isinstance(stat, dict) or stat.get("status") != "running":
                            res["sweep_status"] = stat.get("status") if isinstance(stat, dict) else str(stat)[:200]
                            res["sweep_report"] = {k: stat.get(k) for k in ("stop_reason", "candidate_count",
                                                                            "published")} if isinstance(stat,
                                                                                                        dict) else None
                            break
                    else:
                        res["sweep_status"] = "still_running_at_limit"
                found, err = call("find_function", 600, binary_id=bid, name="e", contains=True, ignore_case=True,
                                  limit=8, budget_ms=600000)
                rows = (found.get("matches") or []) if isinstance(found, dict) else []
                # Only a row with decompilable true is code: import slots and
                # data symbols are not.
                fn = next((f for f in rows if f.get("decompilable")), None)
                if fn:
                    dec, err = call("decompile", 600, binary_id=bid, address=fn["address"], budget_ms=600000)
                    if isinstance(dec, dict) and not err:
                        dstat = (dec.get("decompilation") or {}).get("status")
                        if dstat in ("complete", "partial") and not str(dec.get("pseudocode") or "").strip():
                            res["problems"].append("decompile_empty_text_with_status_%s" % dstat)
                    call("callers", 600, binary_id=bid, address=fn["address"], limit=16, budget_ms=600000)
            res.setdefault("class", "ok")
        except Exception as error:  # the server died or timed out
            res.setdefault("class", "crash" if proc.poll() not in (None, 0) else "error")
            res["error"] = str(error)[:300]
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            stop.set()
        errf.seek(0)
        stderr = errf.read().decode("utf-8", "replace")
        if "panicked at" in stderr:
            res["class"] = "panic"
            res["error"] = stderr[stderr.find("panicked at"):][:400]
        res["exit"] = proc.returncode
        res["wall_s"] = round(time.perf_counter() - t0, 2)
        res["peak_rss_kib"] = peak[0]
        shutil.rmtree(st, ignore_errors=True)
        return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cuts", required=True)
    ap.add_argument("--cuts-mcp", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cpus", default="3-10")
    ap.add_argument("--wall-s", type=int, default=1200)
    ap.add_argument("--rss-gib", type=int, default=4)
    ap.add_argument("--mcp-subset", type=int, default=60)
    ap.add_argument("--only", default=None)
    ap.add_argument("--label", default="run")
    a = ap.parse_args()
    a.mcp = a.mcp_subset > 0
    entries = json.load(open(a.manifest))["files"]
    # Stratified MCP subset: round-robin over strata, by id.
    by = {}
    for e in entries:
        if "select" not in e and e["size"] < (1 << 30):  # views and sparse giants stay CLI-only
            by.setdefault(e["stratum"], []).append(e)
    ids, rnd = [], 0
    while len(ids) < a.mcp_subset and any(len(v) > rnd for v in by.values()):
        for v in by.values():
            if len(v) > rnd and len(ids) < a.mcp_subset:
                ids.append(v[(rnd * 7) % len(v)]["id"])
        rnd += 1
    a.mcp_ids = set(ids)
    done = set()
    if os.path.exists(a.out):
        for line in open(a.out):
            try:
                done.add(json.loads(line)["id"])
            except ValueError:
                pass
    todo = [e for e in entries if e["id"] not in done]
    if a.only:
        keep = {int(x) for x in a.only.split(",")}
        todo = [e for e in todo if e["id"] in keep]
    # Largest first so the long jobs start early.
    todo.sort(key=lambda e: -e["size"])
    work = queue.Queue()
    for e in todo:
        work.put(e)
    lock = threading.Lock()
    os.makedirs(os.path.join(a.work, "stores"), exist_ok=True)

    def worker(cpu):
        while True:
            try:
                e = work.get_nowait()
            except queue.Empty:
                return
            try:
                rec = Job(a, e, cpu).run()
            except Exception as error:  # a runner bug must not lose the file
                rec = {"id": e["id"], "stratum": e["stratum"], "outcome": "runner_error", "error": repr(error)[:400],
                       "label": a.label}
            with lock:
                with open(a.out, "a") as f:
                    f.write(json.dumps(rec) + "\n")
                print("%4d %-28s %-18s %8.1fs %7.0fMiB %s" % (
                    e["id"], e["stratum"][:28], rec["outcome"], rec.get("wall_s", 0),
                    (rec.get("peak_rss_kib") or 0) / 1024, "; ".join(rec.get("problems", []))[:120]), flush=True)

    threads = [threading.Thread(target=worker, args=(c,)) for c in parse_cpus(a.cpus)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()

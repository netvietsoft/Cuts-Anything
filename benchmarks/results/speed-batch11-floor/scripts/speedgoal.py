#!/usr/bin/env python3
"""Measure every row of benchmarks/results/batch9-integration/SPEED-GOAL.md, plus
library signatures, on one zword build, and write raw runs (JSON) and a table
(Markdown).

usage (from Git Bash):
  MSYS_NO_PATHCONV=1 wsl -d Ubuntu-24.04 -u root python3 /mnt/c/zb11-floor/scripts/speedgoal.py \
      --zdir /root/zword-bench/b11-floor-542be906/target/dist --cpu 7 --runs 5 \
      --out /mnt/c/zb11-floor/res/speedgoal-542be906

Definitions (SPEED-GOAL "How it is measured"):
- warm: one fresh zword-mcp process per run on a store prepared beforehand
  (`zword prepare --wait` and the group's setup). The process makes the
  call once (warm-up) and then again; the second call is timed with
  time.perf_counter around the JSON-RPC round trip. The second call differs
  from the first only in budget_ms (one less), so the server's in-process
  result cache (keyed by the arguments) cannot answer it: the work is redone
  from the store and the indexes the first call loaded (the method of
  annot-batch10/session.py, which varied max_bytes for the same reason).
- cold: a fresh store, the first call, one CLI process under
  `/usr/bin/time -f "%e %U %S %M"` (wall from perf_counter, peak RSS %M).
- peak RSS (MCP rows): VmHWM of that whole zword-mcp process after both
  calls; the reference is `callers` for the same function on the same binary,
  measured in its own fresh process with the same warm-up/second-call pattern
  in the same session. CLI cold peak RSS of the feature and of `callers` is
  recorded beside it as information.
- every process is pinned with `taskset -c <cpu>`; each figure is the median
  of --runs runs (min and max are given too). Load average is read at start
  and end.
"""
import argparse
import json
import os
import platform
import selectors
import shutil
import statistics
import struct
import subprocess
import sys
import time
import traceback

CORPUS = "/root/zword-bench/corpus/"
SHELL32 = CORPUS + "pe-x64-shell32.dll"
NTDLL = CORPUS + "pe-x64-ntdll.dll"
PY312 = CORPUS + "elf-x64-python3.12"
A64_GOFMT = CORPUS + "elf-a64-gofmt"
CHROME = "/root/zword-bench/work/rob4/corpus/files/0277-chrome.dll"
RV_GOFMT = "/root/zword-bench/b10-riscv-real/go-gofmt-riscv64"
DIFF_PAIR = ("/mnt/c/zb9-diff/pairs/ntdll-8246.dll", "/mnt/c/zb9-diff/pairs/ntdll-9711.dll")
BIG20 = "/root/zword-bench/b10-types-dwarf/big/big20.so"
BIG_EXE = "/root/zword-bench/b10-types-pdb/big/big.exe"
BIG_PDB = "/root/zword-bench/b10-types-pdb/big/big.pdb"
LIBSIG_BIG = "/root/zword-bench/b10-libsig-proof/out/x64/big-gcc-13-O2.stripped"
IMPORT_ROOT = "/root/zword-bench"
ANNOT_FUNCTION = "0x1800d54b0"  # annot-batch10/measure.sh
SEARCH_BYTES = "48 8b ?? 24 ??"  # search-batch10/scripts/perf.sh
SEARCH_INSNS = "sub rsp, imm; mov r64, mem"
SEARCH_CONST = "sha256_k"

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--zdir", default="/root/zword-bench/b11-floor-542be906/target/dist",
                help="directory holding zword and zword-mcp")
ap.add_argument("--cpu", default="7", help="CPU list for taskset -c (default 7)")
ap.add_argument("--runs", type=int, default=5, help="runs per figure (default 5)")
ap.add_argument("--out", default="/mnt/c/zb11-floor/res/speedgoal",
                help="output prefix: writes PREFIX.json and PREFIX.md")
ap.add_argument("--work", default=None,
                help="scratch dir (default /root/zword-bench/b11-floor-work/speedgoal-<time>)")
ap.add_argument("--only", default="", help="comma list of groups to run (default all): "
                "annot,decomp,search,dataflow,diff,emu,riscv,types,interop,libsig")
ap.add_argument("--keep", action="store_true", help="keep the scratch dir")
ap.add_argument("--skip-large", action="store_true", help="skip the id 277 (chrome.dll) cells")
A = ap.parse_args()

Z = os.path.join(A.zdir, "zword")
MCP = os.path.join(A.zdir, "zword-mcp")
WORK = A.work or "/root/zword-bench/b11-floor-work/speedgoal-%d" % int(time.time())
CPU = A.cpu
RUNS = A.runs
ONLY = [g for g in A.only.split(",") if g]

RAW = {"groups": {}}
ROWS = []
SEQ = [0]


def log(*parts):
    print(time.strftime("%H:%M:%S"), *parts, file=sys.stderr, flush=True)


def loadavg():
    return open("/proc/loadavg").read().split()[:3]


def fresh(name):
    SEQ[0] += 1
    path = os.path.join(WORK, "fresh-%04d-%s" % (SEQ[0], name))
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def rm(path):
    shutil.rmtree(path, ignore_errors=True)


def status_of(answer):
    if not isinstance(answer, dict):
        return "unparsed"
    if answer.get("status"):
        return answer["status"]
    if isinstance(answer.get("progress"), dict):
        return answer["progress"].get("status")
    return "ok"


# ---------------------------------------------------------------- CLI runner
def cli(sub, args, store, parse=True, stdout_file=None):
    """One zword CLI process pinned to CPU under /usr/bin/time."""
    tfile = os.path.join(WORK, "time.txt")
    command = ["/usr/bin/time", "-f", "%e %U %S %M", "-o", tfile, "taskset", "-c", CPU, Z, sub] + \
        [str(a) for a in args] + ["--store", store]
    start = time.perf_counter()
    done = subprocess.run(command, capture_output=True)
    wall = time.perf_counter() - start
    fields = open(tfile).read().split()[-4:]
    out = done.stdout
    if stdout_file:
        open(stdout_file, "wb").write(out)
    answer = None
    if parse:
        try:
            answer = json.loads(out)
        except ValueError:
            answer = {"status": "unparsed", "stdout": out[-300:].decode(errors="replace"),
                      "stderr": done.stderr[-400:].decode(errors="replace")}
    return {"cmd": " ".join(["zword", sub] + [str(a) if len(str(a)) < 200 else str(a)[:60] + "..." for a in args]),
            "rc": done.returncode, "wall_s": wall, "time_e": float(fields[0]), "user_s": float(fields[1]),
            "sys_s": float(fields[2]), "maxrss_kib": int(fields[3]), "reply_bytes": len(out),
            "status": status_of(answer) if parse else None, "answer": answer,
            "stderr": done.stderr[-400:].decode(errors="replace") if done.returncode else ""}


def slim(result):
    """A CLI or MCP result without the (large) answer, for the raw JSON."""
    return {k: v for k, v in result.items() if k != "answer"}


def binary_id_of(answer):
    if not isinstance(answer, dict):
        return None
    for key in ("binary_id",):
        if answer.get(key):
            return answer[key]
    for nested in ("input", "binary", "progress"):
        if isinstance(answer.get(nested), dict) and answer[nested].get("binary_id"):
            return answer[nested]["binary_id"]
    return None


def import_and_prepare(path, store, prepare=True):
    r = cli("import", [path], store)
    bid = binary_id_of(r["answer"])
    assert bid, ("import failed", path, r)
    if prepare:
        p = cli("prepare", [bid, "--wait", "--budget-ms", "600000"], store)
        assert p["rc"] == 0, ("prepare failed", path, slim(p))
    return bid


# ---------------------------------------------------------------- MCP client
class Mcp:
    """zword-mcp over stdio (annot-batch10/session.py pattern)."""

    def __init__(self, store):
        self.p = subprocess.Popen(["taskset", "-c", CPU, MCP, "--store", store, "--import-root", IMPORT_ROOT],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.sel = selectors.DefaultSelector()
        self.sel.register(self.p.stdout, selectors.EVENT_READ)
        self.buf = b""
        self.n = 0
        self.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                    "clientInfo": {"name": "speedgoal", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.p.stdin.write((json.dumps(message) + "\n").encode())
        self.p.stdin.flush()

    def readline(self, deadline):
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("zword-mcp did not answer in time")
            if not self.sel.select(timeout=min(left, 5)):
                continue
            chunk = os.read(self.p.stdout.fileno(), 1 << 20)
            if not chunk:
                raise EOFError("zword-mcp closed its output")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line

    def request(self, method, params, timeout=1800):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            line = self.readline(deadline)
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("id") == self.n:
                return message

    def call(self, tool, arguments):
        """Returns (answer, seconds, reply_bytes, retries). Retries while preparing or busy;
        seconds covers every retry."""
        retries = 0
        start = time.perf_counter()
        while True:
            message = self.request("tools/call", {"name": tool, "arguments": arguments})
            if "error" in message:
                answer, size = {"status": "error", "error": message["error"]}, 0
            else:
                result = message["result"]
                text = result["content"][0]["text"] if result.get("content") else json.dumps(
                    result.get("structuredContent"))
                size = len(text)
                try:
                    answer = json.loads(text)
                except ValueError:
                    answer = {"status": "error" if result.get("isError") else "unparsed", "text": text[:500]}
                if result.get("isError"):
                    if not isinstance(answer, dict):
                        answer = {"value": answer}
                    answer = dict(answer, status="error", error_text=text[:500])
            st = answer.get("status") if isinstance(answer, dict) else None
            if st == "preparing" and retries < 1000:
                retries += 1
                continue
            if st == "busy" and retries < 1000:
                retries += 1
                time.sleep(0.05)
                continue
            return answer, time.perf_counter() - start, size, retries

    def hwm_kib(self):
        for line in open("/proc/%d/status" % self.p.pid):
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
        return None

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=120)
        except Exception:
            self.p.kill()


def with_budget(arguments, budget):
    a = dict(arguments)
    a["budget_ms"] = budget
    return a


def mcp_warm(store, calls, base_budget=600000):
    """One fresh process: every call of `calls` once (warm-up), then every call
    again with budget_ms one less (timed). Returns timings of the second round,
    statuses and the process VmHWM."""
    m = Mcp(store)
    try:
        first = []
        for tool, args, *opt in calls:
            budget = opt[0] if opt else base_budget
            ans, sec, size, retries = m.call(tool, with_budget(args, budget))
            first.append({"tool": tool, "s": sec, "status": status_of(ans), "retries": retries, "bytes": size})
        second, answers = [], []
        for tool, args, *opt in calls:
            budget = (opt[0] if opt else base_budget) - 1
            ans, sec, size, retries = m.call(tool, with_budget(args, budget))
            second.append({"tool": tool, "s": sec, "status": status_of(ans), "retries": retries, "bytes": size})
            answers.append(ans)
        return {"first": first, "second": second, "hwm_kib": m.hwm_kib(), "answers": answers}
    finally:
        m.close()


# ---------------------------------------------------------------- rows
def med(values):
    return statistics.median(values) if values else None


def fmt(v, unit):
    if v is None:
        return "-"
    if unit == "ms":
        return "%.2f" % v if v < 10 else "%.1f" % v
    if unit == "s":
        return "%.3f" % v
    if unit == "MiB":
        return "%.1f" % v
    if unit in ("x", "ratio"):
        return "%.3f" % v
    if unit == "M insn/s":
        return "%.2f" % v
    return "%.4g" % v


def add_row(feature, cell, call, target, values, unit, op=None, limit=None, notes="", method="",
            statuses=None, require_complete=False, no_target=False):
    """values: per-run figures. op/limit: the target as median op limit."""
    statuses = statuses or []
    m = med(values)
    bad = [s for s in statuses if s in ("error", "failed", "unparsed", "unsupported", None)]
    if no_target:
        verdict = "no target"
    elif not values:
        verdict = "NOT measured"
    elif bad:
        verdict = "NOT met (call status %s)" % ",".join(sorted(set(map(str, bad))))
    elif require_complete and any(s != "complete" for s in statuses):
        verdict = "NOT met (%s %s; answer not complete: %s)" % (fmt(m, unit), unit, ",".join(sorted(set(statuses))))
    else:
        ok = {"<": m < limit, "<=": m <= limit, ">=": m >= limit}[op]
        verdict = ("met (%s %s)" if ok else "NOT met (%s %s)") % (fmt(m, unit), unit)
    ROWS.append({"feature": feature, "cell": cell, "call": call, "target": target, "unit": unit,
                 "median": m, "min": min(values) if values else None, "max": max(values) if values else None,
                 "values": values, "statuses": statuses, "verdict": verdict, "notes": notes, "method": method})


def unmeasured(feature, cell, call, target, reason, method=""):
    ROWS.append({"feature": feature, "cell": cell, "call": call, "target": target, "unit": "",
                 "median": None, "min": None, "max": None, "values": [], "statuses": [],
                 "verdict": "NOT measured: " + reason, "notes": "", "method": method})


def kib_mib(k):
    return k / 1024.0


def rss_rows(feature, call, feat_hwm, ref_hwm, allowance_mib, method, notes="", target=None):
    """Peak RSS cell: feature process VmHWM against the reference process VmHWM."""
    fm = [kib_mib(k) for k in feat_hwm]
    rm_ = [kib_mib(k) for k in ref_hwm]
    if not fm or not rm_:
        unmeasured(feature, "peak RSS", call, target or "", "no process measured", method)
        return
    limit = med(rm_) + allowance_mib
    tgt = target or ("at most reference + %g MiB (reference median %.1f MiB, so <= %.1f MiB)"
                     % (allowance_mib, med(rm_), limit) if allowance_mib else
                     "at most reference (reference median %.1f MiB)" % med(rm_))
    add_row(feature, "peak RSS", call, tgt, fm, "MiB", "<=", limit,
            notes=("over reference %+.1f MiB; " % (med(fm) - med(rm_))) + notes, method=method)


# ---------------------------------------------------------------- groups
STATE = {}


def need_store(name, path, prepare=True):
    """A prepared store shared by the groups (name -> (store, binary_id))."""
    if name not in STATE:
        store = os.path.join(WORK, "store-" + name)
        rm(store)
        log("prepare", name)
        bid = import_and_prepare(path, store, prepare)
        STATE[name] = (store, bid)
    return STATE[name]


def ref_callers(store, bid, args, label):
    """Reference: `callers` warm in its own process, runs times."""
    key = ("ref", store, json.dumps(args, sort_keys=True))
    if key in STATE:
        return STATE[key]
    runs = []
    for _ in range(RUNS):
        r = mcp_warm(store, [("callers", dict(args, binary_id=bid))])
        runs.append({"s": r["second"][0]["s"], "hwm_kib": r["hwm_kib"], "status": r["second"][0]["status"],
                     "first_s": r["first"][0]["s"]})
    RAW["groups"].setdefault("references", {})[label] = runs
    STATE[key] = runs
    return runs


def ref_callers_cold(path, cli_args, label):
    key = ("refcold", path, label)
    if key in STATE:
        return STATE[key]
    runs = []
    for _ in range(RUNS):
        s = fresh("refcold")
        runs.append(slim(cli("callers", [path] + cli_args + ["--budget-ms", "600000"], s)))
        rm(s)
    RAW["groups"].setdefault("references_cold", {})[label] = runs
    STATE[key] = runs
    return runs


def feature_warm(store, calls, n=None, base_budget=600000):
    out = []
    for _ in range(n or RUNS):
        r = mcp_warm(store, calls, base_budget)
        out.append({"second": r["second"], "first": r["first"], "hwm_kib": r["hwm_kib"]})
    return out


def g_annot():
    """Saved annotations: read and set; decompile-with-annotations uses the same store.
    Method: annot-batch10 (measure.sh on shell32 at 0x1800d54b0, session.py's
    50-function session)."""
    F = "Saved annotations: read and set"
    method = "annot-batch10 measure.sh/session.py (shell32, 0x1800d54b0)"
    raw = RAW["groups"].setdefault("annot", {})
    store, bid = need_store("shell32-annot", SHELL32)
    if "annot-doc" not in STATE:
        log("annot setup: choose 50 functions, annotate")
        m = Mcp(store)
        try:
            functions, offset = [], 0
            while offset is not None and len(functions) < 4000:
                page, _, _, _ = m.call("list_functions", {"binary_id": bid, "named_only": True, "offset": offset,
                                                          "limit": 256, "budget_ms": 600000})
                functions += [r for r in page.get("functions", []) if r.get("name")]
                offset = page.get("next_offset")
            step = max(1, len(functions) // 400)
            chosen = []
            for row in functions[::step]:
                if len(chosen) >= 50:
                    break
                ans, _, _, _ = m.call("decompile", {"binary_id": bid, "address": row["address"], "max_bytes": 65536,
                                                    "annotations": False, "budget_ms": 600000})
                if ans.get("address") == row["address"] and ("pseudocode" in ans or "lines" in ans):
                    chosen.append(row["address"])
            edits = [{"kind": "function_name", "address": a, "value": "sg_fn_%02d" % i} for i, a in enumerate(chosen)]
            if ANNOT_FUNCTION not in chosen:
                edits.append({"kind": "function_name", "address": ANNOT_FUNCTION, "value": "sg_measured"})
            edits += [{"kind": "function_comment", "address": a, "value": "sg comment %d" % i}
                      for i, a in enumerate(chosen[:20])]
            edits += [{"kind": "address_comment", "address": a, "value": "sg line %d" % i}
                      for i, a in enumerate(chosen[20:40])]
            ans, sec, _, _ = m.call("annotate", {"binary_id": bid, "edits": edits, "author": "speedgoal"})
            raw["setup"] = {"functions_named": len(functions), "chosen": len(chosen), "edits": len(edits),
                            "annotate_status": status_of(ans), "annotate_s": sec}
        finally:
            m.close()
        doc = os.path.join(WORK, "shell32-annotations.json")
        cli("annotations-export", [bid, "--out", doc], store, parse=False)
        STATE["annot-doc"] = doc
        STATE["annot-chosen"] = chosen
    doc = STATE["annot-doc"]
    if "annot" in ONLY or not ONLY:
        ref = ref_callers(store, bid, {"address": ANNOT_FUNCTION}, "shell32-annot callers " + ANNOT_FUNCTION)
        refcold = ref_callers_cold(SHELL32, [ANNOT_FUNCTION], "shell32 callers " + ANNOT_FUNCTION)
        log("annot warm read/set")
        read = feature_warm(store, [("annotations", {"binary_id": bid, "limit": 64})])
        counter = [0]
        sets = []
        for _ in range(RUNS):
            counter[0] += 1
            edit = [{"kind": "function_name", "address": ANNOT_FUNCTION, "value": "sg_set_%d" % counter[0]}]
            edit2 = [{"kind": "function_name", "address": ANNOT_FUNCTION, "value": "sg_set_%d_b" % counter[0]}]
            m = Mcp(store)
            try:
                a1, s1, _, _ = m.call("annotate", {"binary_id": bid, "edits": edit, "budget_ms": 600000})
                a2, s2, _, _ = m.call("annotate", {"binary_id": bid, "edits": edit2, "budget_ms": 599999})
                sets.append({"first_s": s1, "s": s2, "status": status_of(a2), "hwm_kib": m.hwm_kib()})
            finally:
                m.close()
        raw["read_warm"], raw["set_warm"] = read, sets
        log("annot cold read/set")
        read_cold, set_cold = [], []
        for _ in range(RUNS):
            s = fresh("annot-read")
            imp = cli("annotations-import", [SHELL32, doc], s)
            r = cli("annotations", [binary_id_of(imp["answer"]) or bid], s)
            read_cold.append(slim(r))
            rm(s)
            s = fresh("annot-set")
            r = cli("annotate", [SHELL32, "--kind", "function_name", "--address", ANNOT_FUNCTION, "--value", "sg_cold"], s)
            set_cold.append(slim(r))
            rm(s)
        raw["read_cold"], raw["set_cold"] = read_cold, set_cold
        c = "annotations {binary_id, limit 64} on shell32 with %d entries" % raw.get("setup", {}).get("edits", 0)
        add_row(F, "warm (read)", c, "under 10 ms", [r["second"][0]["s"] * 1000 for r in read], "ms", "<", 10,
                statuses=[r["second"][0]["status"] for r in read], method=method)
        add_row(F, "warm (set)", "annotate one function_name at " + ANNOT_FUNCTION, "under 10 ms",
                [r["s"] * 1000 for r in sets], "ms", "<", 10, statuses=[r["status"] for r in sets], method=method)
        add_row(F, "cold (read)", "CLI annotations <id>; fresh store, set written by an untimed annotations-import",
                "under 50 ms", [r["wall_s"] * 1000 for r in read_cold], "ms", "<", 50,
                statuses=[r["status"] for r in read_cold], method=method,
                notes="CLI peak %.1f MiB (callers cold %.1f MiB)" % (
                    kib_mib(med([r["maxrss_kib"] for r in read_cold])), kib_mib(med([r["maxrss_kib"] for r in refcold]))))
        add_row(F, "cold (set)", "CLI annotate <shell32 path> --kind function_name; fresh store (the call imports)",
                "under 50 ms", [r["wall_s"] * 1000 for r in set_cold], "ms", "<", 50,
                statuses=[r["status"] for r in set_cold], method=method,
                notes="CLI peak %.1f MiB" % kib_mib(med([r["maxrss_kib"] for r in set_cold])))
        rss_rows(F + " (read)", "annotations process VmHWM vs callers process", [r["hwm_kib"] for r in read],
                 [r["hwm_kib"] for r in ref], 2, method)
        rss_rows(F + " (set)", "annotate process VmHWM vs callers process", [r["hwm_kib"] for r in sets],
                 [r["hwm_kib"] for r in ref], 2, method)
        # Large input: 1,000 address comments on chrome.dll, listed in pages of 256.
        if A.skip_large:
            unmeasured(F, "large input (id 277)", "list 1,000 annotations", "under 50 ms", "--skip-large given", method)
        elif not os.path.exists(CHROME):
            unmeasured(F, "large input (id 277)", "list 1,000 annotations", "under 50 ms", "chrome.dll missing", method)
        else:
            cstore, cbid = need_store("chrome", CHROME, prepare=False)
            if "chrome-annot" not in STATE:
                addrs = pe_text_addresses(CHROME, 1000)
                edits = [{"kind": "address_comment", "address": hex(a), "value": "sg large %d" % i}
                         for i, a in enumerate(addrs)]
                m = Mcp(cstore)
                try:
                    ans, sec, _, _ = m.call("annotate", {"binary_id": cbid, "edits": edits, "budget_ms": 600000})
                finally:
                    m.close()
                raw["chrome_setup"] = {"status": status_of(ans), "s": sec, "edits": len(edits),
                                       "answer": {k: ans.get(k) for k in ("status", "revision", "rejected")}}
                STATE["chrome-annot"] = True
            large = []
            for _ in range(RUNS):
                m = Mcp(cstore)
                try:
                    passes = []
                    for p in range(2):
                        offset, total_s, rows, statuses = 0, 0.0, 0, []
                        while offset is not None:
                            ans, sec, _, _ = m.call("annotations", {"binary_id": cbid, "limit": 256, "offset": offset,
                                                                    "budget_ms": 600000 - p})
                            total_s += sec
                            rows += len(ans.get("entries", ans.get("annotations", [])) or [])
                            statuses.append(status_of(ans))
                            offset = ans.get("next_offset")
                        passes.append({"s": total_s, "rows": rows, "statuses": statuses, "total": ans.get("total")})
                    large.append({"pass": passes, "hwm_kib": m.hwm_kib()})
                finally:
                    m.close()
            raw["large"] = large
            add_row(F, "large input (id 277)", "annotations pages of 256 over 1,000 address comments on chrome.dll "
                    "(second full listing in the process, total of the pages)", "1,000 listed in under 50 ms",
                    [r["pass"][1]["s"] * 1000 for r in large], "ms", "<", 50,
                    statuses=[s for r in large for s in r["pass"][1]["statuses"]], method=method,
                    notes="rows listed %s, total %s, set-up %s" % (large[0]["pass"][1]["rows"], large[0]["pass"][1]["total"],
                                                                 raw.get("chrome_setup", {}).get("answer")))


def pe_text_addresses(path, n):
    """n addresses spread over the PE's first executable section (observed headers)."""
    with open(path, "rb") as f:
        head = f.read(4096)
    pe = struct.unpack_from("<I", head, 0x3C)[0]
    sections = struct.unpack_from("<H", head, pe + 6)[0]
    optsize = struct.unpack_from("<H", head, pe + 20)[0]
    opt = pe + 24
    base = struct.unpack_from("<Q", head, opt + 24)[0]
    table = opt + optsize
    for i in range(sections):
        s = table + 40 * i
        vsize, va = struct.unpack_from("<II", head, s + 8)
        chars = struct.unpack_from("<I", head, s + 36)[0]
        if chars & 0x20000000:
            step = max(16, (vsize // n) & ~15)
            return [base + va + 16 + step * k for k in range(n)]
    raise ValueError("no executable section")


def g_decomp():
    """Decompile with annotations applied (annot-batch10/session.py's 50-function overhead)."""
    F = "Decompile with annotations applied"
    method = "annot-batch10 session.py (50 annotated shell32 functions, with/without, max_bytes unique per call)"
    raw = RAW["groups"].setdefault("decomp", {})
    g_annot_setup_only()
    store, bid = STATE["shell32-annot"]
    chosen = STATE["annot-chosen"]
    doc = STATE["annot-doc"]
    ref = ref_callers(store, bid, {"address": ANNOT_FUNCTION}, "shell32-annot callers " + ANNOT_FUNCTION)
    log("decomp warm session")
    sessions = []
    for _ in range(RUNS):
        m = Mcp(store)
        try:
            budget = 262144
            times = {"with": [], "without": []}
            for repeat in range(3):
                for address in chosen:
                    for mode in ("without", "with"):
                        budget -= 1
                        ans, sec, _, _ = m.call("decompile", {"binary_id": bid, "address": address, "max_bytes": budget,
                                                              "annotations": mode == "with", "budget_ms": 600000})
                        if repeat > 0:
                            times[mode].append(sec * 1000)
            sessions.append({"with_ms": med(times["with"]), "without_ms": med(times["without"]),
                             "calls": len(times["with"]), "hwm_kib": m.hwm_kib()})
        finally:
            m.close()
    raw["warm_sessions"] = sessions
    ratio = [s["with_ms"] / s["without_ms"] for s in sessions]
    add_row(F, "warm", "decompile {binary_id, address, annotations true|false} of %d annotated functions, "
            "2 rounds after a discarded one; per run median with / median without" % len(chosen),
            "at most 5% slower than without (ratio <= 1.05)", ratio, "ratio", "<=", 1.05, method=method,
            notes="median with %.3f ms, without %.3f ms" % (med([s["with_ms"] for s in sessions]),
                                                         med([s["without_ms"] for s in sessions])))
    log("decomp cold")
    cold = {"with": [], "without": []}
    for _ in range(RUNS):
        for mode in ("with", "without"):
            s = fresh("decomp-" + mode)
            imp = cli("annotations-import", [SHELL32, doc], s)
            cbid = binary_id_of(imp["answer"]) or bid
            args = [cbid, ANNOT_FUNCTION, "--budget-ms", "600000"] + ([] if mode == "with" else ["--no-annotations"])
            cold[mode].append(slim(cli("decompile", args, s)))
            rm(s)
    raw["cold"] = cold
    cw = [r["wall_s"] for r in cold["with"]]
    cwo = [r["wall_s"] for r in cold["without"]]
    add_row(F, "cold", "CLI decompile <id> %s on a fresh store holding the annotation set (index built in the call), "
            "with vs --no-annotations; ratio of medians" % ANNOT_FUNCTION,
            "at most 5% slower (ratio <= 1.05)", [med(cw) / med(cwo)] if cw and cwo else [], "ratio", "<=", 1.05,
            statuses=[r["status"] for r in cold["with"] + cold["without"]], method=method,
            notes="with median %.3f s (%.3f-%.3f), without %.3f s (%.3f-%.3f); per-run ratios %s" % (
                med(cw), min(cw), max(cw), med(cwo), min(cwo), max(cwo),
                ", ".join("%.3f" % (a / b) for a, b in zip(cw, cwo))))
    feat = feature_warm(store, [("decompile", {"binary_id": bid, "address": ANNOT_FUNCTION, "annotations": True})])
    raw["rss_process"] = feat
    rss_rows(F, "decompile %s (annotations) process VmHWM vs callers process" % ANNOT_FUNCTION,
             [r["hwm_kib"] for r in feat], [r["hwm_kib"] for r in ref], 2, method,
             notes="session processes (100 decompiles) VmHWM median %.1f MiB" % kib_mib(med([s["hwm_kib"] for s in sessions])))


def g_annot_setup_only():
    if "annot-doc" not in STATE:
        saved = ONLY[:]
        ONLY[:] = ["__setup_only__"]
        try:
            g_annot()
        finally:
            ONLY[:] = saved


def g_search():
    """Code search (search-batch10/scripts/perf.sh: shell32 and chrome.dll, same patterns and budgets)."""
    method = "search-batch10 scripts/perf.sh (shell32; chrome.dll id 277)"
    raw = RAW["groups"].setdefault("search", {})
    store, bid = need_store("shell32", SHELL32)
    ref = ref_callers(store, bid, {"address": ANNOT_FUNCTION}, "shell32 callers " + ANNOT_FUNCTION)
    cases = [
        ("Code search: bytes", "bytes", "search_bytes", {"pattern": SEARCH_BYTES}, 2000,
         ["search-bytes", [SHELL32, SEARCH_BYTES]], ("under 50 ms", 50), ("under 200 ms", 200)),
        ("Code search: instructions, constants", "instructions", "search_instructions",
         {"pattern": SEARCH_INSNS, "source": "linear"}, 2000,
         ["search-insns", [SHELL32, SEARCH_INSNS, "--source", "linear"]], ("under 200 ms", 200), ("under 1 s", 1000)),
        ("Code search: instructions, constants", "constants", "search_constants", {"name": SEARCH_CONST}, 600000,
         ["search-const", [SHELL32, "--name", SEARCH_CONST, "--budget-ms", "600000"]], ("under 200 ms", 200),
         ("under 1 s", 1000)),
    ]
    for feature, kind, tool, args, budget, (sub, cargs), warm_t, cold_t in cases:
        log("search", kind)
        w = feature_warm(store, [(tool, dict(args, binary_id=bid), budget)])
        cold = []
        for _ in range(RUNS):
            s = fresh("search")
            cold.append(slim(cli(sub, cargs, s)))
            rm(s)
        raw[kind] = {"warm": w, "cold": cold}
        desc = "%s %s on shell32 (budget %d ms)" % (tool, json.dumps(args), budget)
        add_row(feature, "warm (%s)" % kind, desc, warm_t[0], [r["second"][0]["s"] * 1000 for r in w], "ms", "<",
                warm_t[1], statuses=[r["second"][0]["status"] for r in w], method=method)
        add_row(feature, "cold (%s)" % kind, "CLI %s %s; fresh store (the call imports)" % (sub, " ".join(cargs[1:])),
                cold_t[0], [r["wall_s"] * 1000 for r in cold], "ms", "<", cold_t[1],
                statuses=[r["status"] for r in cold], method=method,
                notes="CLI peak %.1f MiB" % kib_mib(med([r["maxrss_kib"] for r in cold])))
        rss_rows(feature + " (%s)" % kind, "%s process VmHWM vs callers %s process" % (tool, ANNOT_FUNCTION),
                 [r["hwm_kib"] for r in w], [r["hwm_kib"] for r in ref], 0, method)
    # Large input: chrome.dll.
    large = [("Code search: bytes", "bytes", "search_bytes", {"pattern": SEARCH_BYTES}, "whole-image scan in under 1 s, one call", 1000),
             ("Code search: instructions, constants", "instructions", "search_instructions",
              {"pattern": SEARCH_INSNS, "source": "linear"}, "one call, under 2 s", 2000),
             ("Code search: instructions, constants", "constants", "search_constants", {"name": SEARCH_CONST},
              "one call, under 2 s", 2000)]
    for feature, kind, tool, args, target, limit in large:
        call = "%s %s on chrome.dll, budget 600000 ms, second call in the process" % (tool, json.dumps(args))
        if A.skip_large or not os.path.exists(CHROME):
            unmeasured(feature, "large input (id 277, %s)" % kind, call, target,
                       "--skip-large given" if A.skip_large else "chrome.dll missing", method)
            continue
        cstore, cbid = need_store("chrome", CHROME, prepare=False)
        log("search large", kind)
        w = feature_warm_keep(cstore, [(tool, dict(args, binary_id=cbid), 600000)])
        a = w[0]["answers"][0] if w and w[0]["answers"] and isinstance(w[0]["answers"][0], dict) else {}
        notes = "total %s, total_at_least %s, stopped %s, next_cursor %s; first call %.1f ms" % (
            a.get("total"), a.get("total_at_least"), (a.get("work") or {}).get("stopped"),
            "yes" if a.get("next_cursor") else "no", w[0]["first"][0]["s"] * 1000)
        raw["large_" + kind] = [{k: v for k, v in r.items() if k != "answers"} for r in w]
        add_row(feature, "large input (id 277, %s), index built" % kind, call, target,
                [r["second"][0]["s"] * 1000 for r in w],
                "ms", "<", limit, statuses=[r["second"][0]["status"] for r in w], require_complete=True,
                method=method, notes=notes)
    # Large input, cold: a fresh store holding only the imported chrome.dll, one MCP process, the call
    # repeated with the default budget (no budget_ms) until it answers; every call timed on its own.
    for feature, kind, tool, args, target, limit in large[1:]:
        cell = "large input (id 277, %s), cold" % kind
        call = ("%s %s on chrome.dll, fresh store, default budget, repeated while preparing" %
                (tool, json.dumps(args)))
        if A.skip_large or not os.path.exists(CHROME):
            unmeasured(feature, cell, call, target, "--skip-large given" if A.skip_large else "chrome.dll missing",
                       method)
            continue
        log("search large cold", kind)
        runs = []
        for _ in range(min(RUNS, 3)):
            s = fresh("chromecold")
            cbid = import_and_prepare(CHROME, s, prepare=False)
            m = Mcp(s)
            try:
                calls, status = [], None
                while len(calls) < 50:
                    start = time.perf_counter()
                    message = m.request("tools/call", {"name": tool, "arguments": dict(args, binary_id=cbid)})
                    sec = time.perf_counter() - start
                    text = message.get("result", {}).get("content", [{}])[0].get("text", "{}")
                    try:
                        answer = json.loads(text)
                    except ValueError:
                        answer = {"status": "unparsed"}
                    status = answer.get("status")
                    calls.append({"s": round(sec, 3), "status": status,
                                  "progress": (answer.get("preparing") or {}).get("progress"),
                                  "stage": (answer.get("preparing") or {}).get("stage") or answer.get("stage")})
                    if status != "preparing":
                        break
                runs.append({"calls": calls, "final_status": status, "hwm_kib": m.hwm_kib(),
                             "total_s": round(sum(c["s"] for c in calls), 3),
                             "max_call_s": max(c["s"] for c in calls)})
            finally:
                m.close()
                rm(s)
        raw["large_cold_" + kind] = runs
        add_row(feature, cell + ": total until answered", call, target, [r["total_s"] * 1000 for r in runs], "ms",
                "<", limit, statuses=[r["final_status"] for r in runs], require_complete=True, method=method,
                notes="calls %s; longest call %s ms; process peak %s MiB" % (
                    [len(r["calls"]) for r in runs], [round(r["max_call_s"] * 1000) for r in runs],
                    [round(kib_mib(r["hwm_kib"]), 1) for r in runs]))
        add_row(feature, cell + ": longest single call", call, "each call within its 2 s budget",
                [r["max_call_s"] * 1000 for r in runs], "ms", "<", 2000 * 1.1,
                statuses=[r["final_status"] for r in runs], method=method)


def feature_warm_keep(store, calls, base_budget=600000):
    out = []
    for _ in range(RUNS):
        r = mcp_warm(store, calls, base_budget)
        out.append(r)
    return out


def g_dataflow():
    """Data flow (dataflow-batch10/measure.py: shell32 CoCreateInstance arg 1, the last call site)."""
    method = "dataflow-batch10 measure.py (shell32 CoCreateInstance --arg 1, its last call site and caller)"
    raw = RAW["groups"].setdefault("dataflow", {})
    store, bid = need_store("shell32", SHELL32)
    m = Mcp(store)
    try:
        first, _, _, _ = m.call("caller_args", {"binary_id": bid, "name": "CoCreateInstance", "arg": 1,
                                                "budget_ms": 600000})
    finally:
        m.close()
    sites = first.get("call_sites") or []
    if sites:
        site, caller = sites[-1]["call_site"], sites[-1]["caller"]["address"]
    else:
        site, caller = "0x180051cbe", "0x180051b40"  # the track's values
    raw["setup"] = {"site": site, "caller": caller, "sites_first_page": len(sites), "status": status_of(first)}
    ref = ref_callers(store, bid, {"name": "CoCreateInstance"}, "shell32 callers CoCreateInstance")
    refcold = ref_callers_cold(SHELL32, ["CoCreateInstance"], "shell32 callers CoCreateInstance")
    F1 = "Data flow: value_origin, value_uses"
    F2 = "Data flow: caller_args, 32 call sites"
    cases = [
        (F1, "value_origin", {"at": site, "what": "arg:1"}, ["value-origin", [SHELL32, site, "--what", "arg:1"]],
         ("under 50 ms", 50), ("under 300 ms", 300)),
        (F1, "value_uses", {"at": caller, "what": "param:1"}, ["value-uses", [SHELL32, caller, "--what", "param:1"]],
         ("under 50 ms", 50), ("under 300 ms", 300)),
        (F2, "caller_args", {"name": "CoCreateInstance", "arg": 1, "limit": 32, "offset": 8},
         ["caller-args", [SHELL32, "CoCreateInstance", "--arg", "1", "--limit", "32", "--offset", "8"]],
         ("under 200 ms", 200), ("under 1 s", 1000)),
    ]
    for feature, tool, args, (sub, cargs), warm_t, cold_t in cases:
        log("dataflow", tool)
        w = feature_warm_keep(store, [(tool, dict(args, binary_id=bid))])
        cold = []
        for _ in range(RUNS):
            s = fresh("df")
            cold.append(slim(cli(sub, cargs + ["--budget-ms", "600000"], s)))
            rm(s)
        a0 = w[0]["answers"][0] if w and w[0]["answers"] else {}
        nsites = len(a0.get("call_sites") or []) if tool == "caller_args" else None
        raw[tool] = {"warm": [{k: v for k, v in r.items() if k != "answers"} for r in w], "cold": cold,
                     "call_sites_in_page": nsites}
        desc = "%s %s on shell32" % (tool, json.dumps(args))
        add_row(feature, "warm (%s)" % tool, desc, warm_t[0], [r["second"][0]["s"] * 1000 for r in w], "ms", "<",
                warm_t[1], statuses=[r["second"][0]["status"] for r in w], method=method,
                notes=("call sites in the page: %s" % nsites) if nsites is not None else "")
        add_row(feature, "cold (%s)" % tool, "CLI %s %s --budget-ms 600000; fresh store" % (sub, " ".join(cargs[1:])),
                cold_t[0], [r["wall_s"] * 1000 for r in cold], "ms", "<", cold_t[1],
                statuses=[r["status"] for r in cold], method=method,
                notes="CLI peak %.1f MiB (callers cold %.1f MiB, %.3f s)" % (
                    kib_mib(med([r["maxrss_kib"] for r in cold])), kib_mib(med([r["maxrss_kib"] for r in refcold])),
                    med([r["wall_s"] for r in refcold])))
        rss_rows(feature + " (%s)" % tool, "%s process VmHWM vs callers CoCreateInstance process" % tool,
                 [r["hwm_kib"] for r in w], [r["hwm_kib"] for r in ref], 0, method)


def sweep_one(path, label):
    """import + sweep-prepare + sweep-run --all --workers 1 on a fresh store."""
    s = fresh("sweep-" + label)
    imp = cli("import", [path], s)
    bid = binary_id_of(imp["answer"])
    prep = cli("sweep-prepare", [bid], s)
    sid = prep["answer"].get("sweep_id")
    run = cli("sweep-run", [bid, sid, "--all", "--workers", "1"], s)
    out = {"import": slim(imp), "prepare": slim(prep), "run": slim(run),
           "decoded_instructions": prep["answer"].get("decoded_instructions"),
           "candidates": prep["answer"].get("candidate_count"),
           "run_stop": run["answer"].get("stop_reason") if isinstance(run["answer"], dict) else None,
           "wall_s": imp["wall_s"] + prep["wall_s"] + run["wall_s"],
           "cpu_s": sum(x["user_s"] + x["sys_s"] for x in (prep, run)),
           "maxrss_kib": max(prep["maxrss_kib"], run["maxrss_kib"])}
    rm(s)
    return out


def g_diff():
    """Comparing two binaries (diff-batch10: ntdll 26100.8246 -> 26100.9711, RtlLocateExtendedFeature)."""
    F = "Comparing two binaries (ntdll-sized pair)"
    method = "diff-batch10 rss.sh (ntdll-8246 vs ntdll-9711, pair RtlLocateExtendedFeature)"
    raw = RAW["groups"].setdefault("diff", {})
    pair_dir = os.path.join(WORK, "pairs")
    os.makedirs(pair_dir, exist_ok=True)
    if not all(os.path.exists(p) for p in DIFF_PAIR):
        for cell in ("warm", "cold", "peak RSS"):
            unmeasured(F, cell, "diff ntdll pair", "", "pair files missing (%s)" % ", ".join(DIFF_PAIR), method)
        return
    old, new = [os.path.join(pair_dir, os.path.basename(p)) for p in DIFF_PAIR]
    for src, dst in zip(DIFF_PAIR, (old, new)):
        shutil.copyfile(src, dst)
    store = os.path.join(WORK, "store-diff")
    rm(store)
    ob = binary_id_of(cli("import", [old], store)["answer"])
    nb = binary_id_of(cli("import", [new], store)["answer"])
    setup = cli("diff", [ob, nb, "--budget-ms", "600000"], store)
    setup_pair = cli("diff", [ob, nb, "--view", "pair", "--function", "RtlLocateExtendedFeature", "--budget-ms", "600000"], store)
    raw["setup"] = {"diff": slim(setup), "pair": slim(setup_pair)}
    log("diff warm")
    base = {"old_binary_id": ob, "new_binary_id": nb}
    w = feature_warm(store, [("diff_binaries", dict(base)),
                             ("diff_binaries", dict(base, view="pair", function="RtlLocateExtendedFeature"))])
    raw["warm"] = w
    add_row(F, "warm (summary)", "diff_binaries {old_binary_id, new_binary_id} once computed", "under 100 ms",
            [r["second"][0]["s"] * 1000 for r in w], "ms", "<", 100,
            statuses=[r["second"][0]["status"] for r in w], method=method)
    add_row(F, "warm (pair)", "diff_binaries view pair RtlLocateExtendedFeature once computed", "under 100 ms",
            [r["second"][1]["s"] * 1000 for r in w], "ms", "<", 100,
            statuses=[r["second"][1]["status"] for r in w], method=method,
            notes="first pair call in each process (after the summary): median %.1f ms" % med(
                [r["first"][1]["s"] * 1000 for r in w]))
    log("diff cold + sweeps")
    cold, sweeps = [], []
    for _ in range(RUNS):
        s = fresh("diff")
        cold.append(slim(cli("diff", [old, new, "--budget-ms", "600000"], s)))
        rm(s)
        sweeps.append({"old": sweep_one(old, "old"), "new": sweep_one(new, "new")})
    raw["cold"], raw["sweeps"] = cold, sweeps
    dw = [r["wall_s"] for r in cold]
    sw = [x["old"]["wall_s"] + x["new"]["wall_s"] for x in sweeps]
    larger = "new" if os.path.getsize(new) >= os.path.getsize(old) else "old"
    srss = [x[larger]["maxrss_kib"] for x in sweeps]
    add_row(F, "cold", "CLI diff <old> <new> --budget-ms 600000 on a fresh store, against import + sweep-prepare + "
            "sweep-run --all --workers 1 of both (fresh stores); ratio of medians",
            "whole diff under 2x the time of sweeping both (ratio < 2)", [med(dw) / med(sw)], "ratio", "<", 2,
            statuses=[r["status"] for r in cold], method=method,
            notes="diff %.3f s (%.3f-%.3f), sweeping both %.3f s (%.3f-%.3f)" % (med(dw), min(dw), max(dw), med(sw),
                                                                               min(sw), max(sw)))
    drss = [r["maxrss_kib"] for r in cold]
    add_row(F, "peak RSS", "CLI diff cold peak RSS against the one-worker sweep (prepare and run) of the larger "
            "input (%s); ratio of medians" % os.path.basename(new if larger == "new" else old),
            "under 2x a one-worker sweep of the larger input (ratio < 2)", [med(drss) / med(srss)], "ratio", "<", 2,
            method=method, notes="diff %.1f MiB, sweep %.1f MiB; warm process VmHWM %.1f MiB" % (
                kib_mib(med(drss)), kib_mib(med(srss)), kib_mib(med([r["hwm_kib"] for r in w]))))


def g_emu():
    """Emulation (emu-batch10: ntdll RtlComputeCrc32, 60 KiB buffer, 439,375 instructions; cold 9 bytes)."""
    F = "Emulation"
    method = "emu-batch10 NOTES (ntdll RtlComputeCrc32: 60 KiB warm throughput, 9-byte cold first run)"
    raw = RAW["groups"].setdefault("emu", {})
    store, bid = need_store("ntdll", NTDLL)
    buf = bytes(i % 256 for i in range(60 * 1024))
    # The track's input: 60 KiB of the 0..255 pattern as a hex buffer (the 120 KB
    # request is inside the wall). buf:N (N zero bytes, no data in the request)
    # is measured too, as information.
    args = {"binary_id": bid, "name": "RtlComputeCrc32", "args": [0, "hex:" + buf.hex(), len(buf)]}
    hexargs = {"binary_id": bid, "name": "RtlComputeCrc32", "args": [0, "buf:%d" % len(buf), len(buf)]}
    ref = ref_callers(store, bid, {"name": "RtlComputeCrc32"}, "ntdll callers RtlComputeCrc32")
    log("emu warm")
    w = feature_warm_keep(store, [("emulate_function", args), ("emulate_function", hexargs)])
    rates, hexrates, insns, statuses = [], [], [], []
    for r in w:
        a, h = r["answers"][0], r["answers"][1]
        n = a.get("instructions") if isinstance(a, dict) else None
        insns.append(n)
        statuses.append(status_of(a))
        if n:
            rates.append(n / r["second"][0]["s"] / 1e6)
        nh = h.get("instructions") if isinstance(h, dict) else None
        if nh:
            hexrates.append(nh / r["second"][1]["s"] / 1e6)
    raw["warm"] = [{"second": r["second"], "first": r["first"], "hwm_kib": r["hwm_kib"], "instructions": n,
                    "keys": sorted(r["answers"][0].keys()) if isinstance(r["answers"][0], dict) else None,
                    "return": [(x.get("return") if isinstance(x, dict) else None) for x in r["answers"]],
                    "stop": [(x.get("stop") if isinstance(x, dict) else None) for x in r["answers"]]}
                   for r, n in zip(w, insns)]
    add_row(F, "warm", "emulate_function RtlComputeCrc32(0, hex: 60 KiB of 0..255, 61440) on ntdll; instructions / call wall",
            "at least 5 million emulated instructions per second", rates, "M insn/s", ">=", 5.0,
            statuses=statuses, method=method,
            notes="instructions %s; wall %.1f ms (120 KB hex request inside); with buf:61440 instead: %.2f M insn/s" % (
                insns[0] if insns else None, med([r["second"][0]["s"] * 1000 for r in w]),
                med(hexrates) or 0))
    log("emu cold")
    cold = []
    for _ in range(RUNS):
        s = fresh("emu")
        cold.append(slim(cli("emulate", [NTDLL, "RtlComputeCrc32", "--arg", "0", "--arg", "str:123456789", "--arg", "9",
                                         "--budget-ms", "600000"], s)))
        rm(s)
    raw["cold"] = cold
    add_row(F, "cold", "CLI emulate ntdll RtlComputeCrc32 --arg 0 --arg str:123456789 --arg 9; fresh store "
            "(import and function index in the call)", "first run under 300 ms", [r["wall_s"] * 1000 for r in cold],
            "ms", "<", 300, statuses=[r["status"] for r in cold], method=method,
            notes="CLI peak %.1f MiB" % kib_mib(med([r["maxrss_kib"] for r in cold])))
    rss_rows(F, "emulate_function (60 KiB) process VmHWM vs callers RtlComputeCrc32 process",
             [r["hwm_kib"] for r in w], [r["hwm_kib"] for r in ref], 16, method)


def g_riscv():
    """RISC-V sweep (riscv-batch10: gofmt riscv64 against gofmt AArch64, the same Go program)."""
    F = "RISC-V sweep"
    method = "riscv-batch10 NOTES (go-gofmt-riscv64 vs elf-a64-gofmt; import, sweep-prepare, sweep-run --all --workers 1)"
    raw = RAW["groups"].setdefault("riscv", {})
    if not os.path.exists(RV_GOFMT):
        unmeasured(F, "CPU per instruction", "sweep", "", "go-gofmt-riscv64 missing", method)
        unmeasured(F, "peak RSS per function", "sweep", "", "go-gofmt-riscv64 missing", method)
        return
    runs = []
    for _ in range(RUNS):
        log("riscv sweep")
        runs.append({"riscv": sweep_one(RV_GOFMT, "rv"), "a64": sweep_one(A64_GOFMT, "a64")})
    raw["runs"] = runs

    def per(x, key, div):
        return x[key] / x[div]
    rv_cpi = [per(r["riscv"], "cpu_s", "decoded_instructions") for r in runs]
    a_cpi = [per(r["a64"], "cpu_s", "decoded_instructions") for r in runs]
    rv_rpf = [per(r["riscv"], "maxrss_kib", "candidates") for r in runs]
    a_rpf = [per(r["a64"], "maxrss_kib", "candidates") for r in runs]
    r0 = runs[0]
    add_row(F, "CPU per instruction", "user+sys CPU of sweep-prepare + sweep-run --all --workers 1 per decoded "
            "instruction, riscv64 / AArch64 (ratio of medians)", "within 1.5x AArch64", [med(rv_cpi) / med(a_cpi)],
            "ratio", "<=", 1.5, method=method,
            notes="riscv %.3f s CPU / %s insns (%s candidates); a64 %.3f s / %s insns (%s candidates); run status %s / %s" % (
                med([r["riscv"]["cpu_s"] for r in runs]), r0["riscv"]["decoded_instructions"], r0["riscv"]["candidates"],
                med([r["a64"]["cpu_s"] for r in runs]), r0["a64"]["decoded_instructions"], r0["a64"]["candidates"],
                r0["riscv"]["run"]["status"], r0["a64"]["run"]["status"]))
    add_row(F, "peak RSS per function", "max(prepare, run) peak RSS per discovered candidate, riscv64 / AArch64 "
            "(ratio of medians)", "within 1.2x AArch64", [med(rv_rpf) / med(a_rpf)], "ratio", "<=", 1.2, method=method,
            notes="riscv %.1f MiB, a64 %.1f MiB" % (kib_mib(med([r["riscv"]["maxrss_kib"] for r in runs])),
                                                    kib_mib(med([r["a64"]["maxrss_kib"] for r in runs]))))


def first_function(path, store):
    """First function start of the inventory (observed or inferred), for a callers reference."""
    r = cli("preview-function-inventory", [path, "--offset", "0", "--limit", "8"], store)
    rows = r["answer"].get("functions") or []
    for row in rows:
        if row.get("name"):
            return row["name"]
    return rows[0]["address"] if rows else None


def g_types():
    """Types and debug info (types-batch10 proof/measure.py: big20.so DWARF, python3.12-sized; big.exe + 42 MB PDB)."""
    F = "Types and debug info: apply a PDB or DWARF set"
    method = "types-batch10 NOTES 'Load time and peak memory' (store already holding the binary's index)"
    raw = RAW["groups"].setdefault("types", {})
    cases = [("DWARF big20.so (python3.12-sized, .debug_info 29 MB)", "big20", BIG20, []),
             ("PDB big.exe + big.pdb (42 MB, larger than ntdll's)", "bigpdb", BIG_EXE, [BIG_PDB])]
    for label, name, path, extra in cases:
        if not all(os.path.exists(p) for p in [path] + extra):
            unmeasured(F, "load (%s)" % label, "types-load", "load under 2 s", "input missing", method)
            unmeasured(F, "peak RSS (%s)" % label, "types-load", "at most reference + 32 MiB", "input missing", method)
            continue
        log("types", name)
        store, bid = need_store(name, path)
        fn = first_function(path, store)
        cli("callers", [bid, fn, "--budget-ms", "600000"], store)
        ref = [slim(cli("callers", [bid, fn], store)) for _ in range(RUNS)]
        loads = []
        for _ in range(RUNS):
            s = fresh("types")
            rm(s)
            shutil.copytree(store, s)
            r = cli("types-load", [bid] + extra, s)
            a = r["answer"] if isinstance(r["answer"], dict) else {}
            r = slim(r)
            r["counts"] = {k: (v if not isinstance(v, str) else v[:120]) for k, v in a.items()
                           if (isinstance(v, (str, int, float, bool)) or k in ("counts", "partial_reasons"))
                           and k not in ("binary_id", "next", "source")}
            loads.append(r)
            rm(s)
        raw[name] = {"ref_function": fn, "ref": ref, "loads": loads}
        add_row(F, "load (%s)" % label, "CLI types-load <id> %s on a copy of the prepared store" % " ".join(
            os.path.basename(e) for e in extra), "load under 2 s", [r["wall_s"] for r in loads], "s", "<", 2.0,
            statuses=[r["status"] for r in loads], method=method,
            notes="status %s; %s" % (loads[0]["status"], json.dumps(loads[0].get("counts"))[:300]))
        refm = med([r["maxrss_kib"] for r in ref])
        add_row(F, "peak RSS while loading (%s)" % label, "types-load peak RSS vs CLI callers %s warm" % fn,
                "at most reference + 32 MiB (reference %.1f MiB, so <= %.1f MiB)" % (kib_mib(refm), kib_mib(refm) + 32),
                [kib_mib(r["maxrss_kib"]) for r in loads], "MiB", "<=", kib_mib(refm) + 32, method=method)


def g_interop():
    """IDA/Ghidra import or export (interop-batch10 proof/proof_speed.sh: python3.12, 10,000 names)."""
    F = "IDA/Ghidra import or export"
    method = "interop-batch10 proof/proof_speed.sh (python3.12, 10,000-name nm list, fresh store copy per import)"
    raw = RAW["groups"].setdefault("interop", {})
    store, bid = need_store("py312", PY312)
    text = sorted({l.split()[0] for l in subprocess.run(["nm", "-D", "--defined-only", PY312], capture_output=True,
                                                         text=True).stdout.splitlines()
                   if len(l.split()) == 3 and l.split()[1] in ("T", "t")})
    bss = [l.split() for l in subprocess.run(["readelf", "-SW", PY312], capture_output=True, text=True).stdout.splitlines()
           if ".bss" in l]
    fields = bss[0]
    i = fields.index(".bss")
    bss_addr, bss_size = int(fields[i + 2], 16), int(fields[i + 4], 16)
    names = os.path.join(WORK, "names.nm")
    with open(names, "w") as out:
        count = 0
        for a in text[:6000]:
            out.write("%016x T agent_fn_%d\n" % (int(a, 16), count))
            count += 1
        a = bss_addr
        while count < 10000:
            out.write("%016x D agent_global_%d\n" % (a, count))
            count += 1
            a += 16
    first = "0x" + text[0].lstrip("0")
    cli("callers", [bid, first, "--budget-ms", "600000"], store)
    ref = [slim(cli("callers", [bid, first], store)) for _ in range(RUNS)]
    imports = []
    for _ in range(RUNS):
        s = fresh("interop")
        rm(s)
        shutil.copytree(store, s)
        r = cli("interop-import", [bid, names, "--allow-other-binary"], s)
        a = r["answer"] if isinstance(r["answer"], dict) else {}
        r = slim(r)
        r["written"] = a.get("written")
        imports.append(r)
        rm(s)
    named = os.path.join(WORK, "store-py312-named")
    rm(named)
    shutil.copytree(store, named)
    cli("interop-import", [bid, names, "--allow-other-binary"], named)
    exports = {}
    for f in ("idapython", "ghidra_script", "map", "symbols", "csv"):
        exports[f] = [slim(cli("interop-export", [bid, "--format", f, "--out", os.path.join(WORK, "export." + f)], named))
                      for _ in range(RUNS)]
    rm(named)
    raw.update({"ref_function": first, "ref": ref, "imports": imports, "exports": exports,
                "names": count, "text_names": min(len(text), 6000)})
    refm = kib_mib(med([r["maxrss_kib"] for r in ref]))
    ops = [("import", "CLI interop-import <id> names.nm --allow-other-binary", imports)] + \
          [("export " + f, "CLI interop-export <id> --format %s --out FILE (10,000 names imported)" % f, exports[f])
           for f in exports]
    for op, call, runs in ops:
        add_row(F, "10,000 names (%s)" % op, call, "under 1 s", [r["wall_s"] for r in runs], "s", "<", 1.0,
                statuses=[r["status"] for r in runs], method=method,
                notes=("written %s" % json.dumps(runs[0].get("written"))[:200]) if op == "import" else "")
        add_row(F, "peak RSS (%s)" % op, call + " vs CLI callers %s warm" % first,
                "at most reference + 16 MiB (reference %.1f MiB, so <= %.1f MiB)" % (refm, refm + 16),
                [kib_mib(r["maxrss_kib"]) for r in runs], "MiB", "<=", refm + 16, method=method)


def g_libsig():
    """Library signatures (libsig-batch10: libsig-apply on the 36 MB static big-gcc-13-O2.stripped)."""
    F = "Library signatures (extra row; no SPEED-GOAL target)"
    method = "libsig-batch10 NOTES 'Time and memory' (big-gcc-13-O2.stripped, system sets, --budget-ms 600000)"
    raw = RAW["groups"].setdefault("libsig", {})
    if not os.path.exists(LIBSIG_BIG):
        for cell in ("warm", "cold", "peak RSS"):
            unmeasured(F, cell, "apply_signatures", "", "input missing: " + LIBSIG_BIG, method)
        return
    store = os.path.join(WORK, "store-libsig")
    rm(store)
    log("libsig setup (system sets, index)")
    build = cli("libsig-build", ["--system"], store)
    bid = binary_id_of(cli("import", [LIBSIG_BIG], store)["answer"])
    first = cli("libsig-apply", [bid, "--budget-ms", "600000", "--no-build-system"], store)
    raw["setup"] = {"build": slim(build), "first_apply": slim(first),
                    "first_counts": (first["answer"] or {}).get("counts") if isinstance(first["answer"], dict) else None}
    log("libsig warm")
    w = feature_warm(store, [("apply_signatures", {"binary_id": bid, "build_system_sets": False})])
    cliwarm = [slim(cli("libsig-apply", [bid, "--budget-ms", "600000", "--no-build-system"], store)) for _ in range(RUNS)]
    log("libsig cold")
    cold = []
    sets = os.path.join(store, "libsig-sets")
    for _ in range(RUNS):
        s = fresh("libsig")
        if os.path.isdir(sets):
            shutil.copytree(sets, os.path.join(s, "libsig-sets"))
        cold.append(slim(cli("libsig-apply", [LIBSIG_BIG, "--budget-ms", "600000", "--no-build-system"], s)))
        rm(s)
    raw.update({"warm": w, "cli_warm": cliwarm, "cold": cold})
    add_row(F, "warm (MCP)", "apply_signatures {binary_id, build_system_sets false}, second call in the process",
            "none (track: warm 0.58 s)", [r["second"][0]["s"] for r in w], "s",
            statuses=[r["second"][0]["status"] for r in w], method=method, no_target=True)
    add_row(F, "warm (CLI)", "CLI libsig-apply <id> --no-build-system, function index stored",
            "none (track: warm 0.58 s, 113 MB)", [r["wall_s"] for r in cliwarm], "s",
            statuses=[r["status"] for r in cliwarm], method=method, no_target=True,
            notes="CLI peak %.1f MiB" % kib_mib(med([r["maxrss_kib"] for r in cliwarm])))
    add_row(F, "cold", "CLI libsig-apply <path> on a fresh store holding only the system sets (import and index in the call)",
            "none (track: cold 0.73-1.05 s, 115 MB)", [r["wall_s"] for r in cold], "s",
            statuses=[r["status"] for r in cold], method=method, no_target=True,
            notes="CLI peak %.1f MiB" % kib_mib(med([r["maxrss_kib"] for r in cold])))
    add_row(F, "peak RSS", "apply_signatures process VmHWM (MCP warm)", "none (track: about 115 MB)",
            [kib_mib(r["hwm_kib"]) for r in w], "MiB", method=method, no_target=True)


GROUPS = [("annot", g_annot), ("decomp", g_decomp), ("search", g_search), ("dataflow", g_dataflow),
          ("diff", g_diff), ("emu", g_emu), ("riscv", g_riscv), ("types", g_types), ("interop", g_interop),
          ("libsig", g_libsig)]
GROUP_FEATURES = {
    "annot": ["Saved annotations: read and set"], "decomp": ["Decompile with annotations applied"],
    "search": ["Code search: bytes", "Code search: instructions, constants"],
    "dataflow": ["Data flow: value_origin, value_uses", "Data flow: caller_args, 32 call sites"],
    "diff": ["Comparing two binaries (ntdll-sized pair)"], "emu": ["Emulation"], "riscv": ["RISC-V sweep"],
    "types": ["Types and debug info: apply a PDB or DWARF set"], "interop": ["IDA/Ghidra import or export"],
    "libsig": ["Library signatures (extra row; no SPEED-GOAL target)"]}


def write_outputs(conditions):
    os.makedirs(os.path.dirname(A.out) or ".", exist_ok=True)
    with open(A.out + ".json", "w") as f:
        json.dump({"conditions": conditions, "rows": ROWS, "raw": RAW}, f, indent=1, default=str)
    lines = ["# SPEED-GOAL measurement", "",
             "Build `%s` (%s); CPU `%s` (taskset); %d run(s) per figure, median (min-max); load average start %s, end %s;"
             " %s; started %s, %.0f s." % (conditions["zdir"], conditions["version"], CPU, RUNS,
                                          " ".join(conditions["load_start"]), " ".join(conditions.get("load_end", [])),
                                          conditions["host"], conditions["started"], conditions.get("elapsed_s", 0)),
             "", "Warm = second call in a fresh zword-mcp process on a prepared store (budget_ms differs by one so the "
             "result cache does not answer); cold = first call on a fresh store, one CLI process; MCP peak RSS = "
             "process VmHWM against `callers` measured the same way. Raw runs: `%s.json`." % os.path.basename(A.out), "",
             "| Feature | Cell | Call | Target | Median | Min-max | Verdict | Notes |", "|---|---|---|---|---|---|---|---|"]
    for r in ROWS:
        unit = r["unit"]
        mm = "%s-%s" % (fmt(r["min"], unit), fmt(r["max"], unit)) if r["values"] else "-"
        med_s = ("%s %s" % (fmt(r["median"], unit), unit)) if r["values"] else "-"
        cells = [r["feature"], r["cell"], r["call"], r["target"], med_s, mm, r["verdict"],
                 (r["notes"] + ("; " if r["notes"] else "") + "method: " + r["method"]).strip()]
        lines.append("| " + " | ".join(str(c).replace("|", "/").replace("\n", " ") for c in cells) + " |")
    open(A.out + ".md", "w").write("\n".join(lines) + "\n")


def main():
    os.makedirs(WORK, exist_ok=True)
    version = subprocess.run([Z, "--version"], capture_output=True, text=True).stdout.strip()
    conditions = {"zdir": A.zdir, "version": version, "cpu": CPU, "runs": RUNS, "work": WORK,
                  "load_start": loadavg(), "started": time.strftime("%Y-%m-%d %H:%M:%S"),
                  "host": "%s %s, %d CPUs" % (platform.node(), platform.release(), os.cpu_count()),
                  "cpu_model": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo")
                                     if l.startswith("model name")), "?")}
    log("conditions", json.dumps(conditions))
    t0 = time.time()
    for name, fn in GROUPS:
        if ONLY and name not in ONLY:
            continue
        log("== group", name)
        before = len(ROWS)
        try:
            fn()
        except Exception as error:
            log("group", name, "failed:", error)
            RAW["groups"].setdefault(name, {})["error"] = traceback.format_exc()
            if len(ROWS) == before:
                for feature in GROUP_FEATURES[name]:
                    unmeasured(feature, "all cells", "-", "-", "harness error: %s" % str(error)[:200])
            else:
                unmeasured(GROUP_FEATURES[name][0], "remaining cells", "-", "-", "harness error: %s" % str(error)[:200])
        conditions["load_after_" + name] = loadavg()
        write_outputs(conditions)
    conditions["load_end"] = loadavg()
    conditions["elapsed_s"] = time.time() - t0
    high = [k for k, v in conditions.items() if k.startswith("load") and float(v[0]) >= 2]
    conditions["load_over_2"] = high
    write_outputs(conditions)
    if not A.keep:
        rm(WORK)
    log("wrote", A.out + ".md", A.out + ".json")


if __name__ == "__main__":
    main()

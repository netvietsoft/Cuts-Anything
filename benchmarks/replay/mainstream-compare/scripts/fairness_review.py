"""Fairness-review re-measurements for mainstream-compare-1 (run on CPU 31, the second
measurement CPU, while nothing else of this harness runs there).

  python3 -I fairness_review.py cuts-phases   # per-process figures of cuts's analysis
  python3 -I fairness_review.py cuts-text     # bytes of `decompile` JSON vs `decompile --text`
  python3 -I fairness_review.py affinity       # do r2 / rizin / cuts keep the taskset mask?

Every cuts process goes through the peer-harness bwrap wrapper (`peer-compare/sandbox.py`),
the same wrapper as the main run, only with PEER_CPU=31 and a private work directory.
Results go to $FR_OUT (default /root/cuts-bench/results/mainstream-1/fairness-review)."""
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

os.environ.setdefault("PEER_CPU", "31")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "peer-compare"))
import sandbox as sb  # noqa: E402

# The cuts build under test has no default; CUTS_SRC or CUTS_BIN_DIR must name it.
if not (os.environ.get("CUTS_SRC") or os.environ.get("CUTS_BIN_DIR")):
    raise SystemExit("fairness_review.py: cuts build not named: set CUTS_SRC or CUTS_BIN_DIR")
BIN = Path(os.environ["CUTS_BIN_DIR"]) if os.environ.get("CUTS_BIN_DIR") else Path(os.environ["CUTS_SRC"]) / "target/release"
if not (BIN / "cuts").is_file():
    raise SystemExit(f"fairness_review.py: no cuts executable at {BIN / 'cuts'}")
CUTS_VERSION = subprocess.run([str(BIN / "cuts"), "--version"], capture_output=True, text=True).stdout.strip()
WORK = Path(os.environ.get("FR_WORK", "/root/cuts-bench/work/fairness-review"))
OUTD = Path(os.environ.get("FR_OUT", "/root/cuts-bench/results/mainstream-1/fairness-review"))
TARGETS = Path(os.environ.get("MS_OUT", "/root/cuts-bench/results/mainstream-1")) / "targets.json"
BINARIES = ["pe-x64-notepad.exe", "pe-x64-ntdll.dll", "pe-x64-shell32.dll", "elf-x64-tar",
            "elf-x64-python3.12", "elf-a64-gofmt", "macho-arm64-BootabilityBrain", "macho-arm64-gofmt"]
Z = "/tool/cuts"


def _j(res):
    try:
        return json.loads(res["stdout"])
    except Exception:  # noqa: BLE001
        return {}


def _med(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


def _fig(r):
    return {k: r.get(k) for k in ("wall", "cpu", "rss", "exit")}


def cuts_phases(binaries):
    box = sb.Box(BIN, WORK / "cuts")
    out = {}
    for b in binaries:
        reps = []
        for _ in range(3):
            store = "/out/store/" + b
            sb.fresh(WORK / "cuts" / "store" / b)
            imp = box.run([Z, "import", "/corpus/" + b, "--store", store])
            bid = _j(imp).get("binary_id")
            prep = box.run([Z, "sweep-prepare", bid, "--store", store])
            sid = _j(prep).get("sweep_id")
            run = box.run([Z, "sweep-run", bid, sid, "--store", store, "--all", "--workers", "1",
                           "--time-budget", "1200"], timeout=1500)
            prog = _j(box.run([Z, "sweep-progress", bid, sid, "--store", store]))
            idx = box.run([Z, "prepare", bid, "--store", store, "--wait"])
            reps.append({"import": _fig(imp), "sweep_prepare": _fig(prep), "sweep_run": _fig(run),
                         "prepare": _fig(idx), "candidates": prog.get("candidate_count"),
                         "complete": prog.get("complete"), "partial": prog.get("partial"),
                         "binary_id": bid})
        med = {}
        for phase in ("import", "sweep_prepare", "sweep_run", "prepare"):
            med[phase] = {k: _med(r[phase][k] for r in reps) for k in ("wall", "cpu", "rss")}
        disc = [{"cpu": (r["import"]["cpu"] or 0) + (r["sweep_prepare"]["cpu"] or 0),
                 "wall": (r["import"]["wall"] or 0) + (r["sweep_prepare"]["wall"] or 0),
                 "rss": max(r["import"]["rss"] or 0, r["sweep_prepare"]["rss"] or 0)} for r in reps]
        full = [{"cpu": sum(r[p]["cpu"] or 0 for p in ("import", "sweep_prepare", "sweep_run", "prepare")),
                 "wall": sum(r[p]["wall"] or 0 for p in ("import", "sweep_prepare", "sweep_run", "prepare")),
                 "rss": max(r[p]["rss"] or 0 for p in ("import", "sweep_prepare", "sweep_run", "prepare"))} for r in reps]
        out[b] = {"reps": reps, "median": med,
                  "discovery": {k: statistics.median(d[k] for d in disc) for k in ("cpu", "wall", "rss")},
                  "full": {k: statistics.median(d[k] for d in full) for k in ("cpu", "wall", "rss")}}
        print(b, json.dumps(out[b]["discovery"]), json.dumps(out[b]["full"]), json.dumps(med), flush=True)
    return out


def cuts_text(binaries):
    """The m6 decompile task's bytes, JSON reply vs the documented `--text` output, on a
    store built by cuts-phases (same build, same sweep)."""
    box = sb.Box(BIN, WORK / "cuts")
    targets = json.loads(TARGETS.read_text())
    out = {}
    for b in binaries:
        st = json.loads((OUTD / "cuts-phases.json").read_text())["data"][b]["reps"][-1]
        bid = st["binary_id"]
        addr = targets[b]["target"]["address"]
        store = "/out/store/" + b
        js = box.run([Z, "decompile", bid, addr, "--store", store])
        tx = box.run([Z, "decompile", bid, addr, "--store", store, "--text"])
        reply = _j(js)
        pseudo = reply.get("pseudocode") or ""
        out[b] = {"address": addr, "json_bytes": len(js["stdout"].encode()), "text_bytes": len(tx["stdout"].encode()),
                  "pseudocode_bytes": len(pseudo.encode()), "json_complete_text": reply.get("complete_text"),
                  "json_next_offset": reply.get("next_offset"), "text_exit": tx["exit"],
                  "text_equals_pseudocode": tx["stdout"].strip() == pseudo.strip(),
                  "json_keys": sorted(reply)[:40], "json_pretty": "\n  " in js["stdout"][:400],
                  "text_cpu": tx.get("cpu"), "json_cpu": js.get("cpu")}
        print(b, json.dumps(out[b]), flush=True)
    return out


def _threads_mask(pid):
    masks = set()
    for t in Path("/proc/%d/task" % pid).iterdir():
        try:
            for line in (t / "status").read_text().splitlines():
                if line.startswith("Cpus_allowed_list"):
                    masks.add(line.split(":", 1)[1].strip())
        except OSError:
            pass
    return masks


def _descendants(pid):
    out = []
    try:
        kids = Path("/proc/%d/task/%d/children" % (pid, pid)).read_text().split()
    except OSError:
        return out
    for k in kids:
        out.append(int(k))
        out.extend(_descendants(int(k)))
    return out


def affinity():
    root = Path("/root/cuts-bench/mainstream")
    cases = {
        "radare2 aaa python3.12": (["taskset", "-c", "31", str(root / "radare2/prefix/bin/radare2"), "-q",
                                    "-e", "bin.relocs.apply=true", "-c", "aaa", "/root/cuts-bench/corpus/elf-x64-python3.12"],
                                   {"LD_LIBRARY_PATH": str(root / "radare2/prefix/lib")}),
        "rizin aaa python3.12": (["taskset", "-c", "31", str(root / "rizin/prefix/bin/rizin"), "-q",
                                  "-c", "aaa", "/root/cuts-bench/corpus/elf-x64-python3.12"],
                                 {"LD_LIBRARY_PATH": str(root / "rizin/prefix/lib") + ":" + str(root / "rizin/prefix/lib/x86_64-linux-gnu")}),
    }
    out = {}
    for name, (argv, env) in cases.items():
        e = dict(os.environ, **env)
        t0 = time.perf_counter()
        p = subprocess.Popen(["/usr/bin/time", "-f", "%e %U %S %M", *argv], stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, env=e)
        masks, nthreads = set(), 0
        while p.poll() is None:
            for pid in _descendants(p.pid):
                masks |= _threads_mask(pid)
                try:
                    nthreads = max(nthreads, len(list(Path("/proc/%d/task" % pid).iterdir())))
                except OSError:
                    pass
            time.sleep(0.2)
        err = p.stderr.read().decode(errors="replace").strip().splitlines()
        out[name] = {"masks": sorted(masks), "max_threads": nthreads, "time": err[-1] if err else None,
                     "driver_wall": round(time.perf_counter() - t0, 2)}
        print(name, json.dumps(out[name]), flush=True)
    return out


def _load(path, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def live(binaries):
    """angr's live read timed at the client (the fixed adapter) next to cuts's live read
    (cuts-mcp, the adapter's own `_live`), both on CPU 31 over the main run's persisted state."""
    os.environ.setdefault("PEERS_WORK", "/root/cuts-bench/work/mainstream-1")
    angr = _load(HERE.parent / "adapters" / "angr.py", "ms_angr")
    zw = _load(HERE.parents[1] / "peer-compare" / "adapters" / "cuts.py", "ms_cuts")
    targets = json.loads(TARGETS.read_text())
    # FR_CUTS_ONLY=1 (a cuts-only rerun, runner.py --cuts-only): angr's rows are the
    # cached ones runner.py restored to live.competitors.json; only cuts is measured.
    cached = None
    if os.environ.get("FR_CUTS_ONLY") == "1":
        p = OUTD / "live.competitors.json"
        if not p.is_file():
            raise SystemExit("FR_CUTS_ONLY=1 refused: no live.competitors.json (run runner.py run --cuts-only first)")
        cached = json.loads(p.read_text())["data"]
    out = {}
    for b in binaries:
        addr = targets[b]["target"]["address"]
        row = {"address": addr}
        if cached is not None:
            row["angr"] = (cached.get(b) or {}).get("angr", {"error": "not in the cached live rows"})
            row["angr_from_cache"] = True
        else:
            try:
                row["angr"] = angr.live(b, addr, 6) if b != "macho-arm64-BootabilityBrain" else {"status": "unsupported"}
            except Exception as e:  # noqa: BLE001
                row["angr"] = {"error": repr(e)[:200]}
        row["cuts"] = zw._live(b, addr)
        out[b] = row
        print(b, json.dumps(row), flush=True)
    return out


def competitors(binaries):
    """radare2 and rizin `aaa` + project save, from an empty project, 3 runs each, through
    their own adapters' sandboxed run (the same code path as the main run's analysis row),
    on CPU 31 next to cuts-phases."""
    r2 = _load(HERE.parent / "adapters" / "radare2.py", "ms_r2")
    rz = _load(HERE.parent / "adapters" / "rizin.py", "ms_rz")
    r2.CPU = rz.CPU = "31"
    out = {}
    for b in binaries:
        row = {}
        figs = []
        for _ in range(3):
            t = r2._analyse_once(b, "aaa", False)
            a = t["analysis_run"]
            figs.append({"cpu": a.get("cpu"), "wall": a.get("wall"), "rss": a.get("rss"), "functions": t.get("functions")})
        row["radare2"] = {"reps": figs, **{k: _med(f[k] for f in figs) for k in ("cpu", "wall", "rss", "functions")}}
        figs = []
        for _ in range(3):
            rows, run = rz._discover(b, "aaa")
            figs.append({"cpu": run.get("cpu"), "wall": run.get("wall"), "rss": run.get("rss"),
                         "functions": len(rows) if rows else None})
        row["rizin"] = {"reps": figs, **{k: _med(f[k] for f in figs) for k in ("cpu", "wall", "rss", "functions")}}
        out[b] = row
        print(b, json.dumps({t: {k: v for k, v in r.items() if k != "reps"} for t, r in row.items()}), flush=True)
    return out


def borer_callers(binaries):
    """Borer's `callgraph ... callers` names its callers; the m6 oracle wants their entry
    addresses. `sub_<hex>` labels carry the address, other names do not. The first run
    resolved names through a function listing whose bytes and calls were excluded (radare2-mcp's
    and rizin's equivalent mapping calls are counted). Here every named caller costs the
    cheapest documented follow-up, one `borer functions <bin> <name>` call, counted."""
    import re
    os.environ.setdefault("PEERS_WORK", "/root/cuts-bench/work/mainstream-1")
    bo = _load(HERE.parents[1] / "peer-compare" / "adapters" / "borer.py", "ms_borer")
    targets = json.loads(TARGETS.read_text())
    out = {}
    for b in binaries:
        addr = targets[b]["target"]["address"]
        res = bo._run(b, ["callgraph", "/corpus/" + b, addr, "callers"])
        labels = list(bo.borer_direct_callers(res["stdout"]))
        named = [l for l in labels if not re.fullmatch(r"sub_[0-9a-f]+", l)]
        follow = []
        for name in named:
            r = bo._run(b, ["functions", "/corpus/" + b, name])
            follow.append({"name": name, "bytes": len(r["stdout"].encode()), "cpu": r.get("cpu")})
        out[b] = {"address": addr, "callgraph_bytes": len(res["stdout"].encode()), "labels": labels,
                  "named": named, "follow_ups": follow,
                  "bytes_total": len(res["stdout"].encode()) + sum(f["bytes"] for f in follow),
                  "calls_total": 1 + len(follow)}
        print(b, json.dumps({k: v for k, v in out[b].items() if k != "labels"}), flush=True)
    return out


def main():
    OUTD.mkdir(parents=True, exist_ok=True)
    what = sys.argv[1]
    bins = sys.argv[2].split(",") if len(sys.argv) > 2 else BINARIES
    res = {"cuts-phases": cuts_phases, "cuts-text": cuts_text, "live": live, "competitors": competitors, "borer-callers": borer_callers}.get(what)
    data = res(bins) if res else affinity()
    meta = {"cpu": sb.CPU, "started_load_1m": os.getloadavg()[0], "what": what,
            "cuts_version": CUTS_VERSION, "cuts_bin": str(BIN),
            "started": time.strftime("%Y-%m-%d %H:%M:%S")}
    (OUTD / (what + ".json")).write_text(json.dumps({"meta": meta, "data": data}, indent=1))


if __name__ == "__main__":
    main()

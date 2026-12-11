"""Mainstream comparison runner: cuts, Borer, radare2, rizin, GhidraMCP, angr and RetDec on
the eight gate binaries, through each tool's adapter, one CPU, the same sandbox rules.

Usage (inside WSL as root; run.sh sets the environment):
    python3 -I runner.py prepare                     # gate targets, inventory, samples
    python3 -I runner.py run [--tools a,b] [--binaries x,y] [--force] [--phases analyse,ask,texts]
    python3 -I runner.py judge|quality|replay [--tools ...] [--binaries ...]
    python3 -I runner.py unit TOOL BINARY PHASE      # internal: one child process
Results: $MS_OUT/raw/<binary>/<tool>.<phase>.json, judged.json, quality.json,
replay-<seed>.json, texts/; summarize.py writes summary.md / summary.json.

Per binary and tool there are up to three child processes, each killed at its unit limit:
  analyse  supports, whole-binary analysis from empty (repeated, see LONG_RUN_S), then one
           decompile-all sweep within SWEEP_BUDGET_S (tools whose analysis already
           decompiles everything: the analysis is the sweep)
  ask      time to first decompile of the gate's fixed function (empty state), warm read
           (fresh process on the persisted state, plus live session where the tool has
           one), the six m6 agent tasks with agent cost, the function list
  texts    pseudocode of every sampled function (gate m4 sample + both gate m5 samples),
           from the sweep where it reached them, else the tool's batch route until
           TEXT_BUDGET_S
A step that never finished is `timeout`, one that raised is `failed` with the error, an
`unsupported` answer is `unsupported`; nothing is dropped.
"""
import argparse
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parent
OUT = Path(os.environ.setdefault("MS_OUT", "/root/cuts-bench/results/mainstream-1"))
WORK = Path(os.environ.setdefault("MS_WORK", "/root/cuts-bench/work/mainstream-1"))
# The gate whose targets, inventory and samples are used: the Borer gate of the cuts build
# under test (batch 6 for bbf46c8; its targets and samples are identical to batch 4's).
GATE = Path(os.environ.get("GATE_RESULTS", "/root/cuts-bench/results/borer-compare-batch6"))
os.environ["PEERS_OUT"] = str(OUT)
os.environ["PEERS_WORK"] = str(WORK)
for k, v in {"PEER_CPU": "30", "PEER_REPEAT": "3", "CALL_TIMEOUT_S": "900", "SWEEP_BUDGET_S": "1200",
             "FUNC_TIMEOUT_S": "60", "FN_TIMEOUT_S": os.environ.get("FUNC_TIMEOUT_S", "60"),
             "ANGR_FUNC_TIMEOUT_S": os.environ.get("FUNC_TIMEOUT_S", "60"),
             "BENCH_CORPUS": "/root/cuts-bench/corpus",
             "ANALYSE_TIMEOUT_S": "7200", "GMCP_ANALYSIS_TIMEOUT_S": "7200"}.items():
    os.environ.setdefault(k, v)
# The cuts build under test has no default (the first run measured a stale build through
# one): CUTS_SRC (source tree with target/release) or CUTS_BIN_DIR must name it, and every
# cuts unit fails with that reason otherwise. Its version is what `cuts --version` reports.
CUTS_BIN = (Path(os.environ["CUTS_BIN_DIR"]) if os.environ.get("CUTS_BIN_DIR") else
             Path(os.environ["CUTS_SRC"]) / "target/release" if os.environ.get("CUTS_SRC") else None)
# RetDec's analysis is its whole-program decompile: it gets the analysis allowance plus the
# sweep budget the other tools get after their analysis.
os.environ.setdefault("RETDEC_ANALYSE_BUDGET_S", str(int(float(os.environ["SWEEP_BUDGET_S"]) * 3)))
CPU = os.environ["PEER_CPU"]
REPS = int(os.environ["PEER_REPEAT"])
LONG_RUN = float(os.environ.get("LONG_RUN_S", "300"))
TEXT_BUDGET = float(os.environ.get("TEXT_BUDGET_S", "1800"))
UNIT_LIMIT = {"analyse": float(os.environ.get("UNIT_ANALYSE_S", "14400")),
              "ask": float(os.environ.get("UNIT_ASK_S", "10800")),
              "texts": TEXT_BUDGET + 1800}
SEEDS = [s for s in os.environ.get("M5_SEEDS", "20261119,20261120").split(",") if s]
ORDER = ["pe-x64-notepad.exe", "elf-x64-tar", "macho-arm64-gofmt", "elf-a64-gofmt", "pe-x64-ntdll.dll",
         "elf-x64-python3.12", "macho-arm64-BootabilityBrain", "pe-x64-shell32.dll"]
TASKS = ["find_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPLAY / "peer-compare"))
sys.path.insert(0, str(REPLAY / "borer-compare"))
sys.path.insert(0, str(REPLAY / "native-replay"))
import agentcost  # noqa: E402

agentcost.install()
import mtools  # noqa: E402
import peers  # noqa: E402  (OUT/WORK come from the environment set above)

write_json, read_json, to_ints, slim = peers.write_json, peers.read_json, peers.to_ints, peers.slim


def targets():
    return read_json(OUT / "targets.json")


def samples():
    return read_json(OUT / "samples.json")


def sample_union(binary):
    s = samples()[binary]
    tg = targets()[binary]
    addrs = list(dict.fromkeys([tg["target"]["address"], *s["m4"], *[a for seed in SEEDS for a in s["m5"][seed]]]))
    return addrs


# ------------------------------------------------------------------ prepare

def prepare(_args):
    """The gate's own targets, inventory and samples (GATE_RESULTS: the Borer gate run of the
    same cuts build and Borer; batch 6 for bbf46c8): m2/m3/m6 targets, the m4 sample (200
    per binary) and both m5 seeds' samples (100 per binary each). The inventory's cuts
    listing is the gate build's; native replay reads it (known entries and names)."""
    OUT.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(GATE / "targets.json", OUT / "targets.json")
    inv = OUT / "raw" / "inventory"
    inv.mkdir(parents=True, exist_ok=True)
    for f in (GATE / "raw" / "inventory").glob("*.json.gz"):
        shutil.copyfile(f, inv / f.name)
    tg = targets()
    out = {}
    for name in ORDER:
        m5 = {}
        for seed, sub in (("20261119", "m5-native"), ("20261120", "m5-native-seed20261120")):
            d = read_json(GATE / "raw" / sub / f"{name}.json")
            m5[seed] = [f["address"] for f in d["functions"]]
        out[name] = {"m4": tg[name]["sample"], "m5": m5,
                     "rules": {"m4": "borer-compare inventory.py seeded sample (BENCH_SEED 20261119, 200)",
                               "m5": "native-replay sample.py per seed (100), as in the gate " + GATE.name}}
    write_json(OUT / "samples.json", out)
    manifest()
    print("prepared", OUT, flush=True)


MAIN = Path(os.environ.get("MAINSTREAM_ROOT", "/root/cuts-bench/mainstream"))
TOOL_FILES = {
    "cuts": [CUTS_BIN / "cuts", CUTS_BIN / "cuts-mcp"] if CUTS_BIN else [],
    "borer": [Path(os.environ.get("BORER_DIR", "/root/cuts-bench/peers/borer-v0.3.0")) / "borer"],
    "radare2": [MAIN / "radare2/prefix/bin/radare2", MAIN / "radare2/prefix/bin/r2mcp", "radare2/prefix/lib/radare2/*/core_r2ghidra.so",
                "radare2/prefix/lib/radare2/*/core_pdd.so", "radare2/dl/*.tar.xz", "radare2/dl/*.zip", "radare2/dl/*.tar.gz"],
    "rizin": [MAIN / "rizin/prefix/bin/rizin", MAIN / "rizin/prefix/bin/rizin-mcp", "rizin/prefix/lib/**/core_ghidra.so",
              "rizin/dl/*.tar.xz", "rizin/dl/*.tar.gz"],
    "ghidra-mcp": ["ghidra-mcp/dl/*.zip", "ghidra-mcp/bin/extension/GhidraMCP/lib/GhidraMCP.jar"],
    "angr": ["angr/dl/angr-*.whl", "angr/meta/*manifest*"],
    "retdec": [MAIN / "retdec/bin/bin/retdec-decompiler", "retdec/dl/*.tar.xz"],
}
TOOL_CONFIG = {
    "cuts": "import + sweep-prepare + sweep-run --all --workers 1; tasks: one-call CLI commands on the persisted store",
    "borer": "borer index; tasks: one CLI command on the indexed state",
    "radare2": "-e bin.relocs.apply=true; analysis `aaa` (rows; `aa`/`aaaa` in levels), r2ghidra `pdg`; "
               "first answer `af; pdg`; tasks on the persisted project (`Po`); radare2-mcp: r2mcp analyze level 2",
    "rizin": "analysis `aaa` (rows; `aa` in levels), rz-ghidra `pdg`; first answer `af; pdg`; tasks on the .rzdb project; "
             "rizin-mcp: open_file analysis=full",
    "ghidra-mcp": "GhidraMCP --headless, default Ghidra auto-analysis, --ready-timeout raised so the first call blocks",
    "angr": "Project(auto_load_libs=False), CFGFast(normalize=True, data_references=True, cross_references=True), "
            "Decompiler default options; state = pickled Project",
    "retdec": "retdec-decompiler default pipeline (-s); first answer --select-ranges",
}


def _sha(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest():
    tools = {}
    for name in mtools.MAIN_TOOLS:
        files = []
        for p in TOOL_FILES.get(name, []):
            hits = [Path(p)] if isinstance(p, Path) else sorted(MAIN.glob(p))
            for f in hits[:4]:
                if f.is_file():
                    files.append(f"`{f.name}` {_sha(f.resolve())}")
        try:
            version = getattr(mtools.load(name).mod, "VERSION", None)
        except Exception as e:  # noqa: BLE001
            version = f"adapter failed to load: {e!r}"[:200]
        tools[name] = {"version": version, "config": TOOL_CONFIG.get(name, ""), "sha256": files}
        if name == "cuts":
            tools[name]["reported_version"] = cuts_version() or cuts_unnamed_reason()
            tools[name]["build_info"] = cuts_build(CUTS_BIN / "cuts") if CUTS_BIN else None
    cpu_model = next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                      if l.startswith("model name")), "?")
    settings = {k: os.environ.get(k) for k in ("PEER_CPU", "PEER_REPEAT", "CALL_TIMEOUT_S", "SWEEP_BUDGET_S",
                                               "FUNC_TIMEOUT_S", "TEXT_BUDGET_S", "LONG_RUN_S", "RETDEC_ANALYSE_BUDGET_S",
                                               "ANALYSE_TIMEOUT_S", "M5_SEEDS")}
    settings.update(LONG_RUN_S=LONG_RUN, TEXT_BUDGET_S=TEXT_BUDGET)
    write_json(OUT / "manifest.json", {"tools": tools, "cpu": CPU, "settings": settings, "gate": str(GATE),
                                       "host": {"cpu_model": cpu_model, "kernel": os.uname().release,
                                                "nproc": os.cpu_count()},
                                       "created": time.strftime("%Y-%m-%d %H:%M:%S")})



def cuts_build(binary):
    """What build of cuts `binary` is: the build-info.json that scripts/pgo-build.sh writes next to
    the binaries it installs (profile, PGO, features), or a note that none was found, which is
    what a plain `cargo build --release` leaves."""
    path = Path(binary).resolve().parent / "build-info.json"
    try:
        return dict(json.loads(path.read_text()), recorded_from=str(path))
    except (OSError, ValueError):
        return {"profile": "not recorded", "pgo": None, "note": f"no {path.name} beside the binary: "
                "not installed by scripts/pgo-build.sh (a plain cargo build has none)"}

def cuts_version():
    """`cuts --version` of the named build (None when no build is named)."""
    if CUTS_BIN is None:
        return None
    try:
        out = subprocess.run([str(CUTS_BIN / "cuts"), "--version"], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() or ("no version: " + out.stderr.strip())[:200]
    except (OSError, subprocess.SubprocessError) as e:
        return f"no version: {e!r}"[:200]


def cuts_unnamed_reason():
    """Why no cuts unit can run, or None."""
    if CUTS_BIN is None:
        return "cuts build not named: set CUTS_SRC (source tree with target/release) or CUTS_BIN_DIR"
    if not (CUTS_BIN / "cuts").is_file():
        return f"no cuts executable at {CUTS_BIN / 'cuts'}"
    return None


# ------------------------------------------------------------------ repeats

NUM_KEYS = {"wall", "cpu", "rss", "wall_outer", "rss_sum", "ready_s", "answer_s", "init_s", "open_s", "list_s",
            "ready_plus_answer_s", "first_request", "repeat_median", "session_cpu", "session_rss", "live"}


def _merge(dicts):
    dicts = [d for d in dicts if isinstance(d, dict)]
    if not dicts:
        return None
    out = dict(dicts[-1])
    for k in set().union(*dicts):
        vals = [d.get(k) for d in dicts]
        if k == "text":
            out[k] = next((v for v in vals if v), None)
        elif k in NUM_KEYS and all(v is None or isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals):
            nums = [v for v in vals if v is not None]
            out[k] = statistics.median(nums) if nums else None
        elif all(isinstance(v, dict) for v in vals if v is not None) and any(isinstance(v, dict) for v in vals):
            out[k] = _merge([v for v in vals if isinstance(v, dict)])
    return out


def repeated(tool, fn):
    """fn() up to REPS times with the adapter's own loop set to 1; a first run over
    LONG_RUN_S (CPU, else wall) or a failed run is not repeated. Medians of wall, CPU, RSS."""
    tool.set_repeat(1)
    runs = []
    for i in range(REPS):
        r = fn()
        runs.append(r)
        if not isinstance(r, dict):
            break
        c = r.get("cpu") if isinstance(r.get("cpu"), (int, float)) else r.get("wall")
        if r.get("status") in ("failed", "timeout", "unsupported"):
            break
        if i == 0 and isinstance(c, (int, float)) and c > LONG_RUN:
            break
    out = _merge(runs) if isinstance(runs[0], dict) else runs[0]
    if isinstance(out, dict):
        out["repeats_done"] = len(runs)
        out["repeat_rule"] = f"up to {REPS}; not repeated when the first run took > {LONG_RUN:.0f} s or failed"
        out["repeat_figures"] = [{k: r.get(k) for k in ("wall", "cpu", "rss", "status")} for r in runs
                                 if isinstance(r, dict)]
    return out


# ------------------------------------------------------------------ units

class Recorder(peers.Recorder):
    pass


def clean(value):
    v = peers.clean_result(value)
    if isinstance(v, dict):
        for k in list(v):
            if k in ("stdout", "stderr") and isinstance(v[k], str):
                v[k] = v[k][:2000]
    return v


def text_ok(text):
    return isinstance(text, str) and "{" in text and any(
        l.strip() and not l.lstrip().startswith(("//", "#", "/*", "*")) for l in text.splitlines())


def unit(toolname, binary, phase):
    path = OUT / "raw" / binary / f"{toolname}.{phase}.json"
    if mtools.base_of(toolname) == "cuts" and cuts_unnamed_reason():
        reason = cuts_unnamed_reason()
        write_json(path, {"tool": toolname, "binary": binary, "phase": phase, "cpu": CPU, "version": None,
                          "started": time.time(), "finished": time.time(),
                          "steps": {n: {"status": "failed", "error": reason} for n in expected_steps(toolname, phase)}})
        print(reason, flush=True)
        return
    tool = mtools.load(toolname)
    mod = tool.mod
    tg = targets()[binary]
    rec = Recorder(path, {"tool": toolname, "base": tool.base, "binary": binary, "phase": phase, "cpu": CPU,
                          "version": getattr(mod, "VERSION", None), "started": time.time(),
                          **({"reported_version": cuts_version()} if tool.base == "cuts" else {}),
                          "load_average_1m": os.getloadavg()[0],
                          "variant_note": mtools.VARIANTS.get(toolname, {}).get("note")})
    if phase == "analyse":
        unit_analyse(tool, binary, rec)
    elif phase == "ask":
        unit_ask(tool, binary, rec, tg)
    elif phase == "texts":
        unit_texts(tool, binary, rec)
    rec.data["finished"] = time.time()
    rec.flush()
    closer = getattr(mod, "close_sessions", None)
    if closer:
        try:
            closer()
        except Exception:  # noqa: BLE001
            pass


def unit_analyse(tool, binary, rec):
    mod = tool.mod
    if not tool.supports_after():
        sup = rec.step("supports", lambda: mod.supports(binary))
        verdict = sup.get("result") if isinstance(sup.get("result"), dict) else {}
        if verdict.get("status") == "unsupported":
            for s in ("analyse", "sweep"):
                rec.data["steps"][s] = {"status": "unsupported", "error": str(verdict.get("detail"))[:500]}
            return
    a = rec.step("analyse", lambda: clean(repeated(tool, lambda: tool.discovery(binary))))
    if tool.supports_after():
        res = a.get("result") if isinstance(a.get("result"), dict) else {}
        if a.get("status") == "done" and res.get("status") not in ("failed", "timeout"):
            rec.data["steps"]["supports"] = {"status": "done", "result": {
                "status": "supported", "detail": "derived from the analysis (the adapter's supports() would rerun it)"}}
        else:
            rec.step("supports", lambda: mod.supports(binary))
        rec.flush()

    def sweep():
        res, texts, status = tool.sweep(binary)
        keep = {int(x, 16) for x in sample_union(binary)}
        saved = {hex(k): v for k, v in texts.items() if k in keep}
        st = {hex(k): v for k, v in status.items() if k in keep}
        mtools.write_gz(OUT / "raw" / binary / "texts" / f"{tool.name}.sweep.json.gz", {"texts": saved, "status": st})
        out = clean(res)
        if isinstance(out, dict):
            out["texts_seen"] = len(texts)
            out["texts_with_pseudocode"] = sum(1 for t in texts.values() if t)
        return out
    rec.step("sweep", sweep)


def unit_ask(tool, binary, rec, tg):
    mod = tool.mod
    address = tg["target"]["address"]
    inside = tg["target"]["inside_address"]
    named = tg.get("named_function")
    string = tg.get("string")
    tasks_only = tool.name in mtools.VARIANTS
    deadline = time.time() + UNIT_LIMIT["ask"] - 60
    tdir = OUT / "raw" / binary / "texts"

    def answer(fn, label):
        def run():
            value = fn()
            text = value.get("text") if isinstance(value, dict) else None
            out = clean({k: v for k, v in value.items() if k != "text"}) if isinstance(value, dict) else value
            if isinstance(out, dict):
                out["text_lines"] = len(text.splitlines()) if isinstance(text, str) else None
                out["text_bytes"] = len(text.encode()) if isinstance(text, str) else None
                out["text_head"] = text[:1500] if isinstance(text, str) else None
                out["text_ok"] = text_ok(text)
                fn_reported = out.get("function")
                if isinstance(fn_reported, str) and fn_reported.startswith("0x"):
                    out["function_matches"] = int(fn_reported, 16) == int(address, 16)
                if isinstance(text, str):
                    tdir.mkdir(parents=True, exist_ok=True)
                    (tdir / f"{tool.name}.{label}.txt").write_text(text)
            return out
        return run

    if not tasks_only:
        rec.step("first_answer", answer(lambda: repeated(tool, lambda: mod.first_answer(binary, address)), "first"))
        rec.step("warm_read", answer(lambda: repeated(tool, lambda: mod.warm_read(binary, address)), "warm"))
    tool.set_repeat(1)

    # MCP variants: one session per binary, opened before the tasks (setup, not counted;
    # its setup replies are read outside every measured window).
    session = None
    if tool.name == "radare2-mcp":
        session = rec.step("mcp_setup", lambda: _r2_session_setup(mod, binary))
    elif tool.name == "rizin-mcp":
        session = rec.step("mcp_setup", lambda: _rizin_session_setup(mod, binary))

    def decompile_call():
        if tool.name == "radare2-mcp":
            s = mod._session(binary)
            s.requests = 0
            t0, c0 = time.perf_counter(), s.cpu()
            t = mod.mcp_decompile(binary, address)
            mod._cost([], wall=time.perf_counter() - t0, cpu=s.cpu() - c0, rss=None, processes=0,
                      requests=s.requests, pages_followed=s.requests)
            return t, s.requests
        if tool.name == "rizin-mcp":
            # rizin-mcp's own `decompile` tool on the open session (what the adapter's
            # mcp_live_read times); the engine it reports is kept.
            s, _info = mod._session(binary)
            n0, t0, c0 = s.requests, time.perf_counter(), s.cpu()
            doc, err, text = rizin_mcp_decompile(s, address)
            mod._last_cost = {"wall": time.perf_counter() - t0, "cpu": s.cpu() - c0, "rss": None, "processes": 0,
                              "requests": s.requests - n0, "mode": "mcp", "error": err,
                              "engine": doc.get("decompiler") if isinstance(doc, dict) else None,
                              "reply_keys": sorted(doc)[:12] if isinstance(doc, dict) else None}
            return (text if text and "{" in text else None), s.requests - n0
        return mod.decompile(binary, address), 1

    plan = []
    if named:
        plan.append(("find_by_name", lambda: mod.find_by_name(binary, named["name"])))
    if string:
        plan.append(("find_by_string", lambda: mod.find_by_string(binary, string["text"])))
    plan += [("find_by_address", lambda: mod.find_by_address(binary, inside)),
             ("decompile", decompile_call),
             ("xrefs_to", lambda: mod.xrefs_to(binary, address)),
             ("callers", lambda: mod.callers(binary, address))]
    for name, call in plan:
        rec.step("task:" + name, task_runner(mod, name, call, deadline))
    for name in TASKS:
        if "task:" + name not in rec.data["steps"]:
            rec.data["steps"]["task:" + name] = {"status": "no_target",
                                                 "error": "the gate has no target for this task on this binary"}
    rec.flush()
    if not tasks_only:
        def listing():
            rows = mod.list_functions(binary)
            if rows is None:
                return {"count": None}
            addrs = to_ints([r[0] if isinstance(r, (list, tuple)) else r for r in rows]) or set()
            return {"count": len(rows), "distinct_addresses": len(addrs), "target_listed": int(address, 16) in addrs}
        rec.step("list_functions", listing)
    del session


def rizin_mcp_decompile(s, address):
    """rizin-mcp's `decompile` returns the pseudocode as the reply's text content and only
    the engine metadata ({decompiler, skipped}) as structuredContent (server.rs
    text_result_meta). The session's `call` prefers structuredContent, so the first run
    threw the pseudocode away and judged every rizin-mcp decompile as no answer (fairness
    review of mainstream-compare-1). The text content is the answer."""
    s.requests += 1
    doc = s.request("tools/call", {"name": "decompile", "arguments": {"at": address}})
    if "error" in doc:
        return None, (doc["error"].get("message") or "")[:300], None
    res = doc.get("result", {})
    text = "".join(p.get("text", "") for p in res.get("content", []) if p.get("type") == "text")
    if res.get("isError"):
        return None, text[:300], None
    meta = res.get("structuredContent")
    if isinstance(meta, dict):
        inner = next((meta[k] for k in ("code", "pseudocode", "text", "output", "result")
                      if isinstance(meta.get(k), str)), None)
        text = inner or text
    return meta, None, text


def _r2_session_setup(mod, binary):
    t0 = time.time()
    s = mod._session(binary)
    return {"seconds": round(time.time() - t0, 3), "open_s": s.open_s, "analyze_s": s.analyze_s,
            "setup_requests": s.setup_requests, "analyze_text": (s.analyze_text or s.analyze_err or "")[:200]}


def _rizin_session_setup(mod, binary):
    fn = getattr(mod, "_mcp_session", None) or getattr(mod, "_session", None)
    if fn is None:
        return {"note": "the adapter opens its MCP session inside the first task"}
    t0 = time.time()
    fn(binary)
    return {"seconds": round(time.time() - t0, 3)}


def task_runner(mod, name, call, deadline):
    def run():
        reps = []
        for i in range(REPS):
            if i and time.time() > deadline - 4 * (reps[0]["seconds"] + 1):
                break
            t0 = time.perf_counter()
            with agentcost.window() as w:
                got = call()
            seconds = time.perf_counter() - t0
            ans, calls = got if isinstance(got, tuple) and len(got) == 2 else (got, None)
            cost = dict(mod.last_cost()) if hasattr(mod, "last_cost") else {}
            nbytes = w.bytes
            source = "child stdout (CLI output or MCP reply lines)"
            if not w.processes:
                # answered without any tool process or request (RetDec's decompile cuts the
                # function out of the whole-binary C it persisted): what the agent reads is
                # the answer itself, and the adapter's last_cost is from an earlier call.
                cost = {"wall": seconds, "cpu": None, "rss": None, "processes": 0,
                        "note": "answered from the tool's persisted output file without a tool process"}
                nbytes = len(json.dumps(ans).encode()) if not isinstance(ans, str) else len(ans.encode())
                source = "the answer read from the tool's output file (no process ran)"
            if isinstance(cost.get("reply_bytes_total"), int) and cost.get("reply_bytes"):
                nbytes, source = cost["reply_bytes_total"], "the adapter's per-call MCP reply bytes (setup excluded)"
            reps.append({"answer": ans, "calls": calls, "cost": cost, "seconds": seconds,
                         "bytes": nbytes, "bytes_source": source, "processes": w.processes})
        first = reps[0]
        med = {}
        for k in ("wall", "cpu", "rss"):
            vals = [r["cost"].get(k) for r in reps if isinstance(r["cost"].get(k), (int, float))]
            med[k] = statistics.median(vals) if vals else None
        med["wall_driver"] = statistics.median(r["seconds"] for r in reps)
        cold = [r["cost"].get("cold") for r in reps if isinstance(r["cost"].get("cold"), dict)]
        if cold:
            med["cold"] = {k: statistics.median([c[k] for c in cold if c.get(k) is not None])
                           if any(c.get(k) is not None for c in cold) else None for k in ("wall", "cpu", "rss")}
        bytes_med = statistics.median(r["bytes"] for r in reps)
        is_text = name == "decompile"
        ints = to_ints(first["answer"]) if not is_text else None
        return {"answer": slim(first["answer"]) if not is_text else None,
                "answer_text_lines": len(first["answer"].splitlines()) if is_text and isinstance(first["answer"], str) else None,
                "answer_text_ok": text_ok(first["answer"]) if is_text else None,
                "addresses": sorted(hex(a) for a in ints)[:512] if ints else ([] if ints is not None else None),
                "calls": first["calls"], "repeats": len(reps), "median": med,
                "agent": {"bytes_median": bytes_med, "bytes_reps": [r["bytes"] for r in reps],
                          "tokens_approx": agentcost.tokens(bytes_med),
                          "tokens_rule": "bytes / 4 (no tokenizer available offline)",
                          "bytes_source": first["bytes_source"], "calls": first["calls"],
                          "processes_first_rep": first["processes"][:12]},
                "cost_detail": slim(first["cost"], 2500),
                "consistent": all(json.dumps(r["answer"], default=str) == json.dumps(first["answer"], default=str)
                                  for r in reps)}
    return run


def unit_texts(tool, binary, rec):
    def run():
        addrs = sample_union(binary)
        sweep = mtools.read_gz(OUT / "raw" / binary / "texts" / f"{tool.name}.sweep.json.gz") or {}
        st_sweep = sweep.get("status") or {}
        got, status = {}, {}
        for a in addrs:
            t = (sweep.get("texts") or {}).get(a)
            if t:
                got[a], status[a] = t, "sweep"
            elif a in st_sweep:
                got[a], status[a] = None, "sweep:" + str(st_sweep[a])
        todo = [int(a, 16) for a in addrs if a not in status]
        started = time.time()
        res = tool.batch_texts(binary, todo, started + TEXT_BUDGET)
        for a, (t, s) in res.items():
            got[hex(a)] = t if t and str(t).strip() else None
            status[hex(a)] = s if got[hex(a)] else (s if s != "text" else "no_text")
        for a in addrs:
            if a not in status:
                got[a], status[a] = None, "not_reached"
        mtools.write_gz(OUT / "raw" / binary / "texts" / f"{tool.name}.sample.json.gz", got)
        counts = {}
        for s in status.values():
            key = s.split(":")[0].split(" ")[0]
            counts[key] = counts.get(key, 0) + 1
        return {"requested": len(addrs), "with_text": sum(1 for v in got.values() if v), "from_sweep":
                sum(1 for s in status.values() if s == "sweep"), "status_counts": counts,
                "statuses": status, "batch_seconds": round(time.time() - started, 1), "budget_s": TEXT_BUDGET}
    rec.step("text_sample", run)


# ------------------------------------------------------------------ run

def expected_steps(tool, phase):
    if phase == "analyse":
        return ["supports", "analyse", "sweep"]
    if phase == "texts":
        return ["text_sample"]
    base = [] if tool in mtools.VARIANTS else ["first_answer", "warm_read"]
    tail = [] if tool in mtools.VARIANTS else ["list_functions"]
    return base + ["task:" + t for t in TASKS] + tail


def run_child(tool, binary, phase):
    path = OUT / "raw" / binary / f"{tool}.{phase}.json"
    log = OUT / "logs" / f"{binary}.{tool}.{phase}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    started = time.time()
    limit = UNIT_LIMIT[phase]
    with open(log, "wb") as lf:
        proc = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "unit", tool, binary, phase],
                                stdout=lf, stderr=subprocess.STDOUT, start_new_session=True, env=dict(os.environ))
        try:
            code = proc.wait(timeout=limit)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            code = None
    data =read_json(path) or {"tool": tool, "binary": binary, "phase": phase, "steps": {}}
    for name, step in data.get("steps", {}).items():
        if step.get("status") == "running":
            step["status"] = "timeout" if timed_out else "failed"
            step["error"] = (f"unit killed at the {limit:.0f} s limit" if timed_out else
                             f"child exited with {code} during this step")
    for name in expected_steps(tool, phase):
        if name not in data.get("steps", {}):
            data.setdefault("steps", {})[name] = {
                "status": "timeout" if timed_out else "failed",
                "error": "not reached: " + ("unit time limit" if timed_out else f"child exited with {code}")}
    data.update(exit_code=code, timed_out=timed_out, unit_seconds=round(time.time() - started, 1), unit_limit_s=limit)
    write_json(path, data)
    return data


def unsupported_record(tool, binary, phase, detail):
    steps = {n: {"status": "unsupported", "error": detail} for n in expected_steps(tool, phase)}
    write_json(OUT / "raw" / binary / f"{tool}.{phase}.json",
               {"tool": tool, "binary": binary, "phase": phase, "steps": steps, "unsupported": True,
                "unit_seconds": 0})


def support_verdict(tool, binary):
    base = mtools.base_of(tool)
    sup = ((read_json(OUT / "raw" / binary / f"{base}.analyse.json") or {}).get("steps", {})
           .get("supports", {}).get("result") or {})
    return sup if isinstance(sup, dict) else {}


def run(args, post_tools=None):
    tools = args.tools.split(",") if args.tools else mtools.ALL_TOOLS
    binaries = args.binaries.split(",") if args.binaries else ORDER
    phases = args.phases.split(",") if args.phases else ["analyse", "ask", "texts"]
    # A competitor unit that ran is recorded in the unit cache (COMPETITOR_CACHE); a run
    # never reuses one (its rows are timings): --cuts-only does (cuts_only()).
    uc = unit_cache("record")
    for binary in binaries:
        for tool in tools:
            for phase in mtools.phases_of(tool):
                if phase not in phases:
                    continue
                path = OUT / "raw" / binary / f"{tool}.{phase}.json"
                old = read_json(path)
                if old and old.get("unit_seconds") is not None and not args.force:
                    continue
                if phase != "analyse":
                    v = support_verdict(tool, binary)
                    if v.get("status") == "unsupported":
                        unsupported_record(tool, binary, phase, "supports(): " + str(v.get("detail"))[:300])
                        if uc is not None and tool != "cuts":
                            uc.store(OUT, tool, binary, phase, provenance={"cpu": CPU, "run": str(OUT)})
                        continue
                t0 = time.time()
                data = run_child(tool, binary, phase)
                if uc is not None and tool != "cuts":
                    uc.store(OUT, tool, binary, phase, provenance={"cpu": CPU, "run": str(OUT)})
                summary = {k: v.get("status") for k, v in data.get("steps", {}).items()}
                print(f"{time.strftime('%H:%M:%S')} {binary:28} {tool:12} {phase:7} {time.time() - t0:8.1f}s "
                      f"{'TIMEOUT ' if data.get('timed_out') else ''}{json.dumps(summary)[:240]}", flush=True)
        if args.no_post:
            continue
        for step in (judge_binary, quality_binary, replay_binary):
            try:
                step(binary)
            except Exception as error:  # noqa: BLE001
                print(f"!!! {step.__name__} {binary}: {error!r}", flush=True)
                traceback.print_exc()


# ------------------------------------------------------------------ judge (m6)

def ask_tools(binary):
    return [t for t in mtools.ALL_TOOLS if (OUT / "raw" / binary / f"{t}.ask.json").exists()]


def judge_binary(binary, tools=None):
    """The m6 oracle of peer-compare (borer-compare reference.py), one rule for every tool."""
    peers.judge_binary(binary, tools or ask_tools(binary))


# ------------------------------------------------------------------ quality (m4)

def text_tools(binary):
    return [t for t in mtools.ALL_TOOLS if (OUT / "raw" / binary / "texts" / f"{t}.sample.json.gz").exists()]


_ADDR_NAME = None


def address_names(text):
    """Every tool's address-derived function names (FUN_<hex>, fcn.<hex>, fcn_<hex>,
    function_<hex>, func_<hex>, sym.func.<hex>, sub_<hex>) spelled sub_<hex>, so the m4
    'named call target' rule (a callee not spelled sub_<hex>) treats them alike."""
    import re
    global _ADDR_NAME
    if not isinstance(text, str):
        return text
    if _ADDR_NAME is None:
        _ADDR_NAME = re.compile(r"\b(?:FUN_|fcn[._]|function_|func_|sym\.func\.|sub_)(?:0x)?([0-9a-fA-F]{4,})\b")
    return _ADDR_NAME.sub(lambda m: "sub_" + m.group(1).lower().lstrip("0"), text)


def quality_binary(binary, tools=None):
    """Metric 4 on the gate's own m4 sample (200 per binary), peer-compare's quality.py:
    one parser and one fallback list for every tool, Borer's instruction count as the
    denominator of lines per instruction for every tool."""
    import quality
    tools = tools or text_tools(binary)
    sample = samples()[binary]["m4"]
    instrs = peers.instr_counts(binary)
    # The binary's own symbol names, as the gate's metric 4 stored them: a callee that is
    # one of them is a named call target for every tool (the gate's rule).
    symbols = mtools.read_gz(GATE / "raw" / "m4-quality" / f"{binary}.symbols.json.gz") or {}
    known = frozenset(symbols.get("names") or ())
    out = {"binary": binary, "sample": "gate m4 sample", "n": len(sample), "rules": quality.__doc__,
           "known_symbols": len(known), "tools": {}}
    for t in tools:
        texts = mtools.read_gz(OUT / "raw" / binary / "texts" / f"{t}.sample.json.gz")
        if texts is None:
            out["tools"][t] = {"status": "no_text_sample"}
            continue
        rows = [quality.analyze(address_names(texts.get(a)), instrs.get(a), known) for a in sample]
        out["tools"][t] = quality.summarize(rows)
    write_json(OUT / "raw" / binary / "quality.json", out)
    print(f"quality {binary}", flush=True)


# ------------------------------------------------------------------ replay (m5)

def replay_binary(binary, tools=None):
    import replay as R
    import quality
    import replay_ext
    if os.environ.get("MS_M5", "1") == "0":
        return
    tools = tools or text_tools(binary)
    for seed in SEEDS:
        sample = samples()[binary]["m5"][seed]
        texts, dialects, missing = {}, {}, {}
        for t in tools:
            got = mtools.read_gz(OUT / "raw" / binary / "texts" / f"{t}.sample.json.gz")
            if got is None:
                missing[t] = "no text sample"
                continue
            texts[t] = {a: (got.get(a).splitlines() if isinstance(got.get(a), str) else None) for a in sample}
            dialects[t] = t if t in ("cuts", "borer") else "generic"

        class Cfg:
            out = OUT
            work = WORK
        Cfg.seed = int(seed)
        work = WORK / "native-replay" / seed / binary
        shutil.rmtree(work, ignore_errors=True)
        (WORK / "native-replay" / seed).mkdir(parents=True, exist_ok=True)
        tc = peers.sandboxed_toolchain(WORK / "native-replay" / seed)
        row = {"name": binary, "path": str(Path(os.environ["BENCH_CORPUS"]) / binary)}
        with replay_ext.preludes(tc, texts, binary):
            result = R.replay_texts(Cfg, row, sample, texts, dialects, tc,
                                    lambda tool, lines, address: quality.structured_of(lines), work=work)
        result["tools_without_text"] = missing
        result["seed"] = seed
        result["preludes"] = replay_ext.describe()
        write_json(OUT / "raw" / binary / f"replay-{seed}.json", result)
        print(f"replay {binary} seed {seed} n={result['sampled']} replayable={result['replayable']} "
              f"{result['seconds']} s " + " ".join(f"{t}={v['passed']}" for t, v in result["tools"].items()), flush=True)


# ------------------------------------------------------------------ competitor cache

_RUNNER_PARTS = [("mainstream-compare/runner.py",
                  ["py:unit", "py:unit_analyse", "py:unit_ask", "py:unit_texts", "py:task_runner",
                   "py:rizin_mcp_decompile", "py:_r2_session_setup", "py:_rizin_session_setup", "py:repeated",
                   "py:_merge", "py:NUM_KEYS", "py:clean", "py:text_ok", "py:run_child", "py:expected_steps",
                   "py:unsupported_record", "py:Recorder", "py:sample_union", "py:TASKS", "py:UNIT_LIMIT"]),
                 ("mainstream-compare/mtools.py", None), ("mainstream-compare/agentcost.py", None),
                 ("peer-compare/peers.py", ["py:Recorder", "py:write_json", "py:to_ints", "py:slim", "py:clean_result"]),
                 ("peer-compare/sandbox.py", None)]
_ENV_PATHLIKE = re.compile(r"(CPU|ROOT|WORK|OUT|DIR|CORPUS|PATH|SRC|HOME|BIN)$")
# Fairness-review files that hold only competitor measurements; live.json's angr rows too.
FAIRNESS_COMPETITOR = ("competitors.json", "borer-callers.json", "affinity.json")


class MainstreamSpec:
    """mainstream-compare's glue for ../competitor-cache/unit_cache.py."""

    def __init__(self, memo_dir=None):
        self._ident, self._inputs = {}, {}

    def files(self, tool, binary, phase):
        base = f"raw/{binary}/"
        extra = {"analyse": ["sweep.json.gz"], "ask": ["first.txt", "warm.txt"], "texts": ["sample.json.gz"]}[phase]
        return [base + f"{tool}.{phase}.json"] + [base + f"texts/{tool}.{x}" for x in extra]

    def identity(self, tool):
        """The base tool's files as manifest() hashes them (the run's manifest.json records
        the same list), plus the adapter's VERSION."""
        import competitor_cache as CC
        base = mtools.base_of(tool)
        if base not in self._ident:
            files = []
            for p in TOOL_FILES.get(base, []):
                hits = [Path(p)] if isinstance(p, Path) else sorted(MAIN.glob(p))
                for f in hits[:4]:
                    if f.is_file():
                        files.append(f"`{f.name}` {CC.sha256_file(f.resolve())}")
            self._ident[base] = {"name": base, "sha256": files,
                                 "version": getattr(mtools.load(base).mod, "VERSION", None)}
        return self._ident[base]

    def input_sha256(self, binary):
        import competitor_cache as CC
        if binary not in self._inputs:
            self._inputs[binary] = CC.sha256_file(Path(os.environ["BENCH_CORPUS"]) / binary)
        return self._inputs[binary]

    def settings(self, tool, binary, phase, out=None):
        import competitor_cache as CC
        out = Path(out or OUT)
        base = mtools.base_of(tool)
        text = Path(mtools.REGISTRY[base]["path"]).read_text(errors="replace")
        names = set(re.findall(r"os\.environ(?:\.get)?\(\s*[\"']([A-Z0-9_]+)[\"']", text) +
                    re.findall(r"os\.environ\[[\"']([A-Z0-9_]+)[\"']\]", text))
        names |= {"PEER_REPEAT", "CALL_TIMEOUT_S", "SWEEP_BUDGET_S", "FUNC_TIMEOUT_S", "RETDEC_ANALYSE_BUDGET_S",
                  "ANALYSE_TIMEOUT_S", "GMCP_ANALYSIS_TIMEOUT_S"}
        env = {n: os.environ.get(n) for n in sorted(names) if not _ENV_PATHLIKE.search(n)}
        env.update(mtools.VARIANTS.get(tool, {}).get("env", {}))
        tg = (read_json(out / "targets.json") or {}).get(binary)
        s = {"phase": phase, "env": env, "long_run_s": LONG_RUN, "unit_limit_s": UNIT_LIMIT[phase],
             "targets_sha256": CC.digest(tg)}
        if phase in ("ask", "texts"):
            s["analyse_record_sha256"] = _file_sha(out / "raw" / binary / f"{base}.analyse.json")
        if phase == "texts":
            s.update(text_budget_s=TEXT_BUDGET, sample_sha256=CC.digest((read_json(out / "samples.json") or {}).get(binary)),
                     sweep_sha256=_file_sha(out / "raw" / binary / "texts" / f"{tool}.sweep.json.gz"))
        return s

    def producer(self, tool, phase, read=None):
        if read is None:  # the current code: computed once per tool and phase
            memo = self.__dict__.setdefault("_producers", {})
            if (tool, phase) not in memo:
                memo[(tool, phase)] = self._producer(tool, phase)
            return memo[(tool, phase)]
        return self._producer(tool, phase, read)

    def _producer(self, tool, phase, read=None):
        import competitor_cache as CC
        import unit_cache as UC
        path = Path(mtools.REGISTRY[mtools.base_of(tool)]["path"])
        rel = path.relative_to(REPLAY).as_posix()
        # The analyse and texts units never call first_answer or warm_read (unit_analyse,
        # unit_texts and mtools name neither).
        specs = UC.module_parts(rel, read=read, unused=() if phase == "ask" else ("first_answer", "warm_read"))
        return CC.producer(specs + _RUNNER_PARTS, root=REPLAY, read=read)


def _file_sha(path):
    import competitor_cache as CC
    return CC.sha256_file(path) if Path(path).is_file() else None


def unit_cache(mode):
    sys.path.insert(0, str(REPLAY / "competitor-cache"))
    import unit_cache as UC
    root = os.environ.get("COMPETITOR_CACHE")
    if not root:
        return None
    return UC.UnitCache("mainstream-compare", root, mode, MainstreamSpec())


def competitor_units(tools, binaries):
    return [(t, b, p) for b in binaries for t in tools if t != "cuts"
            for p in mtools.phases_of(t)]


def _units_ordered(units):
    """Base tools' analyse units before every unit whose settings name them."""
    order = {"analyse": 0, "ask": 1, "texts": 2}
    return sorted(units, key=lambda u: (u[1], 0 if u[0] in mtools.MAIN_TOOLS else 1, order[u[2]]))


def fairness_key(uc, name, out=None):
    import competitor_cache as CC
    return CC.make_key({"name": "fairness-review"}, "-", "mainstream-compare.fairness", name,
                       {"file": name, "competitor_tools": "radare2, rizin, borer, angr (live.json: angr rows only)"},
                       CC.producer([("mainstream-compare/scripts/fairness_review.py",
                                     ["py:live", "py:competitors", "py:borer_callers", "py:affinity", "py:_load", "py:_med"])],
                                   root=REPLAY))


def fairness_payload(path, name):
    data = json.loads(Path(path).read_text())
    if name == "live.json":  # only angr's rows are a competitor's
        data = {"meta": data.get("meta"), "data": {b: {k: v for k, v in row.items() if k != "cuts"}
                                                   for b, row in (data.get("data") or {}).items()}}
    return data


def cuts_only(args):
    """Every competitor unit (and the competitor fairness-review files) from the cache,
    refused before anything runs when one is missing; then cuts's units, judge, quality,
    replay. cuts's fairness rows are rerun separately (fairness_review.py cuts-phases,
    cuts-text, live with FR_CUTS_ONLY=1)."""
    uc = unit_cache("require")
    if uc is None:
        raise SystemExit("--cuts-only refused: COMPETITOR_CACHE is not set, so no competitor output can be reused")
    import unit_cache as UC
    import competitor_cache as CC
    tools = args.tools.split(",") if args.tools else mtools.ALL_TOOLS
    binaries = args.binaries.split(",") if args.binaries else ORDER
    missing = uc.require_all(OUT, _units_ordered(competitor_units(tools, binaries)),
                             inputs=("targets.json", "samples.json"))
    fair = {}
    for name in FAIRNESS_COMPETITOR + ("live.json",):
        k = fairness_key(uc, name)
        try:
            fair[name] = uc.cache.lookup(k)[0]
            uc.cache._log("reused", k)
        except CC.CacheRefusal as refusal:
            uc.cache._log("refused", k, refusal=refusal.record())
            missing.append({"tool": "fairness-review", "binary": "-", "phase": name, "reason": refusal.reason,
                            "mismatches": refusal.mismatches[:4]})
    proof = OUT / "raw" / "competitor-cache" / f"cuts-only.{os.getpid()}.json"
    uc.write_proof(proof)
    if missing:
        write_json(OUT / "raw" / "competitor-cache" / "cuts-only-refused.json", missing)
        raise SystemExit(UC.refusal_text(missing))
    fdir = OUT / "fairness-review"
    fdir.mkdir(parents=True, exist_ok=True)
    for name, data in fair.items():
        target = fdir / ("live.competitors.json" if name == "live.json" else name)
        target.write_text(json.dumps(data, indent=1))
    reuse = uc.reuse_summary()
    write_json(OUT / "raw" / "competitor-cache" / "cuts-only-reuse.json", reuse)
    print(f"--cuts-only: {reuse['reused']} competitor units from the cache; harness unverified: "
          f"{len(reuse['harness_unverified'])}; timing-dependent: {len(reuse['timing_dependent'])}", flush=True)
    args.tools, args.force = "cuts", True
    run(args, post_tools=None)


def seed(args):
    uc = unit_cache("record")
    if uc is None:
        raise SystemExit("seed refused: COMPETITOR_CACHE is not set")
    import unit_cache as UC
    src = Path(args.source)
    man = read_json(src / "manifest.json") or {}
    commit_read, tree_read = UC.harness_reads(args.git_dir, args.commit, args.harness_src)
    tree_since = float(args.tree_since) if args.tree_since else None
    tools = args.tools.split(",") if args.tools else [t for t in mtools.ALL_TOOLS if t != "cuts"]
    binaries = args.binaries.split(",") if args.binaries else ORDER
    report = UC.new_report(source=str(src), commit=args.commit, harness_src=args.harness_src, tree_since=tree_since,
                           accept_unverified=args.accept_unverified)
    keep = []
    for t in tools:
        base = mtools.base_of(t)
        now = uc.spec.identity(t)
        then = (man.get("tools") or {}).get(base) or {}
        if then.get("sha256") != now["sha256"] or then.get("version") != now["version"]:
            report["refused"].append({"tool": t, "why": "the tool's files or adapter VERSION differ from the run's "
                                      "manifest.json", "manifest": then.get("sha256"), "now": now["sha256"]})
            continue
        keep.append(t)
    UC.seed_units(uc, src, _units_ordered(competitor_units(keep, binaries)), commit_read, tree_read, tree_since,
                  args.accept_unverified, args.commit, "seeded from a published mainstream-compare run", report,
                  delta_reason=args.delta_reason,
                  delta_allow=re.compile(args.delta_allow) if args.delta_allow else None)
    for name in FAIRNESS_COMPETITOR + ("live.json",):
        p = src / "fairness-review" / name
        if p.is_file():
            uc.cache.store(fairness_key(uc, name), fairness_payload(p, name),
                           {"source": "seeded from a published mainstream-compare run", "results": str(src),
                            "from": str(p), "harness_commit": args.commit})
            report["stored"].append(["fairness-review", "-", name, True])
    uc.write_proof(Path(args.report).with_suffix(".proof.json") if args.report else OUT / "raw" / "competitor-cache" / "seed.json")
    report["summary"] = {"stored": len(report["stored"]), "verified": sum(1 for s in report["stored"] if s[3]),
                         "refused": len(report["refused"]), "timing_dependent": len(report["not_storable"])}
    if args.report:
        write_json(args.report, report)
    print(json.dumps(report["summary"]))


def rerun_step(args):
    """Reruns one step (first_answer or warm_read) of finished `ask` units in a child, puts
    it into each ask record (the old step kept under `reruns`) and records the unit in the
    cache (COMPETITOR_CACHE)."""
    for binary in (args.binaries.split(",") if args.binaries else ORDER):
        for tool in args.tools.split(","):
            path = OUT / "raw" / binary / f"{tool}.ask.json"
            data = read_json(path)
            if not data or data.get("unsupported"):
                print(f"{binary} {tool}: no ask record (or unsupported), skipped", flush=True)
                continue
            tmp = OUT / "raw" / binary / f"{tool}.ask.{args.step}.json"
            log = OUT / "logs" / f"{binary}.{tool}.ask.{args.step}.log"
            log.parent.mkdir(parents=True, exist_ok=True)
            timed_out = False
            with open(log, "wb") as lf:
                proc = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "unit-step", tool, binary,
                                         args.step], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True,
                                        env=dict(os.environ))
                try:
                    code = proc.wait(timeout=UNIT_LIMIT["ask"])
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    code, timed_out = None, True
            new = read_json(tmp) or {}
            tmp.unlink(missing_ok=True)
            st = (new.get("steps") or {}).get(args.step) or {"status": "failed", "error": f"child exited {code}"}
            if timed_out or st.get("status") == "running":
                st = {"status": "timeout", "error": f"step killed at the {UNIT_LIMIT['ask']:.0f} s unit limit"}
            old = data["steps"].get(args.step) or {}
            data["steps"][args.step] = st
            data.setdefault("reruns", []).append({
                "step": args.step, "cpu": new.get("cpu"), "started": new.get("started"), "finished": new.get("finished"),
                "load_average_1m": new.get("load_average_1m"), "unit_cpu": data.get("cpu"), "reason": args.reason,
                "previous": {"status": old.get("status"),
                             "result": {k: (old.get("result") or {}).get(k)
                                        for k in ("wall", "cpu", "rss", "source", "via", "text_lines", "text_ok")}}})
            write_json(path, data)
            r = st.get("result") or {}
            print(f"{binary:28} {tool:10} {args.step}: {st.get('status')} wall {r.get('wall')} cpu {r.get('cpu')} "
                  f"rss {r.get('rss')} via {r.get('via')} (cpu {new.get('cpu')})", flush=True)
            uc = unit_cache("record")
            if uc is not None:
                k = uc.store(OUT, tool, binary, "ask", provenance={
                    "source": f"published ask unit with step {args.step} rerun ({args.reason}); its other steps "
                              "are the published unit's", "results": str(OUT), "rerun_cpu": new.get("cpu"),
                    "rerun_started": new.get("started")}, timing_dependent_ok=True)
                uc.write_proof(OUT / "raw" / "competitor-cache" / f"rerun-step.{os.getpid()}.json")
                print("  stored" if k else "  not stored (timeout or failure)", flush=True)


def unit_step(toolname, binary, step):
    """Internal: one step of an ask unit, as unit_ask runs it, into <tool>.ask.<step>.json."""
    tool = mtools.load(toolname)
    tg = targets()[binary]
    rec = Recorder(OUT / "raw" / binary / f"{toolname}.ask.{step}.json",
                   {"tool": toolname, "binary": binary, "phase": "ask", "step": step, "cpu": CPU,
                    "version": getattr(tool.mod, "VERSION", None), "started": time.time(),
                    "load_average_1m": os.getloadavg()[0]})
    address = tg["target"]["address"]
    fn = {"first_answer": tool.mod.first_answer, "warm_read": tool.mod.warm_read}[step]
    label = {"first_answer": "first", "warm_read": "warm"}[step]

    def run_step():
        value = repeated(tool, lambda: fn(binary, address))
        text = value.get("text") if isinstance(value, dict) else None
        out = clean({k: v for k, v in value.items() if k != "text"})
        out["text_lines"] = len(text.splitlines()) if isinstance(text, str) else None
        out["text_bytes"] = len(text.encode()) if isinstance(text, str) else None
        out["text_head"] = text[:1500] if isinstance(text, str) else None
        out["text_ok"] = text_ok(text)
        if isinstance(text, str):
            (OUT / "raw" / binary / "texts").mkdir(parents=True, exist_ok=True)
            (OUT / "raw" / binary / "texts" / f"{toolname}.{label}.txt").write_text(text)
        return out
    rec.step(step, run_step)
    rec.data["finished"] = time.time()
    rec.flush()


# ------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command")
    ap.add_argument("rest", nargs="*")
    ap.add_argument("--tools")
    ap.add_argument("--binaries")
    ap.add_argument("--phases")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--no-post", action="store_true", help="skip judge/quality/replay after each binary")
    ap.add_argument("--cuts-only", action="store_true",
                    help="run: every competitor unit from COMPETITOR_CACHE (refused when one is missing), cuts run")
    ap.add_argument("--source", help="seed: the published results directory")
    ap.add_argument("--git-dir", help="seed: the cuts repository's .git, or a `git archive <commit>` tar")
    ap.add_argument("--commit", help="seed: the harness commit")
    ap.add_argument("--harness-src", help="seed: the run copy of the harness, checked against --commit")
    ap.add_argument("--tree-since", help="seed: unix time from which units ran under --harness-src")
    ap.add_argument("--accept-unverified", action="store_true")
    ap.add_argument("--delta-reason", help="seed: store under the current producer although parts changed since "
                                           "--commit; the reason is recorded with the differing parts")
    ap.add_argument("--delta-allow", help="seed: regex every differing producer part must match")
    ap.add_argument("--report")
    ap.add_argument("--step")
    ap.add_argument("--reason", default="")
    a = ap.parse_args()
    if a.command == "prepare":
        prepare(a)
    elif a.command == "unit":
        unit(*a.rest)
    elif a.command == "unit-step":
        unit_step(*a.rest)
    elif a.command == "run":
        cuts_only(a) if a.cuts_only else run(a)
    elif a.command == "seed":
        seed(a)
    elif a.command == "rerun-step":
        rerun_step(a)
    elif a.command in ("judge", "quality", "replay"):
        fn = {"judge": judge_binary, "quality": quality_binary, "replay": replay_binary}[a.command]
        tools = a.tools.split(",") if a.tools else None
        for b in (a.binaries.split(",") if a.binaries else ORDER):
            fn(b, tools)
    elif a.command == "manifest":
        manifest()
    elif a.command == "tools":
        print("\n".join(mtools.ALL_TOOLS))
    else:
        raise SystemExit("unknown command " + a.command)


if __name__ == "__main__":
    main()

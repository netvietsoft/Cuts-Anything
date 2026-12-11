"""In-sandbox driver for the angr adapter (runs as `/tool/bin/python -I /driver/angr_driver.py`).

Only angr's public Python API is used, in the configuration angr documents for
function recovery and decompilation:

    proj = angr.Project(path, auto_load_libs=False)
    cfg  = proj.analyses.CFGFast(normalize=True, data_references=True, cross_references=<see below>)
    dec  = proj.analyses.Decompiler(func, cfg=cfg.model)      # default preset ("fast")
    text = dec.codegen.text

Commands (one per process; the result is printed as one line `@@RESULT@@ <json>`):

    analyse   BIN STATE [--light] [--no-save]
              CFGFast from scratch, function inventory counts, then the Project (with its
              knowledge base: functions, CFG model, xrefs) is pickled to STATE/project.pkl.
              --light runs CFGFast() with every option at its default (normalize=False,
              cross_references=False) and saves nothing: the discovery-only figure.
    sweep     BIN STATE BUDGET_S FUNC_TIMEOUT_S [--save]
              decompile every in-binary function (not PLT stubs, SimProcedures or
              alignment) from the persisted state, in address order, each under a
              per-function timeout; stops at BUDGET_S. Both limits are process CPU seconds
              (ITIMER_PROF / time.process_time), because the measurement CPU is shared with
              other jobs and wall-clock limits would charge angr for their load.
              Writes STATE/sweep.jsonl.
              --save re-pickles the project so kb.decompilations holds the pseudocode.
    decompile BIN ADDR [STATE]
              without STATE: Project + CFGFast + Decompiler in this process (cold);
              with STATE: unpickle, then the kb.decompilations cache, else Decompiler.
    list      BIN [STATE]
    task      BIN STATE KIND ARG       KIND in name/string/address/xrefs/callers; STATE "-" = cold
    serve     BIN STATE                JSON lines on stdin ({"op": ..., "arg": ...}), one reply
                                       line each, for repeated-request (live) latency.
"""
import copyreg
import json
import logging
import os
import pickle
import signal
import sys
import time

logging.disable(logging.CRITICAL)

_IW, _IC = time.perf_counter(), time.process_time()
import angr  # noqa: E402

PHASES = {"import_angr": {"wall": round(time.perf_counter() - _IW, 4),
                          "cpu": round(time.process_time() - _IC, 4)}}


def _phase(name, start_wall, start_cpu):
    PHASES[name] = {"wall": round(time.perf_counter() - start_wall, 4),
                    "cpu": round(time.process_time() - start_cpu, 4)}


def _clock():
    return time.perf_counter(), time.process_time()


def emit(obj):
    obj.setdefault("phases", PHASES)
    sys.stdout.write("@@RESULT@@ " + json.dumps(obj, default=str) + "\n")
    sys.stdout.flush()


# ------------------------------------------------------------------ loading

# angr pages the CFG graph of images with more than 1 MiB of executable code to its LMDB
# runtime DB (Project.get_cfg_segment_budget). A pickled Project with a paged graph cannot be
# loaded again in angr 10.0.7: KnowledgeBase.__setstate__ re-attaches the runtime DB before
# the Project's loader is restored (AttributeError: 'Project' object has no attribute
# 'loader'). ANGR_CFG_PAGING=resident (the adapter default) passes the documented
# cache_limits={"cfg_segment_bytes": None}, which keeps the graph resident, so every image
# can be persisted; ANGR_CFG_PAGING=default keeps angr's shipped paging.
CFG_PAGING = os.environ.get("ANGR_CFG_PAGING", "resident")


def project(path):
    w, c = _clock()
    limits = {"cfg_segment_bytes": None} if CFG_PAGING == "resident" else None
    # CLE maps a position-independent ELF (ET_DYN) at 0x400000 by default, so every address
    # angr reports would be shifted from the file's own virtual addresses that every other
    # tool, the gate targets and the oracle use. Load it at its link base (0) instead.
    extra = {}
    with open(path, "rb") as f:
        head = f.read(18)
    if head[:4] == b"\x7fELF" and int.from_bytes(head[16:18], "little") == 3:
        extra["main_opts"] = {"base_addr": 0}
        PHASES["elf_pie_base"] = 0
    proj = angr.Project(path, auto_load_libs=False, cache_limits=limits, **extra)
    _phase("load", w, c)
    PHASES["cfg_paging"] = CFG_PAGING
    PHASES["cfg_segment_budget"] = proj.get_cfg_segment_budget()
    return proj


def cfgfast(proj, light=False):
    w, c = _clock()
    if light:
        cfg = proj.analyses.CFGFast()
    else:
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True, cross_references=True)
    _phase("cfgfast_light" if light else "cfgfast", w, c)
    return cfg.model


CRYPT_FIELDS = ("_is_encrypted", "_crypt_start", "_crypt_end")


def _crypt_info(proj):
    """CLE's Mach-O CryptSentinel memory loses its _is_encrypted/_crypt_* fields through
    pickle (Clemory.__getstate__ keeps only the base fields), after which every Decompiler
    call fails with AttributeError. The fields are saved beside the project and put back."""
    info = {}
    for i, obj in enumerate(proj.loader.all_objects):
        mem = getattr(obj, "memory", None)
        if mem is not None and type(mem).__name__ == "CryptSentinel":
            info[i] = {k: getattr(mem, k, None) for k in CRYPT_FIELDS}
    return info


def _restore_crypt(proj, info):
    for i, fields in (info or {}).items():
        mem = proj.loader.all_objects[i].memory
        for k, v in fields.items():
            setattr(mem, k, v if not (k == "_is_encrypted" and v is None) else False)
    PHASES["crypt_sentinels_restored"] = len(info or {})


def unpickle(state):
    w, c = _clock()
    with open(os.path.join(state, "project.pkl"), "rb") as f:
        saved = pickle.load(f)
    proj, info = saved if isinstance(saved, tuple) else (saved, None)
    _restore_crypt(proj, info)
    _phase("unpickle", w, c)
    return proj, proj.kb.cfgs.get_most_accurate()


def open_any(path, state):
    if state and state != "-" and os.path.exists(os.path.join(state, "project.pkl")):
        proj, model = unpickle(state)
        return proj, model, True
    proj = project(path)
    return proj, cfgfast(proj), False


def _reduce_memoryview(view):
    return memoryview, (view.tobytes(),)


# CLE keeps memoryview slices of some images (seen on the Go AArch64 ELF), which pickle
# refuses. They are read-only views over the file bytes, so they are saved as bytes and
# come back as memoryviews over those bytes.
copyreg.pickle(memoryview, _reduce_memoryview)


def save(proj, state):
    """Pickle the Project; returns None or the error (the analysis result stays valid)."""
    w, c = _clock()
    os.makedirs(state, exist_ok=True)
    tmp = os.path.join(state, "project.pkl.tmp")
    try:
        with open(tmp, "wb") as f:
            pickle.dump((proj, _crypt_info(proj)), f, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, os.path.join(state, "project.pkl"))
        return None
    except Exception as exc:  # noqa: BLE001 - reported as persisted: False
        if os.path.exists(tmp):
            os.unlink(tmp)
        return f"{type(exc).__name__}: {str(exc)[:200]}"
    finally:
        _phase("pickle", w, c)


# ------------------------------------------------------------------ inventory

def in_main(proj, addr):
    obj = proj.loader.find_object_containing(addr)
    return obj is proj.loader.main_object


def classify(proj, func):
    if func.is_simprocedure or func.is_syscall:
        return "simprocedure"
    if not in_main(proj, func.addr):
        return "external"
    if func.is_plt:
        return "plt"
    if func.is_alignment:
        return "alignment"
    return "code"


def inventory(proj):
    kinds, rows = {}, []
    for addr in sorted(proj.kb.functions):
        func = proj.kb.functions[addr]
        kind = classify(proj, func)
        kinds[kind] = kinds.get(kind, 0) + 1
        rows.append((addr, func.name, kind))
    return rows, kinds


# ------------------------------------------------------------------ decompilation

class FuncTimeout(Exception):
    pass


def _alarm(_sig, _frm):
    raise FuncTimeout()


def decompile_text(proj, model, addr, timeout=0):
    """(text, status, error). status: complete, failed, timeout, no-function, not-code."""
    func = proj.kb.functions.get_by_addr(addr) if addr in proj.kb.functions else None
    if func is None:
        return None, "no-function", f"no function starts at {addr:#x}"
    kind = classify(proj, func)
    if kind != "code" and kind != "plt":
        return None, "not-code", kind
    cached = proj.kb.decompilations.get((addr, "pseudocode")) if hasattr(proj.kb, "decompilations") else None
    if cached is not None and getattr(cached, "codegen", None) is not None:
        PHASES["decompilation_cache"] = "hit"
        return cached.codegen.text, "complete", None
    if timeout:
        signal.signal(signal.SIGPROF, _alarm)
        signal.setitimer(signal.ITIMER_PROF, timeout)
    try:
        dec = proj.analyses.Decompiler(func, cfg=model)
        text = dec.codegen.text if dec.codegen is not None else None
        if not text:
            errs = [str(e)[:200] for e in (getattr(dec, "errors", None) or [])]
            return None, "failed", "; ".join(errs) or "no codegen"
        return text, "complete", None
    except FuncTimeout:
        return None, "timeout", f"exceeded {timeout} s"
    except Exception as exc:  # noqa: BLE001 - every exception is a reported failure
        return None, "failed", f"{type(exc).__name__}: {str(exc)[:200]}"
    finally:
        if timeout:
            signal.setitimer(signal.ITIMER_PROF, 0)


# ------------------------------------------------------------------ tasks

def containing(proj, model, addr):
    node = model.get_any_node(addr, anyaddr=True)
    if node is not None and node.function_address is not None:
        fa = node.function_address
        func = proj.kb.functions.get_by_addr(fa) if fa in proj.kb.functions else None
        return fa, (func.name if func else None)
    # Fall back to block extents of the nearest preceding function.
    func = proj.kb.functions.floor_func(addr)
    if func is not None:
        for block in func.blocks:
            if block.addr <= addr < block.addr + block.size:
                return func.addr, func.name
    return None, None


def task_name(proj, model, name):
    want = {name, name.lstrip("_")}
    hits = sorted({f.addr for f in proj.kb.functions.values()
                   if f.name in want or f.name.lstrip("_") in want or
                   (f.demangled_name and f.demangled_name in want)})
    return [hex(a) for a in hits]


def _string_bytes(md):
    content = md.content
    if content is None:
        return None
    if md.sort == "unicode":
        try:
            return content.decode("utf-16-le", "replace")
        except Exception:  # noqa: BLE001
            return None
    return content.decode("latin-1")


def task_string(proj, model, text):
    funcs, strings = set(), 0
    for addr, md in model.memory_data.items():
        if md.sort not in ("string", "unicode"):
            continue
        s = _string_bytes(md)
        if s is None or text not in s:
            continue
        strings += 1
        for xref in proj.kb.xrefs.get_xrefs_by_dst(addr):
            src = xref.block_addr if xref.block_addr is not None else xref.ins_addr
            fa, _ = containing(proj, model, src) if src is not None else (None, None)
            if fa is None and xref.ins_addr is not None:
                fa, _ = containing(proj, model, xref.ins_addr)
            if fa is not None:
                funcs.add(fa)
    PHASES["matched_strings"] = strings
    return [hex(a) for a in sorted(funcs)]


def task_address(proj, model, addr):
    fa, name = containing(proj, model, addr)
    return None if fa is None else [hex(fa), name or ""]


def task_xrefs(proj, model, addr):
    """Instruction addresses that reference addr: data/code xrefs recorded by
    CFGFast(cross_references=True) plus control-flow edges into the node at addr
    (calls and jumps; plain fall-through and fake-return edges are left out)."""
    sites = set()
    for xref in proj.kb.xrefs.get_xrefs_by_dst(addr):
        if xref.ins_addr is not None:
            sites.add(xref.ins_addr)
    node = model.get_any_node(addr)
    if node is not None:
        for pred, _dst, data in model.graph.in_edges([node], data=True):
            jk = data.get("jumpkind")
            if jk == "Ijk_FakeRet":
                continue
            if jk == "Ijk_Boring" and pred.addr + pred.size == addr:
                continue
            ins = data.get("ins_addr")
            if ins is None and pred.instruction_addrs:
                ins = pred.instruction_addrs[-1]
            if ins is not None:
                sites.add(ins)
    return [hex(a) for a in sorted(sites)]


def task_callers(proj, model, addr):
    cg = proj.kb.functions.callgraph
    if addr not in cg:
        return []
    return [hex(a) for a in sorted(set(cg.predecessors(addr)))
            if a != addr or cg.has_edge(addr, addr)]


TASKS = {"name": task_name, "string": task_string, "address": task_address,
         "xrefs": task_xrefs, "callers": task_callers}


def task_arg(kind, arg):
    return int(arg, 16) if kind in ("address", "xrefs", "callers") else arg


# ------------------------------------------------------------------ commands

def cmd_analyse(path, state, *flags):
    light = "--light" in flags
    proj = project(path)
    model = cfgfast(proj, light=light)
    rows, kinds = inventory(proj)
    res = {"functions_total": len(rows), "kinds": kinds, "functions": kinds.get("code", 0),
           "memory_data": len(model.memory_data), "xrefs": len(proj.kb.xrefs.xrefs_by_ins_addr),
           "arch": proj.arch.name, "loader": type(proj.loader.main_object).__name__}
    res["persisted"] = False
    if not light and "--no-save" not in flags:
        err = save(proj, state)
        res["persisted"] = err is None
        if err:
            res["save_error"] = err
    emit(res)


def cmd_sweep(path, state, budget, ftimeout, *flags):
    budget, ftimeout = float(budget), float(ftimeout)
    proj, model, warm = open_any(path, state)
    rows, kinds = inventory(proj)
    todo = [a for a, _n, k in rows if k == "code"]
    counts = {"complete": 0, "failed": 0, "timeout": 0, "not_reached": 0}
    errors = {}
    start = time.perf_counter()
    start_cpu = time.process_time()
    out = open(os.path.join(state, "sweep.jsonl"), "w")
    for i, addr in enumerate(todo):
        if time.process_time() - start_cpu > budget:
            counts["not_reached"] = len(todo) - i
            break
        f0, c0 = time.perf_counter(), time.process_time()
        text, status, err = decompile_text(proj, model, addr, timeout=ftimeout)
        counts[status] = counts.get(status, 0) + 1
        if err:
            key = err.split(":")[0][:60]
            errors[key] = errors.get(key, 0) + 1
        out.write(json.dumps({"addr": hex(addr), "status": status, "error": err,
                              "wall": round(time.perf_counter() - f0, 4),
                              "cpu": round(time.process_time() - c0, 4),
                              "lines": text.count("\n") + 1 if text else 0,
                              "text": text}) + "\n")
    out.close()
    sweep_wall = time.perf_counter() - start
    sweep_cpu = time.process_time() - start_cpu
    save_error = save(proj, state) if "--save" in flags else None
    PHASES["save_error"] = save_error
    emit({"functions": len(todo), "counts": counts, "error_kinds": errors,
          "sweep_wall": round(sweep_wall, 3), "sweep_cpu": round(sweep_cpu, 3),
          "budget_kind": "process CPU seconds", "budget_s": budget, "func_timeout_s": ftimeout,
          "warm_state": warm, "budget_hit": counts["not_reached"] > 0})


def cmd_decompile(path, addr, state=None):
    proj, model, warm = open_any(path, state)
    w, c = _clock()
    text, status, err = decompile_text(proj, model, int(addr, 16))
    _phase("decompile", w, c)
    emit({"text": text, "status": status, "error": err, "warm_state": warm})


def cmd_list(path, state=None):
    proj, _model, warm = open_any(path, state)
    rows, kinds = inventory(proj)
    emit({"functions": [[hex(a), n, k] for a, n, k in rows], "kinds": kinds, "warm_state": warm})


def cmd_task(path, state, kind, arg):
    proj, model, warm = open_any(path, state)
    w, c = _clock()
    answer = TASKS[kind](proj, model, task_arg(kind, arg))
    _phase("query", w, c)
    emit({"answer": answer, "warm_state": warm})


DECOMPILER_ARCHES = {"AMD64", "X86", "AARCH64", "ARMEL", "ARMHF", "ARMCortexM", "MIPS32", "MIPS64",
                     "PPC32", "PPC64", "S390X"}


def cmd_probe(path):
    """Loader-only check: does CLE load the file, and for which architecture."""
    try:
        proj = project(path)
    except Exception as exc:  # noqa: BLE001
        emit({"loaded": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
        return
    main = proj.loader.main_object
    emit({"loaded": True, "loader": type(main).__name__, "arch": proj.arch.name,
          "entry": hex(proj.entry) if proj.entry is not None else None,
          "decompiler_arch": proj.arch.name in DECOMPILER_ARCHES,
          "segments": len(getattr(main, "segments", []) or [])})


def cmd_serve(path, state):
    proj, model, warm = open_any(path, state)
    emit({"ready": True, "warm_state": warm})
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        w = time.perf_counter()
        op, arg = req.get("op"), req.get("arg")
        if op == "decompile":
            text, status, err = decompile_text(proj, model, int(arg, 16))
            reply = {"text": text, "status": status, "error": err}
        elif op in TASKS:
            reply = {"answer": TASKS[op](proj, model, task_arg(op, arg))}
        elif op == "quit":
            break
        else:
            reply = {"error": f"unknown op {op}"}
        reply["wall"] = round(time.perf_counter() - w, 6)
        sys.stdout.write(json.dumps(reply, default=str) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    sys.setrecursionlimit(100000)
    cmd, *argv = sys.argv[1:]
    {"analyse": cmd_analyse, "sweep": cmd_sweep, "decompile": cmd_decompile, "list": cmd_list,
     "task": cmd_task, "serve": cmd_serve, "probe": cmd_probe}[cmd](*argv)

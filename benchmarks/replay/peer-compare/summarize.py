"""Writes $PEERS_OUT/summary.md and summary.json from the peer comparison's raw results:
one table per axis, a row per corpus binary, a column per tool, every number, and the
winner of each row. Every row where any tool beats cuts is listed at the end.

Winner rules (the same for every tool):
- cost rows (wall, CPU, RSS, disk): lowest value among tools whose answer counts for the
  row (analysis status complete; first answer / warm read returned pseudocode that is
  not flagged approximate). GNU time reports seconds to 10 ms, so times within 0.01 s
  of the best tie; RSS and disk within 2 % tie.
- count rows (functions found, quality shares, replay passes): highest value.
- quality rows: only tools with pseudocode for at least half of the sample whose text is
  not flagged approximate (lines per instruction: lowest, i.e. more condensed); replay
  rows: every tool whose text is not flagged approximate (an adapter's `approximate`,
  `isa_mismatch` or `lift_ratio` 0).
- agent tasks: correct answers first, then fewer calls, then lower CPU (wall when an
  adapter reports no CPU); an approximate answer (`~`) never wins. Where the runner
  measured a tool's other documented task mode too (`(warm)`, `(mcp)`), the tool's
  better answer is shown and ranked.
- an analysis whose status is complete but that found fewer than 25 % of the functions
  the median complete analysis of that binary found is shown, not ranked.
- cost figures (wall, CPU, RSS, task cost) rank only when the tool's unit ran on the
  same logical CPU as cuts's unit for that binary; others carry `+`.
- native replay: the identical-rules tables (every tool through the generic rule set)
  come first; the dialect-rules tables follow and are listed as well.
Cells: `unsup` unsupported, `fail` failed, `t/o` timeout, `n/a` no target for the task
on that binary, `-` not measured. A trailing `*` marks a value that does not count for
the winner (partial analysis, approximate or missing pseudocode, incorrect answer); a
`+` marks a cost measured on a different CPU than cuts's on that binary."""
import json
import os
import platform
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
OUT = Path(os.environ.get("PEERS_OUT", "/root/cuts-bench/results/peers-1"))
ORDER = ["pe-x64-notepad.exe", "elf-x64-tar", "macho-arm64-gofmt", "elf-a64-gofmt", "pe-x64-ntdll.dll",
         "elf-x64-python3.12", "macho-arm64-BootabilityBrain", "pe-x64-shell32.dll"]
SHORT = {"pe-x64-notepad.exe": "notepad", "elf-x64-tar": "tar", "macho-arm64-gofmt": "macho-gofmt",
         "elf-a64-gofmt": "a64-gofmt", "pe-x64-ntdll.dll": "ntdll", "elf-x64-python3.12": "python3.12",
         "macho-arm64-BootabilityBrain": "Bootability", "pe-x64-shell32.dll": "shell32"}
TASKS = ["find_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]
GENERIC = "@generic"  # peers.GENERIC_SUFFIX
LOW_SHARE = 0.25  # an analysis listing fewer functions than this share of the median one is not ranked
STATUS = {"unsupported": "unsup", "failed": "fail", "timeout": "t/o", "no_target": "n/a", "running": "t/o"}


def rj(path):
    path = Path(path)
    if not path.exists():
        return None
    import gzip
    if path.suffix == ".gz":
        with gzip.open(path, "rt") as f:
            return json.load(f)
    return json.loads(path.read_text())


def tools_present():
    seen = []
    for b in ORDER:
        for p in sorted((OUT / "raw" / b).glob("*.analyse.json")) if (OUT / "raw" / b).exists() else []:
            t = p.name[:-len(".analyse.json")]
            if t not in seen:
                seen.append(t)
    head = [t for t in ("cuts", "borer") if t in seen]
    return head + sorted(t for t in seen if t not in head)


_cache = {}


def unit(binary, tool, phase):
    key = (binary, tool, phase)
    if key not in _cache:
        _cache[key] = rj(OUT / "raw" / binary / f"{tool}.{phase}.json")
    return _cache[key]


def step(binary, tool, phase, name):
    d = unit(binary, tool, phase)
    if d is None:
        return {"status": "missing"}
    return d.get("steps", {}).get(name) or {"status": "missing"}


def other_cpu(binary, tool, phase):
    """True when the tool's unit ran on a different logical CPU than cuts's unit of the
    same phase on that binary: its cost figures are shown with `+` and not ranked, so
    every ranked cost is measured on the same CPU as cuts's."""
    mine, ref = unit(binary, tool, phase), unit(binary, "cuts", phase)
    if not mine or not ref or mine.get("unsupported"):
        return False
    return str(mine.get("cpu")) != str(ref.get("cpu"))


def secs(v):
    if v is None:
        return "-"
    if v < 0.01:
        return "<0.01"
    if v < 10:
        return f"{v:.2f}"
    return f"{v:.1f}"


def mib(kib):
    return "-" if kib is None else f"{kib / 1024:.1f}"


def mb(b):
    return "-" if b is None else f"{b / 1e6:.2f}"


def pct(x):
    return "-" if x is None else f"{100 * x:.0f}%"


class Table:
    def __init__(self, axis, title, unit, better, tie=None, note=""):
        self.axis, self.title, self.unit, self.better, self.tie, self.note = axis, title, unit, better, tie, note
        self.rows = {}  # binary -> {tool: (display, value_or_None_if_not_counted)}
        self.depth = {}  # binary -> {tool: True when the analysis decompiled the whole binary}

    def put(self, binary, tool, display, value, deep=None):
        self.rows.setdefault(binary, {})[tool] = (display, value)
        if deep is not None:
            self.depth.setdefault(binary, {})[tool] = deep

    def winners(self, binary, deep_only=False):
        cells = {t: v for t, (_, v) in self.rows.get(binary, {}).items() if v is not None
                 and (not deep_only or self.depth.get(binary, {}).get(t))}
        if not cells:
            return [], None
        best = min(cells.values()) if self.better == "low" else max(cells.values())
        if self.tie:
            win = [t for t, v in cells.items() if self.tie(best, v)]
        else:
            win = [t for t, v in cells.items() if v == best]
        return win, best


def time_tie(best, v):
    return abs(v - best) < 0.01 + 1e-9


def size_tie(best, v):
    return abs(v - best) <= 0.02 * max(abs(best), 1)


def status_cell(st):
    s = st.get("status")
    return STATUS.get(s, s or "-")


def approximate(binary, tool):
    """True when the tool's text for this binary is flagged approximate by its adapter
    (first answer or warm read): not real pseudocode, so it never wins a text row."""
    for name in ("first_answer", "warm_read"):
        r = step(binary, tool, "ask", name).get("result") or {}
        if r.get("approximate"):
            return True
        # Ghidrust decodes Mach-O arm64 as x86-64 (`isa_mismatch`) and lifts nothing on
        # AArch64 ELF (`lift_ratio` 0: every line is `/* unimplemented: ... */`); its
        # adapter reports both, and neither text is pseudocode of the function.
        if r.get("isa_mismatch") or r.get("lift_ratio") == 0:
            return True
    return False


not_comparable = []


def live_figure(live):
    """Seconds per live repeat read from an adapter's `live` value (a number or a dict)."""
    if isinstance(live, (int, float)) and not isinstance(live, bool):
        return live
    if isinstance(live, dict):
        for k in ("wall", "median_repeat", "repeat_median", "median_s", "latency", "median_wall", "wall_s"):
            if isinstance(live.get(k), (int, float)):
                return live[k]
    return None


def tool_process(r):
    """True when a warm-read result is a process of the tool itself. A read of the files
    a tool's export wrote, by sh/dd/cat/python (`via` naming export files, or
    `tool_process` False), is not: such rows are `nc` (not comparable), never ranked."""
    if r.get("tool_process") is False:
        return False
    return not str(r.get("via") or "").startswith("export-files")


def build(tools):
    T = []
    # ---------------------------------------------------------------- analysis
    a_wall = Table("1 whole-binary analysis", "wall (s), median of 3", "s", "low", time_tie)
    a_cpu = Table("1 whole-binary analysis", "CPU user+sys (s), median of 3", "s", "low", time_tie)
    a_rss = Table("1 whole-binary analysis", "peak RSS (MiB)", "MiB", "low", size_tie)
    a_disk = Table("1 whole-binary analysis", "retained disk (MB)", "MB", "low", size_tie,
                   "bytes the tool keeps after analysis; 0 when it persists nothing")
    a_fun = Table("1 whole-binary analysis", "functions found", "", "high", None,
                  "each tool's own discovery rules; more is not necessarily better (winner = most)")
    a_dec = Table("1 whole-binary analysis", "functions decompiled by the analysis", "", "none", None,
                  "the adapter's `decompiled` figure (count, or yes/no); `-` = not reported, counted as discovery only. "
                  "Cost cells of analyses that decompiled at least half of the functions they found carry `d`; "
                  "the first winner column ranks only those, the second ranks every complete analysis")
    a_state = Table("1 whole-binary analysis", "status", "", "none", None,
                    "complete / partial / failed / unsupported / timeout as the adapter or runner recorded it")
    for b in ORDER:
        found = [(step(b, t, "analyse", "analyse").get("result") or {}) for t in tools
                 if step(b, t, "analyse", "analyse").get("status") == "done"]
        found = sorted(r["functions"] for r in found if isinstance(r, dict) and isinstance(r.get("functions"), int)
                       and str(r.get("status")) in ("complete", "ok", "supported"))
        median_found = found[len(found) // 2] if found else 0
        for t in tools:
            st = step(b, t, "analyse", "analyse")
            if st.get("status") != "done":
                c = status_cell(st)
                for tb in (a_wall, a_cpu, a_rss, a_disk, a_fun, a_state, a_dec):
                    tb.put(b, t, c, None)
                continue
            r = st.get("result") or {}
            status = str(r.get("status") or "?")
            ok = status in ("complete", "ok", "supported")
            if ok and isinstance(r.get("functions"), int) and r["functions"] < LOW_SHARE * median_found:
                # A "complete" analysis that found a small fraction of what the median
                # complete analysis found (Prism: 1 function on notepad) is not a
                # whole-binary analysis: shown, not ranked.
                status += f" (<{LOW_SHARE:.0%} of median {median_found})"
                ok = False
            mark = "" if ok else "*"
            f = r.get("functions")
            dec = r.get("decompiled")
            if isinstance(dec, bool):
                deep = dec
            elif isinstance(dec, int) and isinstance(f, int) and f:
                deep = dec >= 0.5 * f
            else:
                deep = False
            d = "d" if deep else ""
            oc = other_cpu(b, t, "analyse")
            cmark = mark + ("+" if oc else "")
            cok = ok and not oc
            a_wall.put(b, t, secs(r.get("wall")) + d + cmark, r.get("wall") if cok else None, deep)
            a_cpu.put(b, t, secs(r.get("cpu")) + d + cmark, r.get("cpu") if cok else None, deep)
            a_rss.put(b, t, mib(r.get("rss")) + d + cmark, r.get("rss") if cok and r.get("rss") else None, deep)
            disk = r.get("disk")
            disk = disk.get("logical_bytes") if isinstance(disk, dict) else disk
            a_disk.put(b, t, mb(disk if disk is not None else 0) + d + mark, (disk or 0) if ok else None, deep)
            a_fun.put(b, t, str(f) if f is not None else "-", f if isinstance(f, int) else None)
            a_dec.put(b, t, (str(dec) if dec is not None else "-"), None)
            a_state.put(b, t, status, None)
    T += [a_state, a_dec, a_wall, a_cpu, a_rss, a_disk, a_fun]
    # ---------------------------------------------------------------- first answer / warm
    for name, axis in (("first_answer", "2 first answer (fixed target function, empty cache)"),
                       ("warm_read", "3 warm read (fixed target function, persisted analysis)")):
        tw = Table(axis, "wall (s)", "s", "low", time_tie)
        tc = Table(axis, "CPU (s)", "s", "low", time_tie)
        tr = Table(axis, "peak RSS (MiB)", "MiB", "low", size_tie)
        tl = Table(axis, "pseudocode lines returned", "", "none", None,
                   "`*` approximate or not pseudocode; 0 = no pseudocode")
        tlive = Table(axis, "live server repeat read: wall (s)", "s", "low", None,
                      "median of repeat reads on one running server, driver clock (finer than 10 ms)") \
            if name == "warm_read" else None
        tpers = Table(axis, "persisted analysis reused", "", "none", None) if name == "warm_read" else None
        for b in ORDER:
            for t in tools:
                st = step(b, t, "ask", name)
                if st.get("status") != "done":
                    c = status_cell(st)
                    for tb in (tw, tc, tr, tl, tlive, tpers):
                        if tb:
                            tb.put(b, t, c, None)
                    continue
                r = st.get("result") or {}
                lines = r.get("text_lines")
                approx = bool(r.get("approximate"))
                ok = bool(lines) and not approx
                mark = "" if ok else "*"
                tl.put(b, t, (str(lines or 0)) + ("*" if approx else ""), lines if ok else None)
                if name == "warm_read" and not tool_process(r):
                    # A file read by another program is not the tool answering: not comparable.
                    for tb in (tw, tc, tr):
                        tb.put(b, t, "nc", None)
                    tlive.put(b, t, "-", None)
                    tpers.put(b, t, "nc: " + str(r.get("via")), None)
                    not_comparable.append(f"{SHORT[b]} {t}: warm read via {r.get('via')} is a file read, "
                                          "not a process of the tool")
                    continue
                if other_cpu(b, t, "ask"):
                    mark += "+"
                    ok = False
                tw.put(b, t, secs(r.get("wall")) + mark, r.get("wall") if ok else None)
                tc.put(b, t, secs(r.get("cpu")) + mark, r.get("cpu") if ok and r.get("cpu") is not None else None)
                tr.put(b, t, mib(r.get("rss")) + mark, r.get("rss") if ok and r.get("rss") else None)
                if tlive is not None:
                    # The batch 7 re-timing (retime_live.py: every live client back to back on
                    # one CPU, round trip only) replaces the unit's own live figure.
                    retimed = ((rj(OUT / "raw" / b / "live-retime.json") or {}).get("tools") or {}).get(t)
                    live = retimed.get("live") if retimed else r.get("live")
                    lw = live_figure(live)
                    stale = False
                    if retimed and lw is None and live_figure(r.get("live")) is not None:
                        # The re-timing gave no figure (client error or its time limit): the
                        # unit's own figure is shown with `*` and never ranked.
                        live, lw, stale = r.get("live"), live_figure(r.get("live")), True
                    # 0 means below the adapter's timer resolution (GNU time differences): shown, not ranked.
                    tlive.put(b, t, (f"{lw * 1000:.2f} ms" + ("*" if lw <= 0 or stale else "")) if isinstance(lw, (int, float))
                              else ("err" if isinstance(live, dict) and live.get("error") else "-"),
                              lw if isinstance(lw, (int, float)) and lw > 0 and ok and not stale else None)
                    pers = r.get("persisted", r.get("warm_cache_used"))
                    tpers.put(b, t, {True: "yes", False: "no"}.get(pers, "?"), None)
        T += [tl, tw, tc, tr] + ([tpers, tlive] if tlive else [])
    # ---------------------------------------------------------------- agent tasks
    for task in TASKS:
        tb = Table("6 agent tasks", f"{task}: correct / calls / CPU s", "", "rank", None,
                   "correct by the borer-compare m6 oracle (reference.py for xrefs, callers, string)")
        for b in ORDER:
            judged = (rj(OUT / "raw" / b / "judged.json") or {}).get("tools", {})
            for t in tools:
                # The default task mode and every other documented mode the runner measured
                # (`task@<mode>:<task>`); the tool's best answer by the ranking key is shown.
                steps = (unit(b, t, "ask") or {}).get("steps", {})
                modes = [("", "task:" + task)] + sorted(
                    (n.split(":")[0][len("task@"):], n) for n in steps
                    if n.startswith("task@") and n.endswith(":" + task))
                options = []
                for mode, sname in modes:
                    st = steps.get(sname) or step(b, t, "ask", sname)
                    if st.get("status") != "done":
                        options.append((None, status_cell(st)))
                        continue
                    r = st.get("result") or {}
                    v = dict((judged.get(t) or {}).get(task + ("@" + mode if mode else "")) or {})
                    if task == "decompile" and approximate(b, t):
                        v["approximate"] = True
                    med = r.get("median") or {}
                    cost = med.get("cpu") if med.get("cpu") is not None else (med.get("wall") or med.get("wall_driver"))
                    calls = r.get("calls")
                    correct = v.get("correct")
                    oc = other_cpu(b, t, "ask")
                    disp = ("ok" if correct else ("no" if correct is False else "?")) + \
                        f" {calls if calls is not None else '?'}c {secs(cost)}" + ("~" if v.get("approximate") else "") + \
                        ("+" if oc else "") + (f" ({mode})" if mode else "")
                    key = (0 if correct else 1, calls if isinstance(calls, int) else 99,
                           cost if cost is not None else 1e9) if correct and not v.get("approximate") and not oc else None
                    rank = key if key is not None else (2 if correct else 3, 0, 0)
                    options.append((rank, disp, key))
                done = [o for o in options if o[0] is not None]
                if not done:
                    tb.put(b, t, options[0][1], None)
                    continue
                best = min(done, key=lambda o: o[0])
                tb.put(b, t, best[1], best[2])
        tb.better = "low"
        tb.tie = lambda best, v: v[0] == best[0] and v[1] == best[1] and abs(v[2] - best[2]) < 0.01 + 1e-9
        T.append(tb)
    # ---------------------------------------------------------------- quality
    qrows = [("share_output", "share with pseudocode", "high"),
             ("share_structured", "share structured (control keyword, no goto, no fallback)", "high"),
             ("share_goto_free", "share goto-free and fallback-free", "high"),
             ("median_lines_per_instr", "lines per instruction (median; Borer's instruction count)", "low"),
             ("share_named_calls", "share with named call targets (functions with calls)", "high"),
             ("share_call_args", "share with call arguments (functions with calls)", "high")]
    for key, title, better in qrows:
        tb = Table("4 output quality (seeded sample of 20 per binary, same addresses for every tool)", title, "",
                   better, None)
        for b in ORDER:
            q = (rj(OUT / "raw" / b / "quality.json") or {}).get("tools", {})
            for t in tools:
                row = q.get(t)
                if not row or "n" not in row:
                    tb.put(b, t, status_cell(step(b, t, "ask", "text_sample")) if row is None else "-", None)
                    continue
                val = row.get(key)
                enough = (row.get("with_output") or 0) * 2 >= (row.get("n") or 1)
                counts = (enough or key == "share_output") and not approximate(b, t)
                mark = "" if counts else "*"
                if key == "median_lines_per_instr":
                    tb.put(b, t, "-" if val is None else f"{val:.2f}" + mark, val if counts and val is not None else None)
                else:
                    tb.put(b, t, pct(val) + (mark if val is not None else ""), val if counts else None)
        T.append(tb)
    # ---------------------------------------------------------------- replay
    for axis, suffix, note in (
            ("5 native replay, identical rules (same 20 functions, same inputs, original code as oracle)", GENERIC,
             "every tool's text, cuts's and Borer's included, goes through the one generic rule set "
             "(translate.generic_unit + shims/generic.h): the same correctness check for every tool"),
            ("5b native replay, dialect rules (same 20 functions, same inputs, original code as oracle)", "",
             "cuts and Borer keep their batch-3 dialect translators, which were written for their output; every "
             "peer gets the generic rule set. Not an identical check: shown for continuity with borer-compare, "
             "and its rows where a peer beats cuts are listed too")):
        for key, title in (("passed", "functions passing native replay (every input agrees)"),
                           ("structured_and_passed", "structured AND passing"),
                           ("compiled", "text compiles as C"),
                           ("ran", "text ran to the end on an input")):
            tb = Table(axis, title, "", "high", None, note)
            for b in ORDER:
                rp = rj(OUT / "raw" / b / "replay.json") or {}
                for t in tools:
                    if rp.get("status") == "failed":  # e.g. AArch64 without QEMU: no replay result
                        tb.put(b, t, "fail", None)
                        continue
                    name = t + suffix if t in ("cuts", "borer") else t
                    row = (rp.get("tools") or {}).get(name)
                    if row is None:
                        tb.put(b, t, "-" if not rp else "no text", None if not rp else 0)
                        continue
                    if approximate(b, t):
                        tb.put(b, t, f"{row[key]}/{row['sampled']}*", None)
                        continue
                    tb.put(b, t, f"{row[key]}/{row['sampled']}", row[key])
            T.append(tb)
    return T


def conditions(tools):
    man = {}
    for b in ORDER:
        for t in tools:
            d = rj(OUT / "raw" / b / f"{t}.analyse.json") or {}
            if d.get("version") and t not in man:
                man[t] = d["version"]
    cpu_model = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "?") \
        if os.path.exists("/proc/cpuinfo") else "?"
    import sandbox
    box = sandbox.Box("/root/cuts-bench/peers/<tool>/bin", "/root/cuts-bench/peers/<tool>/out")
    cmd = " ".join(["/usr/bin/time", "-f", "'%e %U %S %M'", "taskset", "-c", sandbox.CPU, "..."])
    inner = " ".join(box.argv(["/usr/bin/time", "-q", "-f", "'%e %U %S %M'", "-o", "/out/time/t-X", "<tool argv>"]))
    return man, cpu_model, f"taskset -c {sandbox.CPU} {inner}", cmd


def main():
    tools = tools_present()
    tables = build(tools)
    man, cpu_model, sandbox_cmd, _ = conditions(tools)
    started = [rj(p).get("started") for b in ORDER for p in (OUT / "raw" / b).glob("*.json")
               if (OUT / "raw" / b).exists() and rj(p) and isinstance(rj(p), dict) and rj(p).get("started")]
    lines = ["# Peer comparison: cuts, Borer and every built peer", ""]
    lines += ["Generated by `benchmarks/replay/peer-compare/summarize.py` from the raw results beside this file.", ""]
    lines += ["## Conditions", "",
              f"- Host: {cpu_model}, {platform.platform()}, {os.cpu_count()} logical CPUs, WSL2 Ubuntu 24.04. "
              "The host was shared with other agents' builds and benchmarks during the whole run (load average "
              "about 25-30 on 32 CPUs); CPU time and counts are the reliable figures, wall time is inflated.",
              "- Every measured process pinned to one logical CPU with taskset (per binary, see below); "
              f"{os.environ.get('PEER_REPEAT', '3')} repetitions, medians reported.",
              "- Limits: each tool/binary pair runs as two child processes (analysis; then first answer, warm read, "
              f"tasks, listing, text sample), each killed at {os.environ.get('UNIT_TIMEOUT_S', '1800')} s and "
              "recorded `timeout`; adapters' whole-binary budget SWEEP_BUDGET_S=540 s per repetition; per call "
              "CALL_TIMEOUT_S=600 s; text sample budget 600 s.",
              f"- Run started {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(min(started)))}" if started else "",
              "- Sandbox (identical for cuts, Borer and every peer; peers' adapters add their own read-only binds, "
              "e.g. /etc/alternatives, documented in adapters/README.md):", "",
              "  `" + sandbox_cmd + "`", "",
              "- Fixed targets, named functions, strings and the batch-3 function inventory: "
              "`benchmarks/results/borer-compare-batch3` (Borer 0.3.0; targets chosen with cuts build dfafe99, "
              "and the cuts build measured here is the one in the tool table below). "
              "Text sample: native-replay's seeded rule (seed 20261119, 20 entries both cuts and Borer list).",
              "- Oracle for tasks: borer-compare m6 (symbol address, sampled start, reference.py's independent "
              "objdump/llvm-objdump disassembly plus image metadata), one rule for every tool.", ""]
    lines += ["### Fairness review (2026-11-21)", "",
              "Defects found in the first run and fixed here (raw records of the first run: "
              "`/root/cuts-bench/results/peers-1`):", "",
              "- cuts's analysis left out `prepare --wait` (the indexes its tasks and warm reads use) and measured "
              "its disk before that build, and `decompiled` counted failed and unsupported sweep entries. Now the "
              "index build is inside every repetition, disk is measured after it, and only complete + partial count.",
              "- Units of python3.12, BootabilityBrain and shell32 ran on CPUs of both CCDs. Rerun one binary per "
              "CPU; costs from another CPU than cuts's are shown with `+` and not ranked.",
              "- Prism's analysis found 1 function on notepad, tar, a64-gofmt and python3.12 yet was `complete` and "
              "won four CPU rows, three wall rows and one disk row. Its adapter now says `partial` for a one-function "
              "inventory (as rea-rust's does), and any `complete` analysis below 25 % of the median tool's function "
              "count is not ranked.",
              "- mosura's tasks rebuilt a session per call (setup counted as calls) while cuts and Borer used their "
              "persisted analysis: now on its persisted session. admiralgrace's tasks are also measured on its MCP "
              "server; each tool's better mode ranks.",
              "- Native replay ranked cuts and Borer through translators written for their output and every peer "
              "through the generic rules. The identical-rules tables (axis 5) now put every tool through the "
              "generic rules; the dialect tables follow as 5b.",
              "- Ghidrust's Mach-O arm64 text is x86-64 decoding (`isa_mismatch`) and its AArch64 ELF text is "
              "`/* unimplemented */` lines (`lift_ratio` 0); it won lines-per-instruction, goto-free and replay "
              "rows. Such text is now approximate, and `/* unimplemented` is a fallback marker for every tool.",
              "- Reruns: cuts and the cost-row contenders, plus every tool within 2x of cuts in a row cuts wins, "
              "on the CPU-11 binaries (CPU 11; the rest keep the first run's CPU-11 figures, taken at load average "
              "25-30, while the reruns saw about 5-7); every tool that "
              "had not hit the unit limit on python3.12 (CPU 2), BootabilityBrain (CPU 1) and shell32 (CPU 0). "
              "Lane lists: `review/lanes.txt`.", ""]
    retimed = sum(1 for b in ORDER if (OUT / "raw" / b / "live-retime.json").exists())
    reruns = sorted({f"{t} {r.get('step')}" for b in ORDER for t in tools
                     for r in ((unit(b, t, "ask") or {}).get("reruns") or [])})
    lines += ["### Measurement corrections (batch 7, peer-compare-2)", "",
              "- A warm read is a process of the tool itself. A read of a tool's export files by another program "
              "is shown `nc` and never ranked (peer-compare-1 ranked kuna's and admiralgrace's file reads)."
              + (f" Steps rerun in these records: {', '.join(reruns)}." if reruns else ""),
              "- A live repeat read times only the round trip, with no thread start inside it (peer-compare-1's "
              "client for cuts and Borer started a timer per request)."
              + (f" The live rows of {retimed} binaries come from `raw/<binary>/live-retime.json`: every live client "
                 "measured again, back to back on the binary's CPU; a `*` there marks a client whose re-timing gave "
                 "no figure, so its unit's own figure is shown and not ranked." if retimed else ""),
              "- AArch64 native replay runs under qemu-aarch64 and is refused without it (peer-compare-1 scored 0 "
              "of 20 for every tool). The identical-rules translator reads a prototype stated in a "
              "`// signature:` comment and `// @ 0xADDR` and `// layout` annotations, for every tool; Borer's text "
              "now translates.", ""]
    lines += ["### CPU each binary's units were pinned to", "",
              "The first run (2026-11-20) put notepad, tar, both gofmt and ntdll on CPU 11. A parallel driver "
              "(peerpool.py, not part of this directory) ran most units of python3.12, BootabilityBrain and shell32 "
              "on CPUs 14-23, which span both CCDs of the 9950X3D (14-15 on the V-cache CCD, 16-23 on the other), "
              "so tools on one binary were timed on different kinds of core. The fairness review (2026-11-21) reran, "
              "one binary per CPU and every unit of a binary on that CPU: cuts plus the cost-row contenders on the "
              "CPU-11 binaries (on CPU 11), and every tool that had not hit the unit time limit on python3.12 "
              "(CPU 2), BootabilityBrain (CPU 1) and shell32 (CPU 0). Units left from the first run on another "
              "CPU than cuts's keep their figures with `+`, unranked. Each unit's CPU is in its raw record (`cpu`).",
              "",
              "| binary | CPUs (units) |", "| --- | --- |"]
    for b in ORDER:
        c = {}
        for p in (OUT / "raw" / b).glob("*.json") if (OUT / "raw" / b).exists() else []:
            d = rj(p)
            if isinstance(d, dict) and d.get("cpu"):
                c[d["cpu"]] = c.get(d["cpu"], 0) + 1
        lines.append(f"| {SHORT[b]} | " + ", ".join(f"{k} ({v})" for k, v in sorted(c.items(), key=lambda kv: int(kv[0]))) + " |")
    lines += ["", "### Tools and commits", "", "| tool | version / commit |", "| --- | --- |"]
    for t in tools:
        lines.append(f"| {t} | {man.get(t, '?')} |")
    lines += ["", "Cell legend: " + __doc__.split("Cells: ")[1].strip(), ""]
    tally = {t: 0 for t in tools}
    losses = []
    out_json = {"tools": tools, "tables": []}
    axis = None
    for tb in tables:
        if tb.axis != axis:
            axis = tb.axis
            lines += ["", f"## {axis}", ""]
        lines += [f"### {tb.title}", ""]
        if tb.note:
            lines += [tb.note, ""]
        two = bool(tb.depth)
        lines.append("| binary | " + " | ".join(tools) + (" | winner (whole-binary decompile) | winner (any complete analysis) |" if two else " | winner |"))
        lines.append("| --- | " + " | ".join("---:" for _ in tools) + (" | --- | --- |" if two else " | --- |"))
        jt = {"axis": tb.axis, "title": tb.title, "rows": {}}
        for b in ORDER:
            cells = tb.rows.get(b, {})
            win, best = tb.winners(b, deep_only=two) if tb.better in ("low", "high") else ([], None)
            wtxt = ", ".join(win) if win else "-"
            if two:
                anyw, _ = tb.winners(b)
                atxt = ", ".join(anyw) if anyw else "-"
                if anyw and "cuts" not in anyw:
                    losses.append(f"{tb.axis} / {tb.title} / {SHORT[b]} (any analysis depth): winner {atxt} "
                                  f"({'; '.join(w + ' ' + cells[w][0] for w in anyw)}) vs cuts {cells.get('cuts', ('-',))[0]}")
            if win and len(win) < len(tools):
                for w in win:
                    tally[w] += 1
            lines.append(f"| {SHORT[b]} | " + " | ".join(cells.get(t, ("-", None))[0] for t in tools) + f" | {wtxt} |"
                         + (f" {atxt} |" if two else ""))
            jt["rows"][b] = {"cells": {t: cells.get(t, ("-", None))[0] for t in tools}, "winners": win}
            if win and "cuts" not in win and tb.better in ("low", "high"):
                losses.append(f"{tb.axis} / {tb.title} / {SHORT[b]}: winner {wtxt} "
                              f"({'; '.join(w + ' ' + cells[w][0] for w in win)}) vs cuts {cells.get('cuts', ('-',))[0]}")
        out_json["tables"].append(jt)
        lines.append("")
    if not_comparable:
        lines += ["", "## Not comparable (shown `nc`, never ranked)", ""] + [f"- {l}" for l in not_comparable]
        out_json["not_comparable"] = not_comparable
    lines += ["", "## Rows where another tool beats cuts", ""]
    lines += [f"- {l}" for l in losses] or ["- none"]
    lines += ["", "## Winner tally (rows won outright or shared, all axes)", "",
              "| tool | rows |", "| --- | ---: |"]
    for t, n in sorted(tally.items(), key=lambda kv: -kv[1]):
        lines.append(f"| {t} | {n} |")
    lines += ["", "## Winner rules", "", __doc__.split("Winner rules (the same for every tool):")[1].split("Cells:")[0].strip()]
    (OUT / "summary.md").write_text("\n".join(lines) + "\n")
    out_json["cuts_losses"] = losses
    out_json["tally"] = tally
    (OUT / "summary.json").write_text(json.dumps(out_json, indent=1) + "\n")
    print(f"wrote {OUT / 'summary.md'}: {len(tables)} tables, {len(losses)} rows where cuts loses")


if __name__ == "__main__":
    main()

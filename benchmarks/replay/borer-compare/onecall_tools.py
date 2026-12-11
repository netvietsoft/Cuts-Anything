"""Adapters for cuts's one-call tools (find-function, function-at, decompile, xrefs,
callers, callees, find-string) and parsers for Borer's text answers, so the gate can
compare the two tools' answers for the same question."""
import json
import os
import re
import shutil
import subprocess
import tempfile

from common import combine, run_measured


def supports_one_call(cfg):
    """True when this cuts build has the one-call commands."""
    usage = subprocess.run([cfg.cuts, "--help"], capture_output=True, text=True).stdout
    return bool(re.search(r"^\s+find-function\s", usage, re.M))


def fresh(path):
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    return path


def cuts_one_call(cfg, store, command, target, *args):
    """One `cuts <command> <target> ...` process. Returns the measured run."""
    return run_measured([cfg.cuts, command, str(target), *args, "--store", str(store)],
                        cpus=cfg.cpu, env=cfg.cuts_env(), timeout=cfg.call_timeout_s)


GNU_TIME = "/usr/bin/time"
RSS_NOTE = ("peak_rss_kib comes from wait4 on a child of the Python driver. Linux folds the "
            "forking process's own high-water mark into the child's at exec, so that figure never "
            "reads below the driver's resident size (tens of MiB) and overstates a small process. "
            "peak_rss_kib_gnu_time is one extra, untimed run of the same command under GNU time, "
            "whose own resident size is about 1 MiB.")


def gnu_time_peak_rss_kib(cfg, argv, env=None):
    """Peak resident set size of one run of `argv`, as GNU time reports it, or None
    when GNU time is not installed or the run failed. The run is not timed."""
    if not os.path.exists(GNU_TIME):
        return None
    with tempfile.NamedTemporaryFile("r", suffix=".rss") as report:
        run = run_measured([GNU_TIME, "-f", "%M", "-o", report.name, *[str(a) for a in argv]],
                           cpus=cfg.cpu, env=env, timeout=cfg.call_timeout_s)
        lines = report.read().split()
    if run["exit_code"] != 0 or run["timed_out"] or not lines:
        return None
    try:
        return int(lines[-1])
    except ValueError:
        return None


def cuts_one_call_rss_kib(cfg, store, command, target, *args):
    """True peak RSS of one `cuts <command> <target> ...` process."""
    return gnu_time_peak_rss_kib(cfg, [cfg.cuts, command, str(target), *args, "--store", str(store)],
                                 env=cfg.cuts_env())


def reply_of(stdout):
    """The JSON document a one-call command printed, or {} when it printed none."""
    try:
        reply = json.loads(stdout)
    except ValueError:
        return {}
    return reply if isinstance(reply, dict) else {}


def answered(reply):
    """True for a finished answer: not preparing, busy, unsupported, or an error."""
    return reply.get("status") in ("complete", "partial")


def cuts_cli_decompile(cfg, store, target, address, *extra):
    """Whole function in one process. Returns (aggregate, lines, meta) like the
    multi-process adapters in tools.py."""
    run = cuts_one_call(cfg, store, "decompile", target, address, *extra)
    reply = reply_of(run["stdout"])
    lines = (reply.get("pseudocode") or "").splitlines()
    dec = reply.get("decompilation") or {}
    meta = {"status": dec.get("status"), "line_count": dec.get("line_count"),
            "complete_answer": bool(reply.get("complete_text")),
            "next_offset": reply.get("next_offset")}
    agg = combine([run])
    agg["ok"] = agg["ok"] and bool(lines) and bool(reply.get("complete_text"))
    if not agg["ok"]:
        meta["error"] = (reply.get("message") or reply.get("status") or run["stderr"] or run["stdout"])[:300]
    return agg, lines, meta


def mcp_decompile(z, **binary):
    """Whole function in one MCP call. `binary` is path=... or binary_id=..., plus address."""
    reply = z.call("decompile", **binary)
    lines = (reply.get("pseudocode") or "").splitlines()
    dec = reply.get("decompilation") or {}
    meta = {"status": dec.get("status"), "line_count": dec.get("line_count"),
            "complete_answer": bool(reply.get("complete_text")),
            "binary_id": reply.get("binary_id")}
    if not reply.get("complete_text"):
        return [], dict(meta, error=str(reply.get("message") or reply.get("status"))[:300])
    return lines, meta


# ------------------------------------------------------------ Borer answers

def borer_xref_sites(text):
    """Call-site addresses in a `borer xrefs` answer: lines `name: 0xSITE kind, ...`."""
    sites = set()
    for line in text.splitlines():
        if line.startswith(("#", "%")) or ":" not in line:
            continue
        sites.update(re.findall(r"(0x[0-9a-f]+) [a-z_]+", line.split(":", 1)[1]))
    shown = re.search(r"showing (\d+) of (\d+)", text)
    return sites, (int(shown.group(1)), int(shown.group(2))) if shown else None


def borer_direct_callers(text):
    """Labels of the nodes with an edge to the root (n0) in a `borer callgraph ... callers`
    answer. The graph is transitive; only direct callers are comparable."""
    labels = dict(re.findall(r'^\s*(n\d+)\["([^"]*)"\]', text, re.M))
    direct = {source for source, target in re.findall(r"^\s*(n\d+) --> (n\d+)", text, re.M)
              if target == "n0"}
    return sorted(labels[node] for node in direct if node in labels)


def borer_string_functions(text):
    """Function entries in a `borer findstr` answer: lines `0xENTRY name: numbers`. The
    name may hold spaces (a demangled C++ signature), so every row that starts with an
    entry address counts."""
    return set(re.findall(r"^(0x[0-9a-f]+) ", text, re.M))


def borer_same_code_labels(text):
    """The labels a `borer findstr` row adds after `(+N functions running the same
    code): name, name, ...`. Borer folds functions with identical code into one row and
    names the others there; they are part of its answer. Returns the raw text after the
    marker of each row (names are split later against Borer's own listing, because a
    demangled name may itself contain ", ")."""
    return re.findall(r"^0x[0-9a-f]+ .*?\(\+\d+ functions? running the same code\): (.+)$",
                      text, re.M)


def resolve_label_list(listed, borer_names):
    """Split a ", "-separated list of Borer labels into entry addresses: the longest run
    of pieces that names a function in Borer's own listing (or is sub_<hex>) wins.
    Returns (addresses, unresolved labels)."""
    pieces = [piece.strip() for piece in listed.split(", ")]
    addresses, unresolved, i = set(), [], 0
    while i < len(pieces):
        for j in range(len(pieces), i, -1):
            label = ", ".join(pieces[i:j])
            unnamed = re.fullmatch(r"sub_([0-9a-f]+)", label)
            if label in borer_names or unnamed:
                addresses.update(borer_names.get(label, ()))
                if unnamed:
                    addresses.add("0x" + unnamed.group(1))
                i = j
                break
        else:
            unresolved.append(pieces[i])
            i += 1
    return addresses, unresolved


def borer_name_addresses(borer_functions):
    """Map each name in Borer's own function listing (the inventory's `borer` rows,
    from `borer functions`) to the entry addresses it labels. Borer invents names
    for functions without a symbol (sub_<hex>, class_<hex>::ctor_or_dtor_<n> from a
    vtable slot, ...); its listing is the one place that says which address each
    label stands for."""
    names = {}
    for row in borer_functions or []:
        if row.get("name") and row.get("address"):
            names.setdefault(row["name"], set()).add(row["address"])
    return names


def label_matches(label, callers, borer_names=None):
    """True when a Borer caller label denotes one of cuts's callers. The comparison
    is by entry address: the label is resolved through Borer's own function listing
    (`borer_names`, from borer_name_addresses), and sub_<hex entry> carries its address
    in the label. A label the listing does not resolve is compared by name instead:
    Borer prints C++ names demangled and drops the Mach-O leading underscore. Borer
    reports a call made from a block split out of a function under that function;
    cuts reports the fragment with `fragment_of`, so either the caller or the
    function it is a fragment of may match."""
    unnamed = re.fullmatch(r"sub_([0-9a-f]+)", label)
    addresses = set((borer_names or {}).get(label, ()))
    if unnamed:
        addresses.add("0x" + unnamed.group(1))

    def one(function):
        if not function:
            return False
        if addresses:
            return function.get("address") in addresses
        name = function.get("name") or ""
        return label in (name, name[1:] if name.startswith("_") else name, function.get("demangled"))

    return any(one(c) or one(c.get("fragment_of")) for c in callers)

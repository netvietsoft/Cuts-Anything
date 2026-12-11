"""Tool adapters: how the gate asks cuts and Borer for the same things."""
import json
import re
import time

from common import combine, run_measured
from mcpclient import Mcp, McpError

PAGE = 128  # cuts's maximum pseudocode page
BORER_ALL = 1000000  # "a limit past the last line for all"


# ---------------------------------------------------------------- cuts, CLI

def cuts_cli_first(cfg, path, address, store):
    """Fresh store: analyze + decompile + read every pseudocode page. Returns
    (aggregate, lines, meta)."""
    env = cfg.cuts_env()
    z, runs, lines, meta = cfg.cuts, [], [], {}

    def step(*argv):
        run = run_measured([z, *argv, "--store", str(store)], cpus=cfg.cpu, env=env,
                           timeout=cfg.call_timeout_s)
        runs.append(run)
        if run["exit_code"] != 0 or run["timed_out"]:
            raise RuntimeError((run["stderr"] or run["stdout"])[:300])
        return json.loads(run["stdout"])

    try:
        graph = step("analyze", path, "--address", address)
        meta["graph_status"] = graph.get("status")
        meta["instruction_count"] = graph.get("instruction_count")
        dec = step("decompile-id", graph["binary_id"], "--address", address,
                   "--graph-artifact-id", graph["artifact_id"])
        meta.update(status=dec.get("status"), line_count=dec.get("line_count"),
                    coverage=dec.get("coverage"))
        offset = 0
        while offset is not None:
            page = step("read-decompilation", graph["binary_id"], address, dec["artifact_id"],
                        "--offset", str(offset), "--limit", str(PAGE))
            lines += [row["text"] for row in page["lines"]]
            offset = page.get("next_offset")
    except (RuntimeError, ValueError, KeyError) as error:
        meta["error"] = str(error)[:300]
    agg = combine(runs)
    agg["ok"] = agg["ok"] and "error" not in meta and bool(lines)
    return agg, lines, meta


def cuts_cli_read(cfg, binary_id, address, artifact_id, store):
    """Warm read: page an already-persisted decompilation by its pin."""
    env = cfg.cuts_env()
    runs, lines, offset, error = [], [], 0, None
    while offset is not None:
        run = run_measured([cfg.cuts, "read-decompilation", binary_id, address, artifact_id,
                            "--offset", str(offset), "--limit", str(PAGE), "--store", str(store)],
                           cpus=cfg.cpu, env=env, timeout=cfg.call_timeout_s)
        runs.append(run)
        if run["exit_code"] != 0 or run["timed_out"]:
            error = (run["stderr"] or run["stdout"])[:300]
            break
        page = json.loads(run["stdout"])
        lines += [row["text"] for row in page["lines"]]
        offset = page.get("next_offset")
    agg = combine(runs)
    agg["ok"] = agg["ok"] and error is None and bool(lines)
    return agg, lines, {"error": error} if error else {}


# ---------------------------------------------------------------- cuts, MCP

class Cuts Anything:
    def __init__(self, cfg, store, stderr_path=None):
        self.cfg = cfg
        self.started = time.perf_counter()
        self.mcp = Mcp([cfg.cuts_mcp, "--store", str(store), "--import-root", str(cfg.corpus),
                        "--jobs", "1", "--sweep-jobs", "1"],
                       env=cfg.cuts_env(), stderr_path=stderr_path, preexec_cpus=cfg.cpu)

    def call(self, tool, **arguments):
        payload, is_error, took = self.mcp.call(tool, _timeout=self.cfg.call_timeout_s, **arguments)
        if is_error:
            raise McpError(json.dumps(payload)[:400])
        return payload

    def import_artifact(self, name):
        return self.call("import_artifact", path=name)["binary_id"]

    def decompile(self, binary_id, address):
        """Durable route: analyze, decompile, read all pages. Returns (lines, meta)."""
        graph = self.call("analyze_function", binary_id=binary_id, address=address)
        dec = self.call("decompile_function", binary_id=binary_id, address=address,
                        graph_artifact_id=graph["artifact_id"])
        meta = {"graph_status": graph.get("status"), "status": dec.get("status"),
                "instruction_count": graph.get("instruction_count"),
                "block_count": graph.get("block_count"),
                "line_count": dec.get("line_count"), "coverage": dec.get("coverage"),
                "unknown_count": dec.get("unknown_count"),
                "graph_artifact_id": graph["artifact_id"], "artifact_id": dec["artifact_id"]}
        return self.read(binary_id, address, dec["artifact_id"]), meta

    def read(self, binary_id, address, artifact_id):
        lines, offset = [], 0
        while offset is not None:
            page = self.call("read_decompilation", binary_id=binary_id, address=address,
                             artifact_id=artifact_id, offset=offset, limit=PAGE)
            # A page whose metadata (the first page's library_types) does
            # not fit the default reply budget is read again with a larger
            # budget, as its message says (the reply's own fields grow with
            # the budget, so twice what it asks for, within the maximum).
            for _ in range(4):
                if page.get("error") != "reply_budget_too_small" or not page.get("required_bytes"):
                    break
                budget = min(2 * page["required_bytes"], page.get("maximum_reply_bytes") or 1 << 20)
                page = self.call("read_decompilation", binary_id=binary_id, address=address,
                                 artifact_id=artifact_id, offset=offset, limit=PAGE,
                                 max_reply_bytes=budget)
            lines += [row["text"] for row in page["lines"]]
            offset = page.get("next_offset")
        return lines

    def sweep_rows(self, binary_id, sweep_id):
        rows, offset = [], 0
        while offset is not None:
            page = self.call("read_sweep_page", binary_id=binary_id, sweep_id=sweep_id,
                             offset=offset, limit=PAGE)
            rows += page["entries"]
            offset = page.get("next_offset")
        return rows

    def close(self):
        return self.mcp.close()


# ---------------------------------------------------------------- Borer

FUNCTION_ROW = re.compile(r"^(0x[0-9a-f]+) (\d+) (\d+) (\d+) (\d+) (\d+) (\S+) (.*)$")


def borer_cli(cfg, env, *args, timeout=None):
    return run_measured([cfg.borer, *args], cpus=cfg.cpu, env=env,
                        timeout=timeout or cfg.call_timeout_s)


def borer_cli_decompile(cfg, env, path, address):
    run = borer_cli(cfg, env, "decompile", path, address, "full", "0", str(BORER_ALL))
    lines = run["stdout"].splitlines()
    agg = combine([run])
    agg["ok"] = agg["ok"] and borer_has_body(lines)
    return agg, lines, {} if agg["ok"] else {"error": (run["stderr"] or run["stdout"])[:300]}


def borer_has_body(lines):
    return any(line.strip() and not line.startswith(("//", "#")) for line in lines)


class Borer:
    def __init__(self, cfg, state, path, stderr_path=None):
        self.cfg = cfg
        self.started = time.perf_counter()
        self.mcp = Mcp([cfg.borer], env=cfg.borer_env(state), stderr_path=stderr_path,
                       preexec_cpus=cfg.cpu)
        self.summary = self.call("load_binary", _timeout=max(cfg.call_timeout_s, 600), path=str(path))

    def call(self, tool, _timeout=None, **arguments):
        payload, is_error, took = self.mcp.call(
            tool, _timeout=_timeout or self.cfg.call_timeout_s, **arguments)
        if is_error:
            raise McpError(str(payload)[:400])
        return payload

    def decompile(self, address):
        text = self.call("decompile", address=address, limit=BORER_ALL)
        return text.splitlines()

    def functions(self):
        """Every row of the default listing (import thunks and funclets left out)."""
        rows, offset, header = [], 0, ""
        while True:
            text = self.call("functions", limit=300, offset=offset, _timeout=600)
            got = 0
            for line in text.splitlines():
                if line.startswith("#"):
                    header = header or line
                    continue
                m = FUNCTION_ROW.match(line)
                if m:
                    got += 1
                    rows.append({"address": m.group(1), "size": int(m.group(2)),
                                 "blocks": int(m.group(3)), "instrs": int(m.group(4)),
                                 "callers": int(m.group(5)), "callees": int(m.group(6)),
                                 "src": m.group(7), "name": m.group(8)})
            if got < 300:
                return rows, header
            offset += got

    def close(self):
        return self.mcp.close()

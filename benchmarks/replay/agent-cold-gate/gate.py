"""Cold compact-MCP answer gate. Only authored arithmetic fixtures are produced."""

import argparse
import hashlib
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import statistics
import struct
import subprocess
import threading
import time

NAME = "cold_answer"
ENTRY = 0x140001010
RETURN_VALUE = 42
MOV = bytes.fromhex("b82a000000")
RET = bytes.fromhex("c3")
SOURCE_OFFSET = 0x210
FILE_NAME = "cold-answer.exe"
DENSE_STORES = 48
STORE_SIZE = 10


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_fixture(path, stores=0):
    """Generate a PE32+ with two exported leaf functions, without a toolchain."""
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    optional = 0x98
    for offset, fmt, value in (
        (0, "H", 0x20B), (16, "I", 0x1000), (20, "I", 0x1000),
        (24, "Q", 0x140000000), (32, "I", 0x1000), (36, "I", 0x200),
        (40, "H", 6), (48, "H", 6), (56, "I", 0x3000),
        (60, "I", 0x200), (68, "H", 3), (108, "I", 16),
        (112, "I", 0x2080), (116, "I", 0x90),
    ):
        struct.pack_into("<" + fmt, data, optional + offset, value)
    for i, (name, virtual_size, rva, raw, flags) in enumerate((
        (b".text", 0x200 if stores else 0x20, 0x1000, 0x200, 0x60000020),
        (b".rdata", 0x200, 0x2000, 0x400, 0x40000040),
    )):
        struct.pack_into(
            "<8sIIIIIIHHI", data, 0x188 + i * 40, name, virtual_size, rva,
            0x200, raw, 0, 0, 0, 0, flags,
        )
    data[0x200:0x206] = bytes.fromhex("b863000000c3")  # decoy and PE entry
    named = SOURCE_OFFSET
    for index in range(stores):
        data[named:named + 2] = b"\xc7\x81"  # MOV dword ptr [RCX+disp32], imm32
        struct.pack_into("<II", data, named + 2, index * 4, 0x01020304 + index)
        named += STORE_SIZE
    data[named:named + 6] = MOV + RET  # named target's return
    struct.pack_into("<IIIIIII", data, 0x48C, 0x20F8, 1, 2, 2, 0x20B0, 0x20C0, 0x20D0)
    struct.pack_into("<II", data, 0x4B0, 0x1010, 0x1000)
    struct.pack_into("<II", data, 0x4C0, 0x20E0, 0x20EC)
    struct.pack_into("<HH", data, 0x4D0, 0, 1)
    data[0x4E0:0x4E0 + len(b"cold_answer\0decoy\0")] = b"cold_answer\0decoy\0"
    data[0x4F8:0x4F8 + len(b"fixture.dll\0")] = b"fixture.dll\0"
    path.write_bytes(data)
    return digest(data)


def oracle(path, stores=0):
    """Map the target with the PE headers and decode its authored statements."""
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("expected an authored PE fixture")
    section_count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    base = struct.unpack_from("<Q", data, pe + 24 + 24)[0]
    rva = ENTRY - base
    for section in range(section_count):
        header = pe + 24 + optional_size + section * 40
        _extent, start, length, position = struct.unpack_from("<IIII", data, header + 8)
        flags = struct.unpack_from("<I", data, header + 36)[0]
        end = stores * STORE_SIZE
        if flags & 0x20000000 and start <= rva and rva + end + 6 <= start + length:
            offset = position + rva - start
            for index in range(stores):
                at = offset + index * STORE_SIZE
                if data[at:at + 2] != b"\xc7\x81" or struct.unpack_from("<II", data, at + 2) != (
                    index * 4, 0x01020304 + index
                ):
                    raise ValueError("fixture's store instruction changed")
            op = data[offset + end:offset + end + 6]
            if offset == SOURCE_OFFSET and op == MOV + RET:
                return struct.unpack_from("<I", op, 1)[0]
    raise ValueError("fixture's file-backed target bytes do not match the gate")


class Client:
    """Drive one owned stdio process with one bounded reader per session."""

    def __init__(self, command, stderr):
        self.proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
        )
        self.pending = Queue(maxsize=8)
        self.sequence = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            try:
                self.pending.put((json.loads(line), len(line)), timeout=1)
            except (ValueError, UnicodeDecodeError):
                self.pending.put(({"error": "invalid MCP JSON"}, len(line)), timeout=1)
                return
        self.pending.put((None, 0), timeout=1)

    def request(self, method, **params):
        notification = method == "notifications/initialized"
        data = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            self.sequence += 1
            data["id"] = self.sequence
        self.proc.stdin.write((json.dumps(data, separators=(",", ":")) + "\n").encode())
        self.proc.stdin.flush()
        if notification:
            return None, 0
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            try:
                message, size = self.pending.get(timeout=max(0, deadline - time.monotonic()))
            except Empty as error:
                raise RuntimeError(f"MCP response timed out for {method}") from error
            if message is None or "error" in message:
                raise RuntimeError(f"MCP did not return {method}: {message}")
            if message.get("id") == self.sequence:
                return message["result"], size
        raise RuntimeError(f"MCP response timed out for {method}")

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.reader.join(timeout=2)
        if not self.reader.is_alive():
            self.proc.stdout.close()

    def call(self, tool, **arguments):
        start = time.perf_counter_ns()
        result, size = self.request("tools/call", name=tool, arguments=arguments)
        elapsed = time.perf_counter_ns() - start
        if result.get("isError"):
            raise RuntimeError(f"{tool} returned an MCP error")
        payload = result.get("structuredContent")
        if payload is None:
            payload = json.loads(next(row["text"] for row in result["content"] if row["type"] == "text"))
        return payload, {"tool": tool, "wall_ms": elapsed / 1_000_000, "response_bytes": size}


def byte_rows(value):
    """Yield observed byte records from explicit instruction objects."""
    if isinstance(value, dict):
        if isinstance(value.get("address"), str) and isinstance(value.get("bytes"), str):
            yield int(value["address"], 16), bytes.fromhex(value["bytes"])
        for row in value.values():
            yield from byte_rows(row)
    elif isinstance(value, list):
        for row in value:
            yield from byte_rows(row)


def has_return(text, expected):
    return any(int(value, 0) == expected for value in re.findall(
        r"\breturn\s+(0[xX][0-9a-fA-F]+|[0-9]+)\s*;", text,
    ))


def run_trial(exe, path, work, route, stores, reply_budget):
    work.mkdir()
    store = work / "store"
    calls = []
    with (work / "stderr.log").open("wb") as stderr:
        start = time.perf_counter_ns()
        server = Client(
            [str(exe), "--store", str(store), "--import-root", str(path.parent), "--tools", "compact"],
            stderr,
        )

        def call(tool, **arguments):
            payload, record = server.call(tool, **arguments)
            calls.append(record)
            return payload

        try:
            server.request("initialize", protocolVersion="2025-03-26", capabilities={},
                           clientInfo={"name": "cuts-cold-agent-gate", "version": "1"})
            server.request("notifications/initialized")
            catalog, catalog_bytes = server.request("tools/list")
            names = {tool["name"] for tool in catalog["tools"]}
            if not {"decompile", "instructions_at", "discover_tools"} <= names:
                raise RuntimeError("benchmark requires the compact MCP catalog")
            evidence_options = {
                "inline": {"with_evidence": True},
                "compact": {"compact_evidence": True},
                "separate": {},
            }
            options = evidence_options[route]
            if reply_budget is not None:
                options["max_reply_bytes"] = reply_budget
            decompilation = call("decompile", path=path.name, name=NAME, **options)
            pages = [decompilation]
            offset = 0
            while pages[-1].get("next_call"):
                retry = pages[-1]["next_call"]
                arguments = retry.get("arguments", {})
                following = arguments.get("offset", 0)
                if len(pages) >= 64 or retry.get("tool") != "decompile" or following <= offset:
                    (work / "failed-payload.json").write_text(
                        json.dumps({"pages": pages}, indent=2), encoding="utf-8",
                    )
                    raise RuntimeError("decompile did not complete with a monotonic continuation")
                offset = following
                pages.append(call("decompile", **arguments))
            if route == "separate":
                evidence = call(
                    "instructions_at", binary_id=decompilation["binary_id"],
                    address=decompilation["address"], count=stores + 1,
                )
            else:
                evidence = pages
            wall = (time.perf_counter_ns() - start) / 1_000_000
        finally:
            server.close()

    expected = oracle(path, stores)
    original = path.read_bytes()
    expected_bytes = {(ENTRY + stores * STORE_SIZE, MOV)}
    for index in range(stores):
        at = index * STORE_SIZE
        expected_bytes.add((ENTRY + at, original[SOURCE_OFFSET + at:SOURCE_OFFSET + at + STORE_SIZE]))
    actual = set(byte_rows(evidence))
    lines = []
    for page in pages:
        if "pseudocode" in page:
            lines.extend(page["pseudocode"].splitlines())
        else:
            lines.extend(row["text"] for row in page.get("lines", []))
    pseudocode = "\n".join(lines)
    required_metadata = (
        decompilation.get("status") in {"complete", "partial"}
        and decompilation.get("function", {}).get("name") == NAME
        and int(decompilation.get("address", "0"), 16) == ENTRY
        and len(lines) == decompilation.get("decompilation", {}).get("line_count")
        and has_return(pseudocode, expected)
    )
    if not required_metadata or not expected_bytes <= actual:
        (work / "failed-payload.json").write_text(
            json.dumps({"pages": pages, "evidence": evidence}, indent=2),
            encoding="utf-8",
        )
        raise RuntimeError(f"{route} did not produce the sourced reference answer")
    return {
        "route": route, "correct": True, "spawn_to_answer_ms": wall,
        "catalog_tools": len(names), "catalog_bytes": catalog_bytes,
        "tool_calls": calls, "tool_response_bytes": sum(call["response_bytes"] for call in calls),
        "pseudocode_pages": len(pages), "pseudocode_sha256": digest(pseudocode.encode()),
        "qualified_instruction_rows": len(expected_bytes),
        "model_tokens": None,
    }


def scripted(exe, output, rounds, routes, stores, reply_budget):
    output.mkdir(parents=True, exist_ok=False)
    inputs = output / "inputs"
    inputs.mkdir()
    path = inputs / FILE_NAME
    checksum = write_fixture(path, stores)
    trials = []
    for index in range(rounds):
        rotated = routes[index % len(routes):] + routes[:index % len(routes)]
        for route in rotated:
            trial = run_trial(exe, path, output / f"{index + 1:02}-{route}", route, stores, reply_budget)
            trials.append({"round": index + 1, **trial})
    if len({row["pseudocode_sha256"] for row in trials}) != 1:
        raise RuntimeError("qualified tool routes disagree on retained pseudocode text")
    summary = {}
    for route in routes:
        rows = [row for row in trials if row["route"] == route]
        summary[route] = {
            "qualified_trials": len(rows),
            "median_spawn_to_answer_ms": statistics.median(row["spawn_to_answer_ms"] for row in rows),
            "median_tool_calls": statistics.median(len(row["tool_calls"]) for row in rows),
            "median_tool_response_bytes": statistics.median(row["tool_response_bytes"] for row in rows),
            "median_pseudocode_pages": statistics.median(row["pseudocode_pages"] for row in rows),
        }
    report = {
        "scope": "scripted MCP on an authored PE fixture; no model turn",
        "host": os.name, "server_sha256": digest(exe.read_bytes()), "input_sha256": checksum,
        "stores": stores, "reply_budget": reply_budget,
        "summary": summary, "trials": trials,
    }
    (output / "scripted.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cuts-mcp", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="must be a new directory")
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--with-compact-evidence", action="store_true",
                        help="also qualify the optional compact_evidence tool argument")
    parser.add_argument("--dense", action="store_true", help="use a fixture with 48 evidenced stores")
    parser.add_argument("--reply-budget", type=int, help="max_reply_bytes for each decompilation page")
    arguments = parser.parse_args()
    if not 1 <= arguments.rounds <= 100:
        parser.error("rounds must be between 1 and 100")
    routes = ("inline", "separate", "compact") if arguments.with_compact_evidence else ("inline", "separate")
    scripted(arguments.cuts_mcp.resolve(strict=True), arguments.output.resolve(), arguments.rounds,
             routes, DENSE_STORES if arguments.dense else 0, arguments.reply_budget)


if __name__ == "__main__":
    main()

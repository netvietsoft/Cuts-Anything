#!/usr/bin/env python3
"""Emulator against the native-replay harness's original runs.

For the native-replay sample of a binary (the fast gate's draw: seed, sample size and
inventory of a completed fast gate run), every sampled function's original machine code
runs in the harness exactly as `replay.replay_binary` runs it (same image, trapped entries,
exits, keeps, vectors, two executions per vector, set-aside rule). On every vector the
original completed on (`defined`), `zword emulate` (through `zword-mcp`'s
`emulate_function`, so the patches are not bounded by the command line) runs the same
function from the same initial state:

  * the 8 integer arguments of the vector (`args`, placed by the image's convention);
  * every other general register the harness seeds (`registers`), the stack pointer and
    return address excepted (the emulator has its own stack and return sentinel); the
    frame pointer, which the harness points 0x100 above its entry stack pointer, points
    0x100 above the emulator's; fs_base / gs_base at the harness's TLS block and TEB;
  * the four 16 KiB input buffers, the TEB/PEB (0x2000), the TLS block (0x11000) and the
    goroutine block (0x1000) at the harness's addresses with the harness's contents
    (`patches`; the TEB's stack bounds name the emulator's stack);
  * for the "controlled globals" vectors (5, 7): the harness's filled words of the
    image's writable memory as patches inside the emulator's image segments, when they
    fit the emulator's patch limits (64 patches, 1 MiB); else the vector is not compared;
  * the harness's call semantics: `max_depth 0`, `unknown_calls return:<call_return>`,
    built-in stubs off (the harness records memcpy & co. like any call), `NAME=stop` for
    the noreturn imports and `0xADDR=stop` for the noreturn functions the harness traps,
    `0xADDR=keep` for MSVC's stack-cookie check (its calls are left out of both sides,
    as replay.compare does).

Compared per vector: (1) the return register (rax / x0; xmm0 / v0 low 64 bits recorded
apart), (2) the calls (callee identity in order through replay.Names, and the integer
arguments the emulator reports), (3) the bytes changed in the harness's compared regions
(input buffers, the image's writable memory, the thread blocks). Stack addresses are
equivalent in both (the stacks differ); every other layout difference (import slots hold
the harness's trap addresses or the emulator's synthetic imports) is reported as a
difference with that cause, not hidden.

When the calls differ only because the harness traps an entry the emulator runs through
(an entry of the harness's list that zword's function index does not have), the vector is
run again with a stub at each such entry the original run called (run "B"); both runs are
in the results.

Usage (WSL, from any directory):
    taskset -c 7 python3 emu_replay.py --binary elf-x64-tar \
        --gate-out ~/zword-bench/b10-dataflow-results/fast-base \
        --zword-dir ~/zword-bench/b10-emu-head/target/release \
        --store ~/zword-bench/b10-emu-replay-store --work ~/zword-bench/b10-emu-replay-work \
        --cpu 7 [--seed 20261119] [--sample 100] [--functions 0x29660,...]
Writes results-<binary>.json beside this script (or --out)."""
import argparse
import collections
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPLAY = HERE.parents[2] / "replay"
sys.path.insert(0, str(REPLAY / "native-replay"))
sys.path.insert(0, str(REPLAY / "borer-compare"))

import layout as L  # noqa: E402
import replay as RP  # noqa: E402
import sample as S  # noqa: E402
from image import Image, sanitize  # noqa: E402
from mcpclient import Mcp, McpError  # noqa: E402

# The emulator's fixed regions (src/emulate/memory.rs).
STACK_TOP = 0x7FF0_0000_0000
EMU_STACK = 1 << 20  # default stack size
RETURN_SENTINEL = 0x7FFF_FFF0_0000
IMPORT_BASE = 0x7FFE_0000_0000
IMPORT_END = IMPORT_BASE + 65_536 * 16
MAX_PATCHES = 64
MAX_PATCH_BYTES = 1 << 20
MAX_STUBS = 256

TRAP_END = L.TRAP_BASE + L.TRAP_LIMIT
HARNESS_STACK = (L.STK_BASE, L.STK_BASE + L.STK_SIZE)
EMU_STACK_RANGE = (STACK_TOP - EMU_STACK, STACK_TOP + 0x1000)


def emu_entry_sp(abi):
    call_sp = STACK_TOP - 0x1000
    return call_sp - 8 if abi != L.ABI_A64 else call_sp


def in_range(value, bounds):
    return bounds[0] <= value < bounds[1]


# ------------------------------------------------------------------ the initial state
def thread_blocks():
    """(address, bytes) of the harness's TEB/PEB, TLS block and goroutine block as
    harness.c fills them, the TEB's stack bounds naming the emulator's stack."""
    teb = bytearray(0x2000)
    struct.pack_into("<Q", teb, 8, STACK_TOP)               # StackBase
    struct.pack_into("<Q", teb, 16, STACK_TOP - EMU_STACK)  # StackLimit
    struct.pack_into("<Q", teb, 48, L.TEB_BASE)             # Self
    struct.pack_into("<Q", teb, 96, L.TEB_BASE + 0x1000)    # ProcessEnvironmentBlock
    tls = bytearray(0x11000)
    struct.pack_into("<Q", tls, 0x10000, L.FS_BASE)
    struct.pack_into("<Q", tls, 0x10010, L.FS_BASE)
    struct.pack_into("<Q", tls, 0x10028, 0x2F8A3C4D5E6F7000)  # stack guard
    return [(L.TEB_BASE, bytes(teb)), (L.TLS_BASE, bytes(tls)), (L.G_BASE, bytes(0x1000))]


def base_patches(vector):
    out = []
    for i in range(L.BUF_COUNT):
        out.append((L.buffer_address(i, 0), vector["buffers"][i * L.BUF_SIZE:(i + 1) * L.BUF_SIZE]))
    return out + thread_blocks()


def harness_fill(image):
    """The image's writable memory as the harness holds it for a controlled-globals
    vector: {address: bytes of the region after the fill} per writable image region."""
    out = {}
    for addr, size, prot, blob in image.regions():
        if not prot & 2 or addr == L.DATA_IMPORT_BASE:
            continue
        blob = bytearray(blob)
        filled = set()
        for i in range(size // 8):
            if not struct.unpack_from("<Q", blob, 8 * i)[0]:
                struct.pack_into("<Q", blob, 8 * i,
                                 L.BUF_BASE + (i % L.BUF_COUNT) * L.BUF_SLOT + L.BUF_DATA + 0x100 + (i * 8) % 0x1000)
                filled.add(i)
        out[addr] = (bytes(blob), filled)
    return out


def fill_patches(image, segments, budget_patches, budget_bytes):
    """Patches that give the emulator's image segments the harness's filled words: runs of
    filled words, merged across gaps (whose words then carry the harness's bytes: import
    slots hold its trap addresses) until they fit the budget. None when they do not."""
    words = []  # (address, 8 bytes) of every filled word inside an emulator segment
    for addr, (blob, filled) in harness_fill(image).items():
        for i in sorted(filled):
            a = addr + 8 * i
            seg = next((s for s in segments if s[0] <= a and a + 8 <= s[1]), None)
            if seg:
                words.append((a, seg, blob[8 * i:8 * i + 8]))
    if not words:
        return [], 0
    regions = {a: blob for a, (blob, _) in harness_fill(image).items()}

    def harness_bytes(a, n):
        for base, blob in regions.items():
            if base <= a and a + n <= base + len(blob):
                return blob[a - base:a - base + n]
        return None

    for gap in (8, 64, 512, 4096, 1 << 16, 1 << 20, 1 << 30):
        runs = []
        for a, seg, _ in words:
            if runs and runs[-1][2] == seg and a - runs[-1][1] <= gap:
                runs[-1][1] = a + 8
            else:
                runs.append([a, a + 8, seg])
        size = sum(e - s for s, e, _ in runs)
        if len(runs) <= budget_patches:
            if size > budget_bytes:
                return None, size
            return [(s, harness_bytes(s, e - s)) for s, e, _ in runs], size
    return None, None


def request_for(abi, entry, vector, extra_patches, stubs, max_instructions):
    regs = RP.entry_registers(abi, entry, vector["args"])
    registers = {}
    if abi == L.ABI_A64:
        for i, name in enumerate(L.A64_REGS):
            if name in L.ARGS[abi] or name in ("x30", "sp"):
                continue
            registers[name] = regs[i]
        registers["x29"] = emu_entry_sp(abi) + 0x100
        registers["tpidr_el0"] = 0
        registers["tpidrro_el0"] = 0
    else:
        for i, name in enumerate(L.X64_REGS):
            if name in L.ARGS[abi] or name == "rsp":
                continue
            registers[name] = regs[i]
        registers["rbp"] = emu_entry_sp(abi) + 0x100
        registers["fs_base"] = regs[33]
        registers["gs_base"] = regs[34]
    patches = base_patches(vector) + list(extra_patches)
    return {
        "args": [hex(a) for a in vector["args"]],
        "registers": {k: hex(v) for k, v in registers.items()},
        "patches": [f"{a:#x}={b.hex()}" for a, b in patches],
        "stubs": stubs,
        "builtin_stubs": False,
        "unknown_calls": f"return:{vector['call_return']:#x}",
        "max_depth": 0,
        "max_instructions": max_instructions,
        "detail": "full",
        "limit": 64,
    }, dict(patches)


class Emulator:
    def __init__(self, zword_dir, store, cpu, err):
        self.argv = [str(Path(zword_dir) / "zword-mcp"), "--store", str(store), "--jobs", "1", "--sweep-jobs", "1"]
        self.cpu, self.err = cpu, err
        self.mcp = None

    def call(self, **arguments):
        for attempt in range(2):
            if self.mcp is None:
                self.mcp = Mcp(self.argv, stderr_path=self.err, preexec_cpus=self.cpu)
            try:
                payload, is_error, took = self.mcp.call("emulate_function", _timeout=600, **arguments)
                return payload, is_error, took
            except McpError as error:
                try:
                    self.mcp.close()
                except Exception:  # noqa: BLE001
                    pass
                self.mcp = None
                if attempt:
                    return {"error": str(error)}, True, None

    def run(self, binary_id, address, request):
        """Every page of memory_written; the first page's answer with all ranges."""
        seconds, offset, ranges, first = 0.0, 0, [], None
        while True:
            payload, is_error, took = self.call(binary_id=binary_id, address=address, offset=offset, **request)
            seconds += took or 0
            if is_error or not isinstance(payload, dict) or "memory_written" not in payload:
                return {"request_error": payload if isinstance(payload, (dict, str)) else str(payload)}, seconds
            first = first or payload
            ranges += payload["memory_written"]["ranges"]
            offset = payload["memory_written"].get("next_offset")
            if offset is None:
                break
        first["memory_written"]["ranges"] = ranges
        return first, seconds

    def close(self):
        if self.mcp:
            self.mcp.close()


# ------------------------------------------------------------------ comparison
class Context:
    def __init__(self, image, names, inventory, entry, extent, patches_set, transparent, zword_starts):
        self.image, self.names, self.inventory = image, names, inventory
        self.entry, self.extent = entry, extent
        self.patches_set, self.transparent, self.zword_starts = patches_set, transparent, zword_starts
        self.import_by_sanitized = {}
        for name in image.trap_of_name:
            self.import_by_sanitized.setdefault(sanitize(name.split("@")[0]), name)

    def emu_import_identity(self, name):
        if not name:
            return "import:?"
        bare = name.split("@")[0]
        if "!" in bare:
            bare = bare.split("!", 1)[1]
        s = sanitize(bare)
        raw = self.import_by_sanitized.get(s) or self.names.imports.get(s)
        if raw is None and s.startswith("_"):
            raw = self.names.imports.get(s[1:])
        return "import:" + self.names._bare(raw or bare)

    def emu_identity(self, row):
        """(identity, alternative identity or None, notes)."""
        target = int(row["target"], 16)
        name = row.get("name")
        if IMPORT_BASE <= target < IMPORT_END:
            return self.emu_import_identity(name), None
        ident = self.names.of_address(target)
        alt = None
        if name and isinstance(ident, str) and ident.startswith("fn:"):
            alt = self.emu_import_identity(name)  # an ELF import the image defines (self-bound)
        return ident, alt


LOW48 = (1 << 48) - 1
# What the harness's import trap page holds (int3 / brk #0 words): a value read through an
# import's address. The emulator's synthetic import is 16 zero bytes.
TRAP_FILL_WORDS = (0xCCCCCCCCCCCCCCCC, 0xD4200000D4200000)


def value_agrees(native, emu):
    """(agree, cause) for one native (canon, raw) and an emulator value."""
    canon, raw = native
    if raw == emu:
        return True, None
    if canon == "stk" and in_range(emu, EMU_STACK_RANGE):
        return True, "stack"
    if raw == L.TRAP_BASE and emu == RETURN_SENTINEL:
        return True, "return_address"
    if L.TRAP_BASE < raw < TRAP_END and IMPORT_BASE <= emu < IMPORT_END:
        return False, "layout_import_address"
    if L.DATA_IMPORT_BASE <= raw < L.DATA_IMPORT_BASE + 0x100000 and IMPORT_BASE <= emu < IMPORT_END:
        return False, "layout_data_import"
    if raw >> 48 and not emu >> 48 and (raw & LOW48) == emu:
        return False, "pointer_auth_signature"
    if raw in TRAP_FILL_WORDS and emu == 0:
        return False, "layout_import_cell_contents"
    if (raw & 0xFFFFFFFF) == (emu & 0xFFFFFFFF):
        return False, "upper_32_bits_differ"
    return False, None


def stack_offset(native_raw, emu):
    return (native_raw - L.STK_ENTRY) - (emu - emu_entry_sp_global[0])


emu_entry_sp_global = [0]


def compare_vector(ctx, native, emu, initial, image_initial):
    """Differences of one vector: list of {aspect, detail, cause}; and per-aspect verdicts."""
    diffs, notes = [], collections.Counter()
    stop = emu.get("stop") or {}
    reason = stop.get("reason")
    rows = (emu.get("calls") or {}).get("rows") or []
    stub_stop = any(r.get("kind") == "stub_stop" for r in rows)
    emu_status = "ok" if reason == "returned" else ("exit" if reason == "stopped_at_call" and stub_stop else None)
    verdict = {"outcome": None, "return": None, "calls": None, "arguments": None, "memory": None}
    if emu_status is None:
        cause = f"emulator_stop:{reason}"
        detail = {k: stop.get(k) for k in ("at", "instruction", "bytes", "why", "address", "access", "region", "lift_status")
                  if stop.get(k) is not None}
        row = {"aspect": "outcome", "cause": cause, "detail": detail}
        # A stop after the run left the function the way the original did not (it ran into
        # the next function's entry, which the original records as a call): that is why.
        nev = [(ctx.names.of_address(int(t, 16)), t, args) for t, n, args in native["events"]]
        eev = [ctx.emu_identity(r) + (r,) for r in rows]
        before = classify_calls(ctx, nev, eev)
        stopped_at = int(stop.get("at") or "0x0", 16)
        if not (ctx.entry <= stopped_at < ctx.extent) and before in ("emulator_branch_to_next_instruction_function_start_not_a_tail_call",
                      "harness_traps_fall_through_into_next_function_start"):
            row["cause"], row["cause_source"] = before, f"the emulator then stopped: {cause}"
        diffs.append(row)
        verdict["outcome"] = "emulator_stopped"
        return diffs, verdict, notes
    verdict["outcome"] = "agree" if emu_status == native["status"] else "differ"
    if emu_status != native["status"]:
        diffs.append({"aspect": "outcome", "cause": None,
                      "detail": f"native {native['status']}, emulator {emu_status} ({reason})"})

    # (2) calls
    nev = [(ctx.names.of_address(int(t, 16)), t, args) for t, n, args in native["events"]]
    eev = []
    for r in rows:
        ident, alt = ctx.emu_identity(r)
        eev.append((ident, alt, r))
    nev = [e for e in nev if not (isinstance(e[0], str) and e[0] in ctx.transparent)]
    eev = [e for e in eev if not (isinstance(e[0], str) and e[0] in ctx.transparent)]

    def same(n, e):
        if n[0] == e[0]:
            return True
        if e[1] is not None and n[0] == e[1]:
            notes["self_bound_import"] += 1
            return True
        return False

    calls_same = len(nev) == len(eev) and all(same(n, e) for n, e in zip(nev, eev))
    verdict["calls"] = "agree" if calls_same else "differ"
    if not calls_same:
        diffs.append({"aspect": "calls", "cause": classify_calls(ctx, nev, eev),
                      "detail": {"native": [str(e[0]) for e in nev][:12],
                                 "emulator": [f"{e[0]}{' (tail)' if e[2].get('tail_call') else ''} @{e[2]['at']}"
                                              for e in eev][:12],
                                 "native_count": len(nev), "emulator_count": len(eev)}})
    arg_ok = True
    for i, (n, e) in enumerate(zip(nev, eev)):
        if not same(n, e):
            break
        values = [int(v, 16) for v in e[2]["arguments"]]
        for j, v in enumerate(values):
            if j >= len(n[2]):
                break
            ok, cause = value_agrees(n[2][j], v)
            if cause == "stack":
                notes["stack_pointer_argument"] += 1
                if stack_offset(n[2][j][1], v):
                    notes["stack_pointer_argument_offset_differs"] += 1
            if not ok:
                arg_ok = False
                diffs.append({"aspect": "arguments", "cause": cause,
                              "detail": f"call {i} {n[0]} at {e[2]['at']} arg {j + 1}: native {n[2][j][0]} "
                                        f"({n[2][j][1]:#x}), emulator {v:#x}"})
    verdict["arguments"] = "agree" if arg_ok else "differ"

    # (1) return
    if native["status"] == "ok" and emu_status == "ok":
        ret = emu.get("return") or {}
        key, vkey = ("x0", "v0_low64") if "x0" in ret else ("rax", "xmm0_low64")
        evalue = int(ret[key], 16)
        ok, cause = value_agrees(("stk" if in_range(native["ret"][0], HARNESS_STACK) else "", native["ret"][0]), evalue)
        if cause == "stack":
            notes["stack_pointer_return"] += 1
        verdict["return"] = "agree" if ok else "differ"
        if not ok:
            diffs.append({"aspect": "return", "cause": cause,
                          "detail": f"native {native['ret'][0]:#x}, emulator {evalue:#x}"})
        fvalue = int(ret.get(vkey, "0x0"), 16)
        verdict["float_return_low64"] = "agree" if fvalue == native["ret"][1] else "differ"
        if fvalue != native["ret"][1]:
            notes["float_return_differs"] += 1
            diffs.append({"aspect": "float_return", "cause": None,
                          "detail": f"native {native['ret'][1]:#x}, emulator {fvalue:#x}"})
    else:
        verdict["return"] = "n/a"

    # (3) memory
    mem_diffs, mem_verdict = compare_memory(native, emu, initial, image_initial, notes)
    verdict["memory"] = mem_verdict
    diffs += mem_diffs
    return diffs, verdict, notes


def classify_calls(ctx, nev, eev):
    """The cause of a call-sequence difference where the data say it."""
    nset = [e[0] for e in nev]
    eset = [e[0] for e in eev] + [e[1] for e in eev if e[1]]
    for e in eev:
        t = int(e[2]["target"], 16)
        if ctx.entry <= t < ctx.extent and e[0] not in nset:
            return "emulator_call_inside_harness_extent"
        if ctx.image.jumps_through_rax(t):
            return "cfg_dispatch_trampoline"
    for n in nev:
        if n[0] in eset or not (isinstance(n[0], str) and n[0].startswith("fn:")):
            continue
        t = int(n[1], 16)
        if t in ctx.patches_set and t not in ctx.zword_starts:
            return "harness_trapped_entry_not_in_zword_index"
        if t in ctx.zword_starts and ctx.entry < t and t >= ctx.extent:
            # The original arrived at the next function's entry without a call: through
            # a branch to the next instruction, or by running off its end.
            return ("emulator_branch_to_next_instruction_function_start_not_a_tail_call"
                    if branches_to_next(ctx.image, t) else "harness_traps_fall_through_into_next_function_start")
    return None


def branches_to_next(image, target):
    """Whether the instruction before `target` is a jump to `target` (the next instruction)."""
    if image.arch == "aarch64":
        return image.read(target - 4, 4) == struct.pack("<I", 0x14000001)
    return image.read(target - 5, 5) == b"\xe9\0\0\0\0" or image.read(target - 2, 2) == b"\xeb\0"


def initial_byte(a, initial, image_initial):
    for base, blob in initial.items():
        if base <= a < base + len(blob):
            return blob[a - base]
    b = image_initial(a)
    return b if b is not None else 0


def compare_memory(native, emu, initial, image_initial, notes):
    diffs = []
    ncount = native["summary"][0] if native.get("summary") else len(native["diffs"])
    nchanged = dict(native["diffs"])
    ntrunc = ncount > len(nchanged)
    echanged, etrunc, other_regions = {}, False, collections.Counter()
    for r in emu["memory_written"]["ranges"]:
        region = r.get("region") or ""
        if region == "stack":
            continue
        a0 = int(r["address"], 16)
        data = bytes.fromhex(r["bytes"])
        if r.get("truncated") or len(data) < r["length"]:
            etrunc = True
        if region.startswith(("thread block", "process block", "heap", "synthetic imports")):
            other_regions[region.split(" ")[0] + " " + region.split(" ")[1] if " " in region else region] += len(data)
        for k, v in enumerate(data):
            a = a0 + k
            if v != initial_byte(a, initial, image_initial):
                echanged[a] = v
    if other_regions:
        notes.update({f"emulator_wrote_{k.replace(' ', '_')}": v for k, v in other_regions.items()})
    keys = set(nchanged) | set(echanged)
    if ntrunc:
        last = max(nchanged) if nchanged else 0
        keys = {a for a in keys if a <= last}
    bad = sorted(a for a in keys if nchanged.get(a) != echanged.get(a))
    # Word-level layout equivalences: a stored stack pointer, return address or import.
    explained = collections.Counter()
    unexplained = []
    seen_words = {}
    for a in bad:
        w = a & ~7
        if w not in seen_words:
            nword = bytes(nchanged.get(w + i, initial_byte(w + i, initial, image_initial)) for i in range(8))
            eword = bytes(echanged.get(w + i, initial_byte(w + i, initial, image_initial)) for i in range(8))
            nv, ev = struct.unpack("<Q", nword)[0], struct.unpack("<Q", eword)[0]
            if HARNESS_STACK[0] <= nv <= HARNESS_STACK[1] and in_range(ev, EMU_STACK_RANGE):
                # A stack address or the stack's end (the TEB's StackBase, which the
                # patched TEB gives as the emulator's stack top).
                cause = "stack"
                if stack_offset(nv, ev):
                    notes["stack_pointer_stored_offset_differs"] += 1
            elif nv == L.TRAP_BASE and ev == RETURN_SENTINEL:
                cause = "return_address"
            elif L.TRAP_BASE < nv < TRAP_END and IMPORT_BASE <= ev < IMPORT_END:
                cause = "layout_import_address"
            elif nv >> 48 and not ev >> 48 and (nv & LOW48) == ev:
                cause = "pointer_auth_signature"
            else:
                cause = None
            seen_words[w] = (cause, nv, ev)
        cause = seen_words[w][0]
        if cause in ("stack", "return_address"):
            notes[f"{cause}_stored"] += 1
            continue
        if cause:
            explained[cause] += 1
        else:
            unexplained.append(a)
    if ntrunc:
        notes["native_diff_list_truncated"] += 1
    verdict = "agree"
    for cause, count in explained.items():
        w = next(w for w, v in seen_words.items() if v[0] == cause)
        diffs.append({"aspect": "memory", "cause": cause,
                      "detail": f"{count} bytes, e.g. word {w:#x}: native {seen_words[w][1]:#x}, emulator {seen_words[w][2]:#x}"})
        verdict = "differ"
    if unexplained:
        verdict = "differ"
        sample_rows = [f"{a:#x}: native {nchanged[a]:#04x}" if a in nchanged else f"{a:#x}: native unchanged" for a in unexplained[:6]]
        sample_rows = [f"{row}, emulator {echanged[a]:#04x}" if a in echanged else f"{row}, emulator unchanged"
                       for row, a in zip(sample_rows, unexplained[:6])]
        diffs.append({"aspect": "memory", "cause": "emulator_output_truncated" if etrunc else None,
                      "detail": {"bytes": len(unexplained), "native_changed": ncount, "emulator_changed": len(echanged),
                                 "first": sample_rows}})
    if ntrunc and len(echanged) != ncount and not unexplained:
        verdict = "differ"
        diffs.append({"aspect": "memory", "cause": None,
                      "detail": f"native changed {ncount} bytes (list truncated), emulator {len(echanged)}"})
    return diffs, verdict


# Causes found by reading the code (SUMMARY.md, "Differences"): applied only to a difference
# the rules above leave without a cause, and marked as manual.
MANUAL = {
    ("elf-x64-tar", "0x470f0"): (
        "layout_data_import_not_filled: argp_usage loads rsi through the GOT slot 0x67ff8 (a data "
        "import). The harness gives a data import a 0x100-byte cell in its writable data-import region, "
        "whose zero words it fills on the controlled-globals vectors; the emulator's synthetic import is "
        "16 zero bytes at the emulator's own address, which the fill patches do not reach"),
    ("macho-arm64-BootabilityBrain", "0x24a258"): (
        "initial_flags: `b.ne` at 0x24a32c reads NZCV after the recorded (not run) call to "
        "OUTLINED_FUNCTION_3, the stack-cookie compare. The harness leaves NZCV as its own code left it "
        "before jumping to the function (Z set: not taken); the emulator starts NZCV clear and has no "
        "option to set it, so it takes the __stack_chk_fail path"),
}


def explain(diffs, binary, address):
    """Gives a difference the rules leave without a cause the cause the code shows (MANUAL), or
    marks it as a consequence of the vector's call or outcome difference whose cause is known."""
    manual = MANUAL.get((binary, address))
    primary = next((d["cause"] for d in diffs if d["aspect"] in ("calls", "outcome") and d["cause"]), None)
    for d in diffs:
        if d["cause"] is not None:
            continue
        if manual:
            d["cause"], d["cause_source"] = manual.split(":", 1)[0], "manual: " + manual.split(":", 1)[1].strip()
        elif primary and d["aspect"] in ("return", "memory", "outcome", "arguments", "float_return"):
            d["cause"], d["cause_source"] = primary, "consequence of the call difference in this vector"


# ------------------------------------------------------------------ driver
def segments_of(zword, path):
    out = subprocess.run([zword, "inspect", "--limit", "1000", path], capture_output=True, text=True).stdout
    info = json.loads(out)
    segs = []
    for s in info["image"]["segments"]:
        if s.get("readable") and s.get("memory_size"):
            segs.append((int(s["address"], 16), int(s["address"], 16) + s["memory_size"], bool(s.get("writable")),
                         s.get("name")))
    return sorted(segs)


def import_id(zword, store, path):
    out = subprocess.run([zword, "import", "--store", str(store), path], capture_output=True, text=True).stdout
    return json.loads(out)["binary_id"]


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--binary", required=True)
    p.add_argument("--gate-out", required=True, help="a completed fast gate run's output (raw/inventory, raw/m5-native)")
    p.add_argument("--corpus", default=os.path.expanduser("~/zword-bench/corpus"))
    p.add_argument("--zword-dir", required=True)
    p.add_argument("--store", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--out", default=str(HERE))
    p.add_argument("--cpu", default="7")
    p.add_argument("--seed", type=int, default=20261119)
    p.add_argument("--sample", type=int, default=100)
    p.add_argument("--max-instructions", type=int, default=20_000_000)
    p.add_argument("--functions", default="")
    p.add_argument("--negative-control", action="store_true",
                   help="feed the emulator the NEXT vector's inputs (k+1 mod 8) and compare with vector k's "
                        "original run: a check that the comparison detects differences (results-control-*.json)")
    o = p.parse_args()
    os.environ.setdefault("QEMU_AARCH64", os.path.expanduser("~/zword-bench/tools/qemu-aarch64"))
    name = o.binary
    path = str(Path(o.corpus) / name)
    work = Path(o.work) / name
    work.mkdir(parents=True, exist_ok=True)
    zword = str(Path(o.zword_dir) / "zword")
    started = time.monotonic()

    class Cfg:
        out = Path(o.gate_out)
    image = Image(path)
    arch, abi = image.arch, image.abi
    image_file = work / "image.bin"
    image.write_image(image_file)
    picked, rule, inventory = S.draw(Cfg, image, name, o.sample, o.seed)
    gate_record = {}
    gate_file = Path(o.gate_out) / "raw" / "m5-native" / f"{name}.json"
    if gate_file.exists():
        gate = json.loads(gate_file.read_text())
        if gate.get("sample_rule", {}).get("seed") == f"native-replay:{o.seed}:{name}":
            gate_record = {f["address"]: f for f in gate["functions"]}
    if o.functions:
        picked = [a for a in picked if a in o.functions.split(",")]
    names = RP.Names(image, inventory)
    tc = RP.Toolchain(work, o.cpu)
    conditions = tc.launch()
    tc.harness(arch)
    borer_rows = {r["address"]: r for r in inventory["borer"]}
    zword_starts = {int(a, 16) for a in inventory["zword"]}
    known = set(image.starts) | zword_starts | {int(a, 16) for a in borer_rows} | set(image.plt_entries())
    noreturn_imports = [addr for addr, n in image.traps.items() if names._bare(n) in RP.NORETURN]
    noreturn_fns = {addr for addr, n in image.symbols.items()
                    if sanitize(n.lstrip("_")) in RP.NORETURN or sanitize(n) in RP.NORETURN}
    for r in inventory["borer"]:
        if sanitize(r.get("name") or "") in RP.NORETURN:
            noreturn_fns.add(int(r["address"], 16))
    common = sorted(zword_starts & {int(a, 16) for a in borer_rows})
    segments = segments_of(zword, path)
    binary_id = import_id(zword, o.store, path)
    emu_entry_sp_global[0] = emu_entry_sp(abi)
    image_cache = {}

    def image_initial(a):
        page = a & ~0xFFF
        if page not in image_cache:
            image_cache[page] = image.read(page, 0x1000)
        blob = image_cache[page]
        return blob[a - page] if blob else None

    # Controlled-globals patches (vectors 5 and 7), once per binary.
    writable_segments = [(s, e) for s, e, w, _ in segments if w]
    base_bytes = 4 * L.BUF_SIZE + 0x2000 + 0x11000 + 0x1000
    fill, fill_size = fill_patches(image, writable_segments, MAX_PATCHES - 7, MAX_PATCH_BYTES - base_bytes)
    fill_note = (f"{len(fill)} patches, {fill_size} bytes" if fill is not None else
                 f"does not fit the emulator's patch limits (64 patches, 1 MiB with the 144 KiB of buffers and "
                 f"thread blocks): {fill_size} bytes of filled words")
    emulator = Emulator(o.zword_dir, o.store, o.cpu, str(work / "mcp.err"))
    functions = []
    for address in picked:
        entry = int(address, 16)
        extent = RP.function_extent(image, entry, common)
        patches = sorted(a for a in known if not (entry <= a < extent) and image.in_code(a)
                         and not image.jumps_through_rax(a))
        exits = sorted(set(noreturn_imports) | {a for a in noreturn_fns if a in patches})
        keeps = sorted(a for a in patches if image.preserves_result(a))
        transparent = frozenset(names.of_address(a) for a in keeps)
        vectors = RP.make_vectors(abi, entry, o.seed)
        system_call = image.has_system_call(entry, max(extent, entry + (borer_rows.get(address, {}).get("size") or 0x400)))
        fdir = work / address
        fdir.mkdir(exist_ok=True)
        run_files = []
        for k, v in enumerate(vectors):
            run_files.append(fdir / f"native-{k}.run")
            RP.write_run(run_files[-1], abi, entry, False, v, patches, exits, keeps, conditions["cpu_ms"])
        t0 = time.monotonic()
        native, defined, set_aside, _ = RP.original_run(tc, arch, image_file, run_files, system_call)
        native_seconds = time.monotonic() - t0
        for f in run_files:
            f.unlink()
        try:
            fdir.rmdir()
        except OSError:
            pass
        record = {"address": address, "extent": extent - entry, "trapped_entries": len(patches),
                  "native": dict(collections.Counter(r["status"] for r in native)),
                  "native_defined_vectors": defined, "native_seconds": round(native_seconds, 2)}
        if set_aside:
            record["native_set_aside"] = {str(k): v for k, v in set_aside.items()}
        gate = gate_record.get(address)
        if gate is not None and gate.get("native_defined_vectors") != defined:
            record["gate_defined_vectors_differ"] = gate.get("native_defined_vectors")
        stubs = []
        for a in exits:
            if a in image.traps:
                stubs.append(f"{image.traps[a]}=stop")
                if image.kind == "macho" and image.traps[a].startswith("_"):
                    # zword names a Mach-O import without the symbol's leading underscore and
                    # the emulator strips one more from the name it compares, so a stub named
                    # as the symbol (___stack_chk_fail) never matches (SUMMARY.md, limitations).
                    stubs.append(f"{image.traps[a][1:]}=stop")
            else:
                stubs.append(f"{a:#x}=stop")
        stubs += [f"{a:#x}=keep" for a in keeps]
        stubs = stubs[:MAX_STUBS]
        ctx = Context(image, names, inventory, entry, extent, set(patches), transparent, zword_starts)
        vrows = []
        for k in defined:
            v = vectors[k]
            row = {"vector": k, "call_return": hex(v["call_return"])}
            nat = native[k]
            row["native"] = {"status": nat["status"], "ret": [hex(x) for x in nat["ret"]] if nat.get("ret") else None,
                             "calls": [str(names.of_address(int(t, 16))) for t, _, _ in nat["events"]][:32],
                             "call_count": len(nat["events"]),
                             "changed_bytes": nat["summary"][0] if nat.get("summary") else None}
            extra = []
            if k in RP.GLOBAL_FILL:
                if fill is None:
                    row["result"] = "not_compared"
                    row["why"] = "controlled-globals vector: the harness's filled words " + fill_note
                    vrows.append(row)
                    continue
                extra = fill
                row["global_fill"] = fill_note
            if o.negative_control:
                v = vectors[(k + 1) % len(vectors)]
            request, initial = request_for(abi, entry, v, extra, stubs, o.max_instructions)
            emu, seconds = emulator.run(binary_id, address, request)
            row["emulator_seconds"] = round(seconds, 3)
            if "request_error" in emu:
                row["result"] = "request_error"
                row["error"] = str(emu["request_error"])[:600]
                vrows.append(row)
                continue
            row["emulator"] = summarize_emu(emu, ctx)
            # `initial` holds every patch, the filled words of a controlled-globals vector
            # included: they are the initial bytes there, as in the harness's snapshot.
            diffs, verdict, notes = compare_vector(ctx, nat, emu, initial, image_initial)
            explain(diffs, name, address)
            row["verdict"] = verdict
            row["differences"] = diffs
            if notes:
                row["notes"] = dict(notes)
            # Run B: give the emulator the harness's trapped entries the original run called.
            if verdict.get("calls") == "differ":
                eids = {str(e) for e in row["emulator"]["call_identities"]}
                more = sorted({int(t, 16) for t, _, _ in nat["events"]
                               if int(t, 16) in ctx.patches_set and str(names.of_address(int(t, 16))) not in eids})
                if more:
                    stubs_b = (stubs + [f"{a:#x}={v['call_return']:#x}" for a in more])[:MAX_STUBS]
                    request_b, _ = request_for(abi, entry, v, extra, stubs_b, o.max_instructions)
                    emu_b, _ = emulator.run(binary_id, address, request_b)
                    if "request_error" not in emu_b:
                        diffs_b, verdict_b, notes_b = compare_vector(ctx, nat, emu_b, initial, image_initial)
                        explain(diffs_b, name, address)
                        row["run_b"] = {"stubs_added": [hex(a) for a in more], "emulator": summarize_emu(emu_b, ctx),
                                        "verdict": verdict_b, "differences": diffs_b}
            row["result"] = result_of(verdict)
            vrows.append(row)
        record["vectors"] = vrows
        functions.append(record)
        print(f"{name} {address} defined={defined} " +
              " ".join(f"{r['vector']}:{r['result']}" for r in vrows), flush=True)
    emulator.close()
    out = {"binary": name, "arch": arch, "abi": {1: "microsoft_x64", 2: "sysv_amd64", 3: "aapcs64"}[abi],
           "binary_id": binary_id, "sample_rule": rule, "seed": o.seed, "sample_size": o.sample,
           "gate_out": o.gate_out, "zword": o.zword_dir, "max_instructions": o.max_instructions,
           "original_runs": conditions, "controlled_globals": fill_note, "emulator_segments":
               [[hex(s), hex(e), w, n] for s, e, w, n in segments],
           "seconds": round(time.monotonic() - started, 1), "functions": functions}
    Path(o.out).mkdir(parents=True, exist_ok=True)
    out["negative_control"] = o.negative_control
    (Path(o.out) / f"results-{'control-' if o.negative_control else ''}{name}.json").write_text(json.dumps(out, indent=1))


def summarize_emu(emu, ctx):
    stop = emu.get("stop") or {}
    rows = (emu.get("calls") or {}).get("rows") or []
    out = {"status": emu.get("status"), "stop": {k: stop.get(k) for k in
                                                ("reason", "at", "instruction", "bytes", "why", "address", "access",
                                                 "region", "name", "target") if stop.get(k) is not None},
           "instructions": emu.get("instructions"),
           "call_identities": [str(ctx.emu_identity(r)[0]) for r in rows][:32],
           "call_count": (emu.get("calls") or {}).get("total"),
           "written_ranges": (emu.get("memory_written") or {}).get("total_ranges"),
           "partial_reasons": emu.get("partial_reasons")}
    if emu.get("return"):
        r = emu["return"]
        out["return"] = r.get("rax") or r.get("x0")
    kinds = collections.Counter(r.get("kind") for r in rows)
    out["call_kinds"] = dict(kinds)
    return out


def result_of(verdict):
    if verdict.get("outcome") == "emulator_stopped":
        return "emulator_stopped"
    good = all(verdict.get(k) in ("agree", "n/a") for k in ("outcome", "return", "calls", "arguments", "memory"))
    return "agree" if good else "differ"


if __name__ == "__main__":
    main()

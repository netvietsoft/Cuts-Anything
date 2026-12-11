#!/usr/bin/env python3
"""Run the hand-written examples (examples.c) through `zword emulate` and
compare each answer with the value computed here by an independent Python
reference (zlib, base64, plain arithmetic). On an x86-64 host the x86-64 ELF
build is also run natively through ctypes as a second oracle.

usage: check_examples.py ZWORD STORE OUT.json LIB...
"""
import base64
import ctypes
import os
import json
import platform
import subprocess
import sys
import time
import zlib


def rolling(text):
    key, out = 0x5A, bytearray()
    for byte in text:
        out.append(byte ^ key)
        key = (key * 33 + 7) & 0xFF
    return bytes(out)


def fnv1a64(text):
    h = 0xCBF29CE484222325
    for byte in text:
        h = ((h ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


SECRET = b"Attack at dawn!"
ROLLED = b"zword emulator"

# name, args, extra options, check(answer) -> (ok, expected, got)
CASES = []


def case(name, args, options=(), describe=""):
    def wrap(check):
        CASES.append((name, args, list(options), check, describe))
        return check
    return wrap


def ret(answer):
    reg = "rax" if "rax" in answer.get("return", {}) else "x0"
    return int(answer["return"][reg], 16)


def written_text(answer, region_prefix):
    for row in answer["memory_written"]["ranges"]:
        if (row.get("region") or "").startswith(region_prefix):
            return row.get("text")
    return None


@case("xor_decode", ["hex:" + bytes(b ^ 0x3C for b in SECRET).hex(), str(len(SECRET)), "0x3c"],
      describe="string decoder, in place")
def _(a):
    got = written_text(a, "buffer arg:1")
    return got == SECRET.decode(), SECRET.decode(), got


@case("rolling_decode", ["hex:" + rolling(ROLLED).hex(), str(len(ROLLED)), "buf:32"],
      describe="rolling-key decoder into an output buffer")
def _(a):
    got = (ret(a), written_text(a, "buffer arg:3"))
    want = (len(ROLLED), ROLLED.decode())
    return got == want, want, got


@case("crc32_bitwise", ["str:123456789", "9"], describe="bitwise CRC-32")
def _(a):
    want = zlib.crc32(b"123456789")
    got = ret(a) & 0xFFFFFFFF
    return got == want, hex(want), hex(got)


@case("crc32_bitwise", ["hex:" + bytes(range(256)).hex(), "256"], describe="CRC-32 of 0..255")
def _(a):
    want = zlib.crc32(bytes(range(256)))
    got = ret(a) & 0xFFFFFFFF
    return got == want, hex(want), hex(got)


@case("fnv1a64", ["str:hello"], describe="FNV-1a 64")
def _(a):
    want = fnv1a64(b"hello")
    return ret(a) == want, hex(want), hex(ret(a))


@case("base64_decode", ["str:aGVsbG8gd29ybGQ=", "buf:32"], describe="table lookup: base64")
def _(a):
    want = (11, "hello world")
    got = (ret(a) & 0xFFFFFFFF, written_text(a, "buffer arg:2"))
    return got == want, want, got


@case("classify", ["5"], describe="jump table")
def _(a):
    return ret(a) & 0xFFFFFFFF == 23, 23, ret(a) & 0xFFFFFFFF


@case("classify", ["9"], describe="jump table default")
def _(a):
    got = ret(a) & 0xFFFFFFFF
    return got == 0xFFFFFFFF, -1, got


@case("name_of", ["2"], describe="relocated pointer table")
def _(a):
    got = (a["return"].get("points_to") or {}).get("text")
    return got == "two", "two", got


@case("name_of", ["7"], describe="relocated pointer table, default")
def _(a):
    got = (a["return"].get("points_to") or {}).get("text")
    return got == "many", "many", got


@case("upper_dup", ["str:MiXed case!"], describe="strlen, malloc, memcpy built-ins")
def _(a):
    got = (a["return"].get("points_to") or {}).get("text")
    used = sorted(a.get("builtin_stubs_used", {}))
    return got == "MIXED CASE!" and set(used) >= {"malloc", "strlen"}, "MIXED CASE!", f"{got} via {used}"


@case("fib", ["15"], describe="recursion")
def _(a):
    return ret(a) & 0xFFFFFFFF == 610, 610, ret(a) & 0xFFFFFFFF


@case("greet", ["str:world"], describe="stops at puts with its argument")
def _(a):
    stop = a["stop"]
    arg = ((stop.get("arguments") or [{}])[0].get("points_to") or {}).get("text")
    ok = stop["reason"] == "stopped_at_call" and "puts" in (stop.get("name") or "") and arg == "hello, world"
    return ok, "stopped_at_call puts('hello, world')", f"{stop['reason']} {stop.get('name')} {arg!r}"


@case("greet", ["str:world"], ["--stub", "puts=12"], describe="puts stubbed")
def _(a):
    return a["status"] == "complete" and ret(a) & 0xFFFFFFFF == 12, 12, (a["status"], ret(a) if "return" in a else None)


def native(lib):
    """The x86-64 ELF build run natively: the same cases, through ctypes."""
    so = ctypes.CDLL(os.path.abspath(lib))
    out = {}
    buf = ctypes.create_string_buffer(bytes(b ^ 0x3C for b in SECRET))
    so.xor_decode(buf, len(SECRET), 0x3C)
    out["xor_decode"] = buf.raw[: len(SECRET)].decode()
    so.crc32_bitwise.restype = ctypes.c_uint32
    out["crc32"] = so.crc32_bitwise(b"123456789", 9)
    so.fnv1a64.restype = ctypes.c_uint64
    out["fnv1a64"] = so.fnv1a64(b"hello")
    so.name_of.restype = ctypes.c_char_p
    out["name_of"] = so.name_of(2).decode()
    out["fib"] = so.fib(15)
    return out


def main():
    zword, store, out_path, libs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
    report = {"libraries": {}}
    for lib in libs:
        rows = []
        for name, args, options, check, describe in CASES:
            command = [zword, "emulate", lib, name, "--store", store, "--detail", "full"]
            for arg in args:
                command += ["--arg", arg]
            command += options
            started = time.monotonic()
            done = subprocess.run(command, capture_output=True, text=True)
            seconds = round(time.monotonic() - started, 3)
            try:
                answer = json.loads(done.stdout)
            except json.JSONDecodeError:
                rows.append({"function": name, "describe": describe, "ok": False,
                             "error": (done.stdout + done.stderr)[-400:]})
                continue
            try:
                ok, want, got = check(answer)
            except Exception as error:  # an answer without the expected fields
                ok, want, got = False, None, f"{type(error).__name__}: {error}; stop={answer.get('stop')}"
            rows.append({"function": name, "args": args, "options": options, "describe": describe,
                         "ok": bool(ok), "expected": want, "got": got, "status": answer.get("status"),
                         "stop": answer.get("stop", {}).get("reason"),
                         "instructions": answer.get("instructions"), "seconds": seconds,
                         "partial_reasons": answer.get("partial_reasons")})
        report["libraries"][lib] = {"passed": sum(r["ok"] for r in rows), "cases": len(rows), "rows": rows}
        if lib.endswith("x64-O2.so") and platform.machine() == "x86_64":
            report["native_x86_64"] = native(lib)
    with open(out_path, "w") as handle:
        json.dump(report, handle, indent=1, default=str)
    for lib, result in report["libraries"].items():
        print(f"{lib}: {result['passed']}/{result['cases']}")
        for row in result["rows"]:
            if not row["ok"]:
                print("   FAIL", row["function"], row.get("args"), row.get("expected"), "got", row.get("got"),
                      row.get("stop"), row.get("error", ""))
    if "native_x86_64" in report:
        print("native:", report["native_x86_64"])


if __name__ == "__main__":
    main()

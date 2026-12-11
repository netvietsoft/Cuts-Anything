"""Verify selected-view preview bytes against Mach-O and split-cache fixtures."""

from argparse import ArgumentParser
from base64 import b64decode
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from select import select
import shutil
from struct import pack_into, unpack_from
import subprocess
from tempfile import TemporaryDirectory


def digest(data):
    return sha256(data).hexdigest()


def integer(value):
    return int(value, 0) if isinstance(value, str) else value


@contextmanager
def server(executable, store, imports):
    command = [str(executable), "--store", str(store), "--import-root", str(imports), "--jobs", "1"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        sequence = 0

        def send(method, params, notification=False):
            nonlocal sequence
            request = {"jsonrpc": "2.0", "method": method, "params": params}
            if not notification:
                sequence += 1
                request["id"] = sequence
            proc.stdin.write(json.dumps(request) + "\n")
            proc.stdin.flush()
            if notification:
                return None
            assert select([proc.stdout], [], [], 45)[0], f"MCP timeout on {method}"
            reply = json.loads(proc.stdout.readline())
            assert reply.get("id") == sequence and "error" not in reply, reply
            return reply["result"]

        def call(name, **arguments):
            result = send("tools/call", {"name": name, "arguments": arguments})
            assert not result.get("isError"), (name, result)
            return result["structuredContent"]

        try:
            send("initialize", {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "cuts-view-provenance", "version": "1"},
            })
            send("notifications/initialized", {}, notification=True)
            yield call
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def import_bytes(call, path):
    data = path.read_bytes()
    reply = call("import_artifact", path=path.name)
    assert reply["status"] == "complete", reply
    assert (reply["binary_id"], reply["size"]) == (digest(data), len(data)), reply
    return data, reply["binary_id"]


def sparse_dyld_inputs(fixture, imports):
    # The two executable companions retain their original UUIDs and mappings.
    # Move the reference table to free space and insert an unbacked slot.
    main = bytearray((fixture / "main.cache").read_bytes())
    table, count = unpack_from("<II", main, 392)
    assert count == 2
    first, second = main[table:table + 56], main[table + 56:table + 112]
    unused = bytearray(56)
    unused[:16] = bytes([93]) * 16
    pack_into("<Q", unused, 16, 0x24000)
    unused[24:27] = b".x\0"
    assert not any(main[1024:1024 + 3 * 56])
    main[1024:1024 + 3 * 56] = first + unused + second
    pack_into("<II", main, 392, 1024, 3)
    main_path = imports / "private-main.cache"
    main_path.write_bytes(main)

    text = (fixture / "text.cache").read_bytes()
    executable = (fixture / "exec.cache").read_bytes()
    # Place the second accepted companion before the first in descriptor order.
    # The suffix is outside the cache's mapped ranges.
    for nonce in range(1000):
        reordered = text + nonce.to_bytes(4, "little")
        if digest(reordered) > digest(executable):
            break
    else:
        raise AssertionError("could not reverse the companion digest ordering")
    text_path = imports / "private-text.cache"
    text_path.write_bytes(reordered)
    exec_path = imports / "private-exec.cache"
    exec_path.write_bytes(executable)
    return main_path, text_path, exec_path


def cache_mappings(data, source_index):
    table, count = unpack_from("<II", data, 16)
    for index in range(count):
        address, size, offset, _, protection = unpack_from("<QQQII", data, table + index * 32)
        if protection & 4:
            yield source_index, address, address + size, offset


def slice_mappings(data, index):
    magic, count = unpack_from(">II", data)
    assert magic == 0xCAFEBABE and index < count
    _, _, offset, size, _ = unpack_from(">IIIII", data, 8 + 20 * index)
    magic, _, _, _, command_count, _, _, _ = unpack_from("<8I", data, offset)
    assert magic == 0xFEEDFACF
    cursor = offset + 32
    for _ in range(command_count):
        command, length = unpack_from("<II", data, cursor)
        if command == 0x19:
            address, vm_size, file_offset, file_size, _, protection = unpack_from(
                "<QQQQII", data, cursor + 24,
            )
            assert file_offset + file_size <= size
            if protection & 4:
                yield 0, address, address + min(vm_size, file_size), offset + file_offset
        cursor += length


def footprint(store):
    return {path.relative_to(store): digest(path.read_bytes())
            for path in store.rglob("*") if path.is_file()}


def preview(call, binary_id, address):
    return call("preview_native_function", binary_id=binary_id, address=hex(address),
                limits={"max_instructions": 32, "max_lines": 32})


def private_reply(reply, private_paths):
    raw = json.dumps(reply, ensure_ascii=False)
    assert all(str(path) not in raw for path in private_paths), reply
    assert "input.bin" not in raw, reply


def verify_preview(reply, binary_id, selection, address, sources, mappings, private_paths):
    private_reply(reply, private_paths)
    assert reply["status"] in {"complete", "partial"}, reply
    assert reply["storage"] == "snapshot" and reply["artifact_sha256"] == binary_id, reply
    assert reply["selection"] == selection, reply
    assert integer(reply["requested_address"]) == address, reply
    assert reply["sources"] == [
        {"source_index": index, "sha256": digest(data), "size": len(data)}
        for index, data in sources.items()
    ], reply["sources"]
    assert any(integer(row["address"]) == address for row in reply["observed"]), reply
    used = set()
    for row in reply["observed"]:
        pc, size = integer(row["address"]), row["size"]
        matching = [(index, offset + pc - start) for index, start, end, offset in mappings
                    if start <= pc and pc + size <= end]
        assert len(matching) == 1, (row, matching)
        index, offset = matching[0]
        assert (row["source_index"], integer(row["file_offset"])) == (index, offset), row
        assert b64decode(row["data_base64"], validate=True) == sources[index][offset:offset + size], row
        used.add(index)
    return used


def replay(executable, dyld_fixture, fat_fixture, workspace):
    imports, store = workspace / "imports", workspace / "store"
    imports.mkdir()
    store.mkdir()
    main_path, text_path, exec_path = sparse_dyld_inputs(dyld_fixture, imports)
    fat_path = imports / "private-fat.macho"
    shutil.copyfile(fat_fixture / "universal.fat32", fat_path)
    private_paths = [workspace, *(path.name for path in imports.iterdir())]
    fat_slice, fat_address = 0, 0x4240
    dyld_text, dyld_exec = 0x1800142E8, 0x18001C000

    with server(executable, store, imports) as call:
        main, main_id = import_bytes(call, main_path)
        text, text_id = import_bytes(call, text_path)
        code, code_id = import_bytes(call, exec_path)
        fat, fat_id = import_bytes(call, fat_path)
        dyld = call("select_dyld_image", binary_id=main_id, image_index=0,
                    subcache_ids=[text_id, code_id])
        assert dyld["status"] == "complete", dyld
        assert dyld["dyld_view"]["subcache_ids"] == [code_id, text_id], dyld
        dyld_id = dyld["binary_id"]
        sliced = call("select_macho_slice", binary_id=fat_id, index=fat_slice)
        assert sliced["status"] == "complete", sliced
        slice_id = sliced["binary_id"]
        baseline = footprint(store)
        used = set()
        dyld_previews = []
        dyld_sources = {0: main, 1: text, 3: code}
        dyld_mappings = [*cache_mappings(text, 1), *cache_mappings(code, 3)]
        for address in (dyld_text, dyld_exec):
            reply = preview(call, dyld_id, address)
            used.update(verify_preview(
                reply, dyld_id, {"kind": "dyld_image", "image_index": 0},
                address, dyld_sources, dyld_mappings, private_paths,
            ))
            dyld_previews.append(reply)
        assert used == {1, 3}, used
        fat_preview = preview(call, slice_id, fat_address)
        assert verify_preview(
            fat_preview, slice_id, {"kind": "macho_slice", "index": fat_slice},
            fat_address, {0: fat}, list(slice_mappings(fat, fat_slice)), private_paths,
        ) == {0}
        assert footprint(store) == baseline, "preview published or modified store artifacts"

    # Restart with the actual companion snapshot removed from our private store.
    # Leave the descriptor intact to exercise dependency resolution on reopen.
    companion = store / "objects" / code_id[:2] / code_id
    companion.rename(workspace / "offline-companion")
    fat_parent = store / "objects" / fat_id[:2] / fat_id
    fat_parent.rename(workspace / "offline-fat-parent")
    offline_baseline = footprint(store)
    missing_backing = []
    with server(executable, store, imports) as call:
        for binary_id, address in ((dyld_id, dyld_exec), (slice_id, fat_address)):
            reply = preview(call, binary_id, address)
            private_reply(reply, private_paths)
            assert reply["status"] == "failed" and reply["observed"] == [], reply
            missing_backing.append(reply)
        assert footprint(store) == offline_baseline, "failed preview modified the store"
    return {"dyld_view": dyld_id, "dyld_instruction_sources": sorted(used),
            "macho_slice_view": slice_id, "macho_slice_instruction_sources": [0],
            "store_footprint": "identical", "dyld_previews": dyld_previews,
            "macho_slice_preview": fat_preview, "restart_missing_backing": missing_backing}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--cuts-mcp", type=Path, required=True)
    parser.add_argument("--dyld-fixture", type=Path, required=True)
    parser.add_argument("--fat-fixture", type=Path, required=True)
    parser.add_argument("--cpu", type=int, required=True)
    args = parser.parse_args()
    if args.cpu not in set(range(12)) & os.sched_getaffinity(0):
        parser.error("--cpu must be an available Linux CPU in the 0–11 acceptance range")
    os.sched_setaffinity(0, {args.cpu})
    executable = args.cuts_mcp.resolve()
    with TemporaryDirectory(prefix="cuts-view-provenance-", dir="/tmp") as workspace:
        result = replay(executable, args.dyld_fixture.resolve(),
                        args.fat_fixture.resolve(), Path(workspace))
    result.update(cpu=args.cpu, executable_sha256=digest(executable.read_bytes()))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

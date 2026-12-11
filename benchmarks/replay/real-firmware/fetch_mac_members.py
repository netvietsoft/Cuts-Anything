"""Fetch pinned ZIP64 ranges from the Apple restore CDN."""

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import struct
from urllib.parse import urlparse
from urllib.request import Request, urlopen
import zlib


def receive(source, interval):
    start, end = interval
    amount = end - start + 1
    request = Request(source["url"], headers={
        "Range": f"bytes={start}-{end}",
        "If-Match": source["etag"],
        "Accept-Encoding": "identity",
    })
    with urlopen(request, timeout=90) as response:
        expected_range = f"bytes {start}-{end}/{source['archive_bytes']}"
        if response.status != 206 or response.headers.get("Content-Range") != expected_range:
            raise ValueError("server did not return the requested byte range")
        if response.headers.get("ETag") != source["etag"]:
            raise ValueError("restore image ETag differs from the pinned value")
        data = response.read(amount + 1)
        if len(data) != amount:
            raise ValueError("byte range response length differs from the request")
        return data


def validate_directory(source, members, tail):
    tail_start, _ = source["tail_http_read_range"]
    record = source["zip64_eocd_offset"] - tail_start
    magic, *_, count, size, start = struct.unpack_from("<4sQ2H2I4Q", tail, record)
    assert magic == b"PK\x06\x06"
    assert (count, size, start) == (source["central_directory_entries"],
                                    source["central_directory_bytes"],
                                    source["central_directory_offset"])
    selected = {member["central_directory_index"]: member for member in members}
    position = start - tail_start
    for index in range(count):
        entry = struct.unpack_from("<4s6H3I5H2I", tail, position)
        assert entry[0] == b"PK\x01\x02"
        name_bytes, extra_bytes, comment_bytes = entry[10:13]
        name_at = position + 46
        extra_at = name_at + name_bytes
        if index in selected:
            member = selected[index]
            assert tail_start + position == member["central_directory_entry_offset"]
            assert tail[name_at:extra_at].decode() == member["name"]
            assert (entry[4], entry[7], entry[8], entry[9]) == (
                8, int(member["crc32"], 16), member["compressed_bytes"],
                member["uncompressed_bytes"])
            marker, width, local = struct.unpack_from("<HHQ", tail, extra_at)
            assert entry[-1] == 0xFFFFFFFF and marker == 1 and width == 8
            assert width + 4 <= extra_bytes and local == member["local_header_offset"]
        position = extra_at + extra_bytes + comment_bytes
    assert tail_start + position == start + size


def extract(source, member, destination):
    stored = receive(source, member["http_read_range"])
    start, _ = member["http_read_range"]
    header = struct.unpack_from("<4s5H3I2H", stored)
    assert start == member["local_header_offset"]
    assert header[0] == b"PK\x03\x04" and header[3] == 8
    assert stored[30:30 + header[-2]].decode() == member["name"]
    payload = 30 + header[-2] + header[-1]
    compressed = member["compressed_bytes"]
    assert [start + payload, start + payload + compressed - 1] == member["compressed_data_range"]
    reader = zlib.decompressobj(-15)
    output = reader.decompress(stored[payload:payload + compressed], member["uncompressed_bytes"] + 1)
    assert len(output) == member["uncompressed_bytes"] and reader.eof and not reader.unused_data
    assert f"{zlib.crc32(output):08x}" == member["crc32"]
    assert sha256(output).hexdigest() == member["sha256"]
    destination.write_bytes(output)
    print(f"{member['sha256']}  {destination.name}", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("provenance", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    manifest = json.loads(args.provenance.read_text())
    source, members = manifest["source"], manifest["members"]
    url = urlparse(source["url"])
    if url.scheme != "https" or url.hostname != "updates.cdn-apple.com":
        raise ValueError("expected an HTTPS Apple restore CDN URL")
    args.output.mkdir()
    tail = receive(source, source["tail_http_read_range"])
    validate_directory(source, members, tail)
    for member in members:
        name = Path(member["scratch_name"])
        assert name.name == str(name)
        extract(source, member, args.output / name)


if __name__ == "__main__":
    main()

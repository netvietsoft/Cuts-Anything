#!/usr/bin/env python3
"""The function starts e2ba425 withholds as inline data in a dyld-cache image, with the raw
bytes read straight from the cache files at the recorded file offsets (not through zword) and
decoded here.  usage: python dsc_inline.py <zword.exe> <store> <label> <image>"""
import glob, json, os, struct, subprocess, sys
zword, store, label, image = sys.argv[1:5]
s = json.load(open(rf"C:\zb9-macho\dsc\{label}\{image}\summary.json"))
out = subprocess.run([zword, "sweep-inline-data", s["binary_id"], s["sweep_id"], "--store", store, "--limit", "64"], capture_output=True, text=True)
page = json.loads(out.stdout)
D = os.path.join(os.environ.get("ZWORD_CORPUS", os.path.expanduser(r"~\zword-corpus")),
                 r"apple-work\dsc")
files = sorted(glob.glob(D + r"\dyld_shared_cache_arm64e*"))
def num(x): return int(x, 16) if isinstance(x, str) else x
def sx(v, bits): return v - (1 << bits) if v & (1 << (bits - 1)) else v
print("entries", len(page["entries"]), "keys", list(page["entries"][0].keys()) if page["entries"] else None)
for e in page["entries"]:
    a, wa, da = num(e["address"]), num(e["witness_address"]), num(e["data_address"])
    found = None
    wb = bytes.fromhex(e["witness_bytes"]); eb = bytes(e["entry_bytes"]) if isinstance(e["entry_bytes"], list) else bytes.fromhex(e["entry_bytes"])
    # locate the witness bytes in the cache files at the recorded offset (any file: the index is zword's own numbering)
    for f in files:
        if os.path.getsize(f) >= num(e["witness_file_offset"]) + len(wb):
            with open(f, "rb") as h:
                h.seek(num(e["witness_file_offset"])); got = h.read(len(wb))
                h.seek(num(e["entry_file_offset"])); got_e = h.read(max(16, e["data_bytes"]))
            if got == wb and got_e[:4] == eb:
                found = (os.path.basename(f), got_e); break
    words = [struct.unpack_from("<I", wb, i)[0] for i in range(0, len(wb), 4)]
    refs = []; adrp = {}
    for i, w in enumerate(words):
        pc = wa + 4 * i
        if w & 0x9f000000 == 0x10000000: refs.append(("adr", pc + sx(((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3), 21)))
        elif w & 0x9f000000 == 0x90000000: adrp[w & 31] = (pc & ~0xfff) + (sx(((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3), 21) << 12)
        elif w & 0xff800000 == 0x91000000 and ((w >> 5) & 31) in adrp: refs.append(("adrp+add", adrp[(w >> 5) & 31] + ((w >> 10) & 0xfff)))
        elif w & 0x3b000000 == 0x18000000: refs.append(("ldr-literal", pc + sx((w >> 5) & 0x7ffff, 19) * 4))
    hit = [k for k, t in refs if da <= t < da + e["data_bytes"]]
    table = [struct.unpack_from("<i", found[1], i)[0] for i in range(0, min(len(found[1]), e["data_bytes"]), 4)] if found else None
    print(hex(a), e["kind"], "data", hex(da), e["data_bytes"], "witness", hex(wa), "decodes to", hit[:1], "bytes found in", found[0] if found else None,
          "first data words", [hex(x & 0xffffffff) for x in (table or [])[:6]])

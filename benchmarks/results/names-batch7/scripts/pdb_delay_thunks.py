"""The delay-load thunks a PDB names (`__imp_load_<import>`), as virtual
addresses with the import each loads: the ground truth for zword's
delay-load thunk names. usage: python3 pdb_delay_thunks.py <pe> <pdb>"""
import re
import struct
import subprocess
import sys

pe_path, pdb_path = sys.argv[1:3]
data = open(pe_path, "rb").read()
pe = struct.unpack_from("<I", data, 0x3c)[0]
nsec = struct.unpack_from("<H", data, pe + 6)[0]
opt = pe + 24
optsize = struct.unpack_from("<H", data, pe + 20)[0]
base = struct.unpack_from("<Q", data, opt + 24)[0]
sections = [struct.unpack_from("<I", data, opt + optsize + 40 * i + 12)[0] for i in range(nsec)]
out = subprocess.run(["llvm-pdbutil", "dump", "--publics", pdb_path], capture_output=True, text=True).stdout
pending = None
for line in out.splitlines():
    m = re.search(r"S_PUB32.*`__imp_load_(.*)`", line)
    if m:
        pending = m.group(1)
        continue
    m = re.search(r"addr = (\d{4}):(\d+)", line)
    if pending and m:
        print(f"0x{base + sections[int(m.group(1)) - 1] + int(m.group(2)):x} {pending}")
    pending = None

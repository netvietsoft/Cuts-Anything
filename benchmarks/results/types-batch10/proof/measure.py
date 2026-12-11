"""Run one command pinned to CPU 0; print wall ms and peak working set (KiB).

usage: measure.py OUT_FILE|- EXE ARGS...
"""
import ctypes
import ctypes.wintypes as w
import subprocess
import sys
import time


class PMC(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]


out = sys.argv[1]
start = time.perf_counter()
p = subprocess.Popen(sys.argv[2:], stdout=subprocess.PIPE)
handle = int(p._handle)
ctypes.windll.kernel32.SetProcessAffinityMask(handle, 1)
data, _ = p.communicate()
ms = (time.perf_counter() - start) * 1000
pmc = PMC()
pmc.cb = ctypes.sizeof(PMC)
ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb)
if out != "-":
    open(out, "wb").write(data)
print("%.0f ms, peak working set %d KiB, exit %d, reply %d bytes"
      % (ms, pmc.PeakWorkingSetSize // 1024, p.returncode, len(data)))

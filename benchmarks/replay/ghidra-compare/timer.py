"""Runs inside the sandbox, directly above GNU time and the tool:

    python3 -I timer.py <report.json> <argv ...>

Measures wall time around fork/exec/wait with perf_counter and the CPU time of the waited
process tree with wait4 (microsecond resolution; GNU time's %e %U %S print 10 ms steps,
too coarse for cuts's few-millisecond processes). Peak RSS stays GNU time's %M. stdin,
stdout and stderr pass through. The exit status is the tool's."""
import json
import os
import sys
import time


def main():
    report, argv = sys.argv[1], sys.argv[2:]
    start = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        try:
            os.execv(argv[0], argv)
        finally:
            os._exit(127)
    _, status, ru = os.wait4(pid, 0)
    wall = time.perf_counter() - start
    with open(report, "w") as f:
        json.dump({"wall_s": wall, "user_s": ru.ru_utime, "sys_s": ru.ru_stime}, f)
    sys.exit(os.waitstatus_to_exitcode(status) & 0xFF)


if __name__ == "__main__":
    main()

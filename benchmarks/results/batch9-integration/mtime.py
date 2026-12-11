import os, time, tempfile
d = tempfile.mkdtemp(prefix="mtime-probe-", dir="/root/zword-bench")
p = os.path.join(d, "f")
ahead = 0; worst = 0; n = 200000
for i in range(n):
    with open(p, "wb") as f:
        f.write(b"x")
    m = os.stat(p).st_mtime_ns
    now = time.time_ns()
    if m > now:
        ahead += 1; worst = max(worst, m - now)
os.unlink(p); os.rmdir(d)
print("writes", n, "mtime ahead of a later clock read:", ahead, "worst ns", worst)
print(open("/sys/devices/system/clocksource/clocksource0/current_clocksource").read().strip(), os.uname().release)

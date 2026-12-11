"""Ghidra adapter and the common measured sandbox for the cuts / Borer / Ghidra comparison.

Every measured process of every tool runs the same way:

    taskset -c $GC_CPU bwrap <sandbox> python3 -I timer.py <report> \
        /usr/bin/time -f '%e %U %S %M' -o /out/tmp/<file> <tool argv>

timer.py takes wall time with perf_counter and CPU time with wait4 (microseconds); GNU
time's own %e %U %S have 10 ms steps, too coarse for cuts's few-millisecond processes,
and are kept in each record as `gnu_time`. Peak RSS is GNU time's %M.

GNU time runs inside the sandbox, directly above the tool, as in the peer adapters: with
--unshare-pid bwrap's pid-1 helper reaps the tool, so a GNU time outside bwrap sees neither
its CPU time nor its memory (a first trial read 0.0 s CPU and 2 MiB for a 250 s Ghidra run).

The sandbox (sandbox()) is the peer benchmark's: no network (--unshare-all without
--share-net), read-only /usr, the corpus read-only at /corpus, the tool's own files
read-only, one private writable directory at /out, a tmpfs /tmp and a cleared environment.

Peak memory is reported two ways and the larger is used: GNU time's %M (the largest
single process of the tree, exact) and a 10 ms sampler that sums the resident size of every
process in the sandbox (Ghidra runs a JVM and a separate native decompiler process at the
same time; %M alone would report only the larger of the two).

Ghidra is Ghidra 12.2 PUBLIC (verified, see README.md) on Temurin 25.0.5.1, run as
analyzeHeadless does it (ghidra.Ghidra ghidra.app.util.headless.AnalyzeHeadless with the
launch.properties VM arguments and analyzeHeadless's own -XX options) but with the JVM
started directly: launch.sh would first start three extra short JVMs (LaunchSupport) to
locate the JDK and read launch.properties, which this skips in Ghidra's favour."""
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

GNU_TIME = "/usr/bin/time"
GHIDRA_ROOT = Path(os.environ.get("GHIDRA_ROOT", "/root/cuts-bench/peers/ghidra-official"))
GHIDRA_DIR = "ghidra_12.2_PUBLIC"
JDK_DIR = "jdk/jdk-25.0.5.1+2"
GHIDRA_ZIP_SHA256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
GHIDRA_URL = "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"
JDK_SHA256 = "760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0"
JDK_URL = "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz"
# The VM arguments `LaunchSupport <install> -vmargs` prints for Linux (launch.properties).
LAUNCH_VMARGS = [
    "-Djava.system.class.loader=ghidra.GhidraClassLoader", "-Dfile.encoding=UTF8", "-Duser.country=US",
    "-Duser.language=en", "-Duser.variant=", "-Dsun.java2d.opengl=false",
    "-Djdk.tls.client.protocols=TLSv1.2,TLSv1.3", "-Dcpu.core.limit=", "-Dcpu.core.override=",
    "-Dfont.size.override=", "-Dpython.console.encoding=UTF-8", "-Xshare:off", "-XX:+UseCompactObjectHeaders",
    "-Djavax.xml.accessExternalDTD=", "-Djavax.xml.accessExternalSchema=", "-Djavax.xml.accessExternalStylesheet=",
    "--enable-native-access=ALL-UNNAMED", "--sun-misc-unsafe-memory-access=allow", "-Dsun.java2d.pmoffscreen=false",
    "-Dsun.java2d.xrender=true", "-Dsun.java2d.uiScale=1", "-Dawt.useSystemAAFontSettings=on",
]
# analyzeHeadless's own VMARG_LIST.
HEADLESS_VMARGS = ["-XX:ParallelGCThreads=2", "-XX:CICompilerCount=2", "-Djava.awt.headless=true"]
# Short processes (one decompile or one query, a few seconds): the JIT's client compiler
# only. A standard HotSpot option; on one CPU it cut a warm analyzeHeadless read from
# 6.0 s to 3.7 s (review rerun, CPU 29, notepad, median of 3; -XX:+UseSerialGC and
# -Xshare:auto changed nothing measurable). Long runs keep the default tiered JIT.
SHORT_VMARGS = ["-XX:TieredStopAtLevel=1"]

HERE = Path(__file__).resolve().parent  # mounted read-only at /gctool (timer.py)
CPU = os.environ.get("GC_CPU", "28")
HEAP = os.environ.get("GHIDRA_HEAP", "4G")


# ------------------------------------------------------------------ sandbox

def sandbox(out_dir, ro=(), chdir="/out", env=None):
    """bwrap argv: offline, read-only /usr and corpus, out_dir writable at /out.
    ro: (host path, sandbox path) pairs mounted read-only."""
    argv = ["bwrap",
            "--ro-bind", "/usr", "/usr",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64",
            "--symlink", "usr/bin", "/bin",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--ro-bind", str(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus")), "/corpus"]
    for host, inside in ro:
        argv += ["--ro-bind", str(host), inside]
    argv += ["--bind", str(out_dir), "/out",
             "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
             "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/out/home", "--setenv", "LC_ALL", "C"]
    for key, value in (env or {}).items():
        argv += ["--setenv", key, value]
    argv += ["--chdir", chdir]
    return argv


class TreeSampler(threading.Thread):
    """Largest sum of resident set sizes over a process and all its descendants."""

    def __init__(self, pid, period=0.01):
        super().__init__(daemon=True)
        self.pid, self.period, self.peak_kib, self.stop_flag = pid, period, 0, threading.Event()
        self.page_kib = os.sysconf("SC_PAGE_SIZE") // 1024

    def tree(self):
        out, todo = [], [self.pid]
        while todo:
            pid = todo.pop()
            out.append(pid)
            try:
                for task in os.listdir(f"/proc/{pid}/task"):
                    with open(f"/proc/{pid}/task/{task}/children") as f:
                        todo += [int(c) for c in f.read().split()]
            except OSError:
                pass
        return out

    WRAPPERS = {"bwrap", "python3", "time", "taskset"}  # the harness's own processes

    def run(self):
        while not self.stop_flag.is_set():
            total = 0
            for pid in self.tree():
                try:
                    with open(f"/proc/{pid}/comm") as f:
                        if f.read().strip() in self.WRAPPERS:
                            continue
                    with open(f"/proc/{pid}/statm") as f:
                        total += int(f.read().split()[1]) * self.page_kib
                except (OSError, ValueError, IndexError):
                    pass
            self.peak_kib = max(self.peak_kib, total)
            self.stop_flag.wait(self.period)


def measured(inner, out_dir, ro=(), env=None, timeout=3600.0, chdir="/out", stdin_data=None):
    """One process through the common wrapper. Returns wall (GNU time's), CPU (user+sys of
    the whole waited tree), peak RSS (max of GNU time's and the sampled tree sum)."""
    tname = f"gc-{uuid.uuid4().hex}.time"
    (Path(out_dir) / "tmp").mkdir(parents=True, exist_ok=True)
    tpath = Path(out_dir) / "tmp" / tname
    jpath = Path(out_dir) / "tmp" / (tname + ".json")
    argv = ["taskset", "-c", str(CPU), *sandbox(out_dir, [*ro, (HERE, "/gctool")], chdir, env),
            "/usr/bin/python3", "-I", "/gctool/timer.py", f"/out/tmp/{tname}.json",
            GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/tmp/{tname}", *inner]
    out = tempfile.TemporaryFile()
    err = tempfile.TemporaryFile()
    start = time.perf_counter()
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                            stdout=out, stderr=err, start_new_session=True)
    sampler = TreeSampler(proc.pid)
    sampler.start()
    timed_out = False
    try:
        if stdin_data is not None:
            proc.stdin.write(stdin_data.encode())
            proc.stdin.close()
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, 9)
        proc.wait()
    outer = time.perf_counter() - start
    sampler.stop_flag.set()
    sampler.join()
    out.seek(0)
    err.seek(0)
    stdout = out.read(256 << 20).decode("utf-8", "replace")
    stderr = err.read(4 << 20).decode("utf-8", "replace")
    out.close()
    err.close()
    wall = cpu = rss = None
    try:
        fields = tpath.read_text().strip().splitlines()[-1].split()
        wall, cpu, rss = float(fields[0]), float(fields[1]) + float(fields[2]), int(fields[3])
    except (OSError, ValueError, IndexError):
        pass
    gnu = {"wall_s": wall, "cpu_s": cpu}
    try:
        precise = json.loads(jpath.read_text())
        wall, cpu = precise["wall_s"], precise["user_s"] + precise["sys_s"]
    except (OSError, ValueError, KeyError):
        pass
    for p in (tpath, jpath):
        try:
            p.unlink()
        except OSError:
            pass
    return {"argv": [str(a) for a in inner], "wall_s": wall if wall is not None else outer, "outer_wall_s": outer,
            "cpu_s": cpu, "gnu_time": gnu, "peak_rss_kib_gnu_time": rss, "peak_rss_kib_tree_sampled": sampler.peak_kib,
            "peak_rss_kib": max(rss or 0, sampler.peak_kib), "exit_code": proc.returncode, "timed_out": timed_out,
            "stdout": stdout, "stderr": stderr}


def live_argv(out_dir, ro, env, tname, inner):
    """argv of a long-lived server process under the common wrapper."""
    (Path(out_dir) / "tmp").mkdir(parents=True, exist_ok=True)
    return ["taskset", "-c", str(CPU), *sandbox(out_dir, ro, "/out", env),
            GNU_TIME, "-q", "-f", "%e %U %S %M", "-o", f"/out/tmp/{tname}", *inner]


def read_time(tpath):
    """(cpu seconds, peak RSS KiB) from a GNU time file, which is then removed."""
    cpu = rss = None
    try:
        fields = Path(tpath).read_text().strip().splitlines()[-1].split()
        cpu, rss = float(fields[1]) + float(fields[2]), int(fields[3])
    except (OSError, ValueError, IndexError):
        pass
    try:
        Path(tpath).unlink()
    except OSError:
        pass
    return cpu, rss


def slim(run, keep=600):
    out = {k: v for k, v in run.items() if k not in ("stdout", "stderr")}
    if run.get("exit_code") != 0 or run.get("timed_out"):
        out["stdout_tail"] = run.get("stdout", "")[-keep:]
        out["stderr_tail"] = run.get("stderr", "")[-keep:]
    return out


# ------------------------------------------------------------------ Ghidra

class Ghidra:
    """Ghidra in the sandbox. Host directory `home` holds the project(s), the user settings
    and Ghidra's compiled-script cache; it is /out inside. Scripts are read from
    `scripts` (mounted at /scripts)."""

    def __init__(self, home, scripts, heap=HEAP):
        self.home = Path(home)
        self.scripts = Path(scripts)
        self.heap = heap
        for sub in ("home", "projects", "results", "tmp"):
            (self.home / sub).mkdir(parents=True, exist_ok=True)

    def ro(self):
        return [(GHIDRA_ROOT, "/ghidra"), (self.scripts, "/scripts")]

    def java(self, extra_vm=()):
        return [f"/ghidra/{JDK_DIR}/bin/java", *LAUNCH_VMARGS, f"-Xmx{self.heap}", *HEADLESS_VMARGS,
                "-Duser.home=/out/home", "-Djava.io.tmpdir=/out/tmp", *extra_vm,
                "-cp", f"/ghidra/{GHIDRA_DIR}/Ghidra/Framework/Utility/lib/Utility.jar",
                "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless"]

    def env(self):
        return {"JAVA_HOME": f"/ghidra/{JDK_DIR}", "XDG_CONFIG_HOME": "/out/home/.config",
                "XDG_CACHE_HOME": "/out/home/.cache"}

    def headless(self, project, args, timeout=7200.0, stdin_data=None, short=False):
        """analyzeHeadless /out/projects/<project> <project> args... short: a process that
        answers one request (SHORT_VMARGS)."""
        (self.home / "projects" / project).mkdir(parents=True, exist_ok=True)
        inner = [*self.java(SHORT_VMARGS if short else ()), f"/out/projects/{project}", project, *args]
        return measured(inner, self.home, ro=self.ro(), env=self.env(), timeout=timeout, stdin_data=stdin_data)

    def script(self, *script_args):
        return ["-scriptPath", "/scripts", "-postScript", "ZwBench.java", *script_args]

    def project_bytes(self, project):
        total = 0
        for root, _dirs, names in os.walk(self.home / "projects" / project):
            for name in names:
                try:
                    total += os.lstat(os.path.join(root, name)).st_size
                except OSError:
                    pass
        return total

    def reset_project(self, project):
        shutil.rmtree(self.home / "projects" / project, ignore_errors=True)

    # ---- the live server: one headless process answering requests on stdin

    def server(self, project, binary_name):
        return GhidraServer(self, project, binary_name)


class GhidraServer:
    """analyzeHeadless -process <binary> -noanalysis -readOnly -postScript ZwBench.java serve,
    kept alive; each request is one line on stdin, each reply sits between @@begin/@@end."""

    def __init__(self, ghidra, project, binary_name, timeout=600.0):
        tname = f"gc-{uuid.uuid4().hex}.time"
        self.tpath = ghidra.home / "tmp" / tname
        inner = [*ghidra.java(), f"/out/projects/{project}", project, "-process", binary_name, "-noanalysis",
                 "-readOnly", *ghidra.script("serve")]
        argv = live_argv(ghidra.home, ghidra.ro(), ghidra.env(), tname, inner)
        self.errfile = tempfile.TemporaryFile()
        self.started = time.perf_counter()
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errfile,
                                     start_new_session=True)
        self.sampler = TreeSampler(self.proc.pid, period=0.05)
        self.sampler.start()
        self.ready_s = None
        deadline = time.time() + timeout
        for line in self.proc.stdout:
            if line.strip() == b"@@ready":
                self.ready_s = time.perf_counter() - self.started
                break
            if time.time() > deadline:
                break
        if self.ready_s is None:
            raise RuntimeError("ghidra server did not start: " + self.stderr_tail())

    def stderr_tail(self):
        self.errfile.seek(0)
        return self.errfile.read()[-2000:].decode("utf-8", "replace")

    def ask(self, task, argument):
        self.proc.stdin.write(f"{task} {argument}\n".encode())
        self.proc.stdin.flush()
        lines, inside = [], False
        for line in self.proc.stdout:
            text = line.decode("utf-8", "replace").rstrip("\n")
            if text == "@@begin":
                inside = True
            elif text == "@@end":
                break
            elif inside:
                lines.append(text)
        return json.loads("\n".join(lines))

    def close(self):
        try:
            self.proc.stdin.write(b"quit\n")
            self.proc.stdin.close()
            self.proc.wait(timeout=120)
        except Exception:  # noqa: BLE001
            os.killpg(self.proc.pid, 9)
            self.proc.wait()
        self.sampler.stop_flag.set()
        self.sampler.join()
        cpu, rss = read_time(self.tpath)
        return {"cpu_s": cpu, "peak_rss_kib_gnu_time": rss, "peak_rss_kib_tree_sampled": self.sampler.peak_kib,
                "peak_rss_kib": max(rss or 0, self.sampler.peak_kib), "ready_s": self.ready_s}


def last_analysis_report(home):
    """The analyzer timing table of the last 'ANALYZING all memory and code' run in
    Ghidra's application.log under home (the stdout copy of the table is incomplete)."""
    path = Path(home) / "home" / ".config" / "ghidra" / GHIDRA_DIR / "application.log"
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    at = text.rfind("ANALYZING all memory and code")
    if at < 0:
        return None
    end = text.find("Total Time", at)
    end = text.find("\n", end) if end >= 0 else -1
    return parse_analysis_log(text[at:end if end > 0 else None])


def parse_analysis_log(text):
    """Analyzer timings from analyzeHeadless's 'ANALYZING all memory and code' report."""
    rows = {}
    for line in text.splitlines():
        line = line.strip()
        if line.endswith(" secs") and not line.startswith(("INFO", "Total Time")):
            parts = line.rsplit(None, 2)
            if len(parts) == 3 and parts[2] == "secs":
                name = parts[0].rstrip(" -").strip()
                try:
                    rows[name] = float(parts[1])
                except ValueError:
                    pass
    total = None
    for line in text.splitlines():
        if "Total Time" in line:
            try:
                total = float(line.split()[-2])
            except (ValueError, IndexError):
                pass
    return {"analyzers_s": rows, "total_analysis_s": total}

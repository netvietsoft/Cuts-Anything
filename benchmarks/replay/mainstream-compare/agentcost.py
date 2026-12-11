"""Agent-cost accounting, the same for every tool: the bytes a tool returned to its caller.

Installed once in the runner process, before any adapter is loaded:

- `subprocess.Popen` is replaced by a subclass that records every child process. When the
  child's stdout is a pipe, the pipe is wrapped so `read`, `readline` and iteration are
  counted, and its file descriptor is registered so `os.read` on it (used by
  `communicate()` and by adapters that `select()` over the pipe) is counted too. When the
  child's stdout is a regular file (angr's adapter uses a temporary file), the file's
  growth is counted when the process is waited for.
- `excluded()` marks processes an agent would not run: the cuts and Borer adapters run
  a second, cold copy of every task command for an extra figure, and that copy is not
  part of the agent's answer.

`window()` returns the bytes read from every non-excluded child stdout between two
points, so a task's figure is everything its counted calls printed (CLI stdout) or
replied (MCP JSON-RPC reply lines, which arrive on the server's stdout). Approximate
tokens are bytes / 4: no tokenizer is installed for the measurement and none can be
fetched offline, so no model-specific token count is claimed. Standard library only."""
import contextlib
import os
import subprocess
import threading

_real_read = os.read
_lock = threading.Lock()
_fd_owner = {}
_records = []
_state = {"excluded": 0}
_RealPopen = subprocess.Popen


def _count(rec, n):
    if n:
        rec["bytes"] += n


def _counting_read(fd, n):
    data = _real_read(fd, n)
    rec = _fd_owner.get(fd)
    if rec is not None and data:
        _count(rec, len(data))
    return data


def _size(chunk):
    if isinstance(chunk, (bytes, bytearray)):
        return len(chunk)
    if isinstance(chunk, str):
        return len(chunk.encode("utf-8", "replace"))
    if isinstance(chunk, list):
        return sum(_size(c) for c in chunk)
    return 0


class _Stream:
    """A child's stdout pipe whose reads are counted; everything else is delegated."""

    def __init__(self, inner, rec, fd):
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_rec", rec)
        object.__setattr__(self, "_fd", fd)

    def read(self, *a):
        data = self._inner.read(*a)
        _count(self._rec, _size(data))
        return data

    def read1(self, *a):
        data = self._inner.read1(*a)
        _count(self._rec, _size(data))
        return data

    def readline(self, *a):
        data = self._inner.readline(*a)
        _count(self._rec, _size(data))
        return data

    def readlines(self, *a):
        data = self._inner.readlines(*a)
        _count(self._rec, _size(data))
        return data

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def close(self):
        with _lock:
            if _fd_owner.get(self._fd) is self._rec:
                del _fd_owner[self._fd]
        return self._inner.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def __setattr__(self, name, value):
        setattr(self._inner, name, value)


def _describe(args):
    argv = [str(a) for a in (args if isinstance(args, (list, tuple)) else [args])]
    # the part after the sandbox wrapper: the tool's own command line
    for marker in ("/usr/bin/time", "--chdir"):
        if marker in argv:
            i = len(argv) - 1 - argv[::-1].index(marker)
            tail = argv[i + 1:]
            if marker == "/usr/bin/time":
                while tail and tail[0].startswith("-"):
                    tail = tail[2:] if tail[0] in ("-o", "-f") else tail[1:]
            elif tail:
                tail = tail[1:]
            if tail:
                return " ".join(tail)[:300]
    return " ".join(argv)[-300:]


class CountingPopen(_RealPopen):
    def __init__(self, args, *a, **kw):
        stdout = kw.get("stdout")
        super().__init__(args, *a, **kw)
        rec = {"argv": _describe(args), "bytes": 0, "excluded": bool(_state["excluded"]), "file": None}
        with _lock:
            _records.append(rec)
        self._agent_rec = rec
        if self.stdout is not None:
            fd = self.stdout.fileno()
            with _lock:
                _fd_owner[fd] = rec
            self.stdout = _Stream(self.stdout, rec, fd)
        elif stdout is not None and hasattr(stdout, "fileno") and stdout not in (subprocess.PIPE, subprocess.DEVNULL):
            try:
                rec["file"] = (stdout.fileno(), os.fstat(stdout.fileno()).st_size)
            except (OSError, ValueError):
                rec["file"] = None

    def wait(self, *a, **kw):
        code = super().wait(*a, **kw)
        rec = self._agent_rec
        if rec.get("file"):
            fd, start = rec["file"]
            try:
                _count(rec, max(os.fstat(fd).st_size - start, 0))
            except OSError:
                pass
            rec["file"] = None
        return code


def install():
    if subprocess.Popen is not CountingPopen:
        subprocess.Popen = CountingPopen
        os.read = _counting_read


@contextlib.contextmanager
def excluded():
    _state["excluded"] += 1
    try:
        yield
    finally:
        _state["excluded"] -= 1


def total():
    with _lock:
        return sum(r["bytes"] for r in _records if not r["excluded"])


class window:
    """with agentcost.window() as w: ...; w.bytes, w.processes"""

    def __enter__(self):
        with _lock:
            self._n0 = len(_records)
            self._b0 = {id(r): r["bytes"] for r in _records}
        return self

    def __exit__(self, *exc):
        with _lock:
            got, procs = 0, []
            for i, r in enumerate(_records):
                if r["excluded"]:
                    continue
                d = r["bytes"] - self._b0.get(id(r), 0)
                if i >= self._n0 or d:
                    got += d
                    procs.append({"argv": r["argv"][:160], "bytes": d, "new": i >= self._n0})
            self.bytes = got
            self.processes = procs[:24]
            # keep the record list bounded: drop records whose pipe is closed
            if len(_records) > 5000:
                live = {id(r) for r in _fd_owner.values()}
                keep = [r for r in _records[:-1000] if id(r) in live]
                _records[:] = keep + _records[-1000:]
        return False


def tokens(nbytes):
    return None if nbytes is None else round(nbytes / 4)

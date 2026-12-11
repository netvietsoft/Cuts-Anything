"""Step 0: verify the corpus copies and record host conditions and tool identities."""
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from common import Config, HERE, sha256_file, write_json, cuts_build


def sh(*argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"unavailable: {error}"


def git(src, *argv):
    """Output of a git command in `src`, or None when it fails (no repository)."""
    try:
        done = subprocess.run(("git", "-C", src) + argv, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def source_commit(src):
    """HEAD of `src` when `src` is the top of its git work tree, else None.
    As in build.rs, git is trusted only there: a source archive unpacked
    inside another repository would otherwise report that repository's HEAD."""
    if not src:
        return None
    top = git(src, "rev-parse", "--show-toplevel")
    if not top:
        return None
    try:
        same = os.path.samefile(top, src)
    except OSError:
        return None
    return git(src, "rev-parse", "HEAD") if same else None


def version_commit(version):
    """The commit in `cuts 0.1.0 (commit <hash>, <target>)`, or None."""
    match = re.search(r"\(commit ([0-9a-fA-F]{7,40})[,)]", version or "")
    return match.group(1) if match else None


def main():
    cfg = Config()
    spec = json.loads((HERE / "corpus.json").read_text())
    rows, problems = [], []
    for row in spec["corpus"]:
        path = cfg.corpus / row["name"]
        if not path.exists():
            origin = Path(row["origin"])
            if origin.exists():
                cfg.corpus.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(origin, path)
            else:
                problems.append(f"{row['name']}: missing from {cfg.corpus} and origin {origin} is gone")
                rows.append(dict(row, path=str(path), present=False))
                continue
        digest = sha256_file(path)
        if row.get("sha256") and row["sha256"] != digest:
            problems.append(f"{row['name']}: sha256 {digest} differs from pinned {row['sha256']}")
        rows.append(dict(row, path=str(path), present=True, size=path.stat().st_size,
                         sha256=digest, sha256_matches_pin=(row.get("sha256") in (None, digest))))
    tools = {}
    for label, binary in (("cuts", cfg.cuts), ("cuts_mcp", cfg.cuts_mcp), ("borer", cfg.borer)):
        tools[label] = {"path": binary, "sha256": sha256_file(binary),
                        "size": os.path.getsize(binary), "version": sh(binary, "--version")}
    src = os.environ.get("CUTS_SRC")
    commit = source_commit(src)
    recorded = version_commit(tools["cuts"]["version"])
    if commit:
        tools["cuts"]["source_commit"] = commit
        tools["cuts"]["source_dirty"] = git(src, "status", "--porcelain") != ""
        if recorded and not commit.lower().startswith(recorded.lower()):
            # The binary was not built from this checkout's HEAD: both are
            # recorded, and the summary reader decides.
            tools["cuts"]["source_commit_mismatch"] = {"cuts --version": recorded}
    elif recorded:
        # A `git archive` export has no repository of its own: the commit is
        # the one build.rs recorded in `cuts --version`.
        tools["cuts"]["source_commit"] = recorded
        tools["cuts"]["source_commit_from"] = "cuts --version"
    tools["cuts"]["build"] = os.environ.get("CUTS_BUILD_NOTE", "")
    # Which cargo profile, and whether PGO, the measured build is.
    tools["cuts"]["build_info"] = cuts_build(cfg.cuts)
    manifest = {
        "schema": "borer-compare-manifest-v1",
        "created_unix": int(time.time()),
        "corpus_note": spec["note"],
        "corpus": rows,
        "tools": tools,
        "conditions": {
            "uname": f"{platform.system()} {platform.release()} {platform.version()} {platform.machine()}",
            "os_release": sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME"),
            "cpu_model": sh("sh", "-c", "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2-"),
            "logical_cpus": os.cpu_count(),
            "mem_total": sh("sh", "-c", "grep MemTotal /proc/meminfo"),
            "filesystem_work": sh("stat", "-f", "-c", "%T", str(cfg.work)),
            "filesystem_corpus": sh("stat", "-f", "-c", "%T", str(cfg.corpus)),
            "work_dir": str(cfg.work),
            "python": sys.version.split()[0],
            "rustc": sh("sh", "-c", "rustc --version 2>/dev/null || ~/.cargo/bin/rustc --version"),
            "pinned_cpu": cfg.cpu,
            "sweep_cpus": cfg.sweep_cpus,
            "cuts_sweep_workers": cfg.sweep_workers,
            "cuts_prepare_args": cfg.prepare_args,
            "sweep_budget_s": cfg.sweep_budget_s,
            "call_timeout_s": cfg.call_timeout_s,
            "seed": cfg.seed,
            "sample_per_binary": cfg.sample,
            "first_rounds": cfg.first_rounds,
            "warm_rounds": cfg.warm_rounds,
            "page_cache": "every input is read once before any timed run (warm page cache)",
            "resource_accounting": "wait4 rusage of each timed process: user+system CPU of the process and its waited descendants, ru_maxrss as peak RSS (the numbers GNU time -v prints). Multi-process answers sum wall and CPU and take the maximum RSS.",
            "pinning": "every timed process is started through taskset -c <cpu>",
            "borer_env": "BORER_NO_UPDATE_CHECK=1, XDG_*_HOME and HOME redirected to a per-run directory",
            "load_average_1m_at_start": os.getloadavg()[0],
        },
        "problems": problems,
    }
    write_json(cfg.out / "manifest.json", manifest)
    for row in rows:
        print(f"{row['name']:32} {row.get('size', '-'):>10} {row.get('sha256', 'MISSING')}")
    for label, tool in tools.items():
        print(f"{label:10} {tool['version']:20} {tool['sha256']}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

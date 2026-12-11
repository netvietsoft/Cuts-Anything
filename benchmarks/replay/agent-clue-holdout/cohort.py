"""Run the five frozen paired tasks sequentially with pinned inputs and tools."""

import argparse
from hashlib import file_digest
import fcntl
import json
from pathlib import Path
import re
import subprocess
import sys

from holdout import HERE, TASKS, check_codex, write_json


TASK_FILES = {
    "tar-syscall": "elf-x64-tar",
    "notepad-bom": "pe-x64-notepad.exe",
    "macho-asn1-depth": "macho-arm64-BootabilityBrain",
    "python-method-table": "elf-x64-python3.12",
    "ntdll-rtluniform": "pe-x64-ntdll.dll",
}
BORER_SHA256 = "7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a"
CODEX_VERSION = "codex-cli 0.173.0-alpha.4.1"
CODEX_SHA256 = "2afa03ca086f15ea83907ce49fefe699314afe7755ccfddf0f3873df06741e49"
MODEL = "gpt-6.2-sol"
EFFORT = "medium"
DISTRO = "Ubuntu-24.04"
CPU = 28
TIMEOUT = 180
PERMISSIONS = ("Codex workspace-write sandbox with automatic approval review; "
               "only subject MCP allowed by scorer")


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def cohort_config(args):
    if re.fullmatch(r"[0-9a-f]{40}", args.source_revision) is None:
        raise ValueError("--source-revision must be a full Git commit")
    if args.pairs < 2 or args.pairs > 40 or args.pairs % 2:
        raise ValueError("--pairs must be even and between 2 and 40")
    if any(not path.is_absolute() for path in (args.cuts, args.borer, args.codex)):
        raise ValueError("supply absolute WSL paths for Cuts Anything, Borer and Codex")
    if not Path("/proc").is_dir():
        raise ValueError("run under Ubuntu WSL with Windows Codex interop")
    subprocess.run(["taskset", "-c", str(CPU), "true"], check=True)
    cuts_banner = subprocess.check_output([args.cuts, "--version"], text=True,
                                           timeout=15).strip()
    if args.source_revision[:12] not in cuts_banner:
        raise ValueError("Cuts Anything MCP build banner does not match --source-revision")
    codex_version = check_codex(str(args.codex), live=True)
    if codex_version != CODEX_VERSION or digest(args.codex) != CODEX_SHA256:
        raise ValueError(f"supply the pinned {CODEX_VERSION} executable")
    borer_hash = digest(args.borer)
    if borer_hash != BORER_SHA256:
        raise ValueError("supply the stock Borer 0.3.0 executable used by the earlier cohorts")

    fixtures = {}
    for name, filename in TASK_FILES.items():
        path = (args.corpus / filename).resolve()
        oracle = TASKS[name]["oracle"](path)
        fixtures[name] = {"path": str(path), "sha256": oracle["input_sha256"]}
    return {
        "mode": "live" if args.live else "preflight",
        "source_revision": args.source_revision,
        "cuts_build_banner": cuts_banner,
        "tools_sha256": {"cuts": digest(args.cuts), "borer": borer_hash},
        "codex_version": codex_version,
        "codex_sha256": CODEX_SHA256,
        "model": MODEL,
        "effort": EFFORT,
        "pairs": args.pairs,
        "cpu": CPU,
        "timeout_seconds": TIMEOUT,
        "distro": DISTRO,
        "permissions": PERMISSIONS,
        "fixtures": fixtures,
    }


def runner_command(args, cfg, task, output):
    route = [str(HERE / "holdout.py"), "--task", task]
    return [sys.executable, "-B", *route, "--input", cfg["fixtures"][task]["path"],
            "--cuts", str(args.cuts), "--borer", str(args.borer),
            "--source-revision", cfg["source_revision"], "--codex", str(args.codex),
            "--distro", DISTRO, "--cpu", str(CPU), "--timeout", str(TIMEOUT),
            "--model", MODEL, "--effort", EFFORT, "--pairs", str(cfg["pairs"]),
            "--sandbox", "workspace-write", "--output", str(output),
            *(["--live"] if args.live else [])]


def matches_task(path, cfg, task):
    config_path = path / "config.json"
    if not config_path.is_file():
        return False
    result = read_json(config_path)
    fields = ("source_revision", "cuts_build_banner", "tools_sha256", "codex_version",
              "model", "effort", "pairs", "cpu", "timeout_seconds", "permissions")
    return (all(result.get(key) == cfg[key] for key in fields)
            and result.get("input_sha256") == cfg["fixtures"][task]["sha256"]
            and result.get("task") == task and result.get("filesystem") == "ext4")


def task_result(path, pairs):
    result_path = path / "results.json"
    result = read_json(result_path) if result_path.is_file() else {}
    trials_path = path / "trials.json"
    if "trials" in result:
        trials = result["trials"]
    else:
        trials = read_json(trials_path) if trials_path.is_file() else []
    rejected = result.get("summary", {}).get("stop_reason") == "automatic_approval_rejected"
    if rejected or any(row.get("approval_errors") for row in trials):
        return "rejected"
    expected = {(number, arm) for number in range(1, pairs + 1) for arm in ("cuts", "borer")}
    present = {(row.get("pair"), row.get("arm")) for row in trials}
    if result.get("complete", True) and len(trials) == len(expected) and present == expected:
        return "complete" if result else "incomplete"
    return "incomplete"


def attempt_dirs(root, task):
    """Kept in execution order, including failed or interrupted attempts."""
    directories = [root / task]
    for path in root.glob(f"{task}-attempt-*"):
        suffix = path.name.removeprefix(f"{task}-attempt-")
        if suffix.isdecimal():
            directories.append(path)
    return sorted((path for path in directories if path.exists()),
                  key=lambda path: 1 if path.name == task else int(path.name.rsplit("-", 1)[1]))


def run_cohort(args, cfg, root):
    manifest = root / "cohort.json"
    if manifest.exists():
        if read_json(manifest) != cfg:
            raise ValueError(f"pinned conditions differ from {manifest}; use a new output directory")
    else:
        write_json(manifest, cfg)
    progress_path = root / "progress.json"
    progress = read_json(progress_path) if progress_path.exists() else {"tasks": {}}

    def record(task, path, status, exit_code=None):
        progress["tasks"][task] = {"directory": path.name, "status": status,
                                   "exit_code": exit_code}
        write_json(progress_path, progress)
        print(json.dumps({"task": task, **progress["tasks"][task]}), flush=True)

    if any(item["status"] == "rejected" for item in progress["tasks"].values()):
        print("Cohort stopped after automatic approval rejection.", file=sys.stderr)
        return 3
    for task in TASK_FILES:
        for attempt in attempt_dirs(root, task):
            if task_result(attempt, cfg["pairs"]) == "rejected":
                record(task, attempt, "rejected", 3)
                return 3

    for task in TASK_FILES:
        attempts = attempt_dirs(root, task)
        if args.live:
            complete = next((path for path in reversed(attempts)
                             if matches_task(path, cfg, task)
                             and task_result(path, cfg["pairs"]) == "complete"), None)
        else:
            complete = next((path for path in reversed(attempts)
                             if matches_task(path, cfg, task)), None)
        if complete is not None:
            old = progress["tasks"].get(task, {})
            record(task, complete, "complete" if args.live else "preflight", old.get("exit_code"))
            continue
        attempt = root / task
        number = 1
        while attempt.exists():
            number += 1
            attempt = root / f"{task}-attempt-{number}"
        record(task, attempt, "running")
        code = subprocess.run(runner_command(args, cfg, task, attempt)).returncode
        status = task_result(attempt, cfg["pairs"])
        if code == 3 or status == "rejected":
            record(task, attempt, "rejected", code)
            return 3
        if not matches_task(attempt, cfg, task) or (args.live and status != "complete"):
            record(task, attempt, "failed", code)
            return 1
        if code not in ((0, 1) if args.live else (0,)):
            record(task, attempt, "failed", code)
            return 1
        record(task, attempt, "complete" if args.live else "preflight", code)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cuts", type=Path, required=True)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--codex", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True,
                        help="private output directory; matching completed tasks are reused")
    parser.add_argument("--borer", type=Path,
                        default=Path("/root/cuts-bench/peers/borer-v0.3.0/borer"))
    parser.add_argument("--corpus", type=Path, default=Path("/root/cuts-bench/corpus"))
    parser.add_argument("--pairs", type=int, default=40)
    parser.add_argument("--live", action="store_true", help="run the cohort; default is catalog preflight")
    args = parser.parse_args(argv)
    try:
        cfg = cohort_config(args)
        root = args.output.resolve()
        root.mkdir(parents=True, exist_ok=True)
        with (root / ".cohort.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return run_cohort(args, cfg, root)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Cannot run cohort: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())

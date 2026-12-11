import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from time import perf_counter


def capture(root, ghidra, source, project, cpu, reopen):
    root.mkdir()
    if not reopen:
        project.mkdir()
        copied = root / source.name
        shutil.copyfile(source, copied)
        source = copied
        source.read_bytes()
    output = root / "export"
    argv = ["/usr/bin/time", "-v", "-o", str(root / "time.txt"), "taskset", "-c", cpu,
            str(ghidra / "support/launch.sh"), "fg", "jdk", "Ghidra-Headless", "2G",
            "-XX:ParallelGCThreads=2 -XX:CICompilerCount=2 -XX:ActiveProcessorCount=1 -Djava.awt.headless=true",
            "WholeMain", "reopen" if reopen else "import", str(project), str(source), str(output)]
    markers = {
        "BENCH_IMPORT_COMPLETE": "import_complete",
        "BENCH_ANALYSIS_COMPLETE": "analysis_complete",
        "BENCH_FIRST ": "first_decompiled",
        "BENCH_EXPORT": "export_complete",
        "BENCH_PROJECT_SAVED": "project_saved",
    }
    started = perf_counter()
    metrics = {"argv": argv}
    with (root / "headless.log").open("w") as log:
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, cwd=root) as process:
            for line in process.stdout:
                elapsed = perf_counter() - started
                log.write(f"{elapsed:.6f} {line}")
                for marker, field in markers.items():
                    if marker in line:
                        metrics.setdefault(field, elapsed)
            metrics["return_code"] = process.wait()
    metrics["process_exit_s"] = perf_counter() - started
    for field, directory in (("project", project), ("export", output)):
        metrics[f"{field}_bytes"] = sum(path.stat().st_size for path in directory.rglob("*") if path.is_file())
    (root / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    if metrics["return_code"] or "export_complete" not in metrics:
        raise SystemExit(f"Missing successful export. See {root / 'headless.log'}")


def main():
    parser = argparse.ArgumentParser(description="Capture a precompiled Ghidra whole-image run.")
    parser.add_argument("image", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--cpu", default="12")
    parser.add_argument("--reopen", type=Path, help="Existing project directory. Image path may be absent.")
    args = parser.parse_args()
    root = args.out.resolve()
    project = args.reopen.resolve() if args.reopen else root / "project"
    capture(root, Path(os.environ["GHIDRA_INSTALL_DIR"]).resolve(), args.image.resolve(),
            project, args.cpu, args.reopen is not None)


if __name__ == "__main__":
    main()

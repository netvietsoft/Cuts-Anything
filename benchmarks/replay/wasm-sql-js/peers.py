"""Record pinned peer responses to the published sql.js Wasm artifact."""

from argparse import ArgumentParser
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "aarch64-whole"))
from paired_crossover import Stdio


INPUT_SHA256 = "0734155c83e493983d1f2ff5b09a4fab6e35a32e9449c7e4e545756439f62d73"


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def run_tool(root, name, argv, env):
    start = perf_counter()
    with (root / f"{name}.stdout").open("wb") as stdout, (root / f"{name}.stderr").open("wb") as stderr:
        try:
            result = subprocess.run(argv, cwd=root, env=env, stdout=stdout, stderr=stderr,
                                    check=False, timeout=120)
            status = dict(exit_code=result.returncode)
        except subprocess.TimeoutExpired:
            status = dict(timeout_seconds=120)
    return dict(argv=list(map(str, argv)), elapsed_s=perf_counter() - start,
                stdout_sha256=digest(root / f"{name}.stdout"), **status)


def borer_answer(root, engine, image, env, cpu):
    argv = ["taskset", "-c", cpu, engine]
    start = perf_counter()
    with (root / "borer.stderr").open("w") as stderr:
        with subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=stderr, text=True) as process:
            try:
                with Stdio(process) as client:
                    load = client.send("tools/call", dict(name="load_binary", arguments=dict(path=str(image))))
                    report = dict(opened=load)
                    if not load.get("isError"):
                        report["inventory"] = client.send(
                            "tools/call", dict(name="functions", arguments=dict(limit=8)))
            finally:
                process.stdin.close()
                process.wait(timeout=15)
    return dict(argv=list(map(str, argv)), elapsed_s=perf_counter()-start,
                exit_code=process.returncode, **report)


def main():
    parser = ArgumentParser(description=__doc__)
    for key in ("input", "output"):
        parser.add_argument(key, type=Path)
    for key in ("borer", "kuna", "rea", "node", "wabt", "wabt-decompiler", "ghidra", "java"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--cpu", default="12")
    args = parser.parse_args()
    root, original = args.output.resolve(), args.input.resolve(strict=True)
    assert digest(original) == INPUT_SHA256
    root.mkdir()
    image = root / "sql-wasm.wasm"
    shutil.copyfile(original, image)
    assert digest(image) == INPUT_SHA256
    command = ["taskset", "-c", args.cpu]
    env = dict(os.environ, XDG_CACHE_HOME=str(root / "cache"),
               XDG_CONFIG_HOME=str(root / "config"), XDG_DATA_HOME=str(root / "data"),
               BORER_NO_UPDATE_CHECK="1", REA_WABT_BIN_DIRECTORY=str(args.wabt.resolve()),
               JAVA_HOME=str(args.java.resolve()),
               PATH=os.pathsep.join((str(args.node.resolve().parent), str(args.java.resolve() / "bin"),
                                     os.environ["PATH"])))
    report = dict(input_sha256=INPUT_SHA256)
    report["borer"] = borer_answer(root, args.borer.resolve(strict=True), image, env, args.cpu)
    report["kuna"] = run_tool(root, "kuna", [*command, args.kuna.resolve(strict=True), "functions",
                                            image, "--json", "--jobs", "1"], env)
    report["rea"] = run_tool(root, "rea", [*command, args.node.resolve(strict=True), args.rea.resolve(strict=True),
                                          "inspect-wasm-artifact", image, "--format", "json"], env)
    launcher = args.ghidra.resolve(strict=True) / "support" / "analyzeHeadless"
    report["ghidra"] = run_tool(root, "ghidra", [*command, launcher, root, "sqljs",
                                                "-import", image, "-noanalysis", "-deleteProject"], env)
    tool = args.wabt_decompiler.resolve(strict=True)
    report["wabt"] = run_tool(root, "wabt", [*command, tool, image], env)
    assert digest(image) == INPUT_SHA256
    (root / "peer-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Generate the scorecard's frozen Ghidra reference set ONCE (Linux/WSL, standard library only).

Ghidra is not run by the scorecard itself. This script decompiles, on the saved and already
analysed Ghidra 12.2 projects of ghidra-compare-1, a fixed deterministic sample of functions per
input (ZwScore.java, ranked by SHA-256 of a fixed seed), adds the five task functions' recorded
texts from ghidra-compare-1, and writes:

  <ref>/ghidra-<input>.json   every sampled function's Ghidra text (third-party text: stays out of git)
  <ref>/SHA256SUMS            hashes of those files
  <ref>/manifest.json         conditions, seed, projects, hashes
  benchmarks/scorecard/function-set.json   the frozen function list (addresses and sizes only)

Usage: python3 freeze_ghidra.py --ref <dir> [--count 20] [--seed 20261205]
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import common as C  # noqa: E402

GROOT = Path("/root/cuts-bench/peers/ghidra-official")
GDIR = GROOT / "ghidra_12.2_PUBLIC"
JDK = GROOT / "jdk/jdk-25.0.5.1+2"
# The raw results of the ghidra-compare-1 run (recorded task texts); SCORECARD_G1_RAW overrides.
G1 = Path(os.environ.get("SCORECARD_G1_RAW",
                         C.cuts_root() / ".tmp/mac-dec01/free-peer-candidate/ghidra-compare-1/raw"))
# input -> (saved analysed project dir, Ghidra image-base delta, heap, recorded task text)
PROJECTS = {
    "elf-x64-tar": ("/tmp/ghidra-compare-1-work/proj/tar-3", 0x100000, "4G", "g-cold-tar-1.out.json"),
    "pe-x64-notepad.exe": ("/tmp/ghidra-compare-1-work/proj/notepad-3", 0, "4G", "g-cold-notepad-1.out.json"),
    "pe-x64-ntdll.dll": ("/tmp/ghidra-compare-1-work/proj/ntdll-3", 0, "4G", "g-cold-ntdll-1.out.json"),
    "macho-arm64-BootabilityBrain": ("/tmp/ghidra-compare-1-work/proj/BootabilityBrain-3", 0, "8G",
                                     "g-cold-BootabilityBrain-1.out.json"),
    "elf-x64-python3.12": ("/tmp/ghidra-compare-1-work-b/proj/python312-1", 0, "8G",
                           "g-warmc-python312-1.out.json"),
}
LAUNCH = [
    "-Djava.system.class.loader=ghidra.GhidraClassLoader", "-Dfile.encoding=UTF8", "-Duser.country=US",
    "-Duser.language=en", "-Duser.variant=", "-Dsun.java2d.opengl=false", "-Xshare:off",
    "-XX:+UseCompactObjectHeaders", "--enable-native-access=ALL-UNNAMED", "--sun-misc-unsafe-memory-access=allow",
    "-XX:ParallelGCThreads=2", "-XX:CICompilerCount=2", "-Djava.awt.headless=true", "-XX:TieredStopAtLevel=1",
]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", required=True)
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--seed", default="20261205")
    ap.add_argument("--only", nargs="*")
    o = ap.parse_args()
    ref = Path(o.ref)
    ref.mkdir(parents=True, exist_ok=True)
    work = Path("/tmp/scorecard-ghidra-freeze")
    (work / "home").mkdir(parents=True, exist_ok=True)
    (work / "tmp").mkdir(parents=True, exist_ok=True)
    (work / "scripts").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HERE / "ZwScore.java", work / "scripts" / "ZwScore.java")
    inputs = C.load_inputs(C.default_inputs_dir())
    tasks = C.task_oracles(inputs)
    runs = {}
    for name, (proj, delta, heap, recorded) in PROJECTS.items():
        if o.only and name not in o.only:
            continue
        out = work / f"ghidra-{name}.raw.json"
        task_va = int(tasks[C.TASK_OF[name]]["answer"]["function_address"], 16)
        argv = [str(JDK / "bin/java"), *LAUNCH, f"-Xmx{heap}", f"-Duser.home={work / 'home'}",
                f"-Djava.io.tmpdir={work / 'tmp'}", "-cp", str(GDIR / "Ghidra/Framework/Utility/lib/Utility.jar"),
                "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless", proj, "p",
                "-process", name, "-noanalysis", "-readOnly", "-scriptPath", str(work / "scripts"),
                "-postScript", "ZwScore.java", "sample", f"{delta:x}", o.seed, str(o.count), name, str(out),
                f"{task_va:x}"]
        env = {"JAVA_HOME": str(JDK), "PATH": f"{JDK}/bin:/usr/bin:/bin", "HOME": str(work / "home"), "LC_ALL": "C"}
        t = time.perf_counter()
        log = work / f"ghidra-{name}.log"
        with open(log, "wb") as f:
            rc = subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, env=env, cwd=str(work)).returncode
        wall = time.perf_counter() - t
        if rc != 0 or not out.is_file():
            raise SystemExit(f"ghidra failed for {name} (rc={rc}), see {log}")
        data = json.loads(out.read_text())
        # The task function: the text recorded in ghidra-compare-1 (python: after the analyst's
        # create-function step, since Ghidra's own analysis left no function there).
        rec = json.loads((G1 / recorded).read_text())
        data["functions"] = [f for f in data["functions"] if f["kind"] != "task"]
        data["functions"].insert(0, {"kind": "task", "task": C.TASK_OF[name], "entry": rec.get("entry", f"{task_va:x}"),
                                     "name": rec.get("name"), "body_addresses": rec.get("body_addresses"),
                                     "status": rec.get("status"), "c": rec.get("c", ""),
                                     "source": f"ghidra-compare-1/raw/{recorded}"})
        data["ghidra_wall_s"] = round(wall, 1)
        data["project"] = proj
        dest = ref / f"ghidra-{name}.json"
        dest.write_text(json.dumps(data, indent=1) + "\n")
        runs[name] = {"wall_s": round(wall, 1), "functions": len(data["functions"]), "eligible": data["eligible"],
                      "statuses": {s: sum(1 for f in data["functions"] if f["status"] == s)
                                   for s in sorted({f["status"] for f in data["functions"]})}}
        print(name, runs[name], flush=True)
    files = sorted(ref.glob("ghidra-*.json"))
    (ref / "SHA256SUMS").write_text("".join(f"{sha(f)}  {f.name}\n" for f in files))
    manifest = {
        "created_utc": time.strftime("%FT%TZ", time.gmtime()), "ghidra": "12.2 PUBLIC (build 2026-Oct-16)",
        "jdk": "Temurin 25.0.5.1+2", "seed": o.seed, "count_per_input": o.count,
        "rule": "non-external, non-thunk functions with 16..8192 body addresses, lowest SHA-256 of "
                "'scorecard:<seed>:<input>:<entry hex>' first; plus the task function (text recorded in ghidra-compare-1)",
        "projects": {k: v[0] for k, v in PROJECTS.items()}, "runs": runs,
        "files": {f.name: sha(f) for f in files},
    }
    (ref / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    # Committed function list: addresses and sizes only (no names or text).
    fset = {"seed": o.seed, "count_per_input": o.count, "reference_sha256": manifest["files"], "inputs": {}}
    for f in files:
        data = json.loads(f.read_text())
        fset["inputs"][data["input"]] = [
            {"entry": "0x" + g["entry"].lower().removeprefix("0x"), "kind": g["kind"],
             **({"task": g["task"]} if g.get("task") else {}), "ghidra_body_addresses": g.get("body_addresses"),
             "ghidra_status": g["status"]} for g in data["functions"]]
    (HERE / "function-set.json").write_text(json.dumps(fset, indent=1) + "\n")


if __name__ == "__main__":
    main()

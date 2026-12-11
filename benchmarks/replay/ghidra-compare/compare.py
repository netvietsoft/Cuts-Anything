"""cuts versus Borer versus Ghidra: the measured steps. See README.md.

Usage: python3 compare.py <step> [<step> ...]
Steps: setup ghidra_m1 ghidra_tuned ghidra_fast ghidra_first ghidra_warm ghidra_agent ghidra_texts
       peers_m1 peers_first peers_warm peers_agent quality replay
Environment: GC_OUT (results), GC_WORK (scratch, local ext4), GC_CPU (default 28), BATCH4
(the Borer gate's batch 4 results, for targets, samples and inventories), CUTS_BIN,
CUTS_MCP_BIN, BORER_BIN, GC_ONLY=name,... to restrict binaries, GC_ROUNDS (default 3)."""
import gzip
import json
import os
import re
import shutil
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "borer-compare"))
sys.path.insert(0, str(HERE.parent / "native-replay"))

import ghidra_adapter as G  # noqa: E402

OUT = Path(os.environ.get("GC_OUT", "/root/cuts-bench/results/ghidra-compare-1"))
WORK = Path(os.environ.get("GC_WORK", "/root/cuts-bench/work/ghidra-compare-1"))
# The Borer gate run of the cuts build under test (targets, samples, inventories, metric 4
# texts, agent-task verdicts). GC_GATE, or BATCH4 as in ghidra-compare-1.
BATCH4 = Path(os.environ.get("GC_GATE") or os.environ.get("BATCH4", str(HERE.parents[1] / "results" / "borer-compare-batch4")))
GATE_LABEL = os.environ.get("GC_GATE_LABEL", "batch 4")
CUTS_COMMIT = os.environ.get("GC_CUTS_COMMIT", "9eb9aa2 (batch 4 build)")
# cuts's and Borer's replay texts: copied from this gate work directory when it holds them
# (ghidra-compare-1: the batch 4 captures); empty to capture them in the replay run.
TEXTS_FROM = os.environ.get("GC_TEXTS_FROM", "/root/cuts-bench/work/batch4/native-replay")
# An earlier comparison whose Ghidra measurements `reuse` may take over (GC_REUSE_OUT,
# GC_REUSE_WORK) after proving the same inputs and the same Ghidra configuration.
REUSE_OUT = Path(os.environ.get("GC_REUSE_OUT", "/root/cuts-bench/results/ghidra-compare-1r"))
REUSE_WORK = Path(os.environ.get("GC_REUSE_WORK", "/root/cuts-bench/work/ghidra-compare-1"))
CORPUS = Path(os.environ.get("BENCH_CORPUS", "/root/cuts-bench/corpus"))
CUTS = Path(os.environ.get("CUTS_BIN", "/root/cuts-bench/src-9eb9aa2/target/release/cuts"))
CUTS_MCP = Path(os.environ.get("CUTS_MCP_BIN", "/root/cuts-bench/src-9eb9aa2/target/release/cuts-mcp"))
BORER = Path(os.environ.get("BORER_BIN", "/root/cuts-bench/peers/borer-v0.3.0/borer"))
ROUNDS = int(os.environ.get("GC_ROUNDS", "3"))
DEFAULT_HOME = os.environ.get("GC_DEFAULT_HOME", "ghidra-default")  # the saved default-analysis projects
ORDER = ["pe-x64-notepad.exe", "elf-x64-tar", "macho-arm64-gofmt", "elf-a64-gofmt", "pe-x64-ntdll.dll",
         "elf-x64-python3.12", "macho-arm64-BootabilityBrain", "pe-x64-shell32.dll"]
# Speed-tuned configuration: analyzers that do not change what the decompiler needs to
# decompile a function (function bodies, call targets, switch tables, data types).
TUNED_OFF = ["Decompiler Parameter ID", "WindowsResourceReference", "Function ID", "Embedded Media",
             "Stack", "ASCII Strings", "Scalar Operand References", "Variadic Function Signature Override",
             "Condense Filler Bytes", "Create Address Tables - One Time"]
# Fastest whole-binary configuration (review rerun): the tuned set plus Decompiler Switch
# Analysis, which on python3.12 took 4,618 of the 4,847 s of tuned analysis (its decompiler
# processes on the interpreter's computed-goto functions). Without it the listing lacks the
# switch-table flow the analyzer would add; the decompiler still recovers jump tables itself
# when it decompiles each function.
FAST_OFF = TUNED_OFF + ["Decompiler Switch Analysis"]



def cuts_build(binary):
    """What build of cuts `binary` is: the build-info.json that scripts/pgo-build.sh writes next to
    the binaries it installs (profile, PGO, features), or a note that none was found, which is
    what a plain `cargo build --release` leaves."""
    path = Path(binary).resolve().parent / "build-info.json"
    try:
        return dict(json.loads(path.read_text()), recorded_from=str(path))
    except (OSError, ValueError):
        return {"profile": "not recorded", "pgo": None, "note": f"no {path.name} beside the binary: "
                "not installed by scripts/pgo-build.sh (a plain cargo build has none)"}

def binaries():
    only = [x for x in os.environ.get("GC_ONLY", "").split(",") if x]
    return [b for b in ORDER if not only or b in only]


def heap_for(name):
    return "4G" if (CORPUS / name).stat().st_size < 3 << 20 else "8G"


def targets():
    return json.loads((BATCH4 / "targets.json").read_text())


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    if path.suffix == ".gz":
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            json.dump(data, f)
    else:
        tmp.write_text(json.dumps(data, indent=1) + "\n")
    os.replace(tmp, path)


def read_json(path):
    path = Path(path)
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)
    return json.loads(path.read_text())


def median(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def scripts_dir():
    return Path(os.environ.get("GC_SCRIPTS", str(WORK / "scripts")))


def step_scripts():
    """Copies the Ghidra scripts (again) to the scripts directory."""
    shutil.rmtree(scripts_dir(), ignore_errors=True)
    shutil.copytree(HERE / "ghidra_scripts", scripts_dir())


def ghidra(home, name=None, heap=None):
    return G.Ghidra(WORK / home, scripts_dir(), heap=heap or (heap_for(name) if name else G.HEAP))


def log(*parts):
    print(time.strftime("%H:%M:%S"), *parts, flush=True)


def tree_bytes(path):
    total = 0
    for root, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(root, n)).st_size
            except OSError:
                pass
    return total


# ------------------------------------------------------------------ setup

def step_setup():
    shutil.rmtree(scripts_dir(), ignore_errors=True)
    shutil.copytree(HERE / "ghidra_scripts", scripts_dir())
    OUT.mkdir(parents=True, exist_ok=True)
    import hashlib

    def sha(p):
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    zip_path = G.GHIDRA_ROOT / "ghidra_12.2_PUBLIC_20261016.zip"
    jdk_path = G.GHIDRA_ROOT / "OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz"
    manifest = {
        "ghidra": {"version": "12.2 PUBLIC (build 20261016)", "zip": str(zip_path), "zip_sha256": sha(zip_path),
                   "published_sha256": G.GHIDRA_ZIP_SHA256, "source_url": G.GHIDRA_URL,
                   "release_page": "https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build",
                   "tree": str(G.GHIDRA_ROOT / G.GHIDRA_DIR)},
        "jdk": {"version": "Temurin 25.0.5.1+2 (Ghidra 12.2 requires Java 25)", "tarball": str(jdk_path),
                "sha256": sha(jdk_path), "published_sha256": G.JDK_SHA256, "source_url": G.JDK_URL},
        "cuts": {"cuts": str(CUTS), "cuts_sha256": sha(CUTS), "cuts_mcp": str(CUTS_MCP),
                  "cuts_mcp_sha256": sha(CUTS_MCP), "commit": CUTS_COMMIT,
                  "build_info": cuts_build(CUTS)},
        "gate": {"path": str(BATCH4), "label": GATE_LABEL},
        "borer": {"path": str(BORER), "sha256": sha(BORER)},
        "corpus": [{"name": n, "size": (CORPUS / n).stat().st_size, "sha256": sha(CORPUS / n)} for n in ORDER],
        "cpu": G.CPU, "kernel": os.uname().release,
        "cpu_model": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), None),
        "tuned_analyzers_off": TUNED_OFF, "fast_analyzers_off": FAST_OFF, "short_process_jvm": G.SHORT_VMARGS, "rounds": ROUNDS,
        "heap": {n: heap_for(n) for n in ORDER},
        "ghidra_jvm": G.LAUNCH_VMARGS + G.HEADLESS_VMARGS,
        "load_average_1m_at_setup": os.getloadavg()[0],
    }
    assert manifest["ghidra"]["zip_sha256"] == G.GHIDRA_ZIP_SHA256, "Ghidra zip does not match the published SHA-256"
    assert manifest["jdk"]["sha256"] == G.JDK_SHA256, "JDK does not match the published SHA-256"
    write_json(OUT / "manifest.json", manifest)
    log("setup ok", manifest["ghidra"]["zip_sha256"])


# ------------------------------------------------------------------ Ghidra metric 1

def expected_delta(name):
    """Ghidra's address minus the file's: 0x100000 for an ELF linked at 0 (PIE), which
    Ghidra's ELF loader moves there; 0 otherwise. ghidra_delta() checks it afterwards."""
    from image import Image
    image = Image(str(CORPUS / name))
    return 0x100000 if image.kind == "elf" and not image.base else 0


def gaddr(name, address):
    """A file address (cuts's, Borer's, the gate's) as Ghidra's."""
    return hex(int(address, 16) + expected_delta(name)) if address and address != "-" else address


def faddr(name, address):
    """A Ghidra address as the file's."""
    return hex(int(address, 16) - expected_delta(name)) if address else address


def cold_args(name):
    t = targets()[name]
    target = gaddr(name, (t.get("target") or {}).get("address") or "-")
    named = (t.get("named_function") or {}).get("name") or "-"
    string = (t.get("string") or {}).get("text") or "-"
    inside = gaddr(name, (t.get("target") or {}).get("inside_address") or "-")
    return [target, named, string, inside]


def whole_args(g, name, extra_pre=(), cold=True):
    """analyzeHeadless arguments of one whole-binary run (after the project)."""
    pre = []
    if extra_pre:
        pre = ["-preScript", "ZwOptions.java", *extra_pre]
    post = g.script("all", f"/out/results/{name}.all.json", f"/out/results/{name}.texts.jsonl.gz",
                    *(cold_args(name) if cold else []))
    return ["-import", f"/corpus/{name}", *post[:2], *pre, *post[2:]]


def whole_argv(name, home, extra_pre=(), cold=True):
    """The full process argv (inside the sandbox) that whole_run starts."""
    g = ghidra(home, name)
    return [*g.java(), f"/out/projects/{name}", name, *whole_args(g, name, extra_pre, cold)]


def whole_run(name, home, extra_pre=(), cold=True, label="default"):
    g = ghidra(home, name)
    g.reset_project(name)
    for f in (g.home / "results").glob(f"{name}.*"):
        f.unlink()
    args = whole_args(g, name, extra_pre, cold)
    launched_ms = time.time() * 1000
    run = g.headless(name, args, timeout=6 * 3600)
    summary_path = g.home / "results" / f"{name}.all.json"
    summary = read_json(summary_path) if summary_path.exists() else None
    texts = g.home / "results" / f"{name}.texts.jsonl.gz"
    log_text = run["stdout"] + run["stderr"]
    result = {"binary": name, "config": label, "heap": g.heap, "launched_epoch_ms": launched_ms,
              "run": G.slim(run), "summary": summary,
              "analysis": G.last_analysis_report(g.home) or G.parse_analysis_log(log_text),
              "options_log": [l for l in log_text.splitlines() if "ZWOPTIONS" in l],
              "errors_log": [l[:300] for l in log_text.splitlines() if l.startswith("ERROR")][:30],
              "project_bytes": g.project_bytes(name), "texts_bytes": texts.stat().st_size if texts.exists() else None,
              "load_average_1m": os.getloadavg()[0]}
    result["retained_bytes"] = result["project_bytes"] + (result["texts_bytes"] or 0)
    ok = run["exit_code"] == 0 and not run["timed_out"] and summary is not None
    result["status"] = "complete" if ok else ("timeout" if run["timed_out"] else "failed")
    return result


def step_ghidra_m1():
    for name in binaries():
        log("ghidra m1 default", name)
        result = whole_run(name, DEFAULT_HOME)
        write_json(OUT / "raw" / "ghidra-m1" / f"{name}.default.json", result)
        s = result["summary"] or {}
        log("  ", result["status"], "wall", result["run"]["wall_s"], "cpu", result["run"]["cpu_s"],
            "rss", result["run"]["peak_rss_kib"], "fns", s.get("functions"), "ok", s.get("decompiled"),
            "timeouts", s.get("timeouts"), "fail", s.get("failures"))
        if result["status"] == "complete":
            g = ghidra(DEFAULT_HOME, name)
            inv = g.headless(name, ["-process", name, "-noanalysis", "-readOnly",
                                    *g.script("inventory", f"/out/results/{name}.inventory.json.gz")])
            log("   inventory", inv["exit_code"], inv["wall_s"])


def step_ghidra_tuned():
    for name in binaries():
        for rep in range(int(os.environ.get("GC_TUNED_REPS", "1"))):
            log("ghidra m1 tuned", name, rep)
            result = whole_run(name, "ghidra-tuned", extra_pre=TUNED_OFF, cold=False, label="tuned")
            write_json(OUT / "raw" / "ghidra-m1" / f"{name}.tuned{'' if rep == 0 else rep}.json", result)
            s = result["summary"] or {}
            log("  ", result["status"], "wall", result["run"]["wall_s"], "cpu", result["run"]["cpu_s"],
                "rss", result["run"]["peak_rss_kib"], "fns", s.get("functions"), "ok", s.get("decompiled"))


def step_ghidra_fast():
    for name in binaries():
        log("ghidra m1 fast", name)
        result = whole_run(name, "ghidra-fast", extra_pre=FAST_OFF, cold=False, label="fast")
        write_json(OUT / "raw" / "ghidra-m1" / f"{name}.fast.json", result)
        s = result["summary"] or {}
        log("  ", result["status"], "wall", result["run"]["wall_s"], "cpu", result["run"]["cpu_s"],
            "rss", result["run"]["peak_rss_kib"], "fns", s.get("functions"), "ok", s.get("decompiled"),
            "timeouts", s.get("timeouts"))


def _sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _tree_matches_zip(zip_path, root):
    """Every regular file of the zip is on disk under root with the zip's size and CRC-32."""
    import zipfile
    import zlib
    checked, bad = 0, []
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            path = Path(root) / info.filename
            try:
                if path.stat().st_size != info.file_size:
                    bad.append(f"size {info.filename}")
                    continue
                crc = 0
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        crc = zlib.crc32(chunk, crc)
                if crc != info.CRC:
                    bad.append(f"crc {info.filename}")
            except OSError:
                bad.append(f"missing {info.filename}")
            checked += 1
    return {"files": checked, "mismatches": len(bad), "examples": bad[:10]}


def _tree_matches_tar(tar_path, root):
    """Every regular file and link of the tarball is on disk under root, files with the
    tarball's SHA-256."""
    import hashlib
    import tarfile
    checked, bad = 0, []
    with tarfile.open(tar_path) as t:
        for m in t:
            path = Path(root) / m.name
            try:
                if m.issym():
                    if os.readlink(path) != m.linkname:
                        bad.append(f"link {m.name}")
                elif m.isfile():
                    h = hashlib.sha256()
                    f = t.extractfile(m)
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                    if _sha256(path) != h.hexdigest():
                        bad.append(f"sha {m.name}")
                else:
                    continue
            except OSError:
                bad.append(f"missing {m.name}")
            checked += 1
    return {"entries": checked, "mismatches": len(bad), "examples": bad[:10]}


REUSED_CONFIGS = (("default", DEFAULT_HOME, (), True), ("tuned", "ghidra-tuned", TUNED_OFF, False))


def step_reuse():
    """Takes over Ghidra's whole-binary runs with default and with speed-tuned analysis
    (metric 1; the default run also holds the cold agent answers and the saved project the
    warm rows, texts and agent tasks read) from an earlier comparison (GC_REUSE_OUT,
    GC_REUSE_WORK), only after proving that Ghidra would get byte-identical inputs and the
    same configuration: the corpus files, the Ghidra zip and the JDK hash as recorded then
    and as published; the installed trees equal those archives file by file; the JVM
    arguments, heap sizes and analyzer lists recorded then equal this harness's; and each
    reused run's recorded process argv equals the argv this harness would start now (same
    target, name and string from the gate under test). Any failed check stops the step and
    nothing is copied. The proof is raw/reuse.json. Ghidra's texts (`ghidra_texts`) are
    exported again and compared with the earlier export (`texts_identical`)."""
    old = read_json(REUSE_OUT / "manifest.json")
    proof = {"from_results": str(REUSE_OUT), "from_work": str(REUSE_WORK), "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
             "load_average_1m_at_start": os.getloadavg()[0], "checks": {}, "reused": []}
    c = proof["checks"]
    old_corpus = {r["name"]: r["sha256"] for r in old["corpus"]}
    c["corpus_sha256_identical"] = {n: _sha256(CORPUS / n) == old_corpus.get(n) for n in ORDER}
    zip_path = G.GHIDRA_ROOT / "ghidra_12.2_PUBLIC_20261016.zip"
    jdk_path = G.GHIDRA_ROOT / "OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz"
    zsha, jsha = _sha256(zip_path), _sha256(jdk_path)
    c["ghidra_zip_sha256"] = {"now": zsha, "then": old["ghidra"]["zip_sha256"], "published": G.GHIDRA_ZIP_SHA256,
                              "ok": zsha == old["ghidra"]["zip_sha256"] == G.GHIDRA_ZIP_SHA256}
    c["jdk_sha256"] = {"now": jsha, "then": old["jdk"]["sha256"], "published": G.JDK_SHA256,
                       "ok": jsha == old["jdk"]["sha256"] == G.JDK_SHA256}
    c["ghidra_tree_equals_zip"] = _tree_matches_zip(zip_path, G.GHIDRA_ROOT)
    c["jdk_tree_equals_tarball"] = _tree_matches_tar(jdk_path, G.GHIDRA_ROOT / "jdk")
    c["jvm_arguments_identical"] = old["ghidra_jvm"] == G.LAUNCH_VMARGS + G.HEADLESS_VMARGS
    c["heap_identical"] = old["heap"] == {n: heap_for(n) for n in ORDER}
    c["tuned_analyzers_identical"] = old["tuned_analyzers_off"] == TUNED_OFF
    c["fast_analyzers_identical"] = old["fast_analyzers_off"] == FAST_OFF
    argv = {}
    for name in binaries():
        for label, home, pre, cold in REUSED_CONFIGS:
            rec = read_json(REUSE_OUT / "raw" / "ghidra-m1" / f"{name}.{label}.json")
            want = whole_argv(name, home, pre, cold)
            got = rec["run"]["argv"]
            argv[f"{name}.{label}"] = {"identical": got == want, "status": rec.get("status"),
                                       **({} if got == want else {"then": got, "now": want})}
    c["process_argv_identical"] = argv
    ok = (all(c["corpus_sha256_identical"].values()) and c["ghidra_zip_sha256"]["ok"] and c["jdk_sha256"]["ok"]
          and c["ghidra_tree_equals_zip"]["mismatches"] == 0 and c["jdk_tree_equals_tarball"]["mismatches"] == 0
          and c["jvm_arguments_identical"] and c["heap_identical"] and c["tuned_analyzers_identical"]
          and c["fast_analyzers_identical"]
          and all(v["identical"] and v["status"] == "complete" for v in argv.values()))
    proof["all_checks_pass"] = ok
    if ok:
        for name in binaries():
            for label, _home, _pre, _cold in REUSED_CONFIGS:
                src = REUSE_OUT / "raw" / "ghidra-m1" / f"{name}.{label}.json"
                dest = OUT / "raw" / "ghidra-m1" / src.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dest)
                proof["reused"].append({"file": f"raw/ghidra-m1/{src.name}", "sha256": _sha256(dest)})
        for home in (DEFAULT_HOME, "ghidra-tuned"):
            # (The argv check above already created WORK/home through G.Ghidra, so the
            # test is for the saved projects, not the directory.)
            if not any((WORK / home / "projects").glob("*/*.gpr")):
                shutil.copytree(REUSE_WORK / home, WORK / home, symlinks=True, dirs_exist_ok=True)
            missing = [n for n in binaries() if not (WORK / home / "projects" / n / f"{n}.gpr").exists()]
            if missing:
                raise SystemExit(f"reuse: projects missing after the copy in {home}: {missing}")
        proof["copied_homes"] = [str(WORK / h) for h in (DEFAULT_HOME, "ghidra-tuned")]
    proof["load_average_1m_at_end"] = os.getloadavg()[0]
    write_json(OUT / "raw" / "reuse.json", proof)
    log("reuse", "all checks pass" if ok else "REFUSED", json.dumps(c)[:2000])
    if not ok:
        raise SystemExit("reuse refused: a check failed (raw/reuse.json)")


def step_texts_identical():
    """Ghidra's texts and sidecars exported in this run against the earlier export, for
    every entry both exported: whether each record is identical, and identical apart from
    `decompile_ms` (the decompiler's own timing, which differs from run to run)."""
    result = {"from": str(REUSE_OUT / "raw" / "ghidra-texts"), "timing_fields": ["decompile_ms"], "binaries": {}}

    def canon(rec, drop=()):
        return json.dumps({k: v for k, v in rec.items() if k not in drop}, sort_keys=True)

    for name in binaries():
        now = read_json(OUT / "raw" / "ghidra-texts" / f"{name}.json.gz")
        then_path = REUSE_OUT / "raw" / "ghidra-texts" / f"{name}.json.gz"
        then = read_json(then_path) if then_path.exists() else {}
        common = sorted(set(now) & set(then), key=lambda a: int(a, 16))
        same_c = sum(1 for a in common if now[a].get("c") == then[a].get("c"))
        same = sum(1 for a in common if canon(now[a]) == canon(then[a]))
        drop = result["timing_fields"]
        same_but_timing = [a for a in common if canon(now[a], drop) == canon(then[a], drop)]
        result["binaries"][name] = {"now": len(now), "then": len(then), "common": len(common),
                                    "c_identical": same_c, "record_identical": same,
                                    "record_identical_but_timing": len(same_but_timing),
                                    "differ_but_timing": [a for a in common if a not in set(same_but_timing)][:20],
                                    "only_now": sorted(set(now) - set(then))[:20], "only_then": sorted(set(then) - set(now))[:20]}
        log("texts identical", name, len(common), same_c, same, len(same_but_timing))
    write_json(OUT / "raw" / "ghidra-texts-identical.json", result)


SEEDS = [20261119, 20261120]
REPLAY_SAMPLE = 100


class _Cfg:
    """The few fields of the Borer gate's Config that sample.draw reads."""

    def __init__(self, out):
        self.out = Path(out)


def sample_addresses(name):
    """The metric 4 sample (the gate's) and the metric 5 samples of both seeds."""
    from image import Image
    import sample as S
    picked = list(targets()[name]["sample"])
    image = Image(str(CORPUS / name))
    for seed in SEEDS:
        addrs, _rule, _inv = S.draw(_Cfg(BATCH4), image, name, REPLAY_SAMPLE, seed)
        picked += addrs
    t = targets()[name].get("target") or {}
    if t.get("address"):
        picked.append(t["address"])
    return sorted(set(picked), key=lambda a: int(a, 16))


def ghidra_delta(name, home=DEFAULT_HOME):
    """Ghidra loads a position-independent ELF at 0x100000, not at its link address 0:
    the difference between Ghidra's addresses and the file's (cuts's and Borer's), chosen
    as the candidate under which Ghidra's function entries and Borer's overlap most."""
    from image import Image
    inv_path = WORK / home / "results" / f"{name}.inventory.json.gz"
    inv = read_json(inv_path)
    ghidra_entries = {int(f["address"], 16) for f in inv["functions"]}
    borer = {int(r["address"], 16) for r in read_json(BATCH4 / "raw" / "inventory" / f"{name}.json.gz")["borer"]}
    base = int(inv["image_base"], 16)
    image = Image(str(CORPUS / name))
    candidates = {0, 0x100000, base - (image.base or 0)}
    return max(sorted(candidates), key=lambda d: len({a - d for a in ghidra_entries} & borer))


def shift_record(rec, delta):
    """A Ghidra record in the file's address space: every address field minus delta."""
    def fix(text):
        return hex(int(text, 16) - delta) if isinstance(text, str) and text.startswith("0x") else text
    sc = rec.get("sidecar")
    if sc:
        for table in ("globals", "values", "calls"):
            for v in (sc.get(table) or {}).values():
                if isinstance(v, dict) and "address" in v:
                    v["address"] = fix(v["address"])
        for hits in (sc.get("symbols") or {}).values():
            for h in hits:
                if "address" in h:
                    h["address"] = fix(h["address"])
        sc["delta"] = delta
        sc["function_name"] = rec.get("name")
    rec["delta"] = delta
    return rec


def step_ghidra_texts():
    """Ghidra's text and sidecar for every sampled entry, from the saved default project
    (read-only; a function Ghidra lacks is created in a transaction that is not saved)."""
    home = DEFAULT_HOME
    for name in binaries():
        g = ghidra(home, name)
        delta = ghidra_delta(name, home)
        addrs = sample_addresses(name)
        (g.home / "results" / f"{name}.addresses.txt").write_text("\n".join(hex(int(a, 16) + delta) for a in addrs) + "\n")
        log("ghidra texts", name, len(addrs))
        run = g.headless(name, ["-process", name, "-noanalysis", "-readOnly",
                                *g.script("list", f"/out/results/{name}.addresses.txt",
                                          f"/out/results/{name}.list.json.gz")])
        dest = OUT / "raw" / "ghidra-texts"
        dest.mkdir(parents=True, exist_ok=True)
        src = g.home / "results" / f"{name}.list.json.gz"
        if run["exit_code"] != 0 or not src.exists():
            log("   failed", run["exit_code"], run["stderr"][-500:], run["stdout"][-1500:])
            continue
        data = {hex(int(a, 16) - delta): shift_record(rec, delta) for a, rec in read_json(src).items()}
        write_json(dest / f"{name}.json.gz", data)
        inv = read_json(g.home / "results" / f"{name}.inventory.json.gz")
        for f in inv["functions"]:
            f["address"] = hex(int(f["address"], 16) - delta)
        inv["delta"] = delta
        write_json(dest / f"{name}.inventory.json.gz", inv)
        log("   address delta", hex(delta))
        statuses = {}
        for rec in data.values():
            statuses[rec.get("status")] = statuses.get(rec.get("status"), 0) + 1
        log("   ", statuses, "created", sum(1 for r in data.values() if r.get("created")), "wall", run["wall_s"])


# ------------------------------------------------------------------ Ghidra metrics 2, 3, 6

def ok_record(rec):
    return bool(rec) and rec.get("status") == "ok" and bool((rec.get("c") or "").strip())


def summarize(trials):
    good = [t for t in trials if t.get("ok")]
    return {"trials": len(trials), "ok_trials": len(good),
            "median_wall_s": median([t["wall_s"] for t in good]),
            "median_cpu_s": median([t["cpu_s"] for t in good]),
            "median_peak_rss_kib": median([t["peak_rss_kib"] for t in good]),
            "min_wall_s": min((t["wall_s"] for t in good), default=None),
            "max_wall_s": max((t["wall_s"] for t in good), default=None)}


def step_ghidra_first():
    """Metric 2, the fastest cold route: import without auto-analysis, create the function
    at the address, decompile it (one process, fresh project). The route with default
    auto-analysis is read from the metric 1 run (cold_answers)."""
    for name in binaries():
        g = ghidra("ghidra-first", name)
        target = targets()[name]["target"]["address"]
        trials = []
        for r in range(ROUNDS + 1):
            g.reset_project(name)
            out = g.home / "results" / f"{name}.one.json"
            if out.exists():
                out.unlink()
            run = g.headless(name, ["-import", f"/corpus/{name}", "-noanalysis", "-readOnly",
                                    *g.script("one", gaddr(name, target), f"/out/results/{name}.one.json")],
                             short=True)
            reply = read_json(out) if out.exists() else {}
            rec = reply.get("result") or {}
            trial = G.slim(run)
            trial.update(ok=run["exit_code"] == 0 and ok_record(rec), status=rec.get("status"),
                         created=rec.get("created"), lines=len((rec.get("c") or "").splitlines()))
            if r:
                trials.append(trial)
            log("ghidra m2 noanalysis", name, r, trial["ok"], trial["wall_s"], trial["cpu_s"], trial["peak_rss_kib"])
        write_json(OUT / "raw" / "ghidra-m2" / f"{name}.json",
                   {"binary": name, "address": target, "route": "import -noanalysis -readOnly + create function + decompile",
                    "summary": summarize(trials), "trials": trials, "first_text": (rec.get("c") or "")[:4000]})


def step_ghidra_warm():
    """Metric 3: a fresh headless process on the saved default project decompiling the
    target (CLI warm), and repeat requests to one live headless process (serve)."""
    for name in binaries():
        g = ghidra(DEFAULT_HOME, name)
        target = targets()[name]["target"]["address"]
        trials = []
        for r in range(ROUNDS + 1):
            out = g.home / "results" / f"{name}.warm.json"
            if out.exists():
                out.unlink()
            run = g.headless(name, ["-process", name, "-noanalysis", "-readOnly",
                                    *g.script("one", gaddr(name, target), f"/out/results/{name}.warm.json")],
                             short=True)
            reply = read_json(out) if out.exists() else {}
            rec = reply.get("result") or {}
            trial = G.slim(run)
            trial.update(ok=run["exit_code"] == 0 and ok_record(rec), status=rec.get("status"))
            if r:
                trials.append(trial)
            log("ghidra m3 cli", name, r, trial["ok"], trial["wall_s"])
        live = {"error": None}
        try:
            server = g.server(name, name)
            walls, oks = [], []
            for i in range(2 * ROUNDS + 2):
                start = time.perf_counter()
                reply = server.ask("decompile", gaddr(name, target))
                wall = time.perf_counter() - start
                if i:
                    walls.append(wall)
                    oks.append(ok_record(reply.get("result")))
            usage = server.close()
            live.update(ready_s=usage["ready_s"], calls=len(walls), ok_calls=sum(oks), median_wall_s=median(walls),
                        min_wall_s=min(walls), max_wall_s=max(walls), server=usage)
        except Exception as error:  # noqa: BLE001
            live["error"] = repr(error)[:500]
        write_json(OUT / "raw" / "ghidra-m3" / f"{name}.json",
                   {"binary": name, "address": target, "cli_warm": {"summary": summarize(trials), "trials": trials},
                    "live": live})
        log("ghidra m3 live", name, live.get("median_wall_s"), live.get("error"))


AGENT_TASKS = ["find_function_by_name", "find_by_string", "find_by_address", "decompile", "xrefs_to", "callers"]


def task_argument(name, task):
    t = targets()[name]
    if task == "find_function_by_name":
        return (t.get("named_function") or {}).get("name")
    if task == "find_by_string":
        return (t.get("string") or {}).get("text")
    if task == "find_by_address":
        return gaddr(name, t["target"]["inside_address"])
    return gaddr(name, t["target"]["address"])


def ghidra_listing(name, task, reply):
    """(listed addresses in the file's space, truncated) of one Ghidra reply."""
    if task == "xrefs_to":
        return {int(faddr(name, r["source"]), 16) for r in reply.get("references", [])}, False
    if task == "callers":
        return {int(faddr(name, c["address"]), 16) for c in reply.get("callers", [])}, False
    if task == "find_by_string":
        return {int(faddr(name, f), 16) for s in reply.get("strings", []) for f in s.get("functions", [])}, \
            len(reply.get("strings", [])) >= 64
    return set(), False


def ghidra_check(name, task, reply, ref):
    """Verdict for one Ghidra answer, by the gate's rules for cuts and Borer."""
    t = targets()[name]
    if not reply or reply.get("error"):
        return {"pass": False, "basis": "no answer"}
    if task == "find_function_by_name":
        want = (t.get("named_function") or {}).get("address")
        got = sorted(faddr(name, f["address"]) for f in reply.get("functions", []))
        return {"pass": want in got, "want": want, "got": got[:8], "basis": "symbol table address of the name"}
    if task == "find_by_address":
        got = faddr(name, (reply.get("function") or {}).get("address"))
        return {"pass": got == t["target"]["address"], "want": t["target"]["address"], "got": got,
                "basis": "the function start the interior address was sampled from"}
    if task == "decompile":
        rec = reply.get("result") or {}
        return {"pass": ok_record(rec), "status": rec.get("status"), "lines": len((rec.get("c") or "").splitlines()),
                "basis": "the whole function's C in one answer, decompiler status ok"}
    import importlib
    m6 = importlib.import_module("m6_agent")
    if ref is None:
        return {"pass": False, "basis": "no reference"}
    listed, truncated = ghidra_listing(name, task, reply)
    judged = m6.verdict(task, ref, listed, truncated)
    return judged


def reference_for(name, probe):
    import reference
    t = targets()[name]
    try:
        return reference.reference(str(CORPUS / name), int(t["target"]["address"], 16),
                                   (t.get("string") or {}).get("text"), probe)
    except Exception as error:  # noqa: BLE001
        log("   reference failed", name, repr(error)[:200])
        return None


def step_ghidra_agent():
    """Metric 6 for Ghidra: one headless process per task on the saved project (CLI warm),
    repeat requests to one live process, and the cold route from the metric 1 run."""
    for name in binaries():
        g = ghidra(DEFAULT_HOME, name)
        result = {"binary": name, "tasks": {}}
        replies = {}
        for task in AGENT_TASKS:
            arg = task_argument(name, task)
            entry = {"argument": arg}
            if not arg:
                entry["status"] = "no_argument"
                result["tasks"][task] = entry
                continue
            trials, reply = [], {}
            for r in range(ROUNDS):
                out = g.home / "results" / f"{name}.q.json"
                if out.exists():
                    out.unlink()
                run = g.headless(name, ["-process", name, "-noanalysis", "-readOnly",
                                        *g.script("query", task, arg, f"/out/results/{name}.q.json")], short=True)
                reply = read_json(out) if out.exists() else {}
                trial = G.slim(run)
                trial["ok"] = run["exit_code"] == 0 and bool(reply)
                trials.append(trial)
            entry["cli_warm"] = summarize(trials)
            entry["cli_warm"]["reply_head"] = json.dumps(reply)[:400]
            replies.setdefault(task, {})["cli_warm"] = reply
            result["tasks"][task] = entry
            log("ghidra m6 cli", name, task, entry["cli_warm"]["median_wall_s"])
        try:
            server = g.server(name, name)
            for task in AGENT_TASKS:
                arg = result["tasks"][task].get("argument")
                if not arg:
                    continue
                walls, reply = [], {}
                for i in range(ROUNDS + 1):
                    start = time.perf_counter()
                    reply = server.ask(task, arg)
                    if i:
                        walls.append(time.perf_counter() - start)
                result["tasks"][task]["live"] = {"calls": len(walls), "median_wall_s": median(walls)}
                replies[task]["live"] = reply
            result["live_server"] = server.close()
        except Exception as error:  # noqa: BLE001
            result["live_error"] = repr(error)[:500]
        # Cold: the same tasks answered right after auto-analysis in the metric 1 process.
        m1 = OUT / "raw" / "ghidra-m1" / f"{name}.default.json"
        if m1.exists():
            m1r = read_json(m1)
            cold = (m1r.get("summary") or {}).get("cold_answers") or {}
            launched = m1r.get("launched_epoch_ms")
            for task in AGENT_TASKS:
                c = cold.get(task)
                live_reply = (replies.get(task) or {}).get("live")
                if c and launched and (c.get("reply") or {}).get("argument") != task_argument(name, task) \
                        and live_reply is not None:
                    # The metric 1 process was given the file address, not Ghidra's (a
                    # PIE ELF before the address shift was applied): analysis time from
                    # that process plus this answer's own compute time in the live process.
                    done = cold["analysis_done"]
                    secs = live_reply.get("seconds") or 0
                    result["tasks"][task]["cli_cold"] = {
                        "wall_s": (done["epoch_ms"] - launched) / 1000 + secs,
                        "cpu_s": done["jvm_cpu_s"] + done["children_cpu_s"] + secs,
                        "peak_rss_kib": done["jvm_hwm_kib"] + max(done["children_rss_kib"], 0),
                        "basis": "derived: import + default auto-analysis in the metric 1 process (to the end of analysis) plus the answer's own compute time measured in the live process"}
                    replies[task]["cli_cold"] = live_reply
                    continue
                if c and launched:
                    done = c["done"]
                    result["tasks"][task]["cli_cold"] = {
                        "wall_s": (done["epoch_ms"] - launched) / 1000,
                        "cpu_s": done["jvm_cpu_s"] + done["children_cpu_s"],
                        "peak_rss_kib": done["jvm_hwm_kib"] + max(done["children_rss_kib"], 0),
                        "basis": "import + default auto-analysis + this answer, in the metric 1 process: wall from launch to the answer; CPU of the JVM plus the decompiler processes alive then (finished analyzer decompilers are not counted: a lower bound); JVM high-water RSS plus the live decompilers' RSS then"}
                    replies[task]["cli_cold"] = c["reply"]
        probe = set()
        for mode, reply in (replies.get("xrefs_to") or {}).items():
            probe |= ghidra_listing(name, "xrefs_to", reply)[0]
        ref = reference_for(name, probe)
        for task in AGENT_TASKS:
            for mode, reply in (replies.get(task) or {}).items():
                verdict = ghidra_check(name, task, reply, ref)
                result["tasks"][task].setdefault(mode, {})["answer_correct"] = bool(verdict.get("pass"))
                result["tasks"][task][mode]["verdict"] = {k: v for k, v in verdict.items()
                                                          if not isinstance(v, (list, set)) or len(v) < 40}
        write_json(OUT / "raw" / "ghidra-m6" / f"{name}.json", result)
        log("ghidra m6", name, {t: {m: v.get("answer_correct") for m, v in e.items() if isinstance(v, dict)}
                                for t, e in result["tasks"].items()})


# ------------------------------------------------------------------ cuts and Borer, same wrapper

def peer_ro():
    return [(CUTS.parent, "/zw"), (BORER.parent, "/borer")]


def zw(*args):
    return [f"/zw/{CUTS.name}", *args]


def bo(*args):
    return [f"/borer/{BORER.name}", *args]


BORER_ENV = {"BORER_NO_UPDATE_CHECK": "1", "XDG_CACHE_HOME": "/out/state/cache", "XDG_CONFIG_HOME": "/out/state/config",
             "XDG_DATA_HOME": "/out/state/data", "HOME": "/out/state/home"}


def peer_dir(tool, name, sub):
    d = WORK / "peers" / tool / name / sub
    d.mkdir(parents=True, exist_ok=True)
    return d


def fresh_dir(path):
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    for sub in ("cache", "config", "data", "home"):
        (path / "state" / sub).mkdir(parents=True, exist_ok=True)
    (path / "home").mkdir(exist_ok=True)
    return path


def measured_peer(out_dir, argv, env=None, timeout=1800):
    return G.measured(argv, out_dir, ro=peer_ro(), env=env, timeout=timeout)


def combine(runs):
    return {"processes": len(runs), "wall_s": sum(r["wall_s"] for r in runs),
            "cpu_s": sum(r["cpu_s"] or 0 for r in runs),
            "peak_rss_kib": max(r["peak_rss_kib"] for r in runs),
            "ok": all(r["exit_code"] == 0 and not r["timed_out"] for r in runs)}


def cuts_sweep(name, d):
    runs = []
    imp = measured_peer(d, zw("import", f"/corpus/{name}", "--store", "/out/store"))
    runs.append(imp)
    try:
        binary_id = json.loads(imp["stdout"])["binary_id"]
    except (ValueError, KeyError):
        return combine(runs), {"error": "import " + imp["stderr"][:300]}
    prep = measured_peer(d, zw("sweep-prepare", binary_id, "--store", "/out/store"))
    runs.append(prep)
    try:
        sweep_id = json.loads(prep["stdout"])["sweep_id"]
    except (ValueError, KeyError):
        return combine(runs), {"error": "prepare " + prep["stderr"][:300]}
    run = measured_peer(d, zw("sweep-run", binary_id, sweep_id, "--store", "/out/store", "--all", "--workers", "1",
                              "--time-budget", "900"), timeout=1200)
    runs.append(run)
    prog = G.measured(zw("sweep-progress", binary_id, sweep_id, "--store", "/out/store"), d, ro=peer_ro())
    try:
        progress = json.loads(prog["stdout"])
    except ValueError:
        progress = {}
    meta = {"binary_id": binary_id, "sweep_id": sweep_id,
            **{k: progress.get(k) for k in ("candidate_count", "complete", "partial", "unsupported", "failed", "pending")}}
    return combine(runs), meta


def borer_index(name, d):
    run = measured_peer(d, bo("index", f"/corpus/{name}"), env=BORER_ENV)
    m = re.search(r"indexed (\d+) functions", run["stdout"] + run["stderr"])
    panics = len(re.findall(r"panicked at", run["stderr"]))
    return combine([run]), {"indexed": int(m.group(1)) if m else None, "panics": panics}


def step_peers_m1():
    for name in binaries():
        result = {"binary": name}
        for tool, fn in (("cuts", cuts_sweep), ("borer", borer_index)):
            trials = []
            for r in range(ROUNDS):
                d = fresh_dir(peer_dir(tool, name, f"m1-{r}"))
                agg, meta = fn(name, d)
                agg.update(meta)
                agg["retained_bytes"] = tree_bytes(d / ("store" if tool == "cuts" else "state"))
                trials.append(agg)
                log("peer m1", tool, name, r, agg["ok"], round(agg["wall_s"], 2), agg["cpu_s"], agg["peak_rss_kib"])
            result[tool] = {"summary": summarize(trials), "trials": trials}
        write_json(OUT / "raw" / "peers-m1" / f"{name}.json", result)


def step_peers_first():
    """Metric 2 through the same wrapper: cuts's one-call `decompile <path> <address>` on
    an empty store, Borer's `decompile` on an empty state directory."""
    for name in binaries():
        target = targets()[name]["target"]["address"]
        result = {"binary": name, "address": target}
        for tool in ("cuts", "borer"):
            trials = []
            for r in range(ROUNDS + 1):
                d = fresh_dir(peer_dir(tool, name, "first"))
                if tool == "cuts":
                    run = measured_peer(d, zw("decompile", f"/corpus/{name}", target, "--store", "/out/store"))
                    try:
                        reply = json.loads(run["stdout"])
                    except ValueError:
                        reply = {}
                    ok = run["exit_code"] == 0 and bool(reply.get("pseudocode")) and bool(reply.get("complete_text"))
                else:
                    run = measured_peer(d, bo("decompile", f"/corpus/{name}", target, "full", "0", "1000000"),
                                        env=BORER_ENV)
                    ok = run["exit_code"] == 0 and any(l.strip() and not l.startswith(("//", "#"))
                                                       for l in run["stdout"].splitlines())
                trial = G.slim(run)
                trial["ok"] = ok
                if r:
                    trials.append(trial)
            result[tool] = {"summary": summarize(trials), "trials": trials}
            log("peer m2", tool, name, result[tool]["summary"]["median_wall_s"])
        write_json(OUT / "raw" / "peers-m2" / f"{name}.json", result)


class LiveMcp:
    """A stdio MCP server under the common wrapper (time inside the sandbox)."""

    def __init__(self, out_dir, inner, env=None):
        from mcpclient import Mcp
        tname = f"gc-{os.urandom(8).hex()}.time"
        self.tpath = Path(out_dir) / "tmp" / tname
        argv = G.live_argv(out_dir, peer_ro(), env or {}, tname, inner)
        self.mcp = Mcp(argv)
        self.sampler = G.TreeSampler(self.mcp.proc.pid, period=0.05)
        self.sampler.start()

    def call(self, tool, **args):
        payload, is_error, took = self.mcp.call(tool, _timeout=600, **args)
        return payload, is_error

    def close(self):
        try:
            self.mcp.proc.stdin.close()
        except OSError:
            pass
        try:
            self.mcp.proc.wait(timeout=60)
        except Exception:  # noqa: BLE001
            self.mcp.proc.kill()
            self.mcp.proc.wait()
        self.sampler.stop_flag.set()
        self.sampler.join()
        cpu, rss = G.read_time(self.tpath)
        return {"cpu_s": cpu, "peak_rss_kib_gnu_time": rss, "peak_rss_kib_tree_sampled": self.sampler.peak_kib,
                "peak_rss_kib": max(rss or 0, self.sampler.peak_kib)}


def timed_calls(fn, n):
    walls, last = [], None
    for i in range(n + 1):
        start = time.perf_counter()
        last = fn()
        if i:
            walls.append(time.perf_counter() - start)
    return {"calls": len(walls), "median_wall_s": median(walls), "min_wall_s": min(walls), "max_wall_s": max(walls)}, last


def step_peers_warm():
    """Metric 3 through the same wrapper: a fresh process against the store or index cache
    metric 1 left (cuts `decompile` by path, Borer `decompile`), and repeat calls on a live
    stdio MCP server (cuts `decompile` by binary_id, Borer `decompile`)."""
    for name in binaries():
        target = targets()[name]["target"]["address"]
        result = {"binary": name, "address": target}
        zd, bd = peer_dir("cuts", name, "m1-0"), peer_dir("borer", name, "m1-0")
        for tool, d in (("cuts", zd), ("borer", bd)):
            trials = []
            for r in range(ROUNDS + 1):
                if tool == "cuts":
                    run = measured_peer(d, zw("decompile", f"/corpus/{name}", target, "--store", "/out/store"))
                    try:
                        ok = bool(json.loads(run["stdout"]).get("complete_text"))
                    except ValueError:
                        ok = False
                else:
                    run = measured_peer(d, bo("decompile", f"/corpus/{name}", target, "full", "0", "1000000"),
                                        env=BORER_ENV)
                    ok = run["exit_code"] == 0 and bool(run["stdout"].strip())
                trial = G.slim(run)
                trial["ok"] = ok and run["exit_code"] == 0
                if r:
                    trials.append(trial)
            result[tool] = {"cli_warm": {"summary": summarize(trials), "trials": trials}}
            try:
                if tool == "cuts":
                    live = LiveMcp(d, [f"/zw/{CUTS_MCP.name}", "--store", "/out/store", "--import-root", "/corpus",
                                       "--jobs", "1", "--sweep-jobs", "1"])
                    payload, _ = live.call("decompile", path=name, address=target)
                    binary_id = payload.get("binary_id") if isinstance(payload, dict) else None
                    stats, last = timed_calls(lambda: live.call("decompile", binary_id=binary_id, address=target), 2 * ROUNDS + 1)
                    stats["ok"] = isinstance(last[0], dict) and bool(last[0].get("complete_text"))
                else:
                    live = LiveMcp(d, bo(), BORER_ENV)
                    live.call("load_binary", path=f"/corpus/{name}")
                    stats, last = timed_calls(lambda: live.call("decompile", address=target, limit=1000000), 2 * ROUNDS + 1)
                    stats["ok"] = bool(last[0]) and not last[1]
                stats["server"] = live.close()
                result[tool]["live"] = stats
            except Exception as error:  # noqa: BLE001
                result[tool]["live"] = {"error": repr(error)[:400]}
            log("peer m3", tool, name, result[tool]["cli_warm"]["summary"]["median_wall_s"],
                result[tool]["live"].get("median_wall_s"))
        write_json(OUT / "raw" / "peers-m3" / f"{name}.json", result)


CUTS_TASK = {
    "find_function_by_name": lambda a: ("find-function", [a]),
    "find_by_string": lambda a: ("find-string", [a, "--max-references", "128", "--limit", "32"]),
    "find_by_address": lambda a: ("function-at", [a]),
    "decompile": lambda a: ("decompile", [a]),
    "xrefs_to": lambda a: ("xrefs", [a, "--limit", "256"]),
    "callers": lambda a: ("callers", [a, "--limit", "256"]),
}
BORER_TASK = {
    "find_function_by_name": lambda p, a: ["functions", p, a],
    "find_by_string": lambda p, a: ["findstr", p, a],
    "find_by_address": lambda p, a: ["addr", p, a],
    "decompile": lambda p, a: ["decompile", p, a],
    "xrefs_to": lambda p, a: ["xrefs", p, a],
    "callers": lambda p, a: ["callgraph", p, a, "callers"],
}


def file_argument(name, task):
    t = targets()[name]
    return {"find_function_by_name": (t.get("named_function") or {}).get("name"),
            "find_by_string": (t.get("string") or {}).get("text"),
            "find_by_address": t["target"]["inside_address"]}.get(task, t["target"]["address"])


def step_peers_agent():
    """Metric 6 through the same wrapper. cuts: the one-call commands given only the path,
    cold (new empty store per run) and warm (the store the same command used). Borer: the
    same CLI commands, cold (new empty state) and warm (metric 1's index cache). The
    answers' correctness is the Borer gate's verdict (GC_GATE) for the same builds."""
    for name in binaries():
        b4 = read_json(BATCH4 / "raw" / "m6-agent" / f"{name}.json")
        result = {"binary": name, "tasks": {}}
        for task in AGENT_TASKS:
            arg = file_argument(name, task)
            entry = {"argument": arg}
            if not arg:
                result["tasks"][task] = {"status": "no_argument"}
                continue
            command, extra = CUTS_TASK[task](arg)
            zwarm = peer_dir("cuts", name, "agent-warm")
            measured_peer(zwarm, zw(command, f"/corpus/{name}", *extra, "--store", "/out/store"))  # prime
            for mode in ("cli_cold", "cli_warm"):
                trials = []
                for r in range(ROUNDS):
                    d = fresh_dir(peer_dir("cuts", name, "agent-cold")) if mode == "cli_cold" else zwarm
                    run = measured_peer(d, zw(command, f"/corpus/{name}", *extra, "--store", "/out/store"))
                    trial = G.slim(run)
                    trial["ok"] = run["exit_code"] == 0
                    trials.append(trial)
                entry.setdefault("cuts", {})[mode] = summarize(trials)
            bwarm = peer_dir("borer", name, "m1-0")
            for mode in ("cli_cold", "cli_warm"):
                trials = []
                for r in range(ROUNDS):
                    d = fresh_dir(peer_dir("borer", name, "agent-cold")) if mode == "cli_cold" else bwarm
                    run = measured_peer(d, bo(*BORER_TASK[task](f"/corpus/{name}", arg)), env=BORER_ENV)
                    trial = G.slim(run)
                    trial["ok"] = run["exit_code"] == 0
                    trials.append(trial)
                entry.setdefault("borer", {})[mode] = summarize(trials)
            t4 = b4["tasks"].get(task) or {}
            zo = t4.get("cuts_one_call") or {}
            bo4 = t4.get("borer") or {}
            entry["cuts"]["answer_correct_gate"] = {m: (zo.get(m) or {}).get("answer_correct") for m in
                                                       ("cli_cold", "cli_warm", "mcp_live")}
            entry["borer"]["answer_correct_gate"] = {m: (bo4.get(m) or {}).get("answer_correct") for m in
                                                       ("cli", "cli_cold", "mcp_live")}
            result["tasks"][task] = entry
            log("peer m6", name, task, entry["cuts"]["cli_warm"]["median_wall_s"], entry["borer"]["cli_warm"]["median_wall_s"])
        # live servers, one per tool
        try:
            live = LiveMcp(peer_dir("cuts", name, "agent-warm"),
                           [f"/zw/{CUTS_MCP.name}", "--store", "/out/store", "--import-root", "/corpus", "--jobs", "1",
                            "--sweep-jobs", "1"])
            payload, _ = live.call("decompile", path=name, address=targets()[name]["target"]["address"])
            binary_id = payload.get("binary_id") if isinstance(payload, dict) else None
            tools = {"find_function_by_name": ("find_function", "name"), "find_by_string": ("find_string", "text"),
                     "find_by_address": ("function_at", "address"), "decompile": ("decompile", "address"),
                     "xrefs_to": ("xrefs", "address"), "callers": ("callers", "address")}
            for task, (tool, key) in tools.items():
                arg = file_argument(name, task)
                if not arg:
                    continue
                stats, _ = timed_calls(lambda: live.call(tool, binary_id=binary_id, **{key: arg}), ROUNDS)
                result["tasks"][task]["cuts"]["live"] = stats
            result["cuts_live_server"] = live.close()
        except Exception as error:  # noqa: BLE001
            result["cuts_live_error"] = repr(error)[:400]
        try:
            live = LiveMcp(peer_dir("borer", name, "m1-0"), bo(), BORER_ENV)
            live.call("load_binary", path=f"/corpus/{name}")
            tools = {"find_function_by_name": ("functions", "filter"), "find_by_string": ("find_function_by_string", "filter"),
                     "find_by_address": ("function", "address"), "decompile": ("decompile", "address"),
                     "xrefs_to": ("xrefs", "address")}
            for task, (tool, key) in tools.items():
                arg = file_argument(name, task)
                if not arg:
                    continue
                stats, _ = timed_calls(lambda: live.call(tool, **{key: arg}), ROUNDS)
                result["tasks"][task]["borer"]["live"] = stats
            stats, _ = timed_calls(lambda: live.call("callgraph", address=file_argument(name, "callers"), callers=True),
                                   ROUNDS)
            result["tasks"]["callers"]["borer"]["live"] = stats
            result["borer_live_server"] = live.close()
        except Exception as error:  # noqa: BLE001
            result["borer_live_error"] = repr(error)[:400]
        write_json(OUT / "raw" / "peers-m6" / f"{name}.json", result)


# ------------------------------------------------------------------ quality and replay

def step_quality():
    """Metric 4 on the gate's 200 sampled entries: Ghidra's texts (ghidra_texts) parsed
    like Borer's; cuts's and Borer's re-parsed from the gate's texts with the same code (the
    gate's call rule and the binary's symbols, when the gate stored them)."""
    import m4_quality as Q
    for name in binaries():
        texts4 = read_json(BATCH4 / "raw" / "m4-quality" / f"{name}.texts.json.gz")
        gtexts = read_json(OUT / "raw" / "ghidra-texts" / f"{name}.json.gz")
        inventory = read_json(BATCH4 / "raw" / "inventory" / f"{name}.json.gz")
        sym_path = BATCH4 / "raw" / "m4-quality" / f"{name}.symbols.json.gz"
        known = frozenset(read_json(sym_path)["names"]) if sym_path.exists() else frozenset()
        bmap = {r["address"]: r for r in inventory["borer"]}
        sample = targets()[name]["sample"]
        rows = {"cuts": [], "borer": [], "ghidra": []}
        statuses = {}
        for a in sample:
            t = texts4.get(a) or {}
            z = Q.analyze_cuts(t.get("cuts") or [], t.get("cuts_meta") or {}, a, known)
            b = Q.analyze_borer(t.get("borer") or [], known)
            rec = gtexts.get(a) or {"status": "not_captured"}
            statuses[rec.get("status")] = statuses.get(rec.get("status"), 0) + 1
            g = Q.analyze_ghidra((rec.get("c") or "").splitlines() if rec.get("status") == "ok" else [],
                                 rec.get("instructions"), known, (rec.get("sidecar") or {}).get("userops") or (),
                                 (rec.get("sidecar") or {}).get("types"))
            for tool, row in (("cuts", z), ("borer", b), ("ghidra", g)):
                row["address"] = a
                rows[tool].append(row)
        branching = {a for a in sample if bmap.get(a, {}).get("blocks", 0) >= 4}
        result = {"binary": name, "sample_size": len(sample), "ghidra_statuses": statuses,
                  "ghidra_created_functions": sum(1 for a in sample if (gtexts.get(a) or {}).get("created")),
                  **{tool: Q.aggregate(rows[tool], len(sample)) for tool in rows},
                  "branching_subset": {"size": len(branching),
                                       **{tool: Q.aggregate([r for r in rows[tool] if r["address"] in branching],
                                                            len(branching)) for tool in rows}},
                  "per_function": rows}
        b4 = read_json(BATCH4 / "raw" / "m4-quality" / f"{name}.json")
        result["reparse_matches_gate"] = {tool: all(result[tool].get(k) == b4[tool].get(k) for k in
                                                      ("share_structured", "median_lines_per_instruction",
                                                       "share_named_call_targets_among_functions_with_calls",
                                                       "share_call_arguments_among_functions_with_calls"))
                                            for tool in ("cuts", "borer")}
        write_json(OUT / "raw" / "m4-quality" / f"{name}.json", result)
        log("m4", name, {t: (round(result[t]["share_structured"] or 0, 3), result[t]["median_lines_per_instruction"])
                         for t in rows}, result["reparse_matches_gate"])


def step_replay():
    """Metric 5: native replay of all three tools on both seeds, in one run per seed, with
    Ghidra's texts from ghidra_texts. cuts's and Borer's texts are the gate build's (GC_TEXTS_FROM, or captured)."""
    os.environ["GHIDRA_TEXTS"] = str(OUT / "raw" / "ghidra-texts")
    import importlib
    import replay as R
    importlib.reload(R)
    from common import Config
    bench_out = WORK / "replay-out"
    for sub in ("inventory", "m1-sweep"):
        if not (bench_out / "raw" / sub).exists():
            shutil.copytree(BATCH4 / "raw" / sub, bench_out / "raw" / sub)
    shutil.copyfile(BATCH4 / "manifest.json", bench_out / "manifest.json")
    os.environ.update(BENCH_OUT=str(bench_out), BENCH_CPU=G.CPU,
                      CUTS_BIN=str(CUTS), CUTS_MCP_BIN=str(CUTS_MCP), BORER_BIN=str(BORER),
                      BENCH_ONLY=",".join(binaries()))
    os.environ.setdefault("QEMU_AARCH64", "/root/cuts-bench/tools/qemu-aarch64")
    for seed in SEEDS:
        os.environ["BENCH_SEED"] = str(seed)
        os.environ["BENCH_WORK"] = str(WORK / f"replay-work-{seed}")
        cfg = Config()
        tc = R.Toolchain(cfg.work / "native-replay", cfg.cpu)
        (cfg.work / "native-replay").mkdir(parents=True, exist_ok=True)
        for row in cfg.binaries():
            n = row["name"]
            cache = cfg.work / "native-replay" / n / "texts.json.gz"
            src = Path(TEXTS_FROM) / n / "texts.json.gz" if TEXTS_FROM else None
            (cfg.work / n).mkdir(parents=True, exist_ok=True)
            if not cache.exists() and src and src.exists():
                cache.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, cache)
            try:
                res = R.replay_binary(cfg, row, REPLAY_SAMPLE, tc, keep_sources=False)
                res["status"] = "ran"
            except Exception as error:  # noqa: BLE001
                res = {"binary": n, "status": "failed", "error": repr(error)[:1500]}
            write_json(OUT / "raw" / f"m5-native-seed{seed}" / f"{n}.json", res)
            log("m5", seed, n, {t: (v["passed"], v["structured_and_passed"]) for t, v in (res.get("tools") or {}).items()})


STEPS = {"setup": step_setup, "ghidra_m1": step_ghidra_m1, "ghidra_tuned": step_ghidra_tuned,
         "ghidra_fast": step_ghidra_fast,
         "ghidra_first": step_ghidra_first, "ghidra_warm": step_ghidra_warm, "ghidra_agent": step_ghidra_agent,
         "peers_m1": step_peers_m1, "peers_first": step_peers_first, "peers_warm": step_peers_warm,
         "peers_agent": step_peers_agent, "quality": step_quality, "replay": step_replay,
         "ghidra_texts": step_ghidra_texts, "scripts": step_scripts, "reuse": step_reuse,
         "texts_identical": step_texts_identical}


def main():
    for step in sys.argv[1:]:
        log("=== step", step, "load", os.getloadavg()[0])
        STEPS[step]()


if __name__ == "__main__":
    main()

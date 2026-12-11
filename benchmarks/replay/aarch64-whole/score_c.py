import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from oracle import make_driver, qemu, routines, verify, flags

parser = argparse.ArgumentParser(description="Compile and execute scoped AArch64 candidate C against the whole-fixture oracle.")
parser.add_argument("input", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--return-omitted", type=Path, help="JSON array of entries whose source has no return value")
options = parser.parse_args()
return_omitted = set(json.loads(options.return_omitted.read_text())) if options.return_omitted else set()
raw = options.input.read_bytes()
candidates = json.loads(raw)
if not isinstance(candidates, dict) or any(not isinstance(src, str) for src in candidates.values()):
    parser.error("expected a JSON object of address keys to C source strings")

eligible = {addr: row for addr, row in routines.items() if row["vectors"]}
extraneous = sorted(set(candidates) - set(eligible))
active = {addr: code for addr, code in candidates.items() if addr in eligible}
scored = {addr: dict(name=row["name"], status="missing", passed=0, total=len(row["vectors"]))
          for addr, row in eligible.items()}
preamble = """typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef signed char int8_t;
typedef signed short int16_t;
typedef int int32_t;
typedef long int64_t;
typedef unsigned long uintptr_t;
typedef long intptr_t;
typedef _Bool bool;
#define true 1
#define false 0
"""
compile_flags = [*flags, "-O2", "-fno-strict-aliasing", "-Werror=implicit-function-declaration",
                 "-fsanitize=undefined", "-fsanitize-trap=undefined"]

def test(current):
    names = [eligible[addr]["name"] for addr in current]
    driver, vectors = make_driver("candidate_", names)
    with TemporaryDirectory(prefix="cuts-score-c-") as temporary:
        tmp = Path(temporary)
        (tmp / "driver.c").write_text(driver)
        definitions = []
        for index, (addr, source) in enumerate(current.items()):
            path = f"candidate_{index}.c"
            code = preamble + f"extern unsigned candidate_{eligible[addr]['name']}(unsigned, unsigned, volatile unsigned *);\n" + source + "\n"
            (tmp / path).write_text(code)
            definitions.append(path)
        try:
            c = subprocess.run([*compile_flags, "driver.c", *definitions, "-o", "run.elf"],
                               cwd=tmp, capture_output=True, timeout=30)
            if c.returncode:
                return "compile_failure", c.stderr.decode(errors="replace")[:4000]
            execution = subprocess.run([qemu, "run.elf"], cwd=tmp, capture_output=True, timeout=5)
            if execution.returncode:
                return "execution_failure", {"code":execution.returncode, "stderr":execution.stderr.decode(errors="replace")[:4000]}
            try:
                return "scored", verify(execution.stdout, vectors)
            except AssertionError as err:
                return "execution_failure", str(err)
        except subprocess.TimeoutExpired as err:
            return "timeout", str(err)

def update(current):
    status, result = test(current)
    if status != "scored":
        if len(current) > 1:
            rows = list(current.items())
            middle = len(rows) // 2
            update(dict(rows[:middle]))
            update(dict(rows[middle:]))
        else:
            row = scored[next(iter(current))]
            row.update(status=status, diagnostic=result)
        return
    for addr, source in current.items():
        row = scored[addr]
        summary = result[row["name"]]
        row.update(status="passed" if not summary["failures"] else "wrong_behavior", **summary,
                   source_sha256=hashlib.sha256(source.encode()).hexdigest())
        if addr in return_omitted:
            row.update(status="missing_return", passed=0, passed_return=None)
            row["failures"] = [f for f in row["failures"] if (f["final_memory"], f["head"], f["tail"]) != (f["expected"]["final_memory"], 0x13579bdf, 0x2468ace0)]

if active:
    update(active)
report = dict(input_sha256=hashlib.sha256(raw).hexdigest(), extraneous_keys=extraneous,
              routines=scored, routine_counts={s:sum(r["status"] == s for r in scored.values())
                                              for s in sorted({r["status"] for r in scored.values()})},
              passed_vectors=sum(r["passed"] for r in scored.values()), total_vectors=sum(r["total"] for r in scored.values()),
              passed_memory_vectors=sum(r.get("passed_memory", 0) for r in scored.values()),
              compiler_flags=compile_flags)
options.output.write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps({k:v for k,v in report.items() if k != "routines"}, indent=2))


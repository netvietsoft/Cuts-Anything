"""Shared pieces of the pseudocode scorecard. Standard library only."""
import hashlib, json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HOLDOUT = REPO / "benchmarks" / "replay" / "agent-clue-holdout"

# The five scorecard inputs, pinned by SHA-256 (the agent-clue-holdout oracle digests).
INPUT_SHA256 = {
    "elf-x64-tar": "3ee2c3c0b4dd9aacebfd2f0fbae44bad36348203acff78a44888dd58c05f811c",
    "pe-x64-notepad.exe": "468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e",
    "pe-x64-ntdll.dll": "651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c",
    "macho-arm64-BootabilityBrain": "df0ab0fad1c77f50a6f4ea431df7f384677498257340caece639e43216e46058",
    "elf-x64-python3.12": "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f",
}
TASK_OF = {
    "elf-x64-tar": "tar-syscall",
    "pe-x64-notepad.exe": "notepad-bom",
    "pe-x64-ntdll.dll": "ntdll-rtluniform",
    "macho-arm64-BootabilityBrain": "macho-asn1-depth",
    "elf-x64-python3.12": "python-method-table",
}
INPUT_OF = {v: k for k, v in TASK_OF.items()}


def cuts_root():
    """The main checkout: for a linked git worktree, the checkout that owns it."""
    env = os.environ.get("CUTS_ROOT")
    if env:
        return Path(env)
    try:
        common_dir = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--path-format=absolute", "--git-common-dir"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        return Path(common_dir).parent
    except (OSError, subprocess.CalledProcessError):
        return REPO


def default_inputs_dir():
    return cuts_root() / ".tmp" / "scorecard-inputs"


def default_reference_dir():
    return cuts_root() / ".tmp" / "scorecard-reference"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_inputs(directory):
    """Map input name -> path, after checking every pinned SHA-256. Raises on a mismatch."""
    directory = Path(directory)
    out = {}
    for name, digest in INPUT_SHA256.items():
        path = directory / name
        if not path.is_file():
            raise SystemExit(f"missing input {path}: copy it once from /root/cuts-bench/corpus/{name}")
        got = sha256_file(path)
        if got != digest:
            raise SystemExit(f"input {path} has SHA-256 {got}, pinned {digest}")
        out[name] = path
    return out


def task_oracles(inputs):
    """Run the agent-clue-holdout byte oracles on the pinned inputs: task -> oracle record."""
    sys.path.insert(0, str(HOLDOUT))
    import oracles  # noqa: E402  (benchmarks/replay/agent-clue-holdout/oracles.py)
    return {task: oracles.ORACLES[task](str(inputs[INPUT_OF[task]])) for task in oracles.ORACLES}


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=1, sort_keys=False) + "\n", encoding="utf-8")

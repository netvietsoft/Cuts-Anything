# Newtonsoft.Json CIL sweep replay

The fixture is the 705,296-byte `lib/netstandard2.0/Newtonsoft.Json.dll` from the public Newtonsoft.Json 13.0.3 NuGet package. Use a Linux filesystem for the fixture, output directories, stores, and application binaries.

```sh
work=$(mktemp -d)
curl --fail --location --output "$work/newtonsoft.json.13.0.3.nupkg" \
  https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg
printf '%s  %s\n' 872fc189e638ab1056555b03aaa38f68bcb54286e221aa646eb1129babf63c77 \
  "$work/newtonsoft.json.13.0.3.nupkg" | sha256sum --check
python3 - "$work" <<'PY'
from pathlib import Path
import sys
from zipfile import ZipFile

work = Path(sys.argv[1])
with ZipFile(work / 'newtonsoft.json.13.0.3.nupkg') as package:
    (work / 'Newtonsoft.Json.dll').write_bytes(
        package.read('lib/netstandard2.0/Newtonsoft.Json.dll')
    )
PY
```

Build and run the independent .NET metadata oracle as described in [ORACLE.md](ORACLE.md), substituting `"$work/Newtonsoft.Json.dll"` and `"$work/oracle.json"` for the input and output. Set `baseline` and `candidate` to absolute paths to the corresponding release builds of `cuts-mcp`.

```sh
python3 benchmarks/replay/cil-newtonsoft/replay.py \
  --image "$work/Newtonsoft.Json.dll" --oracle "$work/oracle.json" \
  --baseline "$baseline" --candidate "$candidate" \
  --output "$work/results" --cpus 0-7 --rounds 5 --reopen --legacy-resume
```

The replay pins the DLL SHA-256, imports into a fresh store for each trial, and alternates baseline-first and candidate-first trials. Each HTTP MCP server has five worker jobs and four sweep jobs. Four independent MCP sessions claim slices of at most 32 MethodDefs. Sweep pages have up to 128 entries, and decompilation pages have up to 64 instructions. Every MethodDef is checked against the independent inventory, and every paged instruction is compared to its independent mnemonic, byte boundaries, and exact bytes.

The first trial per release also checks exception metadata against the oracle. It then shuts down the server, moves the imported fixture and its store snapshot outside the import root and object store, and uses a new server process to read every row and pin again. The legacy recovery check stops the baseline after its first published slice, starts the candidate in the same store, and checks that the completed original sweep has identical rows and pins to a fresh baseline sweep, including after removing the inputs.

Per-trial JSON captures every row and pin and records separate import, preparation, sweep, sweep-page, and pin-page times, along with server CPU time, peak RSS, and retained logical and allocated file bytes. The sweep time covers scheduled slices through completion. Pin-page time includes client-side verification. Server resource figures cover the initial server lifetime through warm retrieval. Timing starts with empty application stores, without dropping the kernel's filesystem cache. Compare timing and resource measurements with the reported coverage and the list of remaining opaque operations.

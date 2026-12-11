# Whole-binary pseudocode export on macOS gofmt

The [BootabilityBrain four-tool export](bootabilitybrain.md) uses the same scoring method on the larger arm64e macOS binary. It also rechecks the exact Ghidra-only addresses on both Mach-O inputs.

The [Mach-O inline-data validation](macho-inline-data.md) verifies the correction for the 52 false starts revealed by that comparison.

The [iOS and PlayStation comparison](mobile-platforms.md) uses the same exact-address delivery gate with independent Mach-O and ELF references.

The [single-process durable export benchmark](single-process-export.md) remeasures both inputs and checks the current exports against the two macOS reference ledgers.

The [durable container grouping benchmark](durable-commit-groups.md) measures the remaining iOS publication cost and verifies the partial cleanup path against the original instructions.

The [overlapped file sync benchmark](sweep-overlapped-sync.md) measures the next export latency change, its remaining gap to Borer on iOS, and checks unchanged text on five real artifacts.

A private comparison measures whole-library pseudocode delivery on a proprietary game DLL across all four tools. Its record is kept private.

The [Mach-O cleanup document verification](macho-cleanup-document.md) checks the new durable traces on iOS and macOS with original-byte and offline-read controls.

The [Mach-O cleanup memory benchmark](macho-cleanup-memory.md) extends that verification to original scalar loads and stores and measures the effect of the fixed trace budget.

The [Mach-O conditional cleanup benchmark](macho-cleanup-branches.md) verifies both destinations of the former register-tested branch stops and measures the cost of saving their continuations.

Each tool discovered functions from the same original Mach-O and exported pseudocode across the image using its stock or public workflow. The benchmark supplied no function addresses to the analyzers. It scored the saved text against 3,184 original Go function-table entries whose metadata bytes and first instruction bytes were independently verified. A run qualifies for the delivery gate when the workflow finishes and every reference entry has nonempty, address-attributed pseudocode.

| Tool | Median wall | Median CPU | Median peak RSS | All saved text rows | Reference entries with text | Qualified runs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything `2075dcd` | 6.126 s | 6.064 s | 35.3 MiB | 3,254 | 3,184 / 3,184 | 3 / 3 |
| Borer `0.3.0-dev` | 14.226 s | 13.750 s | 102.2 MiB | 3,185 | 3,184 / 3,184 | 3 / 3 |
| Stock Ghidra `12.2 PUBLIC` | 109.724 s | 108.894 s | 844.7 MiB | 3,321 | 3,184 / 3,184 | 3 / 3 |
| RE Argo `b020f2a` | 1.190 s | 1.188 s | 209.5 MiB | 3,262 | 3,176 / 3,184 | 0 / 3 |

Cuts Anything was 2.32× as fast as Borer and 17.91× as fast as Ghidra at the common reference-delivery requirement. The total output populations, persistence mechanisms and analysis depths differ. The result characterizes these routes on this input. RE Argo produced an archive sooner and missed eight verified entries. Seven were listed and returned `no instructions`. The eighth, `runtime.traceWriter.writeProcStatus` at `0x10006bcf0`, had no separate listing. Its first instruction appeared in two other reported body ranges.

Three fresh runs per tool used the same Ryzen 9 9950X3D under WSL2, logical CPU 28, private ext4 output directories, an offline sandbox, and a warm file cache from input hash checks. The tool batches ran in order, with Ghidra runs spanning both ends of the series. The timer includes tool startup, discovery, writing the full destination and normal exit. Each tool reproduced an identical address-attributed text export across all three runs. The reference image SHA-256 is `c12f60a5053c83f508a0de9380f65fee05b114c6c1e23a7f63a39a14b557b10b`.

## Export and output states

- **Cuts Anything** prepared a fresh native sweep, ran one publishing worker through all candidates, then reopened and exported every saved result through the public MCP pagination calls. Median time through native persistence was 4.362 s. The normalized export is synced. The 3,184 reference entries include 2,974 analyzer-complete and 210 partial results. Completeness is an analyzer state. An independent fresh MCP process re-exported a byte-identical archive with an empty corpus mount and the saved input snapshot unavailable.
- **Borer** ran stock `export --c --library`. It wrote C for 3,185 entries and excluded 67 original linker stubs. Its stock file contains 40 bodies with inline assembly markers, and its file format gives no comparable per-function semantic completeness state. Parsing the stock file into the common TSV was outside the measured interval.
- **Ghidra** ran stock headless import with default analysis. The postscript called the stock decompiler for every internal function and synced the output. Median analysis was 72 s and median export and publication was 25.681 s. All 3,321 requests returned C. The export logged 67 misaligned addresses outside the original reference cohort. Among reference entries, 1,316 texts include warning comments and 2,533 contain `BADSPACEBASE`. The API's text-emitted outcome and diagnostic comments are separately recorded.
- **RE Argo** ran stock `decompile-all --no-cache`, with stdout and stderr synced inside the timed wrapper. Each run delivered text for 3,262 of 3,274 listed entries. Exact address reconciliation against stock inventory and normalization ran after timing. Text for 2,818 reference entries contains explicit unmodeled-instruction markers. Another 358 emitted text without that marker.

## Behavioral evidence

At `go/ast.(*Ident).Pos` (`0x1000c3d30`), the original ARM64 body loads one word from the pointer in X0 and returns the loaded word. The exact original two instructions and the Cuts Anything and Borer exported bodies agreed on 256 QEMU-controlled return and memory checks. Both the Ghidra and RE Argo exports declare a void return and omit the load result. The independent two-state DIT fixture also verifies a stack output that is missing from the other three stock texts for `internal/runtime/sys.DITEnabled`. [DIT behavior](../aarch64-dit/README.md)

The two frozen 100-entry replays used the actual text archives. All four roles had the same original run and the same 79 and 81 replayable functions. Cuts Anything's existing adapter compiled 100 and 99 texts and passed 71 and 70. The shared generic adapter compiled only 8 and 4 Borer, 5 and 8 Ghidra, and 1 and 2 RE Argo texts. Those counts expose format, type and translation limits. They cannot rank the tools' semantic accuracy. The earlier replay with Borer's targeted MCP annotations passed 50 and 55 under the same original sample. The full behavior gate for all 3,184 entries remains open. [Frozen targeted replay](../native-replay/gofmt-frozen-replay.md)

## Replay

`measure_cuts.py` runs the full pipeline in the shared Linux benchmark sandbox, using the archived Ghidra harness and local release executables. The cohort evidence contains the peer runners, original metadata, exact tool hashes, complete text archives, and per-trial outcomes. Each tool's three identical text archives are stored once and indexed by the included trial layout. Invoke `score_exports.py` with the original input, independent Go reference JSON and one `--trial TOOL=PATH` per measurement. Each trial directory uses its native evidence manifest and its canonical export.

```bash
python3 -B score_exports.py --input /corpus/macho-arm64-gofmt \
  --reference /evidence/gofmt.reference.json \
  --trial cuts=/evidence/cuts/run-1 --trial borer=/evidence/borer/run-1 \
  --trial re-argo=/evidence/re-argo/run-1 --trial ghidra=/evidence/ghidra/run-1 \
  --output /new/score.json
```

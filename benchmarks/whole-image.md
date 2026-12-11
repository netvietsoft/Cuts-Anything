# Whole-image discovery and decompilation

The two ELF fixtures each contain 97 functions, including the entry point. They use the source generator from the [matched function corpus](function-corpus.md), with `-fno-unwind-tables -fno-asynchronous-unwind-tables` added to the compiler arguments. The function symbol tables remain available to both analyzers. There are no call edges between functions. Each image has a single executable load segment containing `.text`. LLVM symbol and disassembly output account for every byte in that segment as a function instruction or alignment padding.

## Results

Both tools found all 97 entries on each architecture in every trial, with zero missed or extra entries. All 194 functions passed the boundary and effect gates in both tools. cuts reported ELF symbol evidence for every entry and stored complete pseudocode for each function. Its x86-64 sweep reported partial discovery because it left 919 executable bytes unexplored. LLVM identifies every one of those bytes as alignment padding. Its AArch64 sweep reported complete discovery and covered all 1,008 executable bytes.

The measurements are medians of three runs per tool and architecture. The discovery interval ends when the tool has produced its function inventory. REA's discovery interval includes Ghidra auto-analysis.

| ELF | Tool | Discovery wall | Export wall | Total wall | Total CPU | Peak RSS |
|---|---|---:|---:|---:|---:|---:|
| x86-64 | cuts | 0.017 s | 3.88 s | 3.91 s | 0.35 s | 19.27 MiB |
| x86-64 | REA/Ghidra | 11.52 s | 12.05 s | 12.32 s | 11.93 s | 631.06 MiB |
| AArch64 | cuts | 0.019 s | 4.04 s | 4.09 s | 0.36 s | 19.02 MiB |
| AArch64 | REA/Ghidra | 14.32 s | 15.39 s | 15.72 s | 14.06 s | 661.39 MiB |

| ELF | Tool | Normalized JSON | Total retained | REA scratch at export |
|---|---|---:|---:|---:|
| x86-64 | cuts | 49,346 B | 615,836 B | |
| x86-64 | REA/Ghidra | 26,207 B | 26,207 B | 11,951,792 B |
| AArch64 | cuts | 46,155 B | 581,404 B | |
| AArch64 | REA/Ghidra | 25,968 B | 25,968 B | 11,984,221 B |

Within each tool and architecture, the three normalized exports had identical SHA-256 digests. After timing, fresh cuts MCP processes reopened all six stores and retrieved all 582 saved results by pinned artifact ID, with no import or analysis calls. The reopened instruction addresses, pseudocode and status matched the exports.

A subsequent untimed replay used the reviewed release build with SHA-256 `1ea1fadd69460d51c60139f82480c8cd5a2e6a914bfa7634eed3d6197ee9bd7f`. It discovered and exported all 194 functions and reproduced both timed cuts export digests. Timing values in the table come from the pinned benchmark build.

x86-64 trial report · AArch64 trial report

## Measurement

Each trial uses a fresh tool process and workspace on WSL2 ext4 with a warm OS page cache. Three rounds alternate tool order, pinning the command and its descendants to logical CPU 0. cuts uses one worker over MCP stdio. REA uses one Ghidra headless session and issues requests serially. Ghidra uses its standard ELF auto-analysis configuration.

The host has an AMD Ryzen 9 9950X3D, 32 visible logical CPUs, 61 GiB of visible RAM and Linux 6.18.58.1. The comparison uses cuts 0.1.0 release (Rust 1.100.0, IR schema 6, SSA schema 5, pseudocode schema 4) and REA 6.5.0 with Ghidra 12.1.4, Node 24.15.0 and OpenJDK 21. The trial reports record the executable and fixture digests.

For cuts, import the input and call `prepare_sweep` with default limits. Run `run_sweep_slice` in batches of up to 32 until no candidates are pending. Page the discovered results and unexplored ranges, then retrieve all available pseudocode by pinned artifact ID. For REA, start the bridge and list procedures with `list_procedures`. Call `analyze_function` for every address returned by the inventory. The harness supplies the input image, path and digest. The two tools select the entry addresses themselves.

Both exports retain one JSON record per discovered entry, including the address, status, rendered pseudocode and reported instruction starts when available. REA also records reported body size. Export wall time ends after writing this JSON. Total wall time and CPU time include process startup and shutdown. GNU time records peak RSS as Linux's maximum for the measured command and waited descendants. Disk figures use logical file sizes. cuts's retained size includes the export and its native input snapshot, sweep manifests, and semantic artifacts. REA's retained size counts the export and its scratch size is measured once at export before the bridge deletes the project during shutdown.

## Coverage

The independent truth is the set of defined ELF function symbols, cross-checked against LLVM instruction starts and function sizes. Extra and missed entries are set differences. The boundary gate requires exact equality of the rendered instruction-start set with LLVM's. The REA gate also compares the reported body size to the ELF symbol size.

The effect gate checks the expected operator or memory marker, a return marker, an expected constant and a successful status for the 96 return-bearing functions. It checks for the explicit self-loop in the entry point. This gate measures text-level effects. ABI recovery, types, data flow and functional equivalence remain unverified.

A one-run preflight used the earlier cuts executable with SHA-256 `d4abda19ba4375a72e2459349ed0c613e504b7571e33e1f051915faec0f8dc54`. It discovered only `_start` on each unwind-free image. Its timings cover one function per image and are excluded from the repeated measurements.

## Replay

The measurement scripts are in the WSL scratch directory `/tmp/cuts-whole-bench`. Use the fixture source recipe in [Matched ELF function corpus](function-corpus.md) with the compilation arguments in each trial report to rebuild the inputs. Verify digests and the independent inventory with `llvm-readelf-18 -W -l -s` and `llvm-objdump-18 -d`. The reports preserve the actual tool invocation, expected boundaries, per-trial outcome, and one pseudocode sample for each effect category and engine that discovered it.

```sh
export REA_ROOT=/opt/rea-mcp/node_modules/rea-agents
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
export GHIDRA_INSTALL_DIR=/tmp/cuts-ghidra.2K8Dip/ghidra_12.1.4_PUBLIC
export CARGO_TARGET_DIR=/tmp/cuts-whole-target
cargo build --release --bin cuts-mcp
python3 /tmp/cuts-whole-bench/whole.py \
  --cuts "$CARGO_TARGET_DIR/release/cuts-mcp" \
  --work /tmp/cuts-whole-replay --output benchmarks/results --trials 3
```

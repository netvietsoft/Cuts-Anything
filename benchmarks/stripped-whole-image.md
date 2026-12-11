# Stripped ELF whole-image discovery and decompilation

The x86-64 and AArch64 indexed fixtures each contain 97 functions, including an entry point that loops. Both cuts and REA/Ghidra discovered all 194 functions from inputs with the symbol tables stripped. Every function passed the LLVM boundary and pseudocode effect checks in all three rounds per engine. Removing the unwind index and unwind records from the fixture design exposes a different discovery workload. A separate optimized three-function fixture tests discovery through reachable direct calls.

## Indexed stripped inputs

cuts reported unwind-table evidence for all 97 entries on each architecture, with additional image-entry evidence for the entry point. It persisted complete pseudocode for every function. On x86-64, the sweep marked 919 executable bytes unexplored. LLVM classified each of them as alignment padding. On AArch64, the sweep covered all 1,008 executable bytes. Both engines discovered no extra entries on either architecture.

These are medians of three trials on the indexed inputs. Discovery wall time ends at the function inventory. Export wall time runs from the same start and ends when the normalized JSON has been written. Total wall and CPU include process startup and shutdown.

| ELF | Tool | Discovery wall | Export wall | Total wall | Total CPU | Peak RSS |
|---|---|---:|---:|---:|---:|---:|
| x86-64 | cuts | 0.0220 s | 5.15 s | 5.19 s | 0.35 s | 19.29 MiB |
| x86-64 | REA/Ghidra | 11.67 s | 12.29 s | 12.63 s | 12.28 s | 634.19 MiB |
| AArch64 | cuts | 0.0155 s | 3.66 s | 3.70 s | 0.33 s | 19.27 MiB |
| AArch64 | REA/Ghidra | 11.85 s | 12.37 s | 12.63 s | 12.42 s | 663.86 MiB |

| ELF | Tool | Normalized export | Total retained | REA scratch at export |
|---|---|---:|---:|---:|
| x86-64 | cuts | 49,346 B | 609,212 B | |
| x86-64 | REA/Ghidra | 25,990 B | 25,990 B | 12,392,930 B |
| AArch64 | cuts | 46,155 B | 574,649 B | |
| AArch64 | REA/Ghidra | 25,751 B | 25,751 B | 12,392,519 B |

Within each engine and architecture, the three normalized exports had identical SHA-256 digests. Fresh cuts MCP processes reopened all six stores and reproduced the status, instruction addresses and text of all 582 saved results using pinned pseudocode IDs. Reopening and verifying a whole saved inventory took a median 19.1 ms on x86-64 and 18.6 ms on AArch64 with the OS cache warm. REA`s bridge deletes the scratch project on exit. Its retained bytes measure the JSON export, so the table compares resource use for matched exported coverage and records the different native persistence behavior.

x86-64 trials · AArch64 trials

## Unwind-free inputs

On each bare 97-function image, both engines recovered only the entry point, which passed both gates. The other 96 functions have no call path from the entry, function symbols or unwind records. cuts marked discovery partial and reported 1,542 unexplored executable bytes on x86-64, of which 919 were padding and 623 were function code. All 1,004 unexplored bytes on AArch64 were function code. These trials measured an entry-only result.

Bare x86-64 trials · Bare AArch64 trials

The reachable-call fixtures each consist of `_start`, `reachable_call`, and a leaf. LLVM confirms that the first calls the second, which calls the leaf. Both engines discovered all three entries on both architectures in every trial, with no extras and exact instruction starts. cuts found two entries through direct-call evidence and emitted both call targets. It rendered the leaf as complete and marked both callers partial because ABI-dependent call effects were unmodeled. REA rendered all three and passed the effect check for each. The reports record timings for these workflows with unequal pseudocode coverage. Fresh cuts processes also verified 24 saved results across the bare and reachable-call trials, including the saved partial results.

Reachable x86-64 trials · Reachable AArch64 trials

## Method

The 97-function variants use the [matched function corpus](function-corpus.md) source generator. For the indexed variant, use `-fasynchronous-unwind-tables -Wl,--eh-frame-hdr`. For the bare variant and the reachable-call fixtures, use `-fno-unwind-tables -fno-asynchronous-unwind-tables`. Compile with Clang 18.1.3 and LLD at `-O2 -nostdlib -no-pie`. Both tools receive the result of `llvm-strip-18 --strip-all`. The stripped files have no `.symtab` or `.dynsym`. The indexed files retain `.eh_frame`, `.eh_frame_hdr` and a `PT_GNU_EH_FRAME` program header. Original and stripped `.text` bytes match within each fixture. For each architecture, the indexed and bare 97-function variants also have identical `.text` bytes.

LLVM 18 symbol sizes and disassembly from the original files establish the reference functions and instruction addresses before stripping. The boundary check requires an exact set of instruction starts, plus REA`s reported body size matching the ELF symbol size. The corpus effect check requires a successful status and the expected operation, constant and return marker, or the entry-point self-loop. The reachable-call check requires successful status, the expected call target where applicable, and the relevant loop or return with its constant. These checks measure rendered textual effects. Types, calling convention recovery, data flow and functional equivalence remain outside the gates.

Run on an AMD Ryzen 9 9950X3D under WSL2 with Linux 6.18.58.1, 32 visible logical CPUs and 61 GiB visible RAM. Inputs, workspaces and stores use WSL ext4. Use a fresh process and workspace per trial, warm OS page cache, alternating tool order and one pinned logical CPU. cuts 0.1.0 release uses one worker over MCP stdio. REA 6.5.0 uses one Ghidra 12.1.4 headless session with its default ELF auto-analysis, Node 24.15.0 and OpenJDK 21. Individual analyzer discovery time includes Ghidra auto-analysis on the REA side. The reports capture GNU time wall, user CPU, system CPU and maximum RSS. Disk figures use logical file sizes.

cuts imports the image, prepares a default sweep, drains slices in batches of up to 32, and pages discovery ranges, entries and pseudocode by pinned artifact ID. REA lists procedures from the imported binary and calls `analyze_function` at each listed address. Both tools select the addresses, and both exports retain normalized addresses, statuses, pseudocode and reported instruction starts. REA also records its body sizes. The whole-workflow measurements include exchange and export costs for the respective interfaces.

## Replay

The reports record fixture digests, compile and strip commands, the runtime versions and parameters, raw trials and pseudocode samples. The measured cuts binary`s SHA-256 was `1ea1fadd69460d51c60139f82480c8cd5a2e6a914bfa7634eed3d6197ee9bd7f`. The WSL benchmark scripts and original fixtures are in `/tmp/cuts-stripped-bench` and `/tmp/cuts-stripped-*-trials/input`. The reachable-call fixture uses the following source.

~~~c
volatile unsigned sink;

__attribute__((noinline)) unsigned leaf(unsigned x) {
    return x + 37;
}

__attribute__((noinline)) unsigned reachable_call(unsigned x) {
    return leaf(x) + 19;
}

__attribute__((noreturn)) void _start(void) {
    sink = reachable_call(sink);
    for (;;) {}
}
~~~

~~~sh
export REA_ROOT=/opt/rea-mcp/node_modules/rea-agents
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
export GHIDRA_INSTALL_DIR=/tmp/cuts-ghidra.2K8Dip/ghidra_12.1.4_PUBLIC
mkdir -p /tmp/cuts-stripped-replay-results
for variant in unwind reachable bare; do
  STRIPPED_VARIANT="$variant" python3 /tmp/cuts-stripped-bench/whole.py \
    --cuts /tmp/cuts-stripped-bench/cuts-mcp \
    --work "/tmp/cuts-stripped-replay-$variant" \
    --output /tmp/cuts-stripped-replay-results
done
~~~

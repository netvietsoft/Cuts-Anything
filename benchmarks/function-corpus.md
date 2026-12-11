# Matched ELF function corpus

The corpus driver generates two freestanding Clang ELFs. Each contains 96 named C functions covering constant returns, arithmetic, bitwise operations, a conditional selection, and volatile loads and stores. The fixture generator obtains entries and sizes from LLVM symbol listings and checks each body against LLVM disassembly. Both analyzers receive the same explicit addresses. This workload measures bounded, symbol-guided decompilation and result retrieval.

## Results

All four rows compare the same 96 entry addresses per architecture. Values are medians of three runs. The resource measurements cover the submitted corpus, with the observed effect coverage shown alongside them.

| ELF | Tool | Exact boundaries | Effect gate | Export wall | Total wall | Total CPU | Peak RSS | Warm repeat |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| x86-64 | cuts | 96/96 | 72/96 | 3.47 s | 4.12 s | 0.52 s | 19.29 MiB | 5.16 ms |
| x86-64 | REA/Ghidra | 96/96 | 96/96 | 14.56 s | 15.26 s | 13.99 s | 657.02 MiB | 2.80 ms |
| AArch64 | cuts | 96/96 | 59/96 | 3.28 s | 3.92 s | 0.53 s | 19.29 MiB | 5.21 ms |
| AArch64 | REA/Ghidra | 96/96 | 96/96 | 14.15 s | 14.85 s | 13.69 s | 658.81 MiB | 1.92 ms |

cuts reported 24 partial x86-64 functions across multiplication and conditional selection, and 37 partial AArch64 functions across multiplication, shifts, conditional selection, and one XOR case. REA rendered pseudocode for all 192 specimens. The gate treats these coverage differences explicitly. The x86-64 and AArch64 cuts pinned reads took 0.135 ms and 0.133 ms, respectively.

| ELF | Tool | Normalized JSON | Total retained | REA scratch at export |
|---|---|---:|---:|---:|
| x86-64 | cuts | 69,375 B | 679,937 B | |
| x86-64 | REA/Ghidra | 25,916 B | 25,916 B | 12,397,102 B |
| AArch64 | cuts | 67,629 B | 659,357 B | |
| AArch64 | REA/Ghidra | 25,690 B | 25,690 B | 12,396,780 B |

x86-64 trial report · AArch64 trial report

## Follow-up on warm request latency

cuts used to write cache index hints after scanning a function directory containing a single current graph. A later lookup still had to verify that same graph manifest. Skipping the hint writes reduced the median warm repeat from **4.76 ms to 0.36 ms** on x86-64 and from **6.51 ms to 0.89 ms** on AArch64. These were separate paired cuts-only runs on the same two fixtures, with three alternating fresh stdio sessions per build and architecture. All 12 trials retained byte-identical normalized outputs within each architecture. The multigeneration lookup index remains in use. Paired trials and executable digests

## Measurement

Each trial starts a fresh analysis process tree under a single CPU affinity. Three rounds alternate engine order. The WSL2 host used an AMD Ryzen 9 9950X3D, 32 visible logical CPUs, 61 GiB of visible RAM, Linux 6.18.58.1, ext4 scratch storage, and a warm OS page cache. The tools were cuts 0.1.0 release (Rust 1.100.0, IR 5, SSA 4, decompilation schema 3, semantic profile 3) and REA 6.5.0/Ghidra 12.1.4 (Node 24.15.0 and OpenJDK 21.0.13.0.3). The JSON reports include the cuts executable digest, input digests, compiler arguments, per-function expectations, per-trial command lines, and one output sample per effect category and engine.

GNU time includes launch, import, generation and export, a second request pass, and shutdown. CPU time sums user and system time. Peak RSS is Linux's maximum for the measured command tree and waited descendants. The separate export interval ends when 96 records have been written to JSON. Each record contains body instruction starts, a status, and pseudocode. The cuts projection includes coverage counts and preserves the separate native durable store with the input snapshot, graph, IR, SSA, and decompilation artifacts. The REA projection keeps the function body's reported byte size. REA uses an ephemeral Ghidra analysis project, measured once at export, which its launcher deletes when the session closes. Disk measurements are logical file sizes. The live scratch measurement is a snapshot at export.

The second pass submits the same function requests to each live process. cuts analyzes, decompiles, and reads the same immutable artifacts, including its durable cache checks. REA reissues each function dossier against the analyzed Ghidra project. A separate cuts measurement reads a pinned pseudocode page by artifact ID.

The boundary check compares the set of instruction start addresses against LLVM disassembly. For REA it also checks exact entry address and reported body byte length. The weak effect check requires the expected operator or memory marker, a return marker, and a matching decimal or hexadecimal literal. The gate also requires cuts's `complete` status or a REA pseudocode result. Twelve inputs per category vary the constant or shift count. The effect gate uses text markers. ABI, type inference, data flow, and functional equivalence remain unverified. The scope is the explicit list of generated functions and their small bodies.

## Replay

Requires Linux or WSL, Python 3.10+, Clang/LLD 18, LLVM binutils 18, GNU time, REA 6.5.0, Node 24, Ghidra 12.1.4, and JDK 21. Place tools, fixtures, and scratch storage on ext4. Set `REA_ROOT` to the local REA checkout or package root containing the compiled `dist` and Java bridge. Set `GHIDRA_INSTALL_DIR` and `JAVA_HOME` to the installed tool directories. Run the following from the repository root.

The benchmark driver and reports remain in the private evidence archive. The driver was kept outside the Rust workspace and is absent from this source tree. The build command below is available here; the original paired invocation requires the private driver.

```sh
export CARGO_TARGET_DIR=target
cargo build --release --bin cuts-mcp
```

The original paired run used a private `function-corpus-driver.py` and a locally installed REA bridge. Build the authored C functions below and use their hashes and instruction starts to check a fresh run. The table and conditions above describe the historical result, not an executable benchmark script in this source tree.

To regenerate the fixture independently, start `fixture.c` with `__attribute__((noreturn)) void _start(void) { for (;;) {} }`. Then emit the functions in this table in row order, with `i` ranging from 1 through 12 per row. Name each `bench_<category>_<two-digit i>` and give it the signature `unsigned name(unsigned x, unsigned y, volatile unsigned *p)`. Use `k = 2*i + 39` except for multiplication. Compile the generated C source for each architecture using the corresponding report's `fixture.compile_argv` with local paths.

| Category | Function body |
|---|---|
| constant | `return k;` |
| add | `return x + k;` |
| xor | `return x ^ k;` |
| multiply | `return x * (2053 + 2*i);` |
| shift | `return x >> i;` |
| choose | `return x < k ? y : x;` |
| load | `return *p + k;` |
| store | `*p = x + k; return x;` |

Substitute integer literals into the bodies when generating C, including the folded multiplication constant. Run `llvm-nm-18 --defined-only --print-size ELF` and `llvm-objdump-18 -d ELF` to obtain the function entry, body length and instruction starts. Compare these against `fixture.specimens` in each report. If the compiled image is byte-identical, its fixture metadata supplies the JSON manifest for the REA driver below. For cuts, start `cuts-mcp --jobs 1 --import-root INPUT_DIR --store FRESH_STORE` over stdio, import the ELF with `import_artifact`, and for each fixture address call `analyze_function`, `decompile_function` with the graph artifact ID, and `read_decompilation` with the decompilation artifact ID. Advance through every read page. Compare each rendered source address set with the manifest instruction starts and apply the gates above.

The REA driver uses the same local bridge setup as REA's real Ghidra integration verifier. It starts Ghidra analysis once per ELF and requests all function dossiers serially in that session. The cuts driver imports once into a fresh store in the stdio MCP server, then analyzes, decompiles, and reads back every selected address with a single configured analysis worker.

```javascript
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [, , elf, manifest, retained] = process.argv;
const root = process.env.REA_ROOT;
const load = relative => import(pathToFileURL(path.join(root, "dist", relative)));
const { parseBinaryTarget } = await load("application/BinaryTargetResolver.js");
const { resolveGhidraAnalysisProfile } = await load("ghidra/GhidraAnalysisProfile.js");
const { inspectGhidraInstallation } = await load("ghidra/GhidraInstallation.js");
const { SUPPORTED_GHIDRA_VERSION } = await load("ghidra/GhidraInstallationPolicy.js");
const { GhidraHeadlessLauncher } = await load("ghidra/GhidraLauncher.js");
const { GhidraClient } = await load("ghidra/GhidraClient.js");
const { GHIDRA_PROVIDER_IDENTITY } = await load("ghidra/GhidraProviderCapabilities.js");
const { specs, digest } = (() => {
  const data = JSON.parse(fs.readFileSync(manifest, "utf8"));
  return {specs: data.specimens, digest: data.sha256};
})();

const start = performance.now();
const installation = inspectGhidraInstallation({
  environment: process.env,
  installDir: process.env.GHIDRA_INSTALL_DIR,
  javaHome: process.env.JAVA_HOME,
});
const target = await parseBinaryTarget(elf);
if (!target.ok) throw target.error;
if (target.value.sha256 !== digest) throw new Error("fixture digest mismatch");
const profile = await resolveGhidraAnalysisProfile(target.value, GHIDRA_PROVIDER_IDENTITY, installation);
if (!profile.ok) throw profile.error;
const client = new GhidraClient({
  launcher: new GhidraHeadlessLauncher({
    environment: process.env,
    analyzeHeadlessPath: installation.analyzeHeadlessPath,
    javaHome: process.env.JAVA_HOME,
    bridgeScriptPath: path.join(root, "bridge/ghidra/ReaGhidraBridge.java"),
    platform: installation.platform,
  }),
  targetPath: target.value.path,
  targetSha256: digest,
  providerVersion: SUPPORTED_GHIDRA_VERSION,
  profileDigest: profile.value.profile.digest,
});

async function analyze(spec) {
  const result = await client.callTool("analyze_function", {procedure: spec.address});
  if (!result.ok) return {address: spec.address, status: "failed", error: result.error.message};
  const value = result.value.value;
  if (BigInt(value.procedure.address) !== BigInt(spec.address)) {
    return {address: spec.address, status: "wrong_entry", actual_address: value.procedure.address};
  }
  const addresses = (value.assembly ?? []).map(line => line.match(/^\s*(?:0x)?([\da-fA-F]+):/))
    .filter(Boolean).map(match => "0x" + BigInt("0x" + match[1]).toString(16));
  return {address: spec.address, status: value.pseudocode ? "rendered" : "no_pseudocode",
    body_bytes: value.procedure.body.total_bytes, addresses: [...new Set(addresses)].sort(),
    pseudocode: value.pseudocode};
}

function logicalBytes(dir) {
  return fs.readdirSync(dir, {withFileTypes: true}).reduce((total, entry) => {
    const item = path.join(dir, entry.name);
    if (entry.isDirectory()) return total + logicalBytes(item);
    if (entry.isFile()) return total + fs.statSync(item).size;
    return total;
  }, 0);
}

try {
  const started = await client.start();
  if (!started.ok) throw started.error;
  const setup_s = (performance.now() - start) / 1000;
  const rows = [];
  for (const spec of specs) rows.push(await analyze(spec));
  fs.writeFileSync(retained, JSON.stringify(rows, null, 2) + "\n");
  const persisted_s = (performance.now() - start) / 1000;
  const {runtime_root, project_root} = client.diagnostics();
  const roots = path.relative(runtime_root, project_root).startsWith("..")
    ? [runtime_root, project_root] : [runtime_root];
  const scratch_bytes = roots.reduce((size, dir) => size + logicalBytes(dir), 0);
  const warm_ms = [];
  for (const spec of specs) {
    const before = performance.now();
    const row = await analyze(spec);
    if (row.pseudocode) warm_ms.push(performance.now() - before);
  }
  console.log(JSON.stringify({setup_s, persisted_s, warm_ms, scratch_bytes}));
} finally {
  const closed = await client.close();
  if (!closed.ok) throw closed.error;
}
```

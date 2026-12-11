# WebAssembly operator paging

The later sql.js benchmark covers scalar floating point, bulk memory, and wide branch tables across the entire released module. [sql.js coverage, runtime checks, and peer acceptance](wasm-sql-js.md)

The benchmark compares direct function inspection and retrieval of a pinned operator artifact through MCP. Both paths returned identical operator records, and pinned retrieval also worked after restarting the server and moving the input snapshot out of its lookup slot.

## Initial reader measurements

Before caching verified manifest indexes, persisted paging used 29% less server CPU for the 131,074-operator fixture. Median end-to-end latency was slightly higher, and median peak RSS was similar. The 16,386-operator fixture showed no latency or CPU improvement.

Each row summarizes five trials. The cold build created an artifact in a fresh store with an already imported snapshot. Warm paging read the entire function through one MCP client with successive 128-operator pages. Wall time starts after MCP initialization and includes request transport and response parsing. Server CPU and peak RSS come from GNU time over the server's lifetime, including startup and shutdown. The Python client runs outside the server resource totals.

| Operators | Pages | Operation | Median wall (s) | Wall range (s) | Median server CPU (s) | Median peak server RSS (KiB) |
| ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 16,386 | 129 | Cold artifact build | 0.026 | 0.023–0.029 | 0.01 | 10,784 |
| 16,386 | 129 | Direct operator paging | 0.199 | 0.169–0.230 | 0.10 | 12,776 |
| 16,386 | 129 | Pinned artifact paging | 0.219 | 0.163–0.259 | 0.11 | 11,800 |
| 131,074 | 1,025 | Cold artifact build | 0.177 | 0.154–0.201 | 0.11 | 10,944 |
| 131,074 | 1,025 | Direct operator paging | 2.594 | 2.506–2.722 | 1.70 | 14,260 |
| 131,074 | 1,025 | Pinned artifact paging | 2.649 | 2.150–2.727 | 1.21 | 13,280 |

The 24,617-byte module produced a 7,671,047-byte operator artifact. The 196,649-byte module produced a 61,583,823-byte artifact. The timings cover cuts's MCP paths for these fixtures.

## Verified manifest index cache

A second set of five trials rotated the order of three reader conditions over the same artifact in each trial. The earlier MCP binary supplied the uncached pinned reader. The updated binary supplied the direct and cached readers and built the fresh artifact used by all three. Each condition restarted the server, so the first page included manifest verification. The remaining pinned pages could reuse the verified index. Each requested chunk was still checked against its stored digest.

| Operators | Operation | Median wall (s) | Wall range (s) | Median server CPU (s) | Median peak server RSS (KiB) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 16,386 | Cold artifact build | 0.027 | 0.026–0.028 | 0.01 | 10,936 |
| 16,386 | Direct operator paging | 0.217 | 0.183–0.236 | 0.10 | 12,376 |
| 16,386 | Uncached pinned paging | 0.231 | 0.208–0.269 | 0.12 | 12,576 |
| 16,386 | Cached pinned paging | 0.210 | 0.170–0.273 | 0.10 | 12,392 |
| 131,074 | Cold artifact build | 0.158 | 0.155–0.177 | 0.11 | 11,244 |
| 131,074 | Direct operator paging | 2.789 | 2.134–3.079 | 1.65 | 14,692 |
| 131,074 | Uncached pinned paging | 2.628 | 2.037–2.703 | 1.19 | 13,928 |
| 131,074 | Cached pinned paging | 2.256 | 1.849–2.593 | 0.90 | 13,780 |

On the longer fixture, cache reuse reduced median wall time by 14% and server CPU by 24% against the uncached pinned reader. Compared with direct paging on the updated binary, the reductions were 19% and 45%. These figures exclude the separately measured build. The short fixture had overlapping wall-time ranges. The manifest lengths before decoding were 28,770 bytes and 227,607 bytes for the two fixtures, with 257 and 2,049 chunk locations. The cache retains up to eight verified indexes whose combined encoded length fits within 2 MiB.

The updated MCP executable SHA-256 was `aefd565ba44c2dea0cb9a7dba60838e596c575c4f2c56ad22c7126a21a6e55ff`. Each paired trial also verified pinned replay using the updated reader after restarting the server with the input snapshot unavailable. Both manifest IDs and the ordered operator-record digests matched the initial trials.

## Coverage and reproducibility

Each fixture is a core WebAssembly module that exports one function with an `i32` parameter and result. The body gets its parameter, adds 1 repeatedly, and returns the sum. It contains 8,192 or 65,536 copies of the addition sequence. The fixtures were generated as binary modules to supply known source spans for every operator. The client followed `next_offset` until each path reached the end of the function. Every trial required complete validation and compared every operator record across both paths, including stack previews and source offsets. Independently, each operator index, start, length and corresponding source bytes had to match the fixture generator. Each pinned retrieval repeated that comparison in another server process after moving the snapshot to a filename outside store lookup. Artifact IDs were stable across fresh stores.

| Fixture | SHA-256 of module | Pinned artifact ID | SHA-256 of ordered operator records |
| --- | --- | --- | --- |
| 8,192 adds | `fc54ef7f7121665d0846e40432d369d42b3817efeead9420fc9ba99abd05fad8` | `e3408fcb853011ad02660020b606a2f8e0607843a6cee9c4f64dc66d1718cb1c` | `a60541e9a8a93d4804bd596248f19c84707ec0fc44e0c80358d5261195d11433` |
| 65,536 adds | `f2e8b31f34de298a5ede9d55fb7b6e09be0132a449fc70913e16eb14e9ebded9` | `c827910b9cbb904b5df93dd33f1f81a7610478b372c1eb3a2afd968d0f43f261` | `7862ed7a1b08266bbd26990b9494ab1180d4e79d1bd77aeee860c26a969fe13f` |

The operator record digest uses a JSON array in operator order with sorted object keys and compact separators. This Python fragment emits the same fixture from its addition count.

```python
from pathlib import Path
from sys import argv


def leb(value):
    if value < 128:
        return bytes([value])
    return bytes([128 | (value & 127)]) + leb(value >> 7)


def section(kind, payload):
    return bytes([kind]) + leb(len(payload)) + payload


additions = int(argv[1])
body = bytes.fromhex("002000") + bytes.fromhex("41016a") * additions + bytes.fromhex("0b")
module = (
    bytes.fromhex("0061736d01000000")
    + section(1, bytes.fromhex("0160017f017f"))
    + section(3, bytes.fromhex("0100"))
    + section(7, bytes.fromhex("010372756e0000"))
    + section(10, bytes([1]) + leb(len(body)) + body)
)
Path("fixture.wasm").write_bytes(module)
```

The trials ran under Linux 6.18.58.1 WSL2 on an AMD Ryzen 9 9950X3D with ext4 scratch storage, Rust 1.100.0 release builds, Python 3.12.3, and no filesystem cache drop between runs. Each server used stdio, `--jobs 1` and logical CPU 6. Each trial imported the module with `cuts import` into a fresh store before starting the build server. It then called `persist_wasm_function` once and used a fresh server for each of `inspect_wasm_function` and `read_wasm_function`. The two paging operations ran in alternating order. The initial MCP executable SHA-256 was `9e7c74f5a1f13cb16a951589130d907e08804ec382c6bcba5165eb2c9f347290`, and the import CLI SHA-256 was `419e7691ad24587bad62ad60b26fa75f54d974b88b51590cd0b1a5ad3c62c5c5`.

## Structured Wasm pseudocode

Each line relates structured stack pseudocode to one validated operator and its original module byte span. `top(0)` reads the current top of the operand stack. `replace(n, value)` evaluates the value against the original stack, discards its top `n` operands, and pushes the result. Frame declarations carry parameter and result counts. A loop branch keeps the loop's parameters, while a branch exiting a block keeps its results. Indirect calls consume a table selector above the arguments and perform the bounds, null, and function-type checks. Integer and memory intrinsics follow Wasm width and trap rules. [WebAssembly instruction semantics](https://webassembly.github.io/spec/core/exec/instructions.html) · [WebAssembly numeric semantics](https://webassembly.github.io/spec/core/exec/numerics.html)

Clang 18 and wasm-ld produced a freestanding integer fixture, and WABT 1.0.34 assembled a second module containing multi-value control flow. WABT disassembly matched all 227 paged operator spans and bytes across both fixtures. A fixture-specific interpreter evaluated the saved lines and matched all 76 cases against Node 24.15's WebAssembly runtime. The cases checked return values, arithmetic and memory traps, direct and indirect calls and tail calls, and full linear memory before and after memory operations. Fixture SHA-256 digests were `52ef3011e575d4e28ea72ed1b3b5913d27a366e3055392839fbed87ee6d72ad1` and `726bc90d566798c8baa1fb2dbd6dbd063e0e5614b3457bd2622a07e6a0e1b8d6`.

An HTTP MCP replay materialized both modules and a diagnostic fixture from an IPSW-formatted ZIP. Four clients requested three distinct function analyses. The two requests for the same function returned identical IDs and pages. CLI and MCP matched on every requested line. After restart with the module snapshots moved aside, the server reopened both pseudocode and a v1 operator artifact with their exact saved IDs and contents. The diagnostic module reported a valid floating-point body as partial and its imported function as unsupported. Stock Ghidra 12.1.4 reported no loader for the compiler fixture. The installed REA 6.5.0 Wasm inspection required WABT 1.0.42, so this comparison uses the independent WABT and Node oracles.

### Installed source-map module

The installed source-map 0.7.6 `mappings.wasm` contains 67 defined function bodies and one imported callback. All 67 body artifacts had complete lowering. The imported function had no local body and reported unsupported. All 23,681 operator spans and original bytes matched WABT 1.0.34 independently. The exact 48,526-byte module had SHA-256 `37cefcf2a41eb27127de929980441657b7443c3fecfe7adeb69b1eb2e45e2abe`. This was a static comparison for the installed module.

Five alternating pairs used fresh WSL2 ext4 stores and the same release MCP binary. The server had four workers and `--jobs-per-binary 4`, pinned to logical CPUs 22, 24, 26, and 28 on a Ryzen 9 9950X3D. The client driver used CPU 30. Each trial decompiled all 67 bodies and exported all pages, up to 128 rows at a time. Identical pins and page digests verified the same output for both client counts. The store retained 3,603,217 logical file bytes per trial. CPU and RSS cover server startup through shutdown. Wall time starts at the client barrier after import and ends after the last page is verified.

| HTTP clients | Median wall | Median server CPU | Median peak RSS |
| ---: | ---: | ---: | ---: |
| 1 | 0.677 s | 0.24 s | 12.25 MiB |
| 4 | 0.259 s | 0.21 s | 13.95 MiB |

The verified CLI and MCP release SHA-256 digests were `b41f80c486ed9a87cd6423dff514fc4813c4a50a8bebe147bbf5583c10222191` and `489669ee2da60f6929d5f9aab07c10d53196971ae08c0cb7c8c7c792a45946b4`. WSL replay scripts `compare.mjs` and `verify-mcp.py` are in `/tmp/cuts-wasm-pseudocode-oracle-20261119`. The source-map comparator, `bench.py`, and `mcp-bench-yu8z5dkj/report.json` are in `/tmp/cuts-wasm-real-source-map-20261119`. Run `taskset -c 30 python3 /tmp/cuts-wasm-real-source-map-20261119/bench.py` with the verified local release at the path in the driver.

## Resumable Wasm module sweeps

The sweep processes up to 32 function bodies per slice. Each slice reads the module once, shares its validated metadata across the selected bodies, and commits the artifact directory once before publishing its result batch. Per-function packs retain the IDs produced by targeted decompilation.

Five alternating pairs compared the preceding per-function MCP workflow with the sweep on fresh WSL2 ext4 stores. Both conditions used four loopback clients and five shared workers, with four targeted slots per binary and four sweep slots. The server ran on logical CPUs 22, 24, 26, and 28, and the client ran on CPU 20. The sweep used 16-function slices. Both workflows read every defined function's pinned pages at up to 128 lines per page. Wall starts after import and includes sweep preparation, processing, and page retrieval. CPU and peak RSS cover server startup through shutdown. File totals count logical regular-file bytes in the store.

| Input | Median wall, per-function → sweep | Median server CPU | Median peak RSS | Store bytes |
| --- | ---: | ---: | ---: | ---: |
| source-map 0.7.6, 67 bodies | 0.267 → 0.228 s | 0.24 → 0.18 s | 15,072 → 15,080 KiB | 3,603,217 → 3,617,442 |
| Generated integer Wasm, 1,024 bodies | 3.016 → 1.725 s | 1.83 → 0.73 s | 14,128 → 14,700 KiB | 2,517,346 → 2,733,552 |

The complete counts were 67 and 1,024 with one import per module, zero partial or failed bodies, and zero pending at the end of each trial. WABT or LLVM independently counted 23,681 and 12,353 operators, respectively. Every trial agreed on each body pin and every paged pseudocode digest. The generated module SHA-256 was `1153c1d2f1a871d7e2a85ba281d10ac0eb34e2be06fca108a885f7a51f78e52b`.

One recovery run killed the first server after 13 generated bodies were committed. Two fresh servers using the same store and four clients committed all 1,011 pending bodies. Both servers independently reproduced the baseline pins and all 12,353 lines. A separate run killed a server while it held a claim on a 400,001-operator body. Restart retained the first committed result, reclaimed the active body, and published the same artifact ID as the old targeted workflow. After moving aside that module's snapshot, both result rows and the final pseudocode page reopened, and a completed slice returned without looking up the source. A four-function diagnostic module reported one complete body, one partial body, one failed body and one unsupported import.

The final CLI and MCP SHA-256 digests were `f7b8762b794d6d894bb2ed97c481dd023e36d44937ac58471810eb3a985d3478` and `042eec55c9b3a12ace328ff839f8ae813e220381f57475aa600f333b51707874`. The baseline was the MCP release from the preceding section. The WSL benchmark and recovery drivers are `replay.py` and `recovery.py` in `/tmp/cuts-wasm-sweep-20261119`. Reports are `replay-i2m54x5e/report.json` and `resume-3cgyu161/report.json`. The active-claim interruption and diagnostic checks are in `/tmp/cuts-wasm-sweep-crash-20261119/check.py`.

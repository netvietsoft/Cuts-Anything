# Durable Dalvik instruction paging

The release library built durable instruction views for two standard DEX fixtures. Every stored row matched dexlib2 2.5.2 on mnemonic, code-unit width, code-unit offset, and absolute byte offset. Each stored opcode word also matched the source bytes at its reported offset.

| Fixture | DEX bytes | Class / method ID | Instruction and payload rows | Code units |
| --- | ---: | --- | ---: | ---: |
| `DexCoverage.select`, with a switch and exception handler | 1,228 | 0 / 4 | 18 | 38 |
| `LongMethod.repeat`, with 9,000 volatile assignments | 81,624 | 0 / 1 | 18,001 | 35,993 |

`DexCoverage.select` used DEX SHA-256 `8725c8741dcfbca4ce5c50ca4dcfb6300834262eab4ceb73240ccff97c810cec`. The long fixture used DEX SHA-256 `adcb55386b68cafdaeed7c6ea250b1413db8173e52270295afa0e33e539d1530`.

The long fixture is reproducible with OpenJDK 21.0.13 and D8 8.13.17.

```sh
python3 - <<'PY' > LongMethod.java
print("public class LongMethod { static volatile int sink; public static void repeat() {")
for i in range(9000):
    print(f"sink = {i};")
print("} }")
PY
javac --release 17 LongMethod.java
mkdir -p long-out
java -cp r8.jar com.android.tools.r8.D8 --min-api 28 --output long-out LongMethod.class
```

Measurements used Rust 1.100.0 in release mode, WSL2 6.18.58.1 on an AMD Ryzen 9 9950X3D, ext4 input and store paths under `/tmp`, and a warm OS page cache. Each trial launched a fresh process with one selected method. Wall time surrounds the library call, CPU time covers the process invocation, and peak RSS comes from GNU time. Values are medians.

| Operation on `LongMethod.repeat` | Trials | Wall time | CPU time | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Snapshot, decode, and save in an empty store | 21 | 22.767 ms | 11.334 ms | 2,732 KiB |
| Pinned read of rows 17,920–17,983 after removing the snapshot | 51 | 132 µs | 683 µs | 2,376 KiB |
| Direct read of the same 64 rows at code unit 35,832 | 51 | 210 µs | 718 µs | 2,392 KiB |

The durable artifact used 3,363,917 bytes plus its lookup files and input snapshot. Both read paths returned a first row at byte 71,944 and a last row at byte 72,196.

In a separate loopback HTTP check, three clients requested the method from the D8 APK fixture and shared one durable artifact ID. Following server restart with the DEX snapshot outside the lookup directory, three clients read separate pages and recovered all 18 rows. Those rows matched the direct decoder.

This comparison covers one method’s structural instruction layout. Branch boundary validity, switch cases, index resolution, exception semantics, bytecode verification, and pseudocode are outside its coverage.

## Saved Dalvik pseudocode

A D8 8.13.17 fixture contained 12 methods in 1,648 bytes. Eight completed within the scalar and control-flow profile, three were partial because of calls or exception regions, and one was abstract. The fixture SHA-256 was `72ca80455bff04e956d0ed67b8238e73f1bf43e63e991dba1b129b5676966fb6`.

All 91 saved rows matched dexlib2 2.5.2 on instruction boundaries, widths, mnemonics, and file offsets, and matched the input bytes. The printed branch targets and all 15 packed and sparse switch cases matched the independently decoded targets. An evaluator ran the persisted pseudocode text and reproduced 49 OpenJDK 21.0.13.0.3 results covering signed overflow, wide register pairs, masked shifts, signed division and remainder, loops, narrowing, and switch fallthrough.

An HTTP MCP client materialized the DEX from an APK nested in a ZIP. Four clients across two servers then built the methods into one store. Duplicate builds returned identical pins. A fresh server reopened every page after the original ZIP and stored DEX snapshot were moved. Eight clients made 480 pinned reads with zero busy responses in that run. The native Windows CLI opened a saved sparse-switch page after moving its DEX snapshot. The prior structural artifact format also reopened with an identical pin and page in both release binaries.

The pseudocode profile covers integer and long operations and explicit register-slot transfers. Calls, heap operations, and exception handlers can produce partial coverage. The 64 MiB input budget, 16,384-row build limit, and bounds for large payload previews apply to this profile. Fixture sources, oracle outputs, and the loopback verifier are in `/tmp/cuts-dalvik-oracle-20261119`. [Dalvik instruction formats](https://source.android.com/docs/core/runtime/instruction-formats)

## Concurrent method build throughput

The server shares one SHA-256-verified input across builds for the same DEX. It keeps the most recently loaded DEX of up to 64 MiB resident. Other builds can retain references to an evicted input until they finish. The timing baseline is the same pseudocode implementation with per-method reads and hashes.

The synthetic workload was a D8 8.13.17 release DEX targeting API 24. It contained 192 scalar target methods of 12 instruction bytes each and 192 static string catalog classes. The DEX was 9,903,524 bytes, SHA-256 `63649ef896d25a40790401de550daa6d0d7aba1a38a5933413de6980e5b4d88d`.

Four loopback HTTP MCP clients built 192 distinct method artifacts in each trial. Seven alternating baseline/candidate pairs used release builds, four server jobs and four jobs per binary, CPUs 12, 14, 16, and 18, and a fresh server and ext4 store on WSL2 6.18.58.1 with an AMD Ryzen 9 9950X3D. Wall time covers the concurrent build interval after import and client initialization. CPU is the server user-plus-system time over the same interval. Peak RSS covers the server lifetime through the end of the builds. The OS page cache stayed warm.

| Median for 192 saved methods | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| Wall time | 959.7 ms | 697.5 ms | 27.3% |
| Server CPU time | 1.21 s | 0.29 s | 76.0% |
| Server peak RSS | 52,560 KiB | 23,516 KiB | 55.3% |

Baseline wall time ranged from 0.934 to 1.069 s. The shared-input build ranged from 0.663 to 0.796 s. All 192 method statuses were complete within the profile in all 14 trials. Every returned artifact ID and every persisted file digest matched across trials. Three sampled pseudocode pages were also identical.

The baseline server SHA-256 was `81e540e252eab61e553a5b0d7ec3df06393e497175a747a22bd3068530aba071`. The shared-input server SHA-256 was `a0efaffed36a6ca3cec95e3dc54869993a3402977913e428a2b9a3de7e868cee`. The generation script, replay harness, and raw trials are `fixture.py`, `bench.py`, and `paired.json` under `/tmp/cuts-dex-speed-20261119`.

## Resumable sweeps on a released APK

The Termux:Boot v0.8.1 GitHub release APK contained three standard DEX files. The APK was 743,812 bytes with SHA-256 `97e6d336f05b59f7cb25e8efa7173e0a6e665f3022b75c6d55a69b6399ecacc8`. Cuts Anything materialized the three members through MCP and compared their complete encoded method inventories to dexlib2 2.5.2 from Ghidra 12.1.4. [Termux:Boot release](https://github.com/termux/termux-boot/releases/tag/v0.8.1)

| DEX member | Input bytes | SHA-256 | Defined methods |
| --- | ---: | --- | ---: |
| `classes.dex` | 2,173,512 | `409a4a86e385425db6fcc2b34a6815fff4e2bb7f6e5ee86f313bd7f3fc8dccc5` | 9,308 |
| `classes2.dex` | 1,340 | `93708233411f998529139d3eaf542e6adf0a6600b3e147614d9b43caa7149f11` | 3 |
| `classes3.dex` | 6,176 | `7c9a4d78c58df1b541983a85ae64d21db0d116b88440d83919061808fe53afae` | 12 |

All 9,323 definitions received a pin. There were 354 complete within the current Dalvik profile, 8,646 partial, and 323 absent bodies. All 137,838 instruction and payload rows matched the source bytes and dexlib2 boundaries, widths, mnemonics, and offsets. No method was missing or shortened. The outcome validates inventory and byte coverage. It leaves most methods with incomplete pseudocode semantics.

For recovery, the harness stopped one server after 11 result rows committed. It stopped a second server during a slice, after the next method artifact was saved and before the result batch committed. Progress still showed 11 committed results at restart. Four clients across two fresh servers completed the remaining work exactly once and recovered the interrupted method's original pin. Another server reopened all sweep result rows and sampled pseudocode pages after the DEX snapshots were moved. Two native Windows CLI processes also completed a shared sweep of the 12-method D8 fixture and reopened a sparse-switch page after moving the snapshot.

Three alternating pairs measured all 9,308 definitions of the main DEX. Both workflows used four loopback HTTP clients on WSL2 ext4 with CPUs 12, 14, 16, and 18 pinned on an AMD Ryzen 9 9950X3D. Trial stores and server processes were fresh. The shared input was already materialized when timing started, and the OS page cache stayed warm. The sweep used up to four simultaneous 32-method slices. Its time includes inventory preparation, progress, and collecting all pins through pages. The targeted workflow collected the same pins from individual build calls.

| Median for 9,308 saved methods | Targeted | Sweep |
| --- | ---: | ---: |
| Wall time | 35.00 s | 33.43 s |
| Server CPU time in measured interval | 15.15 s | 11.81 s |
| Server peak RSS through the measured interval | 17,496 KiB | 19,900 KiB |
| Retained logical store bytes | 49,588,034 | 52,420,253 |

All statuses and artifact pins matched in the six runs. Comparing one complete store from each path found identical SHA-256 digests for all 9,308 pseudocode packs. Sweep wall time ranged from 32.65 to 33.58 s and targeted time ranged from 34.61 to 36.00 s. The sweep reduced CPU time by 22.0% and wall time by 4.5%, using 13.7% more peak RSS and 5.7% more retained bytes. The performance comparison is between Cuts Anything workflows. The dexlib2 comparison covers the encoded definitions and instruction evidence.

The targeted server SHA-256 was `a0efaffed36a6ca3cec95e3dc54869993a3402977913e428a2b9a3de7e868cee`. The sweep server SHA-256 was `cbcd8b4e0780886e70cd2ef6b542e274210e331de7811e3aa2629df17466f04d`. The WSL replay includes `DexOracle.java`, `verify_sweep.py`, `timing.json`, and `recovery.json` in `/tmp/cuts-dex-sweep-final-20261119`.

## Call and reference semantics

Dalvik profile v2 adds ordinary and range invokes, typed result moves, field and array access, object moves and returns, allocation, casts, class and string constants, and monitor operations. It records symbolic dispatch and encoded reference IDs. Float arithmetic, exception handler flow, dynamic calls, and unlowered instructions still produce partial results. [Dalvik instruction reference](https://source.android.com/docs/core/runtime/dalvik-bytecode)

Four HTTP MCP clients swept the same 9,323 Termux:Boot definitions across all three DEX members. The v2 sweep kept the same 137,838 instruction rows, with identical offsets, widths, bytes, mnemonics, and ordinary reachability. A separate dexlib2 decoder confirmed 38,224 method, 4,338 field, 9,713 string, and 9,015 type operands. The comparison checked the encoded index and decoded display name, register order, invocation kind, and result linkage for the applicable rows.

| Saved method status | Profile v1 | Profile v2 |
| --- | ---: | ---: |
| Complete within the profile | 354 | 8,752 |
| Partial | 8,646 | 248 |
| Absent body | 323 | 323 |
| Failed | 0 | 0 |

A D8 8.13.17 build of a Java fixture contained 16 definitions and 307 instruction rows. The saved rows matched all bytes and dexlib2 instruction boundaries. An independent evaluator interpreted the saved pseudocode and matched 12 OpenJDK 21 outcomes. These exercised mixed arguments in an eight-slot range call, virtual and interface dispatch, allocation followed by a separate constructor call, wide results, failed and null casts, escaped strings, and observable field and array updates. The DEX SHA-256 was `3ad3d9d06e9a9651715737f6f25d6fcd73830e19e88dbb45df82bfb7e4f71397`. A native Windows CLI sweep reopened its constructor call page after the input snapshot moved.

The version compatibility replay committed five results under the old release and resumed the remaining seven using the new release. All 12 v1 pins and pages matched a separate full sweep on the old executable. The same store held a new v2 plan, and another MCP server reopened both plans and every method page with the original DEX and snapshot moved. A separate replay reopened all 9,323 Termux:Boot result pins and sampled method pages with the source snapshots moved.

Two alternating pairs timed sweeps of the 9,308 main-DEX definitions using the four-client setup above. Profile v1 took 32.90 and 33.30 s wall, 11.75 and 11.91 s server CPU, and 19,808 and 19,336 KiB peak RSS. Profile v2 took 38.53 and 33.43 s wall, 13.56 and 11.60 s CPU, and 19,620 and 19,580 KiB peak RSS. The timed v2 runs reproduced the verified v2 pins. These timings cover different semantic profiles on the same input.

The v2 MCP server SHA-256 was `375ca663455d0a554271366a5787fff739b6ef9073e8056b1f4e3793fa2b5781`. The real-artifact verification is in `verify_real.py` and `version2.json` under `/tmp/cuts-dalvik-v2-final-20261119`. That directory also contains `ReferenceOracle.java`, `execute_fixture.py`, `verify_upgrade.py`, `legacy.json`, and `profile-timing.json`. The Java fixture, D8 output, and JVM oracle are in `/tmp/cuts-dalvik-v2-fixture-20261119`.

## Floating-point, exceptions, and filled arrays

Dalvik profile v3 adds float and double arithmetic, NaN-biased comparisons, numeric conversions, supported filled-array constructors, and validated exception metadata. Protected bounds, ordered catch targets, and original table bytes are available in pinned pages. Each row can identify ordinary reachability from a declared handler. Exception dispatch remains symbolic until the runtime exception and type assignability are known. The profile caps a method at 512 try regions and handler-list entries, and each handler at 16 targets. Budget limits and unsupported operations still surface as partial coverage. [DEX format](https://source.android.com/docs/core/runtime/dex-format) · [Dalvik instructions](https://source.android.com/docs/core/runtime/dalvik-bytecode)

On Termux:Boot v0.8.1, all **9,000 methods with bodies** completed within v3 across the three DEX members. The other 323 definitions had no body. The 248 partial v2 methods became complete, including 179 with floating-point operators, 68 with exception regions, and one using a filled array. All 137,838 rows retained their original byte evidence and ordinary reachability. Dexlib2 independently confirmed all 104 protected ranges and 111 ordered catch targets, and the verifier checked every encoded try header and catch-handler span directly against the input. Traversal of the independent instruction listing confirmed all 730 handler-reachable rows. A separate process reopened all 9,323 result pins and every exception region after the DEX snapshots were moved.

One four-client sweep of all 9,308 definitions in the main DEX took 32.96 s wall and 11.64 s server CPU, with 20,260 KiB peak server RSS. It used the same host, worker limits, filesystem, and timing interval as the earlier profile measurements. This is one v3 observation and covers the expanded semantic profile.

A floating-point fixture compiled with D8 8.13.17 exercised 41 methods and 142 instruction rows. All rows matched original bytes and dexlib2's boundaries and transfers. An independent interpreter reopened the saved text through a restarted MCP server without the source snapshot and matched 19,625 interpreted OpenJDK 21.0.13.0.3 cases. It compared 17,671 exact result bit patterns and 1,954 NaN predicates. The fixture exercised both arithmetic encodings, both comparison biases, negation, signed zero, infinities, numeric conversion, and narrowing. Its DEX SHA-256 was `72c31c02c90ee7b302737e1469bdbefb8ab62a80a724fc34e670a4158fd1c72b`.

An exception fixture from the same D8 build covered seven definitions and 156 saved rows. The evaluator drove handler selection using the saved regions and matched nine JVM observations for ordered typed catches, cleanup on normal and exceptional returns, rethrow, and filled-array values. The four saved region ranges and targets matched dexlib2. The fixture DEX SHA-256 was `4fb2c6c30fba7034ec6bfc7f6ff5a6dd72adc28f9591f39d680262ab1e60a0e6`. A native Windows CLI reopened its typed-catch page after the source snapshot moved.

The release resumed two unfinished legacy sweeps, one under v1 and one under v2. Each recovered all original pins and pages from a complete sweep on the respective older release. All three profile inventories and method pages reopened together in a fresh MCP server with both input copies removed.

The v3 MCP server SHA-256 was `03a0d5b4f0c220e6c255ac22f09521a58fd06584c92e177bf7e8734f16a52bde`. The full Termux replay, offline verification, exception oracle, and upgrade report are under `/tmp/cuts-dalvik-v3-final-20261119`. The behavior fixtures are under `/tmp/cuts-dalvik-v3-exceptions-20261119` and `/tmp/cuts-dalvik-v3-float-20261119`.

### Stock Ghidra exception fixture

Stock Ghidra 12.1.4 recognized all seven function definitions and exported C for each. Its global listing disassembled all 156 rows, including 61 handler-reachable rows that had no owning function in the listing. The exported `typed` C omitted the two catches. The `cleanup` and `layered` C omitted the cleanup and rethrow on the exceptional path. Cuts Anything saved all four regions and the handler instructions with their original coordinate and byte evidence. Its persisted results passed the handler behavior checks above.

Three runs per tool used the same DEX, fresh project or store directories, and WSL2 logical CPUs 12 and 14. Ghidra measurements include Java startup, import, default auto-analysis, C export, project save, and shutdown. Cuts Anything measurements include MCP startup, import, sweep, confirmed retrieval and export of all seven pinned decompilations, and shutdown. The timer and the exports cover these specific workflows and their observed coverage.

| Tool | Wall time range | CPU time range | Peak RSS range |
| --- | ---: | ---: | ---: |
| Cuts Anything v3 | 0.08–0.13 s | 0.01–0.02 s | 13,404–13,680 KiB |
| Ghidra 12.1.4 | 4.00–4.94 s | 6.30–8.62 s | 329,284–365,180 KiB |

The fixture scripts, exported C and listings, replay reports, and timing logs are in `/tmp/cuts-dalvik-v3-ghidra-20261119`.

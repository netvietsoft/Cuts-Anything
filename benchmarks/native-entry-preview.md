# Native entry preview

`preview_native_entry` returns a single executable header entry, bounded inferred pseudocode, and observed source bytes with file offsets. The engine hashes the exact private copy it analyzes. The preview response identifies that input digest and has transient storage semantics. The existing durable sweep produces reusable graph and semantic artifact IDs. [Implementation](../src/native_preview.rs). Replay commands are retained privately.

## Qualified first answer

Three paths answered the same `_start` task on the 97-function AArch64 ELF. The shared Rust gate checked the entry address and symbol evidence, the unconditional self-loop, and the original four bytes. Each trial started a fresh stdio MCP process on logical CPU 12 of the same Ryzen 9 9950X3D under WSL2, with local ext4 and a warm OS page cache. The six possible run orders rotated through 24 triplets. The timer starts at process launch and ends when the client decodes the required evidence.

| First cohort | Cuts Anything preview | Borer v0.3.0 | Cuts Anything durable sweep |
|---|---:|---:|---:|
| Median first correct answer | 6.58 ms | 13.43 ms | 34.71 ms |
| Observed range | 6.01–7.40 ms | 12.71–24.14 ms | 32.62–75.46 ms |
| Median peak process RSS | 14,930 KiB | 49,320 KiB | 16,390 KiB |
| Median retained native bytes | 0 | 0 | 23,911 |
| Qualified trials | 24/24 | 24/24 | 24/24 |

Preview led all 24 pairs against each other route. Both Cuts Anything routes used the same release. Preview used one tool call after MCP initialization. Borer used its binary load, inventory, decompilation, and disassembly calls. The durable route imported the ELF, prepared its sweep, saved the first result, and retrieved it. Retained bytes count Cuts Anything's store or Borer's dedicated XDG directories. Preview had zero store bytes at each answer and after each normal process exit. Configuration · All trials · All evidence · Qualification

A second 24-triplet cohort measured descendant CPU using `getrusage` deltas outside the answer timer. Median CPU was 6.74 ms for preview, 13.62 ms for Borer, and 14.08 ms for the durable route, including wrapper and process exit work. Median first answers were 6.86, 13.72, and 34.85 ms respectively. All 72 observations qualified. Preview won 22 of 24 pairs against Borer and 23 against the durable route. A 38.50 ms preview lost to both in one pair. CPU configuration · All CPU cohort trials · All evidence · Qualification

The timing result covers the shared first-answer gate on this ELF. The [whole-image comparison](aarch64-whole-qualification.md) reports a separate task and includes Ghidra, REA, Kuna, and Borer.

The checked directory-sync release reran the same gate. Cuts Anything preview led all 24 new triplets at 6.46 ms median. Borer returned in 13.10 ms, and Cuts Anything's durable route returned in 37.03 ms. [Latest first-answer crossover](native-directory-durability.md#qualified-first-answer-against-borer)

## Concurrent MCP preview

Three fresh HTTP servers used four general worker slots on logical CPUs `20,22,24,26`. Each client issued 64 requests for the same entry. Every returned reply matched the independently validated witness, and each store had zero files after its timed requests completed.

| Concurrent clients | Requests per trial | Median trial p95 |
|---:|---:|---:|
| 1 | 64 | 0.75 ms |
| 4 | 256 | 1.65 ms |
| 8 | 512 | 4.49 ms |
| 16 | 1,024 | 9.41 ms |

The raw report includes all 5,568 latency samples and the server CPU and memory counters. HTTP results

## Formats, partial results, and durable parity

The format replay checked each returned instruction span against independently parsed executable mappings and original file bytes. It also matched each source-linked line against a verified span. Eight independent HTTP clients reproduced their corresponding serial answers, covering the default budget and a one-instruction budget.

| Artifact | Preview result | Independently matched serial spans |
|---|---|---:|
| Symbol-restored ARMHF BusyBox | Partial, Thumb `_start` | 15 |
| Ubuntu x86-64 `true` | Partial, ELF header entry | 18 |
| ARM64 PE fixture | Partial, PE header entry | 9 |
| Thin ARM64e Mach-O fixture | Partial, `__start` | 10 |
| Sectionless PS5 Brotli ELF with zero header entry | Unsupported | 0 |
| macOS arm64e kernelcache fileset | Unsupported | 0 |

The API accepts standalone ELF, PE, and thin Mach-O within the configured input limit and the preview ceiling of 128 MiB. The tool reports unsupported for absent executable entries, unsupported ISAs, and containers. The Linux and Windows test suites also covered output truncation, invalid local paths, and malformed native input.

The 97-function durable regression reproduced the previous export byte for byte, matched all 3,936 independent behavior vectors, and reopened every result with both input copies offline. A separate Apple Libm parity run matched all 59 saved results, the exact and opaque instruction counts, and all 22 unexplored ranges. Format validation and per-client states · Integer ELF durable parity · Apple Libm durable parity

Addressed native preview covers known function addresses even when the binary has no header entry. The PS5 replay exercises this route with the exact same sectionless ELF. [Selected PS5 function preview](ps5-native-preview.md)

## Multiple addressed functions from one input

`preview_native_functions` accepts one to eight preferred virtual addresses. A path request uses one private hashed copy. A binary ID can select an existing verified snapshot or image view. The results preserve request order and repeat an address when it appears more than once. Each row carries the singular preview's status, bounds, pseudocode, and original byte spans.

```sh
cuts preview-native-functions elf-x64-tar 0x25d80 0x48ae0
```

The MCP tool accepts the same path and addresses as `{"path":"elf-x64-tar","addresses":["0x25d80","0x48ae0"]}`. Both interfaces use the same per-function instruction and line budgets. A mixed-status batch reports partial while preserving the individual statuses.

The `42ae004` build reproduced 480 ordered results from `d41934e` singular previews across 16 input modes. The checks included two selected iOS image views, tight budgets, duplicate addresses, out-of-code addresses, and verification of 3,050 spans against original bytes. The transient stores had zero retained files after the normal replies.

Seven alternating pairs per input measured the time after MCP initialization to receive the results for both addresses, including request and response transport. Each trial used a fresh process, an empty store, and the same prehashed local input on WSL CPU 26. The benchmark compared two singular requests on `d41934e` with one batch on `42ae004` and required identical result rows in every pair.

| Input and requested addresses | Two requests median | One batch median | Median paired change |
| --- | ---: | ---: | ---: |
| BootabilityBrain at `0x169ec` and `0x23b90` | 26.49 ms | 16.19 ms | −39.1% |
| Private game DLL, two known entries | 56.94 ms | 30.02 ms | −48.3% |
| iOS arm64e notification bundle at `0xce8` and `0xd54` | 5.69 ms | 5.29 ms | −5.6% |
| PS5 Prospero Brotli at `0x400` and `0x1b50` | 7.25 ms | 6.57 ms | −11.4% |

Six balanced trials per route on WSL CPU 28 compared the two GNU tar functions in the example. Every run returned the same independently checked function semantics. The timer included the tool's process lifetime and setup. The Cuts Anything preview also checked original source bytes and kept no durable output.

| Route | Median wall time | Median peak RSS |
| --- | ---: | ---: |
| Cuts Anything batch CLI | 7.13 ms | 14.30 MiB |
| RE Argo targeted script | 7.20 ms | 16.66 MiB |
| Cuts Anything batch MCP | 10.90 ms | 21.40 MiB |
| Cuts Anything durable MCP | 33.52 ms | 23.83 MiB |
| Borer full MCP | 124.97 ms | 67.43 MiB |
| Ghidra targeted headless | 5.01 s | 520.00 MiB |

The Cuts Anything CLI and RE Argo script medians were 0.075 ms apart. These measurements cover two known function addresses and each route's setup and output.

A separate 40-pair CLI run on the same addresses observed 6.73 ms median tool wall time for Cuts Anything and 7.13 ms for RE Argo. Cuts Anything had a lower tool time in 33 pairs. Its median peak RSS was 14.38 MiB against 16.60 MiB for RE Argo. Including the common launch wrapper, both medians rounded to 32.0 ms.

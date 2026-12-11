# Durable sweep container grouping

A whole native sweep can keep the final locally claimed group of up to 64 candidates in one durable pack container. It still publishes result rows in batches of at most 32 using the existing names, encoding, claim width, and per-batch sync. The pack is durable before the first result appears. Cancellation, idle, and periodic flushes still publish the ready work. A final results-directory sync covers preexisting or concurrent rows when they may be present.

The verification sidecar for an input snapshot is an optional cache. Complete records publish by atomic rename, and absent, incomplete, or stale records fall back to the full input hash. The snapshot, plans, packs and result rows retain their durability barriers.

## Matched runs

| Input | Trials per route | Previous Cuts Anything wall | Grouped Cuts Anything wall | Borer wall | Grouped Cuts Anything verified starts with text |
| --- | ---: | ---: | ---: | ---: | ---: |
| iOS arm64e | 10 | 61.30 ms | 52.15 ms | 27.80 ms | 6 / 6 |
| PS5 ELF | 7 | 158.32 ms | 161.04 ms | 501.99 ms | 58 / 58 |
| macOS `gofmt` | 3 | 4.508 s | 4.559 s | — | 3,184 / 3,184 |
| private game DLL (Windows x64) | 3 | 5.402 s | 5.460 s | — | 2,653 / 2,653 |

Values are median inner wall through process exit. Release `bebc36a` and `fdcb6e4` used the same `sweep-export` CLI on logical CPU 28 under WSL2 on the Ryzen 9 9950X3D. The inputs were prehashed, with warmed page caches, one worker, fresh private ext4 stores, and no supplied start addresses or network access. The routes ran in shuffled order within each round. Borer `0.3.0-dev` ran stock `export --c --library` through the native sync wrapper from the [single-process benchmark](single-process-export.md). Its C files matched the earlier independently reconciled exports, delivering text at 6 of 6 iOS and 56 of 58 PS5 reference starts. Its timed route saved C. Cuts Anything saved the output and a resumable analysis store.

The new iOS route was faster in all ten paired runs. Its range was 50.59–57.91 ms, compared with 57.68–93.50 ms for the previous Cuts Anything route and 21.13–35.31 ms for Borer. Median Cuts Anything CPU time moved from 22.6 to 23.3 ms and median RSS from 20.2 to 19.5 MiB. The outer timer had a median of about 115 ms for both Cuts Anything builds. Borer still led iOS wall time. PS5, `gofmt`, and the private game DLL wall medians were slightly higher on the candidate. These runs establish the iOS latency gain.

A separate five-pair iOS diagnostic used CPU 26 with an fsync/fdatasync tracer. Every prior run made 29 sync calls and every candidate made 21. The median sum of sync-call times fell from 36.23 to 28.87 ms. Pack count fell from two to one on iOS and from three to two on PS5, while result batch counts stayed at two and three. Each macOS and game-library run also saved one container. The iOS store's logical size fell from 95,422 to 94,672 bytes. The PS5 store fell from 402,250 to 401,473 bytes.

## Recovery and coverage

Every prior and grouped TSV for a given input was byte-identical. The verified gates use original Mach-O function-start data, PS5 ELF unwind and loader entries, Go runtime table entries, and independently decoded PE primary runtime-function entries. The previous and new MCP releases re-opened all 8,256 rows over four grouped stores with both inputs and snapshots outside the sandbox. Four runs of concurrent previous and current writers shared a fresh iOS store. Each pair published 36 rows in total and both exports were byte-identical.

The 36-row subprocess fault test checks five publication boundaries. It verifies that both batches have a durable shared container, that the first 32 rows remain readable if the process stops after publishing them, and that restarting recovers the final four. It compares every pinned graph, semantic view, and result against an uninterrupted run. It also checks that a stopped process releases its claims.

The Windows build produced byte-identical archives for iOS and the private game DLL on NTFS. The iOS export used one pack container. Truncating its verification sidecar caused the next open to hash the snapshot, regenerate the sidecar, and produce the same export.

## The remaining partial iOS reference

The original compact-unwind row associates the function with its language-specific data area. Four protected ranges select two landing pads, and the first pad branches directly to the second. The saved graph preserves both pad entries and all six original cleanup instructions. Its 163 instructions include the 157 ordinary-path instructions used for pseudocode. The semantic result is partial because cleanup entry state remains unmodeled.

The original six words were executed in a QEMU control with 512 direct entries per pad. The scope-leave stub observed `X0 = SP + 0x10` and deliberately clobbered X0. The unwind-resume stub observed the original landing X0 in X0 and X19 with the stack canary intact. Independently decoded imports identify `_os_activity_scope_leave` and `__Unwind_Resume`. This verifies the call-boundary behavior under the stated entry and return conditions. Apple personality dispatch, frame restoration by the unwinder, and scope-leave runtime effects remain open.

Cuts Anything, Borer and stock Ghidra emit the ordinary scope-leave call without the detached resume path in the matched archives. RE Argo emits no body. The store grouping preserves the original partial result. The evidence bundle includes the raw metadata, instructions, test assembly, and exact per-tool text comparison.

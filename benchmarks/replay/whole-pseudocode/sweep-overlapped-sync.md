# Overlap of durable sweep file syncs

A sweep stages the inventory and sealed manifest privately and syncs both files before linking either. It links the inventory first and syncs the plan directory and its ancestry after publication. When a result batch refers to a pack that still needs to commit, the sweep syncs the private compressed batch alongside the pack commit. It makes the batch visible after the pack and its directory ancestry are durable. A scoped helper joins before the caller publishes or discards a staged file. A helper spawn failure falls back to serial sync.

## Matched export runs

| Input | Trials per route | Previous Cuts Anything | Candidate Cuts Anything | Borer | Cuts Anything verified starts with text |
| --- | ---: | ---: | ---: | ---: | ---: |
| iOS CloudBookmarksAccountsNotifier arm64e | 15 | 51.44 ms | 49.05 ms | 26.54 ms | 6 / 6 |
| PS5 Brotli ELF | 7 | 152.83 ms | 148.53 ms | 515.53 ms | 58 / 58 |
| macOS `gofmt` | 3 | 4.581 s | 4.565 s | — | 3,184 / 3,184 |
| private game DLL (Windows x64) | 3 | 5.608 s | 5.602 s | — | 2,653 / 2,653 |
| macOS `BootabilityBrain` | 3 | 13.114 s | 13.175 s | — | 12,703 / 12,703 |

Median inner wall covers process startup through exit. Cuts Anything `c739691` and `3a82c7d` used `sweep-export` with one worker and retained a resumable store and address-attributed pseudocode. Stock Borer `0.3.0-dev` used `export --c --library` and synced its C file inside the native timer. Each round shuffled the route order on logical CPU 28 of a Ryzen 9 9950X3D under WSL2, using fresh private ext4 stores, a warm page cache from input verification, and an offline sandbox. The tools received no reference starts. The two Borer C archives matched prior independently reconciled exports byte for byte.

The iOS candidate completed sooner in 13 of 15 paired Cuts Anything runs, with a median paired gain of 2.53 ms. Its inner wall ranged from 45.90 to 89.16 ms. Its outer wall median was 116.00 ms, compared with 115.86 ms previously. Median CPU increased from 22.85 to 23.99 ms and median peak RSS from 19.86 to 19.98 MiB. Borer delivered text at all six reference starts, with 17.04 ms median CPU, 45.10 MiB median peak RSS, and 114.51 ms median outer wall. Cuts Anything's inner median was 1.85 times Borer's while also saving its analysis store. One of the six reference texts remains partial in Cuts Anything.

On the PS5 ELF, Borer delivered text at 56 of 58 verified starts, including both dynamic entries. Cuts Anything delivered all 58 in 148.53 ms, with 14 marked partial. Its median RSS was 24.45 MiB compared with Borer's 53.69 MiB. The macOS and Windows DLL cohorts were small and their wall-time medians moved less than 0.5%. BootabilityBrain's candidate median was 61 ms higher.

Every previous and candidate TSV was byte-identical for a given input. Every pair retained the same status counts, inventory bytes, and sealed manifest bytes. The iOS stores also had identical pack and result batch filenames and digests, with one pack and two compressed batches in every trial. Verified-start counts measure pseudocode delivery at independently checked entries. Behavioral limits and the four-tool results are recorded in the earlier comparisons. [macOS gofmt](README.md) · [BootabilityBrain](bootabilitybrain.md) · private game DLL (private record) · [iOS and PS5](mobile-platforms.md)

## Publication and recovery

Three iOS syscall traces on WSL2 ext4 observed both intended file-sync pairs overlapping. The traces verified that result links followed pack and pack-ancestry barriers and that each result batch retained its directory barrier.

The subprocess harness ran 14 candidate I/O error cases, 11 candidate SIGKILL cases, and six baseline controls. After every interruption, published rows and their pins remained readable. Resuming in the same store reproduced the original manifest, inventory, and 36-row export. The old and new builds each reopened every graph and decompilation pin through offline paging with the original and saved snapshot unavailable. Four mixed old and new writer pairs sharing fresh stores also reproduced the byte-identical archive. These interruption tests ran with ext4 mounted. The harness, raw traces, and digest ledger are in the evidence bundle.

A kill during pack publication can leave a private result staging file until the store's existing prune operation removes it. The crash integration tests count that file separately and check the exact bytes removed by pruning and the unchanged published rows and pins.

The native Windows GNU release ran on NTFS and produced byte-identical iOS and private game DLL archives with 36 and 4,899 rows. The iOS manifest and inventory also matched Linux and the run produced one pack. Truncating the iOS input verification sidecar caused the next open to regenerate it and reproduce the same archive.

## Shared tail barrier and CLI startup

Cuts Anything `32f1ffff256c` stages and syncs both result files in a short two-batch tail while the common artifact pack commits. It links the original two result files after the pack and its ancestry are durable, then syncs the result directory once. It holds the claims through that barrier. If the second link fails, the retry resumes after the first link. If the shared directory sync fails, the retry keeps both links and retries the barrier.

Successful `sweep-export` calls use the same argument definitions without building the other subcommands' parser state. A baseline iOS CPU profile attributed 6.58% of sampled user cycles to argument parsing in a fresh sweep and 19.73% in a saved export. The isolated parser change matched 36 help and rejection cases byte for byte and passed seven successful combinations covering original input, a stored ID, custom limits, and paths.

Three traced baseline runs used 21 file and directory sync calls each. The three grouped runs used 20. All six kept the same 36-row TSV, sealed plan, inventory, pack and result batch filenames and bytes. These traced runs were for syscall ordering. The independent recovery harness injected four transient writeback or link faults and five process kills, including intervals with one or both result links visible before the shared sync. All visible result pins authenticated with the source hidden. Every resumed or retried export matched the original archive. Four concurrent writer trials covered both new writers and mixed old/new writers.

The eight-input regression reproduced 11,314 archive rows and their sealed plans on earlier Windows, macOS, iOS and console inputs. The additional HOEPS2 regression reproduced all 5,133 v80 rows byte for byte. The exact native Windows GNU release on NTFS reproduced all 36 iOS and 4,899 private game DLL rows and their sealed manifests. The iOS shared pack, both result batches and inventory also matched the Linux files by name, size and hash. [HOEPS2 v80 results](../../hoeps2-four-tool.md#cop1-word-accesses-in-v80)

The iOS rematch independently verified the six original `LC_FUNCTION_STARTS` entries and their first instruction bytes. Both Cuts Anything builds and stock Borer emitted text at all six and at the five original `__objc_stubs` entries. Both Cuts Anything builds also emitted 25 `__auth_stubs` bodies. The Cuts Anything paths retained a 95,301-byte logical store, including the 70,560-byte snapshot, and a 30,954-byte TSV. The Borer route wrote a 6,875-byte C export. Stock Ghidra's archived output covers all six reference starts. RE Argo recognized the same 64-bit Mach-O in a fresh scope check and reported zero starts. [Historical four-tool coverage](mobile-platforms.md#ios)

| iOS durable output route | Median inner wall | Inner wall range | Median CPU | Median peak RSS | Verified starts | Total text bodies |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cuts Anything `ca1e3cf4d0fe` | 49.28 ms | 43.90–135.85 ms | 21.557 ms | 21,332 KiB | 6 / 6 | 36 |
| Cuts Anything `32f1ffff256c` | 47.10 ms | 42.96–106.30 ms | 20.727 ms | 20,284 KiB | 6 / 6 | 36 |
| Borer 0.3.0-dev | 25.84 ms | 21.27–78.75 ms | 14.929 ms | 46,400 KiB | 6 / 6 | 11 |

The 15 balanced randomized rounds used one logical CPU, CPU 28 of the Ryzen 9 9950X3D under WSL2, with warmed input pages, fresh ext4 stores and the same offline sandbox. Cuts Anything used one worker. Borer's wrapper synced its exported C file within the inner timer. The timer includes process startup and exit. The current Cuts Anything build was faster than the preceding build in 12 of 15 rounds, with a median paired gain of 3.38 ms. Borer finished ahead of the current Cuts Anything build in 14 of 15 rounds. Outer median wall was 116.83, 116.11 and 65.37 ms, respectively. All Cuts Anything runs reproduced the same TSV and durable artifacts byte for byte.

Formatting passed and the release suite passed 1,629 tests with 20 ignored. The suite uses the grouped-barrier recovery assertions from `f3b4f1c` on the measured runtime source. The 36-entry `ios-durable-export-rematch-verified.zip` contains the rematch receipts, independent reference, failure and concurrency traces, and native Windows parity report. Its SHA-256 is `967011582767200036ae51bae3acebaa3e339c28688b18de1a83e88972a168fb`.

Formatting passed. The Linux release suite passed 1,530 tests, with 20 ignored. The final test rerun updated only the integration test assertions over the measured source. The Linux release executable retained its SHA-256 before and after the run.

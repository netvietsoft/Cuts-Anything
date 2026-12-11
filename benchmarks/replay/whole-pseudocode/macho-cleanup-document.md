# Persisted ARM64 Mach-O cleanup effects

Cuts Anything saves a `macho_cleanup` document when a pinned ARM64 Mach-O graph has action-zero exception landing pads. The document retains original LSDA descriptor and call-site bytes, instruction addresses and words, bounded register effects, and direct branch and call boundaries. Read it by decompilation artifact ID through the CLI or MCP semantic document API. The document is partial. It starts with unknown landing registers and memory, assumes a conforming return preserves SP and X19–X29, and reports where each trace stops.

The main pipeline still publishes ordinary pseudocode, IR and SSA separately. Profiles 42 and 43 use the same ordinary IR schemas as profiles 39 and 41 respectively. Native sweep v66 selects the new document on applicable graphs. Previously stored v65 plans still select their original profiles.

## iOS original-byte check

On `CloudBookmarksAccountsNotifier` arm64e at `0xd54`, the new document preserves the LSDA at `0x1468` and traces landing pads `0xfc8` and `0xfcc` over six original words. The former branches to the latter. At the call at `0xfd4` to `0x11e8`, the trace gives X0 as the landing SP plus 16. At `0xfdc`, the call to `0x1088` receives the original landing X0 through X19. Independent import metadata identifies these targets as `_os_activity_scope_leave` and `__Unwind_Resume`. A terminal call is recorded with no return edge. The document leaves the target's behavior unresolved.

The new call effects agree with the [original iOS control](durable-commit-groups.md#the-remaining-partial-ios-reference) on 1,024 direct pad entries. Two negative controls failed as expected when the first call clobbered X19 or the original add immediate changed from 16 to 17. The controlled executions use stubs for the two callees and leave Apple unwind selection, frame restoration and runtime effects open. The earlier captured Borer and Ghidra pseudocode omit the detached path. RE Argo produced no text for this body.

An independently resumed v65 sweep filled 35 pending rows and reproduced all 36 graph and semantic pins. The v66 sweep reproduced the 36 graph pins and all ordinary text and statuses, with a new semantic ID only at `0xd54`. Standalone decompilation from a previously saved graph and the batch sweep produced the same 5,172 cleanup bytes. Ordinary IR and SSA remained byte-identical to the v65 documents. With the input and its snapshot outside the sandbox, a fresh MCP process retrieved the same document in six integrity-checked pages. Flipping a byte in a copied standalone attachment failed its digest check and left ordinary IR accessible. Three stored Go recovery and three DIT pins also reopened unchanged with the new build. The Windows build reproduced both the 36-row archive and the exact paged cleanup document on NTFS.

## macOS BootabilityBrain

The v66 sweep produced 264 new cleanup documents across the original BootabilityBrain binary. All 264 reopened via MCP without the original input or snapshot. The independent source-byte check matched all 3,015 LSDA rows and all 2,958 modeled instruction occurrences. Of the 264 documents, 256 have at least one modeled step. The 1,189 traces end as follows.

| End state | Traces |
| --- | ---: |
| Unsupported instruction | 909 |
| Call with no recorded return edge | 233 |
| Trace budget reached | 33 |
| Missing detached instruction | 14 |

The unsupported stops represent 446 unique instruction addresses. LLVM independently decoded 351 stop occurrences as `ldrsb`, 168 as `ldr`, and 163 as `ldursb`. Their effects remain unmodeled in this document. Ordinary pseudocode, statuses and graph pins are unchanged for all 13,957 candidate rows.

## Runtime and retained data

Seven iOS pairs ran in randomized order with the same input, CPU 28 on WSL2, offline process sandbox, warmed input, fresh ext4 stores and one sweep worker. Wall time includes import, sweep, durable publication and whole pseudocode export. Both releases delivered the same six verified primary entries and the same 36 ordinary rows.

| Build | Median wall | Wall range | Median CPU | Median peak RSS | Logical store bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `fdcb6e4` | 55.76 ms | 48.51–61.33 ms | 22.15 ms | 19.95 MiB | 94,672 |
| `036b2aa` | 56.18 ms | 49.01–101.93 ms | 23.60 ms | 19.77 MiB | 95,262 |

The candidate adds a stored attachment to this workload. The paired sample shows similar median time and a wider candidate range. Separate compatibility runs reproduced the complete prior exports on macOS `gofmt`, private game DLL and the sectionless PS5 ELF. They also passed all 3,184, 2,653 and 58 original-entry text gates respectively. Each compatibility case had one run per build.

The evidence includes exact saved documents, original instruction and metadata observations, benchmark manifests, byte-level parity checks, and the offline, corruption and version compatibility proofs.

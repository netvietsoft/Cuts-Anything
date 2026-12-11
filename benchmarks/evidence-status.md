# Public comparison status

Cuts Anything analyzes native, managed, bytecode, firmware, and media artifacts through different paths. Accepting a format does not establish complete function recovery or a speed lead. No redistributable matched receipt currently establishes a release-wide ranking for this source candidate.

| Workload family | Public comparison status | Required evidence |
| --- | --- | --- |
| Native executable discovery and decompilation | Pseudocode readability measured against Ghidra 12.2: Cuts Anything 53, Ghidra 33, 18 ties over 105 functions ([scorecard](scorecard/README.md)). Speed and coverage ranking: unranked | Discovered and missed starts, complete and partial functions, unsupported and failed cases, unexplored executable bytes, operand checks, and durable reopen. |
| Android applications and DEX | Unranked | The same app version and method-body deliverable, verified bodyless definitions, complete and partial methods, semantics, and recovery. |
| Apple applications, caches, and firmware | Unranked | Matched image or member selection, original-byte and answer checks, complete and partial coverage, and restart results. A known-entry answer does not qualify a whole image. |
| Console executables and media | Unranked | Separate checks for catalog, extracted clear payload, executable analysis, encrypted or unsupported members, and saved code results. |

A scored result must name a redistributable input and its terms; input digest; Cuts Anything commit, executable and archive digests; peer edition, version, command and supported route; host; cold or warm state; and equal deliverable. Report wall time, p95, CPU, peak RAM, retained bytes, tool calls and tokens where relevant. Include original-byte and independent answer checks, coverage denominators, explicit partial and failed states, and offline reopen after restart. Publish the per-case losses and exclusions alongside aggregate results. Until those receipts exist, implementation tests and historical diagnostics are not a public leaderboard.

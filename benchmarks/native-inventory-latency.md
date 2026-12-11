# Native inventory latency and PPU condition state

The earlier PS3 PPU request spent a median 4.82 ms in two blocking operations that sync its private input file and published object directory. The trace interposer measured the syncs without removing them. The durable listing now reuses the already opened image and the generated index bytes. The published index format and digest remain the same.

CLI `preview-function-inventory` and MCP `preview_function_inventory` run the same whole-image discovery and name indexing over a verified private copy. The result's `artifact_sha256` identifies the copied input. The transient route publishes no snapshot or index. Its bounded result contains the same function rows, evidence, scope, index digest, and pagination metadata as the saved index. The normal `list_functions` route keeps its durable output, reusable `binary_id`, and background preparation budget.

Nine paired trials on pinned CPU 26, WSL2 ext4, one worker, warmed source pages and fresh stores measured process launch through first MCP receipt. Linux `VmHWM` was sampled from the live server after receipt. Full-page proof is separate from this first-page timing. Code revision `57f296b7ecb4` produced all these measurements.

| Original input | Equal full rows | Preview first receipt | Durable first receipt | Preview peak RSS | Durable peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| PS3 PPU | 138 | 7.639 ms | 16.157 ms | 18,968 KiB | 19,968 KiB |
| PS4 OpenOrbis | 4,937 | 66.976 ms | 78.742 ms | 26,952 KiB | 28,600 KiB |
| macOS `gofmt` | 3,665 | 68.332 ms | 80.054 ms | 24,436 KiB | 25,984 KiB |
| macOS `BootabilityBrain` | 13,905 | 126.698 ms | 132.643 ms | 41,956 KiB | 44,048 KiB |

Both routes returned the same 22,645 rows and original index digests. Independent tests checked concurrent private copies, empty stores after preview, import-root resolution, unsupported and invalid requests, and a saved-index replay after a restart with the original input detached. Existing durable store bytes remain unchanged by a preview. Preview rebuilds the same whole-image inventory when a later page is requested. [Peer timing and coverage gate](competition-leaderboard.md#cold-function-inventory-and-selected-answers)

On the exact public PS3 PPU ELF, the final `4b9bee623bc4` build changes 721 of 7,146 saved instruction records. The 699 newly exact records cover verified PowerPC integer compare and condition-register state. Another 22 partially modeled records retain verified counter-register effects and an unresolved branch decision. The exact count rises from 2,427 to 3,126, and the opaque count drops from 4,467 to 3,746. All 138 graph pins stay byte-identical. A restarted server with both source files detached verified all 138 pinned results from the previous v75 plan and all 138 from the new v76 plan. Other executable profiles retain their prior selection and IR schemas. [Initial PPU fixture and independent scope](playstation-cell-and-xa.md#ps3-executable-coverage)

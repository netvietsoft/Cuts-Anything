# Saved AArch64 entry timing

The one-call native header entry saved and returned the qualified answer in a median of **31.45 ms**, compared with **42.56 ms** through sweep startup on the same optimized build. It led all 24 pairs. The median paired saving was **10.60 ms**, a **1.36×** speedup. The timed path went from six MCP tool calls to one. [Replay instructions](README.md#saved-native-entry)

## Scope and results

Each crossover ran 24 rounds, with all 24 possible orders of the four workflows. The first crossover used the merged baseline for the sweep and two-call routes, and the candidate for the one-call route. The second crossover used the candidate for all Cuts Anything routes. Both ran on an AMD Ryzen 9 9950X3D under WSL2 `6.18.58.1-microsoft-standard-WSL2`, local ext4, logical CPU 12, with CPU 13 as its SMT sibling. Each sample used warm OS caches, a fresh stdio MCP process, and a fresh store or cache. Timing began before spawning GNU time and taskset and ended after decoding the final reply. Preparation of the scratch inputs, evidence verification, process exit, and offline restart ran outside the timer.

| Route | MCP calls | Merged baseline crossover median | Candidate-only crossover median | Saved results reopened in each crossover |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything sweep startup and first saved result | 6 | 42.62 ms | 42.56 ms | 24/24 |
| Cuts Anything entry preview and exact-address save | 2 | 28.89 ms | 30.13 ms | 24/24 |
| Cuts Anything saved native header entry | 1 | 31.70 ms | 31.45 ms | 24/24 |
| Borer v0.3.0 transient first answer | 4 | 16.86 ms | 16.78 ms | Transient |

In the merged-baseline crossover, the saved header entry led 21 of 24 sweep pairs with a 10.01 ms median paired saving. The candidate-only crossover reproduced the gain, with first-answer ranges of 28.41–40.34 ms for the saved entry and 38.88–65.56 ms for sweep startup. Sweep preparation additionally inventories 97 functions. The two-call route checks the function directory during pack publication. The saved header entry also checks the ancestors of the saved names through the configured store root's parent. It repeats the applicable name checks on a cached retry. Borer delivered transient pseudocode and byte-bearing disassembly.

All 192 answers passed the same Rust first-answer gate for `_start` at `0x2101c4`, its self-loop, and the original bytes `00000014` at file offset `0x1c4`. The 144 saved answers reopened their pinned graph, pseudocode, IR, and SSA in fresh processes with both input copies moved aside. The one-call and two-call exact-address routes produced identical graph and semantic IDs. All saved routes produced identical IR and SSA document digests.

Separate `EIO` injection on the same optimized candidate hit the `functions` directory during a fresh save, the function address directory on a cached retry, and the store root's immediate parent on another cached retry. Each request returned the injected error. A later clean retry acknowledged the same graph and semantic packs with the same inodes, modification times, and SHA-256 values. Their contents reopened with both input copies offline. This exercised error handling on a live ext4 filesystem. These directory barriers apply on Unix. Windows uses the store's file sync and publication primitives. [Fault interposer](../native-directory-durability/fsync_fault.c)

## Receipts

| Input or local executable | SHA-256 |
| --- | --- |
| AArch64 ELF | `d8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc` |
| Independent oracle | `52934c486621b112be4888bd5b794dc4a080b526fd629c4f2e6b2ff8268576c5` |
| Merged baseline Cuts Anything MCP at `dfccb3ccbd1b` | `b3e18e0811bf77848a5e348b560c8c60a0cefad8d187d154bbf2104a84215354` |
| Integrated local candidate Cuts Anything MCP | `464aba23b8191dad2ce8b3ed8fb5a566e92d1be92505b66bb143e8aa97dd0b39` |
| Candidate Cuts Anything gate runner | `cf571d13eaaf402b11f225066d1e496e45ee6d4c52ca96700cf45dff637bf5b4` |
| First-answer gate data | `898ed271771a5f729fa865bae797b60dca6f4fffe0290579d215cd334c72cc1f` |
| Borer v0.3.0 archive executable, self-reported `0.3.0-dev` | `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a` |

Locally retained crossover records are under `/tmp/cuts-durable-release.r2sGbN` on the WSL host. Fault logs are under `/tmp/cuts-durable-fsync.NRBXkZ`.

| Crossover receipt | Merged baseline crossover SHA-256 | Candidate-only crossover SHA-256 |
| --- | --- | --- |
| `config.json` | `f12b997544343faa867fec92db0f601da361fcd9e887c924f7969e504156c20e` | `04608a426db870ce18d65b0dfe1d0bf557de8ef80ea9df43cb7812f9f92b6c9f` |
| `measurements.json` | `a8e8444287b4a09c26e14eadc407f9eb347e4f940632458501612d9bcebee707` | `903ee80390d71fac32c8f164ca9f1ea010bdfd197b940b9f8a1fd6afe6076e47` |
| `gates.json` | `56c89f8239b73391846233229050fd98b039c3a95357b53eedfe5182957bb91b` | `56c89f8239b73391846233229050fd98b039c3a95357b53eedfe5182957bb91b` |
| `summary.json` | `fd039323fa15dbeaf5fea62c11a24b87816b301e004ad69b47aa7a4c9fdb8a50` | `6802b0355060249666fe7922ced5116c53746470bc5904959ca46586a4ae2ea4` |

## Final integration smoke

After the PE changes, the final integrated MCP executable, SHA-256 `8a6113b057d3426001ae070cd2ad5835eed465fb9d1536869bbeff3e99650222`, passed six further order-balanced rounds across the three Cuts Anything routes. All 18 saved answers reopened offline. The saved entry took 30.30 ms median and led sweep startup in all six pairs. These smoke receipts are under `/tmp/cuts-goal-paired-release/final-durable-smoke`, with summary SHA-256 `629216609dac4bf7357cb4de9f4d744e1a12b76fcb55581644cc1ac73244086b`.

## Overlapping checked directory syncs

On a fresh save, the address directory already exists when graph and semantic pack publication starts. Cuts Anything now checks the ancestors of that directory on a scoped worker during publication. The writer still checks the address directory after linking the packs. The request returns success only after the publication and ancestor checks succeed. Cached requests recheck the pack names and ancestors before acknowledgment.

The matched crossover used 24 alternating pairs on logical CPU 14 under WSL2, with local ext4, warm OS caches, and a fresh stdio process and store per sample. Both builds used the same one-call `decompile` request with `entry: true` and `compact_evidence: true`. Timing ended after the first decoded answer. Verification and the offline restart followed separately.

| Measured phase | Before | With overlap |
| --- | ---: | ---: |
| Launch through MCP initialization | 8.33 ms | 8.10 ms |
| Initialization through first answer | 22.30 ms | 21.22 ms |
| Launch through first answer | 31.30 ms | 29.64 ms |

The candidate led 18 of 24 pairs, with a median paired saving of 1.25 ms. All 48 answers passed the same first-answer gate. All 48 reopened identical graph, pseudocode, IR, and SSA evidence with both input copies moved aside. The earlier Borer 16.78 ms transient median is a separate measurement.

In a separate 12-sample instrumented probe of the baseline, the checked save used three file and eight directory `fsync` calls. Their median summed time was 17.56 ms, with some calls overlapping. The baseline spent a median 2.26 ms syncing the `functions` directory and 2.08 ms syncing its object directory after pack publication. Candidate traces show the same sync counts and show the ancestor worker overlapping graph and semantic file syncs. The instrumented runs are separate from the crossover timings.

The exact candidate also passed `EIO` injection on the fresh `functions` directory, the cached function address directory, and the cached store root's parent. Every injected failure reached the caller. A clean retry kept both packs' inodes, timestamps, and SHA-256 values, and the same pins reopened offline.

| Build or paired receipt | SHA-256 |
| --- | --- |
| Baseline MCP | `8a6113b057d3426001ae070cd2ad5835eed465fb9d1536869bbeff3e99650222` |
| Overlapped candidate MCP | `4b701871821fb75f7a6f5164e2bc1735a1ecb5ab8ac37d4a35b0036cebf544d4` |
| `config.json` | `601a5a45195017aee8b9cb25a0925a11e25d6d4648c37e7b3cfb5bf113a81b75` |
| `measurements.json` | `c12f0e84a4184f6e16c8363b7fa0f3baba1761bd05db3f75a8ce28ea58f54daa` |
| `gates.json` | `6bec5fa9e5de3b9367ee25891c9a2cbf50dfe16cc6bbddb7dbeb794e86b13cc0` |
| `summary.json` | `de3a5373eb75b6fb1e1eb014421debc8dba2ea7d0af6889637e705beba3b34c4` |

The raw crossover is under `/tmp/cuts-peer-durable-crossover.c031ew93`, the fault receipts under `/tmp/cuts-peer-durable-fault.k1quieex`, and the instrumented baseline and candidate traces under `/tmp/cuts-peer-durable-profile.2dlzd4yn` and `/tmp/cuts-peer-durable-profile.o7zjdqz5`. From the local WSL worktree, the retained drivers in `../peer-durable-profile` use this repository's `first_durable_answer.py` gate and `fsync_fault.c` interposer. Set `BASELINE`, `CANDIDATE`, `SPECIMEN`, `ORACLE` and `CUTS_BENCH` to the pinned paths above.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 ../peer-durable-profile/pair.py \
  "$BASELINE" "$CANDIDATE" "$SPECIMEN" "$ORACLE" "$CUTS_BENCH" 14 24
PYTHONDONTWRITEBYTECODE=1 python3 ../peer-durable-profile/fault.py \
  "$CANDIDATE" "$SPECIMEN" "$ORACLE" 14
```

# Matched transient AArch64 entry

On December 1, 2026, the optimized Cuts Anything MCP build delivered the verified transient header-entry answer in **14.45 ms** median. Stock Borer took **21.92 ms**. Cuts Anything led **23 of 24** order-balanced pairs. The median paired saving was **7.63 ms**.

| First-answer measurement | Cuts Anything preview | Stock Borer |
| --- | ---: | ---: |
| Median wall through decoded reply | 14.45 ms | 21.92 ms |
| Fastest to slowest | 10.87–18.34 ms | 14.13–31.98 ms |
| Median wall through MCP initialization | 11.40 ms | 10.23 ms |
| Median wall from initialization through reply | 3.15 ms | 11.46 ms |
| MCP calls after initialization | 1 | 3 |

Both engines started from a file path and returned enough information to identify the ELF header entry, its `_start` name, its unconditional self-loop, and the original four instruction bytes `00000014` at virtual address `0x2101c4` and file offset `0x1c4`. Cuts Anything called `preview_native_entry` once and left its store empty. Borer obtained the header address from `load_binary`, recovered the function name and loop with `decompile`, then used `disassemble` with `count=1` and `bytes=true`. Neither route requested a whole-function inventory or used an address supplied by the harness.

Every reply passed the same function-discovery, semantics, byte, and coverage gate. The comparison covers one transient entry on one pinned fixture. Saved results and offline reopening have a separate qualification. The first-answer gate receipt is retained privately. [Saved entry benchmark](../durable-sweep/saved-native-entry.md)

## Conditions and replay

Fresh stdio MCP processes alternated first position. Each Cuts Anything trial used a fresh store and each Borer trial used fresh XDG directories. Files were staged and warmed before timing. An AMD Ryzen 9 9950X3D ran WSL2 kernel `6.18.58.1-microsoft-standard-WSL2` on local ext4. The harness and both engines were pinned to logical CPU 12, whose SMT sibling is CPU 13. Wall time includes process launch and MCP initialization and stops after decoding the final reply. The independent evidence check and process exit occur outside this interval.

```sh
python3 -B benchmarks/replay/aarch64-whole/peer_first_crossover.py "$OUT" \
  --transient-entry --input "$FIXTURE" --oracle "$ORACLE" \
  --cuts "$CUTS_MCP" --borer "$BORER_MCP" --bench "$CUTS_BENCH" \
  --cpu 12 --rounds 24
```

| Input or tool | SHA-256 |
| --- | --- |
| AArch64 ELF | `d8242f045ffd937600f036c6f61808019e481e4fa55a29065c2d7b8662e927fc` |
| Independent oracle | `52934c486621b112be4888bd5b794dc4a080b526fd629c4f2e6b2ff8268576c5` |
| Optimized Cuts Anything MCP 0.1.0 | `8a6113b057d3426001ae070cd2ad5835eed465fb9d1536869bbeff3e99650222` |
| Stock Borer v0.3.0 archive, version reported as 0.3.0-dev | `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a` |
| Rust qualification runner | `cf571d13eaaf402b11f225066d1e496e45ee6d4c52ca96700cf45dff637bf5b4` |

Local receipts and every raw tool response are under `/tmp/cuts-goal-paired-release/equal-transient.E8AGV3/run` on the WSL host.

| Receipt | SHA-256 |
| --- | --- |
| `summary.json` | `be9a4784ae76ff07760d60b624484104fc0b46536898388033de3de8e2672e5f` |
| `measurements.json` | `bc214f3e066d5fd18452daccc88c1d3f775f5510102b079cf8234dde99f2d542` |
| `gates.json` | `e814b4a1331371d7fd5bac2808ebf6fe772820b8fbe76895184303252cac234d` |
| `config.json` | `6fe30f005e22f19da1c35c7683f89021b0c8870242dbc011d90b2ba164dc1bad` |

## Integrated build requalification

A separate six-pair run on the integrated Cuts Anything MCP build passed all 12 reply gates. Cuts Anything led all six pairs at **9.74 ms** median versus **17.73 ms** for Borer. The median paired gap was **7.37 ms**. This cohort checked the same entry, original bytes, and one-call versus three-call routes. The earlier 24-pair cohort remains the larger timing sample.

The integrated Cuts Anything MCP SHA-256 was `4b701871821fb75f7a6f5164e2bc1735a1ecb5ab8ac37d4a35b0036cebf544d4`. Raw receipts are under `/tmp/cuts-goal-paired-release/equal-transient-candidate.hKJJWY/run`. The summary SHA-256 is `1da5f4727cbb2d7baa8332a07b5a8ae562649c83c79c914df74e6631ed00fca9`.

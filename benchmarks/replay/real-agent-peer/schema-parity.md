# MCP catalog and detached evidence verification

These measurements use local stdio sessions on Ubuntu 24.04 under WSL. Each process starts with fresh scratch state. The audit verifies schema and evidence parity without making provider calls.

| Executable | SHA-256 |
| --- | --- |
| Cuts Anything baseline `peer-optimized/cuts-mcp` | `4b701871821fb75f7a6f5164e2bc1735a1ecb5ab8ac37d4a35b0036cebf544d4` |
| Cuts Anything candidate `real-agent/cuts-mcp` | `0de3df525b5dfb1f2aefb1957c2b2ab6f599d6a134018d1812b949600a2b1360` |
| Stock Borer `0.3.0-dev` | `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a` |

| Catalog | Advertised tools | Normalized catalog JSON bytes | `tools/list` RPC bytes | Initialize instruction bytes |
| --- | ---: | ---: | ---: | ---: |
| Cuts Anything baseline compact | 21 | 51,465 | 51,500 | 1,892 |
| Cuts Anything candidate compact | 21 | 42,685 | 42,720 | 2,248 |
| Stock Borer | 34 | 23,012 | 23,047 | 3,070 |

The candidate removes 85 repeated property descriptions from compact discovery. The two Cuts Anything runs retain the same 21 tool names. The audit restores the omitted descriptions from the candidate's full catalog and compares each resulting compact definition to that canonical definition. It also compares the baseline and candidate schema structures with the shared documentation removed and the additive `instruction_limit` field excluded from the two affected tools. Each of the 163 canonical definitions exactly matches its `discover_tools` result in the candidate compact session.

Normalized catalog JSON uses UTF-8 with compact separators. RPC byte counts include the envelope and newline. Add the normalized catalog count to the initialize instruction string length to compare the supplied metadata separately from the transport envelope. That count drops from 53,357 to 44,933 bytes, a 15.8% reduction.

## Original instruction evidence

The installed public Ubuntu zlib file has SHA-256 `f61677c7bdb7c2aa2a243ea781bfd16afcb361cede7b4ef76127a9d8eb9a5242`. Its `compressBound` export has three shifts and a fixed addition. The baseline renders their complete formula in one pseudocode line, whose primary source cites only the first shift. A separate instruction window supplies the remaining witnesses.

| Verified route | MCP calls | Reply wire bytes |
| --- | ---: | ---: |
| Baseline compact decompile plus the four-instruction window | 2 | 2,097 |
| Candidate compact decompile with `instruction_limit=16` | 1 | 2,148 |
| Default saved page on either build | 1 | 1,427 |
| Candidate saved page with `instruction_limit=16` | 1 | 2,404 |

The candidate returns all ten decoded original instruction rows from the same graph. The required four shift and addition witnesses map independently to the exact bytes of one executable ELF program segment each. The baseline and candidate return the same pseudocode, source spans and artifact IDs. After moving both scratch input copies aside, the candidate reopens the baseline pin and returns the same default page. The opt-in detached reply supplies the same ten instructions as the candidate live reply. A limit of four marks the prefix as truncated, and limits of zero and 65 are rejected.

For local reproduction, start each pinned executable using the public library's directory as the import root and a fresh store. Initialize MCP and capture `tools/list`. Use `--tools compact` for the two Cuts Anything catalog measurements, then compare the candidate to `--tools all` and every exact-name `discover_tools` response. Run `decompile` on `compressBound` with `compact_evidence` set to true. The baseline's `instructions_at` window begins at `0x112da` and uses count four. Add `instruction_limit=16` to the candidate's `decompile` and to its `read_decompilation` of the original pin. Mount the files in scratch storage so both input copies can be removed before checking the detached reader. The [native preflight and live gate](README.md#replay) cover the two library workloads and their original-byte gates.

The local audit receipt `real-agent-schema-parity-receipt.json` has SHA-256 `735819ccce0016ec745c2ccaee50d56c9f30c2fae33555bf2b4d84157fed3606`. These measurements verify native scope, payload sizes, and preserved evidence. The paired live gate measures full-turn speed.

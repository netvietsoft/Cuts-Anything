# PS4 CNT package inventory

Cuts Anything inventories the visible CNT header and entry table and pages original records by table index. The header reports the declared package, body, table, and PFS ranges. Each row gives its original table offset, ID, flags, encoded extent, and name bytes when the clear name table can be verified. The PFS payload has its own unsupported state. [Pinned LibOrbisPkg binary template](https://github.com/maxton/LibOrbisPkg/blob/643477263b2644e0803e0f58b8726ea4e3f3b7d4/PS4PKG.bt)

| Publisher artifact | Original bytes | SHA-256 |
| --- | ---: | --- |
| PS4 ezRemote Client 2.11 | 54,722,560 | `1537808f1138ff6d4c5321ba8261c5111c73af5da86594d82e496b48892b86d7` |
| PS4 2048 v1.0 | 35,454,976 | `c53d517bb4ff86c62638edf03548bc94c9bd4b2b21c618c69770469a809c2e4a` |

The independent reader matched all 28 table records, 12 names, six records flagged as encrypted, and four materializable public metadata ranges across the two packages. Each catalog matched its five three-row pages. A tracked direct parser call read 1,615 bytes per package and never read from the PFS, key, or license ranges. The 1,615-byte count covers table parsing after the file is open. Snapshot import has a separate full-input verification cost. [ezRemote Client 2.11 release](https://github.com/cy33hc/ps4-ezremote-client/releases/tag/2.11) · [PS4 2048 v1.0 release](https://github.com/skidgfx/PS4-2048/releases/tag/v1.0)

The tool marks public metadata materializable when the original name, supported ID and signature agree and the range is outside the declared PFS image. Both packages expose one `icon0.png` and one `param.sfo` under this gate. Extraction copies the original bytes to a digest-addressed child and preserves the entry witness in its origin.

## CLI and MCP replay

Cuts Anything `459b691df993` matched every independently cataloged row in the full CLI inventory, the bounded CLI pages, and the bounded MCP pages. All four children matched the original 270,177 bytes, SHA-256 digests, and source coordinates. Concurrent requests for each child saved the same child and origin IDs. After the two originals and their snapshots were detached, a network-isolated MCP restart reopened all four origins and returned all 68 byte pages. The encrypted, over-cap, and truncated controls produced no new stored children or origins.

| Package | Original `param.sfo` | Original `icon0.png` |
| --- | --- | --- |
| ezRemote Client 2.11 | Offset `0x4470`, 1,104 bytes, 13 bounded PSF rows, title `ezRemote Client` | Offset `0x68c0`, 89,565 bytes, 700 × 700, all 17 chunk CRCs matched |
| PS4 2048 v1.0 | Offset `0x3fe0`, 1,076 bytes, 12 bounded PSF rows, title `2048 Game` | Offset `0x6420`, 178,432 bytes, 512 × 512, all eight chunk CRCs matched |

The product receipt SHA-256 is `96a896fac81c2e442e84a10901b6bb39a9e3a753d9c8c3187b26c98fd618c298`. The ten-entry evidence archive `ps4-orbis-pkg-evidence.zip` has SHA-256 `815dab477b1117e484ec3d4f0de0ef90f54081b0bf48d1475472c59c5f5dafb3` and includes the independent reader, exact replay commands, receipts, and checksums.

# Playrix CDS (BLK / PLXE) Findings & ARM32 Xref Gap — Dev Handoff

> **Status:** Empirical findings from live analysis of `E:\DECOMPILER\Game\1\` (Homescapes 9.4.100, Gardenscapes 10.1.5)
> **Date:** 2026-12-25
> **Supersedes:** `CUTS_WAVE14_GAME_EXTRACTION_UPGRADE_SPEC.md` — the "Strict Scope Rule" about `BLK\x1a` encryption is **incorrect** (see Finding 1).
> **Measured:** `cuts.exe` `1.1.0` (commit `098a855`), `libgame.so` 94.8 MB armeabi-v7a (Playrix proprietary engine, not Unity/IL2CPP).

---

## Executive Summary

Three corrections/new findings for the game-extraction track:

| ID | Kind | Finding | Impact |
|---|---|---|---|
| **F1** | Correction | `BLK\x1a` is **zstd compression**, not encryption. 100% decodable. | Unlocks thousands of assets already sitting in the APK; Wave 14's scope rule is wrong. |
| **F2** | New | `PLXE` is **genuinely encrypted** (entropy 7.5/8.0). Key lives in `libgame.so`. | The CDN file list (`DownloadableFiles.xml` etc.) is the only truly-locked artifact. |
| **F3** | Cuts bug | `strings-xrefs` / `xref-to` return `unsupported_architecture` for **ARM32 (armeabi-v7a / Thumb-2)**. | Cannot locate string users in Playrix-style ARM32 binaries; only x86-64 + AArch64 supported. |

---

## Finding 1 — `BLK\x1a` = zstd (NOT encryption)

### Evidence

`BLK\x1a` files in the Playrix XAPK are **zstd single-segment frames** with a redundant 16-byte raw prefix. 100% decode rate verified: **3790/3790 (Homescapes), 996/996 (Gardenscapes)**.

### Container layout (verified byte-for-byte)

```text
offset 0x00  "BLK\x1a"                 magic (4 bytes)
offset 0x04  version          u32      = 3
offset 0x08  header_size      u32      = 0x12 (18)
offset 0x0C  uncompressed_size u32      (size of decompressed payload)
offset 0x10  16 bytes raw prefix       (redundant copy of first 16 decompressed bytes,
                                        for fast header read without decompressing)
offset 0x20  zstd_offset      u32      = 0x28 (40) — NOTE: variable; see below
offset 0x24  compressed_end   u32
offset 0x28  zstd frame                starts with magic 28 B5 2F FD
```

`header_size` (0x12) is the raw-prefix region length, but the **zstd offset is not always 40** (observed 52 for `Animations.vso`). Locate the frame by **searching for magic `28 B5 2F FD`**, never by assuming offset 40.

### Critical zstd API gotcha (this is why `blk-unpack`/manual attempts failed)

The frames are **single-segment with a 4-byte frame-content-size** (descriptor byte `0xA0` = FCS `0b10` + single-segment). This exact combination makes the **streaming API reject them**:

| API | Result |
|---|---|
| `ZstdDecompressor().stream_reader(...)` | ❌ `ZstdError: Unknown frame descriptor` |
| `ZstdDecompressor().decompressobj().decompress(...)` | ✅ decodes correctly |
| `ZstdDecompressor().decompress(data, max_output_size=N)` | ✅ decodes correctly |

Root cause: `stream_reader` uses a different code path that rejects single-segment frames lacking the content-size it expects. **Use `decompressobj()` (or one-shot `decompress` with explicit `max_output_size`).**

Minimal reference (Python, `zstandard`):
```python
import zstandard
def dec_blk(b: bytes) -> bytes:
    assert b[:4] == b"BLK\x1a"
    z = b.find(bytes([0x28, 0xb5, 0x2f, 0xfd]))   # do NOT assume 40
    return zstandard.ZstdDecompressor().decompressobj().decompress(b[z:])
```

### What BLK decryption unlocks (already verified, sitting in the APK)

| Game | Real content after zstd |
|---|---|
| Homescapes | 356 DDS textures (`etc2` FourCC) · 77 audio `.au` · 563 config `.vso` · 2701 `.bin` · 54 `.msk2` · 39 `.swl` |
| Gardenscapes | **682 audio `.wav`** (RIFF `Anim`) · 211 `.fsh` + 90 `.vsh` + 82 `.glsl` · 21 `.skel` · 10 `.ttf` · 8 `.json` · configs |

### Action for Wave 14

- **Delete/rewrite the Strict Scope Rule.** `BLK\x1a` v3 is plain zstd; there is no "BLK encryption" to avoid. The rule as written would block the highest-yield, zero-risk extraction available.
- **P0.1 is still valid but re-scoped:** the panic is *not* in BLK decryption — BLK→zstd→DDS works cleanly. The panic is in `texture2ddecoder` choking on the **DDS payload's secondary supercompression** (`dwReserved2 = 0x04xx`) and on truncated ASTC slices. BLK decode and DDS-payload decode are two distinct stages; keep them separated in code so a bad texture can never abort the whole BLK pass.

---

## Finding 2 — `PLXE` = genuine encryption (the real blocker)

### Header

```text
offset 0x00  "PLXE"             magic (4 bytes)
offset 0x04  flags       u32    = 0x00050005 (constant across all files)
offset 0x08  uncompressed_size u32  (e.g. 4863 for a 419-byte CdsSettings.json)
offset 0x0C  encrypted payload
```

### Evidence it is encrypted (not compressed)

- Payload entropy **7.51 bits/byte** (8.0 = uniform random). Compression yields ~7.0 or less with visible structure.
- Rejected by **every** standard codec: zlib, raw-deflate, gzip, lzma, brotli, zstd (raw, no-magic), lz4.
- No magic bytes in the payload; no `BLK\x1a` / `zstd` / `gzip` marker anywhere.

### Which files are PLXE

`DownloadableFiles.xml`, `CdsPack.xml`, `CdsDownloadPriority.xml`, `cds_file_map.xml`, `CdsSettings.json`, `Library.xml` — i.e. **the CDN manifest**, the exact thing needed to enumerate what to pull from `https://homescapes-cdn.playrix.com`.

### Where the key lives

`libgame.so` (94.8 MB, **armeabi-v7a / ARM32**, stripped, Playrix proprietary engine). Confirmed present strings: `DownloadableFiles.xml` @ `0xed4a3d`, `ReadNextDownloadableFiles`, `CdsPack` (×18). The `PLXE`/`BLK\x1a` magic bytes are **not** present as string literals — they are constructed at runtime (u32 constants or byte arrays), so string search alone will not find the decryptor.

### Action

Locate the decryptor by finding the function that references `DownloadableFiles.xml` (VA `0xed4a3d`), then trace to the PLXE header parser. This is blocked by **Finding 3** (no ARM32 xref index).

---

## Finding 3 — Cuts `strings-xrefs` / `xref-to` do not support ARM32

### Repro

```powershell
cuts.exe strings-xrefs <libgame.so binary_id> --query "DownloadableFiles"
```

### Observed

```json
{
  "status": "unsupported",
  "reference_index": {
    "state": "unsupported_architecture",
    "next": "The reference index records data references for x86-64 and AArch64 code only ..."
  }
}
```

`find-string` and `strings` work on ARM32; only the **data-reference index** (`strings-xrefs`, `xref-to`) is gated to x86-64 + AArch64. This is the single biggest blocker for Playrix-style ARM32-only targets (`libgame.so` ships no arm64 slice in these XAPKs).

### Why it matters

Without ARM32 xrefs, locating the PLXE decryptor requires manual ELF VA resolution + ARM32/Thumb-2 literal-pool scanning — slow, error-prone, and exactly the job the reference index exists to automate.

### Required change (in `src/` reference-index module)

1. Extend the reference index to **ARM32 (A32 + Thumb-2)**:
   - Resolve `LDR Rd, [PC, #imm]` literal-pool loads (Thumb-2 `LDR.W` and A32 `LDR`).
   - Resolve `ADR`/`ADD Rd, PC, #imm` PC-relative address materialization.
   - Handle Thumb-2 32-bit encodings and the `.word` literal pool following the function.
2. Map `.rodata` addresses through the ELF **program-header VAs** (the string at file offset `0xed4a3d` has a different runtime VA; literal pools hold the VA, not the file offset — verified: the raw 4-byte LE file-offset value `0x00ed4a3d` occurs **0 times** in the binary, so VA resolution is mandatory).
3. Expose the same `strings-xrefs` / `xref-to` surface once built; do not silently return `unsupported_architecture` for ARM32.

### Acceptance criteria

```powershell
cuts.exe strings-xrefs <libgame.so> --query "DownloadableFiles"
# Expect: non-empty functions list (the CDS loader), not "unsupported_architecture"
cuts.exe xref-to <libgame.so> --address 0xed4a3d
# Expect: the function(s) that load the string
```

---

## Related (already in Wave 14, re-confirmed)

- **P0.3 FMOD Vorbis**: Gardenscapes `match3_core.bank` / Homescapes `match3sound.bank` are `FSB5 mode=15` Vorbis — `fmod-unpack` still needed. (Our BLK pass found the *loose* `.au`/`.wav` audio; the FMOD banks are a separate, still-unresolved source.)
- **ETC2/ASTC decode**: BLK-decoded DDS are `etc2` (Homescapes) and `as44`+`dwReserved2=0x04xx` supercompression (Gardenscapes). `texture2ddecoder` is already a dependency — wire ETC2 and the r2 supercompression into the DDS stage (P0.1), with `catch_unwind` around all third-party decode.

---

## Definition of Done

1. Wave 14 scope rule rewritten: `BLK\x1a` documented as **zstd**, with the `decompressobj` recipe and "search for `28 B5 2F FD`, never assume offset 40" note.
2. `blk-unpack` uses `decompressobj`-style decode and reports `blk_decoded` correctly (target: 100% on both Playrix XAPKs, zero panics).
3. `strings-xrefs` / `xref-to` return real results for ARM32 binaries (no `unsupported_architecture`).
4. PLXE decryptor located in `libgame.so` via the now-working ARM32 xref index; algorithm/key documented before any code that touches the encrypted payload.

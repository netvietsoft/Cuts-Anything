# CUTS Wave 14 — Game Asset Extraction & One-Shot HTML5 Parity Upgrade Spec

> **Status:** Dev Handoff Specification (Empirical Audit)  
> **Date:** 2026-12-25  
> **Repo:** `E:\Cuts AnyThing` (HEAD `bf00ac0` + uncommitted Wave 13 changes in `src/mobile_game_assets.rs`, `src/unity_media.rs`, `src/il2cpp.rs`, `src/unity_scene.rs`)  
> **Measured Binary:** `target\release\cuts.exe` (`72,156,445 B`, built `2026-12-25 13:49:25`)  
> **Test Suite:** 6 commercial XAPKs in `E:\DECOMPILER\Game\1\` (Candy Crush Saga, Gardenscapes, Homescapes, Cozy Repair, Block Craft 3D, Screwdom 3D)

---

## Executive Summary

Wave 13 added strong foundations (`mobile-assets`, `blk-unpack`, `bin1-decode`, `fgui-unpack`, `ypm-decode`, `split_apk`), and live benchmarks prove **`fgui-unpack`** already decodes `13/13` `.fui`, `1,610/1,610` raw ASTC 4×4, `153/153` `.csb`, and `193/193` `.blu` on Block Craft 3D.

However, **6 concrete gaps** still force manual Python/UnityPy/`ffmpeg` workarounds when reconstructing production HTML5 prototypes:

| ID | Priority | Component | Verified Failure / Gap | Target Outcome |
|---|---|---|---|---|
| **P0.1** | P0 | `src/mobile_game_assets.rs:730-790` | `cuts blk-unpack` **panics** inside `texture2ddecoder` on Playrix `DDS r2=0x04xx` | Zero panics; clean `supercompressed_r2_04xx` status (+ clean-room decode where spec known) |
| **P0.2** | P0 | `src/mobile_game_assets.rs:3020+` | `cuts ypm-decode` reports **`ypm_decoded: 0, ypm_failed: 100`** with empty error details on `Cozy+Repair™_1.0.197` | `ypm_decoded == 100`, `sample_errors` in JSON, sibling `<dev>.json` merge, strip `<=8×8` grey dummy GLB textures |
| **P0.3** | P0 | `src/unity_media.rs:3489-3496` | `FSB5 mode=15` (Vorbis) dumps raw `.fsb`; no standalone FMOD `.bank` unpacker | New `cuts fmod-unpack` + Vorbis `.ogg` reconstruction (unlocks 86 GS + 93 HS SFX) |
| **P0.4** | P0 | New orchestrator (`mobile_game_kit.rs`) | No single command like `unity-html5-kit` for mobile `.xapk` | One-shot `cuts mobile-game-kit <file.xapk>` → categorized `ui/ gameplay/ fx/ audio/ models/ levels/` |
| **P1.1** | P1 | `src/mobile_game_assets.rs` | `fgui-unpack` / `bin1-decode` ignore `--limit` for JSON stdout (**4.7 MB dump!**); `fui_sprites_sliced: 0`; no `-90°` unrotate or half-ribbon mirror | Bounded `--limit` JSON, automatic `.fui` & `<TextureAtlas>` slicing, `rotated="true"` `-90°` fix, ribbon mirror, CSS 9-slice manifest |
| **P1.2** | P1 | `src/unity_scene.rs`, `src/unity_media.rs` | Unity `Sprite.m_Border`, `RectTransform` HUD trees, and `ParticleSystem` (ClassID `198`) not exported | Emit 9-slice borders, anchored HUD layout JSON, and FX burst parameters |
| **P2.1** | P2 | CLI output flags | PNG/WAV only; no web-ready conversion flags | Add `--webp`, `--trim-fill 0.88`, `--audio-format mp3\|ogg\|wav` |

*(Strict Scope Rule: Never attempt to crack/bypass Playrix `BLK\x1a` v4 encryption or `PLXE` encrypted XML/Lua.)*

---

## P0.1 — Fix `blk-unpack` Panic on Playrix `DDS r2=0x04xx`

### Verified Reproduction
```powershell
cuts.exe blk-unpack "E:\DECOMPILER\Game\1\Gardenscapes\Gardenscapes_10.1.5_APKPure.xapk" --limit 5
```
**Observed crash (exit code 1):**
```text
thread 'main' (2468) panicked at
E:\Tools\rust-cargo\registry\src\index.crates.io-1949cf8c6b5b557f\texture2ddecoder-0.1.2\src\bitreader.rs:5:60:
range start index 2305843009213693948 out of range for slice of length 96
```

### Root Cause
In `src/mobile_game_assets.rs:730-790` (`decode_dds_to_rgba8`), Playrix `BLK\x1a` v3 → Zstd → `DDS` files carry a custom secondary supercompression tag at **DDS header offset `126..128` (`dwReserved2` = `0x0400` / `0x0401` / `0x0412`)**. The payload length is smaller than the raw ASTC block buffer size, and calling `texture2ddecoder::decode_astc` without checking `dwReserved2` or guarding slice bounds triggers an integer underflow / out-of-bounds panic in `bitreader.rs:5:60`.

### Required Changes
1. **Check `dwReserved2` before FourCC/ASTC decoding:**
   ```rust
   let reserved2 = u16_le(dds, 126).unwrap_or(0);
   if (reserved2 & 0xff00) == 0x0400 {
       return Err(anyhow!(
           "supercompressed_r2_04xx (dwReserved2=0x{reserved2:04x})"
       ));
   }
   ```
2. **Validate exact block slice length AND `catch_unwind`:** Verify `data.len() == need` (or `>= need` only when `reserved2 == 0`), and wrap `texture2ddecoder::decode_astc` in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(...))` so malformed third-party blobs can **never** abort the entire APK run.
3. **Structured reporting:** Add `dds_supercompressed_r2: usize` and `dds_supercompressed_samples: Vec<String>` to the `blk-unpack` JSON report (keeping `status: "partial"` with zero exit crash).
4. **Add regression test** in `tests/wave13_mobile_game_assets_e2e.rs` feeding a synthetic `DDS` with `FourCC="as44"`, `dwReserved2=0x0401`, and a 96-byte truncated payload → must return structured `Err` (no panic).

---

## P0.2 — Fix `ypm-decode` (`100/100 failed`), Merge `<dev>.json` & Strip Dummy `4×4` GLB Textures

### Verified Reproduction
```powershell
cuts.exe ypm-decode "E:\DECOMPILER\Game\1\Cozy+Repair\Cozy+Repair™_1.0.197_APKPure.xapk" --limit 3
```
**Observed output:**
```json
{
  "status": "complete",
  "ypm_total": 100,
  "ypm_decoded": 0,
  "ypm_failed": 100,
  "textures_exported": 0,
  "models": []
}
```
*(Note: `src/mobile_game_assets.rs` was edited at `14:17:27`, after `cuts.exe` was built at `13:49:25`, so rebuild first and diagnose any remaining error immediately!)*

### Additional Verified Findings on `Cozy+Repair`
1. **Binary magic:** `assets/Models/spacecatbot.ypm` is gzipped (`1f 8b 08`), decompresses to `1,320,308 B` starting with `59 50 4d 07` (`YPM\x07`), embeds PNG at offset `215115`, and stores `spacecatbot_Atlas_mt`, `armL`, `armR`, `back`, `battery`, `board`, `helmet`...
2. **Sibling metadata JSON:** `assets/Models/<dev>.json` (`45,334 B` for `spacecatbot`) holds exact **`palette` (`shell`, `shell2`, `accent`, `button`), `name`, `nameVi`, `tip`, `tipVi`, `center`, `bounds`, `parts[].{id, screw, after, out, pos, quat, scale}`**!
3. **Dummy placeholder texture trap in `blender/*.glb`:** Every embedded `baseColorTexture` PNG inside `assets/Recipes/devices/*/blender/*.glb` (`spacecatbot`, `dinorobot`, `toyracer`, `kittyheadset`, etc.) is a **`4×4` solid grey `(128,128,128)` placeholder (`std=0`)**! Larger embedded images (`128×128`) are `metallicRoughnessTexture` maps (`(0,250,255)`). Binding those `4×4` PNGs as albedo paints the entire 3D toy flat grey.

### Required Changes
1. **Rebuild `cuts.exe` & verify `ypm-decode`** on `Cozy+Repair™_1.0.197_APKPure.xapk`; if any file fails, populate **`sample_errors: Vec<{source_file, error}>`** (max 10) in JSON instead of silently incrementing `ypm_failed`.
2. **Status honesty:** If `ypm_decoded == 0 && ypm_failed > 0`, return `status: "failed"` (never `"complete"`).
3. **Auto-pair `assets/Models/<dev>.json`:** Emit `device-meta.json` alongside each `.glb` carrying `palette`, `parts` assembly order (`after`, `out`, `twist`, `screw`), and `bounds`/`center` so WebGL2/Unity loaders know colors & disassembly sequence automatically.
4. **Drop `<= 8×8` solid-grey placeholder albedo PNGs:** When writing/normalizing `.glb` materials, skip `baseColorTexture` if `w <= 8 && h <= 8 && pixel_std == 0`, preserving `baseColorFactor` and marking `palette_color_required: true`.

---

## P0.3 — Standalone FMOD `.bank` Unpacker (`cuts fmod-unpack`) + `FSB5 mode=15` (Vorbis → `.ogg`)

### Verified Evidence
Live scan of `E:\DECOMPILER\Game\1\` confirmed real playable audio inside FMOD Studio banks:
- **Gardenscapes:** `com.playrix.gardenscapes.apk::assets/base1/assets/match3_core/sound/match3_core.bank` (`2,382,208 B`, **`FSB5@115936`**, `86` samples, **`mode=15` Vorbis**, sample names: `lock_destroy_additional`, `CreateBonus_Rocket_Jingle`, `BONUS_RAKE - Trimmed`, `nut_tap`, `hi_bomb`, `nuts_crash_v1`, `UIcoins_count`, ...).
- **Homescapes:** `com.playrix.homescapes.apk::assets/base_mm/Match3/vso/Sound/match3sound.bank` (`1,468,928 B`, **`FSB5@90208`**, `93` samples, **`mode=15` Vorbis**, sample names: `SuperLightning_ColorChange`, `ElementMatch_4`, `BombExplosion3`, `RocketExplosion2`, `LightningBlast`, `HammerHitCross`, `BoxDestroy2`, `NoMoreMoves_jingle`, ...).

In `src/unity_media.rs:3489-3496`, **`mode == 15`** currently returns raw unplayable `("fsb", "fsb5_vorbis", ...)`, and there is no standalone CLI subcommand to unpack `.bank` files outside Unity `AudioClip` objects.

### Required Changes
1. **Add CLI command:** `cuts fmod-unpack <path.xapk|apk|bank> [--output <dir>] [--audio-format ogg|mp3|wav] [--limit <N>] [--json]`.
2. **Parse `FSB5` container:**
   - Support header v0 (64 B) and v1 (60 B), per-sample metadata chunks (`type 1=channels`, `type 2=freq`, `type 4=loop`, `type 11=vorbis_crc32_and_seektable`), and name table (`name_sz > 0`).
   - Optionally pair sibling `Master.strings.bank` to map FMOD GUIDs / event paths (`event:/match3/...`) onto extracted filenames.
3. **Reconstruct valid `.ogg` for `mode == 15` (FSB5 Vorbis):**
   - Look up the Vorbis setup codebook header by `crc32` (using a clean-room setup header table matching `libvorbis` standard codebooks — zero GPL/proprietary DLL dependency).
   - Rebuild Ogg pages (BOS ID header `0x01`, comment header `0x03`, setup header `0x05`, then packetized audio frames using FSB5 2-byte packet length prefixes) with proper Ogg CRC32 & granule positions.
   - Verify output decodes cleanly in `ffmpeg -v error -i out.ogg -f null -` and Chrome `<audio>`.
4. **Reuse in `unity_media.rs`:** Route Unity `AudioClip` `mode == 15` through the exact same FSB5 Vorbis helper so Unity games using Vorbis FSB5 also export browser-ready `.ogg`.

---

## P0.4 — One-Shot `cuts mobile-game-kit <file.xapk>`

### Why
Currently a caller must stitch 5 separate invocations (`fgui-unpack`, `blk-unpack`, `bin1-decode`, `ypm-decode`, `unity-assets`) and manually hunt through split APKs (`UnityDataAssetPack.apk`, `AddressablesAssetPack.apk`) for hidden scene bundles like Screwdom's `scene_scenes_game_*.bundle` (which holds **11 real SFX `AudioClip`s**: `Button 2`, `woosh`, `Swish 1`, `Box Close`, `progress_star`, `Puntuation Sound 1`, `sfx_hammer_hit_2`, `sfx_game_booster_broom`, `sfx_game_booster_drill`, `sfx_game_booster_magnet`, `hard_level`, plus FX textures `ring_shockwave`, `magic_blast`, `magic_line`, `lightray2`, `confetti`).

### Required Output Layout
```text
<out>/
  kit-manifest.json        # compact summary (< 50 KB), asset counts, unresolved encrypted blobs
  ui/                      # buttons, orbs, bars, popups, frames, ribbons (9-slice metadata in JSON)
  gameplay/                # match-3 pieces, obstacles, tools, tiles
  fx/                      # sparks, rings, shockwaves, confetti, rays, trails
  audio/                   # extracted & optionally transcoded SFX (.ogg/.mp3/.wav)
  models/                  # .glb + paired device-meta.json (palette, screw/part hierarchy)
  levels/                  # decoded FlatBuffers / SQLite / JSON / .blu level data
```
- Auto-mount split APKs via `split_apk::VirtualSplitContainer`.
- Auto-scan Addressables bundles matching `scene_scenes_game`, `scene_scenes_main`, `labelasset_assets_fx`, `popupseparate_assets_*` (not just `level*`).
- Support `--trim-fill <ratio>` (e.g. `0.88`): automatically trim transparent PNG alpha margins and repack inside square canvas (fixing Playrix `chip_*_facelift.webp` 43%–49% margin bloat in one pass!).

---

## P1.1 — `fgui-unpack` & `bin1-decode` Slicing, Unrotate `90°`, Ribbon Mirror & `--limit` Fix

### Verified Bugs from Live Runs
1. **Stdout flood:**
   - `cuts fgui-unpack Block+Craft+3D.xapk --limit 5` printed **`4.7 MB` of JSON** (`--limit` did not cap stdout `packages`/`items`).
   - `cuts bin1-decode Candy+Crush+Saga.xapk --limit 5` printed **`4.7 MB` of JSON** (`--limit` only caps file writes, not emitted JSON arrays).
2. **`fui_sprites_sliced: 0` on Block Craft 3D** despite `raw_astc_decoded: 1610` and `fui_decoded: 13`.
3. **Atlas rotation trap (Candy Crush Saga):** `tiffi_04..09` inside `tiffi_hud_animations.webp` are rotated **90° clockwise** in the packed atlas.
4. **Half-ribbon mirroring:** `header_revamp_ribbon.webp` (King) and Playrix banners ship only the left half; UIs expect a full symmetric banner.

### Required Changes
1. Cap JSON output arrays (`packages`, `elements`, `sprites`, `blu_models`) to `--limit` (default compact summary or `--full` opt-in; print `truncated: true` + `total_count`).
2. Fix `fui_sprites_sliced` atlas lookup in `unpack_fgui_suite_path` (match `atlas.file` case-insensitively with `.png`/`.astc` extension normalization and handle `rotated == true` by rotating `-90°` CCW!).
3. Auto-slice `<TextureAtlas>` / `<Frames>` XML atlases in `bin1-decode` and `blk-unpack`, honoring `rotated="true"` / `r="y"` with `-90°` CCW rotation before saving.
4. Add `--mirror-half-ribbons` heuristic: detect sprites whose filename contains `ribbon` / `header_revamp` and whose left edge is flat/clipped vs right rounded tip → emit `*_full.png` mirrored horizontally seamlessly.
5. Emit ready-to-paste `css_hints.json` (`border-image: url(...) t r b l fill / px stretch;`) from `BIN1` `Insets` and `FGUI` `scale9Grid`.

---

## P1.2 — Unity `RectTransform`, `Sprite.m_Border` (9-Slice) & `ParticleSystem` (ClassID `198`)

1. **`Sprite.m_Border` (`Vector4` L,B,R,T):** Export in `spritesheet.json` and emit CSS `border-image` slice values directly.
2. **`RectTransform` (ClassID `224`) HUD Layout:** When scanning `scene_scenes_game` / `scene_scenes_main`, emit `hud-layout.json` containing anchored topbar/booster-bar hierarchy, anchors, `sizeDelta`, `Image.m_Sprite` names, and `Button` transition sprites.
3. **`ParticleSystem` (ClassID `198`):** Export key VFX parameters (`startColor`, `startSize`, `startLifetime`, `startSpeed`, `maxParticles`, `TextureSheetAnimation` sprite ref) into `fx/particles.json` so HTML5 canvas VFX reproduces native burst rhythm automatically.

---

## P2.1 — Direct Web Output Flags

Add optional flags (pure Rust or opt-in external tool discovery with graceful fallback):
- `--webp` / `--webp-quality <1-100>` (using pure-Rust encoder or `libwebp`/Pillow fallback when absent)
- `--max-fx-dim <px>` (e.g., `256` to prevent shipping 1024×1024 FX sheets into offline HTML5 prototypes)
- `--audio-format ogg|mp3|wav` (pure-Rust `.ogg`/`.wav` natively; optional `ffmpeg` detection on `PATH` for `.mp3`, clear warning if unavailable — **zero** hard runtime dependency).

---

## Definition of Done (Verification Commands)

All commands must exit `0` with zero panics and compact bounded JSON (`< 200 KB` when `--limit 5`):

```powershell
# P0.1: Zero panic on Playrix DDS r2=0x04xx
cuts.exe blk-unpack "E:\DECOMPILER\Game\1\Gardenscapes\Gardenscapes_10.1.5_APKPure.xapk" --limit 5

# P0.2: Decode Cozy Repair YPM + merge sibling JSON + skip 4x4 grey dummy albedo
cuts.exe ypm-decode "E:\DECOMPILER\Game\1\Cozy+Repair\Cozy+Repair™_1.0.197_APKPure.xapk" --limit 5 --output out_cozy_ypm
# Expect: ypm_decoded == 100 (or honest status="failed" with non-empty sample_errors)

# P0.3: Extract playable OGG/WAV from Playrix FMOD Vorbis banks
cuts.exe fmod-unpack "E:\DECOMPILER\Game\1\Gardenscapes\Gardenscapes_10.1.5_APKPure.xapk" --output out_gs_sfx
cuts.exe fmod-unpack "E:\DECOMPILER\Game\1\Homescapes\Homescapes_9.4.100_APKPure.xapk" --output out_hs_sfx
# Expect: GS >= 80 playable .ogg files, HS >= 85 playable .ogg files (verified via ffmpeg -v error)

# P0.4: One-shot mobile kit (including Screwdom 11 SFX + FX from scene_scenes_game.bundle)
cuts.exe mobile-game-kit "E:\DECOMPILER\Game\1\com.ig.screwdom\Screwdom+3D_14.3.4_APKPure.xapk" --output out_screw_kit
# Expect: out_screw_kit/audio/ contains 11 SFX clips; out_screw_kit/fx/ contains ring_shockwave, magic_blast, confetti

# P1.1: Bounded JSON + non-zero .fui slicing
cuts.exe fgui-unpack "E:\DECOMPILER\Game\1\Block+Craft+3D：Building+Game_4.20.2_APKPure\Block+Craft+3D：Building+Game_4.20.2_APKPure.xapk" --limit 5 --output out_bc_fgui
# Expect: stdout < 200 KB AND fui_sprites_sliced > 0

# Cargo gates
cargo test --test wave13_mobile_game_assets_e2e
cargo clippy --all-targets -- -D warnings
```

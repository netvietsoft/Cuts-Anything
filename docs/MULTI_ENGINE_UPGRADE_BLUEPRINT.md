# Cuts Anything — Multi-Engine Web Game Extraction & HTML5 Conversion Architecture

> Empirical architecture blueprint distilled from analyzing **18,000+ web games** across **12+ engine families**, probing heavyweight binary/WASM and JS/HTML5 builds, and verifying zero-WASM pure-HTML5 asset pipelines across Unity, Godot, Defold, Flash/Ruffle, Emscripten/WASM, Cocos Creator, Construct, GameMaker, PlayCanvas, GDevelop, Phaser, PixiJS, and RPG Maker.

---

## 1. Engine Coverage Matrix

| Engine Family | Primary Containers & Formats | Cuts Anything CLI / MCP Support |
|---|---|---|
| **Unity WebGL** | `.data`/`.data.br`/`.data.gz`/`.unityweb` (`UnityWebData1.0`), `UnityFS`, IL2CPP `v20–v39` & `v100–v115` (`6000.3`/`6000.5` dynamic 28B/30B/32B methods & `v106`/`v107` types), `RGB9e5Float` HDR lightmaps, `SpriteAtlas`, FMOD `.bank` (RIFF→FSB5), Addressables `.bundle`, `ScriptableObject` JSON, PBR textured `.glb` | `cuts unity-html5-kit`, `cuts unity-assets`, `cuts webgl-unpack`, `cuts il2cpp-inspect`, `inspect_unity_html5_kit`, `inspect_unity_assets` |
| **Godot Web (3.x / 4.x)** | `.pck` (`GDPC v1–v4`, incl. `PACK_REL_FILEBASE`), `.ctex`/`.stex` → `.webp`/`.png`/`.jpg`, `.sample` (`AudioStreamSample`/`AudioStreamWAV` PCM8/PCM16/IMA-ADPCM/**QOA**) → `.wav`, `.oggstr`/`.oggvorbisstr` (incl. Godot 4 `OggPacketSequence` RFC 3533 page reconstruction)/`.mp3str` → `.ogg`/`.mp3`, **`.gdc` (`GDSC` v11–v14 Godot 3.x & v100 Godot 4.x) bytecode/token decompiler → `.gd`**, `.tscn`/`.tres` | `cuts godot-unpack`, `cuts gdc-dump`, `cuts inspect`, `inspect_godot_pck`, `decompile_godot_gdc` |
| **Defold HTML5** | Recursive `archive/` & timestamped directory discovery, `archive_files.json`, big-endian `game.arci` `v4/v5`, split `game*.arcd` / `.arcd0..N` (pure-Rust LZ4 block decompression up to 300 MiB), `game.dmanifest` paths, v3+ `TextureImage` protobuf (raw RGBA8/RGB8/L8/LA8 + ETC1/ETC2/BC1–BC7 + WebP) → `.png`/`.webp`, HTML5 `LuaModule` plain-text `.lua` & `.luac` → decompiled `.lua` | `cuts defold-unpack` |
| **Flash / Ruffle** | `.swf` (`FWS` raw / `CWS` zlib), `DefineBitsJPEG2/3/4`, `DefineBitsLossless/2` → `.png`, **`DefineShape`/`2`/`3`/`4` (`2, 22, 32, 83`) vector geometry → `.svg`**, `DefineSound` → `.mp3`/`.wav`, `SymbolClass` mappings, **ActionScript 3 `DoABC` (AVM2) bytecode decompiler → `scripts/as3/*.as`** | `cuts swf-unpack`, `cuts inspect`, `inspect_swf` |
| **Ren'Py Web & Desktop** | `renpy.wasm`/`renpy-pre.js` detection, **`RPA-3.0` / `RPA-2.0` `.rpa` archive unpacker**, **`.rpyc` (`RENPY RPC2` zlib + Python pickle AST) lifter → `.rpy`**, `game.zip` + `web-presplash.*` unpacking, `.rpy` AST story indexer (`labels`, `characters`, `menu` blocks, `scene` & `play music/sound` cues -> `data/renpy-story-index.json`) | `cuts renpy-unpack`, `cuts game-kit` (`renpy-unpack`) |
| **GameMaker (HTML5 / Desktop / Mobile)** | **IFF `FORM` (`data.win` / `game.unx` / `game.droid`)** chunk parser (`GEN8`, `STRG`, `SPRT`, `TXTR` embedded PNG/QOI, `AUDO` WAV/OGG, `SCEN`/`ROOM`, **`CODE` + `VARI` + `FUNC` GML VM bytecode decompiler → `scripts/*.gml`**) | `cuts gamemaker-unpack`, `cuts game-kit`, `inspect_gamemaker_form` |
| **Spine 2D Animation** | **Binary `.skel` (Spine 3.8 & 4.x) → structured Spine `.json`** (`skeleton`, `bones`, `slots`, `skins`, `events`, `animations`), automatic conversion inside `cuts web-slim` | `cuts spine-json`, `cuts web-slim`, `convert_spine_skel` |
| **Emscripten / Custom WASM** | ZIP-in-`.data` & `assets/**/*.zip` packs (`PK\x03\x04`), Emscripten `file_packager` `.data` + companion `.js` (standard JSON, minified Vite/esbuild unquoted `{filename:...,start:...,end:...}`, & `DataRequest`), priority media extraction, `FPAK` container headers, compressed `.wasm.gz`/`.wasm.br` | `cuts emscripten-unpack`, `cuts inspect` |
| **Cocos Creator / 2d** | `.cconb` (`CCON` binary JSON), inline base64 data-URIs in `.js`/`.json`, `.plist` atlases | `cuts web-slim`, `cuts game-kit`, `cuts inspect` |
| **Construct 2/3, GameMaker, PlayCanvas, GDevelop, Phaser, PixiJS, RPG Maker MV/MZ** | Non-destructive slimming, inline `data:image/*;base64` / `data:audio/*;base64` extraction, RPG Maker `.rpgmvp`/`.png_` XOR decryption, `.map` stripping, offline `sdk-stub.js` patching | `cuts web-slim`, `cuts game-kit` |

---

## 2. Unified Multi-Engine Pipeline (`cuts game-kit`)

```
GameDir / Container
   │
   ▼
[1. Engine & Container Detector]  (src/web_game_kit.rs, src/artifact.rs)
   │
   ├──▶ Unity WebGL      ──▶ unity-html5-kit (v20..v115 IL2CPP, RGB9e5Float, SpriteAtlas, FMOD .bank, Addressables, PBR .glb)
   ├──▶ Godot (.pck)     ──▶ godot-unpack    (GDPC v1-v4, .ctex/.stex, .sample PCM/ADPCM/QOA -> WAV, OggPacketSequence -> OGG)
   ├──▶ Defold           ──▶ defold-unpack   (recursive dirs, .arci v4/v5, split .arcd LZ4, TextureImage -> PNG, .lua/.luac)
   ├──▶ Flash (.swf)     ──▶ swf-unpack      (FWS/CWS, JPEG/Lossless PNG, MP3/WAV, SymbolClass, DoABC)
   ├──▶ Ren'Py Web       ──▶ renpy-unpack    (game.zip, .rpy story index, textures/audio/fonts)
   ├──▶ Emscripten/WASM  ──▶ emscripten-unpack (ZIP/.data, Vite unquoted & DataRequest manifests, FPAK)
   └──▶ JS/HTML5 Engines ──▶ web-slim        (.cconb, .rpgmvp/.png_, base64 data-URIs, Proxy offline sdk-stub.js)
```

---

## 3. Design Invariants

- **100% Safe Rust (`unsafe_code = "deny"`):** Zero C FFI dependencies across all new unpackers, decoders, and LZ4/PNG/WAV/GLB encoders.
- **Non-Destructive:** Input game directories and archives are always opened read-only; all extracted kits and slimmed builds are written strictly to `--output`.
- **Bounded Resource Safety:** All container parsers enforce explicit entry, offset, and decompressed-byte caps against malformed or zip-bomb inputs.

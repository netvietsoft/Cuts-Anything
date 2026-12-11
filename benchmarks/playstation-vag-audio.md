# PlayStation VAG audio

An independent ISO reader matched the boot member at sector 24 to the publisher's Tetrade v1.0 executable. The boot SHA-256 is `1b67678b7b4ab8a2f22b5a6d10090093e2a659189f29936de7d1792a68a2a8d4`. All seven original VAG spans match the corresponding files in the pinned publisher archive. The scanner returned the same seven ranges from the executable. [Tetrade v1.0](https://github.com/Logan-Campbell/Tetrade/releases/tag/v1.0) · [Pinned source tree](https://github.com/Logan-Campbell/Tetrade/tree/5155664152162a0dc04dc1f0d4f3c807c1e15388) · [Original optical-disc qualification](optical-disc.md#original-game-discs)

| Original asset | Offset in the boot file | Sample rate | PCM samples |
| --- | ---: | ---: | ---: |
| `click1.vag` | `0x35ce8` | 22,050 Hz | 2,128 |
| `confirm.vag` | `0x361d8` | 22,050 Hz | 5,880 |
| `clear.vag` | `0x36f28` | 22,050 Hz | 10,360 |
| `place.vag` | `0x38678` | 22,050 Hz | 3,556 |
| `negative.vag` | `0x38e98` | 22,050 Hz | 6,104 |
| `hold.vag` | `0x39c68` | 22,050 Hz | 11,508 |
| `loop3.vag` | `0x3b648` | 22,051 Hz | 682,892 |

The verified profile decodes mono VAGp versions `0x02` and `0x20` to signed little-endian 16-bit PCM at the original sample rate. Stock vgmstream r2168 with `-i` matched all **1,445,164 WAV bytes**, including headers and **722,428 samples**. The output plays the declared stream once. Runtime looping and other VAG layouts remain outside this profile. The origin retains the original header bytes and counts and first and last source offsets for observed frame flags. [Stock vgmstream r2168](https://github.com/vgmstream/vgmstream/releases/tag/r2168)

The exact `38c8c8d88e1c` release recovered all seven ranges through CLI and MCP using two-row pages. Both interfaces produced identical WAVs. Two concurrent MCP servers returned the same child and origin IDs. A restarted server reopened seven WAV origins and 356 bounded byte pages after the original disc and captured disc and boot files were detached. The too-small output cap and unsupported frame controls left no child or origin.

Seven randomized rounds on one CPU under offline WSL2 compared standalone VAG decodes through process exit. Both routes hashed, synced, and published the same WAV bytes. Median combined elapsed time for seven fresh processes was 57.66 ms for Cuts Anything and 47.69 ms for stock vgmstream. On `loop3.vag`, Cuts Anything took 15.01 ms with 8,260 KiB peak RSS and vgmstream took 13.01 ms with 2,808 KiB peak RSS.

The replay archive `ps-vag-audio-evidence.zip` has SHA-256 `63b4974e86b99712607c5d7aca3e0c455ce59c4148c0121de49f96844d9df441`. It includes exact stock and product receipts, offsets, original and expected digests, paired timings, and replay scripts.

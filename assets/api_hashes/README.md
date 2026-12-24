# API Hash Databases

`src/api_hash.rs` ships with a built-in table of common Windows API export names hashed across:
- `ror13` (and Metasploit UTF-16LE upper-case module + function `ror13`)
- `ror7`
- `djb2_add` / `djb2_xor`
- `sdbm`
- `fnv1a_32`
- `crc32_ieee` / `crc32c`
- `murmur3_32`
- `jenkins_oaat`

To generate an extended offline JSON export list from your own clean Windows machine (never commit binary DLLs to git), run:

```bash
python tools/gen_api_hashes.py --out assets/api_hashes/local_exports.json
```

Then pass `--extra-exports assets/api_hashes/local_exports.json` to `cuts api-hash-resolve`.

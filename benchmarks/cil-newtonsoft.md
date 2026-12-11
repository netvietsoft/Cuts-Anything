# Durable CIL decompilation on Newtonsoft.Json

The 705,296-byte `lib/netstandard2.0/Newtonsoft.Json.dll` from Newtonsoft.Json 13.0.3 has SHA-256 `8c1dd5c184b4e2e7ead06971ff3ebcb46783be972292d1deb1061744369b4d80`. The independent .NET metadata reader enumerated all 4,185 MethodDefs without loading or running the assembly. [NuGet package](https://www.nuget.org/packages/Newtonsoft.Json/13.0.3) · [Replay and oracle](replay/cil-newtonsoft/README.md)

| Method status | v2 | v3 |
|---|---:|---:|
| Complete within the CIL profile | 2,691 | 3,701 |
| Partial | 1,373 | 363 |
| No body | 121 | 121 |
| Failed or pending | 0 | 0 |

V3 models object casts and boxing, array and indirect memory operations, object copies, runtime handles, throws outside protected regions, and supported MethodSpec calls. It preserves encoded tokens and stack operand order. Both sweeps verified 98,733 instruction rows covering 260,321 original bytes, plus 313 exception clauses on 251 methods. Four concurrent HTTP MCP clients completed the sweeps. Every pin reopened in a fresh server with the input offline. V3 also resumed a v2 sweep and reproduced the earlier result rows and pins.

An independent .NET 8 replay re-emitted saved CIL from 14 synthetic fixture methods. It matched 36 runtime cases, including exceptions and array mutations, and checked 86 instruction rows and their byte and token evidence. Whole-assembly behavioral equivalence and peer speed comparisons remain open. [Runtime fixture and verifier](replay/cil-object-runtime/README.md) · Runtime cases

One release-build pair ran on a Ryzen 9 9950X3D under WSL2 with ext4 stores. The sweep timer covers concurrent slices after preparation. The page timer includes client verification. Peak RSS and CPU cover the server process lifetime.

| Measurement | v2 | v3 |
|---|---:|---:|
| Sweep time | 16.73 s | 15.30 s |
| Read and check all pseudocode pages | 2.05 s | 1.90 s |
| Server CPU | 8.82 s | 7.79 s |
| Peak server RSS | 19,104 KiB | 20,288 KiB |
| Retained logical file bytes | 25,517,815 | 24,354,098 |

The single pair records the observed resource changes. Established performance rankings require more trials and equivalent peer outputs. A release-v2 versus debug-v3 smoke round is recorded separately. Release pair · Debug smoke round · Legacy resume · All v3 rows · All v3 pins

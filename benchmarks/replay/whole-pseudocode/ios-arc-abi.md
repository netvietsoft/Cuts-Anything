# Register-specific Objective-C calls on iOS

Cuts Anything `217d33977de6` renders the register input to authenticated Objective-C retain and release helpers on original iOS arm64e binaries. Apple’s runtime takes an object from the helper’s named register. Retain returns an integer value in x0. Release has no declared result. The decompiler models the argument and result while retaining unknown call clobbers and memory effects. [Apple runtime definitions](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/retain-release-helpers-arm64.s)

An independent LLVM and byte reader checked both subtype 2 and subtype 12 slices in each of the three iOS 27.2.1 originals. It found 12, 142, and 6,287 direct call sites per subtype, respectively. Each site resolves through its original authenticated stub, bind slot, indirect symbols, and chained fixup to the same helper in `/usr/lib/libobjc.A.dylib`. The previous replay documents acquisition and exact input hashes. [Original inputs and metadata checks](ios-dylib-expansion.md)

| Subtype 2 image | Verified starts | Exported rows | Graph pins preserved | Pseudocode bodies changed |
| --- | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 6 | 36 | 36 | 2 |
| SafariUsageBundle | 65 | 194 | 194 | 31 |
| MobileSafariSettings | 1,989 | 4,138 | 4,138 | 985 |

In the pinned `SafariUsageBundle` slice, the call at `0x13bc` in the function at `0x139c` reaches a register-specific retain helper. The new decompilation shows the object operand in x2. To recheck the evidence locally, inspect the call with `instructions-at`, then follow its stub at `0x4138` to the bind slot at `0x8fa0` and inspect the decompiled function. Stock Borer 0.3.0-dev and the previous Cuts Anything both emit a zero-argument retain there. The stock Ghidra export uses its ARC fixup injection at that site. Stock RE Argo produced no pseudocode for this image in the published four-tool replay. This comparison covers the observed call site and each tool’s published output. [Four-tool replay](ios-dylib-expansion.md#direct-objective-c-tails-in-safariusagebundle)

The new export removes 11 zero-argument register-specific retain calls in SafariUsageBundle and 376 in MobileSafariSettings. It removes six zero-argument releases in the latter. Two original direct releases at `0x3f6d0` and `0x3f6d4` illustrate the unknown-operand case. The text shows an unknown x21 and x19 while the retained provenance records the one-argument contract. Four medium and six large printed multi-argument release calls originate from unconditional tail branches outside this direct-call rule. One large decompilation at `0x43388` moves from complete to partial when the previously inferred call result becomes unknown.

The exact CLI reproduced all 4,368 new rows from the durable store after both the original path and snapshot were detached. Every one of 1,035 new semantic pins reopened as a verified SSA document. Seventeen large rows change only their semantic IDs because the recorded graph reaches a matched helper and the rendered tail-call boundary omits that call. The pinned v82 plans also reproduced all 4,368 earlier rows byte for byte with their snapshots absent, publishing zero rows. The new archive replay SHA-256 is `5544298c7f93178ffd83d057f0b0748141eb185265054fa6cfed177786e9c10a`. The old-plan report SHA-256 is `b3fc1fe82957b0ea68986a5fe9d72e7028fddab49235763995f869f442422e68`.

## Matched native export timing

| Input | Previous Cuts Anything | Cuts Anything 217d3397 | Stock Borer | 217d3397 wins against Borer |
| --- | ---: | ---: | ---: | ---: |
| CloudBookmarksAccountsNotifier | 42.50 ms | 43.97 ms | 28.91 ms | 0 / 15 |
| SafariUsageBundle | 109.33 ms | 111.58 ms | 110.14 ms | 5 / 15 |
| MobileSafariSettings | 2.120 s | 2.126 s | 3.467 s | 9 / 9 |

The table reports median wall time from process startup through publication and exit. Position-balanced rounds used CPU 26 of a Ryzen 9 9950X3D on WSL2, warmed original bytes, fresh private ext4 stores and offline execution. The timing gate required every verified start without giving the tools reference addresses. All rounds preserved each tool's qualified archive. Some large rounds overlapped a compile on separate cores. The large Cuts Anything build delivered all 1,989 verified starts at 33.50 MiB peak RSS. Borer delivered the same starts at 76.59 MiB.

A separate same-source distribution cohort compared regular `d834f5cddb71`, its distribution build with profile-guided optimization and stock Borer. On the large input the respective medians were 2.096, 1.975 and 3.515 seconds. The distribution build won all nine peer pairs and its archive preserved the regular build's exact pins. The small peer retained the wall lead at 30.20 versus 45.75 ms. On the medium file Borer and distribution Cuts Anything measured 102.37 and 103.40 ms, with the distribution build ahead in nine of 15 pairs. That cohort overlapped separate-core release tests. Its evidence ZIP SHA-256 is `a6d68a1adb96a4bc29ae2e9b68f99afde5a4b20f4ee70d900879885cc07413de`.

An isolated small-pack reader prototype preserved all 4,368 archive rows and checked packed segment bytes anew before reusing decoded data. It reduced the large final export phase from 174.5 to 154.0 ms, and median end-to-end time fell 0.37%. On the medium image the change raised the median from 119.08 to 131.88 ms. The prototype remains separate from the release. The ARC and reader prototype evidence ZIP SHA-256 is `aedfd59f85c5ffecd86e35516a808f76d1ff299d023302a11451627cecb53ab4`.

The release suite passed 1,655 tests with 20 ignored. The Windows MCP executable built from the same revision and initialized under the installed Codex client.

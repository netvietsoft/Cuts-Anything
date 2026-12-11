# Historical matched ARM64 Go export

This page records the `3b5857d` result cited in the README. It measures that
build, not a later release candidate. The complete comparison record is retained
in the private qualification archive until its distribution review is complete.

The input was a stripped Linux AArch64 `gofmt` executable, SHA-256
`40e4f006b0a87e478583b2248ccfabffa63ad97f0ba1885ea3ccff95059e8900`.
An independent audit reconstructed 3,179 function starts from the original Go
metadata and checked entry bytes. Both tools delivered pseudocode at all 3,179
starts in every timed run. This is a text delivery and original-byte coverage
result. It does not establish equivalent semantics for every function.

The Linux x86-64 `3b5857d` Cuts Anything CLI used the `dist` profile with profile-guided
optimization. The comparator was stock Borer 0.3.0-dev. Each tool ran from
process spawn through durable exit, using fresh isolated ext4 state on eight
pinned WSL2 physical cores. Six pairs alternated order. The output gate
verified the same original starts before timing was scored.

| Measure | Cuts Anything | Borer |
| --- | ---: | ---: |
| Median wall time | 0.712 s | 2.070 s |
| Median CPU time | 4.155 s | 13.584 s |
| Median peak RSS | 72,912 KiB | 187,646 KiB |
| Original starts with text | 3,179 / 3,179 | 3,179 / 3,179 |

Cuts Anything won all six paired wall measurements. The ratio of the two wall medians
was 2.91. The private source qualification, small raw timing receipts, output
digests, and independent audit are bound in
`cuts-private-v88-early-whole-export-evidence.zip`, SHA-256
`9df9719b30f7e2bcb48969acdf3bdc1143c9a41a57b8b513c8725d25ebf79d4f`.
The claim is historical and must be remeasured on the exact shipping archive
under the public launch bar before it can support a current-release ranking.

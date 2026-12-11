# First correct function answer against REA/Ghidra

Three fresh-process rounds per ELF compared cuts 0.1.0 release (IR 4, SSA 3) with REA 6.5.0 running Ghidra 12.1.4 and OpenJDK 21.0.13. Both command trees were pinned to CPU 0 on an AMD Ryzen 9 9950X3D under WSL2 6.18.58.1. The inputs, tools, and fresh cuts stores were on ext4. The host page cache was warm. The runner rotated tool order and checked the fixture digest before and after the run. [Ghidra release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.4_build)

| Fixture and checked result | cuts wall | REA/Ghidra wall | cuts CPU | REA/Ghidra CPU | cuts peak RSS | REA/Ghidra peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| x86-64 ELF `0x201260`, increment input | 0.05 s | 12.08 s | below resolution | 11.97 s | 5.83 MiB | 626.86 MiB |
| AArch64 ELF `0x21025c`, increment input | 0.06 s | 20.84 s | below resolution | 12.46 s | 5.29 MiB | 659.20 MiB |
| Sectionless PS5 ELF `0x7110`, return `0x30000` | 0.05 s | 16.54 s | 0.01 s | 15.73 s | 5.55 MiB | 633.25 MiB |

Numbers are medians of three rounds. GNU time reports CPU in hundredths of a second and maximum RSS for the measured process and waited descendants. Maximum RSS does not sum concurrent processes. Every trial passed its configured answer assertions.

cuts imported the file, persisted the selected function graph and semantic output, and read back the pseudocode page. The gate checked the two rendered instructions, their original bytes, and the pseudocode effects. REA/Ghidra performed its default ephemeral whole-image analysis, then returned a function dossier. Its gate checked the function entry, body length, and recovered return expression. The two compiled fixtures came from a known source and were checked with LLVM disassembly. The PS5 result was checked against the two instructions at the selected address. Each task covers one function with two instructions. Whole-image coverage, richer decompiler output, and shared MCP service throughput require separate comparisons.

The full reports include each case specification, exact input digests and assertions, per-trial measurements, and output digests. Their paths record this host's setup. Adjust those paths to run them elsewhere. x86-64 report · AArch64 report · PS5 report

The compiled fixtures used Clang 18.1.3 with `-fuse-ld=lld -nostdlib -no-pie -O2`. The AArch64 build also used `--target=aarch64-linux-gnu`. Both compiled this source.

```c
__attribute__((noinline)) unsigned bump(unsigned count) { return count + 1; }
__attribute__((noreturn)) void _start(void) { for (;;) {} }
```

To replay, copy the `case` object from a report to a JSON file, replace the tool and input paths, and run `cuts-bench case.json --cache cold --trials 3`. If a rebuilt fixture differs, recalculate its digest and use independent disassembly to update the asserted addresses and bytes.

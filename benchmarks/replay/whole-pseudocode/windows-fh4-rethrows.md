# Windows x64 FH4 rethrow recovery

The PE x64 analyzer `+reachable-disassembly-v44` identifies straight-line FH4 catch funclets that end at the ordinary MSVC `_CxxThrowException` import with both arguments null. An exact `.pdata` row and read-only unwind header establish the funclet extent and absence of a local language handler. The graph keeps the original bytes of the funclet, optional import thunk, and import-table records. The proof assumes the Windows loader resolves the declared import to its documented runtime behavior. It establishes that the catch has no normal continuation. The detached exception record stays `partial` for exception dispatch and unwinding. [Microsoft CRT reference](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/cxxthrowexception), [LLVM Microsoft ABI implementation](https://clang.llvm.org/doxygen/CodeGen_2MicrosoftCXXABI_8cpp_source.html)

For a local CRT helper, the analyzer follows the null-argument path through the original, handler-free function. It verifies the four arguments and the exception record in the helper's stack frame before the first call. The verified target is the original `KERNEL32.dll!RaiseException` binding with flag `EXCEPTION_NONCONTINUABLE`. [Windows RaiseException contract](https://learn.microsoft.com/windows/win32/api/errhandlingapi/nf-errhandlingapi-raiseexception)

## Paired Windows measurements

The baseline is the v31 by-kind analyzer used by sweep v92. The candidate is v44, used by sweep v112. Both used the same files, 8,192 instruction and 2,048 block limits, and the current graph-selected decompilation profile. The targeted cohort contains every handler owner whose baseline FH4 notes report a missing explicit continuation, plus four controls per file.

| Input | Exact SHA-256 | Handler rows / FH4 rows | Affected owners / controls | Ordinary graph complete, baseline → candidate | Decompilation complete, baseline → candidate |
| --- | --- | ---: | ---: | ---: | ---: |
| Windows `shell32.dll`, file version 10.0.26100.9549 | `10560eff83911e165674adafd31e05450ca827f2b5800e91130823b1e854f5d0` | 10,566 / 4,737 | 45 / 4 | 0 → 4 | 0 → 28 |
| Proprietary game DLL (private) | in the private record | 826 / 612 | 12 / 4 | 0 → 0 | 0 → 2 |

The completion columns count the affected owners. On Shell32, 32 owner-to-catch relationships had proof across 26 distinct catch funclets. The missing-continuation diagnostic cleared in 31 owners. The other proved owner had a second catch with an unresolved continuation. Both runs kept all existing target lists and the same instruction count at every sampled entry. Both files' controls retained their graph and decompilation statuses. These are targeted recovery measurements.

GNU objdump 2.47.20260726 independently corroborated the Shell32 `.pdata` extent `0x1805e8e4a..0x1805e8e7f`, named by owner `0x1800ab948`. The call at `0x1805e8e79` follows `xor edx,edx` and `xor ecx,ecx` and reaches thunk `0x1805e6f9c`, which jumps through IAT slot `0x1806472b8` for `api-ms-win-crt-private-l1-1-0.dll!_CxxThrowException`.

The Windows CLI reopened both saved graphs for Shell32 owner `0x18020de9c` after the store's input snapshot was detached. Graph pin `5fa20209b067d674ab374046a752e9d0dfa60d3be027d9df0ba9904fdd2639f9` (v31) decompiled as partial. Graph pin `96b0bdfe0845dae403faec4db85872a240148fa0de704e84f1012d90b792ffc1` (v44) decompiled as complete. Each saved graph had 32 instructions.

In the private game DLL, the local CRT proof cleared the missing-continuation diagnostic for five owners, leaving seven unresolved. Four of those have conditional cleanup in the catch body and three have catch funclets with language handlers of their own. One mixed owner retains its recorded continuation and its partial status.

The independently disassembled null-argument path of that DLL's local CRT helper calls `KERNEL32.dll!RaiseException` with the C++ exception code `0xe06d7363`, flag `1`, and the four stack-record values `[0x19930520, 0, 0, 0]`.

At one of its owners, the CLI reopened the v31 and v44 graphs without the store's input snapshot. The decompilation went from partial to complete. Both saved graphs kept 151 instructions and a partial exception record. Addresses and graph pins are in the private record.

## Reproduce

Build the library tests with a configured Windows Rust linker. The second input of the measurement is private; the command below runs the Shell32 half. The measured build used Rust 1.100.0, Windows x86-64 GNU, and dev debug information disabled. Use the library test executable printed by `cargo test --locked --offline --lib --no-run` as `$testExe`.

```powershell
$test = 'image::pe_eh::kinds::measure::exception_evidence_of_a_real_image'
$specs = @(
    @{ Name = 'shell32'; Path = 'C:/Windows/System32/shell32.dll';
       Controls = '180033a80', '1801dafc0', '180001008', '18005e154' }
)
foreach ($spec in $specs) {
    $env:CUTS_EH_IMAGE = $spec.Path
    $env:CUTS_EH_PROVE_RETHROWS = '0'
    $env:CUTS_EH_GRAPH_ENTRIES = ''
    $env:CUTS_EH_OUT = Join-Path (Get-Location) "$($spec.Name)-census.jsonl"
    & $testExe $test --exact --ignored --quiet
    $cohort = @(Get-Content -LiteralPath $env:CUTS_EH_OUT | ForEach-Object {
        $row = $_ | ConvertFrom-Json
        if ($row.notes -contains 'FH4 catch has no explicit continuation address') {
            '{0:x}' -f [long]$row.entry
        }
    })
    $env:CUTS_EH_GRAPH_ENTRIES = ($cohort + $spec.Controls) -join ','
    foreach ($mode in @('disabled', 'enabled')) {
        $env:CUTS_EH_PROVE_RETHROWS = if ($mode -eq 'enabled') { '1' } else { '0' }
        $env:CUTS_EH_OUT = Join-Path (Get-Location) "$($spec.Name)-graph-$mode.jsonl"
        & $testExe $test --exact --ignored --quiet
        Get-FileHash -Algorithm SHA256 -LiteralPath $env:CUTS_EH_OUT
    }
}
```

| Raw JSONL receipt | SHA-256 |
| --- | --- |
| `shell32-graph-disabled.jsonl` | `e932ed2a6032e1e56249cc5aba2e2a6f7c90cc54c86af090559e39f5a1920127` |
| `shell32-graph-enabled.jsonl` | `fe575783a10ea865d73dab9e43bb860e7a02f02adae94ce610de51ab8db02308` |
| private DLL, graph disabled | `6dd679588455978f6fc0aae144acfc9396f32f09fe8383844598e3afe9e5a7f5` |
| private DLL, graph enabled | `9619152f52edc33b0af616645a85566ced771b31332ed249880d5ef16d5795ac` |

## Whole-export comparison

The optimized merged baseline (`dfccb3cc`, CLI SHA-256 `424fb9a4f96cdef2800459e6bec44bec43686ae416bc332510162078c7e84f92`) and integrated candidate (CLI SHA-256 `2037484a829458b0f2e4a7afd3e0a5dcdd07dd07c027212b78bcd80c0aab02c5`) exported both pinned inputs on the same WSL2 host. Each run used one sweep worker and a fresh ext4 store. The comparison authenticated primary addresses against the original exception directory and GNU objdump's decoded runtime rows.

| Input | Verified primary entries | Partial primary entries, baseline → candidate | All exported rows | Partial rows, baseline → candidate |
| --- | ---: | ---: | ---: | ---: |
| Private game DLL x64 | 2,653 | 193 → 191 | 4,899 | 299 → 297 |
| Shell32 x64 | 22,939 | 680 → 652 | 34,130 | 697 → 669 |

Every candidate address was retained. All pseudocode bodies matched byte for byte. No complete rows became partial and both exports reported zero failed or unsupported entries. The accepted status changes correspond to the verified rethrow evidence above. The scanner still reports partial whole-image discovery.

The coverage receipt hashes are `4f60820fd16191b502ebe157820084dfdf0ec4abe447855654161f3bf08555ab` for the private game DLL and `34c4f9b756206f5ea23ef9f9c4f44e1847597c47d9f59551d6549b1cb80741f7` for Shell32. Use the following from the repository with the pinned `INPUT`, both `cuts` executables and a new `OUT` directory.

```sh
mkdir -p "$OUT/before" "$OUT/after"
"$BASELINE" sweep-export "$INPUT" --store "$OUT/before/store" \
  --output "$OUT/before/functions.tsv" --workers 1
"$CANDIDATE" sweep-export "$INPUT" --store "$OUT/after/store" \
  --output "$OUT/after/functions.tsv" --workers 1
python3 benchmarks/replay/whole-pseudocode/compare_pe_recovery.py "$INPUT" \
  "$OUT/before/functions.tsv" "$OUT/after/functions.tsv" "$OUT/coverage"
```

## Virtual dispatch controls

In Shell32's `DllGetClassObject`, the candidate retained four original Control Flow Guard dispatches and removed three ordinary direct calls from the virtual-call result. In one function of the private game DLL, original memory-call operands establish slots 3, 1 and 3 at three sites. The baseline reported slot 0 at all three sites. The candidate also removed one direct call from that result. Actual virtual destinations at those original sites remain unresolved.

The MSVC compiler fixture checks exact receiver targets when one vptr store reaches a dispatch, conservative output when stores disagree, and qualified single-pointer arguments. Running `cuts class FILE Dog` before the constructor replay prepares original references to the Dog vtable store. The first dispatch then resolves to Dog slot 5. The later dispatch remains unresolved because the intervening call can change object memory.

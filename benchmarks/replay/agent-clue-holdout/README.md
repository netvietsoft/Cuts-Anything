# Holdout clue-to-code agent tasks

## Running the five-task cohort

`cohort.py` runs the five holdouts in sequence. (Earlier cohorts also ran a sixth task on a proprietary game DLL; that task and its harness are private.) It defaults to 40 matched pairs per task and checks the fixture digests, stock Borer executable, pinned Codex CLI and exact Cuts Anything build revision. Use `--help` for the runner arguments. Preflight and `--live` use separate output directories. Repeating a live command with the same pins resumes at the first unfinished task and retains earlier attempts.

Run `cohort_score.py <cohort-output>` to compare latency, peak process-tree RSS, provider tokens, uncached input tokens and cited-answer qualification. Partial results are available while the cohort is running. Keep fixture copies and raw receipts private.

Three cold file-to-cited-answer tasks in the style of an earlier private
clue-to-code task on a proprietary game DLL, each on a
different real binary. They exist because Cuts Anything's `find_string` was improved
(commit `134f81b7`) while looking at that private task alone. A win on the task
a feature was developed against does not show the workflow is better in
general.

**Frozen 2026-12-02.** Prompts, schemas, oracles and answers were fixed before
either tool was run on any of these questions. Neither Cuts Anything nor Borer was used
to pick or check an answer. No live trial and no preflight has been run. A
change to a prompt, field or oracle makes a new task with a new name; keep the
old one and its results.

That paragraph describes the first three tasks at their freeze. They have
since been run and their traces used to improve Cuts Anything, so they no longer count
as blind. Two more tasks were frozen later the same day to replace them as the
blind set: see [Second batch](#second-batch-frozen-2026-12-02).

## Tasks

| Task | Input | SHA-256 | Clue | Shape |
| --- | --- | --- | --- | --- |
| `tar-syscall` | GNU tar 1.35, x86-64 Linux ELF (PIE, stripped) | `3ee2c3c0b4dd9aacebfd2f0fbae44bad36348203acff78a44888dd58c05f811c` | the `syscall` import | one import call with a constant argument; no string |
| `notepad-bom` | Windows `notepad.exe`, x64 PE | `468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e` | the constant `0xFEFF` | constant compared in the implementing function; no string; seven other instructions load the same constant as decoys |
| `macho-asn1-depth` | macOS `BootabilityBrain`, arm64e Mach-O with symbols | `df0ab0fad1c77f50a6f4ea431df7f384677498257340caece639e43216e46058` | the text `Max depth exceeded` | string referenced directly by the function that implements the check |

None is a string held by an error-code switch, so none exercises the selector
tracing or ranked stores added in `134f81b7`. Only the third starts from
`find_string` at all.

Provenance: `tar` is `/usr/bin/tar` from Ubuntu 24.04 package
`tar 1.35+dfsg-3ubuntu0.4`, identical to corpus file `elf-x64-tar`. The other
two are the corpus files `pe-x64-notepad.exe` and
`macho-arm64-BootabilityBrain`, whose digests match the table in
[`docs/benchmark-results.md`](../../../docs/benchmark-results.md). Their
original OS builds are not recorded here; the `notepad.exe` currently in
`C:\Windows\System32` on the benchmark host is a different build. The corpus
lives at `/root/cuts-bench/corpus/` in the benchmark WSL distro. The Windows
and Apple files are not redistributable and stay out of the repository.

### Questions and scored fields

- **`tar-syscall`**: find the one direct call to `syscall`. Fields: containing
  function entry `0x501f0`, call address `0x50237`, system-call number 437,
  errno compared after a negative result 38. Citations: number load, call,
  errno comparison.
- **`notepad-bom`**: find the function that reads the start of a file and
  compares its first word with `0xFEFF` and two other marks. Fields: entry
  `0x14000ca10`, read request 1024 bytes, return 2 for `0xFEFF`, 3 for
  `0xFFFE`, 4 for `0xBBEF` plus third byte 191. Citations: read-size load,
  three word comparisons, third-byte comparison.
- **`macho-asn1-depth`**: find the function that prints the text. Fields:
  entry `0x38194`, text address `0x35ccad`, largest accepted depth 128, depth
  argument register 4, return value on rejection 0. Citations: depth
  comparison, accepting branch, and the `adrp`/`add` pair forming the text
  address.

The exact prompts are in [tasks.py](tasks.py). Each gives the file path, the
behavioural question and the clue, and no function name, address or saved ID.

## Oracles

[oracles.py](oracles.py) and [binfmt.py](binfmt.py) use the Python standard
library only. Each oracle refuses a file with another digest, then derives
every scored field from the bytes:

- `tar-syscall`: `PT_DYNAMIC` jump-slot relocations name the `syscall` and
  `__errno_location` slots; the one stub that jumps through each slot is found
  by its displacement; exactly one `e8 rel32` pattern in executable bytes
  reaches the `syscall` stub; the function extent is the `.eh_frame` entry
  covering that call; the number and errno are immediates decoded at the site.
- `notepad-bom`: exactly one `cmp eax, 0xfeff` pattern exists in executable
  bytes; the function is the unchained `.pdata` record covering it; each
  comparison's taken branch is followed to the `mov ebx, imm32` it selects and
  on to the shared exit, which must return `ebx` after calling the
  `CloseHandle` import; the read size is the `r8d` immediate before the one
  call through the `ReadFile` import slot.
- `macho-asn1-depth`: the text occurs once in the file; exactly one
  `adrp`+`add` pair in `__text` forms its address; the entry is the
  `LC_FUNCTION_STARTS` value at or below it; the limit, register and return
  value are decoded from the `cmp`, `b.le` and `movz` words around it.

Three short instruction runs are pinned instead of analysed: 15 bytes between
the number load and the call in tar (they do not write `edi`), and two SHA-256
digests in the Mach-O task (entry to the comparison does not write `x4`; the
shared exit does not write `x21` outside calls). Those runs were read once in
an independent disassembly.

Validation on 2026-12-02, in the benchmark WSL distro:

- every oracle ran on its original file and reproduced the answers above;
- the function entries, call targets and surrounding code were compared with
  GNU `objdump` (tar, notepad) and `llvm-objdump` (Mach-O) listings, and the
  tar extent with `readelf --debug-dump=frames`
  (`pc=501f0..50ea7`);
- every cited byte string decodes with capstone 4.0.2 as exactly one
  instruction with the expected operands;
- `objdump -p` shows `ReadFile` and `CloseHandle` in the notepad import table,
  and the oracle resolves the two call slots to those names itself.

## Route fairness, from stock catalogs only

The required tools below are all in the catalogs recorded in the private
`864-agent40/config.json` (Cuts Anything compact, 22 tools; Borer 0.3.0, 34 tools). The
preflight checks them again against the launched executables.

| Task | Cuts Anything route | Borer route |
| --- | --- | --- |
| `tar-syscall` | `find_function` ("a function or import by name"), `callers`, `instructions_at` | `symbols`, `xrefs`, `disassemble` |
| `notepad-bom` | `search_instructions` with an immediate, `function_at`, `instructions_at` | `search` (byte pattern with wildcards, as used in recorded turns of the private task), `function`, `disassemble` |
| `macho-asn1-depth` | `find_string`, `instructions_at` | `find_function_by_string`, `disassemble` |

`search_constants` is not the Cuts Anything route for `0xFEFF`: its schema covers
named well-known constants only.

## Harness

[holdout.py](holdout.py) imports [trial.py](trial.py), the trial machinery of
the earlier private task's runner, and reuses its server
launch, RSS probe, resource reader, scorer, summary and pass thresholds
unchanged. The scoring rules are identical. `score_turn` here only maps a
task's hexadecimal fields onto the base scorer; a parity test scores the
synthetic control of [test_trial.py](test_trial.py) through both and requires equal results.

Differences from the private task's runner:

1. **Catalog-only preflight.** That runner called each tool's string route in its
   preflight. This runner only lists tools and checks the required names, so
   no one sees either tool work on a holdout clue before the scored cohort.
   `config.json` records `clue_route_called: false`.
2. **Incremental results.** `trials.json` and `results.json` are rewritten
   after every trial through a temporary file and `os.replace`.
   `results.json` carries `complete`, `trials_recorded` and `trials_planned`;
   its summary is `unranked` until every planned trial is recorded.
3. **Early launch checks.** The sandbox, a runnable `--codex` (required with
   `--live`), the pair count, an existing `--output`, the input digest, both
   tool executables and the Cuts Anything build banner are all checked before the
   output directory is created, so a refused launch does not burn its name.

Unchanged on purpose: one unqualified trial leaves the cohort unranked, the
cohort is 2 to 40 even pairs, there is no resume, and the token condition is a
raw count.

```sh
python3 -B -m unittest test_trial test_holdout            # offline
HOLDOUT_CORPUS=/root/cuts-bench/corpus python3 -B -m unittest test_holdout
```

Preflight, no provider tokens (omit `--live`), then the live cohort:

```sh
python3 -B benchmarks/replay/agent-clue-holdout/holdout.py --task TASK \
  --input /authorized/path/input --source-revision FULL_CUTS_COMMIT \
  --cuts /absolute/path/cuts-mcp --borer /absolute/path/borer \
  --codex /absolute/path/codex.exe \
  --output /private/new-receipt-directory --cpu 28 --pairs 40 --live
```

Use a new private output directory for each task and each attempt. Raw turns
can contain private paths and must not be committed. The oracles read the
inputs as files; nothing executes them.

## Second batch, frozen 2026-12-02

Two tasks added after the first three had been run. Prompts, schemas, oracles
and answers were fixed before either tool was run on these two inputs for
these questions. Cuts Anything (CLI, MCP and source) and Borer were not used to pick
the tasks, to find the functions, or to check an answer. No preflight and no
live trial has been run on them.

| Task | Input | SHA-256 | Clue | Shape |
| --- | --- | --- | --- | --- |
| `python-method-table` | CPython 3.12, x86-64 Linux ELF (fixed address, stripped, 8.0 MB) | `e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f` | the text `cpu_count` | name that no instruction references; one pointer to it sits in a table of name, function, flags, documentation records |
| `ntdll-rtluniform` | Windows `ntdll.dll`, x64 PE (2.6 MB) | `651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c` | the export `RtlUniform` | exported leaf function with no `.pdata` record; constants are immediates; the modulus is reached through a reciprocal multiply, not a division |

Inputs are the corpus files `elf-x64-python3.12` and `pe-x64-ntdll.dll`. Their
OS builds are not recorded here. The Windows file is not redistributable.

### How they were chosen

The remaining corpus files were `elf-a64-gofmt`, `elf-x64-python3.12`,
`macho-arm64-gofmt`, `pe-x64-ntdll.dll` and `pe-x64-shell32.dll`. The choice
was made from what an analyst is commonly asked, with no reference to what
either tool does well:

- An interpreter's built-ins are reached from a script-visible name through a
  method table, so "which native function implements name N" is the usual
  first question on such a binary, and the name is never referenced by code.
  `cpu_count` was the first candidate examined whose function is short, makes
  one import call with a constant, and has one exact occurrence of the name.
  Other names were listed with the same script (`getrefcount`,
  `setrecursionlimit`, `umask`, `nice`, `major`, and four more); only
  `cpu_count` and `setrecursionlimit` were disassembled, and the second was
  dropped because its error paths leave the function for a cold section.
- `RtlUniform` is a documented export whose generator constants are a
  standard question about `ntdll`. `RtlTimeToSecondsSince1970`, `RtlRandomEx`
  and `RtlGetNtProductType` were disassembled as alternatives. The first keeps
  its constants in data, which would have made both new tasks depend on a
  data read; the other two are longer and have no small set of checkable
  constants.

The Go aarch64 file was not used: its function starts would have to come from
`.gopclntab`, and whether either tool reads that table could not be judged
without running one. Both chosen inputs are x64, like two of the first three.

Tools used, all in the benchmark WSL distro and pinned to CPU 4: Python 3
standard library with [binfmt.py](binfmt.py) for the tables, GNU `objdump`
`-d`, `-s` and `-p`, `readelf -s`, `-r` and `--debug-dump=frames`,
`strings`, and capstone 4.0.2 to decode the cited bytes.

### Questions and scored fields

- **`python-method-table`**: find the table record whose name pointer is the
  address of the exact text `cpu_count`, and the function it points to. Fields:
  record address `0xa619a0`, function entry `0x4f1ac0`, flags 4, the constant
  passed to the one imported C library call 84 (the call is `sysconf`, which
  the prompt does not name), address of the object returned for a result that
  is not positive `0xa408a0`. Citations: argument load, call, load of the
  returned address.
- **`ntdll-rtluniform`**: Fields: entry `0x1800e78d0`, multiplier 2147483629
  (`0x7fffffed`), increment 2147483587 (`0x7fffffc3`), modulus 2147483647
  (`0x7fffffff`). Citations: the seed multiply, the increment add, the
  multiply of the quotient by the modulus, the store of the new seed.

### Oracles

- `python-method-table`: the text `\0cpu_count\0` occurs once in the file. No
  4-byte absolute value and no rip-relative displacement at any byte offset of
  the executable segment forms its address (the same scan finds 313
  displacements to `PyExc_OSError`, so it does detect references). Exactly one
  aligned 8-byte word in loaded, non-executable bytes holds the address; that
  word starts the record. The record's padding and documentation pointer are
  checked, and the records before and after must also point at a name and at
  an `endbr64`. The function extent is the `.eh_frame` entry that starts at
  the record's function pointer; its 38 bytes must match a fixed opcode layout
  with only operand bytes free, and its one call must reach the stub of the
  `sysconf` jump slot named by `PT_DYNAMIC`.
- `ntdll-rtluniform`: the export directory names `RtlUniform` once, at an
  address no other name shares, and not as a forwarder. The 65 bytes there
  must match a fixed opcode layout with only operand bytes free, followed by
  `int3` padding. The three constants are the immediates. The oracle also
  checks arithmetically that the reciprocal sequence between the add and the
  last multiply is an exact division by the modulus over about 4,100 values
  of the range a 32-bit seed can produce, so the third immediate is the
  modulus and not just a multiplier.

Validation on 2026-12-02:

- both oracles ran on the original files and reproduced the answers above;
- `objdump -d` listings of both functions were read against the layouts;
- `readelf --debug-dump=frames` gives `pc=4f1ac0..4f1ae6` for the Python
  function; `readelf -r` gives the `sysconf` jump slot `0xa29408` and
  `objdump` shows the stub `0x420840` jumping through it; `readelf -s` gives
  `_Py_NoneStruct` at `0xa408a0`; `objdump -s` shows the record bytes;
- `strings` finds the name once and one longer text containing it, the
  documentation line `cpu_count($module, /)` at `0x929f00`, which the same
  record's fourth field points to;
- `objdump -p` lists `RtlUniform` at export RVA `0xe78d0`, ordinal 1613;
- every cited byte string decodes with capstone as one instruction with the
  expected operands;
- with the digest check bypassed, flipping one bit in an opcode, in the last
  byte of either function, or in the record's name or function pointer makes
  the oracle raise (`test_second_batch_refuses_a_changed_function_or_table`).

### Route fairness, from stock catalogs only

| Task | Cuts Anything route | Borer route |
| --- | --- | --- |
| `python-method-table` | `find_string`, `xrefs`, then a read of the record's second field, `instructions_at` | `strings`, `xrefs`, `read`, `disassemble` |
| `ntdll-rtluniform` | `find_function`, `instructions_at` | `symbols`, `disassemble` |

### Not verified for the second batch

- Neither tool has been run on these inputs or clues.
- Whether Cuts Anything's compact catalog can read a data word. The recorded catalog
  has no tool named as a byte or memory reader; `xrefs` on the name, or
  `discover_tools` with `invoke_read_tool`, may or may not return the record's
  function pointer. Cuts Anything's source was not read to find out. If it cannot,
  that arm fails `python-method-table` and the cohort is unranked.
- Whether each tool finds or accepts a function at `0x4f1ac0`. The file is
  stripped, and `objdump` labels the address as an offset from the previous
  exported symbol. The prompt does not need a tool's function list: the record
  gives the entry.
- Whether each tool lists `RtlUniform` among 2,522 named exports within a
  bounded reply, and whether it shows instructions at an export that has no
  unwind record.
- Whether Borer's `xrefs` reports a data-to-data pointer.
- The trials fit the default 180 s timeout. Each needs three to five calls on
  the routes above, with no decompilation.

## Not verified (first three tasks, as written at their freeze)

- Neither tool has been run on these inputs or clues. Route fairness rests on
  tool names and documented descriptions, not on an observed result.
- Whether each tool reports the ELF's addresses without a load bias, as the
  prompt asks.
- Whether Borer handles this arm64e Mach-O, and whether each tool prints arm64
  instruction bytes in file order in a form the shared evidence parser reads.
  A mismatch fails that arm and leaves the cohort unranked; it cannot score as
  a Cuts Anything win.
- The trials fit the default 180 s timeout.
- `holdout.py`'s preflight and live paths have not been executed; only the
  launch refusals and the offline tests have.

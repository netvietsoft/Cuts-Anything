# Command-line benchmark harness

Build and invoke the Rust runner on Linux or in WSL with GNU time installed at `/usr/bin/time`.

```sh
cargo build --release --bin cuts-bench
target/release/cuts-bench case.json --cache warm --trials 7 > trials-warm.json
target/release/cuts-bench case.json --cache cold --trials 7 > trials-cold.json
```

Use one case per artifact and workload. Define a completion condition that each command implements, such as a verified first answer or a saved whole-binary result with comparable coverage. Set the same intended worker budget, record the actual arguments and environment, and keep case and report files with the results. Tool commands can invoke scripts or drivers that wait for all measured work to finish. Invoke independent tool processes within GNU time when measuring their startup and resource use. A command that only calls a running service measures the client process and its end-to-end wait.

This runnable smoke case uses a file containing exactly the three bytes `abc`. Create it with `printf %s abc > /tmp/cuts-bench-example.txt`.

```json
{
  "name": "stdout digest smoke",
  "workload": "Read and write three bytes",
  "host_conditions": "Local Linux, record CPU, RAM, kernel, filesystem, and WSL version if applicable",
  "input": {
    "path": "/tmp/cuts-bench-example.txt",
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  },
  "commands": [
    {
      "name": "cat",
      "version": "Record the installed version",
      "workers": 1,
      "settings": "Default, one process",
      "argv": ["/usr/bin/cat", "/tmp/cuts-bench-example.txt"],
      "cwd": "/tmp",
      "env": {}
    }
  ]
}
```

The runner passes argument arrays directly to GNU time. It interprets the input path and optional command working directories relative to the runner's working directory. Use absolute paths to avoid ambiguity. Results contain the entire case, including explicit environment overrides. Keep credentials out of the case. Commands inherit the runner's environment except for case overrides and the forced `LC_ALL=C`. Record any inherited settings that affect the tool. The runner verifies the artifact's SHA-256 before and after the benchmark. The case author must ensure each command consumes the declared artifact and implements its recorded worker setting.

Every round runs each command once, rotating which command runs first. Warm mode runs one full, recorded warmup per command before the timed rounds. Filter out trials with `warmup: true` when aggregating. Cold mode omits warmups, and each invocation starts a new command. Input verification reads the artifact before timing. OS page caches, service state, and caches persisted on disk remain under the control of the tool and host. Use measured setup that matches the stated experiment if a tool reuses persisted state, and record where setup time is counted. Label results explicitly as process startup, warmed retrieval, or whatever condition the commands actually implement.

Set a command's optional `expect` object to check up to 64 JSON values from stdout. Each key is an RFC 6901 JSON pointer such as `"/coverage/rendered_exact"`. The value is the required JSON value. Stdout must contain a single JSON document of at most 2 MiB when assertions are configured. The runner checks it after collecting the command's time and retains failed trials with `answer_verified: false`. A command without assertions reports `answer_verified: null`. A public comparison still needs an independently checkable answer oracle and original-byte evidence; see [evidence status](evidence-status.md).

## Shared qualification oracle

Use the optional top-level `oracle` field with `path` and `sha256` for a qualifying case. The oracle is a JSON document with four nonempty objects named `function_discovery`, `semantic_correctness`, `source_evidence`, and `coverage`. Each object maps JSON pointers in the normalized observation to exact expectations. The runner allows up to 64 assertions total, with a 2 MiB oracle and a 2 MiB normalized observation. Keep per-command `expect` empty when the shared oracle is present.

Each command submits one normalized JSON document prepared from its verification evidence. Build expected values from tools and sources independent of the engines being ranked. For example, use reviewed entry and boundary records, behavior observed from the original executable or a reference runtime, and byte spans read from the input. Preserve explicit status counts, missing functions, and unexplored ranges in the observation. Qualify only when the oracle's precision and scope cover the full workload described by the case.

The schema v3 report includes the normalized observation, four gate outcomes, and `qualification.qualifies` for every trial. A valid observation from a failed or nonqualifying command remains in the report. A failed gate disqualifies the trial while preserving its measured resource use. Execution errors still produce an unsuccessful harness exit after the report is written. Changes to the input or oracle invalidate qualification for all trials.

Keep performance measurements aligned to one boundary per case. A driver that times only its child process and verifies evidence afterward should report that boundary and preserve its raw measurements. A replay of saved observations exercises the gates, with elapsed time describing the replay itself. Publish all outcomes, including mismatches and unavailable tools. [Corpus policy](corpus-policy.md)

## Fields and interpretation

- `wall_seconds`, `user_cpu_seconds`, `system_cpu_seconds`, `total_cpu_seconds`, and `peak_rss_kib` come from GNU time. Peak RSS reports the maximum as accounted by Linux for the timed process and its waited descendants. It does not sum the resident memory of concurrent processes. Independent services and detached workers require separate resource instrumentation.
- `wrapper_exit_code` and `wrapper_signal` describe GNU time. The `command_exit_code` and `command_signal` fields report what GNU time observed for the timed command. GNU time also uses exit codes 126 and 127 for command launch failures. Failed or incomplete measurements remain in the JSON with error details. The runner exits unsuccessfully after writing a report if any such errors occurred.
- `stdout` reports byte count and SHA-256 from a streaming read. Stderr goes to the runner's stderr. A command's stdout backpressure from the digest reader contributes to elapsed time, so use comparable output sizes and keep large analysis results on disk when the workload allows it.
- The harness reports resource use and output fingerprints. Score accuracy separately against compiled fixtures with known ground truth and reviewed tasks for real artifacts. Record completed, partial, failed, and unsupported work at matched coverage before calculating speed ratios. Measure retained and temporary disk usage separately.

## Agent workflow acceptance pilot

Three independent GPT-6.2 Sol agents received the same task template with a different function selector and input. A local gateway exposed selected tools and their actual MCP schemas. All evidence calls went to one release `cuts-mcp` process over loopback Streamable HTTP, with a distinct session per agent. The server ran on WSL2 ext4 on CPUs 2/4/6/8 of a Ryzen 9 9950X3D, with `--jobs 5 --sweep-jobs 4`. The gateway enforced a time, call, and delivered-byte budget. Gateway calls include schema lookups. Delivered bytes are compact JSON made available to the model. Model token accounting remains open.

The initial prompt supplied only the filename `field-kit.ipsw`, the assigned `report_<name>` function, and an integer argument. The ZIP-format fixture contains `payloads/native.zip`, whose members include an x86-64 ELF and a linked AArch64 ELF with 73 function candidates. Agents had to locate the AArch64 member with MCP, prepare the same sweep with `max_scan_bytes: 0`, and each run an eight-candidate slice. They had to identify the exact ASCII message and its virtual address using file bytes, compute the return value, quote the immediate-add instruction bytes, and provide the graph and pseudocode IDs. The evaluator checked the recorded evidence calls as well as the submitted values. LLVM independently supplied the instruction bytes and symbol addresses. A QEMU harness executed the three original linked functions at the specified inputs and checked the expected results.

| Function | Input | Message | Return | Bias instruction bytes |
| --- | ---: | --- | ---: | --- |
| `report_alpha` | 7 | `Ivory finch` | 91 | `002c0011` |
| `report_bravo` | 12 | `Juniper fern` | 99 | `00340011` |
| `report_charlie` | 21 | `Copper reed` | 105 | `00440011` |

The gateway held the first slice request from each session until all three arrived. The three MCP calls overlapped by 135.5 ms, each processed eight candidates, and the store contained 24 distinct batch rows with verified digests. The agents could finish their scoped tasks with 49 candidates still pending. After shutdown, the import directory was emptied, the original fixture files were moved aside, and the outer archive, inner ZIP, and AArch64 ELF snapshots were moved out of the store input locations. Three fresh agents received only the function inputs, the observed first character byte, and the saved graph and semantic IDs. They recovered the same answers and source instruction bytes and reported the IR digest from MCP. The evaluator separately computed each digest from the persisted IR bytes.

| Phase | Correct with required evidence | Budget per agent | Agent time from first call to submission | Delivered bytes per agent | Time spent in MCP calls per agent |
| --- | ---: | --- | ---: | ---: | ---: |
| First analysis | 3/3 | 36 calls, 96 KiB, 240 s | 58.7–77.9 s | 20,973–33,252 | 163–177 ms |
| Offline after restart | 3/3 | 12 calls, 32 KiB, 180 s | 19.2–22.0 s | 9,612–11,369 | 2.2–2.9 ms |

The model times include tool selection and client orchestration. First analysis also includes each agent's wait at the slice barrier. One exact-length `read_native_bytes` request crossed the file-backed segment boundary. The agent recovered by requesting fewer bytes. A release replay of its 24-byte request with `allow_short: true` returned the exact 12 file-backed bytes, including the NUL terminator, at file offset 393 in both MCP and the CLI. The replay also verified the exact-length error and rejection of an unmapped start. Its report is `short-read-bdfv2cms/report.json` under the pilot scratch directory.

The measured MCP SHA-256 was `2cf7768ccdcf3c1fd9ad9c489b2b7dfdd7a1ff8c6975ab09aee8e9b97ed834fa`. The archive SHA-256 was `88440425bf19b35ab576a074fad528e1213b485870e1c5a197ca97b267ee5e2d` and the AArch64 ELF SHA-256 was `fc3e82e5be183e4aa1dd4fce732aaf79db7399f886a59be8c968e0ba30bb59a1`. The fixture, call logs, scorer, and compact score reports are under `/tmp/cuts-agent-acceptance-2n1c58wf` in WSL.

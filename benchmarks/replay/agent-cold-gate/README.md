# Cold compact MCP answer gate

The authored PE exports a leaf named `cold_answer` and a decoy whose address is the PE header entry. Each turn starts from the file and an empty store. The prompt names the export and withholds its address, return value, and instruction bytes.

The offline oracle maps the target through the original executable section and decodes its authored instructions directly from file bytes. A turn qualifies only when its answer matches the oracle and a successful MCP reply in the same turn carries the cited address and exact original instruction bytes. A blocked tool call or a claimed citation without a tool witness stays unqualified.

## Scripted MCP

Use Python 3.10 or newer from this checkout. Supply an already built `cuts-mcp` executable and a new output directory.

```sh
python benchmarks/replay/agent-cold-gate/gate.py \
  --cuts-mcp /path/to/cuts-mcp --output /path/to/new-output --rounds 12 \
  --with-compact-evidence
```

The routes use a fresh MCP process and store every time. They compare full inline evidence, compact inline evidence, and brief decompilation followed by a separate instruction read. The checker reassembles paged pseudocode, checks equal text across routes, and verifies their original instruction bytes. Rotating the order balances route position when the round count is divisible by the number of routes.

Use `--dense --reply-budget 4096` to test 48 source-backed stores and the return under a smaller decompile reply budget. The separate instruction read uses its own response budget. The report records process launch through receipt of the last required tool response, response wire bytes with the JSON-RPC envelope, and tool calls. OS page cache and machine load are shared between trials. Scripted trials have no model-token values.

## Live model

Use a configured Codex CLI with its normal execution and approval policies. The runner passes one temporary MCP configuration through CLI overrides, does not persist the chat, and uses only the authored fixture. It records all trials, including denied calls, timeouts, wrong answers, missing citations, and missing provider usage.

```sh
python benchmarks/replay/agent-cold-gate/model_gate.py \
  --model gpt-6.2-sol --effort low --cuts-mcp /path/to/cuts-mcp \
  --borer /path/to/stock/borer --output /path/to/new-output --rounds 4
```

Omit `--borer` to run a Cuts Anything-only smoke. Windows can use `--wsl-distribution Ubuntu-24.04` with absolute Linux paths for both servers. In that mode both serve the same Windows-mounted fixture over WSL stdio. The model reports use spawn-to-turn-completion timing and include client-observed MCP events. Startup to first MCP call includes model and client setup. Provider-reported input, cached input, and output token counts stay distinct from tool reply bytes. A comparison qualifies only after both arms produce all correct, byte-backed answers and provider-usage receipts.

Raw events, final answers, and stderr stay in the selected output directory. Review those files before sharing them. Run the local checker tests with `python -B -m unittest discover -s benchmarks/replay/agent-cold-gate`.

## Historical local diagnostics

Earlier scripted and model runs used locally built tools and private receipts. Their timings, token counts, and observations derived from a proprietary game DLL (private) are withheld from this public source proposal. The authored fixture and replay commands above remain available for a new, independently checkable run. No current release or overall peer rank follows from the old runs. See [evidence status](../../evidence-status.md).

## Private DLL replays

Two further drivers, an export-lookup replay and a native known-entry delivery replay, ran on a proprietary game DLL (private). They, their input and their receipts are kept in the owner's private archive and are not distributed here.

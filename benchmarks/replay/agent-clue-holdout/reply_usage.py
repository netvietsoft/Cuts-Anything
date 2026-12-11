"""Summarize reply bytes and provider usage from a recorded paired cohort."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median


PROVIDER_FIELDS = ("input_tokens", "cached_input_tokens", "output_tokens")


def encoded_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def measure(samples, expected):
    return {
        "median": median(samples) if samples else None,
        "samples": len(samples),
        "missing": expected - len(samples),
    }


def reply_sizes(result):
    if not isinstance(result, dict):
        return None, None, None
    content = result.get("content")
    if not isinstance(content, list):
        content = []
    blocks = [block["text"] for block in content
              if isinstance(block, dict) and block.get("type") == "text"
              and isinstance(block.get("text"), str)]
    text_bytes = sum(len(block.encode("utf-8")) for block in blocks) if blocks else None
    structured = result.get("structured_content", result.get("structuredContent"))
    parts = [structured] if isinstance(structured, dict) else []
    if not parts:
        for block in blocks:
            try:
                value = json.loads(block)
            except ValueError:
                continue
            if isinstance(value, dict):
                parts.append(value)
    fields = defaultdict(int)
    for part in parts:
        for name, value in part.items():
            fields[name] += encoded_bytes(value)
    structured_bytes = encoded_bytes(structured) if structured is not None else None
    return text_bytes, structured_bytes, fields if parts else None


def read_replies(path):
    try:
        with path.open(encoding="utf-8") as stream:
            events = [json.loads(line) for line in stream if line.strip()]
    except FileNotFoundError:
        return "missing", []
    except (UnicodeError, ValueError, OSError):
        return "invalid", []
    if not all(isinstance(event, dict) for event in events):
        return "invalid", []
    ended = any(event.get("type") == "turn.completed" for event in events)
    replies = []
    for event in events:
        item = event.get("item")
        if event.get("type") != "item.completed" or not isinstance(item, dict):
            continue
        if item.get("type") == "mcp_tool_call" and item.get("server") == "subject" \
                and item.get("status") == "completed" and isinstance(item.get("tool"), str):
            replies.append((item["tool"], *reply_sizes(item.get("result"))))
    return ("complete" if ended else "incomplete"), replies


def provider_usage(trials):
    samples = defaultdict(list)
    for trial in trials:
        tokens = trial.get("tokens")
        if not isinstance(tokens, dict):
            continue
        values = {name: tokens[name] for name in PROVIDER_FIELDS
                  if type(tokens.get(name)) is int and tokens[name] >= 0}
        for name, value in values.items():
            samples[name].append(value)
        input_tokens = values.get("input_tokens")
        if input_tokens is None:
            continue
        if "output_tokens" in values:
            samples["input_plus_output_tokens"].append(input_tokens + values["output_tokens"])
        if "cached_input_tokens" in values and values["cached_input_tokens"] <= input_tokens:
            samples["uncached_input_tokens"].append(input_tokens - values["cached_input_tokens"])
    return {name: measure(samples[name], len(trials))
            for name in (*PROVIDER_FIELDS, "uncached_input_tokens", "input_plus_output_tokens")}


def by_tool(records):
    text_samples = []
    structured_samples = []
    field_samples = defaultdict(list)
    field_replies = 0
    for text_bytes, structured_bytes, fields in records:
        if text_bytes is not None:
            text_samples.append(text_bytes)
        if structured_bytes is not None:
            structured_samples.append(structured_bytes)
        if fields is not None:
            field_replies += 1
            for name, size in fields.items():
                field_samples[name].append(size)
    return {
        "successful_calls": len(records),
        "text_bytes": measure(text_samples, len(records)),
        "structured_value_json_bytes": measure(structured_samples, len(records)),
        "replies_with_object_fields": field_replies,
        "field_value_json_bytes": {name: measure(field_samples[name], len(records))
                                   for name in sorted(field_samples)},
    }


def summarize_arm(cohort, trials):
    tools = defaultdict(list)
    text_per_trial = []
    trace_counts = dict.fromkeys(("complete", "incomplete", "missing", "invalid"), 0)
    for trial in trials:
        path = cohort / f"{trial['pair']:02d}-{trial['arm']}" / "events.jsonl"
        status, replies = read_replies(path)
        trace_counts[status] += 1
        for tool, *sizes in replies:
            tools[tool].append(sizes)
        if status == "complete" and all(size is not None for _, size, _, _ in replies):
            text_per_trial.append(sum(size for _, size, _, _ in replies))
    return {
        "recorded_trials": len(trials),
        "qualified_trials": sum(trial.get("correct") is True for trial in trials),
        "trace_counts": trace_counts,
        "provider_tokens": provider_usage(trials),
        "mcp_text_bytes_per_trial": measure(text_per_trial, len(trials)),
        "mcp_replies_by_tool": {tool: by_tool(tools[tool]) for tool in sorted(tools)},
    }


def summarize(cohort):
    result = json.loads((cohort / "results.json").read_bytes())
    arms = defaultdict(list)
    seen = set()
    for trial in result["trials"]:
        pair, arm = trial["pair"], trial["arm"]
        if (type(pair) is not int or pair < 1 or not isinstance(arm, str)
                or not arm.replace("-", "_").isidentifier() or (pair, arm) in seen):
            raise ValueError("expected unique positive pair numbers and valid arm names")
        seen.add((pair, arm))
        arms[arm].append(trial)
    return {
        "cohort_complete": result.get("complete"),
        "planned_trials": result.get("trials_planned"),
        "measurement": "Text bytes use recorded UTF-8 MCP text. JSON sizes use minified "
                       "UTF-8 field values. Provider input includes cached input.",
        "arms": {arm: summarize_arm(cohort, trials) for arm, trials in sorted(arms.items())},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", type=Path, help="Directory containing results.json and trial traces")
    args = parser.parse_args()
    try:
        summary = summarize(args.cohort)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Cannot summarize cohort: {error}\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

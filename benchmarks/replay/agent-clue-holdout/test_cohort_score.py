import json
from pathlib import Path
import tempfile
import unittest

from cohort_score import ARMS, INPUT_HASHES, MATCH_FIELDS, PAIRS, cohort_paths, score


def write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


class ScoreTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directories, _ = cohort_paths(self.root)

    def add_task(self, label, *, pairs=PAIRS, revision="1" * 40, change=None):
        directory = self.directories[label]
        directory.mkdir()
        config = dict.fromkeys(MATCH_FIELDS, "pinned")
        config.update(task=label, pairs=PAIRS, input_sha256=INPUT_HASHES[label],
                      source_revision=revision,
                      tools_sha256={"cuts": "2" * 64, "borer": "3" * 64})
        write(directory / "config.json", config)
        rows = []
        for pair in range(1, pairs + 1):
            for arm in (ARMS if pair % 2 else ARMS[::-1]):
                scale = 1 if arm == "cuts" else 2
                rows.append({"pair": pair, "arm": arm, "correct": True, "semantic_correct": True,
                             "citations_correct": True, "original_bytes_in_successful_subject_replies": True,
                             "process_to_turn_completed_ms": 100 * scale, "mcp_tool_calls": scale,
                             "tokens": {"input_tokens": 100 * scale, "cached_input_tokens": 80 * scale,
                                        "output_tokens": 5 * scale},
                             "server_resource": {"peak_rss_kib": 1024 * scale,
                                                 "peak_rss_source": "procfs_tree_vmrss"}})
        if change:
            change(rows)
        write(directory / "results.json", {"trials": rows})
        return config

    def test_all_five_use_the_same_build_and_count_cached_input_once(self):
        for label in INPUT_HASHES:
            self.add_task(label)
        report = score(self.directories)
        self.assertEqual(report["matched_tasks"], len(INPUT_HASHES))
        self.assertTrue(report["cuts_leads_all_tasks"])
        task = report["tasks"]["notepad-bom"]
        self.assertEqual(task["paired_wall"]["cuts_faster_pairs"], PAIRS)
        self.assertEqual(task["arms"]["cuts"]["p95_wall_ms"], 100)
        tokens = task["arms"]["cuts"]["provider_tokens"]
        self.assertEqual(tokens["input_plus_output_tokens"]["median"], 105)
        self.assertEqual(tokens["uncached_input_tokens"]["median"], 20)

    def test_partial_attempt_keeps_observations_without_matched_rank(self):
        self.add_task("tar-syscall", pairs=2)
        report = score(self.directories)
        task = report["tasks"]["tar-syscall"]
        self.assertEqual(task["arms"]["cuts"]["attempted"], 2)
        self.assertEqual(task["arms"]["cuts"]["wall_ms"]["median"], 100)
        self.assertNotIn("winners", task)
        self.assertIsNone(report["cuts_leads_all_tasks"])

    def test_mismatched_config_suppresses_matched_winners(self):
        self.add_task("tar-syscall")
        self.add_task("notepad-bom", revision="4" * 40)
        report = score(self.directories)
        for label in ("tar-syscall", "notepad-bom"):
            task = report["tasks"][label]
            self.assertIn("across-task mismatch in source_revision", task["issues"])
            self.assertNotIn("winners", task)
            self.assertEqual(task["arms"]["cuts"]["wall_ms"]["samples"], PAIRS)

    def test_wrong_citations_or_single_process_rss_prevent_rank(self):
        def damage(rows):
            rows[0]["original_bytes_in_successful_subject_replies"] = False
            rows[0]["server_resource"]["peak_rss_source"] = "gnu_time"

        self.add_task("tar-syscall", change=damage)
        task = score(self.directories)["tasks"]["tar-syscall"]
        self.assertNotIn("winners", task)
        self.assertEqual(task["arms"]["cuts"]["peak_tree_rss_kib"]["samples"], PAIRS - 1)
        self.assertEqual(task["arms"]["cuts"]["qualification"]
                              ["original_bytes_in_successful_subject_replies"], PAIRS - 1)

    def test_progress_selects_the_recorded_attempt(self):
        write(self.root / "progress.json", {"tasks": {
            "notepad-bom": {"directory": "notepad-bom-attempt-2", "status": "running"},
        }})
        directories, statuses = cohort_paths(self.root)
        self.assertEqual(directories["notepad-bom"].name, "notepad-bom-attempt-2")
        self.assertEqual(statuses["notepad-bom"], "running")
        self.assertEqual(directories["tar-syscall"].name, "tar-syscall")

    def test_runner_must_confirm_completion_and_pins(self):
        config = self.add_task("tar-syscall")
        pins = {**config, "mode": "live", "fixtures": {"tar-syscall": {"sha256": INPUT_HASHES["tar-syscall"]}}}
        task = score(self.directories, pins, {"tar-syscall": "complete"})["tasks"]["tar-syscall"]
        self.assertIn("winners", task)

        pins["source_revision"] = "9" * 40
        task = score(self.directories, pins, {"tar-syscall": "running"})["tasks"]["tar-syscall"]
        self.assertIn("task differs from cohort manifest in source_revision", task["issues"])
        self.assertIn("cohort runner status is running", task["issues"])
        self.assertNotIn("winners", task)


if __name__ == "__main__":
    unittest.main()

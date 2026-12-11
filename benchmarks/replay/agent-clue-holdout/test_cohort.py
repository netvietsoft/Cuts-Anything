import argparse
from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import cohort


class CohortTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.args = argparse.Namespace(live=True, cuts="cuts", borer="borer", codex="codex")
        self.settings = {
            "source_revision": "revision", "cuts_build_banner": "banner",
            "tools_sha256": {"cuts": "cuts", "borer": "borer"}, "codex_version": "codex",
            "model": cohort.MODEL, "effort": cohort.EFFORT, "pairs": 2, "cpu": cohort.CPU,
            "timeout_seconds": cohort.TIMEOUT, "permissions": cohort.PERMISSIONS,
            "fixtures": {name: {"path": f"/{name}", "sha256": name}
                         for name in ("tar-syscall", "notepad-bom")},
        }
        self.tasks = patch.object(cohort, "TASK_FILES", {"tar-syscall": "tar", "notepad-bom": "notepad"})
        self.tasks.start()
        self.addCleanup(self.tasks.stop)
        self.enterContext(redirect_stdout(io.StringIO()))

    def write_attempt(self, task, directory, trials=None):
        directory.mkdir()
        cohort.write_json(directory / "config.json", {
            **self.settings, "task": task, "input_sha256": task, "filesystem": "ext4",
        })
        if trials is not None:
            cohort.write_json(directory / "results.json", {"trials": trials, "summary": {}})

    @staticmethod
    def completed_trials():
        return [{"pair": pair, "arm": arm} for pair in (1, 2) for arm in ("cuts", "borer")]

    def test_resumes_with_complete_task_and_interrupted_attempt(self):
        self.write_attempt("tar-syscall", self.root / "tar-syscall", self.completed_trials())
        self.write_attempt("notepad-bom", self.root / "notepad-bom", self.completed_trials()[:1])

        def finish(command):
            output = Path(command[command.index("--output") + 1])
            self.assertEqual(output.name, "notepad-bom-attempt-2")
            self.write_attempt("notepad-bom", output, self.completed_trials())
            return subprocess.CompletedProcess(command, 1)

        with patch.object(cohort.subprocess, "run", side_effect=finish) as launch:
            self.assertEqual(cohort.run_cohort(self.args, self.settings, self.root), 0)
            launch.assert_called_once()
        progress = cohort.read_json(self.root / "progress.json")["tasks"]
        self.assertEqual(progress["tar-syscall"]["status"], "complete")
        self.assertEqual(progress["notepad-bom"]["directory"], "notepad-bom-attempt-2")
        self.assertEqual(progress["notepad-bom"]["exit_code"], 1)
        self.assertTrue((self.root / "notepad-bom" / "results.json").is_file())

    def test_rejection_stops_the_cohort_and_persists_on_resume(self):
        def reject(command):
            output = Path(command[command.index("--output") + 1])
            self.write_attempt("tar-syscall", output,
                               [{"pair": 1, "arm": "cuts", "approval_errors": ["denied"]}])
            return subprocess.CompletedProcess(command, 3)

        with patch.object(cohort.subprocess, "run", side_effect=reject) as launch:
            self.assertEqual(cohort.run_cohort(self.args, self.settings, self.root), 3)
            launch.assert_called_once()
            self.assertEqual(cohort.run_cohort(self.args, self.settings, self.root), 3)
            launch.assert_called_once()
        self.assertFalse((self.root / "notepad-bom").exists())

    def test_output_manifest_rejects_changed_pins(self):
        cohort.write_json(self.root / "cohort.json", {**self.settings, "pairs": 40})
        with patch.object(cohort.subprocess, "run") as launch:
            with self.assertRaisesRegex(ValueError, "pinned conditions differ"):
                cohort.run_cohort(self.args, self.settings, self.root)
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()

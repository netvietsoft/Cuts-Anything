"""Tests of how manifest.py records the source commit (python3 -m unittest
test_manifest from this directory)."""
import os
import shutil
import subprocess
import tempfile
import unittest

import manifest


def run_git(cwd, *argv):
    subprocess.run(("git", "-C", cwd) + argv, check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid"))


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class SourceCommit(unittest.TestCase):
    def test_git_is_trusted_only_at_the_top_of_a_work_tree(self):
        with tempfile.TemporaryDirectory() as top:
            run_git(top, "init", "-q")
            run_git(top, "commit", "-q", "--allow-empty", "-m", "x")
            head = manifest.git(top, "rev-parse", "HEAD")
            self.assertEqual(manifest.source_commit(top), head)
            # A source archive unpacked inside another repository: its own
            # commit is unknown, not the enclosing repository's HEAD.
            nested = os.path.join(top, "src-unpacked")
            os.mkdir(nested)
            self.assertEqual(manifest.git(nested, "rev-parse", "HEAD"), head)
            self.assertIsNone(manifest.source_commit(nested))

    def test_no_repository_and_no_source(self):
        with tempfile.TemporaryDirectory() as plain:
            self.assertIsNone(manifest.source_commit(plain))
        self.assertIsNone(manifest.source_commit(None))

    def test_the_version_commit_is_read_from_cuts_version(self):
        self.assertEqual(manifest.version_commit("cuts 0.1.0 (commit 313c5b7, x86_64-unknown-linux-gnu)"),
                         "313c5b7")
        self.assertIsNone(manifest.version_commit("cuts 0.1.0"))


if __name__ == "__main__":
    unittest.main()

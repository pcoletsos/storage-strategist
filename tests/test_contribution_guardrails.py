"""Regression tests for the rebase-merge commit check in the contribution guardrails.

PRs land by rebase merge, so every commit on a PR branch reaches `main` as
written and must use the Conventional Commit format. Synthetic fixtures only.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / ".github"
    / "scripts"
    / "validate_contribution_guardrails.py"
)
SPEC = importlib.util.spec_from_file_location("validate_contribution_guardrails", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class CommitSubjectTests(unittest.TestCase):
    def test_conventional_commits_pass(self) -> None:
        commits = [
            MODULE.Commit(sha="a" * 40, subject="feat(core): add duplicate grouping"),
            MODULE.Commit(sha="b" * 40, subject="test(core): cover duplicate grouping"),
        ]
        self.assertEqual(MODULE.validate_commit_subjects(commits), [])

    def test_non_conventional_subject_fails_and_names_commit(self) -> None:
        commits = [MODULE.Commit(sha="c0ffee1" + "0" * 33, subject="wip fix stuff")]
        problems = MODULE.validate_commit_subjects(commits)
        self.assertEqual(len(problems), 1)
        self.assertIn("c0ffee1", problems[0])
        self.assertIn("wip fix stuff", problems[0])

    def test_unknown_scope_fails(self) -> None:
        commits = [MODULE.Commit(sha="d" * 40, subject="fix(parser): scope from another repo")]
        self.assertEqual(len(MODULE.validate_commit_subjects(commits)), 1)

    def test_merge_commit_fails(self) -> None:
        commits = [
            MODULE.Commit(sha="e" * 40, subject="Merge branch 'main' into feature", parent_count=2)
        ]
        problems = MODULE.validate_commit_subjects(commits)
        self.assertEqual(len(problems), 1)
        self.assertIn("merge commit", problems[0])

    def test_every_bad_commit_is_reported(self) -> None:
        commits = [
            MODULE.Commit(sha="1" * 40, subject="chore(infra): good one"),
            MODULE.Commit(sha="2" * 40, subject="oops"),
            MODULE.Commit(sha="3" * 40, subject="fixup! chore(infra): good one"),
        ]
        problems = MODULE.validate_commit_subjects(commits)
        self.assertEqual(len(problems), 2)
        self.assertIn("2222222", problems[0])
        self.assertIn("3333333", problems[1])


class PullRequestCommitsTests(unittest.TestCase):
    def test_git_log_output_is_parsed(self) -> None:
        output = (
            "a" * 40 + "\x00" + "0" * 40 + "\x00" + "feat(cli): add export flag\x1e\n"
            + "b" * 40 + "\x00" + "1" * 40 + " " + "2" * 40 + "\x00" + "Merge branch 'main'\x1e\n"
        )
        with mock.patch.object(MODULE.subprocess, "check_output", return_value=output) as git:
            commits = MODULE.pull_request_commits("base", "head")
        self.assertIn("base..head", git.call_args.args[0])
        self.assertEqual(
            commits,
            [
                MODULE.Commit(sha="a" * 40, subject="feat(cli): add export flag", parent_count=1),
                MODULE.Commit(sha="b" * 40, subject="Merge branch 'main'", parent_count=2),
            ],
        )


if __name__ == "__main__":
    unittest.main()

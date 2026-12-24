"""Exercise the workflow's Bash steps with disposable Git histories (requires PyYAML)."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml


WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
with (WORKFLOWS / "ci.yml").open() as file:
    JOBS = yaml.load(file, Loader=yaml.BaseLoader)["jobs"]
CLASSIFY = next(step["run"] for step in JOBS["changes"]["steps"] if step.get("id") == "filter")
GATE = JOBS["ci-gate"]["steps"][0]["run"]


class ChangeGateTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.repo = self.scratch / "repo"
        self.repo.mkdir()
        self.output = self.scratch / "step-output"
        self.git("init", "-q")
        self.git("config", "user.name", "CI fixture")
        self.git("config", "user.email", "ci@example.invalid")
        self.write("crates/example/src/lib.rs", "pub const V: u8 = 1;\n")
        self.write("docs/guide.md", "# Instructions\n")
        self.base = self.commit("base")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def write(self, name, contents):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def classify(self, expected, event="pull_request", base=None, path=None):
        self.output.unlink(missing_ok=True)
        result = subprocess.run(
            ["bash", "-c", CLASSIFY],
            cwd=self.repo,
            env={
                **os.environ,
                "EVENT_NAME": event,
                "BASE_SHA": self.base if base is None else base,
                "GITHUB_OUTPUT": str(self.output),
                "PATH": os.environ["PATH"] if path is None else path,
            },
            capture_output=True,
            text=True,
        )
        if expected is None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertFalse(self.output.exists())
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.output.read_text(), f"code={expected}\n")

    def test_empty_and_markdown_only(self):
        self.classify("false")
        self.write("docs/notes\nwith newline.md", "# Notes\n")
        self.write("README.md", "# Readme\n")
        self.commit("Markdown")
        self.classify("false")

    def test_source_only_and_mixed(self):
        self.write("crates/example/src/lib.rs", "pub const V: u8 = 2;\n")
        self.commit("source")
        self.classify("true")
        self.write("docs/guide.md", "# Updated instructions\n")
        self.commit("Markdown too")
        self.classify("true")

    def test_non_markdown_path_with_newline(self):
        self.write("docs/looks-like.md\nbut-is-source.rs", "source\n")
        self.commit("unusual source path")
        self.classify("true")

    def test_source_deletion(self):
        (self.repo / "crates/example/src/lib.rs").unlink()
        self.commit("delete source")
        self.classify("true")

    def test_source_renamed_to_markdown(self):
        self.git("mv", "crates/example/src/lib.rs", "docs/example.md")
        self.commit("rename source")
        self.classify("true")

    def test_pinned_base_on_merge_tree(self):
        self.git("switch", "-qc", "pr")
        self.write("docs/guide.md", "# PR instructions\n")
        self.commit("PR Markdown")
        self.git("switch", "-qc", "event-base", self.base)
        self.write("crates/example/src/lib.rs", "pub const V: u8 = 2;\n")
        event_base = self.commit("base branch source change")
        self.git("merge", "--no-ff", "-qm", "test merge tree", "pr")
        self.classify("false", base=event_base)
        self.classify("true", base=self.base)
        self.git("switch", "-qc", "other-base", self.base)
        self.write("README.md", "# Other base\n")
        divergent = self.commit("unmerged base")
        self.git("switch", "-q", "event-base")
        self.classify(None, base=divergent)

    def test_missing_base_and_non_pr_events(self):
        self.classify(None, base="0" * 40)
        self.classify(None, base="")
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                self.classify("true", event=event, base="")

    def test_diff_failure_with_partial_output(self):
        commands = self.scratch / "bin"
        commands.mkdir()
        git = commands / "git"
        git.write_text(
            '#!/bin/bash\n'
            'if [[ "$1" == diff ]]; then\n'
            '  printf "%s\\0" docs/guide.md\n'
            '  exit 1\n'
            'fi\n'
            'exec "$REAL_GIT" "$@"\n'
        )
        git.chmod(0o700)
        real_git = shutil.which("git")
        self.assertIsNotNone(real_git)
        with patch.dict(os.environ, {"REAL_GIT": real_git}):
            self.classify(None, path=f"{commands}{os.pathsep}{os.environ['PATH']}")

    def test_required_gate(self):
        success = ("success",) * 3
        skipped = ("skipped",) * 3
        cases = [
            ("success", "true", success, True),
            ("success", "false", skipped, True),
            ("success", "true", skipped, False),
            ("success", "false", success, False),
            ("failure", "false", skipped, False),
            ("cancelled", "false", skipped, False),
            ("success", "", skipped, False),
            ("success", "unexpected", skipped, False),
        ]
        for index in range(3):
            for bad_result in ("skipped", "cancelled", "failure"):
                results = list(success)
                results[index] = bad_result
                cases.append(("success", "true", tuple(results), False))
        for classification, code, results, should_pass in cases:
            with self.subTest(classification=classification, code=code, jobs=results):
                fmt, linux, windows = results
                result = subprocess.run(
                    ["bash", "-c", GATE],
                    env={
                        **os.environ,
                        "CHANGES_RESULT": classification,
                        "CODE_CHANGED": code,
                        "FMT_RESULT": fmt,
                        "LINUX_RESULT": linux,
                        "WINDOWS_RESULT": windows,
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode == 0, should_pass, result.stderr)


if __name__ == "__main__":
    unittest.main()

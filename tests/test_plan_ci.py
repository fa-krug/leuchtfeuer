"""Tests of .github/scripts/plan_ci.py: real git repositories, fake registry and GitHub API."""

import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("plan_ci", ROOT / ".github/scripts/plan_ci.py")
plan_ci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plan_ci)

ENV = {"GITHUB_REPOSITORY": "Acme/app", "GITHUB_REPOSITORY_OWNER": "Acme", "GITHUB_SHA": "abc"}
MAIN = {**ENV, "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}
PR = {**ENV, "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/pull/1/merge"}
TAG = {**ENV, "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v1.0.0"}
MANUAL = {**ENV, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main"}


class PlanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.git("init", "-q")
        self.base = self.commit("README.md")

    def git(self, *args):
        cmd = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
               "-c", "core.hooksPath=/dev/null", *args]  # fmt: skip
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, *paths):
        for p in paths:
            Path(p).parent.mkdir(parents=True, exist_ok=True)
            with open(p, "a", encoding="utf-8") as f:
                f.write("x\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def images(self, env, base=None):
        with mock.patch.object(plan_ci, "published_revision", return_value=base or self.base):
            return json.loads(plan_ci.plan(env)["images"])

    def test_main_builds_only_what_changed(self):
        for paths, want in [
            (["docs/a.md", "README.md", "contracts/openapi.json"], []),
            (["backend/tests/test_a.py", "cli/a/b_test.go", "cli/a/testdata/x.json", "cli/README.md"], []),
            (["backend/app/main.py"], ["app"]),
            (["rules/opengrep/a.yml"], ["app"]),
            (["images/dast/Dockerfile"], ["dast"]),
            (["cli/main.go"], ["app", "cli", "dast"]),
            (["contracts/tool-catalog.json"], ["app", "cli", "dast"]),
            ([".github/workflows/ci.yml"], ["app", "cli", "dast"]),
        ]:
            with self.subTest(paths=paths):
                before = self.git("rev-parse", "HEAD")
                self.commit(*paths)
                self.assertEqual(self.images(MAIN, before), want)

    def test_main_catches_up_after_a_failed_run(self):
        self.commit("backend/app/main.py")  # its run failed: :main still has the base commit
        self.commit("docs/a.md")
        self.assertEqual(self.images(MAIN), ["app"])

    def test_main_builds_when_the_published_commit_is_unknown(self):
        self.assertEqual(self.images(MAIN, "0" * 40), ["app", "cli", "dast"])
        with mock.patch.object(plan_ci, "published_revision", return_value=None):
            self.assertEqual(json.loads(plan_ci.plan(MAIN)["images"]), ["app", "cli", "dast"])

    def test_pull_request_builds_amd64_only(self):
        self.commit("backend/app/main.py")
        out = plan_ci.plan(PR)
        self.assertEqual(json.loads(out["builds"]), [{"image": "app", "arch": "amd64", "runner": "ubuntu-24.04"}])
        self.assertEqual(out["tests"], "true")

    def test_tag_builds_everything_and_skips_tests_that_passed_on_main(self):
        for passed in (True, False):
            with mock.patch.object(plan_ci, "passed_on_main", return_value=passed):
                out = plan_ci.plan(TAG)
            self.assertEqual(out["tests"], "false" if passed else "true")
            self.assertEqual(len(json.loads(out["builds"])), 6)

    def test_manual_run_does_everything(self):
        out = plan_ci.plan(MANUAL)
        self.assertEqual((out["tests"], len(json.loads(out["builds"]))), ("true", 6))


class LookupTest(unittest.TestCase):
    def answer(self, code, stdout):
        return mock.patch.object(plan_ci, "run", return_value=subprocess.CompletedProcess([], code, stdout, "error"))

    def test_published_revision(self):
        def image(*revs):
            return json.dumps({
                f"linux/{a}": {"config": {"Labels": {plan_ci.REVISION_LABEL: r}}}
                for a, r in zip(("amd64", "arm64"), revs, strict=False)
            })  # fmt: skip

        for code, stdout, want in [
            (0, image("abc", "abc"), "abc"),
            (0, image("abc", "def"), None),
            (0, image("abc"), None),
            (0, "null", None),
            (1, "", None),
        ]:
            with self.subTest(stdout=stdout), self.answer(code, stdout):
                self.assertEqual(plan_ci.published_revision("app", "Acme"), want)

    def test_passed_on_main(self):
        for code, stdout, want in [(0, "1\n", True), (0, "0\n", False), (0, "", False), (1, "1", False)]:
            with self.subTest(code=code, stdout=stdout), self.answer(code, stdout):
                self.assertIs(plan_ci.passed_on_main("Acme/app", "abc"), want)


class InputsTest(unittest.TestCase):
    def test_every_path_the_dockerfiles_copy_is_an_input(self):
        for image, inputs in plan_ci.INPUTS.items():
            text = (ROOT / f"images/{image}/Dockerfile").read_text(encoding="utf-8")
            for args in re.findall(r"^COPY (?!--from)(.+)$", text, re.M):
                for src in [a for a in args.split() if not a.startswith("--")][:-1]:
                    src = src.rstrip("/")
                    covered = any(src == i or src.startswith(i + "/") for i in inputs)
                    self.assertTrue(covered, f"images/{image}/Dockerfile copies {src}")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for release-preflight.py, is-highest-release.sh and tag-release.yml."""
import contextlib
import importlib.util
import io
import os
import re
import subprocess
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
WORKFLOWS = os.path.join(os.path.dirname(SCRIPTS_DIR), "workflows")
ROOT = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
REPO = "minkgw/minkgw"
SHA = "14cf51fe435d9c2ba007b24baca33cd7d63ef095"

spec = importlib.util.spec_from_file_location("release_preflight", os.path.join(SCRIPTS_DIR, "release-preflight.py"))
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)

APPROVAL = {"can_admins_bypass": False, "protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "User"}]}]}


def read_workflow(name: str) -> str:
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as file:
        return file.read()


def check(name: str, conclusion: str | None = "success", ident: int = 1, app: str = "github-actions") -> dict:
    status = "completed" if conclusion else "in_progress"
    return {"id": ident, "name": name, "status": status, "conclusion": conclusion, "app": {"slug": app}}


def checks(**changed: str | None) -> list[dict]:
    """All required checks passed, except that `rust` has another conclusion."""
    runs = [check(name) for name in preflight.REQUIRED_CHECKS]
    if "rust" in changed:
        runs = [run for run in runs if not run["name"].startswith("rust")]
        runs.append(check("rust fmt, clippy, and tests", changed["rust"]))
    return runs


class PreflightTests(unittest.TestCase):
    def _run(self, *polls: list[dict], version="0.9.2", event="push", tags=(), environment=APPROVAL):
        """Return the result and the number of sleeps. Each poll sees the next list of check runs."""
        remaining = list(polls or [checks()])
        sleeps = []

        def api(path: str):
            if path == f"repos/{REPO}/git/matching-refs/tags/v{version}":
                return [{"ref": f"refs/tags/{tag}"} for tag in tags]
            if path == f"repos/{REPO}/environments/release":
                if environment is None:
                    raise subprocess.CalledProcessError(1, "gh")
                return environment
            if remaining[0] is None:
                if len(remaining) > 1:
                    remaining.pop(0)
                raise subprocess.CalledProcessError(1, "gh")
            page = re.fullmatch(rf"repos/{REPO}/commits/{SHA}/check-runs\?per_page=100&page=(\d+)", path)
            self.assertIsNotNone(page, path)
            first = (int(page.group(1)) - 1) * 100
            batch = remaining[0][first : first + 100]
            if len(batch) < 100 and len(remaining) > 1:
                remaining.pop(0)
            return {"check_runs": batch}

        with contextlib.redirect_stdout(io.StringIO()):
            return preflight.preflight(REPO, SHA, event, version, api, sleeps.append), len(sleeps)

    def _refused(self, message: str, *polls: list[dict], **kwargs) -> None:
        with self.assertRaisesRegex(preflight.Refused, message):
            self._run(*polls, **kwargs)

    def test_returns_the_tag_when_everything_passed(self) -> None:
        for event in ("push", "workflow_dispatch"):
            self.assertEqual(self._run(event=event), ("v0.9.2", 0))

    def test_an_existing_tag_or_a_prerelease_is_not_released(self) -> None:
        for kwargs, message in (
            ({"tags": ["v0.9.2"]}, "exists already"),
            ({"version": "0.10.0-rc.1"}, "not a release version"),
        ):
            self.assertEqual(self._run(**kwargs), (None, 0))
            self._refused(message, event="workflow_dispatch", **kwargs)

    def test_a_longer_tag_is_another_tag(self) -> None:
        self.assertEqual(self._run(tags=["v0.9.20", "v0.9.2-rc.1"]), ("v0.9.2", 0))

    def test_refuses_an_environment_that_asks_nobody(self) -> None:
        for environment in (
            None,
            {"protection_rules": []},
            {"protection_rules": [{"type": "branch_policy"}]},
            {"protection_rules": [{"type": "required_reviewers", "reviewers": []}]},
        ):
            self._refused("environment `release`", environment=environment)
        for bypass in (True, None):
            self._refused("administrators can bypass", environment=APPROVAL | {"can_admins_bypass": bypass})

    def test_waits_for_checks_that_are_missing_or_running(self) -> None:
        self.assertEqual(self._run([], checks(rust=None), checks()), ("v0.9.2", 2))

    def test_refuses_checks_that_never_finish(self) -> None:
        self._refused("no result: rust fmt", checks(rust=None))

    def test_refuses_checks_that_did_not_pass(self) -> None:
        for conclusion in ("failure", "cancelled", "timed_out", "neutral"):
            self._refused(f"ended with `{conclusion}`", checks(rust=conclusion))
        self._refused("was skipped", checks(rust="skipped"))

    def test_the_newest_run_of_a_check_counts(self) -> None:
        name = "rust fmt, clippy, and tests"
        self.assertEqual(self._run([check(name, "success", 3), *checks(rust="skipped")])[0], "v0.9.2")
        self._refused("ended with `failure`", [check(name, "failure", 3), *checks()])

    def test_a_check_of_another_app_does_not_count(self) -> None:
        name = "rust fmt, clippy, and tests"
        others = [run for run in checks() if run["name"] != name]
        self._refused("no result: rust fmt", [*others, check(name, app="other")])

    def test_survives_a_few_api_errors(self) -> None:
        few = [None] * (preflight.MAX_API_ERRORS - 1)
        self.assertEqual(self._run(*few, checks(rust=None), *few, checks())[0], "v0.9.2")
        self._refused("cannot read the checks", *few, None)

    def test_reads_every_page_of_checks(self) -> None:
        self.assertEqual(self._run([check("other", "failure")] * 250 + checks())[0], "v0.9.2")
        self._refused("no result", [check("other")] * 200)

    def test_reads_the_version_of_the_chart(self) -> None:
        for line in ("version: 0.9.2", 'version: "0.9.2"', "version:   '0.9.2'  "):
            self.assertEqual(preflight.chart_version(f'apiVersion: v2\n{line}\nappVersion: "0.9.1"\n'), "0.9.2")
        with self.assertRaises(preflight.Refused):
            preflight.chart_version('appVersion: "0.9.2"\n')

    def test_a_release_branch_releases_only_its_own_versions(self) -> None:
        for branch in ("main", "release-0.9"):
            preflight.check_branch(branch, "0.9.3")
        for branch in ("release-0.8", "release-0.9.3", "release-0", "feature", ""):
            with self.assertRaises(preflight.Refused):
                preflight.check_branch(branch, "0.9.3")

    def _main(self, tag: str | None, version: str = "0.9.1", branch: str = "main") -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            output, summary = os.path.join(tmp, "output"), os.path.join(tmp, "summary")
            for path in (output, summary):
                open(path, "w", encoding="utf-8").close()
            env = {"GITHUB_REPOSITORY": REPO, "GITHUB_EVENT_NAME": "push", "TARGET_DIR": ROOT, "RELEASE_BRANCH": branch}
            env |= {"GITHUB_OUTPUT": output, "GITHUB_STEP_SUMMARY": summary}
            with (
                mock.patch.dict(os.environ, env),
                mock.patch.object(preflight, "preflight", return_value=tag),
                mock.patch.object(preflight, "chart_version", return_value=version),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                code = preflight.main()
            with open(output, encoding="utf-8") as first, open(summary, encoding="utf-8") as second:
                return code, first.read(), second.read()

    def test_the_summary_shows_what_is_approved(self) -> None:
        head = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
        code, output, summary = self._main("v0.9.1")
        self.assertEqual((code, output), (0, f"tag=v0.9.1\nsha={head}\n"))
        for text in ("Release v0.9.1", head, "`main`", "Security release"):
            self.assertIn(text, summary)
        self.assertEqual(self._main(None), (0, f"tag=\nsha={head}\n", ""))
        self.assertEqual(self._main("v0.9.1", branch="release-0.8")[:2], (1, ""))

    def test_a_version_without_release_notes_gives_no_tag(self) -> None:
        code, output, summary = self._main("v99.0.0", "99.0.0")
        self.assertEqual((code, output), (1, ""))
        self.assertIn("Not released", summary)


class HighestReleaseTests(unittest.TestCase):
    def test_only_the_highest_release_is_latest(self) -> None:
        script = os.path.join(SCRIPTS_DIR, "is-highest-release.sh")
        with tempfile.TemporaryDirectory() as tmp:
            identity = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
            for command in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"]):
                subprocess.run(["git", *identity, *command], cwd=tmp, check=True)
            self.assertEqual(subprocess.check_output([script, "v0.1.0"], cwd=tmp, text=True), "false\n")
            for tag in ("v0.9.3", "v0.10.0", "v0.9.10", "v0.11.0-rc.1", "vnext"):
                subprocess.run(["git", "tag", tag], cwd=tmp, check=True)
            for tag, expected in (("v0.10.0", "true"), ("v0.9.10", "false"), ("v0.9.3", "false")):
                self.assertEqual(subprocess.check_output([script, tag], cwd=tmp, text=True), f"{expected}\n")


class WorkflowTests(unittest.TestCase):
    def test_the_required_checks_exist_in_ci_checks(self) -> None:
        self.assertIn('\n  push:\n    branches: [main, "release-*"]\n', read_workflow("ci-checks.yml"))
        names = re.findall(r"^    name: (.+)$", read_workflow("ci-checks.yml"), re.M)
        for name in preflight.REQUIRED_CHECKS:
            self.assertIn(name, names)

    def test_only_the_approved_job_can_create_a_tag(self) -> None:
        top, jobs = read_workflow("tag-release.yml").split("\njobs:\n")
        before, tag = jobs.split("\n  tag:\n")
        self.assertIn("\npermissions:\n  contents: read\n", top)
        self.assertNotRegex(before, r": write|secrets\.")
        self.assertIn("github.ref == 'refs/heads/main'", before)
        self.assertIn(f"\n    environment: {preflight.ENVIRONMENT}\n", tag)
        self.assertIn("\n    needs: preflight\n", tag)
        self.assertIn("permission-contents: write", tag)
        self.assertEqual(re.findall(r"[\w-]+: write", tag), ["id-token: write", "permission-contents: write"])

    def test_releases_are_built_only_in_the_public_repository(self) -> None:
        jobs = read_workflow("release.yml").split("\njobs:\n")[1]
        self.assertIn(f"    if: github.repository == '{REPO}'\n", jobs.split("\n  images:\n")[0])
        self.assertNotIn("always()", jobs)


if __name__ == "__main__":
    unittest.main()

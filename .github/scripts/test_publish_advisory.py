#!/usr/bin/env python3
"""Tests for publish-advisory.py and publish-advisory.yml."""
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
REPO = "minkgw/minkgw"
ONE, TWO = "GHSA-mr76-q96g-8jjf", "GHSA-5m6c-2pxf-rjw7"
LINK = f"https://github.com/{REPO}/security/advisories/"

spec = importlib.util.spec_from_file_location("publish_advisory", os.path.join(SCRIPTS_DIR, "publish-advisory.py"))
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)


def draft(state: str = "draft", fixed: tuple[str, ...] = ("0.9.2", "0.9.2")) -> dict:
    return {"state": state, "summary": "secret", "vulnerabilities": [{"patched_versions": v} for v in fixed]}


class CheckTests(unittest.TestCase):
    def _unpublished(self, notes: str | None, published: tuple[str, ...] = (), version: str = "0.9.2") -> list[str]:
        def api(path: str):
            if path == f"repos/{REPO}/releases/tags/v0.9.2":
                return {"body": notes}
            if path == f"repos/{REPO}/security-advisories?state=published&per_page=100":
                return [{"ghsa_id": ident} for ident in published]
            raise subprocess.CalledProcessError(1, "gh")

        return script.unpublished(REPO, version, api)

    def test_finds_linked_advisories_that_are_not_published(self) -> None:
        notes = f"[{ONE}]({LINK}{ONE}) and [{TWO}]({LINK}{TWO}), again {LINK}{ONE}."
        self.assertEqual(self._unpublished(notes), [ONE, TWO])
        self.assertEqual(self._unpublished(notes, (TWO,)), [ONE])
        self.assertEqual(self._unpublished(notes, (ONE, TWO)), [])

    def test_ignores_notes_without_a_link_to_an_advisory_of_this_repository(self) -> None:
        for notes in (None, "", "Only fixes.", ONE, f"https://github.com/other/repo/security/advisories/{ONE}"):
            self.assertEqual(self._unpublished(notes), [])

    def test_refuses_a_version_that_is_not_released(self) -> None:
        for version in ("0.9.3", "0.9.2-rc.1", "v0.9.2", "../0.9.2", ""):
            with self.assertRaises(script.Refused):
                self._unpublished(f"{LINK}{ONE}", version=version)


class PublishTests(unittest.TestCase):
    def _publish(self, advisories: dict[str, dict], result: str | None = "published") -> list[str]:
        published = []

        def api(path: str) -> dict:
            ident = path.removeprefix(f"repos/{REPO}/security-advisories/")
            if ident not in advisories:
                raise subprocess.CalledProcessError(1, "gh")
            return advisories[ident]

        def patch(path: str) -> dict:
            if result is None:
                raise subprocess.CalledProcessError(1, "gh")
            published.append(path.rsplit("/", 1)[1])
            return {"state": result}

        try:
            script.publish(REPO, "0.9.2", [ONE, TWO], api, patch)
        except script.Refused as error:
            self.assertNotIn("secret", str(error))
            return [*published, "refused"]
        return published

    def test_publishes_drafts_and_skips_published_ones(self) -> None:
        self.assertEqual(self._publish({ONE: draft(), TWO: draft()}), [ONE, TWO])
        self.assertEqual(self._publish({ONE: draft("published", ("0.8.3",)), TWO: draft()}), [TWO])

    def test_publishes_nothing_if_one_draft_is_wrong(self) -> None:
        for wrong in (draft("closed"), draft("triage"), draft(fixed=("0.9.2", "0.9.1")), draft(fixed=())):
            self.assertEqual(self._publish({ONE: draft(), TWO: wrong}), ["refused"])
        self.assertEqual(self._publish({ONE: draft()}), ["refused"])

    def test_fails_if_github_does_not_publish(self) -> None:
        self.assertEqual(self._publish({ONE: draft(), TWO: draft()}, "draft"), [ONE, "refused"])
        self.assertEqual(self._publish({ONE: draft(), TWO: draft()}, None), ["refused"])


class MainTests(unittest.TestCase):
    def _main(self, command: str, found: list[str], approval: Exception | None = None) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            output, summary = os.path.join(tmp, "output"), os.path.join(tmp, "summary")
            for path in (output, summary):
                open(path, "w", encoding="utf-8").close()
            env = {"GITHUB_REPOSITORY": REPO, "VERSION": "0.9.2", "ADVISORIES": " ".join(found)}
            env |= {"GITHUB_OUTPUT": output, "GITHUB_STEP_SUMMARY": summary}
            with (
                mock.patch.dict(os.environ, env),
                mock.patch.object(script, "unpublished", return_value=found),
                mock.patch.object(script, "publish") as publish,
                mock.patch.object(script.release, "require_approval", side_effect=approval) as require,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                code = script.main([command])
            if command == "publish":
                publish.assert_called_once_with(REPO, "0.9.2", found)
            elif found:
                require.assert_called_once_with(REPO, "advisory")
            with open(output, encoding="utf-8") as first, open(summary, encoding="utf-8") as second:
                return code, first.read(), second.read()

    def test_check_names_the_advisories(self) -> None:
        code, output, summary = self._main("check", [ONE, TWO])
        self.assertEqual((code, output), (0, f"advisories={ONE} {TWO}\n"))
        self.assertIn(LINK + TWO, summary)
        self.assertEqual(self._main("check", [])[:2], (0, "advisories=\n"))

    def test_check_refuses_without_an_approval_rule(self) -> None:
        code, output, summary = self._main("check", [ONE], script.Refused("nobody"))
        self.assertEqual((code, output), (1, ""))
        self.assertIn("Not published", summary)

    def test_publish_gets_the_approved_advisories(self) -> None:
        self.assertEqual(self._main("publish", [ONE, TWO])[0], 0)


class WorkflowTests(unittest.TestCase):
    @staticmethod
    def _read(name: str) -> str:
        with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as file:
            return file.read()

    def test_only_the_approved_job_can_act_as_the_app(self) -> None:
        top, jobs = self._read("publish-advisory.yml").split("\njobs:\n")
        check, publish = jobs.split("\n  publish:\n")
        self.assertIn("\npermissions:\n  contents: read\n", top)
        self.assertNotRegex(check, r": write|secrets\.|create-github-app-token")
        self.assertIn("github.ref == 'refs/heads/main'", check)
        self.assertIn(f"\n    environment: {script.ENVIRONMENT}\n", publish)
        self.assertIn("\n    needs: check\n", publish)
        self.assertEqual(re.findall(r"[\w-]+: write", publish), ["id-token: write"])

    def test_a_release_starts_the_advisory_and_the_conformance_run_on_main(self) -> None:
        job = self._read("release.yml").split("\n  follow-up:\n")[1]
        self.assertIn("    needs: release\n", job)
        for workflow, field in (("publish-advisory.yml", "version"), ("conformance.yml", "chart_version")):
            self.assertIn(f'gh workflow run {workflow} --ref main -f {field}="${{GITHUB_REF_NAME#v}}"', job)
            self.assertRegex(self._read(workflow), rf"\n  workflow_dispatch:\n    inputs:\n(?: .*\n)*?      {field}:\n")

    def test_a_waiting_conformance_run_of_a_release_is_not_replaced(self) -> None:
        """GitHub cancels the waiting run of a group when another one arrives."""
        group = re.search(r"^concurrency:\n  group: (.+)$", self._read("conformance.yml"), re.M).group(1)
        self.assertEqual(
            group,
            "conformance-${{ inputs.chart_version && format('release-{0}', inputs.chart_version)"
            " || github.event.pull_request.number || github.ref }}",
        )

        def group_of(version: str | None, pull: int | None = None) -> str:
            return f"conformance-{version and f'release-{version}' or pull or 'refs/heads/main'}"

        groups = [group_of(None), group_of("0.9.2"), group_of("0.10.0"), group_of(None, 173)]
        self.assertEqual(len(set(groups)), len(groups))
        # A manual run without a version keeps the group of the nightly run.
        self.assertEqual(group_of(""), group_of(None))


if __name__ == "__main__":
    unittest.main()

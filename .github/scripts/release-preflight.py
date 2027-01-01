#!/usr/bin/env python3
"""Decide whether the checked-out commit should be tagged as a release.

tag-release.yml runs this before it asks for approval. Exits 0 with the output
`tag=vX.Y.Z` if the commit can be released, and with an empty `tag` if a push
has nothing to release. Exits 1 if the release would be wrong or unapproved:
the tag exists already, the environment asks nobody, or CI did not pass on
exactly this commit.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import time

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
ENVIRONMENT = "release"
# The checks that the ruleset of `main` requires, by their names in ci-checks.yml.
REQUIRED_CHECKS = (
    "classify changes",
    "scripts, docs drift, and helm lint",
    "rust fmt, clippy, and tests",
    "cargo deny advisories",
)
POLL_SECONDS = 30
MAX_POLLS = 100


class Refused(Exception):
    """The commit must not be released."""


def gh_api(path: str) -> dict | list:
    command = ["gh", "api", path]
    return json.loads(subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout)


def chart_version(chart: str) -> str:
    match = re.search(r'^version: "?([^"\s]+)"?\s*$', chart, re.M)
    if match is None:
        raise Refused("deploy/helm/Chart.yaml has no version")
    return match.group(1)


def release_notes(version: str) -> str:
    path = os.path.join(SCRIPTS_DIR, "extract-release-notes.py")
    spec = importlib.util.spec_from_file_location("extract_release_notes", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with open(os.path.join(REPO_ROOT, "CHANGELOG.md"), encoding="utf-8") as changelog:
        try:
            return module.extract_release_notes(changelog.read(), version)
        except ValueError as error:
            raise Refused(str(error)) from error


def tag_exists(repo: str, tag: str, api=gh_api) -> bool:
    # This lists every tag that starts with `tag`.
    refs = api(f"repos/{repo}/git/matching-refs/tags/{tag}")
    return any(ref["ref"] == f"refs/tags/{tag}" for ref in refs)


def require_approval(repo: str, api=gh_api) -> None:
    """A job that names a missing environment creates it without any protection."""
    try:
        environment = api(f"repos/{repo}/environments/{ENVIRONMENT}")
    except subprocess.CalledProcessError as error:
        raise Refused(f"cannot read the environment `{ENVIRONMENT}`; does it exist?") from error
    rules = environment.get("protection_rules") or []
    if not any(rule["type"] == "required_reviewers" and rule.get("reviewers") for rule in rules):
        raise Refused(f"the environment `{ENVIRONMENT}` has no required reviewer")
    if environment.get("can_admins_bypass"):
        raise Refused(f"administrators can bypass the rules of the environment `{ENVIRONMENT}`")


def pending_checks(runs: list[dict]) -> list[str]:
    """Return the required checks that have no result yet. Raises if one did not pass."""
    pending = []
    for name in REQUIRED_CHECKS:
        named = [run for run in runs if run["name"] == name and run["app"]["slug"] == "github-actions"]
        newest = max(named, key=lambda run: run["id"], default=None)
        if newest is None or newest["status"] != "completed":
            pending.append(name)
        elif newest["conclusion"] == "skipped":
            raise Refused(f"the check `{name}` was skipped; run ci-checks on main by hand, then this workflow again")
        elif newest["conclusion"] != "success":
            raise Refused(f"the check `{name}` ended with `{newest['conclusion']}`")
    return pending


def wait_for_checks(repo: str, sha: str, api=gh_api, sleep=time.sleep) -> None:
    for poll in range(MAX_POLLS):
        if poll:
            sleep(POLL_SECONDS)
        runs: list[dict] = []
        page = 1
        while batch := api(f"repos/{repo}/commits/{sha}/check-runs?per_page=100&page={page}")["check_runs"]:
            runs += batch
            page += 1
        pending = pending_checks(runs)
        if not pending:
            return
        print("waiting for: " + ", ".join(pending), flush=True)
    raise Refused("these checks have no result: " + ", ".join(pending))


def preflight(repo: str, sha: str, event: str, version: str, api=gh_api, sleep=time.sleep) -> str | None:
    """Return the tag to create, or None if this push has nothing to release."""
    tag = f"v{version}"
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        reason = f"`{version}` is not a release version"
    elif tag_exists(repo, tag, api):
        reason = f"the tag `{tag}` exists already"
    else:
        require_approval(repo, api)
        wait_for_checks(repo, sha, api, sleep)
        return tag
    if event != "push":
        raise Refused(reason)
    print(f"Nothing to release: {reason}.")
    return None


def append(variable: str, text: str) -> None:
    with open(os.environ[variable], "a", encoding="utf-8") as file:
        file.write(text)


def main() -> int:
    repo, sha = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    try:
        with open(os.path.join(REPO_ROOT, "deploy", "helm", "Chart.yaml"), encoding="utf-8") as chart:
            version = chart_version(chart.read())
        tag = preflight(repo, sha, os.environ["GITHUB_EVENT_NAME"], version)
        notes = release_notes(version) if tag else ""
    except Refused as error:
        print(f"::error::{error}")
        append("GITHUB_STEP_SUMMARY", f"**Not released:** {error}.\n")
        return 1
    append("GITHUB_OUTPUT", f"tag={tag or ''}\n")
    if tag:
        commit = f"[`{sha[:12]}`](https://github.com/{repo}/commit/{sha})"
        append("GITHUB_STEP_SUMMARY", f"## Release {tag}\n\nCommit {commit}. All required checks passed.\n\n{notes}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

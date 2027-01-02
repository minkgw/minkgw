#!/usr/bin/env python3
"""Publish the security advisories that the notes of a release link to.

Usage: publish-advisory.py check|publish

`check` runs before the approval. It reads VERSION and sets the output
`advisories` to the GHSA IDs that are not published yet, which can be none.
`publish` runs after it, and publishes the drafts in ADVISORIES if all of them
name VERSION as the fixed version. Nothing of a draft is printed, because the
log is public.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
ENVIRONMENT = "advisory"

spec = importlib.util.spec_from_file_location("release_preflight", os.path.join(SCRIPTS_DIR, "release-preflight.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
Refused = release.Refused


def linked_advisories(repo: str, notes: str) -> list[str]:
    """Return the advisories of `repo` that the notes link to, each once."""
    link = rf"https://github\.com/{re.escape(repo)}/security/advisories/(GHSA(?:-[0-9a-z]{{4}}){{3}})\b"
    return list(dict.fromkeys(re.findall(link, notes)))


def unpublished(repo: str, version: str, api=release.gh_api) -> list[str]:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise Refused(f"`{version}` is not a release version")
    try:
        notes = api(f"repos/{repo}/releases/tags/v{version}")["body"] or ""
    except subprocess.CalledProcessError as error:
        raise Refused(f"cannot read the release `v{version}`; is it published?") from error
    linked = linked_advisories(repo, notes)
    if not linked:
        return []
    # A draft cannot be read without the App, so this lists the published ones.
    published = api(f"repos/{repo}/security-advisories?state=published&per_page=100")
    return [ident for ident in linked if ident not in {advisory["ghsa_id"] for advisory in published}]


def set_state_published(path: str) -> dict:
    command = ["gh", "api", "--method", "PATCH", path, "-f", "state=published"]
    return json.loads(subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout)


def publish(repo: str, version: str, idents: list[str], api=release.gh_api, patch=set_state_published) -> None:
    """Check every draft before the first one is published."""
    drafts = []
    for ident in idents:
        path = f"repos/{repo}/security-advisories/{ident}"
        try:
            advisory = api(path)
        except subprocess.CalledProcessError as error:
            raise Refused(f"cannot read {ident}") from error
        if advisory["state"] == "published":
            continue
        if advisory["state"] != "draft":
            raise Refused(f"{ident} is not a draft, its state is `{advisory['state']}`")
        fixed = {product["patched_versions"] for product in advisory["vulnerabilities"] or []}
        if fixed != {version}:
            raise Refused(f"{ident} does not name {version} as the only fixed version")
        drafts.append((ident, path))
    for ident, path in drafts:
        try:
            state = patch(path)["state"]
        except subprocess.CalledProcessError as error:
            raise Refused(f"GitHub refused to publish {ident}") from error
        if state != "published":
            raise Refused(f"{ident} is still not published, its state is `{state}`")


def main(argv: list[str]) -> int:
    repo, version = os.environ["GITHUB_REPOSITORY"], os.environ["VERSION"]
    try:
        if argv == ["check"]:
            idents = unpublished(repo, version)
            if idents:
                release.require_approval(repo, ENVIRONMENT)
            release.append("GITHUB_OUTPUT", f"advisories={' '.join(idents)}\n")
            heading = f"Advisories to publish for v{version}" if idents else f"v{version} has no advisory to publish"
        elif argv == ["publish"]:
            idents = os.environ["ADVISORIES"].split()
            publish(repo, version, idents)
            heading = f"Published for v{version}"
        else:
            print("usage: publish-advisory.py check|publish", file=sys.stderr)
            return 2
    except Refused as error:
        print(f"::error::{error}")
        release.append("GITHUB_STEP_SUMMARY", f"**Not published:** {error}.\n")
        return 1
    links = [f"- [{ident}](https://github.com/{repo}/security/advisories/{ident})\n" for ident in idents]
    release.append("GITHUB_STEP_SUMMARY", f"## {heading}\n\n{''.join(links)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Delete old CI builds from the project's GHCR packages.

Usage: delete-ci-versions.py PACKAGE...

A package version is deleted only if it has at least one tag, every tag is a CI
tag (`ci-<12 hex>` or `0.0.0-ci-<12 hex>`), and it is older than RETENTION_DAYS.
Untagged versions are kept, because the per-architecture images of a release
have no tag. Without DELETE=true the versions are only listed.
"""
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.parse

ORG = "minkgw"
CI_TAG = re.compile(r"(0\.0\.0-)?ci-[0-9a-f]{12}")


def expired(versions: list[dict], cutoff: datetime.datetime) -> list[dict]:
    """Return the versions that only CI uses and that are older than `cutoff`."""
    result = []
    for version in versions:
        tags = version["metadata"]["container"]["tags"]
        # `updated_at` changes when a tag moves to the version.
        updated = datetime.datetime.fromisoformat(version["updated_at"])
        if tags and all(CI_TAG.fullmatch(tag) for tag in tags) and updated < cutoff:
            result.append(version)
    return result


def gh_api(*args: str) -> str:
    return subprocess.run(["gh", "api", *args], check=True, stdout=subprocess.PIPE, text=True).stdout


def list_versions(path: str, api=gh_api) -> list[dict]:
    versions: list[dict] = []
    page = 1
    while batch := json.loads(api(f"{path}?per_page=100&page={page}")):
        versions += batch
        page += 1
    return versions


def main(packages: list[str], api=gh_api) -> int:
    if not packages:
        print(__doc__, file=sys.stderr)
        return 2
    days = int(os.environ["RETENTION_DAYS"])
    delete = os.environ.get("DELETE") == "true"
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    failed = 0
    for package in packages:
        path = f"/orgs/{ORG}/packages/container/{urllib.parse.quote(package, safe='')}/versions"
        versions = list_versions(path, api)
        old = expired(versions, cutoff)
        print(f"{package}: {len(versions)} versions, {len(old)} CI versions older than {days} days")
        for version in old:
            tags = ", ".join(version["metadata"]["container"]["tags"])
            print(f"  {'delete' if delete else 'would delete'} {tags}")
            if delete:
                try:
                    api("--method", "DELETE", f"{path}/{version['id']}")
                except subprocess.CalledProcessError as error:
                    print(f"  failed to delete {tags}: {error}", file=sys.stderr)
                    failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

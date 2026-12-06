#!/usr/bin/env python3
"""Resolve execution mode and artifact versions for the conformance workflow.

Reads GitHub Actions context from environment variables and writes step outputs
to $GITHUB_OUTPUT (or stdout when GITHUB_OUTPUT is unset).

Modes:
  - release: workflow_dispatch with an exact SemVer chart_version input; skips
    CI builds/pushes and tests the published GHCR OCI chart and images.
  - ghcr:    same-repo PR, main dispatch (empty chart_version), or schedule;
    builds and pushes per-commit CI images (ci-<sha>) and OCI chart
    (0.0.0-ci-<sha>) to GHCR, then installs unauthenticated on k3s.
  - local:   fork PR (pull_request where head repo != base repo); skips GHCR
    pushes because fork tokens are read-only, builds and imports images locally
    into k3s, and installs the locally packaged Helm chart.
"""
import os
import re
import sys
from dataclasses import dataclass

# Exact SemVer 2.0 (MAJOR.MINOR.PATCH with optional prerelease, no '+' build
# metadata because OCI tags disallow '+'). Rejects leading zeros in numeric
# identifiers and rejects partial versions such as "0.4".
EXACT_SEMVER_OCI_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)

HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{12,40}$")

# ExternalAuth (GEP-5224 / GEP-1494, schema 3.0.0) landed after v0.4.2; historical
# release runs prior to 0.4.3 run only the Gateway API conformance suite.
MIN_EXTERNAL_AUTH_RELEASE = (0, 4, 3)


def release_supports_external_auth(version: str) -> bool:
    """Return True when a published SemVer release is at least MIN_EXTERNAL_AUTH_RELEASE."""
    normalized = version[1:] if version.startswith("v") else version
    match = EXACT_SEMVER_OCI_RE.match(normalized)
    if not match:
        raise ValueError(f"Invalid SemVer version {version!r}")
    core = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    return core >= MIN_EXTERNAL_AUTH_RELEASE


@dataclass(frozen=True)
class Target:
    should_run: bool
    run_ext_authz_e2e: bool
    mode: str
    publish: bool
    chart_version: str
    image_tag: str
    impl_version: str
    reason: str

    def to_github_outputs(self) -> str:
        return (
            f"should_run={'true' if self.should_run else 'false'}\n"
            f"run_ext_authz_e2e={'true' if self.run_ext_authz_e2e else 'false'}\n"
            f"mode={self.mode}\n"
            f"publish={'true' if self.publish else 'false'}\n"
            f"chart_version={self.chart_version}\n"
            f"image_tag={self.image_tag}\n"
            f"impl_version={self.impl_version}\n"
        )


def resolve_target(
    *,
    event_name: str,
    chart_version_input: str,
    github_sha: str,
    repository: str,
    head_repo: str = "",
    last_full_sha: str = "",
) -> Target:
    """Resolve conformance target mode and versions, raising ValueError on bad input."""
    # Check emptiness BEFORE stripping an optional 'v' prefix so invalid inputs
    # such as "v" or whitespace fail instead of silently triggering a CI publish.
    if event_name == "workflow_dispatch" and chart_version_input != "":
        normalized = (
            chart_version_input[1:]
            if chart_version_input.startswith("v")
            else chart_version_input
        )
        if not EXACT_SEMVER_OCI_RE.match(normalized):
            raise ValueError(
                f"Invalid chart_version input {chart_version_input!r}: "
                "must be an exact SemVer version (e.g. 0.4.1 or v0.4.1)"
            )
        supports_ext_authz = release_supports_external_auth(normalized)
        reason = f"Testing published GHCR chart version {normalized}; skipping CI build/push."
        if not supports_ext_authz:
            reason += " Skipping ext-authz e2e smoke because release predates 0.4.3 ExternalAuth support."
        return Target(
            should_run=True,
            run_ext_authz_e2e=supports_ext_authz,
            mode="release",
            publish=False,
            chart_version=normalized,
            image_tag=normalized,
            impl_version=normalized,
            reason=reason,
        )

    if not HEX_SHA_RE.match(github_sha):
        raise ValueError(f"Invalid GITHUB_SHA {github_sha!r}: expected 12-40 hex characters")

    short_sha = github_sha[:12]

    if event_name == "pull_request" and (not head_repo or head_repo != repository):
        return Target(
            should_run=True,
            run_ext_authz_e2e=True,
            mode="local",
            publish=False,
            chart_version=f"0.0.0-ci-{short_sha}",
            image_tag="ci",
            impl_version=github_sha,
            reason=(
                f"Fork pull request ({head_repo or '<deleted>'} -> {repository}); "
                "using read-only local k3s import and local packaged chart."
            ),
        )

    if event_name == "schedule":
        if last_full_sha and last_full_sha == github_sha:
            return Target(
                should_run=False,
                run_ext_authz_e2e=False,
                mode="ghcr",
                publish=False,
                chart_version=f"0.0.0-ci-{short_sha}",
                image_tag=f"ci-{short_sha}",
                impl_version=github_sha,
                reason="main has not advanced since the last verified full conformance run; skipping.",
            )
        return Target(
            should_run=True,
            run_ext_authz_e2e=True,
            mode="ghcr",
            publish=True,
            chart_version=f"0.0.0-ci-{short_sha}",
            image_tag=f"ci-{short_sha}",
            impl_version=github_sha,
            reason="main advanced (or no prior full passing run); building and testing via GHCR.",
        )

    return Target(
        should_run=True,
        run_ext_authz_e2e=True,
        mode="ghcr",
        publish=True,
        chart_version=f"0.0.0-ci-{short_sha}",
        image_tag=f"ci-{short_sha}",
        impl_version=github_sha,
        reason=f"Trigger ({event_name}); building and testing ci-{short_sha} via GHCR.",
    )


def main() -> int:
    try:
        target = resolve_target(
            event_name=os.environ["EVENT_NAME"],
            chart_version_input=os.environ.get("CHART_VERSION_INPUT", ""),
            github_sha=os.environ["GITHUB_SHA"],
            repository=os.environ["GITHUB_REPOSITORY"],
            head_repo=os.environ.get("HEAD_REPO", ""),
            last_full_sha=os.environ.get("LAST_FULL_SHA", ""),
        )
    except (KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(target.reason)
    outputs = target.to_github_outputs()
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(outputs)
    else:
        sys.stdout.write(outputs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

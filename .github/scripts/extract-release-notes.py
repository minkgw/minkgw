#!/usr/bin/env python3
"""Extract release notes for a given version from CHANGELOG.md."""

from __future__ import annotations

import argparse
import os
import re
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
DEFAULT_CHANGELOG = os.path.join(REPO_ROOT, "CHANGELOG.md")

RELEASE_HEADING_RE = re.compile(r"^## \[([^\]]+)\](.*)$")
ANY_H2_HEADING_RE = re.compile(r"^##\s+")
FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")


def normalize_version(raw: str) -> str:
    """Validate and normalize a version string by stripping at most one leading 'v'."""
    if not raw or any(ch.isspace() for ch in raw):
        raise ValueError(f"invalid version {raw!r}: must be non-empty without whitespace")
    normalized = raw[1:] if raw.startswith("v") else raw
    if not normalized:
        raise ValueError(f"invalid version {raw!r}: empty after stripping leading 'v'")
    return normalized


def _parse_fence_open(line: str) -> tuple[str, int] | None:
    match = FENCE_OPEN_RE.match(line)
    if match is None:
        return None
    fence, info = match.group(1), match.group(2)
    fence_char = fence[0]
    if fence_char == "`" and "`" in info:
        return None
    return fence_char, len(fence)


def _is_fence_close(line: str, fence_char: str, fence_len: int) -> bool:
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return False
    stripped = stripped.rstrip()
    return len(stripped) >= fence_len and set(stripped) == {fence_char}


def extract_release_notes(changelog_text: str, version: str) -> str:
    """Extract the markdown body for `## [<version>]` from `changelog_text`."""
    target = normalize_version(version)
    captured: list[str] = []
    matches = 0
    capturing = False
    active_fence: tuple[str, int] | None = None

    for line in changelog_text.splitlines():
        if active_fence is not None:
            if capturing:
                captured.append(line)
            if _is_fence_close(line, active_fence[0], active_fence[1]):
                active_fence = None
            continue

        fence_open = _parse_fence_open(line)
        if fence_open is not None:
            active_fence = fence_open
            if capturing:
                captured.append(line)
            continue

        heading = RELEASE_HEADING_RE.match(line)
        if heading is not None:
            if capturing:
                capturing = False
            if heading.group(1) == target:
                matches += 1
                if matches > 1:
                    raise ValueError(f"duplicate CHANGELOG.md heading for version {target!r}")
                capturing = True
            continue

        if ANY_H2_HEADING_RE.match(line):
            if capturing:
                capturing = False
            continue

        if capturing:
            captured.append(line)

    if matches == 0:
        raise ValueError(f"version heading ## [{target}] not found in CHANGELOG.md")

    while captured and not captured[0].strip():
        captured.pop(0)
    while captured and not captured[-1].strip():
        captured.pop()

    if not captured:
        raise ValueError(f"release notes section ## [{target}] is empty")

    return "\n".join(captured)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract release notes for a version from CHANGELOG.md.")
    parser.add_argument("version", help="Release version (e.g. 0.5.0 or v0.5.0)")
    parser.add_argument("--changelog", default=DEFAULT_CHANGELOG, help="Path to CHANGELOG.md")
    args = parser.parse_args(argv)

    try:
        with open(args.changelog, encoding="utf-8") as fh:
            changelog_text = fh.read()
        notes = extract_release_notes(changelog_text, args.version)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    sys.stdout.write(notes + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

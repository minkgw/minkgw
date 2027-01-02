#!/usr/bin/env bash
# Prints `true` if the tag $1 is the highest vX.Y.Z tag of the checkout, otherwise `false`.
# A release from a release-X.Y branch must not move `latest` back to an older version.
set -euo pipefail

highest="$(git tag --list | { grep -xE 'v[0-9]+\.[0-9]+\.[0-9]+' || true; } | sort -V | tail -n 1)"
if [ "$1" = "$highest" ]; then echo true; else echo false; fi

#!/usr/bin/env bash
# Fails if the checked-out commit is not on main or a release-X.Y branch of origin.
# Anyone who may push a tag could release a commit that nobody has reviewed.
set -euo pipefail

branches="$(git for-each-ref --contains HEAD --format '%(refname:strip=3)' refs/remotes/origin \
  | grep -xE 'main|release-[0-9]+\.[0-9]+' || true)"
if [ -z "$branches" ]; then
  echo "$(git rev-parse HEAD) is not on main or a release-X.Y branch" >&2
  exit 1
fi
echo "The commit is on" $branches

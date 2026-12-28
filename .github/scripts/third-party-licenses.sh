#!/usr/bin/env bash
# Write the license texts of all crates that the release binaries contain.
# Needs cargo-about. Fails if a crate's license is not listed in about.toml.
#
# Usage: third-party-licenses.sh <output-file>
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <output-file>" >&2
  exit 2
fi

cargo about generate --locked --fail --output-file "$1" about.hbs
echo "$1: $(grep -c '^=\{70,\}$' "$1") license texts"

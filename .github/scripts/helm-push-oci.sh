#!/usr/bin/env bash
# Push a packaged Helm chart tarball to an OCI registry with retries to absorb
# GHCR eventual-consistency 404s when Helm immediately tags a newly pushed
# manifest (helm/helm#31348).
#
# In a GitHub Actions step, sets the output `digest` to the digest of the pushed
# chart.
#
# Usage: helm-push-oci.sh <chart-tgz> <oci-destination> [max-attempts] [delay-seconds]
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  echo "Usage: $0 <chart-tgz> <oci-destination> [max-attempts] [delay-seconds]" >&2
  exit 2
fi

chart_tgz="$1"
oci_dest="$2"
max_attempts="${3:-5}"
delay_seconds="${4:-5}"

if ! [[ "$max_attempts" =~ ^[1-9][0-9]*$ ]]; then
  echo "Invalid max-attempts: ${max_attempts} (expected positive integer)" >&2
  exit 2
fi
if ! [[ "$delay_seconds" =~ ^[0-9]+$ ]]; then
  echo "Invalid delay-seconds: ${delay_seconds} (expected non-negative integer)" >&2
  exit 2
fi

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

for attempt in $(seq 1 "$max_attempts"); do
  if helm push "$chart_tgz" "$oci_dest" 2>&1 | tee "$log"; then
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
      digest="$(sed -n 's/^Digest: \(sha256:[0-9a-f]\{64\}\)$/\1/p' "$log")"
      [ -n "$digest" ] || { echo "helm push printed no digest" >&2; exit 1; }
      echo "digest=$digest" >> "$GITHUB_OUTPUT"
    fi
    exit 0
  fi
  if [ "$attempt" -eq "$max_attempts" ]; then
    exit 1
  fi
  echo "helm push attempt ${attempt}/${max_attempts} failed; retrying in ${delay_seconds}s..." >&2
  sleep "$delay_seconds"
done
exit 1

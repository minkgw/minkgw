#!/usr/bin/env bash
# Push a packaged Helm chart tarball to an OCI registry with retries to absorb
# GHCR eventual-consistency 404s when Helm immediately tags a newly pushed
# manifest (helm/helm#31348).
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

for attempt in $(seq 1 "$max_attempts"); do
  if helm push "$chart_tgz" "$oci_dest"; then
    exit 0
  fi
  if [ "$attempt" -eq "$max_attempts" ]; then
    exit 1
  fi
  echo "helm push attempt ${attempt}/${max_attempts} failed; retrying in ${delay_seconds}s..." >&2
  sleep "$delay_seconds"
done

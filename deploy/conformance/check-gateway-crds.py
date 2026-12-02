#!/usr/bin/env python3
"""Verify installed Gateway API CRDs match the expected bundle version and channel.

Reads `kubectl get crd -o json` from stdin and exits:
  - 0: every expected Gateway API CRD for the experimental bundle is present AND
       every installed CRD carrying `gateway.networking.k8s.io/bundle-version` or
       `gateway.networking.k8s.io/channel` (as well as every expected CRD) has
       the exact expected version and channel.
  - 1: one or more expected CRDs are missing or have a mismatched version/channel.
  - 2: invalid JSON or malformed CRD list payload (missing `items` array).

Mirrors the cluster-wide check performed by the upstream Gateway API conformance
suite (`getAPIVersionAndChannel`), catching mixed versions (e.g. a leftover v1.6.3
CRD from k3s's bundled `gateway-api-crd` addon) and standard-vs-experimental
channel drift before `make gateway-api-crds` shortcuts or reports success.
"""
from __future__ import annotations

import argparse
import json
import sys

VERSION_ANNOTATION = "gateway.networking.k8s.io/bundle-version"
CHANNEL_ANNOTATION = "gateway.networking.k8s.io/channel"

EXPECTED_CRDS: tuple[str, ...] = (
    "backendtlspolicies.gateway.networking.k8s.io",
    "gatewayclasses.gateway.networking.k8s.io",
    "gateways.gateway.networking.k8s.io",
    "grpcroutes.gateway.networking.k8s.io",
    "httproutes.gateway.networking.k8s.io",
    "listenersets.gateway.networking.k8s.io",
    "referencegrants.gateway.networking.k8s.io",
    "tcproutes.gateway.networking.k8s.io",
    "tlsroutes.gateway.networking.k8s.io",
    "udproutes.gateway.networking.k8s.io",
    "xbackends.gateway.networking.x-k8s.io",
    "xbackendtrafficpolicies.gateway.networking.x-k8s.io",
    "xmeshes.gateway.networking.x-k8s.io",
    "xtelemetrypolicies.gateway.networking.x-k8s.io",
)


def check_crds(
    crd_list: dict,
    expected_version: str,
    expected_channel: str,
) -> list[str]:
    """Return human-readable mismatch diagnostics (empty list means clean match)."""
    items = crd_list.get("items")
    if not isinstance(items, list):
        return ["invalid CRD list JSON: missing 'items' array"]

    by_name: dict[str, dict] = {}
    for item in items:
        if isinstance(item, dict):
            name = (item.get("metadata") or {}).get("name")
            if isinstance(name, str) and name:
                by_name[name] = item

    missing = [name for name in EXPECTED_CRDS if name not in by_name]
    mismatched: list[str] = []

    expected_set = set(EXPECTED_CRDS)
    for name in sorted(by_name):
        annotations = (by_name[name].get("metadata") or {}).get("annotations") or {}
        ver = annotations.get(VERSION_ANNOTATION)
        ch = annotations.get(CHANNEL_ANNOTATION)
        is_gateway_crd = name in expected_set or ver is not None or ch is not None
        if not is_gateway_crd:
            continue
        if ver != expected_version or ch != expected_channel:
            mismatched.append(
                f"{name} (bundle-version={ver or '<missing>'}, channel={ch or '<missing>'})"
            )

    errors: list[str] = []
    if missing:
        errors.append(
            f"missing {len(missing)} expected Gateway API CRD(s): {', '.join(missing)}"
        )
    if mismatched:
        errors.append(
            f"{len(mismatched)} Gateway API CRD(s) do not match "
            f"{expected_version} ({expected_channel}): {', '.join(mismatched)}"
        )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--expected-channel", default="experimental")
    args = parser.parse_args(argv)

    raw = sys.stdin.read()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"error: failed to parse kubectl CRD JSON: {exc}", file=sys.stderr)
        return 2

    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        print("error: invalid CRD list JSON: missing 'items' array", file=sys.stderr)
        return 2

    errors = check_crds(data, args.expected_version, args.expected_channel)
    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

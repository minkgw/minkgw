#!/usr/bin/env python3
"""Verify installed Gateway API CRDs match the expected bundle version and channel.

Reads `kubectl get crd -o json` from stdin (or validates the bundle pair alone
with `--validate-bundle`) and exits:
  - 0: every expected Gateway API CRD for the bundle is present AND every
       installed CRD carrying `gateway.networking.k8s.io/bundle-version` or
       `gateway.networking.k8s.io/channel` (as well as every expected CRD) has
       the exact expected version and channel (or `--validate-bundle` matched).
  - 1: one or more expected CRDs are missing, or any expected or annotated
       Gateway API CRD (including stale CRDs from older bundles) has a
       mismatched version/channel.
  - 2: CLI usage errors (missing/invalid flags), invalid JSON, malformed CRD
       list payload, unsupported `(version, channel)` bundle pair, or any
       unexpected runtime error.

Mirrors the cluster-wide check performed by the upstream Gateway API conformance
suite (`getAPIVersionAndChannel`), catching mixed versions (e.g. a leftover v1.6.3
CRD from k3s's bundled `gateway-api-crd` addon) and standard-vs-experimental
channel drift before `make gateway-api-crds` shortcuts or reports success.
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback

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

EXPECTED_CRDS_BY_BUNDLE: dict[tuple[str, str], tuple[str, ...]] = {
    ("v1.7.0", "experimental"): EXPECTED_CRDS,
}


def expected_crds_for(expected_version: str, expected_channel: str) -> tuple[str, ...]:
    """Return the pinned CRD inventory for `(expected_version, expected_channel)` or raise ValueError."""
    key = (expected_version, expected_channel)
    if key not in EXPECTED_CRDS_BY_BUNDLE:
        supported = ", ".join(f"{v} ({c})" for v, c in sorted(EXPECTED_CRDS_BY_BUNDLE))
        raise ValueError(
            f"unsupported Gateway API bundle {expected_version} ({expected_channel}); "
            f"supported: {supported}"
        )
    return EXPECTED_CRDS_BY_BUNDLE[key]


def check_crds(
    crd_list: object,
    expected_version: str,
    expected_channel: str,
) -> list[str]:
    """Return human-readable mismatch diagnostics (empty list means clean match).

    Raises ValueError on unsupported `(expected_version, expected_channel)` pairs
    or malformed `kubectl get crd -o json` payloads.
    """
    expected = expected_crds_for(expected_version, expected_channel)

    if not isinstance(crd_list, dict):
        raise ValueError("invalid CRD list JSON: top-level value must be an object")
    items = crd_list.get("items")
    if not isinstance(items, list):
        raise ValueError("invalid CRD list JSON: missing 'items' array")

    by_name: dict[str, dict] = {}
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"invalid CRD list JSON: items[{idx}] must be an object")
        metadata = item.get("metadata")
        if metadata is None:
            metadata = {}
        elif not isinstance(metadata, dict):
            raise ValueError(f"invalid CRD list JSON: items[{idx}].metadata must be an object")
        annotations = metadata.get("annotations")
        if annotations is not None and not isinstance(annotations, dict):
            raise ValueError(
                f"invalid CRD list JSON: items[{idx}].metadata.annotations must be an object"
            )
        name = metadata.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError(
                f"invalid CRD list JSON: items[{idx}].metadata.name must be a non-empty string"
            )
        by_name[name] = annotations or {}

    missing = [name for name in expected if name not in by_name]
    mismatched: list[str] = []

    expected_set = set(expected)
    for name in sorted(by_name):
        annotations = by_name[name]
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
    parser.add_argument("--expected-channel", required=True)
    parser.add_argument(
        "--validate-bundle",
        action="store_true",
        help="Validate (expected-version, expected-channel) without reading stdin",
    )
    args = parser.parse_args(argv)

    try:
        expected_crds_for(args.expected_version, args.expected_channel)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.validate_bundle:
        return 0

    try:
        raw = sys.stdin.read()
        data = json.loads(raw)
        errors = check_crds(data, args.expected_version, args.expected_channel)
    except (json.JSONDecodeError, RecursionError) as exc:
        print(f"error: failed to parse kubectl CRD JSON: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception:
        traceback.print_exc(file=sys.stderr)
        return 2

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

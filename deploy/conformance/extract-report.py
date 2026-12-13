#!/usr/bin/env python3
"""Extract and verify the conformance report and exit status from an in-cluster run log."""
import argparse
import json
import re
import subprocess
import sys

EXPECTED_GATEWAY_API_VERSION = "v1.7.0"
EXPECTED_GATEWAY_API_CHANNEL = "experimental"

# Pinned Gateway API v1.7.0 profile expectations: (min_core_passed, min_extended_passed).
EXPECTED_PROFILES = {
    "GATEWAY-HTTP": (40, 64),
    "GATEWAY-GRPC": (17, 13),
    "GATEWAY-TLS": (21, 18),
    "GATEWAY-TCP": (20, 11),
    "GATEWAY-UDP": (21, 11),
}

# Pinned distinct direct-child `TestConformance/<case>` cases for v1.7.0 across all 5 profiles.
EXPECTED_CASES = frozenset({
    "BackendTLSPolicy",
    "BackendTLSPolicyConflictResolution",
    "BackendTLSPolicyGRPCRoute",
    "BackendTLSPolicyInvalidCACertificateRef",
    "BackendTLSPolicyInvalidKind",
    "BackendTLSPolicyObservedGenerationBump",
    "BackendTLSPolicyPreserveForeignStatus",
    "BackendTLSPolicySANValidation",
    "BackendTLSPolicyTLSRouteTerminate",
    "GRPCExactMethodMatching",
    "GRPCRouteHeaderMatching",
    "GRPCRouteListenerHostnameMatching",
    "GRPCRouteMultipleGateways",
    "GRPCRouteMultipleRoutesAttachmentSameHostnameIntersection",
    "GRPCRouteNamedRule",
    "GRPCRouteRequestHeaderModifier",
    "GRPCRouteWeight",
    "GatewayClassObservedGenerationBump",
    "GatewayFrontendClientCertificateValidation",
    "GatewayFrontendClientCertificateValidationInsecureFallback",
    "GatewayFrontendInvalidDefaultClientCertificateValidation",
    "GatewayHTTPListenerIsolation",
    "GatewayInfrastructureMetadata",
    "GatewayInvalidFrontendClientCertificateValidation",
    "GatewayInvalidParametersRef",
    "GatewayInvalidRouteKind",
    "GatewayInvalidTLSBackendConfiguration",
    "GatewayInvalidTLSConfiguration",
    "GatewayListenerUnsupportedProtocol",
    "GatewayModifyListeners",
    "GatewayNameMaximumLength",
    "GatewayObservedGenerationBump",
    "GatewayOptionalAddressValue",
    "GatewayPreserveForeignConditions",
    "GatewaySecretInvalidReferenceGrant",
    "GatewaySecretMissingReferenceGrant",
    "GatewaySecretReferenceGrantAllInNamespace",
    "GatewaySecretReferenceGrantSpecific",
    "GatewayStaticAddresses",
    "GatewayTLSBackendClientCertificate",
    "GatewayWithAttachedRoutes",
    "GatewayWithAttachedRoutesWithPort8080",
    "HTTPRoute303Redirect",
    "HTTPRoute307Redirect",
    "HTTPRoute308Redirect",
    "HTTPRouteBackendProtocolH2C",
    "HTTPRouteBackendProtocolWebSocket",
    "HTTPRouteBackendRequestHeaderModifier",
    "HTTPRouteBackendURLRewrite",
    "HTTPRouteCORS",
    "HTTPRouteCrossNamespace",
    "HTTPRouteDisallowedKind",
    "HTTPRouteExactPathMatching",
    "HTTPRouteHTTPSListener",
    "HTTPRouteHTTPSListenerDetectMisdirectedRequests",
    "HTTPRouteHeaderMatching",
    "HTTPRouteHostnameIntersection",
    "HTTPRouteInvalidBackendRefUnknownKind",
    "HTTPRouteInvalidCrossNamespaceBackendRef",
    "HTTPRouteInvalidCrossNamespaceParentRef",
    "HTTPRouteInvalidNonExistentBackendRef",
    "HTTPRouteInvalidParentRefNotMatchingListenerPort",
    "HTTPRouteInvalidParentRefNotMatchingSectionName",
    "HTTPRouteInvalidParentRefSectionNameNotMatchingPort",
    "HTTPRouteInvalidReferenceGrant",
    "HTTPRouteListenerHostnameMatching",
    "HTTPRouteListenerPortMatching",
    "HTTPRouteMatching",
    "HTTPRouteMatchingAcrossRoutes",
    "HTTPRouteMethodMatching",
    "HTTPRouteMultipleGateways",
    "HTTPRouteMultipleRoutesAttachmentSameHostnameIntersection",
    "HTTPRouteNamedRule",
    "HTTPRouteNoBackendRefs",
    "HTTPRouteObservedGenerationBump",
    "HTTPRoutePartiallyInvalidViaInvalidReferenceGrant",
    "HTTPRoutePathMatchOrder",
    "HTTPRoutePreserveForeignStatus",
    "HTTPRouteQueryParamMatching",
    "HTTPRouteRedirectHostAndStatus",
    "HTTPRouteRedirectPath",
    "HTTPRouteRedirectPort",
    "HTTPRouteRedirectPortAndScheme",
    "HTTPRouteRedirectScheme",
    "HTTPRouteReferenceGrant",
    "HTTPRouteRequestHeaderModifier",
    "HTTPRouteRequestHeaderModifierBackendWeights",
    "HTTPRouteRequestMirror",
    "HTTPRouteRequestMultipleMirrors",
    "HTTPRouteRequestPercentageMirror",
    "HTTPRouteResponseHeaderModifier",
    "HTTPRouteRetry",
    "HTTPRouteRetryConnectionError",
    "HTTPRouteRetryWithBackendTimeout",
    "HTTPRouteRetryWithRequestTimeout",
    "HTTPRouteRewriteHost",
    "HTTPRouteRewritePath",
    "HTTPRouteRuleOrder",
    "HTTPRouteServiceTypes",
    "HTTPRouteSimpleSameNamespace",
    "HTTPRouteTimeoutBackendRequest",
    "HTTPRouteTimeoutRequest",
    "HTTPRouteWeight",
    "ListenerSetAllowedNamespaceNone",
    "ListenerSetAllowedNamespaceSame",
    "ListenerSetAllowedNamespaceSelector",
    "ListenerSetAllowedRoutesNamespaces",
    "ListenerSetAllowedRoutesSupportedKinds",
    "ListenerSetDefaultNotAllowed",
    "ListenerSetDualParentRefIndependence",
    "ListenerSetGatewayParentSectionNameNotFound",
    "ListenerSetHTTPRouting",
    "ListenerSetHostnameConflict",
    "ListenerSetProtocolConflict",
    "ListenerSetReferenceGrant",
    "ListenerSetRouteStatusScopedToParentRef",
    "TCPRouteInvalidBackendRefNonexistent",
    "TCPRouteInvalidCrossNamespaceBackendRef",
    "TCPRouteInvalidNonTCPListener",
    "TCPRouteMultipleRoutesAttachment",
    "TCPRouteParentRefAttachAll",
    "TCPRouteParentRefPortAndSectionName",
    "TCPRouteReferenceGrant",
    "TCPRouteWeightedRouting",
    "TLSRouteHostnameIntersection",
    "TLSRouteInvalidBackendRefNonexistent",
    "TLSRouteInvalidBackendRefUnknownKind",
    "TLSRouteInvalidNoMatchingListener",
    "TLSRouteInvalidNoMatchingListenerHostname",
    "TLSRouteInvalidReferenceGrant",
    "TLSRouteListenerMixedTerminationNotSupported",
    "TLSRouteListenerPassthroughSupportedKinds",
    "TLSRouteListenerTerminateNotSupported",
    "TLSRouteListenerTerminateSupportedKinds",
    "TLSRouteMixedTerminationSameNamespace",
    "TLSRouteMultipleRoutesAttachmentSameHostnameIntersection",
    "TLSRouteSimpleSameNamespace",
    "TLSRouteTerminateSimpleSameNamespace",
    "UDPRoute",
    "UDPRouteInvalidBackendRefNonexistent",
    "UDPRouteInvalidCrossNamespaceBackendRef",
    "UDPRouteMultipleRoutesAttachment",
    "UDPRouteNotAllowedByListeners",
    "UDPRouteParentRefAttachAllListeners",
    "UDPRouteParentRefPortAndSectionName",
    "UDPRouteReferenceGrant",
    "UDPRouteWeightedRouting",
})


def load_yaml(text: str) -> dict:
    """Parse YAML via PyYAML (or system python3's PyYAML / yq fallback)."""
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise ValueError("conformance report YAML did not decode to a mapping")
        return data
    except ModuleNotFoundError:
        pass

    for cmd in (
        [
            "/usr/bin/python3",
            "-c",
            "import json, sys, yaml; json.dump(yaml.safe_load(sys.stdin), sys.stdout)",
        ],
        ["yq", "-o=json", "."],
        ["yq", "."],
    ):
        try:
            proc = subprocess.run(cmd, input=text, capture_output=True, text=True, check=True)
            data = json.loads(proc.stdout)
            if isinstance(data, dict):
                return data
        except (FileNotFoundError, subprocess.CalledProcessError, json.JSONDecodeError):
            continue

    raise RuntimeError(
        "PyYAML is required to parse the conformance report (install python3-yaml or pyyaml)"
    )


def _stat(stats: dict, key: str) -> int:
    for candidate in (key, key.lower(), key.capitalize()):
        if candidate in stats and isinstance(stats[candidate], int):
            return stats[candidate]
    return 0


def validate_full_run(report_yaml: str | None, passed_cases: set[str]) -> list[str]:
    """Verify full v1.7.0 coverage across all 147 cases and all 5 profiles."""
    errors: list[str] = []

    missing_cases = sorted(EXPECTED_CASES - passed_cases)
    if missing_cases:
        sample = ", ".join(missing_cases[:10])
        suffix = f" (+{len(missing_cases) - 10} more)" if len(missing_cases) > 10 else ""
        errors.append(
            f"missing {len(missing_cases)}/{len(EXPECTED_CASES)} expected TestConformance cases: {sample}{suffix}"
        )

    if not report_yaml:
        errors.append("missing conformance report in log")
        return errors

    try:
        report = load_yaml(report_yaml)
    except Exception as exc:
        errors.append(f"failed to parse conformance report YAML: {exc}")
        return errors

    if report.get("kind") != "ConformanceReport":
        errors.append(f"unexpected report kind={report.get('kind')!r} (expected 'ConformanceReport')")
    if report.get("gatewayAPIVersion") != EXPECTED_GATEWAY_API_VERSION:
        errors.append(
            f"unexpected gatewayAPIVersion={report.get('gatewayAPIVersion')!r} "
            f"(expected {EXPECTED_GATEWAY_API_VERSION!r})"
        )
    if report.get("gatewayAPIChannel") != EXPECTED_GATEWAY_API_CHANNEL:
        errors.append(
            f"unexpected gatewayAPIChannel={report.get('gatewayAPIChannel')!r} "
            f"(expected {EXPECTED_GATEWAY_API_CHANNEL!r})"
        )

    raw_profiles = report.get("profiles")
    if not isinstance(raw_profiles, list):
        errors.append("report missing 'profiles' list")
        return errors

    by_name: dict[str, dict] = {}
    for item in raw_profiles:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            by_name[item["name"]] = item

    missing_profiles = [name for name in EXPECTED_PROFILES if name not in by_name]
    if missing_profiles:
        errors.append(f"missing profiles in report: {', '.join(missing_profiles)}")

    verified_parts: list[str] = []
    for name, (min_core, min_ext) in EXPECTED_PROFILES.items():
        profile = by_name.get(name)
        if profile is None:
            continue

        core = profile.get("core")
        if not isinstance(core, dict):
            errors.append(f"{name}: missing core section")
        else:
            res = core.get("result")
            stats = core.get("statistics") if isinstance(core.get("statistics"), dict) else {}
            passed = _stat(stats, "Passed")
            skipped = _stat(stats, "Skipped")
            failed = _stat(stats, "Failed")
            if res != "success":
                errors.append(f"{name}.core: result={res!r} (expected 'success')")
            if failed != 0 or core.get("failedTests"):
                errors.append(f"{name}.core: Failed={failed}")
            if skipped != 0 or core.get("skippedTests"):
                errors.append(f"{name}.core: Skipped={skipped}")
            if passed < min_core:
                errors.append(f"{name}.core: Passed={passed} (expected >= {min_core})")

        ext = profile.get("extended")
        if not isinstance(ext, dict):
            errors.append(f"{name}: missing extended section (expected >= {min_ext} extended passes)")
        else:
            res = ext.get("result")
            stats = ext.get("statistics") if isinstance(ext.get("statistics"), dict) else {}
            passed = _stat(stats, "Passed")
            skipped = _stat(stats, "Skipped")
            failed = _stat(stats, "Failed")
            if res != "success":
                errors.append(f"{name}.extended: result={res!r} (expected 'success')")
            if failed != 0 or ext.get("failedTests"):
                errors.append(f"{name}.extended: Failed={failed}")
            if skipped != 0 or ext.get("skippedTests"):
                errors.append(f"{name}.extended: Skipped={skipped}")
            if passed < min_ext:
                errors.append(f"{name}.extended: Passed={passed} (expected >= {min_ext})")

        if isinstance(core, dict) and isinstance(ext, dict):
            cs = core.get("statistics") or {}
            es = ext.get("statistics") or {}
            verified_parts.append(
                f"{name}:core={_stat(cs, 'Passed')}+ext={_stat(es, 'Passed')}"
            )

    if not errors:
        print("profiles verified: " + ", ".join(verified_parts))

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--require-full",
        action="store_true",
        help="Require full v1.7.0 coverage across all 147 cases and all 5 profiles with 0 failures and 0 skips.",
    )
    parser.add_argument("log_path")
    parser.add_argument("report_path")
    args = parser.parse_args()

    text = open(args.log_path, encoding="utf-8", errors="replace").read()
    m = re.search(
        r"=====CONFORMANCE-REPORT-BEGIN=====\n(.*?)=====CONFORMANCE-REPORT-END=====",
        text,
        re.S,
    )
    report_yaml: str | None = None
    if m and m.group(1).strip() and not m.group(1).lstrip().startswith("# no report"):
        report_yaml = m.group(1)
        with open(args.report_path, "w", encoding="utf-8") as f:
            f.write(report_yaml)
        print(f"report written to {args.report_path}")
    else:
        print("no conformance report in log")

    # Count distinct direct-child `TestConformance/<case>` outcomes only, while
    # still failing if any top-level or nested `--- FAIL:` line appears.
    passed_cases = set(re.findall(r"^    --- PASS: TestConformance/([^/\s]+)\b", text, re.M))
    failed_cases = sorted(set(re.findall(r"^    --- FAIL: TestConformance/([^/\s]+)\b", text, re.M)))
    any_failures = sorted(set(re.findall(r"^\s*--- FAIL: (\S+)", text, re.M)))
    status = re.search(r"=====CONFORMANCE-EXIT=(\d+)=====", text)
    code = int(status.group(1)) if status else 1

    errors: list[str] = []
    if not passed_cases:
        errors.append("no passing direct TestConformance/<case> subtests recorded in log")
    if failed_cases:
        errors.append(f"{len(failed_cases)} failed TestConformance case(s)")
    elif any_failures:
        errors.append(f"{len(any_failures)} failed test(s): {', '.join(any_failures)}")
    if args.require_full:
        errors.extend(validate_full_run(report_yaml, passed_cases))

    if errors and code == 0:
        code = 1

    print(f"PASS={len(passed_cases)} FAIL={len(failed_cases)} exit={code}")
    for name in failed_cases:
        print(f"  FAIL TestConformance/{name}")
    for err in errors:
        print(f"  ERROR {err}")
    return code


if __name__ == "__main__":
    sys.exit(main())

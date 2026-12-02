#!/usr/bin/env python3
"""Table tests for conformance helper scripts and docs/release version alignment."""
import contextlib
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
GATEWAY_API_VERSION = "v1.7.0"


def _load_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


resolver = _load_module(
    "resolve_conformance_target",
    os.path.join(SCRIPTS_DIR, "resolve-conformance-target.py"),
)

SHA = "14cf51fe435d9c2ba007b24baca33cd7d63ef095"
SHORT_SHA = SHA[:12]


class ResolveTargetTests(unittest.TestCase):
    def test_workflow_dispatch_chart_version_table(self) -> None:
        valid_cases = [
            # (name, input, expected_mode, expected_publish, expected_chart, expected_tag, expected_impl)
            ("empty input triggers CI ghcr build", "", "ghcr", True, f"0.0.0-ci-{SHORT_SHA}", f"ci-{SHORT_SHA}", SHA),
            ("exact semver", "0.4.1", "release", False, "0.4.1", "0.4.1", "0.4.1"),
            ("v-prefixed exact semver", "v0.4.1", "release", False, "0.4.1", "0.4.1", "0.4.1"),
            ("prerelease semver", "v0.4.1-rc.1", "release", False, "0.4.1-rc.1", "0.4.1-rc.1", "0.4.1-rc.1"),
            ("ci prerelease semver", f"0.0.0-ci-{SHORT_SHA}", "release", False, f"0.0.0-ci-{SHORT_SHA}", f"0.0.0-ci-{SHORT_SHA}", f"0.0.0-ci-{SHORT_SHA}"),
        ]
        for name, raw_input, mode, publish, chart_v, img_tag, impl_v in valid_cases:
            with self.subTest(name=name, input=raw_input):
                target = resolver.resolve_target(
                    event_name="workflow_dispatch",
                    chart_version_input=raw_input,
                    github_sha=SHA,
                    repository="minkgw/minkgw",
                )
                self.assertTrue(target.should_run)
                self.assertEqual(target.mode, mode)
                self.assertEqual(target.publish, publish)
                self.assertEqual(target.chart_version, chart_v)
                self.assertEqual(target.image_tag, img_tag)
                self.assertEqual(target.impl_version, impl_v)

        invalid_cases = [
            ("bare v prefix", "v"),
            ("double v prefix", "vv0.4.1"),
            ("partial major.minor", "0.4"),
            ("v-prefixed partial major.minor", "v0.4"),
            ("wildcard constraint", "0.4.x"),
            ("range constraint", ">=0.4.0"),
            ("leading whitespace", " 0.4.1"),
            ("trailing whitespace", "0.4.1 "),
            ("whitespace only", "   "),
            ("leading zero major", "01.2.3"),
            ("leading zero numeric prerelease", "0.4.1-01"),
            ("build metadata plus sign", "0.4.1+build1"),
            ("cli flag injection", "--help"),
        ]
        for name, raw_input in invalid_cases:
            with self.subTest(name=name, input=raw_input):
                with self.assertRaises(ValueError):
                    resolver.resolve_target(
                        event_name="workflow_dispatch",
                        chart_version_input=raw_input,
                        github_sha=SHA,
                        repository="minkgw/minkgw",
                    )

    def test_pull_request_same_repo_vs_fork(self) -> None:
        same_repo = resolver.resolve_target(
            event_name="pull_request",
            chart_version_input="",
            github_sha=SHA,
            repository="minkgw/minkgw",
            head_repo="minkgw/minkgw",
        )
        self.assertEqual(same_repo.mode, "ghcr")
        self.assertTrue(same_repo.publish)
        self.assertTrue(same_repo.should_run)

        fork_pr = resolver.resolve_target(
            event_name="pull_request",
            chart_version_input="",
            github_sha=SHA,
            repository="minkgw/minkgw",
            head_repo="contributor/minkgw",
        )
        self.assertEqual(fork_pr.mode, "local")
        self.assertFalse(fork_pr.publish)
        self.assertTrue(fork_pr.should_run)
        self.assertEqual(fork_pr.image_tag, "ci")
        self.assertEqual(fork_pr.chart_version, f"0.0.0-ci-{SHORT_SHA}")

        deleted_fork_pr = resolver.resolve_target(
            event_name="pull_request",
            chart_version_input="",
            github_sha=SHA,
            repository="minkgw/minkgw",
            head_repo="",
        )
        self.assertEqual(deleted_fork_pr.mode, "local")
        self.assertFalse(deleted_fork_pr.publish)

    def test_schedule_skip_and_run(self) -> None:
        unchanged = resolver.resolve_target(
            event_name="schedule",
            chart_version_input="",
            github_sha=SHA,
            repository="minkgw/minkgw",
            last_full_sha=SHA,
        )
        self.assertFalse(unchanged.should_run)
        self.assertFalse(unchanged.publish)

        advanced = resolver.resolve_target(
            event_name="schedule",
            chart_version_input="",
            github_sha=SHA,
            repository="minkgw/minkgw",
            last_full_sha="0000000000000000000000000000000000000000",
        )
        self.assertTrue(advanced.should_run)
        self.assertTrue(advanced.publish)
        self.assertEqual(advanced.mode, "ghcr")

    def test_cli_writes_github_output_and_rejects_bad_input(self) -> None:
        script = os.path.join(SCRIPTS_DIR, "resolve-conformance-target.py")
        with tempfile.NamedTemporaryFile("r+", encoding="utf-8") as out:
            env = {
                **os.environ,
                "EVENT_NAME": "workflow_dispatch",
                "CHART_VERSION_INPUT": "v0.4.1",
                "GITHUB_SHA": SHA,
                "GITHUB_REPOSITORY": "minkgw/minkgw",
                "GITHUB_OUTPUT": out.name,
            }
            res = subprocess.run(["python3", script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            out.seek(0)
            lines = dict(line.split("=", 1) for line in out.read().strip().splitlines())
            self.assertEqual(lines["mode"], "release")
            self.assertEqual(lines["publish"], "false")
            self.assertEqual(lines["chart_version"], "0.4.1")

            bad_env = {**env, "CHART_VERSION_INPUT": "v"}
            bad = subprocess.run(["python3", script], env=bad_env, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)


class HelmPushOciTests(unittest.TestCase):
    def test_retries_until_success_and_fails_after_exhaustion(self) -> None:
        push_script = os.path.join(SCRIPTS_DIR, "helm-push-oci.sh")
        with tempfile.TemporaryDirectory() as tmp:
            counter_file = os.path.join(tmp, "attempts")
            stub_helm = os.path.join(tmp, "helm")
            with open(stub_helm, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    f"n=$(($(cat {counter_file} 2>/dev/null || echo 0) + 1))\n"
                    f"echo \"$n\" > {counter_file}\n"
                    "[ \"$n\" -ge \"$FAIL_UNTIL\" ]\n"
                )
            os.chmod(stub_helm, stat.S_IRWXU)

            env = {**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}", "FAIL_UNTIL": "3"}
            ok = subprocess.run(
                ["bash", push_script, "/tmp/fake.tgz", "oci://ghcr.io/minkgw/charts", "5", "0"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            with open(counter_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "3")

            os.unlink(counter_file)
            env["FAIL_UNTIL"] = "99"
            fail = subprocess.run(
                ["bash", push_script, "/tmp/fake.tgz", "oci://ghcr.io/minkgw/charts", "3", "0"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(fail.returncode, 0)
            with open(counter_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "3")

    def test_rejects_invalid_attempt_and_delay_args(self) -> None:
        push_script = os.path.join(SCRIPTS_DIR, "helm-push-oci.sh")
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "invoked")
            stub_helm = os.path.join(tmp, "helm")
            with open(stub_helm, "w", encoding="utf-8") as fh:
                fh.write(f"#!/usr/bin/env bash\ntouch {marker}\nexit 0\n")
            os.chmod(stub_helm, stat.S_IRWXU)
            env = {**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}"}

            invalid_args = [
                ("zero attempts", ["0", "0"]),
                ("negative attempts", ["-1", "0"]),
                ("non-numeric attempts", ["two", "0"]),
                ("leading-zero attempts", ["01", "0"]),
                ("negative delay", ["1", "-1"]),
                ("non-numeric delay", ["1", "fast"]),
            ]
            for name, extra in invalid_args:
                with self.subTest(name=name, extra=extra):
                    res = subprocess.run(
                        ["bash", push_script, "/tmp/fake.tgz", "oci://ghcr.io/minkgw/charts", *extra],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertFalse(os.path.exists(marker), "helm must not be invoked on invalid args")


class ExtractReportV17Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.script_path = os.path.join(REPO_ROOT, "deploy", "conformance", "extract-report.py")
        cls.extract_report = _load_module("extract_report", cls.script_path)

    def _build_report_yaml(
        self,
        *,
        version: str = GATEWAY_API_VERSION,
        channel: str = "experimental",
        profiles: dict[str, tuple[int, int]] | None = None,
    ) -> str:
        counts = profiles or self.extract_report.EXPECTED_PROFILES
        lines = [
            "apiVersion: gateway.networking.k8s.io/v1",
            "kind: ConformanceReport",
            f"gatewayAPIVersion: {version}",
            f"gatewayAPIChannel: {channel}",
            "profiles:",
        ]
        for name, (core_passed, ext_passed) in counts.items():
            lines.extend(
                [
                    f"  - name: {name}",
                    "    core:",
                    "      result: success",
                    "      statistics:",
                    f"        Passed: {core_passed}",
                    "        Skipped: 0",
                    "        Failed: 0",
                    "    extended:",
                    "      result: success",
                    "      statistics:",
                    f"        Passed: {ext_passed}",
                    "        Skipped: 0",
                    "        Failed: 0",
                ]
            )
        return "\n".join(lines) + "\n"

    def _build_run_log(self, cases: set[str], report_yaml: str) -> str:
        pass_lines = [f"    --- PASS: TestConformance/{name} (0.01s)" for name in sorted(cases)]
        return (
            "\n".join(pass_lines)
            + "\n=====CONFORMANCE-REPORT-BEGIN=====\n"
            + report_yaml
            + "=====CONFORMANCE-REPORT-END=====\n"
            + "=====CONFORMANCE-EXIT=0=====\n"
        )

    def test_v170_full_run_passes_validator_and_cli(self) -> None:
        self.assertEqual(self.extract_report.EXPECTED_GATEWAY_API_VERSION, "v1.7.0")
        self.assertEqual(len(self.extract_report.EXPECTED_CASES), 140)
        self.assertIn("GatewayInfrastructureMetadata", self.extract_report.EXPECTED_CASES)
        self.assertNotIn("GatewayInfrastructure", self.extract_report.EXPECTED_CASES)

        report_yaml = self._build_report_yaml()
        passed = set(self.extract_report.EXPECTED_CASES)
        self.assertEqual(self.extract_report.validate_full_run(report_yaml, passed), [])

        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "run.log")
            out_report = os.path.join(tmp, "report.yaml")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(self._build_run_log(passed, report_yaml))

            res = subprocess.run(
                ["python3", self.script_path, "--require-full", log_path, out_report],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("PASS=140 FAIL=0 exit=0", res.stdout)
            self.assertTrue(os.path.exists(out_report))

    def test_v170_full_run_rejects_missing_newly_required_case(self) -> None:
        report_yaml = self._build_report_yaml()
        for omitted in ("HTTPRouteRuleOrder", "BackendTLSPolicyTLSRouteTerminate"):
            with self.subTest(omitted=omitted):
                passed = set(self.extract_report.EXPECTED_CASES) - {omitted}
                errors = self.extract_report.validate_full_run(report_yaml, passed)
                self.assertTrue(
                    any(omitted in err and "missing 1/140" in err for err in errors),
                    f"expected missing-case error for {omitted}, got {errors}",
                )

                with tempfile.TemporaryDirectory() as tmp:
                    log_path = os.path.join(tmp, "run.log")
                    out_report = os.path.join(tmp, "report.yaml")
                    with open(log_path, "w", encoding="utf-8") as fh:
                        fh.write(self._build_run_log(passed, report_yaml))
                    res = subprocess.run(
                        ["python3", self.script_path, "--require-full", log_path, out_report],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn(omitted, res.stdout)

    def test_v170_full_run_rejects_old_version_and_under_counted_profiles(self) -> None:
        passed = set(self.extract_report.EXPECTED_CASES)
        old_version_errors = self.extract_report.validate_full_run(
            self._build_report_yaml(version="v1.6.2"), passed
        )
        self.assertTrue(
            any("unexpected gatewayAPIVersion='v1.6.2'" in err for err in old_version_errors),
            old_version_errors,
        )

        old_counts = dict(self.extract_report.EXPECTED_PROFILES)
        old_counts["GATEWAY-HTTP"] = (37, 56)
        count_errors = self.extract_report.validate_full_run(
            self._build_report_yaml(profiles=old_counts), passed
        )
        self.assertTrue(any("GATEWAY-HTTP.core: Passed=37" in err for err in count_errors), count_errors)
        self.assertTrue(any("GATEWAY-HTTP.extended: Passed=56" in err for err in count_errors), count_errors)


class CheckGatewayCrdsTests(unittest.TestCase):
    # Independently specified inventory of all 14 CustomResourceDefinitions in
    # Gateway API v1.7.0 experimental-install.yaml (never derived from mod.EXPECTED_CRDS).
    OFFICIAL_V17_EXPERIMENTAL_CRDS: tuple[str, ...] = (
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

    @classmethod
    def setUpClass(cls) -> None:
        cls.script_path = os.path.join(REPO_ROOT, "deploy", "conformance", "check-gateway-crds.py")
        cls.mod = _load_module("check_gateway_crds", cls.script_path)

    def _crd(
        self,
        name: str,
        version: str | None = GATEWAY_API_VERSION,
        channel: str | None = "experimental",
    ) -> dict:
        annotations: dict[str, str] = {}
        if version is not None:
            annotations[self.mod.VERSION_ANNOTATION] = version
        if channel is not None:
            annotations[self.mod.CHANNEL_ANNOTATION] = channel
        return {"metadata": {"name": name, "annotations": annotations}}

    def _full_v17_crds(self) -> list[dict]:
        return [self._crd(name) for name in self.OFFICIAL_V17_EXPERIMENTAL_CRDS] + [
            {"metadata": {"name": "widgets.example.com", "annotations": {}}},
        ]

    @staticmethod
    def _set_annotation(items: list[dict], crd_name: str, key: str, value: str) -> None:
        for item in items:
            if item["metadata"]["name"] == crd_name:
                item["metadata"]["annotations"][key] = value
                return
        raise AssertionError(f"CRD {crd_name!r} not found in fixture")

    def _write_fake_kubectl(
        self,
        tmp: str,
        *,
        helm_crd_present: bool = True,
        helm_crd_fail: bool = False,
        helmchart_present: bool = False,
        helmchart_fail: bool = False,
        apply_fail: bool = False,
        before_fail: bool = False,
        after_fail: bool = False,
        before: str | dict | None = None,
        after: str | dict | None = None,
    ) -> tuple[dict[str, str], str]:
        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        calls_log = os.path.join(tmp, "kubectl.calls")
        apply_marker = os.path.join(tmp, "applied")
        before_path = os.path.join(tmp, "before.json")
        after_path = os.path.join(tmp, "after.json")

        for path, payload in ((before_path, before), (after_path, after)):
            if payload is None:
                continue
            with open(path, "w", encoding="utf-8") as fh:
                if isinstance(payload, str):
                    fh.write(payload)
                else:
                    json.dump(payload, fh)

        if helm_crd_fail:
            helm_crd_block = "echo 'Error from server (Forbidden): crds' >&2\n  exit 1"
        elif helm_crd_present:
            helm_crd_block = "echo 'customresourcedefinition.apiextensions.k8s.io/helmcharts.helm.cattle.io'\n  exit 0"
        else:
            # Mirror real kubectl: NotFound exits 1 unless --ignore-not-found was passed.
            helm_crd_block = (
                "if [[ \"$*\" != *\"--ignore-not-found\"* ]]; then\n"
                "    echo 'Error from server (NotFound): crd helmcharts.helm.cattle.io not found' >&2\n"
                "    exit 1\n"
                "  fi\n"
                "  exit 0"
            )

        if helmchart_fail:
            chart_block = "echo 'Error from server (Forbidden): helmcharts' >&2\n  exit 1"
        elif helmchart_present:
            chart_block = "echo 'helmchart.helm.cattle.io/gateway-api-crd'\n  exit 0"
        else:
            chart_block = (
                "if [[ \"$*\" != *\"--ignore-not-found\"* ]]; then\n"
                "    echo 'Error from server (NotFound): helmchart gateway-api-crd not found' >&2\n"
                "    exit 1\n"
                "  fi\n"
                "  exit 0"
            )

        apply_block = (
            "echo 'Error from server: apply failed' >&2\n  exit 1"
            if apply_fail
            else f"touch \"{apply_marker}\"\n  exit 0"
        )
        before_block = (
            "echo 'Error from server: get crd before apply failed' >&2\n  exit 1"
            if before_fail
            else f"cat \"{before_path}\""
        )
        after_block = (
            "echo 'Error from server: get crd after apply failed' >&2\n  exit 1"
            if after_fail
            else f"cat \"{after_path}\""
        )

        fake_kubectl = os.path.join(bin_dir, "kubectl")
        with open(fake_kubectl, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f"printf '%s\\n' \"$*\" >> \"{calls_log}\"\n"
                "if [[ \"$*\" == *\"helmcharts.helm.cattle.io\"* ]]; then\n"
                f"  {helm_crd_block}\n"
                "fi\n"
                "if [[ \"$*\" == *\"helmchart.helm.cattle.io/gateway-api-crd\"* ]]; then\n"
                f"  {chart_block}\n"
                "fi\n"
                "if [[ \"$1\" == \"apply\" ]]; then\n"
                f"  {apply_block}\n"
                "fi\n"
                f"if [[ -f \"{apply_marker}\" ]]; then\n"
                f"  {after_block}\n"
                "else\n"
                f"  {before_block}\n"
                "fi\n"
            )
        os.chmod(fake_kubectl, stat.S_IRWXU)
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
        return env, calls_log

    @staticmethod
    def _read_calls(calls_log: str) -> list[str]:
        if not os.path.exists(calls_log):
            return []
        with open(calls_log, encoding="utf-8") as fh:
            return fh.read().splitlines()

    _MAKE_ENV_LEAKS: tuple[str, ...] = ("MAKEFLAGS", "GNUMAKEFLAGS", "MFLAGS", "MAKELEVEL")

    def _run_make(
        self,
        env: dict[str, str],
        *,
        version: str = GATEWAY_API_VERSION,
        channel: str = "experimental",
        python: str = sys.executable,
    ) -> subprocess.CompletedProcess[str]:
        clean_env = {k: v for k, v in env.items() if k not in self._MAKE_ENV_LEAKS}
        return subprocess.run(
            [
                "make",
                "MISE=",
                f"PYTHON={python}",
                f"GATEWAY_API_VERSION={version}",
                f"GATEWAY_API_CHANNEL={channel}",
                "gateway-api-crds",
            ],
            cwd=REPO_ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_expected_crds_match_official_v170_experimental_inventory(self) -> None:
        self.assertEqual(len(self.mod.EXPECTED_CRDS), 14)
        self.assertEqual(set(self.mod.EXPECTED_CRDS), set(self.OFFICIAL_V17_EXPERIMENTAL_CRDS))
        self.assertEqual(
            self.mod.expected_crds_for(GATEWAY_API_VERSION, "experimental"),
            self.mod.EXPECTED_CRDS,
        )

    def test_makefile_and_workflow_defaults_are_supported_bundles(self) -> None:
        with open(os.path.join(REPO_ROOT, "Makefile"), encoding="utf-8") as fh:
            makefile = fh.read()
        ver_match = re.search(r"^GATEWAY_API_VERSION\s*\?=\s*(\S+)", makefile, re.M)
        ch_match = re.search(r"^GATEWAY_API_CHANNEL\s*\?=\s*(\S+)", makefile, re.M)
        self.assertIsNotNone(ver_match)
        self.assertIsNotNone(ch_match)
        assert ver_match is not None and ch_match is not None
        self.assertIn(
            (ver_match.group(1), ch_match.group(1)),
            self.mod.EXPECTED_CRDS_BY_BUNDLE,
            "Makefile default (GATEWAY_API_VERSION, GATEWAY_API_CHANNEL) must exist in EXPECTED_CRDS_BY_BUNDLE",
        )

        workflow_path = os.path.join(REPO_ROOT, ".github", "workflows", "conformance.yml")
        self.assertTrue(
            os.path.exists(workflow_path),
            "conformance.yml must be present in checkout (check sparse-checkout list in conformance.yml)",
        )
        with open(workflow_path, encoding="utf-8") as fh:
            workflow = fh.read()
        wf_ver = re.search(r"^\s*GATEWAY_API_VERSION:\s*(\S+)", workflow, re.M)
        self.assertIsNotNone(wf_ver)
        assert wf_ver is not None
        self.assertEqual(
            wf_ver.group(1),
            ver_match.group(1),
            "conformance.yml env GATEWAY_API_VERSION must equal Makefile default",
        )

    def test_accepts_consistent_v170_experimental_crds_and_ignores_unrelated_crds(self) -> None:
        items = self._full_v17_crds() + [
            {"metadata": {"name": "null-annotations.example.com", "annotations": None}},
        ]
        errors = self.mod.check_crds({"items": items}, GATEWAY_API_VERSION, "experimental")
        self.assertEqual(errors, [])

    def test_rejects_omission_of_any_official_experimental_crd(self) -> None:
        for omitted in self.OFFICIAL_V17_EXPERIMENTAL_CRDS:
            with self.subTest(omitted=omitted):
                items = [
                    i for i in self._full_v17_crds() if i["metadata"]["name"] != omitted
                ]
                errors = self.mod.check_crds({"items": items}, GATEWAY_API_VERSION, "experimental")
                self.assertEqual(
                    errors,
                    [f"missing 1 expected Gateway API CRD(s): {omitted}"],
                )

    def test_detects_mixed_version_standard_channel_missing_and_stale_extra_crds(self) -> None:
        # Gateways is v1.7.0 experimental, but httproutes is v1.6.3 and tcproutes is standard,
        # udproutes is missing, and a stale CRD from an older bundle (xlistenersets v1.4.0) remains.
        items = self._full_v17_crds()
        self._set_annotation(items, "httproutes.gateway.networking.k8s.io", self.mod.VERSION_ANNOTATION, "v1.6.3")
        self._set_annotation(items, "tcproutes.gateway.networking.k8s.io", self.mod.CHANNEL_ANNOTATION, "standard")
        items = [i for i in items if i["metadata"]["name"] != "udproutes.gateway.networking.k8s.io"]
        items.append(self._crd("xlistenersets.gateway.networking.x-k8s.io", version="v1.4.0", channel="experimental"))

        errors = self.mod.check_crds({"items": items}, GATEWAY_API_VERSION, "experimental")
        self.assertEqual(
            errors,
            [
                "missing 1 expected Gateway API CRD(s): udproutes.gateway.networking.k8s.io",
                (
                    f"3 Gateway API CRD(s) do not match {GATEWAY_API_VERSION} (experimental): "
                    "httproutes.gateway.networking.k8s.io (bundle-version=v1.6.3, channel=experimental), "
                    f"tcproutes.gateway.networking.k8s.io (bundle-version={GATEWAY_API_VERSION}, channel=standard), "
                    "xlistenersets.gateway.networking.x-k8s.io (bundle-version=v1.4.0, channel=experimental)"
                ),
            ],
        )

    def test_cli_exit_codes_distinguish_match_mismatch_and_bad_input(self) -> None:
        valid_with_null_annotations = json.dumps(
            {
                "items": self._full_v17_crds()
                + [{"metadata": {"name": "null-ann.example.com", "annotations": None}}]
            }
        )
        cases = [
            ("consistent bundle + null annotations", GATEWAY_API_VERSION, "experimental", valid_with_null_annotations, 0),
            ("missing CRDs", GATEWAY_API_VERSION, "experimental", json.dumps({"items": []}), 1),
            ("invalid JSON", GATEWAY_API_VERSION, "experimental", "{not-json", 2),
            ("top-level array", GATEWAY_API_VERSION, "experimental", "[]", 2),
            ("top-level null", GATEWAY_API_VERSION, "experimental", "null", 2),
            (
                "missing items array",
                GATEWAY_API_VERSION,
                "experimental",
                json.dumps({"kind": "CustomResourceDefinitionList"}),
                2,
            ),
            ("null item in items", GATEWAY_API_VERSION, "experimental", json.dumps({"items": [None]}), 2),
            (
                "non-dict metadata",
                GATEWAY_API_VERSION,
                "experimental",
                json.dumps({"items": [{"metadata": []}]}),
                2,
            ),
            (
                "non-dict annotations (string)",
                GATEWAY_API_VERSION,
                "experimental",
                json.dumps({"items": [{"metadata": {"name": "foo", "annotations": "bad"}}]}),
                2,
            ),
            (
                "non-dict annotations (list)",
                GATEWAY_API_VERSION,
                "experimental",
                json.dumps({"items": [{"metadata": {"name": "foo", "annotations": []}}]}),
                2,
            ),
            (
                "non-string metadata.name",
                GATEWAY_API_VERSION,
                "experimental",
                json.dumps({"items": [{"metadata": {"name": 123}}]}),
                2,
            ),
            (
                "missing metadata.name",
                GATEWAY_API_VERSION,
                "experimental",
                json.dumps({"items": [{"metadata": {}}]}),
                2,
            ),
            ("unsupported version", "v1.6.2", "experimental", valid_with_null_annotations, 2),
            ("unsupported channel", GATEWAY_API_VERSION, "standard", valid_with_null_annotations, 2),
        ]
        for label, version, channel, stdin_data, expected_rc in cases:
            with self.subTest(case=label):
                res = subprocess.run(
                    [
                        sys.executable,
                        self.script_path,
                        "--expected-version",
                        version,
                        "--expected-channel",
                        channel,
                    ],
                    input=stdin_data,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(res.returncode, expected_rc, res.stdout + res.stderr)

    def test_main_recursion_error_exits_2_without_traceback(self) -> None:
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(
                self.mod.json, "loads", side_effect=RecursionError("maximum recursion depth exceeded")
            ),
            mock.patch.object(sys, "stdin", io.StringIO("{}")),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = self.mod.main(
                ["--expected-version", GATEWAY_API_VERSION, "--expected-channel", "experimental"]
            )
        self.assertEqual(rc, 2)
        err = stderr_buf.getvalue()
        self.assertIn("failed to parse kubectl CRD JSON", err)
        self.assertNotIn("Traceback", err)

    def test_cli_requires_expected_channel(self) -> None:
        res = subprocess.run(
            [sys.executable, self.script_path, "--expected-version", GATEWAY_API_VERSION],
            input='{"items": []}',
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("the following arguments are required: --expected-channel", res.stderr)

    def test_main_catch_all_exits_2_with_traceback(self) -> None:
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(self.mod, "check_crds", side_effect=RuntimeError("boom")),
            mock.patch.object(sys, "stdin", io.StringIO('{"items": []}')),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = self.mod.main(
                ["--expected-version", GATEWAY_API_VERSION, "--expected-channel", "experimental"]
            )
        self.assertEqual(rc, 2)
        err = stderr_buf.getvalue()
        self.assertIn("Traceback", err)
        self.assertIn("RuntimeError: boom", err)

    def test_make_honors_python_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = self._write_fake_kubectl(
                tmp,
                before={"items": []},
                after={"items": self._full_v17_crds()},
            )
            py_log = os.path.join(tmp, "python.calls")
            py_wrapper = os.path.join(tmp, "bin", "custom-python")
            with open(py_wrapper, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    f"printf '%s\\n' \"$*\" >> \"{py_log}\"\n"
                    f"exec \"{sys.executable}\" \"$@\"\n"
                )
            os.chmod(py_wrapper, stat.S_IRWXU)

            res = self._run_make(env, python=py_wrapper)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            py_calls = self._read_calls(py_log)
            self.assertEqual(len(py_calls), 3, f"expected 3 checker invocations, got {py_calls}")
            for call in py_calls:
                self.assertIn("check-gateway-crds.py", call)

    def test_make_fails_loudly_when_bundled_k3s_chart_is_active(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env, calls_log = self._write_fake_kubectl(tmp, helmchart_present=True)
            res = self._run_make(env)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("kube-system/gateway-api-crd", res.stderr)
            self.assertIn("--disable=gateway-api-crd", res.stderr)
            self.assertIn("make k3d-down k3d-up", res.stderr)
            self.assertEqual(
                self._read_calls(calls_log),
                [
                    "get crd helmcharts.helm.cattle.io --ignore-not-found -o name",
                    "-n kube-system get helmchart.helm.cattle.io/gateway-api-crd --ignore-not-found -o name",
                ],
            )

    def test_make_propagates_kubectl_errors(self) -> None:
        helm_crd = "get crd helmcharts.helm.cattle.io --ignore-not-found -o name"
        chart = "-n kube-system get helmchart.helm.cattle.io/gateway-api-crd --ignore-not-found -o name"
        get_crds = "get crd -o json"
        apply_crds = (
            "apply --server-side --force-conflicts -f "
            f"https://github.com/kubernetes-sigs/gateway-api/releases/download/{GATEWAY_API_VERSION}/experimental-install.yaml"
        )
        for label, kwargs, expected_err, expected_calls in (
            (
                "helmcharts CRD lookup forbidden",
                {"helm_crd_fail": True, "before": {"items": self._full_v17_crds()}},
                "Forbidden",
                [helm_crd],
            ),
            (
                "gateway-api-crd HelmChart lookup forbidden",
                {"helmchart_fail": True, "before": {"items": self._full_v17_crds()}},
                "Forbidden",
                [helm_crd, chart],
            ),
            (
                "get crd before apply fails",
                {"before_fail": True},
                "get crd before apply failed",
                [helm_crd, chart, get_crds],
            ),
            (
                "kubectl apply fails",
                {"before": {"items": []}, "apply_fail": True},
                "apply failed",
                [helm_crd, chart, get_crds, apply_crds],
            ),
            (
                "get crd after apply fails",
                {"before": {"items": []}, "after_fail": True},
                "get crd after apply failed",
                [helm_crd, chart, get_crds, apply_crds, get_crds],
            ),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                env, calls_log = self._write_fake_kubectl(tmp, **kwargs)
                res = self._run_make(env)
                self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn(expected_err, res.stderr)
                self.assertNotIn("already installed", res.stdout)
                self.assertNotIn("failed to parse kubectl CRD JSON", res.stderr)
                self.assertNotIn("still inconsistent after apply", res.stderr)
                self.assertEqual(self._read_calls(calls_log), expected_calls)

    def test_make_applies_when_crds_mismatch_and_succeeds_after_recheck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mixed_items = self._full_v17_crds()
            self._set_annotation(
                mixed_items,
                "httproutes.gateway.networking.k8s.io",
                self.mod.VERSION_ANNOTATION,
                "v1.6.3",
            )
            env, calls_log = self._write_fake_kubectl(
                tmp,
                before={"items": mixed_items},
                after={"items": self._full_v17_crds()},
            )
            res = self._run_make(env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("already installed", res.stdout)
            self.assertIn(f"==> installing Gateway API CRDs {GATEWAY_API_VERSION} (experimental)", res.stdout)
            self.assertIn("httproutes.gateway.networking.k8s.io (bundle-version=v1.6.3", res.stderr)
            self.assertEqual(
                self._read_calls(calls_log),
                [
                    "get crd helmcharts.helm.cattle.io --ignore-not-found -o name",
                    "-n kube-system get helmchart.helm.cattle.io/gateway-api-crd --ignore-not-found -o name",
                    "get crd -o json",
                    f"apply --server-side --force-conflicts -f https://github.com/kubernetes-sigs/gateway-api/releases/download/{GATEWAY_API_VERSION}/experimental-install.yaml",
                    "get crd -o json",
                ],
            )

    def test_make_skips_apply_when_all_crds_match_even_on_non_k3s_cluster(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env, calls_log = self._write_fake_kubectl(
                tmp,
                helm_crd_present=False,
                before={"items": self._full_v17_crds()},
            )
            # Also verify hermeticity: exported env vars must not override CLI pinning.
            env["GATEWAY_API_VERSION"] = "v1.8.0"
            env["GATEWAY_API_CHANNEL"] = "standard"
            res = self._run_make(env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("already installed", res.stdout)
            self.assertEqual(
                self._read_calls(calls_log),
                [
                    "get crd helmcharts.helm.cattle.io --ignore-not-found -o name",
                    "get crd -o json",
                ],
            )

    def test_make_fails_when_stale_crd_remains_after_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stale_items = self._full_v17_crds() + [
                self._crd("xlistenersets.gateway.networking.x-k8s.io", version="v1.4.0", channel="experimental")
            ]
            env, calls_log = self._write_fake_kubectl(
                tmp,
                before={"items": stale_items},
                after={"items": stale_items},
            )
            res = self._run_make(env)
            self.assertNotEqual(res.returncode, 0)
            self.assertTrue(any(c.startswith("apply ") for c in self._read_calls(calls_log)))
            self.assertIn("xlistenersets.gateway.networking.x-k8s.io (bundle-version=v1.4.0", res.stderr)
            self.assertIn("still inconsistent after apply", res.stderr)

    def test_make_aborts_without_applying_on_malformed_json_from_kubectl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env, calls_log = self._write_fake_kubectl(tmp, before="{broken-json")
            res = self._run_make(env)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("failed to parse kubectl CRD JSON", res.stderr)
            self.assertFalse(
                any(c.startswith("apply ") for c in self._read_calls(calls_log)),
                "checker exit code 2 (bad input) must abort without invoking kubectl apply",
            )

    def test_make_reports_parse_error_without_inconsistent_message_on_post_apply_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env, calls_log = self._write_fake_kubectl(
                tmp,
                before={"items": []},
                after="{broken-after-apply",
            )
            res = self._run_make(env)
            self.assertNotEqual(res.returncode, 0)
            self.assertTrue(any(c.startswith("apply ") for c in self._read_calls(calls_log)))
            self.assertIn("failed to parse kubectl CRD JSON", res.stderr)
            self.assertNotIn("still inconsistent after apply", res.stderr)

    def test_make_fails_fast_on_unsupported_bundle_before_contacting_kubectl(self) -> None:
        for label, version, channel in (
            ("unsupported version", "v1.6.2", "experimental"),
            ("unsupported channel", GATEWAY_API_VERSION, "standard"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                env, calls_log = self._write_fake_kubectl(tmp, before={"items": []})
                res = self._run_make(env, version=version, channel=channel)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(f"unsupported Gateway API bundle {version} ({channel})", res.stderr)
                self.assertEqual(
                    self._read_calls(calls_log),
                    [],
                    "kubectl must not be called for unsupported bundle",
                )


class DocsAndReleaseDriftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.extract_report = _load_module(
            "extract_report_drift",
            os.path.join(REPO_ROOT, "deploy", "conformance", "extract-report.py"),
        )

    def _read(self, *parts: str) -> str:
        path = os.path.join(REPO_ROOT, *parts)
        self.assertTrue(
            os.path.exists(path),
            f"missing {os.path.join(*parts)} (check sparse-checkout list in .github/workflows/conformance.yml)",
        )
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def _require_match(self, pattern: str, text: str, label: str, flags: int = 0) -> re.Match[str]:
        match = re.search(pattern, text, flags)
        self.assertIsNotNone(match, f"could not find {label} matching {pattern!r}")
        assert match is not None
        return match

    def test_gateway_api_version_stays_aligned_across_docs_and_workflows(self) -> None:
        makefile = self._read("Makefile")
        gw_ver = self._require_match(
            r"^GATEWAY_API_VERSION\s*\?=\s*(v\d+\.\d+\.\d+)", makefile, "Makefile GATEWAY_API_VERSION", re.M
        ).group(1)
        self.assertEqual(self.extract_report.EXPECTED_GATEWAY_API_VERSION, gw_ver)

        conformance_wf = self._read(".github", "workflows", "conformance.yml")
        wf_ver = self._require_match(
            r"^\s*GATEWAY_API_VERSION:\s*(v\d+\.\d+\.\d+)", conformance_wf, "conformance.yml GATEWAY_API_VERSION", re.M
        ).group(1)
        self.assertEqual(wf_ver, gw_ver)

        go_mod = self._read("tests", "conformance", "go.mod")
        for mod in ("sigs.k8s.io/gateway-api", "sigs.k8s.io/gateway-api/conformance"):
            mod_ver = self._require_match(
                rf"^\s*{re.escape(mod)}\s+(v\d+\.\d+\.\d+)\b", go_mod, f"go.mod {mod}", re.M
            ).group(1)
            self.assertEqual(mod_ver, gw_ver)

        url_re = re.compile(r"https://github\.com/kubernetes-sigs/gateway-api/releases/download/(v[^/\s]+)/")
        for rel_parts in (("README.md",), ("docs", "deployment.md"), (".github", "workflows", "release.yml")):
            text = self._read(*rel_parts)
            found = url_re.findall(text)
            self.assertTrue(found, f"expected at least one gateway-api release URL in {os.path.join(*rel_parts)}")
            for ver in found:
                self.assertEqual(ver, gw_ver, f"stale gateway-api URL {ver} in {os.path.join(*rel_parts)}")

        claude_md = self._read(".claude", "CLAUDE.md")
        self.assertIn(f"Gateway API **{gw_ver}**", claude_md)
        self.assertIn(f"sigs.k8s.io/gateway-api/conformance@{gw_ver}/", claude_md)

    def test_conformance_counts_stay_aligned_across_readme_and_compliance_matrix(self) -> None:
        gw_ver = self.extract_report.EXPECTED_GATEWAY_API_VERSION
        total_cases = len(self.extract_report.EXPECTED_CASES)
        profiles: dict[str, tuple[int, int]] = self.extract_report.EXPECTED_PROFILES
        profile_sum = sum(core + ext for core, ext in profiles.values())

        readme = self._read("README.md")
        self.assertIn(f"Gateway%20API-{gw_ver}%20%C2%B7%20{total_cases}%2F{total_cases}-", readme)
        self.assertIn(f"Gateway API **{gw_ver}**", readme)
        self.assertIn(f"**{total_cases}/{total_cases}**", readme)
        self.assertIn(f"sums to {profile_sum} across profiles vs. {total_cases} distinct tests", readme)

        table_rows = re.findall(
            r"^\|\s*(HTTP|GRPC|TLS|TCP|UDP)\s*\|\s*(\d+)/(\d+)\s*\|\s*(\d+)/(\d+)\s*\|$",
            readme,
            re.M,
        )
        parsed_readme: dict[str, tuple[int, int]] = {}
        for short_name, c_pass, c_total, e_pass, e_total in table_rows:
            self.assertEqual(c_pass, c_total, f"README {short_name} core pass/total mismatch")
            self.assertEqual(e_pass, e_total, f"README {short_name} extended pass/total mismatch")
            parsed_readme[f"GATEWAY-{short_name}"] = (int(c_pass), int(e_pass))
        self.assertEqual(parsed_readme, profiles, "README conformance table drifted from extract-report.py")

        matrix = self._read("docs", "compliance-matrix.md")
        self.assertIn(f"Gateway API {gw_ver}", matrix)
        self.assertIn(f"{total_cases}/{total_cases} tests", matrix)
        self.assertIn(f"**{total_cases} of {total_cases}** Gateway API **{gw_ver}**", matrix)
        heading_prefixes = {
            "GATEWAY-HTTP": "Core HTTP Features",
            "GATEWAY-GRPC": "GRPC Features",
            "GATEWAY-TLS": "TLS Features",
            "GATEWAY-TCP": "TCP Features",
            "GATEWAY-UDP": "UDP Features",
        }
        self.assertEqual(set(heading_prefixes), set(profiles))
        for profile_name, heading in heading_prefixes.items():
            core, ext = profiles[profile_name]
            self.assertIn(f"### {heading} ({core}/{core} core, {ext}/{ext} extended)", matrix)

    def test_k3s_and_go_versions_stay_aligned(self) -> None:
        makefile = self._read("Makefile")
        k3s_image = self._require_match(
            r"^K3S_IMAGE\s*\?=\s*(rancher/k3s:v\d+\.\d+\.\d+-k3s\d+)", makefile, "Makefile K3S_IMAGE", re.M
        ).group(1)
        expected_k3s_ver = k3s_image.split(":", 1)[1].replace("-k3s", "+k3s")

        conformance_wf = self._read(".github", "workflows", "conformance.yml")
        wf_k3s_ver = self._require_match(
            r"^\s*K3S_VERSION:\s*(\S+)", conformance_wf, "conformance.yml K3S_VERSION", re.M
        ).group(1)
        self.assertEqual(wf_k3s_ver, expected_k3s_ver)

        deployment_md = self._read("docs", "deployment.md")
        k3s_refs = re.findall(r"rancher/k3s:v\d+\.\d+\.\d+-k3s\d+", deployment_md)
        self.assertGreaterEqual(len(k3s_refs), 2, "expected k3s image references in docs/deployment.md")
        for ref in k3s_refs:
            self.assertEqual(ref, k3s_image, f"stale k3s image {ref} in docs/deployment.md")

        go_mod = self._read("tests", "conformance", "go.mod")
        go_minor = self._require_match(r"^go\s+(\d+\.\d+)(?:\.\d+)?\b", go_mod, "go.mod go directive", re.M).group(1)

        dockerfile = self._read("deploy", "conformance", "Dockerfile.runner")
        docker_go = self._require_match(
            r"^FROM\s+golang:(\d+\.\d+)-alpine\b", dockerfile, "Dockerfile.runner golang image", re.M
        ).group(1)
        self.assertEqual(docker_go, go_minor)

        mise = tomllib.loads(self._read("mise.toml"))
        self.assertEqual(mise["tools"]["go"], go_minor)

        claude_md = self._read(".claude", "CLAUDE.md")
        claude_go = self._require_match(r"needs Go (\d+\.\d+)\b", claude_md, "CLAUDE.md Go version").group(1)
        self.assertEqual(claude_go, go_minor)

    def test_chart_crate_changelog_and_doc_helm_versions_stay_aligned(self) -> None:
        chart_yaml = self._read("deploy", "helm", "Chart.yaml")
        chart_version = self._require_match(
            r"^version:\s*['\"]?([^'\"\s]+)['\"]?\s*$", chart_yaml, "Chart.yaml version", re.M
        ).group(1)
        app_version = self._require_match(
            r"^appVersion:\s*['\"]?([^'\"\s]+)['\"]?\s*$", chart_yaml, "Chart.yaml appVersion", re.M
        ).group(1)
        self.assertRegex(chart_version, r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
        self.assertEqual(app_version, chart_version, "Chart.yaml appVersion must match version")

        workspace = tomllib.loads(self._read("Cargo.toml"))
        members = workspace["workspace"]["members"]
        self.assertTrue(members, "workspace Cargo.toml must list member crates")
        member_names: set[str] = set()
        for member in members:
            crate_toml = tomllib.loads(self._read(*member.split("/"), "Cargo.toml"))
            pkg = crate_toml["package"]
            member_names.add(pkg["name"])
            self.assertEqual(
                pkg["version"],
                chart_version,
                f"{member}/Cargo.toml version must match Chart.yaml ({chart_version})",
            )

        cargo_lock = tomllib.loads(self._read("Cargo.lock"))
        lock_versions = {
            pkg["name"]: pkg["version"]
            for pkg in cargo_lock.get("package", [])
            if pkg.get("name") in member_names and "source" not in pkg
        }
        self.assertEqual(
            lock_versions,
            {name: chart_version for name in member_names},
            f"Cargo.lock workspace crate versions must match Chart.yaml ({chart_version})",
        )

        changelog = self._read("CHANGELOG.md")
        self.assertRegex(
            changelog,
            re.compile(rf"^## \[{re.escape(chart_version)}\](?:\s|$)", re.M),
            f"CHANGELOG.md must contain a ## [{chart_version}] heading",
        )

        # Collapse shell line continuations so multi-line `helm ... --version X` commands match cleanly.
        helm_cmd_re = re.compile(r"helm\s+[^\n]*oci://ghcr\.io/minkgw/charts/minkgw[^\n]*")
        ver_flag_re = re.compile(r"--version(?:=|\s+)([^\s'\"`]+)")
        for rel_parts, min_count in ((("README.md",), 2), (("docs", "deployment.md"), 1)):
            collapsed = self._read(*rel_parts).replace("\\\n", " ")
            cmds = helm_cmd_re.findall(collapsed)
            self.assertGreaterEqual(
                len(cmds),
                min_count,
                f"expected at least {min_count} helm OCI install/upgrade commands in {os.path.join(*rel_parts)}",
            )
            for cmd in cmds:
                ver_match = ver_flag_re.search(cmd)
                self.assertIsNotNone(ver_match, f"helm command missing --version in {os.path.join(*rel_parts)}: {cmd}")
                assert ver_match is not None
                self.assertEqual(
                    ver_match.group(1),
                    chart_version,
                    f"helm --version {ver_match.group(1)} != Chart.yaml {chart_version} in {os.path.join(*rel_parts)}",
                )


if __name__ == "__main__":
    unittest.main()

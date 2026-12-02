#!/usr/bin/env python3
"""Table tests for conformance helper scripts (resolve-conformance-target.py, helm-push-oci.sh, extract-report.py)."""
import importlib.util
import os
import stat
import subprocess
import tempfile
import unittest

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))

_SPEC = importlib.util.spec_from_file_location(
    "resolve_conformance_target",
    os.path.join(SCRIPTS_DIR, "resolve-conformance-target.py"),
)
assert _SPEC is not None and _SPEC.loader is not None
resolver = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(resolver)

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
        cls.repo_root = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
        cls.script_path = os.path.join(cls.repo_root, "deploy", "conformance", "extract-report.py")
        spec = importlib.util.spec_from_file_location("extract_report", cls.script_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.extract_report = module

    def _build_report_yaml(
        self,
        *,
        version: str = "v1.7.0",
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
    @classmethod
    def setUpClass(cls) -> None:
        cls.repo_root = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
        cls.script_path = os.path.join(cls.repo_root, "deploy", "conformance", "check-gateway-crds.py")
        spec = importlib.util.spec_from_file_location("check_gateway_crds", cls.script_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.mod = module

    def _crd(self, name: str, version: str | None = "v1.7.0", channel: str | None = "experimental") -> dict:
        annotations: dict[str, str] = {}
        if version is not None:
            annotations[self.mod.VERSION_ANNOTATION] = version
        if channel is not None:
            annotations[self.mod.CHANNEL_ANNOTATION] = channel
        return {"metadata": {"name": name, "annotations": annotations}}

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

    def _full_v17_crds(self) -> list[dict]:
        return [self._crd(name) for name in self.OFFICIAL_V17_EXPERIMENTAL_CRDS] + [
            {"metadata": {"name": "widgets.example.com", "annotations": {}}},
        ]

    def test_accepts_consistent_v170_experimental_crds_and_ignores_unrelated_crds(self) -> None:
        self.assertEqual(len(self.mod.EXPECTED_CRDS), 14)
        self.assertEqual(set(self.mod.EXPECTED_CRDS), set(self.OFFICIAL_V17_EXPERIMENTAL_CRDS))
        errors = self.mod.check_crds({"items": self._full_v17_crds()}, "v1.7.0", "experimental")
        self.assertEqual(errors, [])

    def test_rejects_omission_of_any_official_experimental_crd(self) -> None:
        for omitted in (
            "xbackends.gateway.networking.x-k8s.io",
            "xbackendtrafficpolicies.gateway.networking.x-k8s.io",
            "xmeshes.gateway.networking.x-k8s.io",
            "xtelemetrypolicies.gateway.networking.x-k8s.io",
        ):
            with self.subTest(omitted=omitted):
                items = [
                    i for i in self._full_v17_crds() if i["metadata"]["name"] != omitted
                ]
                errors = self.mod.check_crds({"items": items}, "v1.7.0", "experimental")
                joined = "\n".join(errors)
                self.assertIn(omitted, joined, f"omitting {omitted} must fail validation")

    def test_detects_mixed_version_standard_channel_missing_and_stale_extra_crds(self) -> None:
        # Gateways is v1.7.0 experimental, but httproutes is v1.6.3 and tcproutes is standard,
        # plus an extra stale Gateway API CRD from v1.6.3 remains in the cluster.
        items = self._full_v17_crds()
        for item in items:
            if item["metadata"]["name"] == "httproutes.gateway.networking.k8s.io":
                item["metadata"]["annotations"][self.mod.VERSION_ANNOTATION] = "v1.6.3"
            elif item["metadata"]["name"] == "tcproutes.gateway.networking.k8s.io":
                item["metadata"]["annotations"][self.mod.CHANNEL_ANNOTATION] = "standard"
        items = [i for i in items if i["metadata"]["name"] != "udproutes.gateway.networking.k8s.io"]
        items.append(self._crd("backendlbpolicies.gateway.networking.k8s.io", version="v1.6.3", channel="experimental"))

        errors = self.mod.check_crds({"items": items}, "v1.7.0", "experimental")
        joined = "\n".join(errors)
        self.assertIn("udproutes.gateway.networking.k8s.io", joined)
        self.assertIn("httproutes.gateway.networking.k8s.io (bundle-version=v1.6.3", joined)
        self.assertIn("tcproutes.gateway.networking.k8s.io (bundle-version=v1.7.0, channel=standard)", joined)
        self.assertIn("backendlbpolicies.gateway.networking.k8s.io (bundle-version=v1.6.3", joined)

    def test_make_gateway_api_crds_fails_loudly_when_bundled_k3s_chart_is_active(self) -> None:
        import json as _json

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir)
            fake_kubectl = os.path.join(bin_dir, "kubectl")
            with open(fake_kubectl, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    "if [[ \"$*\" == *\"helmchart.helm.cattle.io/gateway-api-crd\"* ]]; then\n"
                    "  echo 'gateway-api-crd'\n"
                    "  exit 0\n"
                    "fi\n"
                    "exit 1\n"
                )
            os.chmod(fake_kubectl, stat.S_IRWXU)

            env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
            res = subprocess.run(
                ["make", "MISE=", "gateway-api-crds"],
                cwd=self.repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("kube-system/gateway-api-crd", res.stderr)
            self.assertIn("--disable=gateway-api-crd", res.stderr)

            # Without the bundled chart, a mixed cluster must NOT print "already installed";
            # it must report the mismatched CRD and invoke kubectl apply.
            apply_marker = os.path.join(tmp, "applied")
            mixed_items = self._full_v17_crds()
            for item in mixed_items:
                if item["metadata"]["name"] == "httproutes.gateway.networking.k8s.io":
                    item["metadata"]["annotations"][self.mod.VERSION_ANNOTATION] = "v1.6.3"
            mixed_path = os.path.join(tmp, "mixed.json")
            clean_path = os.path.join(tmp, "clean.json")
            with open(mixed_path, "w", encoding="utf-8") as fh:
                _json.dump({"items": mixed_items}, fh)
            with open(clean_path, "w", encoding="utf-8") as fh:
                _json.dump({"items": self._full_v17_crds()}, fh)

            with open(fake_kubectl, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    "if [[ \"$*\" == *\"helmchart.helm.cattle.io/gateway-api-crd\"* ]]; then\n"
                    "  exit 1\n"
                    "fi\n"
                    f"if [[ \"$1\" == \"apply\" ]]; then\n"
                    f"  touch \"{apply_marker}\"\n"
                    f"  exit 0\n"
                    f"fi\n"
                    f"if [[ -f \"{apply_marker}\" ]]; then\n"
                    f"  cat \"{clean_path}\"\n"
                    f"else\n"
                    f"  cat \"{mixed_path}\"\n"
                    f"fi\n"
                )
            os.chmod(fake_kubectl, stat.S_IRWXU)

            res2 = subprocess.run(
                ["make", "MISE=", "gateway-api-crds"],
                cwd=self.repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertNotIn("already installed", res2.stdout)
            self.assertIn("httproutes.gateway.networking.k8s.io (bundle-version=v1.6.3", res2.stderr)
            self.assertTrue(os.path.exists(apply_marker), "kubectl apply must run when any CRD mismatches")

            # Clean v1.7.0 experimental cluster takes the shortcut without calling kubectl apply.
            os.remove(apply_marker)
            with open(mixed_path, "w", encoding="utf-8") as fh:
                _json.dump({"items": self._full_v17_crds()}, fh)
            res3 = subprocess.run(
                ["make", "MISE=", "gateway-api-crds"],
                cwd=self.repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res3.returncode, 0, res3.stdout + res3.stderr)
            self.assertIn("already installed", res3.stdout)
            self.assertFalse(os.path.exists(apply_marker), "kubectl apply must not run when all CRDs match")

            # If a stale older CRD remains even after apply, gateway-api-crds must fail naming it.
            stale_items = self._full_v17_crds() + [
                self._crd("backendlbpolicies.gateway.networking.k8s.io", version="v1.6.3", channel="experimental")
            ]
            with open(mixed_path, "w", encoding="utf-8") as fh:
                _json.dump({"items": stale_items}, fh)
            with open(clean_path, "w", encoding="utf-8") as fh:
                _json.dump({"items": stale_items}, fh)
            res4 = subprocess.run(
                ["make", "MISE=", "gateway-api-crds"],
                cwd=self.repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res4.returncode, 0)
            self.assertIn("backendlbpolicies.gateway.networking.k8s.io (bundle-version=v1.6.3", res4.stderr)


if __name__ == "__main__":
    unittest.main()

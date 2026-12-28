#!/usr/bin/env python3
"""Table tests for conformance helper scripts (resolve-conformance-target.py, helm-push-oci.sh, delete-ci-versions.py, generate-sbom.py, extract-report.py, check-gateway-crds.py)."""
import contextlib
import datetime
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
GATEWAY_API_VERSION = "v1.7.1"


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
            # (name, input, expected_mode, expected_publish, expected_chart, expected_tag, expected_impl, expected_ext_authz)
            ("empty input triggers CI ghcr build", "", "ghcr", True, f"0.0.0-ci-{SHORT_SHA}", f"ci-{SHORT_SHA}", SHA, True),
            ("exact semver pre-auth 0.4.1", "0.4.1", "release", False, "0.4.1", "0.4.1", "0.4.1", False),
            ("v-prefixed exact semver pre-auth 0.4.1", "v0.4.1", "release", False, "0.4.1", "0.4.1", "0.4.1", False),
            ("prerelease semver pre-auth 0.4.1", "v0.4.1-rc.1", "release", False, "0.4.1-rc.1", "0.4.1-rc.1", "0.4.1-rc.1", False),
            ("exact semver pre-auth 0.4.2", "0.4.2", "release", False, "0.4.2", "0.4.2", "0.4.2", False),
            ("v-prefixed exact semver pre-auth 0.4.2", "v0.4.2", "release", False, "0.4.2", "0.4.2", "0.4.2", False),
            ("prerelease semver pre-auth 0.4.2", "0.4.2-rc.1", "release", False, "0.4.2-rc.1", "0.4.2-rc.1", "0.4.2-rc.1", False),
            ("ci prerelease semver", f"0.0.0-ci-{SHORT_SHA}", "release", False, f"0.0.0-ci-{SHORT_SHA}", f"0.0.0-ci-{SHORT_SHA}", f"0.0.0-ci-{SHORT_SHA}", False),
            ("exact semver 0.4.3 enables ext-authz", "0.4.3", "release", False, "0.4.3", "0.4.3", "0.4.3", True),
            ("prerelease semver 0.4.3 enables ext-authz", "0.4.3-rc.1", "release", False, "0.4.3-rc.1", "0.4.3-rc.1", "0.4.3-rc.1", True),
            ("exact semver 0.5.0 enables ext-authz", "0.5.0", "release", False, "0.5.0", "0.5.0", "0.5.0", True),
            ("v-prefixed prerelease 0.5.0 enables ext-authz", "v0.5.0-rc.1", "release", False, "0.5.0-rc.1", "0.5.0-rc.1", "0.5.0-rc.1", True),
            ("major semver 1.0.0 enables ext-authz", "1.0.0", "release", False, "1.0.0", "1.0.0", "1.0.0", True),
        ]
        for name, raw_input, mode, publish, chart_v, img_tag, impl_v, expected_ext_authz in valid_cases:
            with self.subTest(name=name, input=raw_input):
                target = resolver.resolve_target(
                    event_name="workflow_dispatch",
                    chart_version_input=raw_input,
                    github_sha=SHA,
                    repository="minkgw/minkgw",
                )
                self.assertTrue(target.should_run)
                self.assertEqual(target.run_ext_authz_e2e, expected_ext_authz)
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
        self.assertTrue(same_repo.run_ext_authz_e2e)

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
        self.assertTrue(fork_pr.run_ext_authz_e2e)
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
        self.assertTrue(deleted_fork_pr.run_ext_authz_e2e)

    def test_schedule_skip_and_run(self) -> None:
        unchanged = resolver.resolve_target(
            event_name="schedule",
            chart_version_input="",
            github_sha=SHA,
            repository="minkgw/minkgw",
            last_full_sha=SHA,
        )
        self.assertFalse(unchanged.should_run)
        self.assertFalse(unchanged.run_ext_authz_e2e)
        self.assertFalse(unchanged.publish)

        advanced = resolver.resolve_target(
            event_name="schedule",
            chart_version_input="",
            github_sha=SHA,
            repository="minkgw/minkgw",
            last_full_sha="0000000000000000000000000000000000000000",
        )
        self.assertTrue(advanced.should_run)
        self.assertTrue(advanced.run_ext_authz_e2e)
        self.assertTrue(advanced.publish)
        self.assertEqual(advanced.mode, "ghcr")

    def test_cli_writes_github_output_and_rejects_bad_input(self) -> None:
        script = os.path.join(SCRIPTS_DIR, "resolve-conformance-target.py")
        with tempfile.NamedTemporaryFile("r+", encoding="utf-8") as out:
            env = {
                **os.environ,
                "EVENT_NAME": "workflow_dispatch",
                "CHART_VERSION_INPUT": "v0.4.2",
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
            self.assertEqual(lines["chart_version"], "0.4.2")
            self.assertEqual(lines["run_ext_authz_e2e"], "false")

        with tempfile.NamedTemporaryFile("r+", encoding="utf-8") as out:
            env_41 = {
                **os.environ,
                "EVENT_NAME": "workflow_dispatch",
                "CHART_VERSION_INPUT": "v0.4.1",
                "GITHUB_SHA": SHA,
                "GITHUB_REPOSITORY": "minkgw/minkgw",
                "GITHUB_OUTPUT": out.name,
            }
            res_41 = subprocess.run(["python3", script], env=env_41, capture_output=True, text=True)
            self.assertEqual(res_41.returncode, 0, res_41.stderr)
            out.seek(0)
            lines_41 = dict(line.split("=", 1) for line in out.read().strip().splitlines())
            self.assertEqual(lines_41["chart_version"], "0.4.1")
            self.assertEqual(lines_41["run_ext_authz_e2e"], "false")

        with tempfile.NamedTemporaryFile("r+", encoding="utf-8") as out:
            env_50 = {
                **os.environ,
                "EVENT_NAME": "workflow_dispatch",
                "CHART_VERSION_INPUT": "0.5.0",
                "GITHUB_SHA": SHA,
                "GITHUB_REPOSITORY": "minkgw/minkgw",
                "GITHUB_OUTPUT": out.name,
            }
            res_50 = subprocess.run(["python3", script], env=env_50, capture_output=True, text=True)
            self.assertEqual(res_50.returncode, 0, res_50.stderr)
            out.seek(0)
            lines_50 = dict(line.split("=", 1) for line in out.read().strip().splitlines())
            self.assertEqual(lines_50["mode"], "release")
            self.assertEqual(lines_50["chart_version"], "0.5.0")
            self.assertEqual(lines_50["run_ext_authz_e2e"], "true")

            bad_env = {**env_50, "CHART_VERSION_INPUT": "v"}
            bad = subprocess.run(["python3", script], env=bad_env, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)


class DeleteCiVersionsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _load_module("delete_ci_versions", os.path.join(SCRIPTS_DIR, "delete-ci-versions.py"))

    @staticmethod
    def _version(ident: int, tags: list[str], age_days: float) -> dict:
        updated = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=age_days)
        return {
            "id": ident,
            "updated_at": updated.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "metadata": {"container": {"tags": tags}},
        }

    def _run(self, versions: list[dict], delete: str, fail_ids: tuple[int, ...] = ()) -> tuple[int, list[str]]:
        deleted: list[str] = []

        def api(*args: str) -> str:
            if args[0] == "--method":
                self.assertEqual(args[1], "DELETE")
                if int(args[2].rsplit("/", 1)[1]) in fail_ids:
                    raise subprocess.CalledProcessError(1, "gh")
                deleted.append(args[2])
                return ""
            page = int(args[0].rsplit("page=", 1)[1])
            return json.dumps(versions[(page - 1) * 100 : page * 100])

        env = {"RETENTION_DAYS": "7", "DELETE": delete}
        with (
            mock.patch.dict(os.environ, env),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = self.module.main(["charts/minkgw"], api)
        return code, [path.rsplit("/", 1)[1] for path in deleted]

    def test_deletes_only_old_versions_with_nothing_but_ci_tags(self) -> None:
        versions = [
            self._version(1, ["ci-6f40f145be63"], 8),
            self._version(2, ["0.0.0-ci-6f40f145be63"], 8),
            self._version(3, ["ci-6f40f145be63"], 6),
            self._version(4, ["0.8.2", "latest"], 400),
            self._version(5, ["ci-6f40f145be63", "0.8.2"], 400),
            self._version(6, [], 400),
            self._version(7, ["sha256-" + "0" * 64], 400),
            self._version(8, ["1.0.0-ci-6f40f145be63"], 400),
            self._version(9, ["ci-6f40f145be63-fix"], 400),
        ]
        self.assertEqual(self._run(versions, "true"), (0, ["1", "2"]))

    def test_deletes_nothing_unless_told_to(self) -> None:
        for delete in ("false", ""):
            self.assertEqual(self._run([self._version(1, ["ci-6f40f145be63"], 8)], delete), (0, []))

    def test_reads_every_page_and_continues_after_a_failed_delete(self) -> None:
        versions = [self._version(n, [f"ci-{n:012x}"], 8) for n in range(250)]
        code, deleted = self._run(versions, "true", fail_ids=(3,))
        self.assertEqual(code, 1)
        self.assertEqual(deleted, [str(n) for n in range(250) if n != 3])


class GenerateSbomTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _load_module("generate_sbom", os.path.join(SCRIPTS_DIR, "generate-sbom.py"))

    def test_lists_each_crate_once_with_its_source(self) -> None:
        crates = self.module.parse_tree(
            "app v0.8.2 (/src/crates/app)\tApache-2.0\n"
            "b v1.0.0+x\tMIT/Apache-2.0\n"
            "a v2.0.0\tMIT\n"
            "a v2.0.0\tMIT\n"
            "g v0.1.0 (https://github.com/x/g?rev=1#1)\t\n"
        )
        registry = {"source": self.module.CRATES_IO, "checksum": "c0"}
        lock = {
            "package": [
                {"name": "app", "version": "0.8.2"},
                {"name": "a", "version": "2.0.0", **registry},
                {"name": "a", "version": "1.0.0", **registry},
                {"name": "b", "version": "1.0.0+x", **registry},
                {"name": "g", "version": "0.1.0", "source": "git+https://github.com/x/g?rev=1#1"},
            ]
        }
        document = self.module.spdx("app", "t", crates, lock, "2026-01-01T00:00:00Z", "abc")
        found = {p["name"]: p for p in document["packages"]}
        self.assertEqual([p["name"] for p in document["packages"]], ["a", "app", "b", "g"])
        self.assertEqual(found["b"]["licenseDeclared"], "MIT OR Apache-2.0")
        self.assertEqual(found["b"]["externalRefs"][0]["referenceLocator"], "pkg:cargo/b@1.0.0%2Bx")
        self.assertEqual(found["a"]["checksums"][0]["checksumValue"], "c0")
        self.assertEqual(found["g"]["licenseDeclared"], "NOASSERTION")
        self.assertEqual(found["g"]["downloadLocation"], "git+https://github.com/x/g?rev=1#1")
        self.assertNotIn("externalRefs", found["app"])
        described = [r["relatedSpdxElement"] for r in document["relationships"] if r["relationshipType"] == "DESCRIBES"]
        self.assertEqual(described, [found["app"]["SPDXID"]])

    def test_rejects_output_it_does_not_understand(self) -> None:
        with self.assertRaises(ValueError):
            self.module.parse_tree("a 1.0.0\tMIT\n")
        with self.assertRaises(ValueError):
            self.module.spdx("app", "t", [], {"package": []}, "", "")


class HelmPushOciTests(unittest.TestCase):
    def test_sets_the_digest_output(self) -> None:
        digest = "sha256:" + "ab" * 32
        with tempfile.TemporaryDirectory() as tmp:
            stub_helm = os.path.join(tmp, "helm")
            output = os.path.join(tmp, "output")
            for printed, code in ((f"Pushed: x\nDigest: {digest}", 0), ("Pushed: x", 1)):
                with self.subTest(printed=printed):
                    with open(stub_helm, "w", encoding="utf-8") as fh:
                        fh.write(f"#!/usr/bin/env bash\necho '{printed}' >&2\n")
                    os.chmod(stub_helm, stat.S_IRWXU)
                    open(output, "w", encoding="utf-8").close()
                    res = subprocess.run(
                        ["bash", os.path.join(SCRIPTS_DIR, "helm-push-oci.sh"), "/tmp/fake.tgz", "oci://x"],
                        env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}", "GITHUB_OUTPUT": output},
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res.returncode, code, res.stderr)
                    with open(output, encoding="utf-8") as fh:
                        self.assertEqual(fh.read(), f"digest={digest}\n" if code == 0 else "")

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
            env.pop("GITHUB_OUTPUT", None)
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
            env.pop("GITHUB_OUTPUT", None)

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
        self.assertEqual(self.extract_report.EXPECTED_GATEWAY_API_VERSION, "v1.7.1")
        self.assertEqual(len(self.extract_report.EXPECTED_CASES), 147)
        self.assertIn("GatewayInfrastructureMetadata", self.extract_report.EXPECTED_CASES)
        self.assertIn("GatewayStaticAddresses", self.extract_report.EXPECTED_CASES)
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
            self.assertIn("PASS=147 FAIL=0 exit=0", res.stdout)
            self.assertTrue(os.path.exists(out_report))

    def test_v170_full_run_rejects_missing_newly_required_case(self) -> None:
        report_yaml = self._build_report_yaml()
        for omitted in (
            "HTTPRouteRuleOrder",
            "BackendTLSPolicyTLSRouteTerminate",
            "HTTPRouteBackendURLRewrite",
            "GRPCRouteRequestHeaderModifier",
            "GatewayStaticAddresses",
        ):
            with self.subTest(omitted=omitted):
                passed = set(self.extract_report.EXPECTED_CASES) - {omitted}
                errors = self.extract_report.validate_full_run(report_yaml, passed)
                self.assertTrue(
                    any(omitted in err and "missing 1/147" in err for err in errors),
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
    # Gateway API v1.7.1 experimental-install.yaml (never derived from mod.EXPECTED_CRDS).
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
        # Gateways is v1.7.1 experimental, but httproutes is v1.6.3 and tcproutes is standard,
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


if __name__ == "__main__":
    unittest.main()

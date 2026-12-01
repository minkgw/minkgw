#!/usr/bin/env python3
"""Table tests for .github/scripts/resolve-conformance-target.py and helm-push-oci.sh."""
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


if __name__ == "__main__":
    unittest.main()

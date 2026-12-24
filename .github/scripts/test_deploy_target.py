"""Tests for which cluster `make deploy` talks to."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AMBIENT = "/some/other/cluster.yaml"


class DeployTargetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.log = self.tmp / "calls"
        self.local = self.tmp / "kubeconfig-local.yaml"

    def stub(self, name, script):
        path = self.tmp / name
        path.write_text(f"#!/bin/sh\n{script}\n")
        path.chmod(0o755)
        return path

    def deploy(self, *args, kubeconfig_write=None):
        """Run `make deploy` with stubbed tools; return the result and cluster calls."""
        if kubeconfig_write is None:
            kubeconfig_write = f'echo config > "{self.local}"; echo "{self.local}"'
        mise = self.stub(
            "mise",
            f'case "$*" in "k3d kubeconfig write minkgw-local") {kubeconfig_write}; exit;; esac\n'
            f'case "$1" in kubectl|helm) echo "$KUBECONFIG $*" >> "{self.log}";; esac',
        )
        # Stands in for the CRD checker and for the free-space lookup.
        python = self.stub("python", 'case "$1" in -c) echo 999;; *) cat >/dev/null;; esac')
        env = dict(os.environ, KUBECONFIG=AMBIENT)
        env.pop("MAKEFLAGS", None)
        result = subprocess.run(
            ["make", "--no-print-directory", "deploy", f"MISE={mise}", f"PYTHON={python}", *args],
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
        )
        calls = self.log.read_text().splitlines() if self.log.exists() else []
        return result, calls

    def test_every_cluster_call_uses_the_local_cluster(self):
        result, calls = self.deploy()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(any(" kubectl get crd" in call for call in calls), calls)
        self.assertTrue(any(" helm upgrade --install" in call for call in calls), calls)
        for call in calls:
            self.assertTrue(call.startswith(f"{self.local} "), call)

    def test_a_kubeconfig_on_the_command_line_does_not_override_the_pin(self):
        result, calls = self.deploy(f"KUBECONFIG={AMBIENT}")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(calls)
        for call in calls:
            self.assertTrue(call.startswith(f"{self.local} "), call)

    def test_unknown_platform_makes_no_cluster_calls(self):
        for platform in ("k3D", "", "k3d colima"):
            with self.subTest(platform=platform):
                result, calls = self.deploy(f"PLATFORM={platform}")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unknown PLATFORM", result.stderr)
                self.assertEqual(calls, [])

    def test_stops_when_the_kubeconfig_cannot_be_written(self):
        result, calls = self.deploy(kubeconfig_write="exit 1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_stops_when_no_kubeconfig_is_returned(self):
        result, calls = self.deploy(kubeconfig_write=":")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_other_platforms_keep_the_callers_kubeconfig(self):
        result, calls = self.deploy("PLATFORM=colima")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(calls)
        for call in calls:
            self.assertTrue(call.startswith(f"{AMBIENT} "), call)


if __name__ == "__main__":
    unittest.main()

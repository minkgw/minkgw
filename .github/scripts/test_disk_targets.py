"""Tests for the Makefile's disk guard (`disk-check`, `disk-report`)."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GIB_IN_KIB = 1024 * 1024


class DiskTargetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def fake(self, name, script):
        path = self.tmp / name
        path.write_text(f"#!/bin/sh\n{script}\n")
        path.chmod(0o755)

    def fake_df(self, free_kib):
        """A POSIX `df`: it has no BSD-only `-g`, as on Linux."""
        self.fake(
            "df",
            'case "$1" in -Pk|-h) ;; *) echo "df: invalid option" >&2; exit 1;; esac\n'
            'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\n'
            f'echo "/dev/root 999999999 1 {free_kib} 1% /"',
        )

    def make(self, *args):
        env = dict(os.environ, HOME=str(self.tmp), PATH=f"{self.tmp}{os.pathsep}{os.environ['PATH']}")
        env.pop("MAKEFLAGS", None)
        return subprocess.run(
            ["make", "--no-print-directory", *args],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )

    def test_disk_check_passes_at_the_minimum(self):
        self.fake_df(20 * GIB_IN_KIB)
        result = self.make("disk-check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")

    def test_disk_check_refuses_below_the_minimum(self):
        self.fake_df(20 * GIB_IN_KIB - 1)
        result = self.make("disk-check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("19 GiB free", result.stdout)

    def test_disk_check_refuses_when_free_space_is_unknown(self):
        self.fake("df", "exit 1")
        result = self.make("disk-check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot read free space", result.stdout)

    def test_disk_check_works_with_the_system_df(self):
        result = self.make("disk-check", "DISK_MIN_FREE_GB=999999999")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GiB free", result.stdout)

    def test_disk_report_succeeds_without_docker_desktop(self):
        self.fake_df(30 * GIB_IN_KIB)
        self.fake("docker", "exit 1")
        result = self.make("disk-report")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Docker.raw", result.stdout)


if __name__ == "__main__":
    unittest.main()

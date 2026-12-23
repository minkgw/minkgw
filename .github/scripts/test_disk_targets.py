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

    def fake_disk_usage(self, body):
        """Replace `shutil.disk_usage` in every Python that `make` starts."""
        (self.tmp / "sitecustomize.py").write_text(
            f"import shutil\n\ndef disk_usage(path):\n    {body}\n\nshutil.disk_usage = disk_usage\n"
        )

    def fake_free(self, free_kib):
        self.fake_df(free_kib)
        self.fake_disk_usage(f"return shutil._ntuple_diskusage(0, 0, {free_kib} * 1024)")

    def make(self, *args):
        env = dict(os.environ, HOME=str(self.tmp), PATH=f"{self.tmp}{os.pathsep}{os.environ['PATH']}", PYTHONPATH=str(self.tmp))
        env.pop("MAKEFLAGS", None)
        return subprocess.run(
            ["make", "--no-print-directory", *args],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )

    def test_disk_check_passes_at_the_minimum(self):
        self.fake_free(20 * GIB_IN_KIB)
        result = self.make("disk-check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")

    def test_disk_check_refuses_below_the_minimum(self):
        self.fake_free(20 * GIB_IN_KIB - 1)
        result = self.make("disk-check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("19 GiB free", result.stdout)

    def test_disk_check_is_not_misled_by_spaces_in_the_filesystem_name(self):
        self.fake_free(GIB_IN_KIB)
        self.fake("df", 'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\n'
                        'echo "//nas/Team Share 104857600 103809024 1048576 99% /home"')
        result = self.make("disk-check")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("1 GiB free", result.stdout)

    def test_disk_check_refuses_when_free_space_is_unknown(self):
        self.fake("df", "exit 1")
        self.fake_disk_usage('raise OSError("lookup failed")')
        result = self.make("disk-check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot read free space", result.stdout)

    def test_disk_check_works_with_the_real_filesystem(self):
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

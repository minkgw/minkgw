#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/{badge,docs-only,publish-badges,verify-badges-render}.sh."""

import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
CI_SCRIPTS_DIR = REPO_ROOT / "scripts" / "ci"


def _run(cmd: list[str], cwd: pathlib.Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        text=True,
        capture_output=True,
        check=False,
    )


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = _run(["git", *args], cwd=repo)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
    return proc


def _init_repo_with_remote(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, str]:
    remote = tmp_path / "remote.git"
    work = tmp_path / "work"
    _run(["git", "init", "--bare", "--initial-branch=main", str(remote)])
    _run(["git", "clone", str(remote), str(work)])
    _git(work, "config", "user.name", "Test Bot")
    _git(work, "config", "user.email", "test@example.com")
    (work / "README.md").write_text("# test\n", encoding="utf-8")
    (work / "src").mkdir()
    (work / "src" / "lib.rs").write_text("pub fn f() -> u32 { 1 }\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "initial commit")
    _git(work, "push", "-u", "origin", "main")
    sha = _git(work, "rev-parse", "HEAD").stdout.strip()
    return remote, work, sha


class BadgeScriptsTests(unittest.TestCase):
    def test_ci_scripts_exist_executable_and_pass_sh_n(self) -> None:
        expected = ("badge.sh", "docs-only.sh", "publish-badges.sh", "verify-badges-render.sh")
        for name in expected:
            path = CI_SCRIPTS_DIR / name
            self.assertTrue(path.is_file(), f"missing CI script: {path}")
            mode = path.stat().st_mode
            self.assertTrue(mode & stat.S_IXUSR, f"CI script not executable: {path}")
            proc = _run(["sh", "-n", str(path)])
            self.assertEqual(proc.returncode, 0, f"sh -n failed for {name}: {proc.stderr}")

    def test_badge_sh_colors_escaping_and_validation(self) -> None:
        badge_sh = str(CI_SCRIPTS_DIR / "badge.sh")
        named_colors = {
            "brightgreen": "#4c1",
            "green": "#97ca00",
            "yellowgreen": "#a4a61d",
            "yellow": "#dfb317",
            "orange": "#fe7d37",
            "red": "#e05d44",
            "grey": "#9f9f9f",
            "gray": "#9f9f9f",
            "lightgrey": "#9f9f9f",
            "lightgray": "#9f9f9f",
        }
        for name, expected_hex in named_colors.items():
            proc = _run(["sh", badge_sh, "coverage", "88.5%", name])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(f'fill="{expected_hex}"', proc.stdout)
            root = ET.fromstring(proc.stdout)
            self.assertEqual(root.attrib["aria-label"], "coverage: 88.5%")

        for hex_color in ("#abc", "#12aBcD"):
            proc = _run(["sh", badge_sh, "tests", "42 passed", hex_color])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(f'fill="{hex_color}"', proc.stdout)
            ET.fromstring(proc.stdout)

        # XML escaping of & < > " '
        proc = _run(["sh", badge_sh, "a&b<c>", "\"x'y\"", "green"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("a&amp;b&lt;c&gt;", proc.stdout)
        self.assertIn("&quot;x&apos;y&quot;", proc.stdout)
        root = ET.fromstring(proc.stdout)
        self.assertEqual(root.attrib["aria-label"], "a&b<c>: \"x'y\"")

        # Invalid color exits 2
        for bad_color in ("blue", "not-a-color", "#12", "#12345", "#gggggg"):
            proc = _run(["sh", badge_sh, "coverage", "50%", bad_color])
            self.assertEqual(proc.returncode, 2, f"expected exit 2 for {bad_color!r}, got {proc.returncode}")

    def test_docs_only_sh_classification_and_no_renames(self) -> None:
        docs_only = str(CI_SCRIPTS_DIR / "docs-only.sh")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            _, work, base = _init_repo_with_remote(tmp_path)

            # Markdown and LICENSE changes -> exit 0
            (work / "README.md").write_text("# updated\n", encoding="utf-8")
            (work / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
            (work / "docs").mkdir()
            (work / "docs" / "GUIDE.md").write_text("guide\n", encoding="utf-8")
            (work / "docs" / "LICENSE").write_text("notice\n", encoding="utf-8")
            _git(work, "add", "-A")
            _git(work, "commit", "-m", "docs and license only")
            docs_head = _git(work, "rev-parse", "HEAD").stdout.strip()

            proc = _run(["sh", docs_only, base, docs_head], cwd=work)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            # Code edit -> exit 1
            (work / "src" / "lib.rs").write_text("pub fn f() -> u32 { 2 }\n", encoding="utf-8")
            _git(work, "add", "-A")
            _git(work, "commit", "-m", "code change")
            code_head = _git(work, "rev-parse", "HEAD").stdout.strip()

            proc = _run(["sh", docs_only, docs_head, code_head], cwd=work)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("src/lib.rs is not documentation", proc.stdout)

            # Renaming a code file into a .md file must still exit 1 (--no-renames)
            _git(work, "mv", "src/lib.rs", "docs/moved.md")
            _git(work, "commit", "-m", "rename code to md")
            rename_head = _git(work, "rev-parse", "HEAD").stdout.strip()

            proc = _run(["sh", docs_only, code_head, rename_head], cwd=work)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("src/lib.rs is not documentation", proc.stdout)

    def test_publish_badges_sh_lifecycle(self) -> None:
        publish_sh = str(CI_SCRIPTS_DIR / "publish-badges.sh")
        git_env = {
            "GIT_AUTHOR_NAME": "github-actions[bot]",
            "GIT_AUTHOR_EMAIL": "41898282+github-actions[bot]@users.noreply.github.com",
            "GIT_COMMITTER_NAME": "github-actions[bot]",
            "GIT_COMMITTER_EMAIL": "41898282+github-actions[bot]@users.noreply.github.com",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            remote, work, sha1 = _init_repo_with_remote(tmp_path)

            cov_json = tmp_path / "coverage.json"
            cov_log = tmp_path / "coverage.log"

            def write_inputs(pct: float, counts: list[int]) -> None:
                cov_json.write_text(
                    json.dumps({"data": [{"totals": {"lines": {"percent": pct}}}]}),
                    encoding="utf-8",
                )
                lines = [f"test result: ok. {c} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out" for c in counts]
                cov_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

            # 1. Initial publish creates orphan `badges` branch with formatted % + summed tests
            write_inputs(84.26, [502, 510, 29, 386, 1, 0])
            proc = _run(["sh", publish_sh, "main", sha1, str(cov_json), str(cov_log)], cwd=work, env=git_env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("published main to origin/badges (coverage 84.3%, 1428 tests", proc.stdout)

            inspect_dir = tmp_path / "inspect"
            _run(["git", "clone", "--branch", "badges", str(remote), str(inspect_dir)])
            summary = json.loads((inspect_dir / "main" / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["branch"], "main")
            self.assertEqual(summary["lines_percent"], 84.3)
            self.assertEqual(summary["tests_passed"], 1428)
            cov_svg = (inspect_dir / "main" / "coverage.svg").read_text(encoding="utf-8")
            tests_svg = (inspect_dir / "main" / "tests.svg").read_text(encoding="utf-8")
            self.assertIn("84.3%", cov_svg)
            self.assertIn("#97ca00", cov_svg)  # green (80..89)
            self.assertIn("1428 passed", tests_svg)
            self.assertIn("#4c1", tests_svg)  # brightgreen
            ET.fromstring(cov_svg)
            ET.fromstring(tests_svg)
            badges_tip_1 = _git(inspect_dir, "rev-parse", "HEAD").stdout.strip()

            # 2. Re-running with identical values is a no-op (no extra commit on badges)
            proc = _run(["sh", publish_sh, "main", sha1, str(cov_json), str(cov_log)], cwd=work, env=git_env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("badges unchanged for main", proc.stdout)
            _git(inspect_dir, "pull", "-q")
            self.assertEqual(_git(inspect_dir, "rev-parse", "HEAD").stdout.strip(), badges_tip_1)

            # 3. Source branch advances with a docs-only commit -> publishing still succeeds
            (work / "README.md").write_text("# docs bump\n", encoding="utf-8")
            _git(work, "add", "README.md")
            _git(work, "commit", "-m", "docs-only bump")
            _git(work, "push", "-q", "origin", "main")

            write_inputs(92.04, [1500])
            proc = _run(["sh", publish_sh, "main", sha1, str(cov_json), str(cov_log)], cwd=work, env=git_env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("documentation changes only; publishing", proc.stdout)
            self.assertIn("published main to origin/badges (coverage 92.0%, 1500 tests", proc.stdout)

            _git(inspect_dir, "pull", "-q")
            cov_svg_2 = (inspect_dir / "main" / "coverage.svg").read_text(encoding="utf-8")
            self.assertIn("92.0%", cov_svg_2)
            self.assertIn("#4c1", cov_svg_2)  # brightgreen (>=90)
            badges_tip_2 = _git(inspect_dir, "rev-parse", "HEAD").stdout.strip()
            self.assertNotEqual(badges_tip_2, badges_tip_1)

            # 4. Verify remaining color tiers (yellowgreen 70-79, yellow 60-69, red <60) on feature branch
            _git(work, "checkout", "-b", "feature/colors")
            _git(work, "push", "-q", "origin", "feature/colors")
            feat_sha = _git(work, "rev-parse", "HEAD").stdout.strip()
            for pct, expected_fill in ((75.0, "#a4a61d"), (65.0, "#dfb317"), (59.9, "#e05d44")):
                write_inputs(pct, [10])
                proc = _run(
                    ["sh", publish_sh, "feature/colors", feat_sha, str(cov_json), str(cov_log)],
                    cwd=work,
                    env=git_env,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                _git(inspect_dir, "pull", "-q")
                feat_svg = (inspect_dir / "feature/colors" / "coverage.svg").read_text(encoding="utf-8")
                self.assertIn(expected_fill, feat_svg)

            badges_tip_3 = _git(inspect_dir, "rev-parse", "HEAD").stdout.strip()

            _git(work, "checkout", "main")

            # 5. Source branch advances with a code commit -> superseded (exit 0, no overwrite)
            (work / "src" / "lib.rs").write_text("pub fn f() -> u32 { 3 }\n", encoding="utf-8")
            _git(work, "add", "src/lib.rs")
            _git(work, "commit", "-m", "code advance")
            _git(work, "push", "-q", "origin", "main")

            write_inputs(50.0, [1])
            proc = _run(["sh", publish_sh, "main", sha1, str(cov_json), str(cov_log)], cwd=work, env=git_env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("superseded, not publishing", proc.stdout)
            _git(inspect_dir, "pull", "-q")
            self.assertEqual(_git(inspect_dir, "rev-parse", "HEAD").stdout.strip(), badges_tip_3)

    def test_verify_badges_render_sh_checks_html_and_svg_headers(self) -> None:
        verify_sh = str(CI_SCRIPTS_DIR / "verify-badges-render.sh")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            html_file = tmp_path / "readme.html"
            headers_file = tmp_path / "headers.txt"
            mock_curl = bin_dir / "curl"
            mock_curl.write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *api.github.com/repos/*) cat \"$MOCK_HTML_FILE\" ;;\n"
                "  *raw.githubusercontent.com/*) cat \"$MOCK_HEADERS_FILE\" ;;\n"
                "  *) echo \"unexpected curl args: $*\" >&2; exit 9 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            mock_curl.chmod(0o755)
            env = {
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "GH_TOKEN": "test-token",
                "MOCK_HTML_FILE": str(html_file),
                "MOCK_HEADERS_FILE": str(headers_file),
            }

            # 1. Happy path: both badges present once each, 200 image/svg+xml
            html_file.write_text(
                '<p>'
                '<img src="https://github.com/minkgw/minkgw/raw/badges/main/tests.svg" alt="Tests">'
                '<img src="https://github.com/minkgw/minkgw/raw/badges/main/coverage.svg" alt="Coverage">'
                '</p>\n',
                encoding="utf-8",
            )
            headers_file.write_text("HTTP/2 200\r\ncontent-type: image/svg+xml; charset=utf-8\r\n\r\n", encoding="utf-8")
            proc = _run(["sh", verify_sh, "minkgw/minkgw", "main"], env=env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("200 image/svg+xml", proc.stdout)

            # 2. Missing coverage badge -> exit 1
            html_file.write_text(
                '<img src="https://github.com/minkgw/minkgw/raw/badges/main/tests.svg">\n',
                encoding="utf-8",
            )
            proc = _run(["sh", verify_sh, "minkgw/minkgw", "main"], env=env)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("does not embed badges/main/coverage.svg", proc.stderr)

            # 3. Non-SVG content type -> exit 1
            html_file.write_text(
                '<img src="https://github.com/minkgw/minkgw/raw/badges/main/tests.svg">'
                '<img src="https://github.com/minkgw/minkgw/raw/badges/main/coverage.svg">\n',
                encoding="utf-8",
            )
            headers_file.write_text("HTTP/2 404\r\ncontent-type: text/plain\r\n\r\n", encoding="utf-8")
            proc = _run(["sh", verify_sh, "minkgw/minkgw", "main"], env=env)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("is not served as SVG", proc.stderr)


if __name__ == "__main__":
    unittest.main()

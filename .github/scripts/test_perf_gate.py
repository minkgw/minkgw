#!/usr/bin/env python3
"""Offline unit tests for the performance gate, scripts/ci/perf-gate.py."""

import fcntl
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "scripts" / "ci" / "perf-gate.py"

_spec = importlib.util.spec_from_file_location("perf_gate", GATE_PATH)
assert _spec is not None and _spec.loader is not None
gate = importlib.util.module_from_spec(_spec)
sys.modules["perf_gate"] = gate
_spec.loader.exec_module(gate)


def _accept(scenario: str, limit: float | None, reason: str = "because") -> dict:
    return {scenario: gate.Accepted(scenario, limit, reason)}


class CompareTests(unittest.TestCase):
    def _failed(self, base: dict, head: dict, accepted: dict | None = None) -> list[str]:
        return [r.scenario for r in gate.compare(base, head, 5.0, accepted or {}) if r.failed]

    def test_limit_is_inclusive_and_improvements_pass(self) -> None:
        base = {"below": 1000, "at": 1000, "above": 1000, "faster": 1000}
        head = {"below": 1049, "at": 1050, "above": 1051, "faster": 100}
        rows = gate.compare(base, head, 5.0, {})
        self.assertEqual([r.scenario for r in rows if r.failed], ["above"])
        self.assertEqual([r.change for r in rows], [4.9, 5.0, 5.1, -90.0])

    def test_one_regression_is_not_hidden_by_improvements(self) -> None:
        self.assertEqual(self._failed({"a": 100, "b": 100}, {"a": 10, "b": 200}), ["b"])

    def test_new_scenarios_are_reported_and_removed_ones_fail(self) -> None:
        rows = gate.compare({"old": 10, "kept": 10}, {"kept": 10, "new": 99}, 5.0, {})
        self.assertEqual([r.scenario for r in rows], ["kept", "new", "old"])
        self.assertEqual([r.failed for r in rows], [False, False, True])
        self.assertIn("no baseline", rows[1].verdict)

    def test_accepted_entries_raise_only_their_own_scenario_to_their_own_limit(self) -> None:
        base, head = {"a": 100, "b": 100}, {"a": 120, "b": 120}
        self.assertEqual(self._failed(base, head, _accept("a", 20.0)), ["b"])
        self.assertEqual(self._failed(base, head, _accept("a", 19.0)), ["a", "b"])
        # An entry can also hold a scenario to less than the default.
        self.assertEqual(self._failed({"a": 100}, {"a": 103}, _accept("a", 2.0)), ["a"])
        rows = gate.compare({"a": 100}, {"a": 120}, 5.0, _accept("a", 20.0, "needs it"))
        self.assertEqual(rows[0].verdict, "accepted: needs it")

    def test_a_removal_needs_a_removal_entry_and_vice_versa(self) -> None:
        both = {"a": 100, "b": 100}
        self.assertEqual(self._failed(both, {"b": 100}, _accept("a", None)), [])
        self.assertEqual(self._failed(both, {"b": 100}, _accept("a", 50.0)), ["a"])
        self.assertEqual(self._failed(both, {"a": 120, "b": 100}, _accept("a", None)), ["a"])

    def test_nothing_measured_and_unknown_scenarios_are_errors(self) -> None:
        with self.assertRaisesRegex(gate.GateError, "no scenario"):
            gate.compare({"a": 1}, {}, 5.0, {})
        with self.assertRaisesRegex(gate.GateError, "unknown scenarios"):
            gate.compare({"a": 1}, {"a": 1}, 5.0, _accept("typo", 10.0))

    def test_report_names_failures_and_keeps_reasons_inside_their_cell(self) -> None:
        rows = gate.compare({"a": 1000, "b": 1000}, {"a": 2000, "b": 1100}, 5.0, _accept("b", 10.0, "x | y\nz"))
        report = gate.render(rows, "abc")
        self.assertIn("| `a` | 1,000 | 2,000 | +100.00% | **regressed**, limit +5% |", report)
        self.assertIn(r"accepted: x \| y z |", report)
        self.assertIn("failed for a.", report)
        self.assertIn("passed", gate.render(rows[1:], "abc"))


class ConfigTests(unittest.TestCase):
    def test_repository_config_is_valid(self) -> None:
        limit, _ = gate.parse_config((REPO_ROOT / gate.CONFIG).read_text(encoding="utf-8"))
        self.assertGreater(limit, 0)

    def test_the_documented_example_parses(self) -> None:
        text = (REPO_ROOT / gate.CONFIG).read_text(encoding="utf-8")
        example = "\n".join(line[4:] for line in text.splitlines() if line.startswith("#   "))
        _, accepted = gate.parse_config(f"max_increase_percent = 5\n{example}")
        self.assertEqual([(a.scenario, a.limit) for a in accepted], [("apply_config_cold", 12.0)])

    def test_invalid_configs_are_rejected(self) -> None:
        ok = "max_increase_percent = 5\n[[accepted]]\nscenario = 'a'\n"
        for text in (
            "",
            "max_increase_percent = -1",
            "max_increase_percent = nan",
            "max_increase_percent = inf",
            "max_increase_percent = true",
            "max_increase_percent = '5'",
            "max_increase_percent = 5\ntypo = 1",
            "max_increase_percent = 5\naccepted = 1",
            "not toml",
            ok + "removed = true",
            ok + "removed = true\nreason = ' '",
            ok + "reason = 'r'",
            ok + "reason = 'r'\nremoved = false",
            ok + "reason = 'r'\nremoved = true\nmax_increase_percent = 9",
            ok + "reason = 'r'\nmax_increase_percent = 'x'",
        ):
            with self.subTest(text=text), self.assertRaises(gate.GateError):
                gate.parse_config(text)

    def test_only_entries_the_change_adds_or_edits_count(self) -> None:
        old = gate.Accepted("a", 10.0, "r")
        edited = gate.Accepted("a", 12.0, "r")
        self.assertEqual(gate.new_accepted([old], [old]), {})
        self.assertEqual(gate.new_accepted([old, edited], [old]), {"a": edited})
        self.assertEqual(gate.new_accepted([old], []), {"a": old})
        with self.assertRaisesRegex(gate.GateError, "more than one"):
            gate.new_accepted([old, edited], [])


class MeasurementTests(unittest.TestCase):
    def test_callgrind_output_without_a_count_is_an_error(self) -> None:
        self.assertEqual(gate.parse_callgrind("version: 1\nevents: Ir\n\nfn=(1)\ntotals: 1234\n"), 1234)
        for text in ("", "events: Ir\n", "events: Ir\ntotals: 0\n", "events: Dr\ntotals: 5\n"):
            with self.subTest(text=text), self.assertRaises(gate.GateError):
                gate.parse_callgrind(text)

    def test_median_ignores_one_outlier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = pathlib.Path(tmp, "bench")
            exe.write_text("#!/bin/sh\necho a\n", encoding="utf-8")
            exe.chmod(0o755)
            values = iter([10, 99, 11])
            self.assertEqual(gate.measure([exe], lambda *_: next(values)), {"a": 11})
            with self.assertRaisesRegex(gate.GateError, "two scenarios"):
                gate.measure([exe, exe], lambda *_: 1)


# Reports each package's bench from the `counts` file of the tree it runs in.
FAKE_CARGO = """#!/usr/bin/env python3
import json, os, pathlib, sys
if pathlib.Path("broken").exists():
    sys.exit(101)
for package in ("minkgw-dataplane-core", "minkgw-controller"):
    crate = pathlib.Path("crates", package)
    if 'name = "perf_gate"' not in (crate / "Cargo.toml").read_text():
        sys.exit(101)
    print(json.dumps({"target": {"name": "perf_gate"}, "executable": str((crate / "bench").resolve())}))
"""
FAKE_BENCH = """#!/bin/sh
cut -d' ' -f1 "$(dirname "$0")/src/counts"
"""
FAKE_VALGRIND = """#!/usr/bin/env python3
import pathlib, sys
out = next(a for a in sys.argv if a.startswith("--callgrind-out-file=")).split("=", 1)[1]
exe, scenario = sys.argv[-2:]
counts = dict(l.split() for l in (pathlib.Path(exe).parent / "src/counts").read_text().splitlines())
if counts[scenario] == "crash":
    sys.exit(101)
pathlib.Path(out).write_text(f"events: Ir\\ntotals: {counts[scenario]}\\n")
"""


class EndToEndTests(unittest.TestCase):
    """The whole script on a small repository, with cargo and valgrind faked."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = pathlib.Path(tmp.name, "repo")
        self.bin = pathlib.Path(tmp.name, "bin")
        self.bin.mkdir()
        for name, text in (("cargo", FAKE_CARGO), ("valgrind", FAKE_VALGRIND)):
            (self.bin / name).write_text(text, encoding="utf-8")
            (self.bin / name).chmod(0o755)
        (self.repo / "scripts" / "ci").mkdir(parents=True)
        shutil.copy(GATE_PATH, self.repo / "scripts" / "ci")
        self.write(gate.CONFIG, "max_increase_percent = 5\n")
        self.write(".gitignore", "target/\n")
        for package, files in gate.BENCHES.items():
            self.write(f"crates/{package}/Cargo.toml", "[package]\n" + gate.BENCH_STANZA)
            for name in files:
                self.write(f"crates/{package}/{name}", "// bench\n")
            self.write(f"crates/{package}/bench", FAKE_BENCH)
            (self.repo / "crates" / package / "bench").chmod(0o755)
        self.counts("minkgw-controller", "compile 1000")
        self.counts("minkgw-dataplane-core", "plan 1000")
        self.git("init", "-q", "--initial-branch=main")
        self.commit()

    def write(self, name: str, text: str) -> None:
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def counts(self, package: str, *lines: str) -> None:
        self.write(f"crates/{package}/src/counts", "\n".join(lines) + "\n")

    def git(self, *args: str) -> str:
        identity = ["-c", "user.name=Test Bot", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]
        return subprocess.run(
            ["git", *identity, *args], cwd=self.repo, check=True, text=True, capture_output=True
        ).stdout

    def commit(self) -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "commit")

    def start_gate(self, *args: str) -> subprocess.Popen[str]:
        env = {k: v for k, v in os.environ.items() if k not in ("CARGO_TARGET_DIR", "GITHUB_STEP_SUMMARY")}
        env["PATH"] = f"{self.bin}{os.pathsep}{env['PATH']}"
        return subprocess.Popen(
            [sys.executable, "scripts/ci/perf-gate.py", *(args or ("--base", "HEAD"))],
            cwd=self.repo, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        worktrees = self.git("worktree", "list")
        gate_run = self.start_gate(*args)
        stdout, stderr = gate_run.communicate()
        self.assertEqual(self.git("worktree", "list"), worktrees, "only the run's own worktree is removed")
        return subprocess.CompletedProcess(gate_run.args, gate_run.returncode, stdout, stderr)

    def accept(self, *entries: tuple[int, str]) -> None:
        self.write(gate.CONFIG, "max_increase_percent = 5\n" + "".join(
            f"[[accepted]]\nscenario = 'plan'\nmax_increase_percent = {limit}\nreason = '{reason}'\n"
            for limit, reason in entries
        ))

    def test_unchanged_passes_and_a_regression_fails(self) -> None:
        proc = self.run_gate()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.counts("minkgw-dataplane-core", "plan 1100")
        proc = self.run_gate()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("| `plan` | 1,000 | 1,100 | +10.00% | **regressed**", proc.stdout)
        self.assertIn(f"accept it in `{gate.CONFIG}` in this change", proc.stdout)

    def test_an_accepted_regression_does_not_carry_over_to_the_next_change(self) -> None:
        self.counts("minkgw-dataplane-core", "plan 1100")
        entry = "[[accepted]]\nscenario = 'plan'\nmax_increase_percent = 10\nreason = 'r'\n"
        self.write(gate.CONFIG, f"max_increase_percent = 5\n{entry}")
        self.assertEqual(self.run_gate().returncode, 0)
        self.commit()
        self.counts("minkgw-dataplane-core", "plan 1210")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_accepted_regressions_do_not_apply_to_a_comparison_over_several_changes(self) -> None:
        phase_start = self.git("rev-parse", "HEAD").strip()
        self.counts("minkgw-dataplane-core", "plan 1100")
        self.accept((12, "first"))
        self.commit()
        self.counts("minkgw-dataplane-core", "plan 1120")
        self.assertEqual(self.run_gate().returncode, 0, "within the limit of this change")
        proc = self.run_gate("--since", phase_start)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("| `plan` | 1,000 | 1,120 | +12.00% | **regressed**, limit +5% |", proc.stdout)
        # An entry would not make this comparison pass.
        self.assertIn(f"failed for plan. Compare them with the reasons in the history of `{gate.CONFIG}`.", proc.stdout)
        self.assertNotIn("accept it", proc.stdout)

    def test_a_history_with_two_entries_for_a_scenario_can_be_compared(self) -> None:
        phase_start = self.git("rev-parse", "HEAD").strip()
        self.counts("minkgw-dataplane-core", "plan 1100")
        self.accept((12, "first"))
        self.commit()
        self.counts("minkgw-dataplane-core", "plan 1210")
        self.accept((12, "first"), (12, "second"))
        self.assertEqual(self.run_gate().returncode, 0, "the second entry accepts this change")
        self.commit()
        proc = self.run_gate("--since", phase_start)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("+21.00% | **regressed**", proc.stdout)
        self.counts("minkgw-dataplane-core", "plan 1010")
        proc = self.run_gate("--since", phase_start)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_a_worktree_the_run_did_not_create_survives(self) -> None:
        other = self.repo / "target" / "perf-gate-base"
        self.git("worktree", "add", "-q", "--detach", str(other))
        (other / "unsaved").write_text("work\n", encoding="utf-8")
        self.assertEqual(self.run_gate().returncode, 0)
        self.assertEqual((other / "unsaved").read_text(encoding="utf-8"), "work\n")

    def test_runs_sharing_a_target_directory_take_turns(self) -> None:
        lock_path = self.repo / "target" / "perf-gate.lock"
        lock_path.parent.mkdir()
        with open(lock_path, "w", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            runs = [self.start_gate(), self.start_gate()]
            waiting = [run.stderr.readline() for run in runs]
            self.assertEqual([run.poll() for run in runs], [None, None])
        for run, message in zip(runs, waiting):
            stdout, stderr = run.communicate()
            self.assertIn("waiting", message)
            self.assertEqual(run.returncode, 0, stdout + stderr)
        self.assertEqual(len(self.git("worktree", "list").splitlines()), 1)
        self.assertEqual([p.name for p in lock_path.parent.iterdir()], ["perf-gate.lock"])

    def test_a_base_without_benches_is_measured_with_the_benches_of_the_change(self) -> None:
        for package, files in gate.BENCHES.items():
            shutil.rmtree(self.repo / "crates" / package / "benches")
            self.write(f"crates/{package}/Cargo.toml", "[package]\n")
        self.git("rm", "-q", "--cached", gate.CONFIG)
        self.commit()
        for package, files in gate.BENCHES.items():
            self.write(f"crates/{package}/Cargo.toml", "[package]\n" + gate.BENCH_STANZA)
            for name in files:
                self.write(f"crates/{package}/{name}", "// bench\n")
        proc = self.run_gate()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("| `plan` | 1,000 | 1,000 |", proc.stdout)
        self.assertIn("has no benches in minkgw-dataplane-core, minkgw-controller", proc.stdout)
        self.counts("minkgw-dataplane-core", "plan 1100")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_a_base_or_head_that_does_not_build_fails(self) -> None:
        self.write("broken", "")
        proc = self.run_gate()
        self.assertEqual(proc.returncode, 2)
        self.assertIn(f"do not build in {self.repo}\n", proc.stderr)
        self.commit()
        (self.repo / "broken").unlink()
        proc = self.run_gate()
        self.assertEqual(proc.returncode, 2)
        self.assertRegex(proc.stderr, r"do not build in \S+/target/perf-gate-\S+/base\n")

    def test_a_scenario_that_crashes_fails(self) -> None:
        self.counts("minkgw-dataplane-core", "plan crash")
        proc = self.run_gate()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("scenario plan failed", proc.stderr)


class WiringTests(unittest.TestCase):
    def test_benches_exist_with_the_stanza_the_gate_copies(self) -> None:
        for package, files in gate.BENCHES.items():
            crate = REPO_ROOT / "crates" / package
            for name in files:
                self.assertTrue((crate / name).is_file(), f"missing {crate / name}")
            manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
            self.assertIn(tomllib.loads(gate.BENCH_STANZA)["bench"][0], manifest["bench"])
        harness = REPO_ROOT / "crates" / "minkgw-dataplane-core" / "benches" / "perf_gate" / "harness.rs"
        self.assertRegex(harness.read_text(encoding="utf-8"), r"#\[inline\(never\)\]\npub fn perf_region\(")

    def test_ci_runs_the_gate_against_the_parent_commit(self) -> None:
        ci = (REPO_ROOT / ".github" / "workflows" / "ci-checks.yml").read_text(encoding="utf-8")
        job = re.search(r"^  perf-gate:\n(.*?)(?=^  \S)", ci, re.M | re.S)
        assert job is not None, "ci-checks.yml has a perf-gate job"
        self.assertIn("fetch-depth: 2", job.group(1))
        self.assertIn("python3 scripts/ci/perf-gate.py --base HEAD^1", job.group(1))
        self.assertNotIn("continue-on-error", job.group(1))
        self.assertIn(".github/scripts/test_perf_gate.py", ci)

    def test_make_target(self) -> None:
        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertRegex(makefile, r"(?m)^perf-gate:\n\t\$\(PYTHON\) scripts/ci/perf-gate\.py \$\(if \$\(PERF_BASE\),--since ")


if __name__ == "__main__":
    unittest.main()

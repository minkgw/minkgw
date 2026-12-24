#!/usr/bin/env python3
"""Fail when a change makes a hot path execute more instructions.

    scripts/ci/perf-gate.py [--base REV | --since REV]

Builds the `perf_gate` benches of the working tree and of REV (default: the
merge base with origin/main), counts the instructions of every scenario under
callgrind and compares them. Limits and accepted regressions are in
perf-gate.toml next to this script.

`--base` checks one change against its parent. `--since` compares over several
changes, for example a whole phase, and ignores accepted regressions, because
each is accepted relative to its own parent.

Each side runs its own version of the benches, so a scenario stays comparable
when the API it calls changes. A scenario only the working tree has is
reported and cannot fail. When REV predates the benches, the working tree's
are copied into it. A side that does not build, or a scenario that does not
run, fails the gate.

Needs cargo, protoc, valgrind and git. Exits 0 when the gate passes, 1 when a
scenario regressed, and 2 when the comparison could not be made.
"""

import argparse
import contextlib
import fcntl
import json
import os
import pathlib
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable, Iterator
from dataclasses import dataclass

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
CONFIG = "scripts/ci/perf-gate.toml"
BENCH = "perf_gate"
# Package -> the bench sources to copy into a base commit without them. The
# first is the bench's entry point.
BENCHES = {
    "minkgw-dataplane-core": ["benches/perf_gate/main.rs", "benches/perf_gate/harness.rs"],
    "minkgw-controller": ["benches/perf_gate.rs", "benches/perf_gate_ca.pem"],
}
BENCH_STANZA = f'\n[[bench]]\nname = "{BENCH}"\nharness = false\n'
# Hash maps with random seeds make some counts vary by about 1%.
RUNS = 3
# The bench profile inherits the release profile; callgrind needs the symbols
# that one strips.
BUILD_ENV = {"CARGO_PROFILE_BENCH_STRIP": "none"}


class GateError(Exception):
    """The comparison could not be made."""


@dataclass(frozen=True)
class Accepted:
    """A regression accepted in perf-gate.toml; no limit accepts a removal."""

    scenario: str
    limit: float | None
    reason: str


@dataclass(frozen=True)
class Row:
    scenario: str
    base: int | None
    head: int | None
    verdict: str
    failed: bool = False

    @property
    def change(self) -> float | None:
        if self.base is None or self.head is None:
            return None
        return (self.head - self.base) / self.base * 100


def _percent(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value < float("inf"):
        raise GateError(f"{CONFIG}: {what} must be a percentage of at least 0, got {value!r}")
    return float(value)


def parse_config(text: str) -> tuple[float, list[Accepted]]:
    """The default limit and the accepted regressions of a perf-gate.toml."""
    try:
        config = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise GateError(f"{CONFIG}: {err}") from err
    unknown = config.keys() - {"max_increase_percent", "accepted"}
    if unknown:
        raise GateError(f"{CONFIG}: unknown keys {sorted(unknown)}")
    limit = _percent(config.get("max_increase_percent"), "max_increase_percent")

    accepted = []
    entries = config.get("accepted", [])
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise GateError(f"{CONFIG}: accepted must be [[accepted]] tables")
    for entry in entries:
        scenario, reason = entry.get("scenario"), entry.get("reason")
        if not isinstance(scenario, str) or not isinstance(reason, str) or not reason.strip():
            raise GateError(f"{CONFIG}: an accepted entry needs a scenario and a reason: {entry}")
        if entry.keys() == {"scenario", "reason", "removed"} and entry["removed"] is True:
            accepted.append(Accepted(scenario, None, reason))
        elif entry.keys() == {"scenario", "reason", "max_increase_percent"}:
            entry_limit = _percent(entry["max_increase_percent"], f"the limit accepted for {scenario}")
            accepted.append(Accepted(scenario, entry_limit, reason))
        else:
            raise GateError(
                f"{CONFIG}: accepted entry for {scenario} needs exactly one of "
                "max_increase_percent and removed = true"
            )
    return limit, accepted


def new_accepted(head: list[Accepted], base: list[Accepted]) -> dict[str, Accepted]:
    """The entries this change adds or edits, by scenario."""
    new: dict[str, Accepted] = {}
    for entry in head:
        if entry in base:
            continue
        if entry.scenario in new:
            raise GateError(f"{CONFIG}: more than one new accepted entry for {entry.scenario}")
        new[entry.scenario] = entry
    return new


def compare(
    base: dict[str, int], head: dict[str, int], limit: float, accepted: dict[str, Accepted]
) -> list[Row]:
    """One row per scenario of either side, in the order of the head's."""
    if not head:
        raise GateError("no scenario was measured")
    unknown = accepted.keys() - base.keys() - head.keys()
    if unknown:
        raise GateError(f"{CONFIG}: accepted entries for unknown scenarios {sorted(unknown)}")
    rows = []
    for scenario in [*head, *(s for s in base if s not in head)]:
        before, after = base.get(scenario), head.get(scenario)
        entry = accepted.get(scenario)
        if before is None:
            rows.append(Row(scenario, before, after, "new, no baseline"))
        elif after is None:
            if entry is not None and entry.limit is None:
                rows.append(Row(scenario, before, after, f"removal accepted: {entry.reason}"))
            else:
                rows.append(Row(scenario, before, after, "**removed**", failed=True))
        else:
            allowed = limit if entry is None or entry.limit is None else entry.limit
            row = Row(scenario, before, after, "ok")
            # Compared as counts, so that exactly the limit passes.
            if after * 100 > before * (100 + allowed):
                row = Row(scenario, before, after, f"**regressed**, limit {allowed:+g}%", failed=True)
            elif after * 100 > before * (100 + limit):
                row = Row(scenario, before, after, f"accepted: {entry.reason}")
            rows.append(row)
    return rows


def render(rows: list[Row], base_name: str, since: bool = False) -> str:
    """The report. With `since`, accepted entries do not apply, so it suggests none."""

    def cell(value: int | None) -> str:
        return "-" if value is None else f"{value:,}"

    lines = [
        f"### Instructions compared with {base_name}",
        "",
        "| Scenario | Base | This change | Difference | Result |",
        "|---|---:|---:|---:|---|",
    ]
    for row in rows:
        change = "-" if row.change is None else f"{row.change:+.2f}%"
        verdict = " ".join(row.verdict.replace("|", "\\|").split())
        lines.append(f"| `{row.scenario}` | {cell(row.base)} | {cell(row.head)} | {change} | {verdict} |")
    failed = [row.scenario for row in rows if row.failed]
    lines.append("")
    if failed:
        advice = (
            f"Compare them with the reasons in the history of `{CONFIG}`."
            if since
            else f"If the cost is intended, accept it in `{CONFIG}` in this change."
        )
        lines.append(f"The performance gate failed for {', '.join(failed)}. {advice}")
    else:
        lines.append("The performance gate passed.")
    return "\n".join(lines) + "\n"


def parse_callgrind(text: str) -> int:
    """The instructions collected in a callgrind output file."""
    match = re.search(r"^events: Ir$", text, re.M) and re.search(r"^totals: (\d+)$", text, re.M)
    if not match:
        raise GateError("callgrind wrote no instruction count")
    count = int(match.group(1))
    if count == 0:
        raise GateError("callgrind collected no instructions, so perf_region did not run")
    return count


def _run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(cmd, text=True, check=False, **kwargs)
    except FileNotFoundError as err:
        raise GateError(f"{cmd[0]} is not installed") from err


def _git(*args: str, cwd: pathlib.Path = REPO_ROOT) -> str:
    proc = _run(["git", *args], cwd=cwd, capture_output=True)
    if proc.returncode != 0:
        raise GateError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def add_missing_benches(tree: pathlib.Path, source: pathlib.Path) -> list[str]:
    """Copy the benches of `source` into the packages of `tree` that have none."""
    added = []
    for package, files in BENCHES.items():
        crate = tree / "crates" / package
        if (crate / files[0]).exists():
            continue
        for name in files:
            target = crate / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / "crates" / package / name, target)
        with open(crate / "Cargo.toml", "a", encoding="utf-8") as manifest:
            manifest.write(BENCH_STANZA)
        added.append(package)
    return added


def build(tree: pathlib.Path, target_dir: pathlib.Path) -> list[pathlib.Path]:
    """Build the benches of `tree` and return their executables."""
    packages = [arg for package in BENCHES for arg in ("-p", package)]
    proc = _run(
        ["cargo", "bench", "--locked", *packages, "--bench", BENCH, "--no-run",
         "--message-format=json-render-diagnostics"],
        cwd=tree,
        env=os.environ | BUILD_ENV | {"CARGO_TARGET_DIR": str(target_dir)},
        stdout=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise GateError(f"the benches do not build in {tree}")
    executables = []
    for line in proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("target", {}).get("name") == BENCH and message.get("executable"):
            executables.append(pathlib.Path(message["executable"]))
    if len(executables) != len(BENCHES):
        raise GateError(f"expected {len(BENCHES)} bench executables in {tree}, got {executables}")
    return executables


def count_instructions(executable: pathlib.Path, scenario: str) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp, "callgrind.out")
        proc = _run(
            ["valgrind", "--tool=callgrind", "--collect-atstart=no", "--toggle-collect=*perf_region*",
             f"--callgrind-out-file={out}", str(executable), scenario],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if proc.returncode != 0:
            raise GateError(f"scenario {scenario} failed ({proc.returncode}):\n{proc.stdout}")
        return parse_callgrind(out.read_text(encoding="utf-8"))


def measure(
    executables: list[pathlib.Path],
    count: Callable[[pathlib.Path, str], int] = count_instructions,
) -> dict[str, int]:
    """The median instruction count of every scenario."""
    counts: dict[str, int] = {}
    for executable in executables:
        proc = _run([str(executable), "--list"], stdout=subprocess.PIPE)
        scenarios = proc.stdout.split()
        if proc.returncode != 0 or not scenarios:
            raise GateError(f"{executable} lists no scenarios")
        for scenario in scenarios:
            if scenario in counts:
                raise GateError(f"two scenarios are named {scenario}")
            counts[scenario] = statistics.median_low(count(executable, scenario) for _ in range(RUNS))
    return counts


def base_config(sha: str) -> list[Accepted]:
    """The accepted entries of commit `sha`; none when it has no config."""
    if not _git("ls-tree", "--name-only", sha, "--", CONFIG).strip():
        return []
    return parse_config(_git("show", f"{sha}:{CONFIG}"))[1]


@contextlib.contextmanager
def exclusive(target_dir: pathlib.Path) -> Iterator[None]:
    """Let one run at a time build into `target_dir` and measure the result."""
    target_dir.mkdir(parents=True, exist_ok=True)
    with open(target_dir / "perf-gate.lock", "w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"perf-gate: waiting for another run that uses {target_dir}", file=sys.stderr, flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextlib.contextmanager
def checkout(sha: str, parent: pathlib.Path) -> Iterator[pathlib.Path]:
    """A temporary worktree of commit `sha` in a new directory in `parent`."""
    with tempfile.TemporaryDirectory(prefix="perf-gate-", dir=parent) as tmp:
        tree = pathlib.Path(tmp, "base")
        _git("worktree", "add", "--detach", str(tree), sha)
        try:
            yield tree
        finally:
            _git("worktree", "remove", "--force", str(tree))


def run_gate(base: str | None, since: str | None) -> bool:
    base = since or base or _git("merge-base", "origin/main", "HEAD").strip()
    sha = _git("rev-parse", "--verify", f"{base}^{{commit}}").strip()
    limit, head_accepted = parse_config((REPO_ROOT / CONFIG).read_text(encoding="utf-8"))
    # An accepted limit is relative to the parent of the change that added it.
    accepted = {} if since else new_accepted(head_accepted, base_config(sha))

    target_dir = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    target_dir = (REPO_ROOT / target_dir).resolve()
    with exclusive(target_dir):
        # First, because this side is the more likely one not to build.
        head_counts = measure(build(REPO_ROOT, target_dir))
        with checkout(sha, target_dir) as base_tree:
            added = add_missing_benches(base_tree, REPO_ROOT)
            base_counts = measure(build(base_tree, target_dir))
    rows = compare(base_counts, head_counts, limit, accepted)

    report = render(rows, sha[:12], since is not None)
    if added:
        report += f"\n{sha[:12]} has no benches in {', '.join(added)}; it was measured with this change's.\n"
    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            out.write(report)
    return not any(row.failed for row in rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare instruction counts with a base commit.")
    revision = parser.add_mutually_exclusive_group()
    revision.add_argument(
        "--base", help="parent commit of the change to check (default: merge base with origin/main)"
    )
    revision.add_argument(
        "--since", help="older commit to compare with; accepted regressions do not apply"
    )
    args = parser.parse_args()
    try:
        return 0 if run_gate(args.base, args.since) else 1
    except GateError as err:
        print(f"perf-gate: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

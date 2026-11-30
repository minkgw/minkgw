#!/usr/bin/env python3
"""Extract and verify the conformance report and exit status from an in-cluster run log."""
import argparse
import re
import sys

EXPECTED_PROFILES = (
    "GATEWAY-HTTP",
    "GATEWAY-GRPC",
    "GATEWAY-TLS",
    "GATEWAY-TCP",
    "GATEWAY-UDP",
)


def parse_profile_reports(report_yaml: str) -> dict[str, dict]:
    """Parse Gateway API ConformanceReport `profiles:` YAML without external deps.

    Matches the deterministic 2-space indented YAML produced by `sigs.k8s.io/yaml`
    for `sigs.k8s.io/gateway-api/conformance/apis/v1.ConformanceReport`.
    """
    lines = report_yaml.splitlines()
    in_profiles = False
    raw_items: list[list[str]] = []

    for line in lines:
        if not in_profiles:
            if re.match(r"^profiles:\s*$", line):
                in_profiles = True
            continue
        if line and not line[0].isspace() and not line.startswith("-"):
            break
        if line.startswith("- "):
            raw_items.append(["  " + line[2:]])
        elif line.startswith("-"):
            raw_items.append([])
        elif raw_items:
            raw_items[-1].append(line)

    profiles: dict[str, dict] = {}
    for item_lines in raw_items:
        name = None
        sections: dict[str, dict] = {}
        section = None
        subsection = None
        for line in item_lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent == 2:
                section = None
                subsection = None
                m = re.match(r"^([A-Za-z0-9_]+):\s*(.*)$", stripped)
                if not m:
                    continue
                key, val = m.group(1), m.group(2).strip().strip("'\"")
                if key == "name":
                    name = val
                elif key in ("core", "extended"):
                    section = key
                    sections.setdefault(key, {"result": None, "statistics": {}})
            elif indent == 4 and section is not None:
                subsection = None
                m = re.match(r"^([A-Za-z0-9_]+):\s*(.*)$", stripped)
                if not m:
                    continue
                key, val = m.group(1), m.group(2).strip().strip("'\"")
                if key == "result":
                    sections[section]["result"] = val
                elif key == "statistics":
                    subsection = "statistics"
            elif indent == 6 and section is not None and subsection == "statistics":
                m = re.match(r"^(Passed|Skipped|Failed):\s*(\d+)\s*$", stripped, re.I)
                if m:
                    sections[section]["statistics"][m.group(1).lower()] = int(m.group(2))
        if name:
            profiles[name] = sections
    return profiles


def validate_full_report(report_yaml: str | None) -> list[str]:
    """Verify a full conformance run produced a passing 5-profile report with no skips."""
    errors: list[str] = []
    if not report_yaml:
        return ["missing conformance report in log"]

    profiles = parse_profile_reports(report_yaml)
    missing = [p for p in EXPECTED_PROFILES if p not in profiles]
    if missing:
        errors.append(f"missing profiles in report: {', '.join(missing)}")

    for name in EXPECTED_PROFILES:
        data = profiles.get(name)
        if data is None:
            continue
        core = data.get("core")
        if not core:
            errors.append(f"{name}: missing core status")
        else:
            res = core.get("result")
            stats = core.get("statistics", {})
            passed = stats.get("passed", 0)
            skipped = stats.get("skipped", 0)
            failed = stats.get("failed", 0)
            if res != "success":
                errors.append(f"{name}.core: result={res!r} (expected 'success')")
            if failed != 0:
                errors.append(f"{name}.core: Failed={failed}")
            if skipped != 0:
                errors.append(f"{name}.core: Skipped={skipped}")
            if passed <= 0:
                errors.append(f"{name}.core: Passed={passed} (expected > 0)")

        ext = data.get("extended")
        if ext is not None:
            res = ext.get("result")
            stats = ext.get("statistics", {})
            skipped = stats.get("skipped", 0)
            failed = stats.get("failed", 0)
            if res != "success":
                errors.append(f"{name}.extended: result={res!r} (expected 'success')")
            if failed != 0:
                errors.append(f"{name}.extended: Failed={failed}")
            if skipped != 0:
                errors.append(f"{name}.extended: Skipped={skipped}")

    if not errors:
        parts = []
        for name in EXPECTED_PROFILES:
            data = profiles[name]
            cs = data["core"]["statistics"]
            desc = f"{name}:core={cs.get('passed', 0)}"
            if "extended" in data:
                es = data["extended"]["statistics"]
                desc += f"+ext={es.get('passed', 0)}"
            parts.append(desc)
        print("profiles verified: " + ", ".join(parts))

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--require-full",
        action="store_true",
        help="Require a conformance report covering all 5 profiles with 0 failures and 0 skips.",
    )
    parser.add_argument("log_path")
    parser.add_argument("report_path")
    args = parser.parse_args()

    text = open(args.log_path, encoding="utf-8", errors="replace").read()
    m = re.search(
        r"=====CONFORMANCE-REPORT-BEGIN=====\n(.*?)=====CONFORMANCE-REPORT-END=====",
        text,
        re.S,
    )
    report_yaml: str | None = None
    if m and m.group(1).strip() and not m.group(1).lstrip().startswith("# no report"):
        report_yaml = m.group(1)
        with open(args.report_path, "w", encoding="utf-8") as f:
            f.write(report_yaml)
        print(f"report written to {args.report_path}")
    else:
        print("no conformance report in log")

    passed = len(re.findall(r"^    --- PASS:", text, re.M))
    failed = re.findall(r"^\s*--- FAIL: (\S+)", text, re.M)
    status = re.search(r"=====CONFORMANCE-EXIT=(\d+)=====", text)
    code = int(status.group(1)) if status else 1

    errors: list[str] = []
    if passed == 0:
        errors.append("no passing conformance subtests recorded in log")
    if failed:
        errors.append(f"{len(failed)} failed test(s)")
    if args.require_full:
        errors.extend(validate_full_report(report_yaml))

    if errors and code == 0:
        code = 1

    print(f"PASS={passed} FAIL={len(failed)} exit={code}")
    for name in failed:
        print(f"  FAIL {name}")
    for err in errors:
        print(f"  ERROR {err}")
    return code


if __name__ == "__main__":
    sys.exit(main())

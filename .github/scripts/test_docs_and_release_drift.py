#!/usr/bin/env python3
"""Docs, toolchain, and release metadata drift tests.

Verifies that pinned Gateway API, k3s, Go, conformance count, chart, crate,
Cargo.lock, CHANGELOG, and documented Helm `--version` references stay aligned
across docs, Makefile, workflows, and manifests.
"""
import importlib.util
import os
import pathlib
import re
import unittest

try:
    import tomllib
except ModuleNotFoundError as exc:  # pragma: no cover - Python < 3.11
    raise SystemExit("test_docs_and_release_drift.py requires Python 3.11+ (stdlib tomllib)") from exc

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPTS_DIR))


def _load_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _iter_user_doc_markdown_files() -> list[pathlib.Path]:
    """Return user-facing docs: root *.md (except historical CHANGELOG.md) plus docs/**/*.md
    excluding historical design docs (`*-design.md`)."""
    root = pathlib.Path(REPO_ROOT)
    files: list[pathlib.Path] = []
    for md in sorted(root.glob("*.md")):
        if md.name == "CHANGELOG.md":
            continue
        files.append(md)
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        for md in sorted(docs_dir.rglob("*.md")):
            if md.name.endswith("-design.md"):
                continue
            files.append(md)
    return files


def _expand_workspace_members(raw_members: list[str]) -> list[pathlib.Path]:
    root = pathlib.Path(REPO_ROOT)
    expanded: list[pathlib.Path] = []
    for entry in raw_members:
        matches = sorted(p for p in root.glob(entry) if p.is_dir())
        if matches:
            expanded.extend(matches)
        else:
            expanded.append(root / entry)
    return expanded


class DocsAndReleaseDriftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.extract_report = _load_module(
            "extract_report_drift",
            os.path.join(REPO_ROOT, "deploy", "conformance", "extract-report.py"),
        )

    def _read(self, *parts: str) -> str:
        path = os.path.join(REPO_ROOT, *parts)
        if not os.path.exists(path):
            self.fail(f"missing expected file: {os.path.join(*parts)}")
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def _assert_contains(self, text: str, needle: str, source: str) -> None:
        if needle not in text:
            self.fail(f"{source} is missing expected substring: {needle!r}")

    def _require_match(self, pattern: str, text: str, label: str, flags: int = 0) -> re.Match[str]:
        match = re.search(pattern, text, flags)
        if match is None:
            self.fail(f"could not find {label} matching {pattern!r}")
        return match

    def test_gateway_api_version_stays_aligned_across_docs_and_workflows(self) -> None:
        makefile = self._read("Makefile")
        gw_ver = self._require_match(
            r"^GATEWAY_API_VERSION\s*\?=\s*(v\d+\.\d+\.\d+)", makefile, "Makefile GATEWAY_API_VERSION", re.M
        ).group(1)
        gw_minor = ".".join(gw_ver.split(".")[:2])
        self.assertEqual(self.extract_report.EXPECTED_GATEWAY_API_VERSION, gw_ver)

        conformance_wf = self._read(".github", "workflows", "conformance.yml")
        wf_ver = self._require_match(
            r"^\s*GATEWAY_API_VERSION:\s*(v\d+\.\d+\.\d+)", conformance_wf, "conformance.yml GATEWAY_API_VERSION", re.M
        ).group(1)
        self.assertEqual(wf_ver, gw_ver)

        go_mod = self._read("tests", "conformance", "go.mod")
        for mod in ("sigs.k8s.io/gateway-api", "sigs.k8s.io/gateway-api/conformance"):
            mod_ver = self._require_match(
                rf"^\s*{re.escape(mod)}\s+(v\d+\.\d+\.\d+)\b", go_mod, f"go.mod {mod}", re.M
            ).group(1)
            self.assertEqual(mod_ver, gw_ver)

        url_re = re.compile(r"https://github\.com/kubernetes-sigs/gateway-api/releases/download/(v[^/\s]+)/")
        required_url_sources = {
            "README.md",
            os.path.join("docs", "deployment.md"),
            os.path.join(".github", "workflows", "release.yml"),
        }
        seen_url_sources: set[str] = set()
        candidates = [pathlib.Path(REPO_ROOT, ".github", "workflows", "release.yml"), *_iter_user_doc_markdown_files()]
        for path in candidates:
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            found = url_re.findall(text)
            if found:
                seen_url_sources.add(rel)
            for ver in found:
                self.assertEqual(ver, gw_ver, f"stale gateway-api URL {ver!r} in {rel} (expected {gw_ver!r})")
        missing_url_sources = sorted(required_url_sources - seen_url_sources)
        self.assertEqual(missing_url_sources, [], f"expected gateway-api release URLs in {missing_url_sources}")

        # Prose version mentions in key docs.
        readme = self._read("README.md")
        self._assert_contains(readme, f"Gateway API {gw_ver}:", "README.md")
        self._assert_contains(readme, f"# Gateway API {gw_ver} CRDs", "README.md")

        deployment_md = self._read("docs", "deployment.md")
        self._assert_contains(deployment_md, f"Gateway API {gw_minor} CRDs", "docs/deployment.md")
        self._assert_contains(deployment_md, f"Gateway API {gw_ver}'s standard bundle", "docs/deployment.md")

        claude_md = self._read(".claude", "CLAUDE.md")
        self._assert_contains(claude_md, f"Gateway API **{gw_ver}**", ".claude/CLAUDE.md")
        self._assert_contains(claude_md, f"sigs.k8s.io/gateway-api/conformance@{gw_ver}/", ".claude/CLAUDE.md")

    def test_conformance_counts_stay_aligned_across_readme_and_compliance_matrix(self) -> None:
        gw_ver = self.extract_report.EXPECTED_GATEWAY_API_VERSION
        total_cases = len(self.extract_report.EXPECTED_CASES)
        profiles: dict[str, tuple[int, int]] = self.extract_report.EXPECTED_PROFILES
        profile_sum = sum(core + ext for core, ext in profiles.values())

        readme = self._read("README.md")
        self._assert_contains(
            readme, f"Gateway%20API-{gw_ver}%20%C2%B7%20{total_cases}%2F{total_cases}-", "README.md badge"
        )
        self._assert_contains(readme, f"Gateway API **{gw_ver}**", "README.md conformance intro")
        self._assert_contains(readme, f"**{total_cases}/{total_cases}**", "README.md conformance intro")
        self._assert_contains(
            readme, f"sums to {profile_sum} across profiles vs. {total_cases} distinct tests", "README.md footnote"
        )

        table_rows = re.findall(
            r"^\|\s*(HTTP|GRPC|TLS|TCP|UDP)\s*\|\s*(\d+)/(\d+)\s*\|\s*(\d+)/(\d+)\s*\|$",
            readme,
            re.M,
        )
        parsed_readme: dict[str, tuple[int, int]] = {}
        for short_name, c_pass, c_total, e_pass, e_total in table_rows:
            self.assertEqual(c_pass, c_total, f"README {short_name} core pass/total mismatch")
            self.assertEqual(e_pass, e_total, f"README {short_name} extended pass/total mismatch")
            parsed_readme[f"GATEWAY-{short_name}"] = (int(c_pass), int(e_pass))
        self.assertEqual(parsed_readme, profiles, "README conformance table drifted from extract-report.py")

        matrix = self._read("docs", "compliance-matrix.md")
        self._assert_contains(matrix, f"Gateway API {gw_ver}", "docs/compliance-matrix.md header")
        self._assert_contains(matrix, f"{total_cases}/{total_cases} tests", "docs/compliance-matrix.md header")
        self._assert_contains(
            matrix, f"**{total_cases} of {total_cases}** Gateway API **{gw_ver}**", "docs/compliance-matrix.md intro"
        )
        heading_prefixes = {
            "GATEWAY-HTTP": "Core HTTP Features",
            "GATEWAY-GRPC": "GRPC Features",
            "GATEWAY-TLS": "TLS Features",
            "GATEWAY-TCP": "TCP Features",
            "GATEWAY-UDP": "UDP Features",
        }
        self.assertEqual(set(heading_prefixes), set(profiles))
        for profile_name, heading in heading_prefixes.items():
            core, ext = profiles[profile_name]
            self._assert_contains(
                matrix,
                f"### {heading} ({core}/{core} core, {ext}/{ext} extended)",
                f"docs/compliance-matrix.md ({profile_name})",
            )

    def test_k3s_and_go_versions_stay_aligned(self) -> None:
        makefile = self._read("Makefile")
        k3s_image = self._require_match(
            r"^K3S_IMAGE\s*\?=\s*(rancher/k3s:v\d+\.\d+\.\d+-k3s\d+)", makefile, "Makefile K3S_IMAGE", re.M
        ).group(1)
        expected_k3s_ver = k3s_image.split(":", 1)[1].replace("-k3s", "+k3s")
        self._assert_contains(makefile, '--k3s-arg "--disable=gateway-api-crd@server:0"', "Makefile k3d-up")

        conformance_wf = self._read(".github", "workflows", "conformance.yml")
        wf_k3s_ver = self._require_match(
            r"^\s*K3S_VERSION:\s*(\S+)", conformance_wf, "conformance.yml K3S_VERSION", re.M
        ).group(1)
        self.assertEqual(wf_k3s_ver, expected_k3s_ver)
        self._assert_contains(conformance_wf, "--disable=gateway-api-crd", ".github/workflows/conformance.yml")

        deployment_md = self._read("docs", "deployment.md")
        k3s_refs = re.findall(r"rancher/k3s:v\d+\.\d+\.\d+-k3s\d+", deployment_md)
        self.assertGreaterEqual(len(k3s_refs), 2, "expected k3s image references in docs/deployment.md")
        for ref in k3s_refs:
            self.assertEqual(ref, k3s_image, f"stale k3s image {ref!r} in docs/deployment.md")

        # Assert the exact install-time k3s >= v1.37 caveat in both Quick Start and Deployment docs
        # (independent of the k3d section so removing/changing the install note is caught).
        k3s_note_prefix = "On k3s >= v1.37, set `--disable=gateway-api-crd` before first start"
        self._assert_contains(self._read("README.md"), k3s_note_prefix, "README.md install note")
        self._assert_contains(deployment_md, k3s_note_prefix, "docs/deployment.md install note")

        go_mod = self._read("tests", "conformance", "go.mod")
        go_minor = self._require_match(r"^go\s+(\d+\.\d+)(?:\.\d+)?\b", go_mod, "go.mod go directive", re.M).group(1)

        dockerfile = self._read("deploy", "conformance", "Dockerfile.runner")
        docker_go = self._require_match(
            r"^FROM\s+golang:(\d+\.\d+)-alpine\b", dockerfile, "Dockerfile.runner golang image", re.M
        ).group(1)
        self.assertEqual(docker_go, go_minor)

        mise = tomllib.loads(self._read("mise.toml"))
        self.assertEqual(mise["tools"]["go"], go_minor)

        claude_md = self._read(".claude", "CLAUDE.md")
        claude_go = self._require_match(r"needs Go (\d+\.\d+)\b", claude_md, "CLAUDE.md Go version").group(1)
        self.assertEqual(claude_go, go_minor)

    def test_chart_crate_changelog_and_doc_helm_versions_stay_aligned(self) -> None:
        chart_yaml = self._read("deploy", "helm", "Chart.yaml")
        chart_version = self._require_match(
            r"^version:\s*['\"]?([^'\"\s]+)['\"]?\s*$", chart_yaml, "Chart.yaml version", re.M
        ).group(1)
        app_version = self._require_match(
            r"^appVersion:\s*['\"]?([^'\"\s]+)['\"]?\s*$", chart_yaml, "Chart.yaml appVersion", re.M
        ).group(1)
        if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", chart_version):
            self.fail(f"Chart.yaml version {chart_version!r} is not valid SemVer")
        self.assertEqual(app_version, chart_version, "Chart.yaml appVersion must match version")

        workspace = tomllib.loads(self._read("Cargo.toml"))
        workspace_pkg_version = workspace.get("workspace", {}).get("package", {}).get("version")
        if workspace_pkg_version is not None:
            self.assertEqual(
                workspace_pkg_version,
                chart_version,
                f"Cargo.toml [workspace.package].version ({workspace_pkg_version!r}) != Chart.yaml ({chart_version!r})",
            )

        members = _expand_workspace_members(workspace["workspace"]["members"])
        self.assertTrue(members, "workspace Cargo.toml must list member crates")
        member_names: set[str] = set()
        for member_dir in members:
            rel_toml = str(member_dir.relative_to(REPO_ROOT) / "Cargo.toml")
            crate_toml = tomllib.loads(self._read(rel_toml))
            pkg = crate_toml["package"]
            member_names.add(pkg["name"])
            raw_ver = pkg.get("version")
            if isinstance(raw_ver, dict) and raw_ver.get("workspace") is True:
                resolved_ver = workspace_pkg_version
            else:
                resolved_ver = raw_ver
            self.assertEqual(
                resolved_ver,
                chart_version,
                f"{rel_toml} version ({resolved_ver!r}) must match Chart.yaml ({chart_version!r})",
            )

        cargo_lock = tomllib.loads(self._read("Cargo.lock"))
        lock_versions = {
            pkg["name"]: pkg["version"]
            for pkg in cargo_lock.get("package", [])
            if pkg.get("name") in member_names and "source" not in pkg
        }
        self.assertEqual(
            lock_versions,
            {name: chart_version for name in member_names},
            f"Cargo.lock workspace crate versions must match Chart.yaml ({chart_version!r})",
        )

        # Require Chart.yaml version to be the FIRST dated `## [...]` release heading in CHANGELOG.md
        # (optionally preceded by a bare `## [Unreleased]` heading during development).
        changelog = self._read("CHANGELOG.md")
        headings = list(re.finditer(r"^## \[([^\]]+)\](.*)$", changelog, re.M))
        self.assertTrue(headings, "missing CHANGELOG.md release heading")
        first_heading = headings[0]
        if first_heading.group(1) == "Unreleased":
            self.assertEqual(
                first_heading.group(2).strip(),
                "",
                "CHANGELOG.md `## [Unreleased]` heading must not carry trailing text",
            )
            self.assertGreaterEqual(
                len(headings),
                2,
                "CHANGELOG.md with `## [Unreleased]` must still have a release heading matching Chart.yaml",
            )
            release_heading = headings[1]
        else:
            release_heading = first_heading

        self.assertEqual(
            release_heading.group(1),
            chart_version,
            f"first CHANGELOG.md release heading [{release_heading.group(1)}] != Chart.yaml ({chart_version})",
        )
        if not re.match(r"^\s+-\s+\d{4}-\d{2}-\d{2}\s*$", release_heading.group(2)):
            self.fail(
                f"first CHANGELOG.md release heading ## [{chart_version}]{release_heading.group(2)} "
                "must include an ISO release date (YYYY-MM-DD)"
            )

        # Skip pinning README/docs to prerelease chart versions (e.g. 0.5.0-rc.1).
        if "-" in chart_version:
            return

        # Scan user-facing docs for OCI helm commands, ignoring placeholder versions (<ver> / $VERSION).
        helm_cmd_re = re.compile(r"helm\s+[^\n]*oci://ghcr\.io/minkgw/charts/minkgw[^\n]*")
        ver_flag_re = re.compile(r"""--version(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s'"`]+))""")
        min_expected = {"README.md": 2, os.path.join("docs", "deployment.md"): 1}
        found_counts: dict[str, int] = {}

        for path in _iter_user_doc_markdown_files():
            rel = str(path.relative_to(REPO_ROOT))
            collapsed = path.read_text(encoding="utf-8").replace("\\\n", " ")
            cmds = helm_cmd_re.findall(collapsed)
            if cmds:
                found_counts[rel] = len(cmds)
            for cmd in cmds:
                ver_match = ver_flag_re.search(cmd)
                if ver_match is None:
                    self.fail(f"helm OCI command missing --version in {rel}: {cmd}")
                ver = next(g for g in ver_match.groups() if g is not None)
                if ver.startswith(("$", "<")):
                    continue
                self.assertEqual(
                    ver,
                    chart_version,
                    f"helm --version {ver!r} != Chart.yaml {chart_version!r} in {rel}",
                )

        for rel, min_count in min_expected.items():
            self.assertGreaterEqual(
                found_counts.get(rel, 0),
                min_count,
                f"expected at least {min_count} helm OCI install/upgrade command(s) in {rel}",
            )

    def test_workflow_helm_rust_and_node24_action_pins(self) -> None:
        mise = tomllib.loads(self._read("mise.toml"))
        mise_helm_major = str(mise["tools"]["helm"])

        workflow_dir = pathlib.Path(REPO_ROOT, ".github", "workflows")
        workflow_files = sorted(
            p for p in workflow_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
        )
        self.assertTrue(workflow_files, "expected workflow files in .github/workflows/")

        helm_versions: dict[str, str] = {}
        setup_helm_re = re.compile(r"uses:\s*azure/setup-helm@.+")
        pinned_helm_re = re.compile(
            r"uses:\s*azure/setup-helm@.+\n\s+with:\n\s+version:\s*\$\{\{\s*env\.HELM_VERSION\s*\}\}"
        )
        # Reviewed actions, each with the first version we use. That version runs
        # on Node 24 or is a composite action; older ones may need Node 20. Every
        # use is pinned to a commit, because a tag can be moved, and a comment
        # names its version. Dependabot updates both.
        reviewed_actions = {
            "actions/attest": (4, 2, 2),
            "actions/checkout": (7, 0, 1),
            "actions/create-github-app-token": (3, 5, 0),
            "actions/upload-artifact": (7, 0, 2),
            "actions/download-artifact": (8, 0, 2),
            "azure/setup-helm": (5, 1, 0),
            "azure/setup-kubectl": (5, 2, 0),
            "docker/setup-buildx-action": (4, 4, 1),
            "docker/login-action": (4, 8, 0),
            "docker/build-push-action": (7, 4, 0),
            "Swatinem/rust-cache": (2, 9, 3),
            "dtolnay/rust-toolchain": (1,),
            "taiki-e/install-action": (2, 91, 11),
        }
        uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*(.+?)\s*$", re.M)
        pinned_re = re.compile(r"([\w.-]+/[\w.-]+)@([0-9a-f]{40}) # v(\d+(?:\.\d+)*)")
        pins: dict[str, set[tuple[str, str]]] = {}

        for wf_path in workflow_files:
            rel = str(wf_path.relative_to(REPO_ROOT))
            text = wf_path.read_text(encoding="utf-8")

            setup_count = len(setup_helm_re.findall(text))
            if setup_count:
                helm_ver = self._require_match(
                    r"^\s*HELM_VERSION:\s*(v\d+\.\d+\.\d+)\s*$", text, f"{rel} HELM_VERSION", re.M
                ).group(1)
                helm_versions[rel] = helm_ver
                self.assertTrue(
                    helm_ver.startswith(f"v{mise_helm_major}."),
                    f"{rel} HELM_VERSION {helm_ver!r} does not match mise.toml helm major {mise_helm_major!r}",
                )
                pinned_count = len(pinned_helm_re.findall(text))
                self.assertEqual(
                    pinned_count,
                    setup_count,
                    f"{rel} has {setup_count} azure/setup-helm step(s) but only {pinned_count} pin env.HELM_VERSION",
                )

            for ref in uses_re.findall(text):
                if ref.startswith("./"):
                    continue
                pinned = pinned_re.fullmatch(ref)
                self.assertIsNotNone(
                    pinned, f"{rel}: write {ref!r} as `owner/action@<commit sha> # v<version>`"
                )
                action, sha, version = pinned.groups()
                self.assertIn(
                    action,
                    reviewed_actions,
                    f"{rel} uses the unreviewed action {action!r} "
                    "(verify `runs.using: node24` or `composite` and add it to reviewed_actions)",
                )
                self.assertGreaterEqual(
                    tuple(map(int, version.split("."))),
                    reviewed_actions[action],
                    f"{rel}: {action} v{version} is older than the reviewed version",
                )
                pins.setdefault(action, set()).add((sha, version))

        self.assertEqual(set(pins), set(reviewed_actions), "reviewed_actions has unused entries")
        for action, found in pins.items():
            self.assertEqual(len(found), 1, f"the workflows pin {action} to different commits: {found}")

        self.assertGreaterEqual(len(helm_versions), 3, f"expected HELM_VERSION in >=3 workflows, got {helm_versions}")
        self.assertEqual(
            len(set(helm_versions.values())),
            1,
            f"workflow HELM_VERSION mismatch across workflows: {helm_versions}",
        )

        # Rust toolchain pin alignment and --locked enforcement across Cargo.toml, ci-checks.yml, Dockerfiles, and docs.
        workspace = tomllib.loads(self._read("Cargo.toml"))
        rust_msrv = workspace["workspace"]["package"]["rust-version"]
        ci_checks = self._read(".github", "workflows", "ci-checks.yml")
        ci_rust = self._require_match(
            r"^\s*RUST_VERSION:\s*(\d+\.\d+\.\d+)\s*$", ci_checks, "ci-checks.yml RUST_VERSION", re.M
        ).group(1)
        if rust_msrv.count(".") >= 2:
            self.assertEqual(
                ci_rust,
                rust_msrv,
                f"ci-checks.yml RUST_VERSION ({ci_rust}) must match Cargo.toml rust-version ({rust_msrv})",
            )
        else:
            self.assertEqual(
                ".".join(ci_rust.split(".")[:2]),
                rust_msrv,
                f"ci-checks.yml RUST_VERSION ({ci_rust}) minor must match Cargo.toml rust-version ({rust_msrv})",
            )
        release_rust = self._require_match(
            r"^\s*RUST_VERSION:\s*(\S+)\s*$",
            self._read(".github", "workflows", "release.yml"),
            "release.yml RUST_VERSION",
            re.M,
        ).group(1)
        self.assertEqual(release_rust, ci_rust, "release.yml and ci-checks.yml RUST_VERSION differ")
        self._assert_contains(ci_checks, "cargo fmt --all -- --check", "ci-checks.yml")
        self._assert_contains(ci_checks, "cargo clippy --locked ", "ci-checks.yml")
        self._assert_contains(ci_checks, "cargo test --locked ", "ci-checks.yml")
        self._assert_contains(ci_checks, "cargo deny --locked check advisories", "ci-checks.yml")

        # A release must not get public tags before everything is signed and attested.
        release_jobs = dict(
            re.findall(
                r"^  ([\w-]+):\n((?:    .*\n|\n)+)", self._read(".github", "workflows", "release.yml").split("\njobs:\n")[1], re.M
            )
        )
        for job in ("manifests", "chart"):
            self._assert_contains(release_jobs[job], "cosign sign --yes", f"release.yml {job}")
            self._assert_contains(release_jobs[job], "uses: actions/attest@", f"release.yml {job}")
            for ref in re.findall(r"(?:--tag|-t) (\S+)", release_jobs[job]):
                self.assertIn("@$digest", ref, f"release.yml {job} must push by digest, not set the tag {ref}")
        self._assert_contains(release_jobs["publish"], "needs: [verify, manifests, chart]", "release.yml publish")
        self._assert_contains(release_jobs["publish"], 'if [ "$LATEST" = true ]; then', "release.yml publish")
        self._assert_contains(release_jobs["release"], "needs: [verify, publish]", "release.yml release")

        # deny.toml must check every Linux target the release images and CI build.
        deny = tomllib.loads(self._read("deny.toml"))
        release = self._read(".github", "workflows", "release.yml")
        arches = self._require_match(
            r"^\s*arch:\s*\[([^\]]+)\]\s*$", release, "release.yml arch matrix", re.M
        ).group(1)
        rust_arch = {"amd64": "x86_64", "arm64": "aarch64"}
        expected_targets = {
            f"{rust_arch[arch.strip()]}-unknown-linux-{libc}"
            for arch in arches.split(",")
            for libc in ("gnu", "musl")
        }
        self.assertEqual(
            set(deny["graph"]["targets"]),
            expected_targets,
            "deny.toml [graph] targets must be the gnu and musl triples for the release.yml arch matrix",
        )
        about = tomllib.loads(self._read("about.toml"))
        self.assertEqual(
            set(about["targets"]),
            {target for target in expected_targets if target.endswith("-musl")},
            "about.toml targets must be the musl triples for the release.yml arch matrix",
        )
        self.assertEqual(deny["advisories"]["unmaintained"], "all", "deny.toml must deny unmaintained crates")
        self.assertEqual(deny["advisories"]["yanked"], "deny", "deny.toml must deny yanked versions")
        readme = self._read("README.md")
        self._assert_contains(readme, f"rust-{rust_msrv}%2B-", "README.md Rust badge")
        self._assert_contains(readme, f"Requires Rust {rust_msrv}+", "README.md Building from Source")
        self._assert_contains(self._read("CONTRIBUTING.md"), f"MSRV {rust_msrv}", "CONTRIBUTING.md MSRV")
        self._assert_contains(
            self._read("docs", "deployment.md"), f"`rust:{rust_msrv}-alpine`", "docs/deployment.md"
        )
        for df in sorted(pathlib.Path(REPO_ROOT, "deploy", "docker").glob("Dockerfile.*")):
            rel_df = str(df.relative_to(REPO_ROOT))
            self._assert_contains(df.read_text(encoding="utf-8"), f"FROM rust:{rust_msrv}-alpine", rel_df)

    def test_readme_badges_and_coverage_workflow_stay_aligned(self) -> None:
        readme = self._read("README.md")
        wf_link = "https://github.com/minkgw/minkgw/actions/workflows/ci-checks.yml?query=branch%3Amain"
        self._assert_contains(
            readme,
            f"[![Tests](https://github.com/minkgw/minkgw/raw/badges/main/tests.svg)]({wf_link})",
            "README.md Tests badge",
        )
        self._assert_contains(
            readme,
            f"[![Coverage](https://github.com/minkgw/minkgw/raw/badges/main/coverage.svg)]({wf_link})",
            "README.md Coverage badge",
        )

        cargo_config = tomllib.loads(self._read(".cargo", "config.toml"))
        coverage_alias = cargo_config.get("alias", {}).get("coverage", "")
        coverage_report_alias = cargo_config.get("alias", {}).get("coverage-report", "")
        self.assertIn("llvm-cov --workspace", coverage_alias)
        self.assertIn("--fail-under-lines", coverage_alias)
        cov_match = re.search(r"--ignore-filename-regex\s+(\S+)", coverage_alias)
        rep_match = re.search(r"--ignore-filename-regex\s+(\S+)", coverage_report_alias)
        self.assertIsNotNone(cov_match, "coverage alias must define --ignore-filename-regex")
        self.assertIsNotNone(rep_match, "coverage-report alias must define --ignore-filename-regex")
        cov_regex = cov_match.group(1)
        self.assertEqual(
            cov_regex,
            rep_match.group(1),
            "coverage and coverage-report aliases must share the same --ignore-filename-regex",
        )
        excluded_files = [
            "crates/minkgw-controller/src/reconcilers/namespace.rs",
            "crates/minkgw-controller/src/reconcilers/configmap.rs",
            "crates/minkgw-controller/src/reconcilers/secret.rs",
            "crates/minkgw-controller/src/reconcilers/reference_grant.rs",
            "crates/minkgw-controller/src/leader_election/lease_protocol.rs",
            "crates/minkgw-controller/src/test_support.rs",
        ]
        for rel in excluded_files:
            self.assertTrue(pathlib.Path(REPO_ROOT, rel).is_file(), f"excluded file missing: {rel}")
            self.assertRegex(rel, cov_regex, f"regex must exclude {rel}")
        for rel in [
            "crates/minkgw-controller/src/leader_election/mod.rs",
            "crates/minkgw-controller/src/shutdown.rs",
        ]:
            self.assertTrue(pathlib.Path(REPO_ROOT, rel).is_file(), f"included file missing: {rel}")
            self.assertNotRegex(rel, cov_regex, f"regex must NOT exclude {rel}")

        ci_checks = self._read(".github", "workflows", "ci-checks.yml")
        self._assert_contains(ci_checks, "tool: cargo-llvm-cov@0.9.2", "ci-checks.yml cargo-llvm-cov pin")
        self._assert_contains(ci_checks, "cargo coverage --locked ", "ci-checks.yml coverage command")
        self._assert_contains(ci_checks, "cargo coverage-report --summary-only", "ci-checks.yml coverage report alias")
        self._assert_contains(ci_checks, "persist-credentials: false", "ci-checks.yml coverage credential isolation")
        self._assert_contains(ci_checks, "scripts/ci/check-coverage-report.sh", "ci-checks.yml report check script")
        self._assert_contains(ci_checks, "scripts/ci/publish-badges.sh", "ci-checks.yml publish-badges script")
        self._assert_contains(ci_checks, "scripts/ci/verify-badges-render.sh", "ci-checks.yml verify-badges script")
        self._assert_contains(ci_checks, "test_badge_scripts.py", "ci-checks.yml badge script unit tests")
        self._assert_contains(ci_checks, "github.run_id", "ci-checks.yml non-PR concurrency isolation")
        self._assert_contains(
            ci_checks,
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
            "ci-checks.yml PR-only cancellation",
        )
        self._require_match(
            r"badges-\$\{\{\s*github\.ref_name\s*\}\}\s+cancel-in-progress:\s*false\s+queue:\s*max\b",
            ci_checks,
            "ci-checks.yml publish-badges queue: max concurrency block",
        )

    def test_release_images_use_pinned_base_images_and_crates_and_no_shared_cache(self) -> None:
        """The packages that the builder installs come from Alpine's repositories and are not pinned."""
        workflow = self._read(".github", "workflows", "release.yml")
        self.assertIsNone(re.search(r"cache-from|cache-to|/cache@|rust-cache", workflow))
        for component in ("controller", "dataplane"):
            name = f"Dockerfile.{component}"
            dockerfile = self._read("deploy", "docker", name)
            images = re.findall(r"^(?:# syntax=|FROM )(\S+)", dockerfile, re.M)
            self.assertEqual(len(images), 3, f"{name}: {images}")
            self.assertEqual(images.pop(), "scratch", name)
            for image in images:
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}$", name)
            builds = re.findall(r"cargo build\b[^&\\]*", dockerfile)
            self.assertEqual(len(builds), 1, name)
            self.assertIn(" --locked ", builds[0], name)
        dependabot = self._read(".github", "dependabot.yml")
        ecosystems = re.findall(r"package-ecosystem: (\S+)", dependabot)
        self.assertEqual(ecosystems, ["github-actions", "cargo", "docker"])

    def test_releases_come_only_from_main_or_a_release_branch(self) -> None:
        import subprocess
        import tempfile

        script = os.path.join(REPO_ROOT, ".github", "scripts", "check-release-commit.sh")
        workflow = self._read(".github", "workflows", "release.yml")
        verify = workflow.split("\n  verify:\n", 1)[1].split("\n  images:\n", 1)[0]
        self._assert_contains(verify, "fetch-depth: 0", "release.yml verify")
        self._assert_contains(verify, "run: .github/scripts/check-release-commit.sh", "release.yml verify")

        with tempfile.TemporaryDirectory() as tmp:
            origin, clone = os.path.join(tmp, "origin"), os.path.join(tmp, "clone")

            def git(directory: str, *args: str) -> None:
                identity = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
                subprocess.run(["git", *identity, *args], cwd=directory, check=True, capture_output=True)

            def commit(branch: str, *start: str) -> None:
                git(origin, "checkout", "-q", "-b", branch, *start)
                git(origin, "commit", "-q", "--allow-empty", "-m", branch)
                git(origin, "tag", f"on-{branch}")

            os.mkdir(origin)
            git(origin, "init", "-q")
            commit("main")
            commit("release-0.8", "main")
            commit("feature", "main")
            commit("prerelease-0.8", "main")
            commit("release-next", "main")
            git(origin, "checkout", "-q", "main")
            git(origin, "commit", "-q", "--allow-empty", "-m", "later")
            git(tmp, "clone", "-q", origin, clone)
            # A local branch says nothing about the remote one.
            git(clone, "branch", "release-9.9", "on-feature")
            for tag, allowed in (
                ("on-main", True),
                ("on-release-0.8", True),
                ("on-feature", False),
                ("on-prerelease-0.8", False),
                ("on-release-next", False),
            ):
                git(clone, "checkout", "-q", tag)
                result = subprocess.run([script], cwd=clone, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode == 0, allowed, f"{tag}: {result.stdout}{result.stderr}")

    def test_release_notes_extractor_and_workflow_wiring(self) -> None:
        import subprocess
        import sys
        import tempfile

        extractor_path = os.path.join(REPO_ROOT, ".github", "scripts", "extract-release-notes.py")
        extractor = _load_module("extract_release_notes_drift", extractor_path)

        chart_yaml = self._read("deploy", "helm", "Chart.yaml")
        chart_version = self._require_match(
            r"^version:\s*['\"]?([^'\"\s]+)['\"]?\s*$", chart_yaml, "Chart.yaml version", re.M
        ).group(1)
        changelog = self._read("CHANGELOG.md")

        # Current Chart.yaml version extracts cleanly with and without a 'v' prefix.
        current_notes = extractor.extract_release_notes(changelog, chart_version)
        self.assertEqual(current_notes, extractor.extract_release_notes(changelog, f"v{chart_version}"))
        self.assertTrue(current_notes.strip())

        # Historical releases extract their own highlights without bleeding into neighbors.
        notes_050 = extractor.extract_release_notes(changelog, "v0.5.0")
        self.assertIn("GEP-5224", notes_050)
        self.assertIn("GEP-1494", notes_050)
        self.assertNotIn("## [Unreleased]", notes_050)
        self.assertNotIn("Upgrade notes (`0.5.0` → `0.6.0`)", notes_050)
        self.assertNotIn("## [0.4.2]", notes_050)
        self.assertNotIn("Gateway API v1.7.0 conformance (140/140", notes_050)

        notes_042 = extractor.extract_release_notes(changelog, "0.4.2")
        self.assertIn("Gateway API v1.7.0 conformance", notes_042)
        self.assertNotIn("## [0.4.1]", notes_042)
        self.assertNotIn("Renamed project from Portus", notes_042)

        notes_041 = extractor.extract_release_notes(changelog, "0.4.1")
        self.assertIn("Renamed project from Portus", notes_041)
        self.assertNotIn("## [0.4.0]", notes_041)

        # CLI succeeds on valid version and fails closed on invalid inputs.
        proc = subprocess.run(
            [sys.executable, "-W", "error", extractor_path, f"v{chart_version}"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, current_notes + "\n")

        missing_proc = subprocess.run(
            [sys.executable, "-W", "error", extractor_path, "99.99.99"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing_proc.returncode, 0)

        with tempfile.NamedTemporaryFile("w", suffix=".md", encoding="utf-8", delete=False) as tf:
            tf.write(
                "# Changelog\n\n"
                "## [1.2.3] - 2026-01-02\n\n"
                "```markdown\n"
                "## [0.9.9] - example inside fence\n"
                "```\n\n"
                "After fence.\n\n"
                "## [1.2.2] - 2026-01-01\n\nPrev.\n"
            )
            fence_path = tf.name
        try:
            fence_notes = extractor.extract_release_notes(pathlib.Path(fence_path).read_text(encoding="utf-8"), "v1.2.3")
            self.assertIn("After fence.", fence_notes)
            self.assertIn("## [0.9.9] - example inside fence", fence_notes)
            self.assertNotIn("Prev.", fence_notes)
        finally:
            os.unlink(fence_path)

        with self.assertRaises(ValueError):
            extractor.extract_release_notes("## [1.0.0] - 2026-01-01\n\n## [0.9.0] - 2025-12-31\nBody.\n", "1.0.0")
        with self.assertRaises(ValueError):
            extractor.extract_release_notes("## [1.0.0] - 2026-01-01\nFirst.\n## [1.0.0] - 2026-01-02\nSecond.\n", "1.0.0")
        with self.assertRaises(ValueError):
            extractor.extract_release_notes("## [1.0.0]\nBody.\n", "v 1.0.0")

        # Verify release.yml validates the changelog section in `verify` and passes the extracted
        # section to `gh release create --notes-file` when executing the `release` job step.
        release_wf = self._read(".github", "workflows", "release.yml")
        self._validate_release_workflow_notes_wiring(release_wf, chart_version, current_notes)

        # Negative cases: two calls only in `verify`, writing extracted notes to `.bak` while
        # passing `$NOTES_FILE` to `gh`, commenting out the extractor in `release`, or omitting `verify`.
        # Keep the extractor call in `verify` only (split on `release:` job).
        head_wf, release_tail = release_wf.split("\n  release:\n", 1)
        head_with_two_verify = head_wf.replace(
            'python3 -W error .github/scripts/extract-release-notes.py "$VERSION" >/dev/null',
            'python3 -W error .github/scripts/extract-release-notes.py "$VERSION" >/dev/null\n'
            '          python3 -W error .github/scripts/extract-release-notes.py "$VERSION" >/dev/null',
        )
        only_verify_wf = (
            head_with_two_verify
            + "\n  release:\n"
            + release_tail.replace(
                'python3 -W error .github/scripts/extract-release-notes.py "$VERSION"',
                "true",
            )
        )
        with self.assertRaises(AssertionError):
            self._validate_release_workflow_notes_wiring(only_verify_wf, chart_version, current_notes)

        wrong_target_wf = head_wf + "\n  release:\n" + release_tail.replace(
            '} > "$NOTES_FILE"', '} > "${NOTES_FILE}.bak"', 1
        )
        with self.assertRaises(AssertionError):
            self._validate_release_workflow_notes_wiring(wrong_target_wf, chart_version, current_notes)

        commented_extractor_wf = head_wf + "\n  release:\n" + release_tail.replace(
            'python3 -W error .github/scripts/extract-release-notes.py "$VERSION"',
            '# python3 -W error .github/scripts/extract-release-notes.py "$VERSION"',
            1,
        )
        with self.assertRaises(AssertionError):
            self._validate_release_workflow_notes_wiring(commented_extractor_wf, chart_version, current_notes)

        missing_verify_wf = head_wf.replace(
            'python3 -W error .github/scripts/extract-release-notes.py "$VERSION" >/dev/null',
            "true",
        ) + "\n  release:\n" + release_tail
        with self.assertRaises(AssertionError):
            self._validate_release_workflow_notes_wiring(missing_verify_wf, chart_version, current_notes)

    def _validate_release_workflow_notes_wiring(
        self, release_wf: str, chart_version: str, expected_notes: str
    ) -> None:
        import stat
        import subprocess
        import tempfile

        jobs_section_match = re.search(r"^jobs:\s*\n(.*)$", release_wf, re.M | re.S)
        self.assertIsNotNone(jobs_section_match, "release.yml missing top-level `jobs:` section")
        jobs_text = jobs_section_match.group(1)

        job_headers = list(re.finditer(r"^  ([A-Za-z0-9_-]+):\s*$", jobs_text, re.M))
        jobs: dict[str, str] = {}
        for idx, hdr in enumerate(job_headers):
            start = hdr.end()
            end = job_headers[idx + 1].start() if idx + 1 < len(job_headers) else len(jobs_text)
            jobs[hdr.group(1)] = jobs_text[start:end]

        self.assertIn("verify", jobs, "release.yml missing `verify` job")
        self.assertIn("release", jobs, "release.yml missing `release` job")

        verify_cmd_re = re.compile(
            r'^\s*python3\s+(?:-W\s+error\s+)?\.github/scripts/extract-release-notes\.py\s+"\$VERSION"',
            re.M,
        )
        self.assertIsNotNone(
            verify_cmd_re.search(jobs["verify"]),
            "release.yml `verify` job must run extract-release-notes.py on $VERSION",
        )

        # Extract the exact bash script of the `Create the release` step and execute it offline with a `gh` stub.
        step_match = re.search(r"^[ \t]*-\s*name:\s*Create the release\s*\n(.*)$", jobs["release"], re.M | re.S)
        self.assertIsNotNone(step_match, "release.yml `release` job missing `Create the release` step")
        run_match = re.search(r"^([ \t]*)run:\s*\|\s*\n(.*)$", step_match.group(1), re.M | re.S)
        self.assertIsNotNone(run_match, "release.yml `Create the release` step missing `run: |` block")

        raw_lines = run_match.group(2).splitlines()
        block_indent: int | None = None
        script_lines: list[str] = []
        for line in raw_lines:
            if not line.strip():
                if block_indent is not None:
                    script_lines.append("")
                continue
            leading = len(line) - len(line.lstrip(" "))
            if block_indent is None:
                self.assertGreater(
                    leading, len(run_match.group(1)), "run block scalar must be indented deeper than `run:`"
                )
                block_indent = leading
            elif leading < block_indent:
                break
            script_lines.append(line[block_indent:])

        script = "\n".join(script_lines) + "\n"
        script = script.replace("${{ github.repository }}", "minkgw/minkgw")
        self.assertNotIn("${{", script, "unhandled GitHub Actions expression in Create the release script")

        with tempfile.TemporaryDirectory() as tmp:
            stub_bin = os.path.join(tmp, "bin")
            runner_temp = os.path.join(tmp, "runner_temp")
            os.makedirs(stub_bin)
            os.makedirs(runner_temp)
            captured_path = os.path.join(tmp, "captured_notes.md")
            captured_args = os.path.join(tmp, "captured_args.txt")
            gh_stub = os.path.join(stub_bin, "gh")
            with open(gh_stub, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    'if [ "${1:-}" = "release" ] && [ "${2:-}" = "view" ]; then\n'
                    "  exit 1\n"
                    "fi\n"
                    'if [ "${1:-}" = "release" ] && [ "${2:-}" = "create" ]; then\n'
                    '  printf "%s\\n" "$@" > "${GH_CAPTURE_ARGS:?}"\n'
                    "  shift 2\n"
                    "  notes_file=''\n"
                    "  while [ $# -gt 0 ]; do\n"
                    '    case "$1" in\n'
                    '      --notes-file)\n'
                    '        notes_file="${2:-}"\n'
                    "        shift 2\n"
                    "        ;;\n"
                    '      --notes-file=*)\n'
                    '        notes_file="${1#--notes-file=}"\n'
                    "        shift\n"
                    "        ;;\n"
                    "      *)\n"
                    "        shift\n"
                    "        ;;\n"
                    "    esac\n"
                    "  done\n"
                    '  [ -n "$notes_file" ] || { echo "missing --notes-file" >&2; exit 2; }\n'
                    '  case "$notes_file" in\n'
                    '    "${RUNNER_TEMP:?}"/*) ;;\n'
                    '    *) echo "notes file not isolated under RUNNER_TEMP: $notes_file" >&2; exit 3 ;;\n'
                    "  esac\n"
                    '  cp "$notes_file" "${GH_CAPTURE_NOTES:?}"\n'
                    "  exit 0\n"
                    "fi\n"
                    'echo "unexpected gh invocation: $*" >&2\n'
                    "exit 99\n"
                )
            os.chmod(gh_stub, stat.S_IRWXU)

            env = {
                **os.environ,
                "PATH": f"{stub_bin}:{os.environ['PATH']}",
                "RUNNER_TEMP": runner_temp,
                "GITHUB_REF_NAME": f"v{chart_version}",
                "IMAGE_NS": "ghcr.io/minkgw",
                "GH_TOKEN": "test-token",
                "LATEST": "false",
                "GH_CAPTURE_NOTES": captured_path,
                "GH_CAPTURE_ARGS": captured_args,
            }
            proc = subprocess.run(
                ["bash", "-e"],
                input=script,
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(
                proc.returncode,
                0,
                f"`Create the release` script failed under gh stub: {proc.stderr or proc.stdout}",
            )
            self.assertTrue(
                os.path.exists(captured_path),
                "`Create the release` step did not invoke `gh release create --notes-file`",
            )
            captured_notes = pathlib.Path(captured_path).read_text(encoding="utf-8")
            self.assertIn("## Release Notes\n\n" + expected_notes, captured_notes)
            self.assertIn("## Install", captured_notes)
            self.assertIn(f"--version {chart_version}", captured_notes)


if __name__ == "__main__":
    unittest.main()

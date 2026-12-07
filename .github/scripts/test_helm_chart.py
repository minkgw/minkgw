#!/usr/bin/env python3
"""Static and Helm-CLI tests for deploy/helm defaults, validation, and Phase 2 rendering."""

import json
import os
import pathlib
import re
import shutil
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
CHART_DIR = REPO_ROOT / "deploy" / "helm"
VALUES_YAML = CHART_DIR / "values.yaml"
CONTROLLER_DEPLOY_YAML = CHART_DIR / "templates" / "controller-deployment.yaml"


def _parse_controller_env(rendered_yaml: str) -> dict[str, str]:
    """Extract env name->value pairs from rendered controller-deployment.yaml without PyYAML."""
    envs: dict[str, str] = {}
    in_env = False
    current_name: str | None = None
    for raw in rendered_yaml.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not in_env:
            if stripped == "env:":
                in_env = True
            continue
        if stripped.startswith("readinessProbe:") or stripped.startswith("livenessProbe:") or stripped.startswith("volumeMounts:") or stripped.startswith("resources:"):
            break
        m_name = re.match(r"^\s*-\s+name:\s+(\S+)\s*$", line)
        if m_name:
            current_name = m_name.group(1)
            continue
        m_val = re.match(r"^\s+value:\s+(.*)$", line)
        if m_val and current_name is not None:
            raw_val = m_val.group(1).strip()
            if (raw_val.startswith('"') and raw_val.endswith('"')) or (
                raw_val.startswith("'") and raw_val.endswith("'")
            ):
                if raw_val.startswith('"'):
                    val = json.loads(raw_val)
                else:
                    val = raw_val[1:-1].replace("''", "'")
            else:
                val = raw_val
            envs[current_name] = val
            current_name = None
            continue
        if stripped.startswith("valueFrom:"):
            current_name = None
    return envs


class HelmStaticContractTests(unittest.TestCase):
    def test_values_yaml_exposes_phase2_defaults(self) -> None:
        text = VALUES_YAML.read_text(encoding="utf-8")
        for expected in (
            "preStopSeconds: 5",
            "drainSeconds: 25",
            "pdb:",
            "enabled: true",
            "maxUnavailable: 1",
            "topologySpread:",
            "whenUnsatisfiable: ScheduleAnyway",
            "constraints: []",
            "nodeSelector: {}",
            "tolerations: []",
            'priorityClassName: ""',
        ):
            self.assertIn(expected, text, f"missing {expected!r} in deploy/helm/values.yaml")

    def test_controller_deployment_preserves_zero_and_false_overrides(self) -> None:
        text = CONTROLLER_DEPLOY_YAML.read_text(encoding="utf-8")
        for env_name in (
            "MINKGW_DATAPLANE_PRE_STOP_SECONDS",
            "MINKGW_DATAPLANE_DRAIN_SECONDS",
            "MINKGW_DATAPLANE_PDB_ENABLED",
            "MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE",
            "MINKGW_DATAPLANE_TOPOLOGY_SPREAD_ENABLED",
            "MINKGW_DATAPLANE_TOPOLOGY_SPREAD_WHEN_UNSATISFIABLE",
            "MINKGW_DATAPLANE_TOPOLOGY_SPREAD_CONSTRAINTS",
            "MINKGW_DATAPLANE_NODE_SELECTOR",
            "MINKGW_DATAPLANE_TOLERATIONS",
            "MINKGW_DATAPLANE_PRIORITY_CLASS_NAME",
        ):
            self.assertIn(env_name, text, f"missing {env_name!r} in controller-deployment.yaml")

        # Never use Sprig `| default` on non-zero / boolean-true defaults because 0 and false are falsy.
        for pattern in (
            r"preStopSeconds\s*\|\s*default",
            r"drainSeconds\s*\|\s*default",
            r"\$pdb\.enabled\s*\|\s*default",
            r"\$pdb\.maxUnavailable\s*\|\s*default",
            r"\$ts\.enabled\s*\|\s*default",
        ):
            self.assertIsNone(
                re.search(pattern, text),
                f"controller-deployment.yaml must not use Sprig default filter matching {pattern}",
            )


class HelmTemplateMatrixTests(unittest.TestCase):
    def _require_helm(self) -> str:
        helm = shutil.which("helm")
        if helm is None:
            if os.environ.get("CI") == "true":
                self.fail("helm binary is required when running in CI")
            self.skipTest("helm binary not installed locally")
        return helm

    def _template_controller_env(self, *helm_args: str) -> dict[str, str]:
        helm = self._require_helm()
        proc = subprocess.run(
            [
                helm,
                "template",
                "minkgw",
                str(CHART_DIR),
                "-s",
                "templates/controller-deployment.yaml",
                *helm_args,
            ],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"helm template failed for {helm_args}: {proc.stderr}",
        )
        return _parse_controller_env(proc.stdout)

    def _assert_template_fails(self, *helm_args: str) -> str:
        helm = self._require_helm()
        proc = subprocess.run(
            [
                helm,
                "template",
                "minkgw",
                str(CHART_DIR),
                "-s",
                "templates/controller-deployment.yaml",
                *helm_args,
            ],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(
            proc.returncode,
            0,
            f"expected helm template to fail for {helm_args}, succeeded with:\n{proc.stdout}",
        )
        return proc.stderr

    def test_helm_lint_passes(self) -> None:
        helm = self._require_helm()
        proc = subprocess.run(
            [helm, "lint", str(CHART_DIR)],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"helm lint failed:\n{proc.stdout}\n{proc.stderr}")

    def test_defaults_and_zero_false_overrides(self) -> None:
        defaults = self._template_controller_env()
        self.assertEqual(defaults["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "5")
        self.assertEqual(defaults["MINKGW_DATAPLANE_DRAIN_SECONDS"], "25")
        self.assertEqual(defaults["MINKGW_DATAPLANE_PDB_ENABLED"], "true")
        self.assertEqual(defaults["MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE"], "1")
        self.assertEqual(defaults["MINKGW_DATAPLANE_TOPOLOGY_SPREAD_ENABLED"], "true")
        self.assertEqual(
            defaults["MINKGW_DATAPLANE_TOPOLOGY_SPREAD_WHEN_UNSATISFIABLE"],
            "ScheduleAnyway",
        )
        for omitted in (
            "MINKGW_DATAPLANE_TOPOLOGY_SPREAD_CONSTRAINTS",
            "MINKGW_DATAPLANE_NODE_SELECTOR",
            "MINKGW_DATAPLANE_TOLERATIONS",
            "MINKGW_DATAPLANE_PRIORITY_CLASS_NAME",
        ):
            self.assertNotIn(omitted, defaults)

        zero_false = self._template_controller_env(
            "--set",
            "dataplane.preStopSeconds=0",
            "--set",
            "dataplane.drainSeconds=0",
            "--set",
            "dataplane.pdb.enabled=false",
            "--set",
            "dataplane.topologySpread.enabled=false",
        )
        self.assertEqual(zero_false["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_DRAIN_SECONDS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_PDB_ENABLED"], "false")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_TOPOLOGY_SPREAD_ENABLED"], "false")

    def test_custom_overrides_and_json_serialization(self) -> None:
        custom = self._template_controller_env(
            "--set",
            "dataplane.pdb.maxUnavailable=25%",
            "--set",
            "dataplane.topologySpread.whenUnsatisfiable=DoNotSchedule",
            "--set",
            "dataplane.topologySpread.constraints[0].topologyKey=rack",
            "--set",
            "dataplane.topologySpread.constraints[0].maxSkew=1",
            "--set",
            "dataplane.topologySpread.constraints[0].whenUnsatisfiable=DoNotSchedule",
            "--set",
            "dataplane.nodeSelector.pool=ingress",
            "--set",
            "dataplane.tolerations[0].key=dedicated",
            "--set",
            "dataplane.tolerations[0].operator=Equal",
            "--set",
            "dataplane.tolerations[0].value=ingress",
            "--set",
            "dataplane.tolerations[0].effect=NoSchedule",
            "--set",
            "dataplane.priorityClassName=system-cluster-critical",
        )
        self.assertEqual(custom["MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE"], "25%")
        self.assertEqual(
            custom["MINKGW_DATAPLANE_TOPOLOGY_SPREAD_WHEN_UNSATISFIABLE"],
            "DoNotSchedule",
        )
        self.assertEqual(
            json.loads(custom["MINKGW_DATAPLANE_TOPOLOGY_SPREAD_CONSTRAINTS"]),
            [
                {
                    "topologyKey": "rack",
                    "maxSkew": 1,
                    "whenUnsatisfiable": "DoNotSchedule",
                }
            ],
        )
        self.assertEqual(
            json.loads(custom["MINKGW_DATAPLANE_NODE_SELECTOR"]),
            {"pool": "ingress"},
        )
        self.assertEqual(
            json.loads(custom["MINKGW_DATAPLANE_TOLERATIONS"]),
            [
                {
                    "key": "dedicated",
                    "operator": "Equal",
                    "value": "ingress",
                    "effect": "NoSchedule",
                }
            ],
        )
        self.assertEqual(
            custom["MINKGW_DATAPLANE_PRIORITY_CLASS_NAME"],
            "system-cluster-critical",
        )

    def test_invalid_values_fail_template_validation(self) -> None:
        for bad_args in (
            ("--set", "dataplane.preStopSeconds=-1"),
            ("--set", "dataplane.drainSeconds=-1"),
            ("--set", "dataplane.pdb.maxUnavailable=0"),
            ("--set", "dataplane.pdb.maxUnavailable=0%"),
            ("--set", "dataplane.pdb.maxUnavailable=101%"),
            ("--set", "dataplane.topologySpread.whenUnsatisfiable=Invalid"),
        ):
            self._assert_template_fails(*bad_args)


if __name__ == "__main__":
    unittest.main()

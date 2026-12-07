#!/usr/bin/env python3
"""Static and Helm-CLI tests for deploy/helm defaults, validation, and Phase 2 rendering."""

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
CHART_DIR = REPO_ROOT / "deploy" / "helm"
VALUES_YAML = CHART_DIR / "values.yaml"
VALUES_SCHEMA = CHART_DIR / "values.schema.json"
CONTROLLER_DEPLOY_YAML = CHART_DIR / "templates" / "controller-deployment.yaml"
HELPERS_TPL = CHART_DIR / "templates" / "_helpers.tpl"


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

    def test_values_schema_validates_phase2_types(self) -> None:
        self.assertTrue(VALUES_SCHEMA.is_file(), "missing deploy/helm/values.schema.json")
        schema = json.loads(VALUES_SCHEMA.read_text(encoding="utf-8"))
        self.assertEqual(schema.get("type"), "object")
        self.assertNotIn("additionalProperties", schema)
        self.assertNotIn("required", schema)

        self.assertNotIn("controller", schema["properties"])

        dp_props = schema["properties"]["dataplane"]["properties"]
        self.assertNotIn("replicasPerGateway", dp_props)
        self.assertNotIn("staleConfigGraceSeconds", dp_props)
        self.assertEqual(dp_props["preStopSeconds"], {"type": "integer", "minimum": 0})
        self.assertEqual(dp_props["drainSeconds"], {"type": "integer", "minimum": 0})

        pdb_props = dp_props["pdb"]["properties"]
        self.assertEqual(pdb_props["enabled"], {"type": "boolean"})
        self.assertEqual(
            pdb_props["maxUnavailable"],
            {
                "oneOf": [
                    {"type": "integer", "minimum": 1},
                    {"type": "string", "pattern": "^([1-9][0-9]?|100)%$"},
                ]
            },
        )

        ts_props = dp_props["topologySpread"]["properties"]
        self.assertEqual(ts_props["enabled"], {"type": "boolean"})
        self.assertEqual(
            ts_props["whenUnsatisfiable"],
            {"type": "string", "enum": ["ScheduleAnyway", "DoNotSchedule"]},
        )
        self.assertEqual(ts_props["constraints"], {"type": "array", "items": {"type": "object"}})
        self.assertEqual(
            dp_props["nodeSelector"],
            {"type": "object", "additionalProperties": {"type": "string"}},
        )
        self.assertEqual(dp_props["tolerations"], {"type": "array", "items": {"type": "object"}})
        self.assertEqual(dp_props["priorityClassName"], {"type": "string"})

    def test_controller_deployment_preserves_zero_and_false_overrides(self) -> None:
        text = CONTROLLER_DEPLOY_YAML.read_text(encoding="utf-8")
        helpers = HELPERS_TPL.read_text(encoding="utf-8")
        self.assertIn('define "minkgw.wholeNumber"', helpers)
        self.assertIn('define "minkgw.boolValue"', helpers)

        for env_name in (
            "MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS",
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

    def _template_controller_raw(self, *helm_args: str) -> str:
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
        return proc.stdout

    def _template_controller_env(self, *helm_args: str) -> dict[str, str]:
        return _parse_controller_env(self._template_controller_raw(*helm_args))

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
        self.assertEqual(defaults["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "0")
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
            "dataplane.staleConfigGraceSeconds=0",
            "--set",
            "dataplane.preStopSeconds=0",
            "--set",
            "dataplane.drainSeconds=0",
            "--set",
            "dataplane.pdb.enabled=false",
            "--set",
            "dataplane.topologySpread.enabled=false",
        )
        self.assertEqual(zero_false["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_DRAIN_SECONDS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_PDB_ENABLED"], "false")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_TOPOLOGY_SPREAD_ENABLED"], "false")

        # Nullifying a key deletes it from .Values and falls back to the chart default.
        null_fallback = self._template_controller_env("--set", "dataplane.preStopSeconds=null")
        self.assertEqual(null_fallback["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "5")

        # Existing conformance workflow overrides remain schema-valid.
        conformance_env = self._template_controller_env(
            "--set",
            "controller.resources.requests.cpu=50m",
            "--set",
            "controller.resources.requests.memory=64Mi",
            "--set",
            "dataplane.service.type=ClusterIP",
            "--set",
            "dataplane.replicasPerGateway=1",
            "--set",
            "dataplane.resources.requests.cpu=10m",
            "--set",
            "dataplane.resources.requests.memory=32Mi",
            "--set",
            "dataplane.threads=1",
        )
        self.assertEqual(conformance_env["MINKGW_DATAPLANE_REPLICAS"], "1")

    def test_legacy_quoted_upgrade_values_file_renders(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", encoding="utf-8", delete=False) as tf:
            tf.write(
                'controller:\n'
                '  replicas: "2"\n'
                'dataplane:\n'
                '  replicasPerGateway: "3"\n'
                '  staleConfigGraceSeconds: "180"\n'
            )
            values_path = tf.name
        try:
            rendered = self._template_controller_raw("-f", values_path)
            self.assertIsNotNone(re.search(r"^\s*replicas:\s*2\s*$", rendered, re.M))
            envs = _parse_controller_env(rendered)
            self.assertEqual(envs["MINKGW_DATAPLANE_REPLICAS"], "3")
            self.assertEqual(envs["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "180")
            self.assertEqual(envs["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "5")
            self.assertEqual(envs["MINKGW_DATAPLANE_DRAIN_SECONDS"], "25")
            self.assertEqual(envs["MINKGW_DATAPLANE_PDB_ENABLED"], "true")
            self.assertEqual(envs["MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE"], "1")
        finally:
            os.unlink(values_path)

        cli_rendered = self._template_controller_raw(
            "--set-string",
            "controller.replicas=2",
            "--set-string",
            "dataplane.replicasPerGateway=3",
            "--set-string",
            "dataplane.staleConfigGraceSeconds=180",
        )
        self.assertIsNotNone(re.search(r"^\s*replicas:\s*2\s*$", cli_rendered, re.M))
        cli_envs = _parse_controller_env(cli_rendered)
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_REPLICAS"], "3")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "180")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "5")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_DRAIN_SECONDS"], "25")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_PDB_ENABLED"], "true")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE"], "1")

    def test_custom_overrides_and_json_serialization(self) -> None:
        custom = self._template_controller_env(
            "--set",
            "dataplane.staleConfigGraceSeconds=45",
            "--set",
            "dataplane.preStopSeconds=8",
            "--set",
            "dataplane.drainSeconds=30",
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
        self.assertEqual(custom["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "45")
        self.assertEqual(custom["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "8")
        self.assertEqual(custom["MINKGW_DATAPLANE_DRAIN_SECONDS"], "30")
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

        for max_unavail, expected in (("2", "2"), ("1%", "1%"), ("100%", "100%")):
            with self.subTest(maxUnavailable=max_unavail):
                env = self._template_controller_env("--set", f"dataplane.pdb.maxUnavailable={max_unavail}")
                self.assertEqual(env["MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE"], expected)

    def test_invalid_values_fail_template_validation(self) -> None:
        bad_cases = (
            ("--set-string", "dataplane.drainSeconds=25s"),
            ("--set-string", "dataplane.preStopSeconds=5s"),
            ("--set", "dataplane.preStopSeconds=1.5"),
            ("--set", "dataplane.drainSeconds=25.5"),
            ("--set", "dataplane.preStopSeconds=-1"),
            ("--set", "dataplane.drainSeconds=-1"),
            ("--set", "dataplane.preStopSeconds=true"),
            ("--set", "dataplane.pdb.maxUnavailable=1.9"),
            ("--set", "dataplane.pdb.maxUnavailable=0"),
            ("--set", "dataplane.pdb.maxUnavailable=-1"),
            ("--set", "dataplane.pdb.maxUnavailable=0%"),
            ("--set", "dataplane.pdb.maxUnavailable=101%"),
            ("--set-string", "dataplane.pdb.maxUnavailable=25s"),
            ("--set-string", "dataplane.pdb.maxUnavailable=2"),
            ("--set", "dataplane.pdb.enabled=yes"),
            ("--set", "dataplane.topologySpread.enabled=yes"),
            ("--set", "dataplane.topologySpread.whenUnsatisfiable=Invalid"),
        )
        for bad_args in bad_cases:
            with self.subTest(args=bad_args, schema_validation=True):
                self._assert_template_fails(*bad_args)
            with self.subTest(args=bad_args, schema_validation=False):
                self._assert_template_fails("--skip-schema-validation", *bad_args)


if __name__ == "__main__":
    unittest.main()

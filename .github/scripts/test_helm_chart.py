#!/usr/bin/env python3
"""Static and Helm-CLI tests for deploy/helm defaults, validation, and Phase 2-3 rendering."""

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
CONTROLLER_SERVICE_YAML = CHART_DIR / "templates" / "controller-service.yaml"
CONTROLLER_PDB_YAML = CHART_DIR / "templates" / "controller-pdb.yaml"
CONTROLLER_RBAC_YAML = CHART_DIR / "templates" / "controller-rbac.yaml"
GATEWAYCLASS_YAML = CHART_DIR / "templates" / "gatewayclass.yaml"
TLS_POLICY_CM_YAML = CHART_DIR / "templates" / "tls-policy-configmap.yaml"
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
        if (
            stripped.startswith("readinessProbe:")
            or stripped.startswith("livenessProbe:")
            or stripped.startswith("volumeMounts:")
            or stripped.startswith("resources:")
        ):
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


def _split_helm_docs(rendered_yaml: str) -> list[str]:
    """Split multi-document `helm template` output into individual non-empty manifests."""
    docs = []
    for chunk in re.split(r"(?m)^---\s*$", rendered_yaml):
        stripped = chunk.strip()
        if stripped and any(
            line.strip() and not line.strip().startswith("#")
            for line in stripped.splitlines()
        ):
            docs.append(stripped)
    return docs


def _find_docs_by_source(docs: list[str], template_name: str) -> list[str]:
    """Return every rendered manifest belonging to `templates/<template_name>`.

    Helm emits `# Source:` before the first document of a template file; subsequent
    `---`-separated documents in the same template inherit that source until the
    next `# Source:` header appears.
    """
    needle = f"templates/{template_name}"
    matched: list[str] = []
    current_source: str | None = None
    for doc in docs:
        first_line = doc.splitlines()[0].strip()
        if first_line.startswith("# Source:"):
            current_source = first_line
        if current_source is not None and needle in current_source:
            matched.append(doc)
    return matched


def _find_doc_by_source(docs: list[str], template_name: str) -> str | None:
    matched = _find_docs_by_source(docs, template_name)
    return matched[0] if matched else None


class HelmStaticContractTests(unittest.TestCase):
    def test_values_yaml_exposes_phase2_and_phase3_defaults(self) -> None:
        text = VALUES_YAML.read_text(encoding="utf-8")
        for expected in (
            "leaderSelector:",
            'updateStrategy: ""',
            "enabled: null",
            "minAvailable: 1",
            "maxUnavailable: null",
            "topologySpreadConstraints: []",
            "affinity: {}",
            "preStopSeconds: 5",
            "drainSeconds: 25",
            "backendConnectTimeoutSeconds: 10",
            "websocketIdleTimeoutSeconds: 3600",
            "manageReplicas: true",
            "autoscaling:",
            "enabled: false",
            "minReplicas: 2",
            "maxReplicas: 10",
            "targetCPUUtilizationPercentage: 80",
            "targetMemoryUtilizationPercentage: null",
            "pdb:",
            "enabled: true",
            "maxUnavailable: 1",
            "topologySpread:",
            "whenUnsatisfiable: ScheduleAnyway",
            "constraints: []",
            "nodeSelector: {}",
            "tolerations: []",
            'priorityClassName: ""',
            'loadBalancerIpAnnotation: ""',
        ):
            self.assertIn(expected, text, f"missing {expected!r} in deploy/helm/values.yaml")

    def test_values_schema_validates_phase2_and_phase3_types(self) -> None:
        self.assertTrue(VALUES_SCHEMA.is_file(), "missing deploy/helm/values.schema.json")
        schema = json.loads(VALUES_SCHEMA.read_text(encoding="utf-8"))
        self.assertEqual(schema.get("type"), "object")
        self.assertNotIn("required", schema)

        ctrl_props = schema["properties"]["controller"]["properties"]
        self.assertIs(ctrl_props["leaderSelector"].get("additionalProperties"), False)
        self.assertEqual(
            ctrl_props["leaderSelector"]["properties"]["enabled"],
            {"type": "boolean"},
        )
        self.assertEqual(
            ctrl_props["updateStrategy"],
            {"type": "string", "enum": ["", "RollingUpdate", "Recreate"]},
        )
        self.assertIs(ctrl_props["pdb"].get("additionalProperties"), False)
        ctrl_pdb = ctrl_props["pdb"]["properties"]
        self.assertEqual(ctrl_pdb["enabled"], {"type": ["boolean", "null"]})
        self.assertEqual(
            ctrl_pdb["minAvailable"],
            {
                "oneOf": [
                    {"type": "null"},
                    {"type": "integer", "minimum": 1},
                    {"type": "string", "pattern": "^([1-9][0-9]?)%$"},
                ]
            },
        )
        self.assertEqual(
            ctrl_pdb["maxUnavailable"],
            {
                "oneOf": [
                    {"type": "null"},
                    {"type": "integer", "minimum": 1},
                    {"type": "string", "pattern": "^([1-9][0-9]?|100)%$"},
                ]
            },
        )
        self.assertEqual(
            ctrl_props["topologySpreadConstraints"],
            {"type": "array", "items": {"type": "object"}},
        )
        self.assertEqual(ctrl_props["affinity"], {"type": "object"})
        self.assertEqual(
            ctrl_props["nodeSelector"],
            {"type": "object", "additionalProperties": {"type": "string"}},
        )
        self.assertEqual(
            ctrl_props["tolerations"],
            {"type": "array", "items": {"type": "object"}},
        )
        self.assertEqual(ctrl_props["priorityClassName"], {"type": "string"})

        dp_props = schema["properties"]["dataplane"]["properties"]
        self.assertEqual(dp_props["manageReplicas"], {"type": "boolean"})
        self.assertIs(dp_props["autoscaling"].get("additionalProperties"), False)
        hpa_props = dp_props["autoscaling"]["properties"]
        self.assertEqual(hpa_props["enabled"], {"type": "boolean"})
        self.assertEqual(hpa_props["minReplicas"], {"type": "integer", "minimum": 1})
        self.assertEqual(hpa_props["maxReplicas"], {"type": "integer", "minimum": 1})
        pct_schema = {
            "oneOf": [
                {"type": "null"},
                {"type": "integer", "minimum": 1, "maximum": 100},
            ]
        }
        self.assertEqual(hpa_props["targetCPUUtilizationPercentage"], pct_schema)
        self.assertEqual(hpa_props["targetMemoryUtilizationPercentage"], pct_schema)
        self.assertEqual(dp_props["preStopSeconds"], {"type": "integer", "minimum": 0})
        self.assertEqual(dp_props["drainSeconds"], {"type": "integer", "minimum": 0})
        self.assertEqual(
            dp_props["backendConnectTimeoutSeconds"], {"type": "integer", "minimum": 0}
        )
        self.assertEqual(dp_props["websocketIdleTimeoutSeconds"], {"type": "integer", "minimum": 0})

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
        self.assertEqual(
            dp_props["service"]["properties"]["loadBalancerIpAnnotation"], {"type": "string"}
        )

    def test_values_schema_knows_every_key(self) -> None:
        """An unknown key is a mistake, except in values that Kubernetes defines.

        Helm checks values.yaml itself too, so a new value needs an entry here.
        """
        open_objects = []

        def visit(node: dict, path: str) -> None:
            if node.get("type") != "object":
                return
            if "properties" not in node:
                open_objects.append(path)
                return
            self.assertIs(node.get("additionalProperties"), False, path)
            for name, child in node["properties"].items():
                visit(child, f"{path}.{name}".lstrip("."))

        visit(json.loads(VALUES_SCHEMA.read_text(encoding="utf-8")), "")
        self.assertEqual(
            open_objects,
            [
                "global",
                "controller.securityContext",
                "controller.containerSecurityContext",
                "controller.resources",
                "controller.affinity",
                "controller.nodeSelector",
                "dataplane.nodeSelector",
                "dataplane.service.annotations",
                "serviceAccount.annotations",
            ],
        )

    def test_controller_templates_preserve_zero_false_and_helpers(self) -> None:
        text = CONTROLLER_DEPLOY_YAML.read_text(encoding="utf-8")
        svc_text = CONTROLLER_SERVICE_YAML.read_text(encoding="utf-8")
        self.assertTrue(CONTROLLER_PDB_YAML.is_file(), "missing deploy/helm/templates/controller-pdb.yaml")
        pdb_text = CONTROLLER_PDB_YAML.read_text(encoding="utf-8")
        rbac_text = CONTROLLER_RBAC_YAML.read_text(encoding="utf-8")
        helpers = HELPERS_TPL.read_text(encoding="utf-8")

        for helper_name in (
            'define "minkgw.wholeNumber"',
            'define "minkgw.boolValue"',
            'define "minkgw.boolOrDefault"',
            'define "minkgw.pdbBound"',
            'define "minkgw.controllerReplicas"',
            'define "minkgw.controllerLeaderSelectorEnabled"',
            'define "minkgw.controllerUpdateStrategy"',
        ):
            self.assertIn(helper_name, helpers)

        self.assertIn('include "minkgw.controllerLeaderSelectorEnabled"', svc_text)
        self.assertIn('include "minkgw.controllerUpdateStrategy"', text)
        self.assertIn('include "minkgw.controllerReplicas"', text)
        self.assertIn('include "minkgw.controllerReplicas"', pdb_text)
        self.assertIn('include "minkgw.boolOrDefault"', text)
        self.assertIn('include "minkgw.boolOrDefault"', pdb_text)
        self.assertIn('include "minkgw.boolOrDefault"', helpers)
        self.assertIn('prometheus.io/scrape: "true"', text)
        self.assertIn('prometheus.io/port: "8082"', text)
        self.assertNotIn("prometheus.io/scrape", svc_text)
        self.assertIn("matchLabelKeys:", text)
        self.assertIn("- pod-template-hash", text)
        self.assertIn('include "minkgw.pdbBound"', text)
        self.assertIn('include "minkgw.pdbBound"', pdb_text)
        self.assertIn('eq $minAvailable "100%"', pdb_text)
        self.assertIn("kind: PodDisruptionBudget", pdb_text)
        self.assertIsNotNone(
            re.search(
                r'resources:\s*\["leases"\]\s*\n\s*verbs:\s*\["get",\s*"create",\s*"update"\]',
                rbac_text,
            ),
            "leader-election leases Role rule must grant exactly get/create/update without patch",
        )

        for env_name in (
            "MINKGW_DATAPLANE_MANAGE_REPLICAS",
            "MINKGW_DATAPLANE_AUTOSCALING_ENABLED",
            "MINKGW_DATAPLANE_AUTOSCALING_MIN_REPLICAS",
            "MINKGW_DATAPLANE_AUTOSCALING_MAX_REPLICAS",
            "MINKGW_DATAPLANE_AUTOSCALING_TARGET_CPU_UTILIZATION",
            "MINKGW_DATAPLANE_AUTOSCALING_TARGET_MEMORY_UTILIZATION",
            "MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS",
            "MINKGW_DATAPLANE_PRE_STOP_SECONDS",
            "MINKGW_DATAPLANE_DRAIN_SECONDS",
            "MINKGW_DATAPLANE_BACKEND_CONNECT_TIMEOUT_SECONDS",
            "MINKGW_DATAPLANE_WEBSOCKET_IDLE_TIMEOUT_SECONDS",
            "MINKGW_DATAPLANE_L4_IDLE_TIMEOUT_SECONDS",
            "MINKGW_DATAPLANE_UDP_IDLE_TIMEOUT_SECONDS",
            "MINKGW_DATAPLANE_EXTERNAL_AUTH_TIMEOUT_MILLISECONDS",
            "MINKGW_DATAPLANE_MAX_REQUEST_BODY_BYTES",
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
            r"manageReplicas\s*\|\s*default",
            r"\$hpa\.enabled\s*\|\s*default",
            r"preStopSeconds\s*\|\s*default",
            r"drainSeconds\s*\|\s*default",
            r"backendConnectTimeoutSeconds\s*\|\s*default",
            r"websocketIdleTimeoutSeconds\s*\|\s*default",
            r"\$pdb\.enabled\s*\|\s*default",
            r"\$pdb\.maxUnavailable\s*\|\s*default",
            r"\$ts\.enabled\s*\|\s*default",
            r"\$ls\.enabled\s*\|\s*default",
        ):
            self.assertIsNone(
                re.search(pattern, text + "\n" + helpers),
                f"Helm templates must not use Sprig default filter matching {pattern}",
            )

    def test_find_docs_by_source_groups_multidoc_templates(self) -> None:
        rendered = """\
---
# Source: minkgw/templates/controller-rbac.yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: minkgw-controller
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: minkgw-controller
---
# Role for leader election Lease
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: minkgw-leader-election
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    verbs: ["get", "create", "update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: minkgw-leader-election
---
# Source: minkgw/templates/controller-service.yaml
apiVersion: v1
kind: Service
metadata:
  name: minkgw-controller
"""
        docs = _split_helm_docs(rendered)
        rbac_docs = _find_docs_by_source(docs, "controller-rbac.yaml")
        self.assertEqual(len(rbac_docs), 4)
        role_doc = next(
            (d for d in rbac_docs if re.search(r"(?m)^kind:\s*Role\s*$", d)),
            None,
        )
        self.assertIsNotNone(role_doc)
        self.assertIsNotNone(
            re.search(
                r'resources:\s*\["leases"\]\s*\n\s*verbs:\s*\["get",\s*"create",\s*"update"\]',
                role_doc,
            )
        )
        self.assertEqual(len(_find_docs_by_source(docs, "controller-service.yaml")), 1)

    def test_values_yaml_exposes_phase4_tls_policy_defaults(self) -> None:
        text = VALUES_YAML.read_text(encoding="utf-8")
        for expected in (
            "parametersRef:",
            'group: ""',
            'kind: ""',
            'namespace: ""',
            'name: ""',
            "tlsPolicy:",
            "enabled: false",
            'configMapName: ""',
            'yaml: ""',
        ):
            self.assertIn(expected, text, f"missing {expected!r} in deploy/helm/values.yaml")

        # grpcTls section must warn that generated certs are RSA-2048 so users
        # enforcing blockedKeyAlgorithms/minRsaBits supply grpcTls.secretName.
        grpc_section = text.split("\ngrpcTls:\n", 1)[1].split("\n\n", 1)[0]
        for expected in ("RSA-2048", "genSignedCert", "blockedKeyAlgorithms", "minRsaBits", "grpcTls.secretName"):
            self.assertIn(expected, grpc_section, f"missing {expected!r} in grpcTls comment")

    def test_values_schema_validates_phase4_tls_policy_types(self) -> None:
        schema = json.loads(VALUES_SCHEMA.read_text(encoding="utf-8"))
        ctrl_props = schema["properties"]["controller"]["properties"]
        self.assertEqual(
            ctrl_props["parametersRef"],
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "group": {"type": "string"},
                    "kind": {"type": "string"},
                    "namespace": {"type": "string"},
                    "name": {"type": "string"},
                },
            },
        )
        self.assertEqual(
            schema["properties"]["tlsPolicy"],
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "enabled": {"type": "boolean"},
                    "configMapName": {"type": "string"},
                    "yaml": {"type": "string"},
                },
            },
        )

    def test_tls_policy_templates_are_decoupled_from_controller_pod_spec(self) -> None:
        helpers = HELPERS_TPL.read_text(encoding="utf-8")
        gc_text = GATEWAYCLASS_YAML.read_text(encoding="utf-8")
        self.assertTrue(
            TLS_POLICY_CM_YAML.is_file(),
            "missing deploy/helm/templates/tls-policy-configmap.yaml",
        )
        cm_text = TLS_POLICY_CM_YAML.read_text(encoding="utf-8")
        deploy_text = CONTROLLER_DEPLOY_YAML.read_text(encoding="utf-8")

        self.assertIn('define "minkgw.tlsPolicyConfigMapName"', helpers)
        self.assertIn('include "minkgw.tlsPolicyConfigMapName"', gc_text)
        self.assertIn('include "minkgw.boolOrDefault"', gc_text)
        self.assertIn("parametersRef:", gc_text)
        self.assertIn('ne $refKind "ConfigMap"', gc_text)
        self.assertIn('ne $refGroup ""', gc_text)
        self.assertIn("fail ", gc_text)

        self.assertIn("kind: ConfigMap", cm_text)
        self.assertIn('include "minkgw.tlsPolicyConfigMapName"', cm_text)
        self.assertIn('include "minkgw.boolOrDefault"', cm_text)
        self.assertIn("tlsPolicy.yaml: |2", cm_text)
        self.assertIn('trimSuffix "\\n" | nindent 4', cm_text)
        self.assertIsNone(
            re.search(r"\$tp\.enabled\s*\|\s*default", gc_text + "\n" + cm_text),
            "Helm templates must not use Sprig default filter on tlsPolicy.enabled",
        )

        # ConfigMap must stay decoupled from Deployment pod specs so policy updates
        # trigger zero pod restarts.
        for forbidden in (
            "tlsPolicy",
            "tls-policy-configmap",
            "tlsPolicyConfigMapName",
            "parametersRef",
        ):
            self.assertNotIn(
                forbidden,
                deploy_text,
                f"controller-deployment.yaml must not reference {forbidden!r}",
            )


class HelmTemplateMatrixTests(unittest.TestCase):
    def _require_helm(self) -> str:
        helm = shutil.which("helm")
        if helm is None:
            if os.environ.get("CI") == "true":
                self.fail("helm binary is required when running in CI")
            self.skipTest("helm binary not installed locally")
        return helm

    def _run_helm(self, *args: str) -> subprocess.CompletedProcess[str]:
        helm = self._require_helm()
        return subprocess.run(
            [helm, *args],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )

    def _template_full_raw(self, *helm_args: str) -> str:
        proc = self._run_helm("template", "minkgw", str(CHART_DIR), *helm_args)
        self.assertEqual(
            proc.returncode,
            0,
            f"helm template failed for {helm_args}: {proc.stderr}",
        )
        return proc.stdout

    def _template_full_docs(self, *helm_args: str) -> list[str]:
        return _split_helm_docs(self._template_full_raw(*helm_args))

    def _template_controller_raw(self, *helm_args: str) -> str:
        return self._template_full_raw(
            "-s", "templates/controller-deployment.yaml", *helm_args
        )

    def _template_controller_env(self, *helm_args: str) -> dict[str, str]:
        return _parse_controller_env(self._template_controller_raw(*helm_args))

    def _assert_template_fails(self, *helm_args: str) -> str:
        proc = self._run_helm("template", "minkgw", str(CHART_DIR), *helm_args)
        self.assertNotEqual(
            proc.returncode,
            0,
            f"expected helm template to fail for {helm_args}, succeeded with:\n{proc.stdout}",
        )
        return proc.stderr

    def test_helm_lint_passes(self) -> None:
        proc = self._run_helm("lint", str(CHART_DIR))
        self.assertEqual(proc.returncode, 0, f"helm lint failed:\n{proc.stdout}\n{proc.stderr}")

    def test_config_stream_identity(self) -> None:
        for args in ([], ["--set", "grpcTls.enabled=false"]):
            rbac = "\n".join(
                _find_docs_by_source(self._template_full_docs(*args), "controller-rbac.yaml")
            )
            self.assertRegex(
                rbac,
                r'"authentication\.k8s\.io"\]\s+resources:\s+- tokenreviews\s+verbs: \["create"\]',
            )

        # An upgrade must not reuse the Secret whose key 0.7.1 copied around.
        env = self._template_controller_env()
        self.assertEqual(env["MINKGW_GRPC_TLS_SECRET"], "minkgw-config-stream-tls")
        secret = _find_doc_by_source(self._template_full_docs(), "grpc-tls-secret.yaml")
        self.assertIn("name: minkgw-config-stream-tls\n", secret)
        self.assertEqual(env["GRPC_TLS_CA"], "/etc/grpc-tls/ca.crt")
        own = self._template_controller_env("--set", "grpcTls.secretName=own")
        self.assertEqual(own["MINKGW_GRPC_TLS_SECRET"], "own")

    def test_controller_pod_meets_the_restricted_pod_security_standard(self) -> None:
        # A namespace with the Pod Security level "restricted" refuses other pods.
        deployment = self._template_controller_raw()
        for line in (
            "runAsNonRoot: true",
            "runAsUser: 1000",
            "seccompProfile:\n          type: RuntimeDefault",
            "allowPrivilegeEscalation: false",
            "drop:\n              - ALL",
        ):
            self.assertIn(f"{line}\n", deployment)
        self.assertNotRegex(deployment, r"hostNetwork|hostPID|hostIPC|hostPort|hostPath|privileged")
        volumes = deployment.split("\n      volumes:\n")[1]
        self.assertEqual(re.findall(r"^          (\w+):$", volumes, re.M), ["secret"])

    def test_controller_network_policy_is_opt_in(self) -> None:
        name = "controller-networkpolicy.yaml"
        self.assertIsNone(_find_doc_by_source(self._template_full_docs(), name))
        policy = _find_doc_by_source(
            self._template_full_docs("--set", "controller.networkPolicy.enabled=true"), name
        )
        self.assertIn("app.kubernetes.io/component: dataplane", policy)
        ports = re.findall(r"- port: (\S+)", policy)
        self.assertEqual(ports, ["grpc", "health"])
        for port in ports:
            self.assertIn(f"name: {port}\n", self._template_controller_raw())

    def test_dataplane_limits(self) -> None:
        limits = {
            "l4IdleTimeoutSeconds": ("MINKGW_DATAPLANE_L4_IDLE_TIMEOUT_SECONDS", "3600", "7200"),
            "udpIdleTimeoutSeconds": ("MINKGW_DATAPLANE_UDP_IDLE_TIMEOUT_SECONDS", "60", "30"),
            "externalAuthTimeoutMilliseconds": ("MINKGW_DATAPLANE_EXTERNAL_AUTH_TIMEOUT_MILLISECONDS", "5000", "250"),
            "maxRequestBodyBytes": ("MINKGW_DATAPLANE_MAX_REQUEST_BODY_BYTES", "10485760", "1073741824"),
        }
        defaults = self._template_controller_env()
        custom = self._template_controller_env(
            *(arg for key, (_, _, new) in limits.items() for arg in ("--set", f"dataplane.{key}={new}"))
        )
        for key, (env, default, new) in limits.items():
            self.assertEqual(defaults[env], default)
            self.assertEqual(custom[env], new)
            self._assert_template_fails("--set", f"dataplane.{key}=-1")
        # Only the body limit can be off.
        unlimited = self._template_controller_env("--set", "dataplane.maxRequestBodyBytes=0")
        self.assertEqual(unlimited["MINKGW_DATAPLANE_MAX_REQUEST_BODY_BYTES"], "0")
        self._assert_template_fails("--set", "dataplane.udpIdleTimeoutSeconds=0")

    def test_otlp_headers_secret_needs_an_endpoint(self) -> None:
        secret = ("--set", "dataplane.tracing.headersSecret=otlp-headers")
        env = "MINKGW_DATAPLANE_OTLP_HEADERS_SECRET"
        self.assertNotIn(env, self._template_controller_env(*secret))
        endpoint = ("--set", "dataplane.tracing.endpoint=https://otlp.example.com:4317")
        self.assertEqual(self._template_controller_env(*secret, *endpoint)[env], "otlp-headers")
        self.assertNotIn(env, self._template_controller_env(*endpoint))

    def test_grpc_port_moves_the_service_and_the_address_that_dataplanes_dial(self) -> None:
        # The controller always listens on 50051, so only the Service port moves.
        args = ("--set", "controller.grpcPort=50099")
        service = _find_doc_by_source(self._template_full_docs(*args), "controller-service.yaml")
        self.assertRegex(service, r"port: 50099\n\s+targetPort: grpc\n")
        self.assertRegex(
            self._template_controller_raw(*args), r"- name: grpc\n\s+containerPort: 50051\n"
        )
        env = self._template_controller_env(*args)
        self.assertEqual(env["MINKGW_CONTROLLER_ADDR"], "minkgw-controller.default:50099")
        main_rs = (REPO_ROOT / "crates/minkgw-controller/src/main.rs").read_text(encoding="utf-8")
        self.assertRegex(main_rs, r"Ipv6Addr::UNSPECIFIED, 50051\)|GRPC_PORT: u16 = 50051;")

    def test_controller_name_reaches_the_gateway_class_and_the_controller(self) -> None:
        mod_rs = (REPO_ROOT / "crates/minkgw-controller/src/reconcilers/mod.rs").read_text(
            encoding="utf-8"
        )
        default = re.search(r'pub const CONTROLLER_NAME: &str = "([^"]+)";', mod_rs).group(1)
        other = "example.com/second-install"
        # `--reuse-values` from a chart without the value leaves it out.
        cases = {None: default, "null": default, other: other, "example.com/a:": "example.com/a:"}
        for value, name in cases.items():
            args = [] if value is None else ["--set", f"controller.controllerName={value}"]
            docs = self._template_full_docs("--set", "controller.gatewayClassName=edge", *args)
            gateway_class = _find_doc_by_source(docs, "gatewayclass.yaml")
            self.assertIn("\n  name: edge\n", gateway_class)
            self.assertIn(f'  controllerName: "{name}"', gateway_class.splitlines())
            self.assertEqual(self._template_controller_env(*args)["CONTROLLER_NAME"], name)
        for invalid in ("", "example.com", "Example.com/x"):
            error = self._assert_template_fails("--set", f"controller.controllerName={invalid}")
            self.assertIn("controllerName", error)

    def test_releases_in_two_namespaces_share_only_the_gateway_class(self) -> None:
        # Uninstalling one release deletes what it shares with the other one.
        def cluster_wide(namespace: str) -> set[str]:
            docs = self._template_full_docs("--namespace", namespace)
            heads = [
                re.search(r"(?m)^kind: (\w+)\nmetadata:\n  name: (\S+)", doc) for doc in docs
            ]
            kinds = ("GatewayClass", "ClusterRole", "ClusterRoleBinding")
            return {" ".join(h.groups()) for h in heads if h and h.group(1) in kinds}

        first, second = cluster_wide("first"), cluster_wide("second")
        self.assertEqual(len(first), 3)
        self.assertEqual(first & second, {"GatewayClass minkgw"})

    def test_objects_name_their_namespace(self) -> None:
        """Flux uninstalls a moved release with the new namespace as the default, so an
        object that does not name its own is not found and stays behind."""
        cluster_wide = {"ClusterRole", "ClusterRoleBinding", "GatewayClass"}
        kinds = set()
        for doc in self._template_full_docs(
            "-n", "infra", "--set", "controller.replicas=2,controller.networkPolicy.enabled=true",
            "--set", "tlsPolicy.enabled=true",
        ):  # fmt: skip
            kind = re.search(r"^kind: (\S+)", doc, re.M).group(1)
            metadata = re.search(r"^metadata:\n((?:  .*\n?)+)", doc, re.M).group(1)
            kinds.add(kind)
            with self.subTest(kind=kind):
                namespaces = re.findall(r'^  namespace: "?([^"\n]+)"?$', metadata, re.M)
                self.assertEqual(namespaces, [] if kind in cluster_wide else ["infra"])
        self.assertLessEqual(
            {"ConfigMap", "Deployment", "NetworkPolicy", "PodDisruptionBudget", "Secret", "Service", "ServiceAccount"},
            kinds,
        )

    def test_controller_can_create_the_gateway_class_again(self) -> None:
        docs = self._template_full_docs(
            "--namespace", "first", "--set", "tlsPolicy.enabled=true",
            "--set", "controller.gatewayClassName=edge",
        )
        config_map = _find_doc_by_source(docs, "gatewayclass-configmap.yaml")
        self.assertIn('\n  name: "edge"\n', config_map)
        manifest = json.loads(
            json.loads(re.search(r"(?m)^  gatewayclass\.json: (.*)$", config_map).group(1))
        )
        self.assertEqual(manifest["metadata"]["name"], "edge")
        self.assertEqual(
            manifest["metadata"]["annotations"],
            {
                "meta.helm.sh/release-name": "minkgw",
                "meta.helm.sh/release-namespace": "first",
            },
        )
        self.assertEqual(manifest["spec"]["parametersRef"]["namespace"], "first")
        self.assertRegex(
            _find_doc_by_source(docs, "controller-deployment.yaml"),
            r"name: MINKGW_GATEWAY_CLASS_CONFIG_MAP\n\s+value: minkgw-gateway-class\n",
        )
        rbac = "\n".join(_find_docs_by_source(docs, "controller-rbac.yaml"))
        self.assertRegex(rbac, r'resources: \["gatewayclasses"\]\n\s+verbs: \["create"\]')
        self.assertRegex(
            rbac,
            r'resources: \["gatewayclasses"\]\n\s+resourceNames: \["edge"\]\n\s+verbs: \["patch"\]',
        )

    def test_controller_has_only_the_permissions_that_it_uses(self) -> None:
        """A new entry needs a call in the controller that makes it necessary."""
        docs = _find_docs_by_source(self._template_full_docs(), "controller-rbac.yaml")
        role = next(doc for doc in docs if re.search(r"(?m)^kind: ClusterRole$", doc))
        granted: dict[str, set[str]] = {}
        for rule in role.split("- apiGroups:")[1:]:
            rule = re.sub(r"(?m)^\s*#.*$", "", rule)
            named = " (named)" if "resourceNames:" in rule else ""
            resources = re.search(r"resources:(.*?)(?:resourceNames|verbs):", rule, re.S).group(1)
            verbs = re.search(r"verbs: \[(.*?)\]", rule).group(1)
            for resource in re.findall(r"[a-z]+(?:/status)?", resources):
                granted.setdefault(resource + named, set()).update(re.findall(r"[a-z]+", verbs))
        status = (
            "gatewayclasses gateways httproutes grpcroutes tlsroutes tcproutes udproutes"
            " backendtlspolicies listenersets"
        ).split()
        read = [*status, "referencegrants", "configmaps", "namespaces", "endpointslices"]
        expected = {resource: "get list watch" for resource in read}
        expected |= {f"{resource}/status": "patch" for resource in status}
        expected |= {
            "gatewayclasses": "get list watch create",
            "gatewayclasses (named)": "patch",
            "services": "get list watch create patch delete",
            "secrets": "get list watch create patch delete",
            "deployments": "get list watch create patch",
            "poddisruptionbudgets": "get create patch delete",
            "horizontalpodautoscalers": "get create patch delete",
            "tokenreviews": "create",
            "clusterrolebindings": "list",
            "leases (named)": "get",
            "events": "create patch",
        }
        self.assertEqual(granted, {name: set(verbs.split()) for name, verbs in expected.items()})

    def test_installs_can_detect_each_other(self) -> None:
        # The labels, the Lease name and the permissions that the controller relies on.
        src = REPO_ROOT / "crates/minkgw-controller/src/leader_election"
        installs = (src / "installs.rs").read_text(encoding="utf-8")
        docs = _find_docs_by_source(self._template_full_docs(), "controller-rbac.yaml")
        by_kind = {re.search(r"(?m)^kind: (\w+)$", doc).group(1): doc for doc in docs}
        self.assertIn('BINDING_SELECTOR: &str = "app.kubernetes.io/component=controller"', installs)
        self.assertIn('CHART_PREFIX: &str = "minkgw-"', installs)
        binding = by_kind["ClusterRoleBinding"]
        self.assertIn("app.kubernetes.io/component: controller", binding)
        self.assertIn("helm.sh/chart: minkgw-", binding)
        self.assertRegex(
            by_kind["ClusterRole"],
            r'resources: \["clusterrolebindings"\]\n\s+verbs: \["list"\]',
        )
        lease = re.search(
            r'DEFAULT_LEASE_NAME: &str = "([^"]+)"', (src / "mod.rs").read_text(encoding="utf-8")
        ).group(1)
        self.assertRegex(
            by_kind["ClusterRole"],
            rf'resources: \["leases"\]\n\s+resourceNames: \["{lease}"\]\n\s+verbs: \["get"\]',
        )

    def test_controller_reads_every_variable_that_the_chart_sets(self) -> None:
        code = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (REPO_ROOT / "crates/minkgw-controller/src").rglob("*.rs")
        )
        # env_logger reads RUST_LOG.
        names = set(self._template_controller_env()) - {"RUST_LOG"}
        self.assertGreater(len(names), 20)
        self.assertEqual({name for name in names if f'"{name}"' not in code}, set())

    def test_defaults_and_zero_false_overrides(self) -> None:
        defaults = self._template_controller_env()
        self.assertEqual(defaults["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "0")
        self.assertEqual(defaults["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "5")
        self.assertEqual(defaults["MINKGW_DATAPLANE_DRAIN_SECONDS"], "25")
        self.assertEqual(defaults["MINKGW_DATAPLANE_BACKEND_CONNECT_TIMEOUT_SECONDS"], "10")
        self.assertEqual(defaults["MINKGW_DATAPLANE_WEBSOCKET_IDLE_TIMEOUT_SECONDS"], "3600")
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
            "dataplane.backendConnectTimeoutSeconds=0",
            "--set",
            "dataplane.websocketIdleTimeoutSeconds=0",
            "--set",
            "dataplane.pdb.enabled=false",
            "--set",
            "dataplane.topologySpread.enabled=false",
        )
        self.assertEqual(zero_false["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_DRAIN_SECONDS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_BACKEND_CONNECT_TIMEOUT_SECONDS"], "0")
        self.assertEqual(zero_false["MINKGW_DATAPLANE_WEBSOCKET_IDLE_TIMEOUT_SECONDS"], "0")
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

    def test_stage2_controller_ha_rendering_and_overrides(self) -> None:
        # 1. Stage 2 defaults (controller.replicas=1)
        default_docs = self._template_full_docs()
        svc_doc = _find_doc_by_source(default_docs, "controller-service.yaml")
        dep_doc = _find_doc_by_source(default_docs, "controller-deployment.yaml")
        rbac_docs = _find_docs_by_source(default_docs, "controller-rbac.yaml")
        self.assertIsNotNone(svc_doc)
        self.assertIsNotNone(dep_doc)
        self.assertIn('minkgw.dev/leader: "true"', svc_doc)
        self.assertNotIn("prometheus.io/scrape", svc_doc)
        self.assertIn('prometheus.io/scrape: "true"', dep_doc)
        self.assertIn('prometheus.io/port: "8082"', dep_doc)
        self.assertIn("type: RollingUpdate", dep_doc)
        self.assertIn("maxSurge: 1", dep_doc)
        self.assertIn("maxUnavailable: 0", dep_doc)
        self.assertIn("initialDelaySeconds: 2", dep_doc)
        self.assertIn("periodSeconds: 5", dep_doc)
        self.assertIsNone(_find_doc_by_source(default_docs, "controller-pdb.yaml"))
        self.assertNotIn("topologySpreadConstraints:", dep_doc)
        role_doc = next(
            (d for d in rbac_docs if re.search(r"(?m)^kind:\s*Role\s*$", d)),
            None,
        )
        self.assertIsNotNone(role_doc)
        self.assertIsNotNone(
            re.search(
                r'resources:\s*\["leases"\]\s*\n\s*verbs:\s*\["get",\s*"create",\s*"update"\]',
                role_doc,
            )
        )

        # 2. Stage 1 override: leaderSelector.enabled=false -> legacy selector + Recreate
        stage1_docs = self._template_full_docs("--set", "controller.leaderSelector.enabled=false")
        stage1_svc = _find_doc_by_source(stage1_docs, "controller-service.yaml")
        stage1_dep = _find_doc_by_source(stage1_docs, "controller-deployment.yaml")
        self.assertNotIn("minkgw.dev/leader", stage1_svc)
        self.assertIn("type: Recreate", stage1_dep)
        self.assertNotIn("maxSurge:", stage1_dep)

        # 3. Explicit Recreate with leaderSelector.enabled=true
        explicit_recreate = self._template_controller_raw(
            "--set",
            "controller.leaderSelector.enabled=true",
            "--set",
            "controller.updateStrategy=Recreate",
        )
        self.assertIn("type: Recreate", explicit_recreate)

        # 4. Multi-replica HA (replicas=2): PDB minAvailable=1 + default soft hostname spread
        ha_docs = self._template_full_docs("--set", "controller.replicas=2")
        ha_dep = _find_doc_by_source(ha_docs, "controller-deployment.yaml")
        ha_pdb = _find_doc_by_source(ha_docs, "controller-pdb.yaml")
        self.assertIsNotNone(ha_dep)
        self.assertIsNotNone(ha_pdb)
        self.assertIn("kind: PodDisruptionBudget", ha_pdb)
        self.assertIsNotNone(re.search(r"^\s*minAvailable:\s*1\s*$", ha_pdb, re.M))
        self.assertIn("topologySpreadConstraints:", ha_dep)
        spread_section = ha_dep.split("topologySpreadConstraints:", 1)[1]
        self.assertIn("topologyKey: kubernetes.io/hostname", spread_section)
        self.assertIn("whenUnsatisfiable: ScheduleAnyway", spread_section)
        self.assertIn("matchLabelKeys:", spread_section)
        self.assertIn("- pod-template-hash", spread_section)
        self.assertIn("app.kubernetes.io/name: minkgw", spread_section)
        self.assertIn("app.kubernetes.io/instance: minkgw", spread_section)
        self.assertIn("app.kubernetes.io/component: controller", spread_section)

        # 5. controller.pdb controls
        no_pdb_docs = self._template_full_docs(
            "--set",
            "controller.replicas=2",
            "--set",
            "controller.pdb.enabled=false",
        )
        self.assertIsNone(_find_doc_by_source(no_pdb_docs, "controller-pdb.yaml"))

        opt_in_pdb_docs = self._template_full_docs(
            "--set",
            "controller.replicas=1",
            "--set",
            "controller.pdb.enabled=true",
            "--set",
            "controller.pdb.minAvailable=50%",
        )
        opt_in_pdb = _find_doc_by_source(opt_in_pdb_docs, "controller-pdb.yaml")
        self.assertIsNotNone(opt_in_pdb)
        self.assertIsNotNone(re.search(r'^\s*minAvailable:\s*"50%"\s*$', opt_in_pdb, re.M))

        int_pdb_docs = self._template_full_docs(
            "--set",
            "controller.replicas=3",
            "--set",
            "controller.pdb.minAvailable=2",
        )
        int_pdb = _find_doc_by_source(int_pdb_docs, "controller-pdb.yaml")
        self.assertIsNotNone(int_pdb)
        self.assertIsNotNone(re.search(r"^\s*minAvailable:\s*2\s*$", int_pdb, re.M))

        max_pdb_docs = self._template_full_docs(
            "--set",
            "controller.replicas=2",
            "--set",
            "controller.pdb.minAvailable=null",
            "--set",
            "controller.pdb.maxUnavailable=1",
        )
        max_pdb = _find_doc_by_source(max_pdb_docs, "controller-pdb.yaml")
        self.assertIsNotNone(max_pdb)
        self.assertIsNotNone(re.search(r"^\s*maxUnavailable:\s*1\s*$", max_pdb, re.M))
        self.assertNotIn("minAvailable:", max_pdb)

        pct_max_pdb_docs = self._template_full_docs(
            "--set",
            "controller.replicas=2",
            "--set",
            "controller.pdb.minAvailable=null",
            "--set",
            "controller.pdb.maxUnavailable=50%",
        )
        pct_max_pdb = _find_doc_by_source(pct_max_pdb_docs, "controller-pdb.yaml")
        self.assertIsNotNone(pct_max_pdb)
        self.assertIsNotNone(re.search(r'^\s*maxUnavailable:\s*"50%"\s*$', pct_max_pdb, re.M))
        self.assertNotIn("minAvailable:", pct_max_pdb)

        # 6. Custom placement & custom topologySpreadConstraints override default spread
        custom_dep = self._template_controller_raw(
            "--set",
            "controller.replicas=2",
            "--set",
            "controller.priorityClassName=system-cluster-critical",
            "--set",
            "controller.nodeSelector.role=control-plane",
            "--set",
            "controller.tolerations[0].key=control-plane",
            "--set",
            "controller.tolerations[0].operator=Exists",
            "--set",
            "controller.tolerations[0].effect=NoSchedule",
            "--set",
            "controller.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key=zone",
            "--set",
            "controller.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].operator=Exists",
            "--set",
            "controller.topologySpreadConstraints[0].topologyKey=topology.kubernetes.io/zone",
            "--set",
            "controller.topologySpreadConstraints[0].maxSkew=1",
            "--set",
            "controller.topologySpreadConstraints[0].whenUnsatisfiable=DoNotSchedule",
        )
        self.assertIn('priorityClassName: "system-cluster-critical"', custom_dep)
        self.assertIn("role: control-plane", custom_dep)
        self.assertIn("key: control-plane", custom_dep)
        self.assertIn("nodeAffinity:", custom_dep)
        self.assertIn("topologyKey: topology.kubernetes.io/zone", custom_dep)
        self.assertIn("whenUnsatisfiable: DoNotSchedule", custom_dep)
        self.assertNotIn("topologyKey: kubernetes.io/hostname", custom_dep)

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
            docs = self._template_full_docs("-f", values_path)
            rendered = _find_doc_by_source(docs, "controller-deployment.yaml")
            svc = _find_doc_by_source(docs, "controller-service.yaml")
            pdb = _find_doc_by_source(docs, "controller-pdb.yaml")
            self.assertIsNotNone(rendered)
            self.assertIsNotNone(svc)
            self.assertIsNotNone(pdb)
            self.assertIsNotNone(re.search(r'^\s*replicas:\s*"?2"?\s*$', rendered, re.M))
            self.assertIn("topologyKey: kubernetes.io/hostname", rendered)
            self.assertIsNotNone(re.search(r"^\s*minAvailable:\s*1\s*$", pdb, re.M))
            envs = _parse_controller_env(rendered)
            self.assertEqual(envs["MINKGW_DATAPLANE_REPLICAS"], "3")
            self.assertEqual(envs["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "180")
            self.assertEqual(envs["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "5")
            self.assertEqual(envs["MINKGW_DATAPLANE_DRAIN_SECONDS"], "25")
            self.assertEqual(envs["MINKGW_DATAPLANE_BACKEND_CONNECT_TIMEOUT_SECONDS"], "10")
            self.assertEqual(envs["MINKGW_DATAPLANE_PDB_ENABLED"], "true")
            self.assertEqual(envs["MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE"], "1")
        finally:
            os.unlink(values_path)

        cli_docs = self._template_full_docs(
            "--set-string",
            "controller.replicas=2",
            "--set-string",
            "dataplane.replicasPerGateway=3",
            "--set-string",
            "dataplane.staleConfigGraceSeconds=180",
        )
        cli_rendered = _find_doc_by_source(cli_docs, "controller-deployment.yaml")
        cli_pdb = _find_doc_by_source(cli_docs, "controller-pdb.yaml")
        self.assertIsNotNone(cli_rendered)
        self.assertIsNotNone(cli_pdb)
        self.assertIsNotNone(re.search(r'^\s*replicas:\s*"?2"?\s*$', cli_rendered, re.M))
        self.assertIsNotNone(re.search(r"^\s*minAvailable:\s*1\s*$", cli_pdb, re.M))
        cli_envs = _parse_controller_env(cli_rendered)
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_REPLICAS"], "3")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_STALE_CONFIG_GRACE_SECS"], "180")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_PRE_STOP_SECONDS"], "5")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_DRAIN_SECONDS"], "25")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_BACKEND_CONNECT_TIMEOUT_SECONDS"], "10")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_PDB_ENABLED"], "true")
        self.assertEqual(cli_envs["MINKGW_DATAPLANE_PDB_MAX_UNAVAILABLE"], "1")

    def test_values_that_only_other_charts_or_kubernetes_know_are_accepted(self) -> None:
        env = self._template_controller_env(
            # From a parent chart that has minkgw as a dependency.
            *("--set", "global.region=eu", "--set", "enabled=true"),
            *("--set", "controller.resources.limits.cpu=1"),
            *("--set", "controller.securityContext.fsGroupChangePolicy=OnRootMismatch"),
            *("--set", "dataplane.service.annotations.internal=true"),
            *("--set", "dataplane.resources.requests.cpu=0.5"),
            *("--set", "dataplane.tracing.endpoint=http://otel:4317"),
            *("--set", "dataplane.tracing.samplerArg=0.1"),
            *("--set-string", "dataplane.threads=4,dataplane.accessLog=true"),
            *("--set-string", "controller.grpcPort=443,serviceAccount.annotations.a=1"),
        )
        self.assertEqual(env["MINKGW_DATAPLANE_SERVICE_ANNOTATIONS_JSON"], '{"internal":"true"}')
        self.assertEqual(env["MINKGW_DATAPLANE_CPU_REQUEST"], "0.5")
        self.assertEqual(env["MINKGW_DATAPLANE_TRACES_SAMPLER_ARG"], "0.1")
        self.assertEqual(env["MINKGW_DATAPLANE_THREADS"], "4")
        self.assertEqual(env["MINKGW_DATAPLANE_ACCESS_LOG"], "true")
        self.assertRegex(env["MINKGW_CONTROLLER_ADDR"], ":443$")

    def test_service_annotations_keep_their_commas(self) -> None:
        annotations = {"example.com/subnets": "a,b", "example.com/tags": 'x=1,y="2": #3'}
        env = self._template_controller_env(
            "--set-json", f"dataplane.service.annotations={json.dumps(annotations)}"
        )
        self.assertEqual(json.loads(env["MINKGW_DATAPLANE_SERVICE_ANNOTATIONS_JSON"]), annotations)
        self.assertEqual(
            env["MINKGW_DATAPLANE_SERVICE_ANNOTATIONS"],
            'example.com/subnets=a,b,example.com/tags=x=1,y="2": #3,',
        )

    def test_custom_overrides_and_json_serialization(self) -> None:
        custom = self._template_controller_env(
            "--set",
            "dataplane.staleConfigGraceSeconds=45",
            "--set",
            "dataplane.preStopSeconds=8",
            "--set",
            "dataplane.drainSeconds=30",
            "--set",
            "dataplane.backendConnectTimeoutSeconds=3",
            "--set",
            "dataplane.websocketIdleTimeoutSeconds=90",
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
        self.assertEqual(custom["MINKGW_DATAPLANE_BACKEND_CONNECT_TIMEOUT_SECONDS"], "3")
        self.assertEqual(custom["MINKGW_DATAPLANE_WEBSOCKET_IDLE_TIMEOUT_SECONDS"], "90")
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

        defaults = self._template_controller_env()
        self.assertEqual(defaults["MINKGW_DATAPLANE_MANAGE_REPLICAS"], "true")
        self.assertEqual(defaults["MINKGW_DATAPLANE_AUTOSCALING_ENABLED"], "false")
        for omitted_env in (
            "MINKGW_DATAPLANE_AUTOSCALING_MIN_REPLICAS",
            "MINKGW_DATAPLANE_AUTOSCALING_MAX_REPLICAS",
            "MINKGW_DATAPLANE_AUTOSCALING_TARGET_CPU_UTILIZATION",
            "MINKGW_DATAPLANE_AUTOSCALING_TARGET_MEMORY_UTILIZATION",
            "MINKGW_DATAPLANE_SERVICE_LB_IP_ANNOTATION",
        ):
            self.assertNotIn(omitted_env, defaults)

        lb_annot = self._template_controller_env(
            "--set",
            "dataplane.service.loadBalancerIpAnnotation=metallb.io/loadBalancerIPs",
        )
        self.assertEqual(
            lb_annot["MINKGW_DATAPLANE_SERVICE_LB_IP_ANNOTATION"],
            "metallb.io/loadBalancerIPs",
        )

        unmanaged = self._template_controller_env("--set", "dataplane.manageReplicas=false")
        self.assertEqual(unmanaged["MINKGW_DATAPLANE_MANAGE_REPLICAS"], "false")

        hpa_both = self._template_controller_env(
            "--set",
            "dataplane.autoscaling.enabled=true",
            "--set",
            "dataplane.autoscaling.minReplicas=3",
            "--set",
            "dataplane.autoscaling.maxReplicas=9",
            "--set",
            "dataplane.autoscaling.targetCPUUtilizationPercentage=70",
            "--set",
            "dataplane.autoscaling.targetMemoryUtilizationPercentage=85",
        )
        self.assertEqual(hpa_both["MINKGW_DATAPLANE_AUTOSCALING_ENABLED"], "true")
        self.assertEqual(hpa_both["MINKGW_DATAPLANE_AUTOSCALING_MIN_REPLICAS"], "3")
        self.assertEqual(hpa_both["MINKGW_DATAPLANE_AUTOSCALING_MAX_REPLICAS"], "9")
        self.assertEqual(hpa_both["MINKGW_DATAPLANE_AUTOSCALING_TARGET_CPU_UTILIZATION"], "70")
        self.assertEqual(hpa_both["MINKGW_DATAPLANE_AUTOSCALING_TARGET_MEMORY_UTILIZATION"], "85")

        hpa_mem_only = self._template_controller_env(
            "--set",
            "dataplane.autoscaling.enabled=true",
            "--set",
            "dataplane.autoscaling.targetCPUUtilizationPercentage=null",
            "--set",
            "dataplane.autoscaling.targetMemoryUtilizationPercentage=75",
        )
        self.assertEqual(hpa_mem_only["MINKGW_DATAPLANE_AUTOSCALING_ENABLED"], "true")
        self.assertNotIn("MINKGW_DATAPLANE_AUTOSCALING_TARGET_CPU_UTILIZATION", hpa_mem_only)
        self.assertEqual(hpa_mem_only["MINKGW_DATAPLANE_AUTOSCALING_TARGET_MEMORY_UTILIZATION"], "75")

    def test_invalid_values_fail_template_validation(self) -> None:
        bad_cases = (
            ("--set-string", "dataplane.drainSeconds=25s"),
            ("--set-string", "dataplane.preStopSeconds=5s"),
            ("--set", "dataplane.preStopSeconds=1.5"),
            ("--set", "dataplane.drainSeconds=25.5"),
            ("--set", "dataplane.preStopSeconds=-1"),
            ("--set", "dataplane.drainSeconds=-1"),
            ("--set", "dataplane.backendConnectTimeoutSeconds=-1"),
            ("--set", "dataplane.backendConnectTimeoutSeconds=2.5"),
            ("--set-string", "dataplane.backendConnectTimeoutSeconds=10s"),
            ("--set", "dataplane.websocketIdleTimeoutSeconds=-1"),
            ("--set-string", "dataplane.websocketIdleTimeoutSeconds=1h"),
            ("--set", "dataplane.preStopSeconds=true"),
            ("--set", "dataplane.pdb.maxUnavailable=1.9"),
            ("--set", "dataplane.pdb.maxUnavailable=0"),
            ("--set", "dataplane.pdb.maxUnavailable=-1"),
            ("--set", "dataplane.pdb.maxUnavailable=0%"),
            ("--set", "dataplane.pdb.maxUnavailable=101%"),
            ("--set-string", "dataplane.pdb.maxUnavailable=25s"),
            ("--set-string", "dataplane.pdb.maxUnavailable=2"),
            ("--set", "dataplane.pdb.enabled=yes"),
            ("--set", "dataplane.manageReplicas=yes"),
            ("--set", "dataplane.autoscaling.enabled=yes"),
            ("--set", "dataplane.autoscaling.minReplicas=0"),
            ("--set", "dataplane.autoscaling.minReplicas=1.5"),
            ("--set", "dataplane.autoscaling.maxReplicas=0"),
            (
                "--set",
                "dataplane.autoscaling.minReplicas=5",
                "--set",
                "dataplane.autoscaling.maxReplicas=3",
            ),
            ("--set", "dataplane.autoscaling.targetCPUUtilizationPercentage=0"),
            ("--set", "dataplane.autoscaling.targetCPUUtilizationPercentage=101"),
            ("--set", "dataplane.autoscaling.targetCPUUtilizationPercentage=1.5"),
            ("--set", "dataplane.autoscaling.targetMemoryUtilizationPercentage=0"),
            ("--set", "dataplane.autoscaling.targetMemoryUtilizationPercentage=101"),
            (
                "--set",
                "dataplane.autoscaling.enabled=true",
                "--set",
                "dataplane.autoscaling.targetCPUUtilizationPercentage=null",
                "--set",
                "dataplane.autoscaling.targetMemoryUtilizationPercentage=null",
            ),
            ("--set", "dataplane.topologySpread.enabled=yes"),
            ("--set", "dataplane.topologySpread.whenUnsatisfiable=Invalid"),
            ("--set", "controller.leaderSelector.enabled=yes"),
            ("--set", "controller.updateStrategy=Invalid"),
            (
                "--set",
                "controller.leaderSelector.enabled=false",
                "--set",
                "controller.updateStrategy=RollingUpdate",
            ),
            (
                "--set",
                "controller.replicas=2",
                "--set",
                "controller.leaderSelector.enabled=false",
            ),
            (
                "--set-string",
                "controller.replicas=2",
                "--set",
                "controller.leaderSelector.enabled=false",
            ),
            ("--set-string", "controller.replicas=abc"),
            ("--set-string", "controller.replicas=08"),
            ("--set", "controller.replicas=1.5"),
            ("--set", "controller.replicas=-1"),
            ("--set", "controller.pdb.enabled=yes"),
            ("--set", "controller.pdb.maxUnavailable=1"),
            (
                "--set",
                "controller.replicas=2",
                "--set",
                "controller.pdb.minAvailable=null",
            ),
            ("--set", "controller.pdb.minAvailable=0"),
            ("--set", "controller.pdb.minAvailable=-1"),
            ("--set", "controller.pdb.minAvailable=1.5"),
            ("--set", "controller.pdb.minAvailable=0%"),
            ("--set", "controller.pdb.minAvailable=100%"),
            ("--set", "controller.pdb.minAvailable=101%"),
            ("--set-string", "controller.pdb.minAvailable=25s"),
            ("--set-string", "controller.pdb.minAvailable=2"),
            ("--set", "controller.pdb.minAvailable=null", "--set", "controller.pdb.maxUnavailable=0"),
            ("--set", "controller.pdb.minAvailable=null", "--set", "controller.pdb.maxUnavailable=-1"),
            ("--set", "controller.pdb.minAvailable=null", "--set", "controller.pdb.maxUnavailable=1.5"),
            ("--set", "controller.pdb.minAvailable=null", "--set", "controller.pdb.maxUnavailable=0%"),
            ("--set", "controller.pdb.minAvailable=null", "--set", "controller.pdb.maxUnavailable=101%"),
            ("--set", "controller.pdb.minAvailable=null", "--set-string", "controller.pdb.maxUnavailable=25s"),
            ("--set", "controller.pdb.minAvailable=null", "--set-string", "controller.pdb.maxUnavailable=2"),
            (
                "--set",
                "controller.replicas=2",
                "--set",
                "controller.pdb.minAvailable=2",
            ),
            (
                "--set",
                "controller.replicas=1",
                "--set",
                "controller.pdb.enabled=true",
                "--set",
                "controller.pdb.minAvailable=1",
            ),
        )
        for bad_args in bad_cases:
            with self.subTest(args=bad_args, schema_validation=True):
                self._assert_template_fails(*bad_args)
            with self.subTest(args=bad_args, schema_validation=False):
                self._assert_template_fails("--skip-schema-validation", *bad_args)

        schema_only_bad_cases = (
            ("--set", "dataplane.autoscaling.bogus=1"),
            ("--set", "controller.pdb.bogus=1"),
            ("--set", "controller.leaderSelector.bogus=true"),
            ("--set", "dataplan.replicasPerGateway=3"),
            ("--set", "controller.replcas=2"),
            ("--set", "dataplane.replicaPerGateway=3"),
            ("--set", "dataplane.pdb.minAvailable=1"),
            ("--set", "dataplane.service.loadBalancerIP=192.0.2.1"),
            ("--set", "dataplane.topologySpread.enable=false"),
            ("--set", "dataplane.tracing.endpont=http://otel:4317"),
            # The data plane pods never get a CPU limit.
            ("--set", "dataplane.resources.limits.cpu=1"),
            ("--set", "grpcTls.enable=false"),
            ("--set", "serviceAccount.annotation.a=b"),
            # Any string would switch these on.
            ("--set-string", "grpcTls.enabled=false"),
            ("--set-string", "serviceAccount.create=false"),
            # A number would end up as "%!s(int64=1234567)" in the image.
            ("--set", "controller.image.tag=1234567"),
            ("--set", "dataplane.image.pullPolicy=never"),
            ("--set", "dataplane.service.type=Loadbalancer"),
            # These were replaced by the default.
            ("--set", "dataplane.replicasPerGateway=0"),
            ("--set", "dataplane.threads=many"),
        )
        for bad_args in schema_only_bad_cases:
            with self.subTest(args=bad_args, schema_validation=True):
                self._assert_template_fails(*bad_args)

    def test_gatewayclass_parameters_ref_and_tls_policy_configmap(self) -> None:
        # 1. Default omits both parametersRef and starter ConfigMap.
        default_docs = self._template_full_docs()
        default_gc = _find_doc_by_source(default_docs, "gatewayclass.yaml")
        default_dep = _find_doc_by_source(default_docs, "controller-deployment.yaml")
        self.assertIsNotNone(default_gc)
        self.assertIsNotNone(default_dep)
        self.assertNotIn("parametersRef:", default_gc)
        self.assertIsNone(_find_doc_by_source(default_docs, "tls-policy-configmap.yaml"))

        # 2. Explicit controller.parametersRef renders without creating a ConfigMap.
        explicit_docs = self._template_full_docs(
            "--set",
            "controller.parametersRef.kind=ConfigMap",
            "--set",
            "controller.parametersRef.namespace=security",
            "--set",
            "controller.parametersRef.name=my-tls-policy",
        )
        explicit_gc = _find_doc_by_source(explicit_docs, "gatewayclass.yaml")
        self.assertIsNotNone(explicit_gc)
        self.assertIn("parametersRef:", explicit_gc)
        self.assertIn('group: ""', explicit_gc)
        self.assertIn("kind: ConfigMap", explicit_gc)
        self.assertIn('namespace: "security"', explicit_gc)
        self.assertIn('name: "my-tls-policy"', explicit_gc)
        self.assertIsNone(_find_doc_by_source(explicit_docs, "tls-policy-configmap.yaml"))

        # 3. Starter ConfigMap enabled with default name & empty yaml auto-wires GatewayClass.
        starter_docs = self._template_full_docs("--set", "tlsPolicy.enabled=true")
        starter_gc = _find_doc_by_source(starter_docs, "gatewayclass.yaml")
        starter_cm = _find_doc_by_source(starter_docs, "tls-policy-configmap.yaml")
        starter_dep = _find_doc_by_source(starter_docs, "controller-deployment.yaml")
        self.assertIsNotNone(starter_gc)
        self.assertIsNotNone(starter_cm)
        self.assertEqual(starter_dep, default_dep)
        self.assertIn("kind: ConfigMap", starter_cm)
        self.assertIn('name: "minkgw-tls-policy"', starter_cm)
        self.assertIn('namespace: "default"', starter_cm)
        self.assertIn('tlsPolicy.yaml: ""', starter_cm)
        self.assertIn("parametersRef:", starter_gc)
        self.assertIn('group: ""', starter_gc)
        self.assertIn("kind: ConfigMap", starter_gc)
        self.assertIn('namespace: "default"', starter_gc)
        self.assertIn('name: "minkgw-tls-policy"', starter_gc)

        # 4. Custom name, namespace, and multi-line yaml; changing yaml keeps Deployment byte-identical.
        values_a = (
            "tlsPolicy:\n"
            "  enabled: true\n"
            "  configMapName: custom-policy\n"
            "  yaml: |\n"
            "    audit:\n"
            '      minTlsVersion: "1.3"\n'
            "      blockedKeyAlgorithms:\n"
            '        - "RSA"\n'
        )
        values_b = (
            "tlsPolicy:\n"
            "  enabled: true\n"
            "  configMapName: custom-policy\n"
            "  yaml: |\n"
            "    enforce:\n"
            '      minTlsVersion: "1.3"\n'
        )
        values_ws = (
            "tlsPolicy:\n"
            "  enabled: true\n"
            '  configMapName: "   "\n'
            "  yaml: \"   \\n\"\n"
        )
        indented_comment_policy = "  # comment\naudit:\n  minRsaBits: 3072\n"
        paths: list[str] = []
        try:
            for content, suffix in (
                (values_a, ".yaml"),
                (values_b, ".yaml"),
                (values_ws, ".yaml"),
                (indented_comment_policy, ".yaml"),
            ):
                with tempfile.NamedTemporaryFile(
                    "w", suffix=suffix, encoding="utf-8", delete=False
                ) as tf:
                    tf.write(content)
                    paths.append(tf.name)
            docs_a = self._template_full_docs("-n", "custom-ns", "-f", paths[0])
            docs_b = self._template_full_docs("-n", "custom-ns", "-f", paths[1])
            docs_ws = self._template_full_docs("-f", paths[2])
            docs_comment = self._template_full_docs(
                "--set",
                "tlsPolicy.enabled=true",
                "--set-file",
                f"tlsPolicy.yaml={paths[3]}",
            )
        finally:
            for p in paths:
                os.unlink(p)

        cm_a = _find_doc_by_source(docs_a, "tls-policy-configmap.yaml")
        gc_a = _find_doc_by_source(docs_a, "gatewayclass.yaml")
        dep_a = _find_doc_by_source(docs_a, "controller-deployment.yaml")
        dep_b = _find_doc_by_source(docs_b, "controller-deployment.yaml")
        cm_ws = _find_doc_by_source(docs_ws, "tls-policy-configmap.yaml")
        gc_ws = _find_doc_by_source(docs_ws, "gatewayclass.yaml")
        cm_comment = _find_doc_by_source(docs_comment, "tls-policy-configmap.yaml")

        self.assertIsNotNone(cm_a)
        self.assertIsNotNone(gc_a)
        self.assertIsNotNone(dep_a)
        self.assertIsNotNone(dep_b)
        self.assertIsNotNone(cm_ws)
        self.assertIsNotNone(gc_ws)
        self.assertIsNotNone(cm_comment)
        self.assertEqual(dep_a, dep_b)
        self.assertIn('name: "custom-policy"', cm_a)
        self.assertIn('namespace: "custom-ns"', cm_a)
        self.assertIn(
            '  tlsPolicy.yaml: |2\n'
            '    audit:\n'
            '      minTlsVersion: "1.3"\n'
            '      blockedKeyAlgorithms:\n'
            '        - "RSA"',
            cm_a,
        )
        self.assertIn('namespace: "custom-ns"', gc_a)
        self.assertIn('name: "custom-policy"', gc_a)
        self.assertIn('name: "minkgw-tls-policy"', cm_ws)
        self.assertIn('name: "minkgw-tls-policy"', gc_ws)
        self.assertIn('tlsPolicy.yaml: ""', cm_ws)
        self.assertIn(
            '  tlsPolicy.yaml: |2\n'
            '      # comment\n'
            '    audit:\n'
            '      minRsaBits: 3072',
            cm_comment,
        )

        # 5. Explicit controller.parametersRef overrides auto-wiring even when tlsPolicy.enabled=true.
        both_docs = self._template_full_docs(
            "--set",
            "tlsPolicy.enabled=true",
            "--set",
            "controller.parametersRef.kind=ConfigMap",
            "--set",
            "controller.parametersRef.namespace=other-ns",
            "--set",
            "controller.parametersRef.name=other-cm",
        )
        both_gc = _find_doc_by_source(both_docs, "gatewayclass.yaml")
        both_cm = _find_doc_by_source(both_docs, "tls-policy-configmap.yaml")
        self.assertIsNotNone(both_gc)
        self.assertIsNotNone(both_cm)
        self.assertIn('namespace: "other-ns"', both_gc)
        self.assertIn('name: "other-cm"', both_gc)
        self.assertIn('name: "minkgw-tls-policy"', both_cm)

        # 6. Padded explicit parametersRef namespace/name are trimmed on output.
        padded_values = (
            "controller:\n"
            "  parametersRef:\n"
            '    kind: "ConfigMap"\n'
            '    namespace: "  padded-ns  "\n'
            '    name: "  padded-cm  "\n'
        )
        with tempfile.NamedTemporaryFile(
            "w", suffix=".yaml", encoding="utf-8", delete=False
        ) as tf:
            tf.write(padded_values)
            padded_path = tf.name
        try:
            padded_docs = self._template_full_docs("-f", padded_path)
        finally:
            os.unlink(padded_path)
        padded_gc = _find_doc_by_source(padded_docs, "gatewayclass.yaml")
        self.assertIsNotNone(padded_gc)
        self.assertIn('namespace: "padded-ns"', padded_gc)
        self.assertIn('name: "padded-cm"', padded_gc)

    def test_invalid_parameters_ref_and_tls_policy_fail_validation(self) -> None:
        bad_cases = (
            (
                "--set",
                "controller.parametersRef.group=example.com",
                "--set",
                "controller.parametersRef.kind=ConfigMap",
                "--set",
                "controller.parametersRef.namespace=default",
                "--set",
                "controller.parametersRef.name=my-cm",
            ),
            (
                "--set",
                "controller.parametersRef.kind=Secret",
                "--set",
                "controller.parametersRef.namespace=default",
                "--set",
                "controller.parametersRef.name=my-secret",
            ),
            ("--set", "controller.parametersRef.kind=ConfigMap"),
            (
                "--set",
                "controller.parametersRef.kind=ConfigMap",
                "--set",
                "controller.parametersRef.namespace=default",
            ),
            (
                "--set",
                "controller.parametersRef.kind=ConfigMap",
                "--set",
                "controller.parametersRef.name=my-cm",
            ),
            ("--set", "controller.parametersRef.name=my-cm"),
            ("--set", "controller.parametersRef.namespace=default"),
            ("--set", "controller.parametersRef.group=example.com"),
            (
                "--set",
                "tlsPolicy.enabled=true",
                "--set",
                "controller.parametersRef.name=my-cm",
            ),
            ("--set", "controller.parametersRef.kind=123"),
            ("--set", "tlsPolicy.enabled=yes"),
        )
        for bad_args in bad_cases:
            with self.subTest(args=bad_args, schema_validation=True):
                self._assert_template_fails(*bad_args)
            with self.subTest(args=bad_args, schema_validation=False):
                self._assert_template_fails("--skip-schema-validation", *bad_args)

        # Whitespace-only namespace/name via YAML file so Helm preserves spaces.
        ws_cases = (
            (
                "controller:\n"
                "  parametersRef:\n"
                '    kind: "ConfigMap"\n'
                '    namespace: "   "\n'
                '    name: "my-cm"\n'
            ),
            (
                "controller:\n"
                "  parametersRef:\n"
                '    kind: "ConfigMap"\n'
                '    namespace: "default"\n'
                '    name: "   "\n'
            ),
        )
        for content in ws_cases:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".yaml", encoding="utf-8", delete=False
            ) as tf:
                tf.write(content)
                ws_path = tf.name
            try:
                with self.subTest(values=content, schema_validation=True):
                    self._assert_template_fails("-f", ws_path)
                with self.subTest(values=content, schema_validation=False):
                    self._assert_template_fails("--skip-schema-validation", "-f", ws_path)
            finally:
                os.unlink(ws_path)

        schema_only_bad_cases = (
            ("--set", "controller.parametersRef.bogus=1"),
            ("--set", "tlsPolicy.bogus=1"),
        )
        for bad_args in schema_only_bad_cases:
            with self.subTest(args=bad_args, schema_validation=True):
                self._assert_template_fails(*bad_args)


if __name__ == "__main__":
    unittest.main()

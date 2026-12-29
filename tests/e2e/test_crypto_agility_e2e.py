#!/usr/bin/env python3
"""Offline unit tests for tests/e2e/crypto_agility_e2e.py."""
from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

E2E_DIR = pathlib.Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import crypto_agility_e2e as ca_e2e


class CryptoAgilityE2EUnitTests(unittest.TestCase):
    def test_canonical_rule_set_proto_and_digest_match_rust_prost(self) -> None:
        # Exact prost wire encoding of TlsCryptoRuleSet { min_tls_version: "TLS1_2",
        # blocked_key_algorithms: ["P-256"], ..Default::default() }:
        # field 1 (string): 0x0a 0x06 "TLS1_2"
        # field 2 (repeated string): 0x12 0x05 "P-256"
        expected_wire = b"\x0a\x06TLS1_2\x12\x05P-256"
        actual_wire = ca_e2e.encode_rule_set_proto(blocked_key_algorithms=["p-256", "secp256r1", "P-256"])
        self.assertEqual(actual_wire, expected_wire)

        expected_digest = hashlib.sha256(expected_wire).hexdigest()[:16]
        self.assertEqual(len(expected_digest), 16)
        self.assertEqual(ca_e2e.EXPECTED_BLOCK_P256_DIGEST, expected_digest)
        self.assertEqual(
            ca_e2e.canonical_rule_set_digest(
                min_tls_version="1.2",
                blocked_key_algorithms=["prime256v1"],
            ),
            expected_digest,
        )

    def test_canonical_rule_set_proto_preserves_kx_order_and_sorts_others(self) -> None:
        wire_a = ca_e2e.encode_rule_set_proto(
            min_tls_version="1.3",
            blocked_key_algorithms=["rsa", "p-256"],
            min_rsa_bits=3072,
            kx_groups=["secp384r1", "x25519", "secp384r1"],
            signature_algorithms=["ECDSA_SECP384R1_SHA384", "ed25519"],
            cipher_suites=["tls13_chacha20_poly1305_sha256", "TLS13_AES_256_GCM_SHA384"],
            exempt_frontend=True,
        )
        wire_b = ca_e2e.encode_rule_set_proto(
            min_tls_version="TLS1_3",
            blocked_key_algorithms=["P-256", "RSA"],
            min_rsa_bits=3072,
            kx_groups=["secp384r1", "X25519"],
            signature_algorithms=["ed25519", "ecdsa_secp384r1_sha384"],
            cipher_suites=["TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256"],
            exempt_frontend=True,
        )
        self.assertEqual(wire_a, wire_b)

        # Reversing kx_groups preference order must change the encoded wire bytes & digest.
        wire_reversed_kx = ca_e2e.encode_rule_set_proto(
            min_tls_version="TLS1_3",
            blocked_key_algorithms=["P-256", "RSA"],
            min_rsa_bits=3072,
            kx_groups=["X25519", "secp384r1"],
            signature_algorithms=["ed25519", "ecdsa_secp384r1_sha384"],
            cipher_suites=["TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256"],
            exempt_frontend=True,
        )
        self.assertNotEqual(wire_a, wire_reversed_kx)

        with self.assertRaises(ValueError):
            ca_e2e.encode_rule_set_proto(min_rsa_bits=1024)
        with self.assertRaises(ValueError):
            ca_e2e.encode_rule_set_proto(min_tls_version="1.1")
        with self.assertRaises(ValueError):
            ca_e2e.encode_rule_set_proto(blocked_key_algorithms=["md5"])

    def test_render_manifests_structure(self) -> None:
        manifest = ca_e2e.render_manifests(
            cert_pem="CERT",
            key_pem="KEY",
            policy_yaml=ca_e2e.AUDIT_BLOCK_P256_YAML,
        )
        self.assertEqual(manifest["apiVersion"], "v1")
        self.assertEqual(manifest["kind"], "List")
        by_kind = {item["kind"]: item for item in manifest["items"]}
        self.assertEqual(
            set(by_kind),
            {"ConfigMap", "GatewayClass", "Secret", "Deployment", "Service", "Gateway", "HTTPRoute"},
        )

        cm = by_kind["ConfigMap"]
        self.assertEqual(cm["metadata"]["namespace"], ca_e2e.POLICY_CONFIGMAP_NS)
        self.assertEqual(cm["metadata"]["name"], ca_e2e.POLICY_CONFIGMAP_NAME)
        self.assertEqual(cm["data"][ca_e2e.POLICY_DATA_KEY], ca_e2e.AUDIT_BLOCK_P256_YAML)

        gc = by_kind["GatewayClass"]
        self.assertEqual(gc["metadata"]["name"], ca_e2e.GATEWAY_CLASS)
        self.assertEqual(gc["spec"]["controllerName"], ca_e2e.CONTROLLER_NAME)
        self.assertEqual(
            gc["spec"]["parametersRef"],
            {
                "group": "",
                "kind": "ConfigMap",
                "namespace": ca_e2e.POLICY_CONFIGMAP_NS,
                "name": ca_e2e.POLICY_CONFIGMAP_NAME,
            },
        )

        sec = by_kind["Secret"]
        self.assertEqual(sec["metadata"]["namespace"], ca_e2e.APP_NS)
        self.assertEqual(sec["metadata"]["name"], ca_e2e.TLS_SECRET_NAME)
        self.assertEqual(sec["type"], "kubernetes.io/tls")
        self.assertEqual(base64.b64decode(sec["data"]["tls.crt"]).decode("utf-8"), "CERT")
        self.assertEqual(base64.b64decode(sec["data"]["tls.key"]).decode("utf-8"), "KEY")

        dep = by_kind["Deployment"]
        self.assertEqual(dep["metadata"]["namespace"], ca_e2e.APP_NS)
        self.assertEqual(dep["spec"]["replicas"], 2)

        gw = by_kind["Gateway"]
        self.assertEqual(gw["metadata"]["name"], ca_e2e.GATEWAY_NAME)
        self.assertEqual(gw["spec"]["gatewayClassName"], ca_e2e.GATEWAY_CLASS)
        listener = gw["spec"]["listeners"][0]
        self.assertEqual(listener["protocol"], "HTTPS")
        self.assertEqual(listener["port"], ca_e2e.GATEWAY_HTTPS_PORT)
        self.assertEqual(listener["hostname"], ca_e2e.GATEWAY_HOST)
        self.assertEqual(listener["tls"]["certificateRefs"], [{"kind": "Secret", "name": ca_e2e.TLS_SECRET_NAME}])

        route = by_kind["HTTPRoute"]
        self.assertEqual(route["spec"]["parentRefs"][0]["name"], ca_e2e.GATEWAY_NAME)
        self.assertEqual(route["spec"]["parentRefs"][0]["sectionName"], "https")
        self.assertEqual(route["spec"]["hostnames"], [ca_e2e.GATEWAY_HOST])

    def test_render_isolate_pod_network_policy(self) -> None:
        np = ca_e2e.render_isolate_pod_network_policy()
        self.assertEqual(np["apiVersion"], "networking.k8s.io/v1")
        self.assertEqual(np["kind"], "NetworkPolicy")
        self.assertEqual(np["metadata"]["namespace"], ca_e2e.APP_NS)
        self.assertEqual(
            np["spec"]["podSelector"]["matchLabels"],
            {ca_e2e.ISOLATE_LABEL_KEY: ca_e2e.ISOLATE_LABEL_VALUE},
        )
        self.assertEqual(np["spec"]["policyTypes"], ["Egress"])
        self.assertEqual(
            np["spec"]["egress"],
            [
                {
                    "to": [{"podSelector": {"matchLabels": {"app": ca_e2e.BACKEND_NAME}}}],
                    "ports": [
                        {"protocol": "TCP", "port": 3000},
                        {"protocol": "TCP", "port": 8080},
                    ],
                }
            ],
        )
        with self.assertRaises(ValueError):
            ca_e2e.render_isolate_pod_network_policy(backend_port=0)
        with self.assertRaises(ValueError):
            ca_e2e.render_isolate_pod_network_policy(backend_target_port=70000)

    def test_prometheus_parsing_and_label_matching(self) -> None:
        sample_text = (
            "# HELP minkgw_tls_policy_applied_info active policy\n"
            "# TYPE minkgw_tls_policy_applied_info gauge\n"
            'minkgw_tls_policy_applied_info{enforce_digest="default",audit_digest="abcd1234ef567890"} 1\n'
            'minkgw_tls_policy_violations_total{direction="frontend",action="audited",reason="kx_group",algorithm="secp256r1"} 3\n'
            'minkgw_tls_policy_violations_total{direction="frontend",action="audited",reason="server_cert_key",algorithm="p256"} 5\n'
            'minkgw_tls_policy_violations_total{direction="frontend",action="rejected",reason="kx_group",algorithm="secp256r1"} 2 1700000000\n'
            'minkgw_tls_noncompliant_certs{role="listener",algorithm="p256"} 1\n'
            'minkgw_tls_connections_stale_policy{direction="frontend"} 1\n'
            "grpc_stream_connected 0\n"
        )
        self.assertEqual(ca_e2e.get_metric_value(sample_text, "grpc_stream_connected"), 0.0)
        self.assertEqual(
            ca_e2e.get_metric_value(
                sample_text,
                "minkgw_tls_policy_applied_info",
                {"enforce_digest": "default", "audit_digest": "abcd1234ef567890"},
            ),
            1.0,
        )
        self.assertEqual(
            ca_e2e.get_metric_value(
                sample_text,
                "minkgw_tls_policy_violations_total",
                {
                    "direction": "frontend",
                    "action": "rejected",
                    "reason": "kx_group",
                    "algorithm": "secp256r1",
                },
            ),
            2.0,
        )
        self.assertEqual(
            ca_e2e.sum_metric_values(
                sample_text,
                "minkgw_tls_policy_violations_total",
                {"direction": "frontend", "action": "audited", "reason": "kx_group"},
            ),
            3.0,
        )
        self.assertEqual(
            ca_e2e.sum_metric_values(
                sample_text,
                "minkgw_tls_policy_violations_total",
                {"direction": "frontend", "action": "audited"},
            ),
            8.0,
        )
        self.assertEqual(
            ca_e2e.get_metric_value(
                sample_text,
                "minkgw_controller_noncompliant_certs",
                {"gateway_class": ca_e2e.GATEWAY_CLASS, "role": "listener"},
                default=0.0,
            ),
            0.0,
        )
        with self.assertRaises(ValueError):
            ca_e2e.get_metric_value(
                sample_text,
                "minkgw_tls_policy_applied_info",
                {"enforce_digest": "missing", "audit_digest": "none"},
            )

    def test_state_assertions_and_cli_parsing(self) -> None:
        valid_gc = {
            "metadata": {"generation": 3},
            "status": {
                "conditions": [
                    {"type": "Accepted", "status": "True", "reason": "Accepted", "observedGeneration": 3},
                    {
                        "type": "minkgw.dev/ParametersValid",
                        "status": "True",
                        "reason": "ParametersValid",
                        "observedGeneration": 3,
                    },
                ]
            },
        }
        ca_e2e.assert_gateway_class_valid(valid_gc)
        with self.assertRaises(AssertionError):
            ca_e2e.assert_gateway_class_invalid(valid_gc)

        invalid_gc = {
            "metadata": {"generation": 3},
            "status": {
                "conditions": [
                    {"type": "Accepted", "status": "False", "reason": "InvalidParameters", "observedGeneration": 3},
                    {
                        "type": "minkgw.dev/ParametersValid",
                        "status": "False",
                        "reason": "InvalidParameters",
                        "observedGeneration": 3,
                    },
                ]
            },
        }
        ca_e2e.assert_gateway_class_invalid(invalid_gc)
        with self.assertRaises(AssertionError):
            ca_e2e.assert_gateway_class_valid(invalid_gc)

        metrics = (
            f'minkgw_tls_policy_applied_info{{enforce_digest="{ca_e2e.DIGEST_DEFAULT}",'
            f'audit_digest="{ca_e2e.EXPECTED_BLOCK_P256_DIGEST}"}} 1\n'
        )
        ca_e2e.assert_policy_applied(
            metrics,
            enforce_digest=ca_e2e.DIGEST_DEFAULT,
            audit_digest=ca_e2e.EXPECTED_BLOCK_P256_DIGEST,
        )
        with self.assertRaises(AssertionError):
            ca_e2e.assert_policy_applied(
                metrics,
                enforce_digest=ca_e2e.EXPECTED_BLOCK_P256_DIGEST,
                audit_digest=ca_e2e.DIGEST_NONE,
            )

        args = ca_e2e.parse_args(["--verbose", "--cleanup", "--echo-image", "example/echo:1"])
        self.assertTrue(args.verbose)
        self.assertTrue(args.cleanup)
        self.assertFalse(args.cleanup_on_success)
        self.assertFalse(args.allow_controller_restart)
        self.assertEqual(args.echo_image, "example/echo:1")

        args_restart = ca_e2e.parse_args(["--allow-controller-restart", "--cleanup-on-success"])
        self.assertTrue(args_restart.allow_controller_restart)
        self.assertTrue(args_restart.cleanup_on_success)

    def test_generate_ephemeral_certs_with_openssl(self) -> None:
        with tempfile.TemporaryDirectory() as workdir:
            bundle = ca_e2e.generate_ephemeral_certs(workdir, hostname="ca.example.com")
            self.assertTrue(os.path.exists(bundle.ca_cert_path))
            for cert_pem, key_pem, expected_curve in (
                (bundle.p256_cert_pem, bundle.p256_key_pem, "prime256v1"),
                (bundle.p384_cert_pem, bundle.p384_key_pem, "secp384r1"),
            ):
                cert_path = os.path.join(workdir, f"check-{expected_curve}.crt")
                key_path = os.path.join(workdir, f"check-{expected_curve}.key")
                with open(cert_path, "w", encoding="utf-8") as fh:
                    fh.write(cert_pem)
                with open(key_path, "w", encoding="utf-8") as fh:
                    fh.write(key_pem)

                # Verify cert chains cleanly to the ephemeral P-384 CA and carries the SAN.
                text_proc = subprocess.run(
                    ["openssl", "x509", "-in", cert_path, "-noout", "-text"],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn("DNS:ca.example.com", text_proc.stdout)
                self.assertIn(expected_curve, text_proc.stdout)
                subprocess.run(
                    ["openssl", "verify", "-CAfile", bundle.ca_cert_path, cert_path],
                    check=True,
                    capture_output=True,
                    text=True,
                )

                # Verify cert+key pair loads cleanly in Python stdlib ssl.
                srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                srv_ctx.load_cert_chain(cert_path, key_path)

    def test_existing_namespace_aborts_before_apply(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], *, input_text=None, check=True):
            calls.append(cmd)
            if cmd[:3] == ["kubectl", "create", "namespace"]:
                raise RuntimeError('namespaces "crypto-agility-e2e" already exists')
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(ca_e2e, "_run_cmd", side_effect=fake_run):
            with self.assertRaises(RuntimeError):
                ca_e2e.create_exclusive_fixtures()

        self.assertEqual(calls, [["kubectl", "create", "namespace", ca_e2e.APP_NS, "-o", "json"]])

    def test_render_manifests_excludes_shared_fixtures_when_requested(self) -> None:
        manifest = ca_e2e.render_manifests(
            cert_pem="CERT",
            key_pem="KEY",
            include_shared_fixtures=False,
        )
        kinds = {item["kind"] for item in manifest["items"]}
        self.assertEqual(kinds, {"Secret", "Deployment", "Service", "Gateway", "HTTPRoute"})

    def test_exclusive_fixtures_collisions_and_atomic_uid_guards(self) -> None:
        import json as _json

        def make_proc(cmd: list[str], stdout: str = "", stderr: str = "", rc: int = 0) -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr=stderr)

        # 1. Existing ConfigMap collision rolls back ONLY newly created namespace via kubectl delete --raw.
        raw_calls: list[tuple[list[str], dict | None]] = []

        def cm_collision_run(cmd: list[str], *, input_text=None, check=True):
            if cmd[:3] == ["kubectl", "create", "namespace"]:
                return make_proc(cmd, _json.dumps({"metadata": {"uid": "ns-uid-1"}}))
            if cmd[:3] == ["kubectl", "create", "-f"]:
                obj = _json.loads(input_text)
                if obj["kind"] == "ConfigMap":
                    raise RuntimeError('configmaps "ca-e2e-tls-policy" already exists')
                raise AssertionError(f"unexpected create: {obj['kind']}")
            if cmd[:3] == ["kubectl", "delete", "--raw"]:
                raw_calls.append((cmd, _json.loads(input_text) if input_text else None))
                return make_proc(cmd, "{}")
            if cmd[:3] == ["kubectl", "get", "--raw"]:
                raw_calls.append((cmd, None))
                return make_proc(cmd, stderr='Error from server (NotFound): namespaces "crypto-agility-e2e" not found', rc=1)
            raise AssertionError(f"unexpected cmd: {cmd}")

        with mock.patch.object(ca_e2e, "_run_cmd", side_effect=cm_collision_run):
            with self.assertRaises(RuntimeError):
                ca_e2e.create_exclusive_fixtures()
        self.assertEqual(
            raw_calls,
            [
                (
                    ["kubectl", "delete", "--raw", f"/api/v1/namespaces/{ca_e2e.APP_NS}", "-f", "-"],
                    {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": "ns-uid-1"}},
                ),
                (["kubectl", "get", "--raw", f"/api/v1/namespaces/{ca_e2e.APP_NS}"], None),
            ],
        )

        # 2. Existing GatewayClass collision rolls back ONLY ConfigMap and namespace via kubectl delete --raw.
        raw_calls.clear()

        def gc_collision_run(cmd: list[str], *, input_text=None, check=True):
            if cmd[:3] == ["kubectl", "create", "namespace"]:
                return make_proc(cmd, _json.dumps({"metadata": {"uid": "ns-uid-2"}}))
            if cmd[:3] == ["kubectl", "create", "-f"]:
                obj = _json.loads(input_text)
                if obj["kind"] == "ConfigMap":
                    return make_proc(cmd, _json.dumps({"metadata": {"uid": "cm-uid-2"}}))
                if obj["kind"] == "GatewayClass":
                    raise RuntimeError('gatewayclasses "minkgw-ca-e2e" already exists')
            if cmd[:3] == ["kubectl", "delete", "--raw"]:
                raw_calls.append((cmd, _json.loads(input_text) if input_text else None))
                return make_proc(cmd, "{}")
            if cmd[:3] == ["kubectl", "get", "--raw"]:
                raw_calls.append((cmd, None))
                return make_proc(cmd, stderr='Error from server (NotFound): namespaces "crypto-agility-e2e" not found', rc=1)
            raise AssertionError(f"unexpected cmd: {cmd}")

        with mock.patch.object(ca_e2e, "_run_cmd", side_effect=gc_collision_run):
            with self.assertRaises(RuntimeError):
                ca_e2e.create_exclusive_fixtures()
        self.assertEqual(
            raw_calls,
            [
                (
                    [
                        "kubectl",
                        "delete",
                        "--raw",
                        f"/api/v1/namespaces/{ca_e2e.POLICY_CONFIGMAP_NS}/configmaps/{ca_e2e.POLICY_CONFIGMAP_NAME}",
                        "-f",
                        "-",
                    ],
                    {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": "cm-uid-2"}},
                ),
                (
                    ["kubectl", "delete", "--raw", f"/api/v1/namespaces/{ca_e2e.APP_NS}", "-f", "-"],
                    {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": "ns-uid-2"}},
                ),
                (["kubectl", "get", "--raw", f"/api/v1/namespaces/{ca_e2e.APP_NS}"], None),
            ],
        )

        # 3. Replacement race: Conflict / NotFound return False without retry.
        conflict_calls: list[list[str]] = []

        def conflict_run(cmd: list[str], *, input_text=None, check=True):
            conflict_calls.append(cmd)
            return make_proc(
                cmd,
                stderr="Error from server (Conflict): the UID in the precondition (our-uid) does not match the UID in record (new-uid)",
                rc=1,
            )

        with mock.patch.object(ca_e2e, "_run_cmd", side_effect=conflict_run):
            removed = ca_e2e._delete_with_uid_precondition(
                "configmap",
                ca_e2e.POLICY_CONFIGMAP_NAME,
                "our-uid",
                namespace=ca_e2e.POLICY_CONFIGMAP_NS,
            )
        self.assertFalse(removed)
        self.assertEqual(len(conflict_calls), 1)

        with mock.patch.object(
            ca_e2e,
            "_run_cmd",
            return_value=make_proc([], stderr="Error from server (NotFound): not found", rc=1),
        ):
            self.assertFalse(
                ca_e2e._delete_with_uid_precondition(
                    "gatewayclass",
                    ca_e2e.GATEWAY_CLASS,
                    "our-uid",
                )
            )

        # 4. Cleanup robustness: non-404/409 error on GatewayClass still deletes ConfigMap & Namespace
        #    and raises a combined RuntimeError afterward.
        attempted: list[str] = []

        def partial_fail_delete(kind: str, name: str, uid: str, **kwargs):
            attempted.append(kind)
            if kind == "gatewayclass":
                raise RuntimeError("server 500 deleting gatewayclass")
            return True

        owned = ca_e2e.OwnedFixtures(
            namespaces=[(ca_e2e.APP_NS, "ns-uid")],
            configmap=(ca_e2e.POLICY_CONFIGMAP_NS, ca_e2e.POLICY_CONFIGMAP_NAME, "cm-uid"),
            gateway_class=(ca_e2e.GATEWAY_CLASS, "gc-uid"),
        )
        with mock.patch.object(ca_e2e, "_delete_with_uid_precondition", side_effect=partial_fail_delete):
            with self.assertRaises(RuntimeError) as ctx_clean:
                ca_e2e._cleanup_resources(owned, verbose=False)
        self.assertEqual(attempted, ["gatewayclass", "configmap", "namespace"])
        self.assertIn("server 500 deleting gatewayclass", str(ctx_clean.exception))

        # 5. _patch_policy_configmap sends a single atomic JSON Patch test+replace (no GET)
        #    and surfaces lost ownership when the server rejects the UID precondition.
        patch_cmds: list[list[str]] = []

        def patch_ok(cmd: list[str], *, input_text=None, check=True):
            patch_cmds.append(cmd)
            return make_proc(cmd)

        with mock.patch.object(ca_e2e, "_run_cmd", side_effect=patch_ok):
            ca_e2e._patch_policy_configmap(ca_e2e.ENFORCE_BLOCK_P256_YAML, expected_uid="cm-uid-1")
        self.assertEqual(len(patch_cmds), 1)
        cmd = patch_cmds[0]
        self.assertEqual(
            cmd[:6],
            ["kubectl", "-n", ca_e2e.POLICY_CONFIGMAP_NS, "patch", "configmap", ca_e2e.POLICY_CONFIGMAP_NAME],
        )
        self.assertIn("--type=json", cmd)
        ops = _json.loads(cmd[cmd.index("-p") + 1])
        self.assertEqual(
            ops,
            [
                {"op": "test", "path": "/metadata/uid", "value": "cm-uid-1"},
                {"op": "replace", "path": f"/data/{ca_e2e.POLICY_DATA_KEY}", "value": ca_e2e.ENFORCE_BLOCK_P256_YAML},
            ],
        )

        with mock.patch.object(
            ca_e2e,
            "_run_cmd",
            return_value=make_proc(cmd, stderr="Error from server (UnprocessableEntity): test operation failed", rc=1),
        ):
            with self.assertRaises(RuntimeError) as ctx_lost:
                ca_e2e._patch_policy_configmap(ca_e2e.ENFORCE_BLOCK_P256_YAML, expected_uid="cm-uid-1")
        self.assertIn("lost ownership", str(ctx_lost.exception))

    def test_main_cleanup_on_success_and_error_preservation(self) -> None:
        owned = ca_e2e.OwnedFixtures(
            namespaces=[(ca_e2e.APP_NS, "ns-uid")],
            configmap=(ca_e2e.POLICY_CONFIGMAP_NS, ca_e2e.POLICY_CONFIGMAP_NAME, "cm-uid"),
            gateway_class=(ca_e2e.GATEWAY_CLASS, "gc-uid"),
        )
        common_patches = dict(
            create_exclusive_fixtures=mock.MagicMock(return_value=owned),
            _kubectl_apply=mock.MagicMock(),
            _wait_for_initial_ready=mock.MagicMock(
                return_value=("10.43.0.1", [("pod-a", "10.42.0.1", "ua"), ("pod-b", "10.42.0.2", "ub")])
            ),
            _stage1_audit_mode=mock.MagicMock(),
            _stage2_cert_rotation=mock.MagicMock(),
            _stage3_live_enforce_cutover=mock.MagicMock(),
            _stage4_invalid_lkg_retention=mock.MagicMock(),
            _remove_network_policy_and_label=mock.MagicMock(),
            _cleanup_resources=mock.MagicMock(),
        )

        # 1. --cleanup-on-success runs cleanup when all stages pass.
        with mock.patch.multiple(ca_e2e, **common_patches):
            rc = ca_e2e.main(["--allow-controller-restart", "--cleanup-on-success"])
            self.assertEqual(rc, 0)
            common_patches["_cleanup_resources"].assert_called_once_with(owned, verbose=False)

        # 2. --cleanup-on-success skips cleanup when a stage fails (preserving diagnostics).
        cleanup_fail_mock = mock.MagicMock()
        stage_fail_patches = {
            **common_patches,
            "_stage3_live_enforce_cutover": mock.MagicMock(side_effect=AssertionError("stage3 boom")),
            "_cleanup_resources": cleanup_fail_mock,
            "_remove_network_policy_and_label": mock.MagicMock(),
        }
        with mock.patch.multiple(ca_e2e, **stage_fail_patches):
            with self.assertRaisesRegex(AssertionError, "stage3 boom"):
                ca_e2e.main(["--allow-controller-restart", "--cleanup-on-success"])
            cleanup_fail_mock.assert_not_called()
            stage_fail_patches["_remove_network_policy_and_label"].assert_called_once_with("pod-b", verbose=False)

        # 3. --cleanup runs on failure but does not obscure the original stage exception if cleanup fails.
        cleanup_raises_patches = {
            **common_patches,
            "_stage3_live_enforce_cutover": mock.MagicMock(side_effect=AssertionError("original stage failure")),
            "_cleanup_resources": mock.MagicMock(side_effect=RuntimeError("cleanup boom")),
            "_remove_network_policy_and_label": mock.MagicMock(),
        }
        with mock.patch.multiple(ca_e2e, **cleanup_raises_patches):
            with self.assertRaisesRegex(AssertionError, "original stage failure"):
                ca_e2e.main(["--allow-controller-restart", "--cleanup"])

    def test_assert_p256_rejected_strict_handshake_and_metrics(self) -> None:
        import socket as _socket
        import threading as _threading

        # 1. Closed TCP port must fail (not be treated as policy rejection).
        probe = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()

        with tempfile.TemporaryDirectory() as workdir:
            bundle = ca_e2e.generate_ephemeral_certs(workdir, hostname="ca.example.com")
            with self.assertRaises(AssertionError) as ctx_closed:
                ca_e2e.assert_p256_rejected(
                    "127.0.0.1",
                    port=closed_port,
                    ca_cert_path=bundle.ca_cert_path,
                    label="closed-port",
                )
            self.assertIn("TCP connect failed", str(ctx_closed.exception))

            # 2. Server that accepts P-256 TLS handshake then drops HTTP must fail.
            p256_crt = os.path.join(workdir, "p256.crt")
            p256_key = os.path.join(workdir, "p256.key")
            with open(p256_crt, "w", encoding="utf-8") as fh:
                fh.write(bundle.p256_cert_pem)
            with open(p256_key, "w", encoding="utf-8") as fh:
                fh.write(bundle.p256_key_pem)

            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            srv_ctx.load_cert_chain(p256_crt, p256_key)

            srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            srv_port = srv.getsockname()[1]

            def accept_and_close() -> None:
                try:
                    conn, _ = srv.accept()
                    with conn:
                        with srv_ctx.wrap_socket(conn, server_side=True):
                            pass
                except OSError:
                    pass

            t = _threading.Thread(target=accept_and_close, daemon=True)
            t.start()
            try:
                with self.assertRaises(AssertionError) as ctx_ok_tls:
                    ca_e2e.assert_p256_rejected(
                        "127.0.0.1",
                        port=srv_port,
                        ca_cert_path=bundle.ca_cert_path,
                        label="tls-ok-broken-http",
                    )
                self.assertIn("TLS handshake succeeded", str(ctx_ok_tls.exception))
            finally:
                srv.close()
                t.join(timeout=2.0)

            # 3. Untrusted cert verification error must fail (not count as policy rejection).
            other_bundle = ca_e2e.generate_ephemeral_certs(
                os.path.join(workdir, "other") if not os.makedirs(os.path.join(workdir, "other"), exist_ok=True) else os.path.join(workdir, "other"),
                hostname="ca.example.com",
            )
            srv2 = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            srv2.bind(("127.0.0.1", 0))
            srv2.listen(4)
            srv2_port = srv2.getsockname()[1]

            def accept_untrusted() -> None:
                try:
                    conn, _ = srv2.accept()
                    with conn:
                        with srv_ctx.wrap_socket(conn, server_side=True):
                            pass
                except (OSError, ssl.SSLError):
                    pass

            t2 = _threading.Thread(target=accept_untrusted, daemon=True)
            t2.start()
            try:
                with self.assertRaises(AssertionError) as ctx_verify:
                    ca_e2e.assert_p256_rejected(
                        "127.0.0.1",
                        port=srv2_port,
                        ca_cert_path=other_bundle.ca_cert_path,
                        label="untrusted-ca",
                    )
                self.assertIn("certificate verification", str(ctx_verify.exception))
            finally:
                srv2.close()
                t2.join(timeout=2.0)

            # 4. Policy handshake alert passes with metric delta and fails without metric delta.
            m_seq_pass = iter(
                [
                    'minkgw_tls_policy_violations_total{direction="frontend",action="rejected",reason="kx_group",algorithm="secp256r1"} 1\n'
                    'minkgw_tls_handshake_failures_total{direction="frontend",reason="kx_group"} 1\n',
                    'minkgw_tls_policy_violations_total{direction="frontend",action="rejected",reason="kx_group",algorithm="secp256r1"} 2\n'
                    'minkgw_tls_handshake_failures_total{direction="frontend",reason="kx_group"} 2\n',
                ]
            )
            fake_alert = ssl.SSLError(1, "[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] ssl/tls alert handshake failure")
            fake_alert.reason = "SSLV3_ALERT_HANDSHAKE_FAILURE"
            fake_sock = mock.MagicMock()
            fake_sock.__enter__.return_value = fake_sock
            fake_ctx = mock.MagicMock()
            fake_ctx.wrap_socket.side_effect = fake_alert
            with (
                mock.patch.object(ca_e2e.socket, "create_connection", return_value=fake_sock),
                mock.patch.object(ca_e2e, "build_tls_client_context", return_value=fake_ctx),
            ):
                ca_e2e.assert_p256_rejected(
                    "127.0.0.1",
                    ca_cert_path=bundle.ca_cert_path,
                    label="policy-alert",
                    fetch_metrics=lambda: next(m_seq_pass),
                )

            stale_metrics = (
                'minkgw_tls_policy_violations_total{direction="frontend",action="rejected",reason="kx_group",algorithm="secp256r1"} 1\n'
                'minkgw_tls_handshake_failures_total{direction="frontend",reason="kx_group"} 1\n'
            )
            with (
                mock.patch.object(ca_e2e.socket, "create_connection", return_value=fake_sock),
                mock.patch.object(ca_e2e, "build_tls_client_context", return_value=fake_ctx),
                mock.patch.object(ca_e2e, "assert_eventually", side_effect=lambda _d, fn, **_kw: fn()),
            ):
                with self.assertRaises(AssertionError):
                    ca_e2e.assert_p256_rejected(
                        "127.0.0.1",
                        ca_cert_path=bundle.ca_cert_path,
                        label="stale-metrics",
                        fetch_metrics=lambda: stale_metrics,
                    )

    def test_fetch_served_cert_sha256_distinguishes_p256_and_p384(self) -> None:
        import socket as _socket
        import threading as _threading

        with tempfile.TemporaryDirectory() as workdir:
            bundle = ca_e2e.generate_ephemeral_certs(workdir, hostname="ca.example.com")
            p256_fp = ca_e2e.pem_cert_sha256(bundle.p256_cert_pem)
            p384_fp = ca_e2e.pem_cert_sha256(bundle.p384_cert_pem)
            self.assertNotEqual(p256_fp, p384_fp)

            for cert_pem, key_pem, expected_fp in (
                (bundle.p256_cert_pem, bundle.p256_key_pem, p256_fp),
                (bundle.p384_cert_pem, bundle.p384_key_pem, p384_fp),
            ):
                crt = os.path.join(workdir, f"{expected_fp[:8]}.crt")
                key = os.path.join(workdir, f"{expected_fp[:8]}.key")
                with open(crt, "w", encoding="utf-8") as fh:
                    fh.write(cert_pem)
                with open(key, "w", encoding="utf-8") as fh:
                    fh.write(key_pem)
                srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                srv_ctx.load_cert_chain(crt, key)
                srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
                srv.bind(("127.0.0.1", 0))
                srv.listen(2)
                port = srv.getsockname()[1]

                def serve_once(s=srv, c=srv_ctx) -> None:
                    try:
                        conn, _ = s.accept()
                        with conn:
                            with c.wrap_socket(conn, server_side=True) as tls:
                                tls.recv(1)
                    except (OSError, ssl.SSLError):
                        pass

                t = _threading.Thread(target=serve_once, daemon=True)
                t.start()
                try:
                    actual_fp = ca_e2e.fetch_served_cert_sha256(
                        "127.0.0.1",
                        port=port,
                        ca_cert_path=bundle.ca_cert_path,
                        curve="X25519",
                    )
                    self.assertEqual(actual_fp, expected_fp)
                finally:
                    srv.close()
                    t.join(timeout=2.0)

    def test_assert_pod_ready_in_endpointslice(self) -> None:
        pod_ok = {
            "metadata": {"name": "pod-b", "uid": "uid-b"},
            "status": {
                "phase": "Running",
                "podIP": "10.42.0.8",
                "conditions": [{"type": "Ready", "status": "True"}],
            },
        }
        slices_ok = {
            "items": [
                {
                    "endpoints": [
                        {
                            "addresses": ["10.42.0.8"],
                            "conditions": {"ready": True},
                            "targetRef": {"name": "pod-b", "uid": "uid-b"},
                        }
                    ]
                }
            ]
        }
        ca_e2e.assert_pod_ready_in_endpointslice(
            pod_ok, slices_ok, pod_name="pod-b", pod_ip="10.42.0.8", expected_uid="uid-b"
        )

        # Not ready in EndpointSlice -> fails.
        slices_not_ready = {
            "items": [
                {
                    "endpoints": [
                        {
                            "addresses": ["10.42.0.8"],
                            "conditions": {"ready": False},
                            "targetRef": {"name": "pod-b", "uid": "uid-b"},
                        }
                    ]
                }
            ]
        }
        with self.assertRaises(AssertionError):
            ca_e2e.assert_pod_ready_in_endpointslice(
                pod_ok, slices_not_ready, pod_name="pod-b", pod_ip="10.42.0.8", expected_uid="uid-b"
            )

        # Missing IP in EndpointSlice -> fails.
        with self.assertRaises(AssertionError):
            ca_e2e.assert_pod_ready_in_endpointslice(
                pod_ok, {"items": []}, pod_name="pod-b", pod_ip="10.42.0.8", expected_uid="uid-b"
            )

        # UID mismatch on pod -> fails.
        with self.assertRaises(AssertionError):
            ca_e2e.assert_pod_ready_in_endpointslice(
                pod_ok, slices_ok, pod_name="pod-b", pod_ip="10.42.0.8", expected_uid="other-uid"
            )

    def test_missing_allow_controller_restart_fails_before_any_kubectl_call(self) -> None:
        with mock.patch.object(ca_e2e, "_run_cmd") as mock_run:
            for argv in ([], ["--verbose", "--cleanup"]):
                with self.assertRaises(RuntimeError) as ctx:
                    ca_e2e.main(argv)
                self.assertIn("--allow-controller-restart", str(ctx.exception))
            with self.assertRaises(RuntimeError) as ctx_recycle:
                ca_e2e._recycle_controller_pods(allow_controller_restart=False, verbose=False)
            self.assertIn("allow_controller_restart", str(ctx_recycle.exception))
        mock_run.assert_not_called()

    def test_assert_controller_pending_pods_distinguishes_absent_from_explicit_zero(self) -> None:
        absent_metrics = "# HELP other_metric example\nother_metric 1\n"
        with self.assertRaises(AssertionError) as ctx_absent:
            ca_e2e.assert_controller_pending_pods(absent_metrics, 0, context="recovery")
        self.assertIn("missing explicit", str(ctx_absent.exception))

        wrong_gw_metrics = (
            'minkgw_controller_dataplane_policy_pending_pods{gateway_namespace="other",gateway_name="gw"} 0\n'
        )
        with self.assertRaises(AssertionError):
            ca_e2e.assert_controller_pending_pods(wrong_gw_metrics, 0, context="recovery")

        explicit_zero = (
            f'minkgw_controller_dataplane_policy_pending_pods{{gateway_namespace="{ca_e2e.APP_NS}",'
            f'gateway_name="{ca_e2e.GATEWAY_NAME}"}} 0\n'
        )
        ca_e2e.assert_controller_pending_pods(explicit_zero, 0, context="recovery")
        with self.assertRaises(AssertionError):
            ca_e2e.assert_controller_pending_pods(explicit_zero, 1, context="isolated")

        explicit_one = (
            f'minkgw_controller_dataplane_policy_pending_pods{{gateway_namespace="{ca_e2e.APP_NS}",'
            f'gateway_name="{ca_e2e.GATEWAY_NAME}"}} 1\n'
        )
        ca_e2e.assert_controller_pending_pods(explicit_one, 1, context="isolated")
        with self.assertRaises(AssertionError):
            ca_e2e.assert_controller_pending_pods(explicit_one, 0, context="recovery")


if __name__ == "__main__":
    unittest.main()

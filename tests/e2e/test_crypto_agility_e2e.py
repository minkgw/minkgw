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
        ports = np["spec"]["egress"][0]["ports"]
        self.assertEqual(
            ports,
            [
                {"protocol": "TCP", "port": 1, "endPort": 50050},
                {"protocol": "TCP", "port": 50052, "endPort": 65535},
                {"protocol": "UDP", "port": 1, "endPort": 65535},
            ],
        )
        with self.assertRaises(ValueError):
            ca_e2e.render_isolate_pod_network_policy(grpc_port=1)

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
        self.assertEqual(args.echo_image, "example/echo:1")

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
                ca_e2e.create_exclusive_namespaces()

        self.assertEqual(calls, [["kubectl", "create", "namespace", ca_e2e.APP_NS]])


if __name__ == "__main__":
    unittest.main()
